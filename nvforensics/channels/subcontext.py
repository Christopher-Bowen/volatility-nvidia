"""Shared GV100-style selected-subcontext decoding, including explicit ATS.

The base PDB remains a separate component in instance.py. A selected entry,
including entry zero, cannot substitute for an unreadable or unsupported base.
"""


def decode(data: bytes, hw, index: int | None) -> dict:
    out = {"index": index, "scope": "selected_subcontext"}
    count = hw.fields["NV_RAMIN_SC_PAGE_DIR_BASE_TARGET__SIZE_1"]
    if index is None or not 0 <= index < count:
        return {**out, "status": "invalid_or_unknown_subcontext"}
    def f(name):
        return hw.extract(data, "NV_RAMIN_SC_" + name, index)
    try:
        target = f("PAGE_DIR_BASE_TARGET")
        aps = {hw.fields["NV_RAMIN_SC_PAGE_DIR_BASE_TARGET_" + n]: a for n, a in (
            ("VID_MEM", "VID"), ("SYS_MEM_COHERENT", "SYS_COH"), ("SYS_MEM_NONCOHERENT", "SYS_NONCOH"))}
        pdb = (f("PAGE_DIR_BASE_LO") << hw.fields["NV_RAMIN_BASE_SHIFT"]) | (f("PAGE_DIR_BASE_HI") << 32)
        out.update(pdb=pdb, pdb_aperture=aps.get(target), valid=bool(f("PDB_VALID")),
                   ats=bool(f("ENABLE_ATS")), pasid=f("PASID"),
                   format_ver2=f("USE_VER2_PT_FORMAT") == hw.fields["NV_RAMIN_SC_USE_VER2_PT_FORMAT_TRUE"],
                   big_page_shift=16 if f("BIG_PAGE_SIZE") == hw.fields["NV_RAMIN_SC_BIG_PAGE_SIZE_64KB"] else None)
        out["status"] = ("unbound" if not out["valid"] else "invalid_subcontext_pdb" if target not in aps or not pdb
                         else "unsupported_subcontext_format" if not out["format_ver2"] or out["big_page_shift"] is None
                         else "ats_translation_unsupported" if out["ats"] else "read")
    except ValueError as error:
        out.update(status="unreadable", reason=str(error))
    return out
