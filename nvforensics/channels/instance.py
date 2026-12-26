"""Decode a directly referenced instance block using generated GMMU fields, through the RAMIN decode the instance-block
sweep uses too (gmmu.ramin)."""
from ..gmmu.fmt import ramin_fields
from ..gmmu.ramin import Ramin, RaminUnsupported
from ..gmmu.instance_layout import for_chip as instance_layout


def decode(data: bytes, *, version: int, tag: str, chip: str | None = None) -> dict:
    special = instance_layout(chip, tag)
    if (special and version != special.doc["version"]) or (not special and (version != 2 or chip == "GB202")):
        return {"status": "unsupported_instance_format"}
    try:
        ri = special.ramin if special else Ramin(ramin_fields(version, tag))
    except RaminUnsupported as error:
        return {"status": "unreadable", "reason": str(error)}
    words = ri.words_of(data)
    need = max(ri.target[0], ri.lo[0], ri.hi[0], ri.new_fmt[0], ri.big[0])
    if special:
        need = max(need, special.magic[0], special.ats[0])
    if need >= len(words):
        return {"status": "unreadable", "reason": "short instance block"}
    if special and not special.magic_matches(words):
        return {"status": "invalid_instance_magic"}
    if special and special.ats_enabled(words):
        return {"status": "ats_translation_unsupported", "ats": True}
    target = ri.get(words, ri.target)
    pdb = ri.pdb(ri.get(words, ri.lo), ri.get(words, ri.hi))
    want_new = ri.rf["USE_NEW_PT_FORMAT_FALSE"] if special else ri.new_fmt_true
    if target not in ri.targets or ri.get(words, ri.new_fmt) != want_new or not pdb:
        return {"status": "invalid_base_pdb"}
    return {"status": "read", "pdb": pdb, "pdb_aperture": ri.targets[target],
            "big_page_shift": 16 if ri.get(words, ri.big) == ri.big64 else 17,
            "scope": "base_pdb_only", **({"ats": False} if special else {})}
