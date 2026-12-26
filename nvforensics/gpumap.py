"""Build a GpuMemoryMap v1 (schema/gpu_memory_map.v1.json) for one capture.

    doc, legacy = build(...)                  # from a capture: the linux.nvidia.map plugin hands in what it read
                                              # through Volatility (RM walker, DMAR units, physical layer, UVA)
    doc = build_from_legacy(...)              # the same document from a legacy record's artifacts

Both routes use `assemble`. Record imports preserve legacy comparisons, but cannot revalidate structural process
associations: those are explicitly unresolved in imports, even when a supplied sidecar carries an association.

Map components
  RM walk (rm.walk)            clients, resources, Memory objects, physical and IOMMU runs
  FB owners (gmmu.spaces)      one per FBMEM allocation, labelled with RM's owner (isMemDescOwner)
  RM IOVA map + VT-d (iommu)   IOVA -> host physical; VT-d wins where both exist (counted)
  VA spaces (gmmu.spaces)      instance blocks -> PDBs -> every mapping; VID pages attributed, SYS pages translated
  UVA (plugin, Volatility)     for named processes: SYS pages through the process's page tables / page cache
  checks (iommu.crosscheck)    VT-d vs RM map vs CPU route; per-space SYS coverage
"""
from __future__ import annotations

from typing import TYPE_CHECKING

import collections
import json
import re
import time
from dataclasses import asdict, dataclass
from pathlib import Path

from . import anomalies, lists
from .attribution import live_owner, uva_candidates  # noqa: F401  (re-exported)
from .channels.ownership import associations
from .gmmu.spaces import Owners, SpacesResult, page_size_conflict, walk_spaces
from .host.uva import LEGACY_LABEL, UVA_PAGE_BUDGET, UvaPage, select_maps, to_csv as uva_to_csv
from .iommu import crosscheck
from .iommu.iovamap import IovaMap
from .iommu.vtd import VtdResult, device_map, route_of, to_csv as vtd_csv
from .rm.tables import RmTables
from .rm.walk import ClientRec, MemInfo, to_json as rm_to_json

if TYPE_CHECKING:                                  # the walker reads the image: nvforensics.vol
    from .vol.rmwalk import RmWalker
from .schema import SCHEMA_ID, VERSION

OWNER_RULE = ("An FBMEM allocation (root MEMORY_DESCRIPTOR) owns its physical runs. RM marks the owning "
              "Memory object with isMemDescOwner. If no owner is marked, only references with an unread flag "
              "are eligible. Prefer non-0xcaf handles, then the lowest (process, pid, handle). For rows without "
              "an allocation, drop a 0xcaf handle when a non-0xcaf handle references identical runs. "
              "Ignore runs of half the framebuffer or more.")


def hx(v: int) -> str:
    return f"0x{v:x}"


# ---------------------------------------------------------------------- RM section
def rm_walk_counters(stats) -> dict:
    """The RM walk's integrity counters (every one, zeros included) and why it stopped, for checks.rm_walk (what
    the walk met reaches the map, not only the log)."""
    return {**{k: getattr(stats, k) for k in stats.INTEGRITY}, "stopped": stats.stopped or None,
            "anomalies": anomalies.as_json(stats.anomalies)}


def memory_json(m: MemInfo, t: RmTables) -> dict | None:
    if m.aspace == "":
        return None
    raw = m.aspace if isinstance(m.aspace, int) else None
    ident = ({"memdesc": hx(m.memdesc), "memdesc_root": hx(m.memdesc_root or m.memdesc), "dup_count": m.dup_count}
             if m.memdesc else {})
    if m.resource_link_verified is not None:
        ident["resource_link_verified"] = m.resource_link_verified
    if m.memdesc and m.memdesc_root_verified is not None:
        ident["memdesc_root_verified"] = m.memdesc_root_verified
    if m.memdesc and m.memory_obj:
        ident.update(memory_obj=hx(m.memory_obj), memdesc_owner=m.memdesc_owner,
                     dup_next=None if m.dup_next is None else hx(m.dup_next),
                     dup_prev=None if m.dup_prev is None else hx(m.dup_prev))
    return {
        "aperture": t.aspace_name(raw) if raw is not None else m.aspace,
        "aperture_raw": raw,
        "size": m.size,
        "type": t.type_name(m.type) if m.type is not None else None, "type_raw": m.type,
        "attr": hx(m.attr), "attr2": hx(m.attr2), "pitch": m.pitch,
        "attr_decoded": t.decode_attr(m.attr_dec) if m.attr_dec is not None else None,
        "pte_kind": t.kind_name(m.kind) if m.kind is not None else None, "pte_kind_raw": m.kind,
        "pte_walk": m.pte,
        "pte_note": m.pte_note,
        "page_count": m.page_count,
        "page_array_size": m.page_array_size,
        "pages": m.pages if m.pte == "ok" else 0,
        "runs": [[hx(a), b - a] for a, b in m.runs] if m.pte == "ok" else [],
        # null, not [], when the IOVA walk failed or was refused: "no DMA mapping" and "not known" differ
        "iova_runs": ([[hx(a), b - a] for a, b in m.iova]
                      if (m.pte == "ok" and m.iova is not None and m.iova_state not in ("?", "past_array")) else None),
        "iova_state": m.iova_state,
        "iova_note": m.iova_note,
        **({"gpu": {k: hx(v) if k != "status" and v is not None else v for k, v in m.gpu.items()}}
           if m.gpu is not None else {}),
        **({"gpu_iova": {"iovaspace_id": hx(m.gpu_iova["iovaspace_id"]) if m.gpu_iova["iovaspace_id"] is not None else None,
                          "complete": m.gpu_iova["complete"], "mappings_examined": len(m.gpu_iova["mappings"])}}
           if m.gpu_iova is not None else {}),
        **ident,
    }


def rm_sections(clients: list[ClientRec], t: RmTables) -> tuple[list, list]:
    cj, rj = [], []
    for c in clients:
        cj.append({"h_client": hx(c.h_client), "pid": c.pid, "process": c.proc, "thread": c.thread,
                   "rm_client": hx(c.rm), "rs_client": hx(c.rs), "refs": len(c.rows)})
        for r in c.rows:
            rj.append({"h_client": hx(c.h_client), "h_resource": hx(r.h_resource), "parent": hx(r.parent),
                       "class_id": hx(r.class_id), "class": r.class_name or "Unknown", "node": hx(r.base),
                       "p_resource": hx(r.p_resource), "src": r.src, "memory": memory_json(r.mem, t)})
    return cj, rj


def _allocation_key(c: ClientRec, r) -> str | tuple:
    """An FBMEM row's allocation: its root MEMORY_DESCRIPTOR (hex), or the row itself where the walk read none."""
    m = r.mem
    return hx(m.memdesc_root or m.memdesc) if m.memdesc else ("row", c.h_client, r.h_resource)


EXITED = "(exited)"           # a client whose pid no task in the image has (vol/rmwalk.py; the legacy CSV's Process)


def _view_groups(clients: list[ClientRec], t: RmTables) -> dict:
    """{allocation: [(client, row)]} for the FB allocations that are views: every FBMEM Memory object holding the
    allocation is of a class the tag's tables list in fb_view_classes (a dup of a PhysicalMemory is a PhysicalMemory:
    the class's copy constructor). An allocation held by any other class is an allocation, whatever its size; a table
    without fb_view_classes makes nothing a view.

    A process can hold a view without owning the underlying memory. A
    holder that the image does not mark as exited triggers FB_VIEW_HOLDER_LIVE.
    The flag records the association and leaves ownership unchanged."""
    classes = set(t.fb_view_classes or ())
    if not classes:
        return {}
    fbmem = t.addr("FBMEM")
    groups: dict = collections.defaultdict(list)
    for c in clients:
        for r in c.rows:
            if r.mem.aspace == fbmem and r.mem.attributable:
                groups[_allocation_key(c, r)].append((c, r))
    return {k: v for k, v in groups.items() if all(r.class_name in classes for _c, r in v)}


def fb_views(clients: list[ClientRec], t: RmTables) -> list[dict]:
    """The FB views of a walk: objects whose class describes framebuffer without allocating it (the tag's
    fb_view_classes: PhysicalMemory, phys_mem.c, the whole heap). memConstructCommon makes such an object its
    descriptor's owner (isMemDescOwner), but it allocates nothing: 580's CeUtils creates one and maps it into its own VA
    space (mem_utils_gm107.c memmgrMemUtilsCreateMemoryAlias_GM107). A view is not an FB owner (fb_owner_entries leaves
    it out, so no overlap, per-client sum or PMA check counts it); it is listed here, one entry per allocation, labelled
    with its reference in Owners.from_entries' order: the one RM marks owner, the one on the root descriptor itself,
    then the lowest (process, pid, handle)."""
    rules = t.fb_view_classes or {}
    out = []
    for key, refs in _view_groups(clients, t).items():
        c, r = min(refs, key=lambda cr: (cr[1].mem.memdesc_owner is not True,
                                         bool(cr[1].mem.memdesc_root) and cr[1].mem.memdesc != cr[1].mem.memdesc_root,
                                         cr[0].proc, cr[0].pid, cr[1].h_resource))
        m = r.mem
        v = {"h_client": hx(c.h_client), "h_resource": hx(r.h_resource), "class": r.class_name,
             "process": c.proc, "pid": c.pid, "allocation": key if isinstance(key, str) else None,
             "references": len(refs), "size": m.size, "pte_walk": m.pte,
             "runs": [[hx(a), b - a] for a, b in m.runs] if m.pte == "ok" else [],
             "pte_kind": t.kind_name(m.kind) if m.kind is not None else None,
             "rule": rules[r.class_name]["source"]}
        live = sorted({(h.proc, h.pid, hx(h.h_client), hx(hr.h_resource)) for h, hr in refs if h.proc != EXITED})
        if live:                            # the key is written only here: a map with no such view is unchanged
            v["anomalies"] = anomalies.as_json([anomalies.coded(
                "FB_VIEW_HOLDER_LIVE",
                f"{r.class_name} {v['h_client']}/{v['h_resource']} over {m.size:#x} B is held by "
                + ", ".join(f"{p}/{pid} ({hc}/{hr})" for p, pid, hc, hr in live)
                + ", which the image does not show exited: RM's own alias on a boot that process initialised, a "
                  "process's dup of it or its own window on the FB, or a pid reused since; counted as a view (owns "
                  "nothing)")])
        out.append(v)
    return sorted(out, key=lambda v: (int(v["h_client"], 16), int(v["h_resource"], 16)))


VIEW_RULE = (" A framebuffer view owns no memory. The map records a view in attribution.fb_views when every "
             "Memory object for the allocation belongs to a class listed in fb_view_classes.")


def view_lines(v: dict) -> tuple[str, list[str]]:
    """What a run logs for one FB view, and the warnings its anomalies give (FB_VIEW_HOLDER_LIVE)."""
    line = (f"FB view: {v['class']} {v['h_client']}/{v['h_resource']} ({v['process']}/{v['pid']}) "
            + (", ".join(f"[{a}, {int(a, 16) + n:#x})" for a, n in v["runs"]) or f"runs not read ({v['pte_walk']})")
            + f": its class describes FB without allocating it ({v['rule']}), so it is not an owner")
    return line, [f"FB view: {anomalies.text(a)}" for a in anomalies.from_json(v.get("anomalies"))]


def log_views(views: list[dict], log, warn) -> None:
    """Each FB view's line to `log` and each of its flags to `warn`: the image route (analyse) and the legacy route
    alike."""
    for v in views:
        line, flags = view_lines(v)
        log(line)
        for f in flags:
            warn(f)


def missing_table_lines(space: dict) -> list[str]:
    """One line per table a VA space's walk could not read (gmmu.walk.MissingTable): the space, the table, why,
    and the VA extent not walked — what `missing` only counts. Warned once by `analyse` (every plugin's run goes
    through it: base.analyse hands it vollog.warning); nothing here enters the map."""
    out = []
    for m in space.get("missing_tables") or ():
        out.append(f"VA space {space['pdb']}: {m['level']} table at {m['ap']} {m['addr']} ({m['bytes']:,} B) not read "
                   f"({m['why']}): VA [{m['va']}, {m['va_end']}) ({m['va_bytes']:,} B) not walked")
    return out


def view_rule_note(t: RmTables) -> str | None:
    """What a map's run is told when its tables carry no fb_view_classes (generated before GpuMemoryMap 0.14.0, e.g. a
    profile packed before it): nothing is then a view, and no map key says so (a map's keys do not depend on which
    tables read it)."""
    if t.fb_view_classes is None:
        return (f"the RM tables of tag {t.tag} have no fb_view_classes (generated before GpuMemoryMap 0.14.0): no FB "
                "view is recognised, so a PhysicalMemory stays an FB owner; regenerate the tables to apply the rule")
    return None


def _with_view(space: dict, views: list[dict]) -> dict:
    """An imported VA space (a legacy walker report, the record's vaspaces.json) with what report_space gives a space
    that maps an FB view exactly: its label and `view` (the legacy route as the image route, 0.14.0)."""
    from types import SimpleNamespace

    from .gmmu.spaces import view_of
    maps = [SimpleNamespace(pa=int(m["pa"], 16), size=m["size"], ap=m["ap"]) for m in space.get("maps") or []]
    v = view_of(maps, views)
    return {**space, "likely_owner": v["label"], "view": dict(v["view"])} if v else space


def view_spaces_input(views: list[dict]) -> list[dict]:
    """What gmmu.spaces matches VA spaces against: each view's label (process/pid), identity and FB runs."""
    return [{"label": f"{v['process']}/{v['pid']}",
             "view": {k: v[k] for k in ("h_client", "h_resource", "class", "allocation")},
             "runs": [(int(a, 16), int(a, 16) + n) for a, n in v["runs"]]} for v in views]


def fb_owner_entries(clients: list[ClientRec], t: RmTables) -> list[dict]:
    """The legacy script's owner rows: FBMEM rows whose PhysRanges was not '' or '-' (so '?' rows count, with no runs). The
    rows of an FB view (fb_views) are not owner rows."""
    out = []
    fbmem = t.addr("FBMEM")
    views = _view_groups(clients, t)
    for c in clients:
        for r in c.rows:
            m = r.mem
            if m.aspace != fbmem or not m.attributable or (views and _allocation_key(c, r) in views):
                continue
            if m.pte == "ok" and m.runs:
                key = tuple(m.runs)
            elif m.pte in ("?", "past_array"):          # runs unknown either way (past_array: not read)
                key = "?"
            else:
                continue
            out.append({"process": c.proc, "pid": c.pid, "h_resource": hx(r.h_resource),
                        "kind": t.kind_name(m.kind) if m.kind is not None else "-",
                        "runs": list(m.runs) if m.pte == "ok" else [], "ranges_key": key,
                        "allocation": hx(m.memdesc_root or m.memdesc) if m.memdesc else None,
                        "memdesc": hx(m.memdesc) if m.memdesc else None, "owner": m.memdesc_owner})
    return out


def manifest_entries(clients: list[ClientRec], t: RmTables) -> tuple[list[dict], dict]:
    """(manifest, skipped-by-reason): the SYSMEM objects the three-way check compares and the rows it leaves out."""
    return crosscheck.manifest_from_rm_counted({"clients": [asdict(c) for c in clients]}, sysmem=t.addr("SYSMEM"))


# ---------------------------------------------------------------------- VA spaces
def va_space_json(rep: dict, owners: Owners | None) -> dict:
    # A legacy sidecar can contain guessed mappings alongside a serialized warning.
    # Refuse that interpretation before assigning owners or importing translations.
    if page_size_conflict(rep) and (rep.get("big64k") is not None or rep["maps"]):
        raise ValueError(f"VAS_BIG_PAGE_DISAGREE: refusing disputed mappings for PDB {rep['pdb']}")
    maps = []
    own = collections.Counter()
    straddles = 0
    for m in rep["maps"]:
        d = {"va": m["va"], "size": m["size"], "ap": m["ap"], "pa": m["pa"], "kind": m["kind"],
             "volatile": m.get("vol"), "read_only": m.get("ro"), "comptag": m.get("comptag")}
        if "phys" in m:
            d["phys"] = m["phys"]
        elif "phys_pages" in m:                         # host pages not one run, or some untranslated
            d["phys_pages"], d["phys_note"] = m["phys_pages"], m["phys_note"]
        if m["ap"] == "VID":
            pa = int(m["pa"], 16)
            parts = list(owners.intersections(pa, m["size"])) if owners else [(pa, pa + m["size"], None)]
            ranges = []
            for a, b, o in parts:
                label = f"{o[2]}/{o[3]}" if o else "UNATTRIBUTED"
                own[label] += b - a
                owner = {"h_resource": o[4], "pid": int(o[3]), "process": o[2]} if o else None
                ranges.append({"pa": hx(a), "size": b - a, "owner": owner})
            if len(ranges) == 1 and ranges[0]["owner"] is not None:
                d["owner"] = ranges[0]["owner"]
            elif len(ranges) > 1:
                d["owner_ranges"] = ranges
                straddles += 1
        maps.append(d)
    vid_bytes = sum(m["size"] for m in rep["maps"] if m["ap"] == "VID")
    sys_bytes = sum(m["size"] for m in rep["maps"] if m["ap"] not in ("VID", "PEER"))
    label = rep["likely_owner"]
    if owners is not None and vid_bytes and not rep.get("view"):
        label = next((k for k, _ in own.most_common() if k != "UNATTRIBUTED"), "RM-internal / unknown")
    out = {
        "pdb": rep["pdb"], "pdb_aperture": rep["pdb_aperture"], "inst_blocks": list(rep["inst_blocks"]),
        "big_page_kib": None if rep.get("big64k") is None else 64 if rep["big64k"] else 128,   # never assumed
        "adr_limit": rep.get("adr_limit", "0x0"),
        "owner": label, "owners_bytes": dict(own.most_common()),
        "vid_owner_straddles": straddles,
        "levels": dict(rep.get("levels", {})), "ptes": dict(rep.get("ptes", {})), "missing": dict(rep["missing"]),
        "anomalies": anomalies.as_json(rep.get("anomalies") or {}), "kinds": dict(rep.get("kinds", {})),
        "peer_pages": rep.get("peer_pages", 0),
        "complete": rep.get("complete", True), "aliased_tables": rep.get("aliased_tables"),
        "sys_translation": rep.get("sys_translation"),
        "vid": {"pages": rep["vid_pages"], "bytes": vid_bytes},
        "sys": {"pages": rep["sys_pages"], "bytes": sys_bytes, "translated": rep["sys_pages_translated"],
                "pages_4k": rep.get("sys_4k_pages"), "translated_4k": rep.get("sys_4k_translated"),
                "noncontiguous": rep.get("sys_noncontiguous"),
                "partially_translated": rep.get("sys_partially_translated")},
        "va_range": [rep["va_lo"], rep["va_hi"]] if rep.get("va_lo") else None,
        "mappings": maps,
    }
    if out["adr_limit"] is None:   # optional field: a qualified layout may define no limit word
        del out["adr_limit"]
    if "sys_mappings" in rep:
        out["sys"].update(mappings=rep["sys_mappings"], translated_mappings=rep["sys_mappings_translated"])
    if "format" in rep:
        out["format"] = rep["format"]
    if "process_association" in rep:
        out["process_association"] = rep["process_association"]
    if rep.get("view"):                 # 0.14.0: the space maps exactly one FB view's runs (gmmu.spaces.view_of)
        out["view"] = rep["view"]
    return out


# ---------------------------------------------------------------------- IOMMU, host, checks
def vtd_json(res: VtdResult | None) -> dict | None:
    if res is None or not res.contexts:
        return None
    c = res.contexts[0]
    out = {"unit": c.unit.name, "did": c.did,
           "levels": None if c.refusal else c.levels,      # no depth for a refused (reserved TT/AW) context
           "slptptr": hx(c.slpt), "tt": c.tt,
           "smts": c.unit.smts, "pages": sum(n for *_, n in res.runs) // 4096,
           # what stopped or bounded the second-level walk reaches the map, not only vtd.log
           "missing_tables": len(res.missing_tables) if res.walked else None,
           "invalid_entries": res.invalid_entries.count if res.walked else None,
           "loops": len(res.loops) if res.walked else None, "truncated": res.truncated if res.walked else None,
           "complete": res.complete if res.walked else None,
           "runs": [[hx(io_), hx(pa), n] for _u, _d, io_, pa, n in res.runs]}
    if res.walked:
        out["pci"] = f"{c.unit.segment:04x}:{c.bus:02x}:{c.devfn >> 3:02x}.{c.devfn & 7}"
    if len(res.contexts) > 1:
        out["contexts"] = len(res.contexts)
        out["run_claims"] = [[name, did, hx(io), hx(pa), n] for name, did, io, pa, n in res.runs]
        pages = IovaMap.from_runs((io, pa, n) for _, _, io, pa, n in res.runs).pages
        out["runs"] = [[hx(io), hx(pa), n] for io, pa, n in pages.runs]
        out["pages"] = len(pages)
        out["conflicts"] = [[hx(io), n] for io, n in pages.conflicts]
    return out


def host_json(pid: int, pdb: str, pages: list[UvaPage], vmas: int | None) -> dict:
    routes = collections.Counter(p.route for p in pages)
    return {"pid": pid, "pdb": pdb, "vmas": vmas, "routes": dict(routes),
            "pages": [[hx(p.gpu_va), hx(p.iova), hx(p.phys) if p.phys is not None else None, p.route]
                      for p in pages]}


def uva_csv_legacy(pages: list[UvaPage]) -> str:
    return uva_to_csv(pages, legacy_labels=True)


def assemble(*, capture: dict, producer: dict, clients: list[ClientRec], tables: RmTables, owners_counts: dict,
             spaces: list[dict], owners: Owners | None, candidates: int | None, rejected: dict | None,
             rejected_missing: dict | None = None, filtered: dict | None = None,
             search_anomalies: list | None = None,
             vtd: VtdResult | None, manifest: list[dict], host: list[tuple[int, str, list[UvaPage], int | None]],
             spaces_legacy: list[dict], manifest_skipped: dict | None = None, rm_walk: dict | None = None,
             views: list[dict] | None = None, process_attribution: dict | None = None) -> dict:
    """rm_walk: checks.rm_walk (rm_walk_counters of the walk that made `clients`; none for a legacy import). Its
    anomalies are counted with the rest in checks.anomalies. views: fb_views of the walk (attribution.fb_views when
    there is one)."""
    cj, rj = rm_sections(clients, tables)
    vt = vtd_csv(vtd) if vtd is not None else "TreeDepth,IOMMU,DID,IOVA,Phys,Length\n\n"
    text, stats = crosscheck.report(vt, manifest, None, spaces_legacy,
                                   cpu_routes=[(pid, uva_csv_legacy(pages)) for pid, _, pages, _ in host],
                                   hardware_complete=vtd.complete if vtd is not None else False)
    stats["report"] = text.rstrip("\n").split("\n")    # lines at "\n" only: a name's other breaks are escaped
    stats["cpu_route"] = {"compared_pid": host[0][0] if len(host) == 1 else None,
                          "compared_pids": [h[0] for h in host], "uncompared_pids": []}
    stats["skipped_objects"] = manifest_skipped if manifest_skipped is not None else None
    rm_map = IovaMap.from_entries(manifest)
    serialized_spaces = [va_space_json(s, owners) for s in spaces]
    if vtd is None or not vtd.sys_is_physical:
        for space in serialized_spaces:
            space["sys_translation"] = "iova"
    doc = {
        "schema": SCHEMA_ID, "version": VERSION, "capture": capture, "producer": producer,
        "clients": cj, "resources": rj,
        "attribution": {"rule": OWNER_RULE + (VIEW_RULE if views else ""), "fb_owners_kept": owners_counts["kept"],
                        "fb_owners_dropped": owners_counts["dropped"],
                        **{k: owners_counts[k] for k in ("owner_from_rm", "owner_by_rule", "owner_ambiguous",
                                                         "walk2gmmu") if k in owners_counts},
                        **({"legacy_ranges_dropped_half_fb": owners.dropped_half_fb,
                            "legacy_bytes_dropped_half_fb": owners.dropped_half_fb_bytes} if owners is not None
                           else {}),
                        **({"fb_views": views} if views else {})},
        "va_spaces": serialized_spaces,
        "iommu": {"vtd": vtd_json(vtd), "rm_map": {"objects": rm_map.stats["rm_objects"], "pages": len(rm_map)},
                  "route": vtd.route if vtd is not None else None},
        "host": [host_json(pid, pdb, pages, vmas) for pid, pdb, pages, vmas in host],
        "checks": {"three_way": stats, "missing_total": sum(sum(s["missing"].values()) for s in spaces)},
    }
    if candidates is not None:
        doc["instance_block_candidates"] = candidates
    if process_attribution is not None:
        doc["attribution"]["process_association"] = process_attribution
    if rejected is not None:
        doc["rejected_candidates"] = dict(rejected)
    if rejected_missing is not None:
        doc["rejected_missing"] = dict(sorted(rejected_missing.items()))
    if filtered is not None:
        doc["instance_block_filtered"] = dict(sorted(filtered.items()))
    if search_anomalies is not None:
        doc["anomalies"] = anomalies.as_json(search_anomalies)
    if rm_map.stats.get("rm_conflicting_pages"):
        note = anomalies.coded("RM_IOVA_CONFLICT", f"{rm_map.stats['rm_conflicting_pages']} IOVA pages have "
                               "contradictory RM mappings and require an independent hardware translation")
        doc["anomalies"] = [*doc.get("anomalies", []), *anomalies.as_json([note])]
    overlap = owners.overlap_bytes() if owners is not None else 0
    if overlap:
        note = anomalies.coded("FB_OWNER_OVERLAP", f"{overlap} unique raw FBMEM descriptor-claim address byte(s) "
                               "overlap between distinct allocation identities (not clipped to framebuffer bounds); "
                               "documented precedence selects an owner, attribution is contested")
        doc["anomalies"] = [*doc.get("anomalies", []), *anomalies.as_json([note])]
    if owners_counts.get("owner_unresolved"):
        note = anomalies.coded("RM_OWNER_UNRESOLVED", f"{owners_counts['owner_unresolved']} allocation(s) have only "
                               "explicitly non-owner references; their bytes remain unattributed")
        doc["anomalies"] = [*doc.get("anomalies", []), *anomalies.as_json([note])]
    if rm_walk is not None:
        doc["checks"]["rm_walk"] = rm_walk
    doc["checks"]["anomalies"] = anomaly_counts(doc)
    return doc


def anomaly_counts(doc: dict) -> dict[str, int]:
    """{code: n} over every anomaly the map carries: the acquisition's, the GPU identity's, each VA space's, the
    RM walk's (checks.rm_walk.anomalies, 0.9.0), each FB view's (attribution.fb_views[].anomalies)."""
    out: collections.Counter = collections.Counter()
    for a in ((doc.get("capture") or {}).get("vram") or {}).get("acquisition", {}).get("anomalies", []):
        out[a["code"]] += 1
    for a in ((doc.get("producer") or {}).get("identity") or {}).get("anomalies", []):
        out[a["code"]] += 1
    for s in doc.get("va_spaces", []):
        for a in s.get("anomalies") or []:
            out[a["code"]] += a.get("count", 1)
    for a in doc.get("anomalies") or []:
        out[a["code"]] += 1
    for a in ((doc.get("checks") or {}).get("rm_walk") or {}).get("anomalies") or []:
        out[a["code"]] += 1
    for v in (doc.get("attribution") or {}).get("fb_views") or []:
        for a in v.get("anomalies") or []:
            out[a["code"]] += 1
    return dict(sorted(out.items()))


def runner_pdb(spaces: list[dict], pid: int) -> str | None:
    """Unique structural space, or the historical vote for legacy-only inputs."""
    from .attribution import process_link
    if any("process_association" in s for s in spaces):
        matches = [s for s in spaces if (process_link(s) or {}).get("pid") == pid]
    else:
        matches = [s for s in spaces if s["likely_owner"].endswith(f"/{pid}")]
    if len(matches) != 1 or page_size_conflict(matches[0]):
        return None
    # A numeric selector must not redirect to a different root, including in a legacy import.
    pdb = matches[0]["pdb"]
    return pdb if sum(int(s["pdb"], 16) == int(pdb, 16) for s in spaces) == 1 else None


# ---------------------------------------------------------------------- from the images
@dataclass
class Analysis:
    """What every view of a capture starts from: the RM walk, FB owners, the IOVA map (RM + VT-d), the VA spaces."""
    clients: list
    walker: "RmWalker"
    owners: Owners
    owner_counts: dict
    manifest: list
    vtd: VtdResult
    iova: IovaMap
    spaces: SpacesResult
    manifest_skipped: dict | None = None     # the walk rows the three-way manifest left out, by reason
    views: list | None = None                # fb_views: FB the walk found described, not allocated (not owners)
    process_attribution: dict | None = None


def analyse(*, walker: "RmWalker", units: list, phys, fb, tables: RmTables, chip: str, fb_size: int, tag: str,
            bus: int, devfn: int, sweep_ram: bool = False, log=print, scalable_mode: bool | None = None,
            warn=None, channel_inventory=None, gpu_scope=None, segment=0) -> Analysis:
    """walker: an RmWalker (nvforensics.vol.rmwalk) over the kernel layer; units: the DMAR units (vtd.Unit); phys: the physical layer;
    fb: the framebuffer (FBImage). chip, fb_size, tag, bus, devfn: the GPU's identity, settled by the caller (the
    plugins: from the image, linux.nvidia.base.gpu_options); none has a default."""
    if gpu_scope is not None and sweep_ram:
        raise ValueError("GPU_SCOPE_RAM_SWEEP: unassociated RAM instance blocks cannot be assigned to one GPU")
    warn = warn or log
    t0 = time.time()
    clients = walker.walk()
    log(f"RM walk: {len(clients)} clients, {sum(len(c.rows) for c in clients)} refs ({time.time() - t0:.1f} s)")
    if walker.stats.stopped:
        warn(f"RM walk stopped early: {walker.stats.stopped}")
    if not clients:
        warn("RM walk found no clients: --base is probably not g_clientListBehindGpusLock of this image (compare "
             "with linux.nvidia.info's driver.g_clientListBehindGpusLock)")
    for w in lists.first(walker.stats.warnings, 20):
        warn(w)
    if walker.stats.warnings_more:
        warn(f"+{walker.stats.warnings_more} more RM walk warnings not kept (the walk keeps 200)")
    if walker.stats.flags():
        warn(f"RM walk integrity counters: {walker.stats.flags()}")
    for a in walker.stats.anomalies:
        warn(f"RM walk: {anomalies.text(a)}")
    if gpu_scope is not None:
        clients = walker.for_gpu(clients, gpu_scope)
        log(f"GPU {gpu_scope['pci']}: allocation partition {walker.gpu_partition}")
    owners, oc = Owners.from_entries(fb_owner_entries(clients, tables), fb_size)
    if oc["owner_unresolved"]:
        warn(anomalies.text(anomalies.coded("RM_OWNER_UNRESOLVED", f"{oc['owner_unresolved']} allocation(s) have only "
                                           "explicitly non-owner references; their bytes remain unattributed")))
    views = fb_views(clients, tables)
    note = view_rule_note(tables)
    if note:
        warn(note)
    log_views(views, log, warn)
    manifest, manifest_skipped = manifest_entries(clients, tables)
    log(f"owners: {oc['kept']} FB allocations ({oc['dropped']} references folded; owner from RM "
        f"{oc['owner_from_rm']}, by rule {oc['owner_by_rule']}, ambiguous {oc['owner_ambiguous']}, "
        f"unresolved {oc['owner_unresolved']}); "
        f"manifest: {len(manifest)} SYSMEM objects with IOVA runs, {sum(v for k, v in manifest_skipped.items() if k != 'pte_states')} "
        f"rows left out {dict((k, v) for k, v in manifest_skipped.items() if v and k != 'pte_states')}")
    vres = device_map(units, phys, bus, devfn, scalable_mode=scalable_mode, segment=segment)
    hardware_label = "VT-d"
    for m in vres.messages:
        log(m)
    for a in vres.anomalies():
        warn(f"{hardware_label}: {anomalies.text(a)}")
    if not vres.contexts:
        no_root = [u.name for u in vres.units if not u.error and u.root_va == 0 and u.root_pa is None]
        if vres.segment_issue:
            why = vres.segment_issue
        elif vres.unreadable:
            why = (f"{len(vres.unreadable)} DMAR unit(s) did not read from the image or have a NULL iommu: "
                   f"{', '.join(u.name for u in vres.unreadable)}")
        elif vres.mode_refused:
            why = "DMAR context mode unavailable: " + ", ".join(vres.mode_refused)
        elif vres.invalid_controls.count:
            why = vres.invalid_controls.detail()
        elif vres.undecided:                        # the unit is named, not --bus/--devfn
            why = (f"the root or context table of {len(vres.undecided)} DMAR unit(s) is unmapped or outside the "
                   f"image: {', '.join(vres.undecided)}")
        elif no_root and len(no_root) == len(vres.units):
            why = f"no DMAR unit has a root table ({', '.join(no_root)}): DMA remapping is not set up for any unit"
        else:
            why = "wrong --bus/--devfn, or the IOMMU is off / in scalable mode"
        warn(f"no VT-d context for {bus:02x}:{devfn >> 3:02x}.{devfn & 7}: SYS pages will not translate ({why})")
    elif vres.route == "reserved":
        warn(f"the VT-d context of {bus:02x}:{devfn >> 3:02x}.{devfn & 7} has invalid control fields "
             f"({'; '.join(c.refusal for c in vres.contexts if c.refusal) or vres.invalid_controls.detail()}): no IOVA translates through VT-d; SYS pages pair "
             "only through RM's own IOVA map")
    iova = IovaMap.from_entries(manifest).merge(IovaMap.from_runs((io_, pa, n) for *_, io_, pa, n in vres.runs))
    s = iova.stats
    if s.get("rm_conflicting_pages"):
        warn(f"RM IOVA map: {s['rm_conflicting_pages']} conflicting pages require a unique hardware translation")
    if s.get("rm_objects_pairing_off"):
        warn(f"RM IOVA map: {s['rm_objects_pairing_off']} SYSMEM objects differ under legacy page pairing. "
             "Using byte offsets to pair runs.")
    log(f"{hardware_label} map: {s['vtd_pages']:,} pages; RM-map pages also in {hardware_label}: "
        f"{s['both']:,}, agree {s['agree']:,}, disagree {s['disagree']:,}; "
        f"RM-map pages absent from {hardware_label}: {s['rm_only']:,}")
    identity = vres.sys_is_physical
    if identity:
        log("VT-d passes the GPU through (TT=2): SYS addresses in the page tables are host physical")
    elif vres.route == "pass-through":
        warn(f"VT-d passes the GPU through, but the context of {', '.join(vres.undecided)} was not read and may be the "
             "GPU's own: SYS addresses are read through RM's IOVA map, not as host physical")
    sp = walk_spaces(fb, phys, iova, owners, chip=chip, fb_size=fb_size, tag=tag, sweep_ram=sweep_ram,
                     identity_sys=identity, views=view_spaces_input(views))
    for a in sp.anomalies:
        warn(f"VA spaces: {anomalies.text(a)}")
    log(f"VA spaces: {len(sp.spaces)} ({sp.candidates} instance-block candidates; rejected {dict(sp.rejected)})")
    for s in sp.spaces:
        for a in s.get("anomalies", {}):
            warn(f"VA space {s['pdb']}: {anomalies.text(a)}")
        if s.get("view"):
            log(f"VA space {s['pdb']} maps FB view {s['view']['h_client']}/{s['view']['h_resource']} exactly: "
                f"labelled {s['likely_owner']}")
        for m in missing_table_lines(s):
            warn(m)
    # The adapter uses this walk and framebuffer, with no saved-file join,
    # second client walk, pushbuffer decoding or guessed process fallback.
    inv = (channel_inventory(walker, clients, fb) if channel_inventory else
           {"channels": [], "cut": False, "reason": "inventory_not_requested"})
    # Inventory casts after walk(); refresh all NVOC diagnostics before associations and map snapshots.
    for note in walker.sync_nvoc_diagnostics():
        warn(f"RM walk: {note}")
    if walker.stats.stopped:
        inv = {**inv, "cut": True}
    process = associations(inv, {"va_spaces": [va_space_json(s, owners) for s in sp.spaces]},
                           walk_status=rm_walk_counters(walker.stats))
    for s, association in zip(sp.spaces, process["spaces"]):
        s["process_association"] = association
    log(f"Process associations: {process['summary']['resolved_spaces']} resolved, "
        f"{process['summary']['ambiguous_spaces']} ambiguous, {process['summary']['unresolved_spaces']} unresolved")
    return Analysis(clients, walker, owners, oc, manifest, vres, iova, sp, manifest_skipped, views, process["summary"])


def uva_route(uva, pids: list, spaces: list, log, warn, budget: int | None = None) -> tuple[list, list]:
    """The UVA route of each pid in order (uva(pid, maps, budget) -> (pages, n_vmas, coded notes)) through its unique
    structurally associated VA space, the processes sharing one page budget (UVA_PAGE_BUDGET: the first takes what it
    needs, the next what is left). Returns (host: (pid, pdb, pages, n_vmas), anomalies: UVA_PAGE_BUDGET,
    UVA_VMA_LIST_CUT)."""
    host, found, left = [], [], UVA_PAGE_BUDGET if budget is None else budget
    for pid in pids:
        pdb = runner_pdb(spaces, pid)
        if pdb is None:
            log(f"UVA: no unique structurally associated VA space for pid {pid}; skipped")
            continue
        rep = next(x for x in spaces if x["pdb"] == pdb)
        pages, n_vmas, notes = uva(pid, select_maps(rep, all_sys=True), left)
        left = max(0, left - len(pages))
        for a in notes:                             # UVA_PAGE_BUDGET, UVA_VMA_LIST_CUT, said for this process
            found.append(anomalies.coded(anomalies.code_of(a), f"pid {pid} space {pdb}: {a}"))
            warn(f"UVA: {anomalies.text(found[-1])}")
        host.append((pid, pdb, pages, n_vmas))
        log(f"UVA: pid {pid} space {pdb}: {len(pages):,} pages, routes "
            f"{dict(collections.Counter(p.route for p in pages))}")
    return host, found


def build(*, walker: "RmWalker", units: list, phys, fb, capture: dict, producer: dict, tables: RmTables,
          uva_pids: list[int], uva=None, chip: str, fb_size: int, tag: str, uva_auto: bool = False,
          bus: int, devfn: int, sweep_ram: bool = False, log=print, scalable_mode: bool | None = None,
          warn=None, channel_inventory=None, gpu_scope=None, segment=0) -> tuple[dict, dict]:
    """The GpuMemoryMap of a capture: analyse(), then UVA for `uva_pids` (uva(pid, maps, budget) -> (pages, n_vmas,
    coded notes), through the process, by Volatility; at most UVA_PAGE_BUDGET pages for the whole
    map, shared by the processes in order) and the cross-checks. Returns (map, record-format part files)."""
    t0 = time.time()
    an = analyse(walker=walker, units=units, phys=phys, fb=fb, tables=tables, chip=chip, fb_size=fb_size, tag=tag,
                 bus=bus, devfn=devfn, segment=segment, sweep_ram=sweep_ram, log=log, scalable_mode=scalable_mode, warn=warn,
                 channel_inventory=channel_inventory, gpu_scope=gpu_scope)
    w, clients, owners, oc, manifest, vres, sp = (an.walker, an.clients, an.owners, an.owner_counts, an.manifest,
                                                   an.vtd, an.spaces)
    manifest_skipped = an.manifest_skipped
    pids = list(uva_pids)
    if uva_auto:
        pids += [p for p in uva_candidates(sp.spaces) if p not in pids]
        log(f"UVA: live structurally associated processes, most SYS pages first: {pids or 'none'}")
    host, uva_anomalies = uva_route(uva, pids, sp.spaces, log, warn or log)
    producer = {**producer, "seconds": round(time.time() - t0, 1)}
    doc = assemble(capture=capture, producer=producer, clients=clients, tables=tables, owners_counts=oc,
                   spaces=sp.spaces, owners=owners, candidates=sp.candidates, rejected=sp.rejected,
                   rejected_missing=sp.rejected_missing, filtered=sp.filtered,
                   search_anomalies=list(sp.anomalies) + vres.anomalies() + uva_anomalies, vtd=vres,
                   manifest=manifest, host=host, spaces_legacy=sp.spaces, manifest_skipped=manifest_skipped,
                   rm_walk=rm_walk_counters(w.stats), views=an.views, process_attribution=an.process_attribution)
    if gpu_scope is not None:
        doc["attribution"]["gpu_partition"] = dict(w.gpu_partition)
        doc["capture"]["gpu"].update(pci=gpu_scope["pci"], objgpu=hx(gpu_scope["objgpu"]))
    meta = {"tag": tag, "ranges_max": 1000000}
    from .rm.legacy_v17 import V17Names
    from .rm.render import to_csv as rm_csv
    legacy = {
        "rm.json": json.dumps(rm_to_json(clients, w.stats, w.nvoc, meta), indent=1) + "\n",
        "walk.csv": rm_csv(clients, V17Names(), 1000000, volatility_trailer=True),
        "vaspaces.json": json.dumps(sp.spaces, indent=1),
        "three_way.txt": "\n".join(doc["checks"]["three_way"]["report"]) + "\n",
    }
    legacy["vtd.log"] = "".join(m + "\n" for m in vres.messages)
    legacy["vtd.csv"] = vtd_csv(vres)
    for pid, pdb, pages, _ in host:
        legacy[f"uva_{pid}.csv"] = uva_csv_legacy(pages)
    return doc, legacy


# ---------------------------------------------------------------------- from the record's artifacts
def vtd_from_legacy(csv_text: str, err_text: str, bus: int, devfn: int) -> VtdResult:
    """A legacy VT-d map CSV plus the context line it logged ('dmar0: context 0x...: TT=0 SLPTPTR=0x... AW=2 (...) DID=9');
    the line does not name the device, so bus/devfn are what the legacy script was run with."""
    from .iommu.vtd import DeviceContext, Unit
    res = VtdResult(walked=False)                # the legacy CSV names no missing table, loop or budget stop
    m = re.search(r"(\S+): context (0x[0-9a-f]+): TT=(\d+) SLPTPTR=(0x[0-9a-f]+) AW=(\d+) \(\d+ levels\) DID=(\d+)",
                  err_text)
    s = re.search(r"\(SMTS=(\d)\)", err_text)
    if m:
        u = Unit(name=m.group(1), reg_base=0, ecap=int(s.group(1)) << 43 if s else 0, root_va=0, root_pa=None)
        res.units.append(u)
        res.contexts.append(DeviceContext(unit=u, bus=bus, devfn=devfn, ctx_pa=int(m.group(2), 16), tt=int(m.group(3)),
                                          slpt=int(m.group(4), 16), aw=int(m.group(5)), did=int(m.group(6))))
    if csv_text.strip():
        for r, run in crosscheck.vtd_rows(csv_text):
            if not r.get("IOMMU") or not r.get("DID"):
                raise ValueError("legacy VT-d CSV requires IOMMU and DID on every run")
            res.runs.append((r["IOMMU"], int(r["DID"]), *run))
        # The historical log identifies only one context. Its map cannot
        # safely represent competing hardware targets for the same page.
        if IovaMap.from_runs((io, pa, n) for _, _, io, pa, n in res.runs).pages.conflict_pages:
            raise ValueError("VTD_MAPPING_CONFLICT: legacy VT-d CSV contains conflicting translations")
    res.route = route_of(res.contexts)
    return res


def uva_from_legacy(csv_text: str) -> list[UvaPage]:
    inv = {v: k for k, v in LEGACY_LABEL.items()}
    out = []
    for r in crosscheck.uva_rows(csv_text):
        phys = int(r["Phys"], 16) if r["Phys"] != "-" else None
        out.append(UvaPage(int(r["GpuVA"], 16), int(r["IOVA"], 16), phys, inv.get(r["Layer"], r["Layer"]),
                           r.get("IovaMapPhys", "")))
    return out


def build_from_legacy(*, walk_csv: str, vaspaces: list[dict], vtd_csv_text: str, vtd_err: str,
                      uva: list[tuple[int, str]], capture: dict, producer: dict, tables: RmTables,
                      fb_size: int, bus: int, devfn: int) -> dict:
    """uva: [(pid, legacy UVA translation CSV text)]; the space is the one the pid owns.

    Refuse a supplied PID without one unique VA-space root before returning a map.
    """
    from .rm.legacy_v17 import parse_csv
    clients = parse_csv(walk_csv)
    owners, oc = Owners.from_entries(fb_owner_entries(clients, tables), fb_size)
    # Old reports count SYS mappings. Never label those units as 0.15.0 pages.
    # A record import cannot revalidate channel provenance or join a saved link
    # to this capture. Historical explicit UVA artifacts still use the old label.
    vaspaces = [upgrade_space_counts({k: v for k, v in s.items() if k != "process_association"}) for s in vaspaces]
    corrected = []
    for s in vaspaces:
        attribution = va_space_json(s, owners)
        corrected.append({**s, "likely_owner": attribution["owner"],
                          "vid_owners_MiB": {k: round(n / 2**20, 2)
                                             for k, n in attribution["owners_bytes"].items()}})
    vaspaces = corrected
    views = fb_views(clients, tables)
    if views:                               # a space that maps a view exactly takes its label, as report_space gives
        vin = view_spaces_input(views)
        vaspaces = [_with_view(s, vin) for s in vaspaces]
    manifest, manifest_skipped = manifest_entries(clients, tables)
    vres = vtd_from_legacy(vtd_csv_text, vtd_err, bus, devfn)
    host = []
    for pid, text in uva:
        pdb = runner_pdb(vaspaces, pid)
        if pdb is None:
            raise ValueError(f"legacy UVA CSV for pid {pid} has no unique VA-space root")
        host.append((pid, pdb, uva_from_legacy(text), None))
    process = associations({"channels": [], "cut": False, "reason": "legacy_import_unverified"},
                           {"va_spaces": [va_space_json(s, owners) for s in vaspaces]})
    for s, association in zip(vaspaces, process["spaces"]):
        s["process_association"] = association
    return assemble(capture=capture, producer=producer, clients=clients, tables=tables, owners_counts=oc,
                    spaces=vaspaces, owners=owners, candidates=None, rejected=None, vtd=vres, manifest=manifest,
                    host=host, spaces_legacy=vaspaces, manifest_skipped=manifest_skipped, views=views,
                    process_attribution=process["summary"])


def upgrade_space_counts(rep: dict) -> dict:
    """Convert pre-0.15.0 report units from the recorded mapping/translation data.

    This changes counts only; it does not revalidate historical translations.
    """
    if "sys_mappings" in rep:
        return rep
    mappings = [m for m in rep["maps"] if m["ap"] not in ("VID", "PEER")]
    pages = translated = complete = 0
    for m in mappings:
        n = max(1, m["size"] // 4096)
        ok = n if m.get("phys") is not None else sum(p is not None for p in m.get("phys_pages", []))
        pages += n
        translated += ok
        complete += ok == n
    return {**rep, "sys_pages": pages, "sys_pages_translated": translated,
            "sys_4k_pages": pages, "sys_4k_translated": translated,
            "sys_mappings": len(mappings), "sys_mappings_translated": complete}


# ---------------------------------------------------------------------- I/O
def dumps(doc: dict, gz: bool = True) -> bytes:
    """The bytes `write` puts in a file (.json.gz: gzip with mtime=0, so the same map gives the same bytes)."""
    data = (json.dumps(doc, indent=None, separators=(",", ":")) + "\n").encode()
    if gz:
        import gzip
        data = gzip.compress(data, compresslevel=6, mtime=0)
    return data


def write(doc: dict, path: str | Path) -> None:
    p = Path(path)
    p.write_bytes(dumps(doc, gz=p.suffix == ".gz"))


def read(path: str | Path) -> dict:
    p = Path(path)
    raw = p.read_bytes()
    if p.suffix == ".gz":
        import gzip
        raw = gzip.decompress(raw)
    from .acq import evidence_json
    return evidence_json(raw)
