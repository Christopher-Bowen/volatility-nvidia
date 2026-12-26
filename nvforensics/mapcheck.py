"""Compare GPU memory maps with expected values from a YAML record.

For example, this fictional client has one 4 KiB allocation in each state.

    states: [sample]
    checks:
      - id: example_allocation
        measure: client_class
        args: {h_client: "0x1", class: VideoMemory}
        expect: {all: {count: 1, bytes: 4096, single_run: true}}

Cross-state measures accept a list of state names. Values must match exactly.
The default view includes every class in the map. To compare an older map,
the optional v17 view omits OsDescMemory and GpuUserSharedData from the
rm_map, three_way and sysmem_shared calculations.
"""
from __future__ import annotations

import collections
from typing import Any, Callable

from .anomalies import page_size_conflict
from .iommu import crosscheck
from .iommu.iovamap import IovaMap
from .rm.walk import NO_PTEARRAY as V17_SKIPPED
from .schema import _json_equal
from .untranslated import is_untranslated, vtd_pages, vtd_runs

MiB = 1 << 20
VIEWS = ("map", "v17")


def _h(v: str | int) -> int:
    return v if isinstance(v, int) else int(v, 16)


def _resources(doc: dict, h_client: str | None = None):
    for r in doc["resources"]:
        if h_client is None or _h(r["h_client"]) == _h(h_client):
            yield r


def _root_labels(doc):
    """Qualify colliding numeric PDBs. One label per (aperture, PDB), never last writer wins."""
    spaces = doc["va_spaces"]
    counts = collections.Counter(_h(s["pdb"]) for s in spaces)
    labelled = {}
    for s in spaces:
        pdb = _h(s["pdb"])
        label = hex(pdb)
        if counts[pdb] > 1:
            if not s.get("pdb_aperture"):
                raise ValueError(f"ambiguous PDB {label} without an aperture")
            label += "@" + s["pdb_aperture"]
        if label in labelled:
            raise ValueError(f"duplicate VA-space identity {label}")
        labelled[label] = s
    return labelled


def _require_walk(s):
    if page_size_conflict(s):
        raise ValueError(f"VAS_BIG_PAGE_DISAGREE: conflicting big-page sizes for PDB {s['pdb']}")


def _space(doc: dict, pdb: str, pdb_aperture: str | None = None) -> dict:
    """Select one root. The PDB aperture is independent of the mappings' target aperture."""
    matches = [s for s in doc["va_spaces"] if _h(s["pdb"]) == _h(pdb)
               and (pdb_aperture is None or s.get("pdb_aperture") == pdb_aperture)]
    if not matches:
        raise KeyError(f"no VA space {pdb}" + (f" in {pdb_aperture}" if pdb_aperture is not None else ""))
    if len(matches) != 1:
        raise ValueError(f"ambiguous PDB {pdb}, require one root identified by pdb and pdb_aperture")
    _require_walk(matches[0])
    return matches[0]


def _same_root(docs, states, pdb, pdb_aperture):
    spaces = [_space(docs[state], pdb, pdb_aperture) for state in states]
    if len({s.get("pdb_aperture") for s in spaces}) > 1:
        raise ValueError(f"PDB {pdb} changes aperture across states")
    return spaces


# ---------------------------------------------------------------------- single-state measures
def rm_records(doc):
    """Legacy row count, one per client plus one per resource ref."""
    return len(doc["clients"]) + len(doc["resources"])


def clients(doc):
    return len(doc["clients"])


def freed_refs(doc):
    return sum(r["src"] == "tree-freed" for r in doc["resources"])


def client(doc, h_client):
    c = next(c for c in doc["clients"] if _h(c["h_client"]) == _h(h_client))
    return {"pid": c["pid"], "process": c["process"], "thread": c["thread"]}


def client_memory(doc, h_client):
    """Memory objects of a client: count by class, bytes by aperture."""
    by_class, by_ap = collections.Counter(), collections.Counter()
    for r in _resources(doc, h_client):
        m = r["memory"]
        if m and crosscheck.placement_refusal(m) is None:
            by_class[r["class"]] += 1
            by_ap[m["aperture"]] += m["size"]
    return {"classes": dict(sorted(by_class.items())), "bytes": dict(sorted(by_ap.items()))}


def client_class(doc, h_client, **kw):
    cls = kw["class"]
    rows = [r for r in _resources(doc, h_client) if r["class"] == cls and r["memory"]
            and crosscheck.placement_refusal(r["memory"]) is None]
    return {"count": len(rows), "bytes": sum(r["memory"]["size"] for r in rows),
            "single_run": all(len(r["memory"]["runs"]) == 1 for r in rows)}


def allocation(doc, h_client, h_resource):
    for r in _resources(doc, h_client):
        if _h(r["h_resource"]) == _h(h_resource):
            m = r["memory"] or {}
            if crosscheck.placement_refusal(m) is not None:
                continue
            return {"class": r["class"], "aperture": m.get("aperture"), "size": m.get("size"),
                    "runs": [[a, n] for a, n in m.get("runs", [])]}
    return None


def _walked(rows):
    """Rows whose physical runs are known (pte_walk ok); a failed walk has no runs to compare, and two failed walks
    must not compare equal."""
    return [r for r in rows if r["memory"] and r["memory"].get("pte_walk") == "ok"
            and crosscheck.placement_refusal(r["memory"]) is None]


def mirror(doc, owner, mirror, **kw):
    """Does `mirror` (UVM's client) reference every FB range `owner` allocated, and what does it hold alone?
    Rows whose pteArray walk failed are counted in `unwalked` and compared with nothing."""
    cls = kw.get("class", "VideoMemory")
    key = lambda r: tuple(map(tuple, r["memory"]["runs"]))          # noqa: E731
    own_all = [r for r in _resources(doc, owner) if r["class"] == cls and r["memory"]]
    mir_all = [r for r in _resources(doc, mirror) if r["class"] == cls and r["memory"]]
    own = {key(r) for r in _walked(own_all)}
    mir = _walked(mir_all)
    unwalked = (len(own_all) - len(own_all and _walked(own_all))) + (len(mir_all) - len(mir))
    mkeys = {key(r) for r in mir}
    alone = [r for r in mir if key(r) not in own]
    starts = sorted(_h(r["memory"]["runs"][0][0]) for r in alone if r["memory"]["runs"])
    ends = sorted(_h(r["memory"]["runs"][-1][0]) + r["memory"]["runs"][-1][1] for r in alone if r["memory"]["runs"])
    out = {"all_owner_ranges_mirrored": own <= mkeys, "mirror_count": len(mir),
           "mirror_bytes": sum(r["memory"]["size"] for r in mir), "mirror_only_count": len(alone),
           "mirror_only_sizes": sorted({r["memory"]["size"] for r in alone}),
           "mirror_only_span": [hex(starts[0]), hex(ends[-1])] if starts else None}
    if unwalked:
        out["unwalked"] = unwalked
    return out


def _view(view: str) -> frozenset:
    """The classes a view leaves out: none for the map as built, v17's skipped classes for `v17`."""
    if view not in VIEWS:
        raise ValueError(f"view {view!r}: one of {VIEWS}")
    return V17_SKIPPED if view == "v17" else frozenset()


def sysmem_shared(doc, owner, mirror, view: str = "map"):
    """How many SYSMEM placements `owner` and `mirror` both reference (walked rows, compared by their runs)."""
    skip = _view(view)
    key = lambda r: tuple(map(tuple, r["memory"]["runs"]))          # noqa: E731
    a = {key(r) for r in _walked(_resources(doc, owner))
         if r["memory"]["aperture"] == "SYSMEM" and r["memory"]["runs"] and r.get("class") not in skip}
    b = {key(r) for r in _walked(_resources(doc, mirror))
         if r["memory"]["aperture"] == "SYSMEM" and r["memory"]["runs"] and r.get("class") not in skip}
    return len(a & b)


def fb_owners(doc):
    """The legacy script's owner rows kept / 0xcaf duplicates dropped. Maps that fold references into RM's owner
    carry the legacy counts beside their own (attribution.walk2gmmu); older maps had only the legacy ones."""
    a = doc["attribution"]
    w = a.get("walk2gmmu") or {"kept": a["fb_owners_kept"], "dropped": a["fb_owners_dropped"]}
    return {"kept": w["kept"], "dropped": w["dropped"]}


def rm_entries(doc, skip: frozenset = frozenset()) -> list[dict]:
    """RM's IOVA manifest rebuilt from the map's rows, as gpumap builds it from the walk (crosscheck.manifest_from_rm):
    SYSMEM rows with walked runs and IOVA runs of equal byte totals; rows of `skip` classes left out."""
    out = []
    for r in doc["resources"]:
        m = r["memory"]
        if (not m or m.get("aperture") != "SYSMEM" or m.get("pte_walk") != "ok" or not m.get("iova_runs")
                or crosscheck.placement_refusal(m) is not None or r.get("class") in skip):
            continue
        if sum(n for _a, n in m["runs"]) != sum(n for _a, n in m["iova_runs"]):
            continue
        out.append({"aspace": "SYSMEM", "runs": m["runs"], "iova_runs": m["iova_runs"]})
    return out


def rm_map(doc, view: str = "map"):
    """RM's IOVA map: objects (manifest entries) and distinct IOVA pages — as the map built it, or (`v17`) rebuilt
    from the rows without v17's skipped classes."""
    if view == "map":
        return {k: doc["iommu"]["rm_map"][k] for k in ("objects", "pages")}
    m = IovaMap.from_entries(rm_entries(doc, _view(view)))
    return {"objects": m.stats["rm_objects"], "pages": len(m)}


def va_spaces(doc):
    return {"count": len(doc["va_spaces"]), "missing_total": doc["checks"]["missing_total"],
            "pdbs": sorted(_root_labels(doc))}


def space(doc, pdb, pdb_aperture=None):
    s = _space(doc, pdb, pdb_aperture)
    return {"owner": s["owner"], "vid_MiB": round(s["vid"]["bytes"] / MiB, 2), "sys_pages": s["sys"]["pages"],
            "sys_translated": s["sys"]["translated"], "inst_blocks": len(s["inst_blocks"]),
            "missing": s["missing"]}


def space_owners(doc, pdb, pdb_aperture=None):
    s = _space(doc, pdb, pdb_aperture)
    return {k: round(v / MiB, 2) for k, v in sorted(s["owners_bytes"].items())}


def space_detail(doc, pdb, pdb_aperture=None):
    s = _space(doc, pdb, pdb_aperture)
    ib = s["inst_blocks"]
    # the legacy walker kept its 2 MiB PTE count among the level counters; the library does the same (and in `ptes`)
    return {"pte_2m": s["levels"].get("PTE2M", s["ptes"].get("PTE2M", 0)), "va_range": s["va_range"],
            "inst_blocks": [ib[0], ib[-1]] if ib else None, "sys_MiB": round(s["sys"]["bytes"] / MiB, 2)}


def va_run(doc, pdb, va, pdb_aperture=None):
    """From `va`, follow VID mappings while VA is contiguous and PA linear: (first PA, bytes)."""
    s = _space(doc, pdb, pdb_aperture)
    ms = sorted((_h(m["va"]), m["size"], _h(m["pa"])) for m in s["mappings"] if m["ap"] == "VID")
    start = _h(va)
    first = next((i for i, (v, _, _) in enumerate(ms) if v == start), None)
    if first is None:
        return None
    i = first
    v0, size, p0 = ms[i]
    total = size
    while i + 1 < len(ms) and ms[i + 1][0] == v0 + total and ms[i + 1][2] == p0 + total:
        i += 1
        total += ms[i][1]
    # The selected rows tile [v0, v0 + total). Any other intersecting row,
    # including a SYS or PEER claim or one starting before v0, disputes it.
    claims = sum(_h(m["va"]) < v0 + total and _h(m["va"]) + m["size"] > v0 for m in s["mappings"])
    if claims != i - first + 1:
        raise ValueError(f"ambiguous VA run at {va} in PDB {pdb}: overlapping mappings")
    return {"pa": hex(p0), "bytes": total}


def vtd(doc):
    v = doc["iommu"]["vtd"]
    if v is None:
        return None
    runs = v["runs"]
    span = [hex(min(_h(r[0]) for r in runs)), hex(max(_h(r[0]) + r[2] for r in runs))] if runs else None
    return {"unit": v["unit"], "did": v["did"], "levels": v["levels"], "slptptr": v["slptptr"], "pages": v["pages"],
            "runs": len(runs), "iova_span": span}


def three_way(doc, view: str = "map"):
    """RM map vs VT-d and CPU route vs VT-d (pages, agree, disagree, absent). `v17`: the RM side rebuilt from the
    rows without v17's skipped classes, compared with the VT-d runs the map holds."""
    t = doc["checks"]["three_way"]
    pick = lambda d: {k: d[k] for k in ("pages", "agree", "disagree", "absent", "unverified")
                      if k in d and (k != "unverified" or not _json_equal(d[k], 0))}   # noqa: E731
    if view == "map":
        out = {"rm": pick(t["rm"])}
    else:
        rm = crosscheck.rm_pages(rm_entries(doc, _view(view)))
        vt = vtd_pages(doc["iommu"].get("vtd") or {})
        out = {"rm": pick(crosscheck.compare("rm", rm, vt, [],
                      hardware_complete=(doc["iommu"].get("vtd") or {}).get("complete")))}
    if "uva" in t:
        out["uva"] = pick(t["uva"])
    return out


def host_routes(doc, pid):
    h = next((h for h in doc["host"] if h["pid"] == pid), None)
    return None if h is None else dict(sorted(h["routes"].items()))


def sys_coverage(doc):
    per = {}
    for label, s in _root_labels(doc).items():
        _require_walk(s)
        per[label] = [s["sys"]["translated"], s["sys"]["pages"]]
    tot = [sum(v[0] for v in per.values()), sum(v[1] for v in per.values())]
    return {"spaces": dict(sorted(per.items())), "total": tot}


def untranslated(doc, pdb, pdb_aperture=None):
    """SYS pages of a space with no physical page: count and VA span; and whether any of their IOVAs is in VT-d."""
    s = _space(doc, pdb, pdb_aperture)
    miss = [m for m in s["mappings"] if is_untranslated(m)]
    if not miss:
        return {"count": 0}
    import bisect
    runs = vtd_runs(doc)
    starts = [a for a, _ in runs]

    def in_vtd(iova: int) -> bool:
        i = bisect.bisect_right(starts, iova) - 1
        return i >= 0 and runs[i][0] <= iova < runs[i][1]

    lo = min(_h(m["va"]) for m in miss)
    hi = max(_h(m["va"]) + m["size"] for m in miss)
    return {"count": len(miss), "va_span": [hex(lo), hex(hi)], "iovas_in_vtd": sum(in_vtd(_h(m["pa"])) for m in miss)}


# ---------------------------------------------------------------------- cross-state measures (docs: {state: doc})
def _ref_key(r):
    return (r["h_client"], r["h_resource"], r["class_id"])


IDENTITY = ("memdesc", "memdesc_root", "dup_count", "memory_obj", "memdesc_owner", "dup_next", "dup_prev")


def _ref_val(r):
    """What a state-to-state delta compares for one ref: parent, source and the memory as the walk prints it. The
    memdesc identity fields are left out: DupCount, the owner flag and the dup ring are RM's bookkeeping, which other
    clients' dups and frees move (DupCount even wraps below zero on GpuUserSharedData; ownership passes along the ring
    when the owner is freed), preserving the walk's column values."""
    m = r["memory"]
    if m:
        m = {k: v for k, v in m.items() if k not in IDENTITY}
    return (r["parent"], r["src"], json_key(m))


def json_key(x):
    import json
    return json.dumps(x, sort_keys=True)


def delta(docs, a, b):
    """Refs added, removed and changed between two states, by (client, handle, class). Two refs with the same key in
    one state are both kept (a dict would keep only the last), so one of them changing, or a duplicate appearing or
    going, is a change of that key."""
    def refs(state):
        out: dict = collections.defaultdict(collections.Counter)
        for r in docs[state]["resources"]:
            out[_ref_key(r)][json_key(_ref_val(r))] += 1
        return out
    A, B = refs(a), refs(b)
    return {"added": sorted("/".join(k) for k in set(B) - set(A)),
            "removed": sorted("/".join(k) for k in set(A) - set(B)),
            "changed": sorted("/".join(k) for k in set(A) & set(B) if A[k] != B[k])}


def vtd_identical(docs, states):
    tables = [docs[s]["iommu"]["vtd"] for s in states]
    return len({json_key((v["runs"], v.get("conflicts", []))) for v in tables}) == 1


def mappings(docs, states, pdb, ap, relation, pdb_aperture=None):
    """relation 'equal': identical mapping multisets (va, size, ap, pa, phys / phys_pages); 'subset': each state's multiset
    contained in the next one's. Since 0.2.0 a SYS mapping larger than a page carries `phys_pages` instead of `phys`
    when its host pages are not one contiguous run: they are part of the identity compared (a measure
    reading `phys` alone would compare a moved page in `phys_pages` equal)."""
    if ap not in ("VID", "SYS"):
        raise ValueError(f"mappings: aperture {ap!r} is not 'VID' or 'SYS'")

    def sel(sp):
        want = (lambda m: m["ap"] == "VID") if ap == "VID" else (lambda m: m["ap"] in ("SYS_COH", "SYS_NONCOH"))
        return collections.Counter((m["va"], m["size"], m["ap"], m["pa"], m.get("phys"), json_key(m.get("phys_pages")))
                                   for m in sp["mappings"] if want(m))
    sets = [sel(s) for s in _same_root(docs, states, pdb, pdb_aperture)]
    if relation not in ("equal", "subset"):
        raise ValueError(f"mappings: relation {relation!r} is not 'equal' or 'subset'")
    if relation == "equal":
        return all(x == sets[0] for x in sets)
    return all(x <= y for x, y in zip(sets, sets[1:]))


SINGLE: dict[str, Callable] = {f.__name__: f for f in (
    rm_records, clients, freed_refs, client, client_memory, client_class, allocation, mirror, sysmem_shared,
    fb_owners, rm_map, va_spaces, space, space_owners, space_detail, va_run, vtd, three_way, host_routes,
    sys_coverage, untranslated)}
CROSS: dict[str, Callable] = {f.__name__: f for f in (delta, vtd_identical, mappings)}


def _norm(v: Any) -> Any:
    """Expected values are written by hand: hex strings compare case-insensitively, tuples as lists."""
    if isinstance(v, str) and v.lower().startswith("0x"):
        return v.lower()
    if isinstance(v, (list, tuple)):
        return [_norm(x) for x in v]
    if isinstance(v, dict):
        return {(k.lower() if isinstance(k, str) and k.lower().startswith("0x") else k): _norm(x)
                for k, x in v.items()}
    return v


def _measure(fn: Callable, *a, **kw) -> tuple[Any, str | None]:
    """A measure's value, or (None, the error) when it raises: one broken measure is that check's `error`, not the
    end of the run."""
    try:
        return fn(*a, **kw), None
    except Exception as e:                      # noqa: BLE001 - reported per check, never swallowed
        return None, f"{type(e).__name__}: {e}"


def evaluate(record: dict, docs: dict[str, dict]) -> list[dict]:
    """Every check per state (and across states). A measure that raises is that check's status `error` (it fails the
    run); a single-state check whose `expect` is not {state | "all": value} is refused (ValueError), not skipped."""
    out = []
    for chk in record["checks"]:
        m, args = chk["measure"], chk.get("args", {}) or {}
        exp = chk["expect"]
        if m not in CROSS and m not in SINGLE:
            raise ValueError(f"check {chk.get('id')}: unknown measure {m!r}")
        if m in SINGLE and not (isinstance(exp, dict) and (set(exp) & (set(record["states"]) | {"all"}))):
            raise ValueError(f"check {chk.get('id')}: expect must be {{state or 'all': value}}, got {exp!r}")
        if m in CROSS:
            missing = [s for s in chk.get("states", []) if s not in docs]
            if missing:
                out.append({"id": chk["id"], "state": "+".join(chk.get("states", [])), "status": "skipped",
                            "note": f"no map for {missing}"})
                continue
            kw = dict(args)
            if "states" in chk and m != "delta":
                kw["states"] = chk["states"]
            got, err = _measure(CROSS[m], docs, **kw)
            out.append({"id": chk["id"], "result": chk.get("result"), "state": "+".join(chk.get("states", [])),
                        "status": "error" if err else "pass" if _json_equal(_norm(got), _norm(exp)) else "FAIL", "expected": exp,
                        "observed": got, "note": err or chk.get("note", "")})
            continue
        for st in record["states"]:
            e = exp.get(st, exp.get("all")) if isinstance(exp, dict) and (st in exp or "all" in exp) else None
            if e is None and not (isinstance(exp, dict) and (st in exp or "all" in exp)):
                continue
            if st not in docs:
                out.append({"id": chk["id"], "result": chk.get("result"), "state": st, "status": "skipped",
                            "expected": e, "note": f"no map for {st}"})
                continue
            got, err = _measure(SINGLE[m], docs[st], **args)
            out.append({"id": chk["id"], "result": chk.get("result"), "state": st,
                        "status": "error" if err else "pass" if _json_equal(_norm(got), _norm(e)) else "FAIL", "expected": e,
                        "observed": got, "note": err or chk.get("note", "")})
    return out
