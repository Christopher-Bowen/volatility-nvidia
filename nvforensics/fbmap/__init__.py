"""nvforensics.fbmap — every framebuffer byte, accounted for.

The FB address space [0, fb_size) is cut into runs. Each run carries what every source says about it:

    owner       the client FB allocation holding it (RM walk; labelled with RM's owner of the allocation), with how
                many Memory objects hold it (refs)
    structure   GPU structures found in it: instance blocks, page-directory and page-table pages (GMMU walk)
    spaces      the VA spaces that map it (VID PTEs of every accepted space)
    pma         RM's own allocator state for its 64 KiB frame (rm.pma): free / unpinned / pinned + attributes,
                outside every PMA region, or unknown (PMA not found, or its state bitmaps unreadable)
    acquisition copied / copied-unverified / hole / zero-filled / absent (acq.Acquisition)
    content     whether the acquired bytes are zero, per 4 KiB page ("reads-zero" in place of "zero" where the
                acquisition is copied-unverified: its holes could not be scanned)

and one class, decided in this order:

    owned          a client allocation holds it
    rm-structure   no owner, but an instance block or page table sits in it
    rm-allocated   no owner and no structure, but the PMA has it allocated (RM's own allocations, or an owner the
                   walk did not reach)
    outside-pma    no owner or structure, and no PMA region covers it (FB RM manages outside the PMA); only said when
                   every region RM lists was read: a refused region's span is unknown state, and with a
                   refused region whose span is unknown nothing is called outside
    free           the PMA has it free
    unattributed   no owner or structure, and the PMA state is unknown (PMA not found or bitmaps unreadable)

The classes tile the FB: their sizes add up to fb_size, which `checks["coverage"]` verifies. Runs in free,
outside-pma and unattributed are split where the content changes between zero and nonzero pages, so free memory
that still holds data shows up as its own runs (residue). Every class reports partially covered page edges
separately. Nothing here interprets content.
"""
from __future__ import annotations

import collections
from dataclasses import asdict, dataclass

import numpy as np

from .. import anomalies

PAGE = 4096
UNKNOWN_STATE = -1
CLASSES = ("owned", "rm-structure", "rm-allocated", "outside-pma", "free", "unattributed")
SPLIT_BY_CONTENT = ("free", "outside-pma", "unattributed")
READABLE = ("copied", "copied-unverified")             # acq.READABLE


@dataclass
class Run:
    start: int
    end: int
    cls: str
    content: str            # zero | reads-zero | nonzero | mixed | partial | not acquired | not scanned | unreadable
    nonzero: int | None     # bytes in nonzero 4 KiB pages (None: not acquired or not scanned)
    acquisition: str
    pma: str                # state name | outside | unknown
    owner: str              # process/pid/hResource of the first holder, or ""
    owners: int             # distinct allocations holding it (root MEMORY_DESCRIPTOR)
    structure: str
    spaces: str             # PDBs of the VA spaces mapping it, space-separated
    refs: int = 0           # Memory objects referencing it (dup'd objects share one allocation: refs >= owners)

    @property
    def size(self) -> int:
        return self.end - self.start


@dataclass
class FbMap:
    fb_size: int
    runs: list
    totals: dict            # class -> content -> bytes
    checks: dict
    pma: dict
    acquisition: dict | None = None     # acq.summary(): bytes per status, unverified ranges, anomalies
    views: list | None = None           # gpumap.fb_views: FB described, not allocated (not owners); None: none

    gpu: dict | None = None             # selected per-GPU analysis scope (multi-GPU inputs)

    def to_json(self) -> dict:
        return {**({"gpu": self.gpu} if self.gpu else {}), "fb_size": f"{self.fb_size:#x}", "pma": self.pma, "totals": self.totals, "checks": self.checks,
                **({"acquisition": self.acquisition} if self.acquisition is not None else {}),
                **({"views": self.views} if self.views else {}),
                "runs": [{**asdict(r), "start": f"{r.start:#x}", "end": f"{r.end:#x}"} for r in self.runs]}


# ---------------------------------------------------------------------- content
def scan_nonzero(fb, acq, fb_size: int, chunk: int = 64 << 20) -> tuple[np.ndarray, np.ndarray]:
    """(nonzero, scanned): one bool per 4 KiB page of [0, fb_size). scanned is True for every page wholly inside
    copied FB (merged across adjacent extents, so a page straddling two copied files counts); nonzero is True where
    such a page holds a nonzero byte. A page the image could not deliver stays unscanned and is reported as
    unreadable, never as zero."""
    npages = -(-fb_size // PAGE)
    nonzero, scanned = np.zeros(npages, dtype=bool), np.zeros(npages, dtype=bool)
    for lo, hi in acq.copied():
        a, b = -(-lo // PAGE) * PAGE, min(hi, fb_size) // PAGE * PAGE
        for off in range(a, b, chunk):
            n = min(chunk, b - off)
            data = fb.read(off, n)
            if data is None:
                continue
            nonzero[off // PAGE:(off + n) // PAGE] = np.frombuffer(data, dtype=np.uint64).reshape(-1, PAGE // 8).any(1)
            scanned[off // PAGE:(off + n) // PAGE] = True
    return nonzero, scanned


# ---------------------------------------------------------------------- the map
def _merge_runs(ranges):
    out = []
    for a, b in sorted(ranges):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def build(*, fb_size: int, acq, owners, structures, mappings, pma=None, nonzero: np.ndarray | None = None,
          scanned: np.ndarray | None = None, views: list[dict] | None = None) -> FbMap:
    """owners: [(start, end, process, pid, hResource, kind[, allocation, references])] (gmmu.spaces.Owners.rng: one
    range per allocation run, labelled with its owner); structures: [(start, end,
    label)]; mappings: [(start, end, pdb)] for VID PTEs; pma: rm.pma.Pma or None; nonzero/scanned: scan_nonzero()
    or None (no content column). Without `scanned`, every copied page counts as scanned. views: gpumap.fb_views, the
    FB the walk found described but not allocated: not among `owners`, so they classify nothing; listed in the JSON
    (`views`) when there is one."""
    ev = collections.defaultdict(list)          # position -> [(+1/-1, kind, payload)]
    beyond = collections.Counter()              # bytes a source places outside [0, fb_size), by kind

    def add(a, b, kind, payload):
        # Lengths of the input interval below zero and above the framebuffer.
        beyond[kind] += max(0, min(b, 0) - a) + max(0, b - max(a, fb_size))
        a, b = max(0, a), min(fb_size, b)
        if a < b:
            ev[a].append((1, kind, payload))
            ev[b].append((-1, kind, payload))

    for e in acq.covering(0, fb_size):
        add(e.fb_start, e.fb_end, "acq", e.status)
    for i, o in enumerate(owners):
        alloc = o[6] if len(o) > 6 and o[6] else ("row", i)          # unknown identity: every row is its own
        nref = o[7] if len(o) > 7 else 1                            # Memory objects holding the allocation
        add(o[0], o[1], "own", (i, (f"{o[2]}/{o[3]}/{o[4]}", alloc, nref)))
    for i, (a, b, label) in enumerate(structures):
        add(a, b, "struct", (i, label))
    by_pdb = collections.defaultdict(list)
    for a, b, pdb in mappings:
        by_pdb[pdb].append((a, b))
    for pdb, rr in by_pdb.items():
        for a, b in _merge_runs(rr):
            add(a, b, "map", pdb)
    pma_known = pma is not None and pma.found
    outside_known = pma_known and getattr(pma, "coverage_known", True)
    if pma_known:
        for a, b, st in pma.runs():
            add(a, b, "pma", st)
        for a, b in pma.unknown_spans():
            add(a, b, "pma", UNKNOWN_STATE)
    points = sorted(set(ev) | {0, fb_size})
    act = {"acq": collections.Counter(), "own": {}, "struct": {}, "map": collections.Counter(),
           "pma": collections.Counter()}
    cells = []                                   # (start, end, key)
    for p, q in zip(points, points[1:]):
        for sign, kind, payload in sorted(ev.get(p, ()), key=lambda x: x[0]):
            if kind in ("own", "struct"):
                if sign > 0:
                    act[kind][payload[0]] = payload[1]
                else:
                    act[kind].pop(payload[0], None)
            else:
                act[kind][payload] += sign
                if act[kind][payload] <= 0:
                    del act[kind][payload]
        acq_st = next(iter(act["acq"]), "absent")
        refs = sum(n for _l, _a, n in act["own"].values())     # Memory objects holding this cell (an owner range
        n_own = len({a for _l, a, _n in act["own"].values()})   # carries its allocation's count); distinct allocations
        own = min(lbl for lbl, _a, _n in act["own"].values()) if refs else ""
        st = sorted(set(act["struct"].values()))
        sp = " ".join(sorted(act["map"]))
        if not pma_known:
            pma_st, pma_name = None, "unknown"
        elif act["pma"]:
            pma_st = next(iter(act["pma"]))
            pma_name = "unknown" if pma_st == UNKNOWN_STATE else pma.state_name(pma_st)
        else:
            pma_st, pma_name = None, "outside" if outside_known else "unknown"
        if n_own:
            cls = "owned"
        elif st:
            cls = "rm-structure"
        elif pma_name == "unknown":
            cls = "unattributed"
        elif pma_st is None:
            cls = "outside-pma"
        elif pma_st & pma.alloc_mask:                 # the tag's MAP_IDX_ALLOC_* (rm.pma)
            cls = "rm-allocated"
        else:
            cls = "free"
        key = (cls, acq_st, pma_name, own, n_own,
               st[0] + (f" (+{len(st) - 1})" if len(st) > 1 else "") if st else "", sp, refs)
        if cells and cells[-1][1] == p and cells[-1][2] == key:
            cells[-1][1] = q
        else:
            cells.append([p, q, key])
    if nonzero is not None and scanned is None:
        scanned = np.ones_like(nonzero)
    runs = []
    for a, b, key in cells:
        runs.extend(_with_content(a, b, key, nonzero, scanned))
    out = _finish(fb_size, runs, pma, nonzero is not None)
    out.checks["beyond_fb_bytes"] = {k: beyond[k] for k in ("own", "struct", "map", "pma", "acq") if beyond[k]}
    summary = getattr(acq, "summary", None)
    out.acquisition = summary() if callable(summary) else None
    out.views = list(views) if views else None
    return out


def _content(a: int, b: int, acq_st: str, nonzero, scanned) -> tuple[str, int | None]:
    if acq_st not in READABLE:
        return ("zero-filled" if acq_st == "zero-filled" else "not acquired"), None
    if nonzero is None:
        return "not scanned", None
    pa, pb = -(-a // PAGE), b // PAGE
    if a % PAGE or b % PAGE or pa >= pb:
        return "partial", None                    # sub-page bytes have no independent scan result
    if pb > len(scanned) or pb > len(nonzero) or not scanned[pa:pb].all():
        return "unreadable", None                 # the image did not deliver every page (the acquisition said copied)
    n = int(np.count_nonzero(nonzero[pa:pb]))
    zero = "reads-zero" if acq_st == "copied-unverified" else "zero"       # reads zero is not contains zero
    return (zero if n == 0 else "nonzero" if n == pb - pa else "mixed"), n * PAGE


def _with_content(a, b, key, nonzero, scanned):
    cls, acq_st = key[0], key[1]
    pieces = [(a, b)]
    if acq_st in READABLE and nonzero is not None:
        pa, pb = -(-a // PAGE), b // PAGE
        if pa < pb:
            # Keep partial edges separate even when the interior is summarized as a single run.
            bounds = {a, b, pa * PAGE, pb * PAGE}
            if cls in SPLIT_BY_CONTENT:
                limit = min(pb, len(nonzero), len(scanned))
                if pa < limit:
                    seg = nonzero[pa:limit].astype(np.int8) * 2 + scanned[pa:limit].astype(np.int8)
                    bounds.update((pa + 1 + i) * PAGE for i in np.flatnonzero(np.diff(seg)).tolist())
                    bounds.add(limit * PAGE)
            ordered = sorted(bounds)
            pieces = list(zip(ordered, ordered[1:]))
    out = []
    for s, e in pieces:
        content, nz = _content(s, e, acq_st, nonzero, scanned)
        out.append(Run(start=s, end=e, cls=cls, content=content, nonzero=nz, acquisition=acq_st, pma=key[2],
                       owner=key[3], owners=key[4], structure=key[5], spaces=key[6], refs=key[7]))
    return out


def _finish(fb_size: int, runs: list, pma, scanned: bool) -> FbMap:
    totals: dict = {c: collections.Counter() for c in CLASSES}
    by_acq: dict = {c: collections.Counter() for c in CLASSES}
    chk = collections.Counter()
    overlaps: list = []
    pos = 0
    gaps = 0
    for r in runs:
        if r.start != pos:
            gaps += 1
        pos = r.end
        totals[r.cls][r.content] += r.size
        by_acq[r.cls][r.acquisition] += r.size
        if r.owners > 1:
            chk["owner_overlap_bytes"] += r.size
            chk["owner_overlap_runs"] += 1
            if len(overlaps) < 20:
                overlaps.append([f"{r.start:#x}", f"{r.end:#x}", r.owners, r.refs, r.owner])
        if r.refs > r.owners:
            chk["shared_bytes"] += r.size
        free = r.pma.split("+")[0] == "free"
        if r.owners and free:
            chk["owned_but_pma_free_bytes"] += r.size
        if r.spaces and free:
            chk["mapped_but_pma_free_bytes"] += r.size
        if r.structure and free:
            chk["structure_in_pma_free_bytes"] += r.size
        if r.owners and r.pma == "outside":
            chk["owned_outside_pma_bytes"] += r.size
        if r.cls == "owned" and not r.spaces:
            chk["owned_unmapped_bytes"] += r.size
        if r.spaces and not r.owners and not r.structure:
            chk["mapped_unowned_bytes"] += r.size
    total = sum(sum(c.values()) for c in totals.values())
    checks = {
        "coverage": {"bytes": total, "fb_size": fb_size, "gaps": gaps, "complete": total == fb_size and pos == fb_size
                     and gaps == 0},
        "owner_overlap_bytes": chk["owner_overlap_bytes"],
        "owner_overlap_runs": overlaps,              # first 20: [start, end, allocations, references, owner]
        "owner_overlap_runs_total": chk["owner_overlap_runs"],     # every one (the list above is cut at 20)
        "shared_bytes": chk["shared_bytes"],         # held by several references to one allocation (dup'd objects)
        "owned_but_pma_free_bytes": chk["owned_but_pma_free_bytes"],
        "mapped_but_pma_free_bytes": chk["mapped_but_pma_free_bytes"],
        "structure_in_pma_free_bytes": chk["structure_in_pma_free_bytes"],
        "owned_outside_pma_bytes": chk["owned_outside_pma_bytes"],
        "owned_unmapped_bytes": chk["owned_unmapped_bytes"],
        "mapped_unowned_bytes": chk["mapped_unowned_bytes"],
        "content_scanned": scanned,
        "by_acquisition": {c: dict(v) for c, v in by_acq.items() if v},
    }
    pinfo = {"found": False}
    if pma is not None:
        pinfo = {"found": pma.found, "heap": f"{pma.heap:#x}" if pma.heap else None, "heap_class": pma.heap_class,
                 "heap_total": pma.heap_total, "heap_free": pma.heap_free, "granularity": pma.granularity,
                 "regions": [{"index": r.index, "base": f"{r.base:#x}", "limit": f"{r.limit:#x}", "frames": r.frames,
                              "protected": r.protected,
                              "free_frames": pma.region_free_frames(r), "state_known": r.state_known,
                              "unreadable_bitmaps": r.unreadable} for r in pma.regions],
                 "bitmap_free_frames": pma.free_frames() if pma.allocation_state_complete else None,
                 "known_region_free_frames": pma.free_frames() if pma.found else None,
                 "allocation_state_complete": pma.allocation_state_complete,
                 "stats_free_frames": pma.stats_free_frames,
                 "heap_candidates": pma.heap_candidates, "anomalies": anomalies.as_json(pma.anomalies),
                 "rejected_regions": [{"index": r["index"], "reason": r["reason"],
                                       "span": None if r["end"] is None else [f"{r['base']:#x}", f"{r['end']:#x}"]}
                                      for r in getattr(pma, "rejected", [])],
                 "coverage_known": getattr(pma, "coverage_known", True)}
        overlaps = pma.overlap_claims()
        if overlaps:
            pinfo["overlaps"] = overlaps
    return FbMap(fb_size=fb_size, runs=runs, totals={c: dict(v) for c, v in totals.items() if v}, checks=checks,
                 pma=pinfo)


# ---------------------------------------------------------------------- inputs from an analysis
def _space_label(s: dict) -> str:
    """Keep the existing VID label; qualify other apertures within the selected GPU's analysis."""
    return s["pdb"] if s["pdb_aperture"] == "VID" else f"{s['pdb']}@{s['pdb_aperture']}"


def structures_from(spaces_result, alloc_size: int) -> list[tuple[int, int, str]]:
    """Instance blocks (RAMIN, alloc_size bytes) and the VID page directories / tables of every accepted VA space,
    each with the exact extent the walker read (n_entries * entry_size). RM packs small tables: its page-table pool
    has a 256-byte class (pool_alloc.c, "size of a full big page table = 256 bytes"), so the rest of a table's
    page may hold other tables or free pool slots and is not claimed."""
    out = []
    for s in spaces_result.spaces:
        label = _space_label(s)
        for ib in s["inst_blocks"]:
            if not ib.endswith("@SYS"):
                a = int(ib, 16)
                out.append((a, a + alloc_size, f"instance block -> {label}"))
        for a, n, level in spaces_result.tables.get((s["pdb_aperture"], int(s["pdb"], 16)), ()):
            out.append((a, a + n, f"{level} of {label}"))
    return out


def vid_mappings(spaces_result) -> list[tuple[int, int, str]]:
    return [(int(m["pa"], 16), int(m["pa"], 16) + m["size"], _space_label(s))
            for s in spaces_result.spaces for m in s["maps"] if m["ap"] == "VID"]
