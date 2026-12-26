"""Find GPU address spaces, walk their page tables and summarize mappings.

For each space, associate video memory with framebuffer owners and
translate system memory through the selected I/O address map.
"""
from __future__ import annotations

import bisect
import collections
import re
from dataclasses import dataclass, field

from ..anomalies import coded, page_size_conflict as page_size_conflict
from ..iommu.iovamap import IovaMap
from ..iommu.pageruns import PageRuns
from .fmt import Format, sys_phys_addr_bits
from .instblk import find_instance_blocks, group_by_pdb
from .walk import MAX_MAPPINGS, ApertureReader, Walker, WalkResult

AP_IN = ("VID", "SYS_COH", "SYS_NONCOH")
PAGE = 0x1000


# Only fragmented mappings require materialized page lists in the map schema. One mapping lists at most this many.
MAX_SYS_PAGE_DETAILS = 1 << 20
# All VA spaces share this budget for materialized SYS page lists. Contiguous translations need no list.
MAX_TOTAL_SYS_PAGE_DETAILS = 1 << 22
MAPPING_DETAIL_BUDGET = ("one fragmented SYS mapping needs more page details than a mapping may list: kept "
                         "without its host pages")
IMAGE_DETAIL_BUDGET = ("SYS page-detail budget for the image reached: fragmented SYS mappings kept without "
                       "their host pages")


class SysDetailBudget(ValueError):
    """A fragmented SYS mapping needs more page details than the budget it was given has left."""


def translate_sys(iova_addr: int, size: int, iova: IovaMap | None, *,
                  detail_budget: int = MAX_SYS_PAGE_DETAILS) -> tuple[int | None, list | None, str | None]:
    """A SYS mapping's host pages, one 4 KiB page at a time: a mapping larger than a page is contiguous in IOVA, not
    necessarily in host memory (the layer path, vaspace.py, already reads it page by page).
    Returns (phys, None, None) when every page translates and the host pages are one contiguous run; (None, [phys or
    None per 4 KiB page], note) when they are not, or some page does not translate; (None, None, None) when nothing
    translates a 4 KiB mapping (or the first page of a larger one with none after it): untranslated, as before."""
    n = max(1, size // PAGE)
    if iova is None or not iova.pages:
        return None, None, None
    if isinstance(iova.pages, PageRuns):
        # PageRuns has already coalesced adjacent translations with the same delta.
        # A single leaf can cover hundreds of GiB, even with no physical backing.
        runs = iova.pages.runs
        i = bisect.bisect_right(runs, (iova_addr, 1 << 64)) - 1
        end = iova_addr + size
        if i >= 0:
            start, phys, length = runs[i]
            if end <= start + length:
                return phys + iova_addr - start, None, None
        if (i < 0 or iova_addr >= start + length) and (i + 1 == len(runs) or runs[i + 1][0] >= end):
            return None, None, None
    if n > detail_budget:
        raise SysDetailBudget(f"fragmented SYS translation requires {n} page details, exceeding the remaining "
                              f"budget of {detail_budget}")
    pages = [iova.translate(iova_addr + i * PAGE) for i in range(n)]
    ok = sum(p is not None for p in pages)
    if ok == n and all(p == pages[0] + i * PAGE for i, p in enumerate(pages)):
        return pages[0], None, None
    if n == 1 or ok == 0:
        return None, None, None
    if ok == n:
        return None, pages, "host pages not contiguous"
    return None, pages, f"{n - ok} of {n} pages untranslated"


def _num(v) -> int:
    """A pid or handle as a number (int, decimal or 0x-hex string); anything else sorts last."""
    if isinstance(v, int):
        return v
    try:
        return int(str(v), 0)
    except ValueError:
        return 1 << 64


class Owners:
    """FBMEM physical ranges -> (start, end, Process, PID, hResource, Kind, Allocation, References), the owners of VID
    pages. Allocation is the identity of the memory behind a range (its root MEMORY_DESCRIPTOR, as hex), or None where
    it is not known (an owners TSV, a map imported from legacy outputs); References is how many Memory objects hold
    that allocation.

    Build from an owners TSV (`from_tsv`, one range per row) or an RM walk (`from_entries`)."""

    def __init__(self, ranges: list[tuple], fb_size: int):
        # Exclude legacy ranges spanning at least half the framebuffer when the allocation
        # is unknown. A known allocation can legitimately exceed that size.
        legacy_big = [r for r in ranges if not (len(r) > 6 and r[6]) and r[1] - r[0] >= fb_size // 2]
        self.dropped_half_fb = len(legacy_big)
        self.dropped_half_fb_bytes = sum(r[1] - r[0] for r in legacy_big)
        drop = set(map(id, legacy_big))
        self.rng = sorted(r for r in ranges if id(r) not in drop)
        self.starts = [r[0] for r in self.rng]
        self.max_end = []                     # max end of rng[0..j]: how far back a lookup has to look
        for r in self.rng:
            self.max_end.append(max(r[1], self.max_end[-1] if self.max_end else 0))

    def overlap_bytes(self) -> int:
        """Unique raw FBMEM descriptor-claim address bytes shared by distinct identities.

        Kept ranges are not clipped to framebuffer bounds: malformed claims can
        extend outside FB. This is not the bounded fbmap owner_overlap_bytes
        accounting. Counting already-kept claims needs no framebuffer bound;
        the constructor's legacy half-FB filter is a separate selection rule.
        Repeated/overlapping runs of the same root are one claimant. Legacy
        inputs have only a resource label identity; precedence itself is unchanged.
        """
        events = collections.defaultdict(list)
        for row in self.rng:
            identity = ("root", row[6]) if len(row) > 6 and row[6] else ("legacy", *row[2:6])
            if row[0] < row[1]:
                events[row[0]].append((identity, 1))
                events[row[1]].append((identity, -1))
        active, total, previous = collections.Counter(), 0, None
        for address in sorted(events):
            if previous is not None and len(active) > 1:
                total += address - previous
            for identity, delta in events[address]:
                active[identity] += delta
                if active[identity] == 0:
                    del active[identity]
            previous = address
        return total

    @classmethod
    def from_tsv(cls, path: str, fb_size: int) -> "Owners":
        rows = [l.rstrip("\n").split("\t") for l in open(path, encoding="utf-8", errors="replace") if "\t" in l]
        hdr = rows[0]
        col = {n: i for i, n in enumerate(hdr)}
        rng = []
        for f in rows[1:]:
            if len(f) < len(hdr) or f[col["AddrSpace"]] != "FBMEM":
                continue
            if "more" in f[col["PhysRanges"]]:       # a cut list ("+N more") is not an owner's ranges
                raise ValueError(f"owners TSV: PhysRanges of {f[col['hResource']] if 'hResource' in col else '?'} "
                                 f"is truncated ({f[col['PhysRanges']].split(',')[-1].strip()}); "
                                 "rerun linux.nvidia.resources.Resources with a larger --ranges-max")
            for a, b in re.findall(r"0x([0-9a-f]+)-0x([0-9a-f]+)", f[col["PhysRanges"]]):
                rng.append((int(a, 16), int(b, 16), f[col["Process"]], f[col["PID"]], f[col["hResource"]],
                            f[col["Kind"]], None, 1))
        return cls(rng, fb_size)

    @classmethod
    def from_entries(cls, entries: list[dict], fb_size: int) -> tuple["Owners", dict]:
        """entries: FBMEM Memory objects {process, pid, h_resource, kind, runs: [(start, end)], ranges_key,
        allocation, memdesc, owner}. The ranges_key groups identical ranges. The allocation identifies
        the root memdesc, and owner records Memory.isMemDescOwner (None when unreadable).

        The references to one allocation (same root memdesc) fold into one owner: the row RM marks as the memdesc's
        owner (mem.c: memConstructCommon sets isMemDescOwner, memCopyConstruct clears it on the dup; ownership passes
        along the dup ring when the owner is destroyed). With no RM owner among the references, only references
        whose owner flag was not read can be chosen by the legacy preference (a non-0xcaf... handle first), then
        the lowest (process, pid, handle). Explicit non-owners are never promoted; an allocation with only such
        references stays unattributed and increments owner_unresolved. With more than one marked owner, choose the
        one on the root memdesc itself, then the same order. Rows without an allocation (legacy
        input) keep the legacy rule unchanged: a 0xcaf... handle is dropped when a non-0xcaf handle references the
        identical ranges, every other row owns its ranges.

        Returns the owners and counts: kept (owner ranges' rows: allocations, plus legacy rows), dropped (references
        folded or dropped), owner_from_rm / owner_by_rule / owner_ambiguous (how each allocation's owner was chosen),
        owner_unresolved (allocations whose surviving references are all explicitly non-owners),
        and {kept, dropped} for the legacy rule alone."""
        caf = lambda e: e["h_resource"].lower().startswith("0xcaf")        # noqa: E731
        noncaf = {e["ranges_key"] for e in entries if not caf(e)}
        legacy_drop = [e for e in entries if caf(e) and e["ranges_key"] in noncaf]
        counts = {"kept": 0, "dropped": 0, "owner_from_rm": 0, "owner_by_rule": 0, "owner_ambiguous": 0,
                  "owner_unresolved": 0,
                  "walk2gmmu": {"kept": len(entries) - len(legacy_drop), "dropped": len(legacy_drop)}}
        rng: list[tuple] = []
        groups: dict = collections.defaultdict(list)
        for e in entries:
            if e.get("allocation"):
                groups[e["allocation"]].append(e)
            elif not (caf(e) and e["ranges_key"] in noncaf):
                counts["kept"] += 1
                rng += [(s, t, e["process"], str(e["pid"]), e["h_resource"], e["kind"], None, 1) for s, t in e["runs"]]
            else:
                counts["dropped"] += 1
        order = lambda e: (caf(e), e["process"], _num(e["pid"]), _num(e["h_resource"]))   # noqa: E731
        # pid and handle compare as numbers ("1000" sorted before "888" as text): the rule is the lowest pid
        for alloc, refs in groups.items():
            rm = [e for e in refs if e.get("owner") is True]
            if len(rm) == 1:
                own = rm[0]
                counts["owner_from_rm"] += 1
            elif rm:
                own = min(rm, key=lambda e: (e.get("memdesc") != alloc, *order(e)))
                counts["owner_ambiguous"] += 1
            else:
                unknown = [e for e in refs if e.get("owner") is None]
                if not unknown:
                    counts["owner_unresolved"] += 1
                    counts["dropped"] += len(refs)
                    continue
                own = min(unknown, key=order)
                counts["owner_by_rule"] += 1
            counts["kept"] += 1
            counts["dropped"] += len(refs) - 1
            # Reference identity and observed placement are separate: sibling
            # descriptors can each expose a different part of the same root.
            runs = _merged(run for e in refs for run in e["runs"])
            rng += [(s, t, own["process"], str(own["pid"]), own["h_resource"], own["kind"], alloc, len(refs))
                    for s, t in runs]
        return cls(rng, fb_size), counts

    def owner_of(self, pa: int):
        """Last sorted range holding `pa`; prefix maximum ends bound the complete lookup."""
        i = bisect.bisect_right(self.starts, pa) - 1
        while i >= 0 and self.max_end[i] > pa:
            if pa < self.rng[i][1]:
                return self.rng[i]
            i -= 1
        return None

    def intersections(self, pa: int, size: int):
        """Partition a physical interval into owner ranges and uncovered gaps.

        Overlaps use the same last-sorted-range precedence as owner_of; every byte
        is credited once. Allocation overlap diagnostics remain separate.
        """
        end = pa + size
        bounds = {pa, end}
        i = bisect.bisect_left(self.starts, end) - 1
        while i >= 0 and self.max_end[i] > pa:
            a, b = self.rng[i][:2]
            if b > pa:
                bounds.update((max(pa, a), min(end, b)))
            i -= 1
        points = sorted(bounds)
        prev = None
        for a, b in zip(points, points[1:]):
            owner = self.owner_of(a)
            if prev is not None and owner == prev[2]:
                prev = (prev[0], b, owner)
            else:
                if prev is not None:
                    yield prev
                prev = (a, b, owner)
        if prev is not None:
            yield prev


def build_iova(manifests: list[str], vtd_csv: str | None) -> IovaMap | None:
    if not manifests and not vtd_csv:
        return None
    m = IovaMap.from_manifest(manifests) if manifests else IovaMap()
    if manifests:
        print(f"IOVA map: {len(m):,} pages from {m.stats['rm_objects']} SYSMEM objects")
    if vtd_csv:
        v = IovaMap.from_vtd_csv(vtd_csv)
        m = m.merge(v)
        s = m.stats
        print(f"VT-d map: {s['vtd_pages']:,} pages; RM-map pages also in VT-d: {s['both']:,}, agree {s['agree']:,}, "
              f"disagree {s['disagree']:,}; RM-map pages absent from VT-d: {s['rm_only']:,}")
    return m


def _merged(runs) -> list[list[int]]:
    out: list[list[int]] = []
    for a, b in sorted(runs):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return out


def covers_exactly(vid, runs) -> bool:
    """Whether the VID ranges `vid` [(start, end)] cover `runs` [(start, end)] exactly, each byte once (the ranges'
    union is the runs' and their sizes add up to it). False when either is empty."""
    if not vid or not runs:
        return False
    union = _merged(vid)
    return union == _merged(runs) and sum(b - a for a, b in vid) == sum(b - a for a, b in union)


def view_of(mappings, views: list[dict] | None) -> dict | None:
    """Return the framebuffer view whose ranges the VID mappings cover exactly once.

    The result is None when no view matches. If multiple clients describe
    the same ranges, the mappings alone cannot distinguish them. Select
    the first match by client and handle, retain alternatives under `also`,
    and use a shared label only when all matches agree.
    """
    if not views:
        return None
    vid = [(m.pa, m.pa + m.size) for m in mappings if m.ap == "VID"]
    fits = [v for v in views if covers_exactly(vid, v["runs"])]
    if len(fits) <= 1:
        return fits[0] if fits else None
    fits.sort(key=lambda v: (int(v["view"]["h_client"], 16), int(v["view"]["h_resource"], 16)))
    labels = sorted({v["label"] for v in fits})
    return {"label": labels[0] if len(labels) == 1 else "several FB views",
            "view": {**fits[0]["view"], "also": [dict(v["view"]) for v in fits[1:]]}, "runs": fits[0]["runs"]}


def _big64k(chans) -> bool | None:
    choices = {c.big64k for c in chans}
    return choices.pop() if len(choices) == 1 else None


def report_space(fmt: Format, pdb_ap: str, pdb: int, chans, res, owners: Owners | None, iova: IovaMap | None,
                 identity_sys: bool = False, views: list[dict] | None = None, *, image_details: int | None = None):
    """`image_details`: the page details the image's budget still allows this space (None: a whole image's
    budget, for a space reported alone). A fragmented SYS mapping that needs more than that, or more than one
    mapping may list, is kept without its page list, counted untranslated, and the space is marked incomplete
    with VAS_SYS_DETAIL_BUDGET. The budget never ends the walk: one candidate's mappings must not cost the image
    its other spaces."""
    big64k = _big64k(chans)
    if big64k is None:
        # Retain the competing instance blocks and root identity. No page-table
        # interpretation, including a caller's precomputed walk, is authoritative.
        res = WalkResult()
        res.anomalies[coded("VAS_BIG_PAGE_DISAGREE", "instance blocks disagree on the big-page size")] = len(chans)
    own = collections.Counter()
    detail_budget = MAX_TOTAL_SYS_PAGE_DETAILS if image_details is None else image_details
    kinds = collections.Counter()
    vid_pages = sys_pages = peer_pages = 0
    vid_bytes = sys_bytes = 0
    sys_xlat = sys_4k = sys_4k_xlat = sys_noncontig = sys_partial = 0
    withheld = collections.Counter()        # mappings kept without their page list, by the budget that did it
    maps = []
    for m in sorted(res.mappings, key=lambda m: (m.va, m.size)):
        kinds[m.kind] += 1
        phys = pages = note = None
        if m.ap == "VID":
            vid_pages += 1
            vid_bytes += m.size
            parts = owners.intersections(m.pa, m.size) if owners else [(m.pa, m.pa + m.size, None)]
            for a, b, o in parts:
                own[f"{o[2]}/{o[3]}" if o else "UNATTRIBUTED"] += b - a
        elif m.ap == "PEER":
            peer_pages += 1
        else:
            sys_pages += 1                  # explicit mapping count, kept separately from 4 KiB pages
            sys_bytes += m.size
            n = max(1, m.size // PAGE)
            try:
                phys, pages, note = (m.pa, None, None) if identity_sys else translate_sys(
                    m.pa, m.size, iova, detail_budget=min(detail_budget, MAX_SYS_PAGE_DETAILS))
            except SysDetailBudget:
                phys = pages = note = None
                withheld[MAPPING_DETAIL_BUDGET if n > MAX_SYS_PAGE_DETAILS else IMAGE_DETAIL_BUDGET] += 1
            if pages is not None:
                detail_budget -= len(pages)
            ok = n if phys is not None else sum(p is not None for p in pages or ())
            sys_4k += n
            sys_4k_xlat += ok
            if ok == n:
                sys_xlat += 1               # every page translated, not only the first
                sys_noncontig += phys is None
            elif ok:
                sys_partial += 1
        d = dict(va=f"{m.va:#x}", size=m.size, ap=m.ap, pa=f"{m.pa:#x}", kind=f"{m.kind:#x}",
                 vol=m.flag("volatile"), ro=m.flag("read_only"), comptag=m.flag("comptag"))   # None: no such field
        if phys is not None:
            d["phys"] = f"{phys:#x}"
        elif pages is not None:
            d["phys_pages"] = [None if p is None else f"{p:#x}" for p in pages]
            d["phys_note"] = note
        maps.append(d)
    levels = dict(res.levels)
    if "PTE2M" in res.ptes:                 # Preserve the 2 MiB PTE counter in the level summary.
        levels["PTE2M"] = res.ptes["PTE2M"]
    guess = next((k for k in own.most_common() if k[0] != "UNATTRIBUTED"), None)
    view = view_of(res.mappings, views)
    vas = [m.va for m in res.mappings]
    anomalies = dict(res.anomalies)
    for detail, count in withheld.items():
        anomalies[coded("VAS_SYS_DETAIL_BUDGET", detail)] = count
    rep = dict(
        pdb=f"{pdb:#x}", pdb_aperture=pdb_ap, big64k=big64k,
        inst_blocks=[f"{c.pa:#x}" + ("" if c.where == "VID" else "@SYS") for c in chans],
        # a space that maps an FB view exactly is its creator's: the owners of the bytes it maps are other clients'
        likely_owner=view["label"] if view else guess[0] if guess else "RM-internal / unknown",
        adr_limit=None if big64k is None or chans[0].limit is None else f"{chans[0].limit:#x}",
        levels=levels, missing=dict(res.missing),
        vid_pages=vid_pages, vid_MiB=round(vid_bytes / 2**20, 2), sys_pages=sys_4k,
        sys_MiB=round(sys_bytes / 2**20, 2), sys_pages_translated=sys_4k_xlat,
        sys_mappings=sys_pages, sys_mappings_translated=sys_xlat,
        sys_4k_pages=sys_4k, sys_4k_translated=sys_4k_xlat, sys_noncontiguous=sys_noncontig,
        sys_partially_translated=sys_partial,
        kinds={hex(k): v for k, v in kinds.items()},
        vid_owners_MiB={k: round(v / 2**20, 2) for k, v in own.most_common()},
        va_lo=f"{min(vas):#x}" if vas else None, va_hi=f"{max(vas):#x}" if vas else None,
        maps=maps,
        # Per-space page counts and completeness
        ptes=dict(res.ptes), peer_pages=peer_pages, anomalies=anomalies,
        complete=big64k is not None and not res.truncated and not withheld,
        # each table `missing` counts, with the VA extent it would have covered; not a map key: the map keeps
        # the counts (`missing`, `missing_total`), the plugins' logs and nvidia_vaspaces.json carry the extents
        missing_tables=[m.as_json() for m in res.missing_tables],
        aliased_tables=sum(res.aliased_tables.values()), sys_translation="identity" if identity_sys else "iova",
        format=dict(chip=fmt.name, version=fmt.version, tag=fmt.tag, levels=fmt.impls.get("kgmmuFmtInitLevels")),
    )
    if view:
        rep["view"] = dict(view["view"])
    return rep




def rejection_reason(missing, levels, root: str, have_ram: bool) -> str:
    """Why a candidate gave no VA space. A VID read fails only where the acquisition does not hold the bytes, so a
    missing VID table is "not acquired", never "no valid chain" (a partial dump stops at its bound).
    A table in sysmem says which way it failed: its IOVA has no translation ("untranslated"), or the translated page
    could not be read (no --ram, or unreadable). The root PDB is told apart the same way (a SYS PDB is
    not just "PDB unreadable" whatever happened)."""
    if root not in levels:
        if missing.get(root):
            return "PDB not acquired"
        if missing.get(root + "@SYS-untranslated"):
            return "PDB in sysmem, untranslated"
        if missing.get(root + "@SYS"):
            return "PDB in sysmem, no --ram" if not have_ram else "PDB in sysmem unreadable"
        if missing.get(root + "@PEER"):
            return "PDB in peer memory"
        return "PDB unreadable"
    if any("@" not in k for k in missing):
        return "directory in VID not acquired"
    if any(k.endswith("@SYS") for k in missing):
        return "directories in sysmem, no --ram" if not have_ram else "directories in sysmem unreadable"
    if any(k.endswith("@SYS-untranslated") for k in missing):
        return "directories in sysmem, untranslated"
    return "no valid chain"


@dataclass
class SpacesResult:
    spaces: list[dict] = field(default_factory=list)
    rejected: collections.Counter = field(default_factory=collections.Counter)
    rejected_missing: collections.Counter = field(default_factory=collections.Counter)   # tables the rejected
    # Sum unreadable tables by level across all rejected candidates.
    candidates: int = 0
    sys_pdb_candidates: int = 0
    tables: dict = field(default_factory=dict)          # (pdb aperture, numeric pdb) -> VID (address, bytes, level)
    filtered: collections.Counter = field(default_factory=collections.Counter)   # pages that passed every
    # instance-block test but the format flag or the VA bound (find_instance_blocks): not candidates
    anomalies: list = field(default_factory=list)       # anomalies of the search as a whole (no candidate; budget)
    sys_translation: str = "iova"                       # "iova" (IOMMU map) | "identity" (pass-through / no IOMMU)


MAX_TOTAL_MAPPINGS = 1 << 25        # Shared mapping budget for all address spaces in one image.
# The driver profile supplies the chip's address width for SYS-aperture PDBs.


def _candidate_anomalies(mappings, fb_size: int) -> dict:
    """Contradictions, not a current-lifetime verdict. Keep every raw mapping for inspection."""
    out = {}
    end = -1
    overlaps = outside = 0
    for m in sorted(mappings, key=lambda m: (m.va, m.size)):
        overlaps += m.va < end
        end = max(end, m.va + m.size)
        outside += m.ap == "VID" and (m.pa < 0 or m.pa + m.size > fb_size)
    if overlaps:
        out[coded("VAS_VA_OVERLAP", "retained candidate has overlapping VA mappings; ambiguous addresses "
                  "are refused, not resolved by selecting a mapping")] = overlaps
    if outside:
        out[coded("VAS_VID_OUTSIDE_FB", f"retained candidate has VID mappings outside framebuffer "
                  f"[0, {fb_size:#x}); its mappings are not validated as an active address space")] = outside
    return out


def walk_spaces(fb, ram, iova: IovaMap | None, owners: Owners | None, *, chip: str, fb_size: int, tag: str,
                sweep_ram: bool = False, keep_empty: bool = False, progress=None, identity_sys: bool = False,
                max_total_mappings: int = MAX_TOTAL_MAPPINGS, views: list[dict] | None = None,
                max_total_sys_details: int = MAX_TOTAL_SYS_PAGE_DETAILS) -> SpacesResult:
    """Every VA space reachable from an instance block in the FB image (and, with sweep_ram, the RAM image).
    identity_sys: SYS addresses in the page tables are host physical (the IOMMU passes the GPU through, or there is
    none), so SYS directories and pages are read and translated as themselves instead of through `iova`.
    views: the FB views (gpumap.view_spaces_input); a space that maps one exactly is labelled with it (view_of)."""
    fmt64 = Format.for_chip(chip, 16, tag)
    fmt128 = Format.for_chip(chip, 17, tag)
    reader = ApertureReader(fb, ram, iova.translate if iova else None, identity_sys)
    out = SpacesResult(sys_translation="identity" if identity_sys else "iova")
    va_bits = fmt64.levels[0].va_hi + 1
    sys_bits = sys_phys_addr_bits(chip, tag)
    inst = find_instance_blocks(fb, "VID", fb_size=fb_size, version=fmt64.version, tag=tag, va_bits=va_bits,
                                sys_limit_bits=sys_bits, filtered=out.filtered, chip=chip)
    if ram is not None and sweep_ram:
        inst += find_instance_blocks(ram, "SYS", fb_size=fb_size, version=fmt64.version, tag=tag, va_bits=va_bits,
                                     sys_limit_bits=sys_bits, filtered=out.filtered, chip=chip)
    out.candidates, out.sys_pdb_candidates = len(inst), sum(h.pdb_ap != "VID" for h in inst)
    if not inst:
        out.anomalies.append(coded("VAS_NO_INSTANCE_BLOCKS", "no instance-block candidate in the image"
                                   + (f" ({dict(out.filtered)} filtered)" if out.filtered else "")))
    total = 0
    details_left = max_total_sys_details

    def spend_details(rep):
        """Charge the page details a space lists to the image's budget; name the budget once when it withholds."""
        nonlocal details_left
        details_left -= sum(len(d.get("phys_pages") or ()) for d in rep["maps"])
        if (any(a.code == "VAS_SYS_DETAIL_BUDGET" and str(a) == IMAGE_DETAIL_BUDGET for a in rep["anomalies"])
                and not any(a.code == "VAS_SYS_DETAIL_BUDGET" for a in out.anomalies)):
            out.anomalies.append(coded("VAS_SYS_DETAIL_BUDGET", f"SYS page-detail budget for the image "
                                       f"({max_total_sys_details:,}) reached; later fragmented SYS mappings are "
                                       "kept without their host pages"))
    groups = group_by_pdb(inst)
    root_roles = collections.defaultdict(set)
    for (pdb_ap, pdb), chans in groups.items():
        big64k = _big64k(chans)
        if big64k is None:
            # The chip and table version are common to both formats. Do not walk either
            # interpretation or count a disputed table against other roots' budgets.
            rep = report_space(fmt64, pdb_ap, pdb, chans, None, owners, iova, identity_sys, views,
                               image_details=details_left)
            spend_details(rep)
            out.spaces.append(rep)
            out.tables[pdb_ap, pdb] = []
            if progress:
                progress(rep)
            continue
        fmt = fmt64 if big64k else fmt128
        left = max_total_mappings - total
        if left <= 0:
            out.rejected["mapping budget for the image exhausted"] += 1
            continue
        res = Walker(fmt, reader, max_mappings=min(MAX_MAPPINGS, left)).walk(pdb, pdb_ap)
        total += len(res.mappings)
        if total >= max_total_mappings and not any(a.code == "VAS_TOTAL_BUDGET" for a in out.anomalies):
            out.anomalies.append(coded("VAS_TOTAL_BUDGET", f"mapping budget for the image ({max_total_mappings:,}) "
                                       "reached; later candidates not walked"))
        root, second = fmt.level_name(0), fmt.level_name(1)
        if not res.mappings and second not in res.levels and not keep_empty:
            out.rejected[rejection_reason(res.missing, res.levels, root, ram is not None)] += 1
            out.rejected_missing.update(res.missing)
            continue
        rep = report_space(fmt, pdb_ap, pdb, chans, res, owners, iova, identity_sys, views,
                           image_details=details_left)
        spend_details(rep)
        rep["anomalies"].update(_candidate_anomalies(res.mappings, fb_size))
        # A smeared candidate must not disqualify every real root its garbage walk visits.
        # Only otherwise noncontradictory walks supply this cross-candidate witness.
        if not rep["anomalies"] and not res.truncated:
            for ap, addr, _size, level in res.tables:
                if (ap, addr) in groups and (ap, addr) != (pdb_ap, pdb) and level != root:
                    root_roles[ap, addr].add((pdb_ap, pdb, level))
        out.spaces.append(rep)
        out.tables[pdb_ap, pdb] = [(a, n, lvl) for ap, a, n, lvl in res.tables if ap == "VID"]
        if progress:
            progress(rep)
    for rep in out.spaces:
        roles = sorted(root_roles.get((rep["pdb_aperture"], int(rep["pdb"], 16)), ()))
        if roles:
            detail = "; ".join(f"{level} under {ap} PDB {pdb:#x}" for ap, pdb, level in roles)
            rep["anomalies"][coded("VAS_ROOT_TABLE_CONFLICT", "retained root candidate is also " + detail +
                                    "; its current root role is not established")] = len(roles)
    return out
