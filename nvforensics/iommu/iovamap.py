"""Map device I/O virtual addresses (IOVAs) to physical pages in host RAM.

With an active IOMMU, GPU system-memory page-table entries can contain
IOVAs. Two inputs supply the corresponding physical page addresses.

    from_manifest(...)   Pair RM IOVA runs with physical runs by byte offset
                         within each object, accounting for partial pages
                         (PteAdjust). stats["rm_objects_pairing_off"] counts
                         differences from the legacy sampling rule.
    from_vtd_csv(...)    Read IOVA, physical address and length from the
                         Intel VT-d second-level translation report.

When both sources cover a page, merge uses the VT-d entry and counts
how often the two translations agree.
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from collections.abc import Mapping

from .pageruns import PageRuns, as_runs

PAGE = 4096
# RM needs per-page alternatives, unlike compact VT-d superpages. Count repeated
# and partial claims too so damaged descriptors cannot force unbounded expansion.
RM_PAGE_BUDGET = 1 << 20


def _validate(phys, iova, remaining):
    work = 0
    for runs in (phys, iova):
        pages = 0
        for a, n in runs:
            if a < 0 or type(n) is not int or n <= 0 or a + n > 1 << 64:
                raise ValueError("invalid RM address or run length")
            pages += (a % PAGE + n + PAGE - 1) // PAGE
            if pages > remaining:
                raise ValueError("RM page budget exceeded")
        work = max(work, pages)
    if sum(n for _, n in phys) != sum(n for _, n in iova):
        raise ValueError("RM run byte counts differ")
    return remaining - work


def _observations(phys, iova):
    """Pair validated runs by object offset, including repeated IOVA pages."""
    pieces = iter(phys)
    left = 0
    for io, length in iova:
        while length > 0:
            if not left:
                pa, left = next(pieces)
            if io % PAGE != pa % PAGE:
                raise ValueError("RM run pair has inconsistent page offsets")
            size = min(length, left, PAGE - (io % PAGE))
            if size <= 0:
                raise ValueError("non-advancing RM page pair")
            yield io & -PAGE, pa & -PAGE
            io += size
            pa += size
            length -= size
            left -= size


def collect_claims(observations):
    """Single targets stay compact. Preserve *every* distinct target for a disputed page."""
    pages = {}
    for io, pa in observations:
        old = pages.setdefault(io, pa)
        if isinstance(old, set):
            old.add(pa)
        elif old != pa:
            pages[io] = {old, pa}
    return pages


def _byte_pairs(phys, iova):
    _validate(phys, iova, RM_PAGE_BUDGET)
    return {io: pa for io, pa in collect_claims(_observations(phys, iova)).items() if isinstance(pa, int)}


def _validated_entries(entries):
    remaining = RM_PAGE_BUDGET
    for e in entries:
        phys = [(int(a, 16), n) for a, n in e["runs"]]
        iova = [(int(a, 16), n) for a, n in e["iova_runs"]]
        remaining = _validate(phys, iova, remaining)
        yield phys, iova


def manifest_observations(entries):
    for phys, iova in _validated_entries(entries):
        yield from _observations(phys, iova)


@dataclass
class IovaMap:
    pages: Mapping[int, int] = field(default_factory=dict)       # iova page -> phys page
    stats: dict[str, int] = field(default_factory=dict)

    def translate(self, iova: int) -> int | None:
        base = self.pages.get(iova & ~0xFFF)
        return None if base is None else base | (iova & 0xFFF)

    def __len__(self) -> int:
        return len(self.pages)

    @classmethod
    def from_entries(cls, entries) -> "IovaMap":
        """Legacy-script manifest entries (SYSMEM objects with `runs` and `iova_runs` as [hex start, length])."""
        m = cls()
        objs = off = 0

        def observations():
            nonlocal objs, off
            sysmem = (e for e in entries if e.get("aspace") == "SYSMEM" and e.get("iova_runs"))
            for phys, iova in _validated_entries(sysmem):
                pp = (a + o for a, n in phys for o in range(0, n, PAGE))
                ii = (a + o for a, n in iova for o in range(0, n, PAGE))
                legacy = {i & -PAGE: q & -PAGE for i, q in zip(ii, pp)}
                pairs = collect_claims(_observations(phys, iova))
                if legacy != pairs:
                    off += 1
                objs += 1
                for io, target in pairs.items():
                    if isinstance(target, set):
                        for pa in target:
                            yield io, pa
                    else:
                        yield io, target

        pages = collect_claims(observations())
        disputed = [io for io, pa in pages.items() if isinstance(pa, set)]
        for io in disputed:
            del pages[io]
        m.pages = pages
        m.stats = {"rm_objects": objs, "rm_pages": len(pages)}
        if disputed:
            m.stats["rm_conflicting_pages"] = len(disputed)
        if off:
            m.stats["rm_objects_pairing_off"] = off
        return m

    @classmethod
    def from_manifest(cls, paths) -> "IovaMap":
        entries = []
        for p in paths:
            entries.extend(json.load(open(p)))
        return cls.from_entries(entries)

    @classmethod
    def from_runs(cls, runs) -> "IovaMap":
        """VT-d runs as (iova, phys, length)."""
        runs = list(runs)
        m = cls(PageRuns(runs))
        m.stats = {"vtd_runs": len(runs), "vtd_pages": len(m.pages)}
        if m.pages.conflict_pages:
            m.stats["vtd_conflicting_pages"] = m.pages.conflict_pages
        return m

    @classmethod
    def from_vtd_csv(cls, path) -> "IovaMap":
        from .crosscheck import vtd_rows
        with open(path, encoding="utf-8", newline="") as stream:
            return cls.from_runs(run for _, run in vtd_rows(stream.read()))

    def merge(self, vtd: "IovaMap") -> "IovaMap":
        """VT-d wins; records RM-map pages also present in VT-d, agreements, disagreements, RM-only pages."""
        rm = self.pages if isinstance(self.pages, PageRuns) else PageRuns(as_runs(self.pages))
        vt = vtd.pages if isinstance(vtd.pages, PageRuns) else PageRuns(as_runs(vtd.pages))
        both, agree = rm.overlap_counts(vt)
        out = IovaMap(PageRuns(rm.runs, hardware=vt))
        out.stats = {**self.stats, **vtd.stats, "both": both, "agree": agree,
                     "disagree": both - agree, "rm_only": len(out) - len(vt)}
        return out
