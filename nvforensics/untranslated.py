"""Identify system-memory mappings with incomplete physical translations."""
from __future__ import annotations

from .iommu.pageruns import PageRuns

def is_untranslated(m: dict) -> bool:
    """A SYS mapping no route translates in full. A mapping larger than 4 KiB is translated page by
    page: `phys` when its host pages are one contiguous run, `phys_pages` (one entry per 4 KiB page, null where no
    route translates it) otherwise. A mapping with any null page is untranslated as a whole (its pages are counted
    in `sys.translated_4k`)."""
    if m["ap"] in ("VID", "PEER") or "phys" in m:
        return False
    pp = m.get("phys_pages")
    return not (pp and all(p is not None for p in pp))


def _h(v) -> int:
    return v if isinstance(v, int) else int(v, 16)


def vtd_pages(v: dict) -> PageRuns:
    """Use original per-unit claims when present. Resolved runs omit disputed pages."""
    if "run_claims" in v:
        return PageRuns((_h(io), _h(pa), n) for _unit, _did, io, pa, n in v["run_claims"])
    return PageRuns((_h(io), _h(pa), n) for io, pa, n in v.get("runs") or [])


def vtd_runs(doc: dict) -> list[tuple[int, int]]:
    pages = vtd_pages((doc.get("iommu") or {}).get("vtd") or {})
    return [(io, io + n) for io, _pa, n in pages.runs]
