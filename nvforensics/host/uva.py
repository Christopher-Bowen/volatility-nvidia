"""Record the host translation of GPU system-memory mappings.

For a host buffer that shares a virtual address across the GPU and CPU,
the Volatility plugins look up the corresponding process page. A file-backed
mapping can also resolve through the inode page cache. The output records
the route taken for each 4 KiB page, including failed lookups.

A damaged page table can claim an arbitrarily large mapping. Each map or
UVA run therefore limits the number of pages examined. Reaching this limit
stops the lookup and records a UVA_PAGE_BUDGET anomaly.
"""
from __future__ import annotations

import csv
import io
from dataclasses import dataclass

PAGE = 4096
# All processes and routes share a limit of 262,144 pages (1 GiB).
UVA_PAGE_BUDGET = 1 << 18
LEGACY_LABEL = {"pt": "memory_layer"}
PLAIN_LABEL = {"pt": "pagetable"}


@dataclass
class UvaPage:
    gpu_va: int
    iova: int                       # what the GPU PTE holds (an IOVA behind the IOMMU)
    phys: int | None
    route: str
    iova_map_phys: str              # the VA-space report's "phys" for the mapping ("" if none), carried through


def select_maps(space: dict, all_sys: bool) -> list[dict]:
    """The SYS mappings of one VA-space report (legacy JSON form) to translate through the CPU route. VID and
    PEER mappings are not host memory. Without all_sys, v17's rule: the mappings the
    report gives no single `phys` for — which includes a non-contiguous mapping translated page by page;
    it is kept so the plugin's default output stays v17's. The map always uses all_sys."""
    return [m for m in space["maps"] if m["ap"] not in ("VID", "PEER") and (all_sys or "phys" not in m)]


def to_csv(pages, legacy_labels: bool, volatility_trailer: bool = True) -> str:
    """The legacy script's CSV (GpuVA, IOVA, Phys, Layer, IovaMapPhys; "-" for no physical address)."""
    labels = LEGACY_LABEL if legacy_labels else PLAIN_LABEL
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n", escapechar="\\")
    w.writerow(["TreeDepth", "GpuVA", "IOVA", "Phys", "Layer", "IovaMapPhys"])
    for p in pages:
        w.writerow(["0", f"0x{p.gpu_va:x}", f"0x{p.iova:x}", f"0x{p.phys:x}" if p.phys is not None else "-",
                    labels.get(p.route, p.route), p.iova_map_phys])
    if volatility_trailer:
        buf.write("\n")
    return buf.getvalue()
