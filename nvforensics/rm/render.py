"""Render an RM walk as 26-column CSV with a summary before each client's resources.

GeneratedNames takes labels from the selected driver profile and object RTTI.
V17Names in legacy_v17 uses the compatibility tables. In v17 mode, rows
marked v17_skip omit physical placement and IOVA ranges. Set v17=False to
show the placement read by the walker. Rendering leaves the map unchanged.
"""
from __future__ import annotations

import csv
import io
from typing import Iterable, Iterator, Protocol

from .legacy_v17 import V17_MAX_PTES
from .tables import RmTables
from .walk import ClientRec, MemInfo, RefRow

COLUMNS = ["TreeDepth", "Base", "Process", "Thread", "PID", "hResource", "Parent", "classID", "Class Name",
           "pResource", "AddrSpace", "Size", "Type", "Bpp", "Layout", "Compr", "Pitch", "Attr", "Attr2", "Kind",
           "PhysAddr", "Pages", "Runs", "PhysRanges", "IovaRanges", "Src", "File"]


class Namer(Protocol):
    def aspace(self, v: int) -> str: ...
    def type(self, v: int) -> str: ...
    def bpp(self, attr: int) -> int: ...
    def layout(self, attr: int) -> str: ...
    def compr(self, attr: int) -> str: ...
    def kind(self, v: int) -> str: ...
    def class_name(self, row: RefRow) -> str: ...


class GeneratedNames:
    def __init__(self, tables: RmTables):
        self.t = tables

    def aspace(self, v: int) -> str:
        return self.t.aspace_name(v)

    def type(self, v: int) -> str:
        return self.t.type_name(v)

    def bpp(self, attr: int) -> int:
        return self.t.bpp(attr)

    def _attr(self, attr: int, field: str) -> str:
        x, n = self.t.attr_field(attr, field)
        return n if n is not None else f"{x:#x}"

    def layout(self, attr: int) -> str:
        return self._attr(attr, "FORMAT")

    def compr(self, attr: int) -> str:
        return self._attr(attr, "COMPR")

    def kind(self, v: int) -> str:
        return self.t.kind_name(v)

    def class_name(self, row: RefRow) -> str:
        return row.class_name or "Unknown"


def hx(v: int) -> str:
    return f"0x{v:x}"


def _ranges(runs: list, limit: int) -> str:
    shown = [f"{a:#x}-{b:#x}" for a, b in runs[:limit]]
    if len(runs) > limit:
        shown.append(f"+{len(runs) - limit} more")
    return ",".join(shown)


def mem_cells(m: MemInfo, names: Namer, ranges_max: int, v17: bool = True) -> list:
    """AddrSpace .. IovaRanges for one row (v17 columns 10-24). v17: a v17_skip row renders as v17 rendered it."""
    # CSV carries no proof fields. Avoid reimporting a contradicted row as a
    # trusted process-to-range link. The full map retains the observed values.
    if not m.attributable:
        m = MemInfo(aspace="?")
    limit = max(1, ranges_max)
    aspace = names.aspace(m.aspace) if isinstance(m.aspace, int) else m.aspace
    typ = names.type(m.type) if m.type is not None else ""
    if m.attr_dec is not None:
        bpp, layout, compr = names.bpp(m.attr_dec), names.layout(m.attr_dec), names.compr(m.attr_dec)
    else:
        bpp, layout, compr = 0, "", ""
    kind = names.kind(m.kind) if m.kind is not None else ""
    if v17 and m.v17_skip:
        return [aspace, m.size, typ, bpp, layout, compr, m.pitch, hx(m.attr), hx(m.attr2), kind,
                hx(0), 0, 0, "-", ""]
    # Preserve the v17 range marker when the entry count exceeds its display limit.
    v17_refused = v17 and m.pte_entries is not None and m.pte_entries > V17_MAX_PTES
    if m.pte == "ok" and not v17_refused:
        ranges = _ranges(m.runs, limit)
        pages, nruns = m.pages, len(m.runs)
    else:                                               # v17 printed "?" for every walk it did not finish
        ranges, pages, nruns = ("?" if v17 and m.pte not in ("", "-") else m.pte), 0, 0
    iova = _ranges(m.iova, limit) if (m.pte == "ok" and not v17_refused and m.iova is not None) else ""
    return [aspace, m.size, typ, bpp, layout, compr, m.pitch, hx(m.attr), hx(m.attr2), kind,
            hx(m.phys), pages, nruns, ranges, iova]


def aspace_label(m: MemInfo, names: Namer) -> str:
    return names.aspace(m.aspace) if isinstance(m.aspace, int) else m.aspace


def rows(clients: Iterable[ClientRec], names: Namer, ranges_max: int = 8, v17: bool = True) -> Iterator[list]:
    """v17's emit order: per client, a summary row (TreeDepth 0) then its refs (TreeDepth 1)."""
    for c in clients:
        totals: dict[str, int] = {}
        for r in c.rows:
            a = aspace_label(r.mem, names)
            if a and r.mem.attributable:
                totals[a] = totals.get(a, 0) + r.mem.size
        summary = " ".join(f"{k}={v:,}" for k, v in sorted(totals.items())) or "-"
        summary += f" refs={len(c.rows)}"
        yield [0, hx(c.rm), c.proc, c.thread, c.pid, hx(c.h_client), hx(0), hx(0), "RmClient", hx(c.rs), summary,
               totals.get("FBMEM", 0), "", 0, "", "", 0, hx(0), hx(0), "", hx(0), 0, 0, "", "", "tree", ""]
        for r in c.rows:
            yield [1, hx(r.base), c.proc, c.thread, c.pid, hx(r.h_resource), hx(r.parent), hx(r.class_id),
                   names.class_name(r), hx(r.p_resource), *mem_cells(r.mem, names, ranges_max, v17), r.src, ""]


def to_csv(clients: Iterable[ClientRec], names: Namer, ranges_max: int = 8, *, volatility_trailer: bool = False,
           v17: bool = True) -> str:
    """CSV text. volatility_trailer=True appends the blank line Volatility's CSV renderer writes after the table."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n", escapechar="\\")
    w.writerow(COLUMNS)
    for row in rows(clients, names, ranges_max, v17):
        w.writerow([str(x) for x in row])
    if volatility_trailer:
        buf.write("\n")
    return buf.getvalue()
