"""Translate GPU virtual addresses to framebuffer offsets or host physical addresses.

    fmt = Format.for_chip(chip, big_page_shift, tag)
    vs = VaSpace.walk(fmt, fb, pdb=pdb_address, ram=ram, iova=iova_map.translate)
    target, address = vs.translate(gpu_va)

A SYS mapping can span noncontiguous host pages. The reader translates
each 4 KiB page independently. Set identity_sys=True only when SYS entries
hold host physical addresses directly.

Translation raises GpuUnmapped for missing or overlapping mappings, PEER
memory and SYS pages without a translation.
"""
from __future__ import annotations

import bisect
from collections import Counter
from dataclasses import dataclass
from typing import Callable, Iterator

from .fmt import Format
from .walk import ApertureReader, Mapping, Walker, WalkResult

PAGE = 4096
VID, SYS = "VID", "SYS"


class GpuUnmapped(LookupError):
    def __init__(self, va: int, reason: str, mapping: Mapping | None = None):
        self.va, self.reason, self.mapping = va, reason, mapping
        super().__init__(f"GPU VA {va:#x}: {reason}")


@dataclass(frozen=True)
class Piece:
    va: int
    length: int
    target: str          # VID | SYS
    pa: int              # framebuffer offset (VID) or host physical address (SYS)
    mapping: Mapping


class VaSpace:
    def __init__(self, mappings: list[Mapping], iova: Callable[[int], int | None] | None = None,
                 identity_sys: bool = False, walk_result: WalkResult | None = None, pdb: int | None = None,
                 va_bits: int | None = None):
        self.mappings = sorted(mappings, key=lambda m: (m.va, m.size))
        self.iova = iova
        self.identity_sys = identity_sys
        self.walk_result = walk_result
        self.pdb = pdb
        self.va_bits = va_bits
        self.skipped_bytes = Counter()  # cumulative per-call omissions from pieces(ignore_errors=True)
        self._starts = [m.va for m in self.mappings]
        self.overlaps: list[tuple[Mapping, Mapping]] = []
        end, prev = -1, None
        for m in self.mappings:
            if m.va < end:
                self.overlaps.append((prev, m))
            if m.va + m.size > end:
                end, prev = m.va + m.size, m
        # VA ranges covered by two or more mappings, as a union of disjoint intervals (nested overlaps merge)
        merged: list[list[int]] = []
        for a, b in sorted((m.va, min(m.va + m.size, p.va + p.size)) for p, m in self.overlaps):
            if merged and a <= merged[-1][1]:
                merged[-1][1] = max(merged[-1][1], b)
            else:
                merged.append([a, b])
        self._overlap_ranges = [(a, b) for a, b in merged]

    @classmethod
    def walk(cls, fmt: Format, fb, pdb: int, ram=None, iova: Callable[[int], int | None] | None = None,
             pdb_ap: str = "VID", identity_sys: bool = False) -> "VaSpace":
        res = Walker(fmt, ApertureReader(fb, ram, iova, identity_sys)).walk(pdb, pdb_ap)
        return cls(res.mappings, iova, identity_sys, res, pdb, fmt.levels[0].va_hi + 1)

    # ------------------------------------------------------------------ lookup
    def find(self, va: int) -> Mapping | None:
        i = bisect.bisect_right(self._starts, va) - 1
        while i >= 0:
            m = self.mappings[i]
            if m.va <= va < m.va + m.size:
                return m
            if not self.overlaps:            # without overlaps only the nearest start can contain va
                return None
            i -= 1
        return None

    def _ambiguous(self, va: int) -> bool:
        i = bisect.bisect_right(self._overlap_ranges, (va, float("inf"))) - 1
        return i >= 0 and self._overlap_ranges[i][0] <= va < self._overlap_ranges[i][1]

    def _next_overlap(self, va: int) -> int | float:
        i = bisect.bisect_right(self._overlap_ranges, (va, float("inf")))
        return self._overlap_ranges[i][0] if i < len(self._overlap_ranges) else float("inf")

    def _overlap_end(self, va: int) -> int:
        """End of the overlap interval containing va (va is inside one)."""
        i = bisect.bisect_right(self._overlap_ranges, (va, float("inf"))) - 1
        return self._overlap_ranges[i][1]

    def _next_start(self, va: int) -> int | None:
        i = bisect.bisect_right(self._starts, va)
        return self._starts[i] if i < len(self._starts) else None

    def translate(self, va: int) -> tuple[str, int]:
        p = next(self.pieces(va, 1))
        return p.target, p.pa

    def sys_phys(self, iova: int) -> int | None:
        """A SYS address's host physical: under a pass-through route the address is physical (identity wins, as in
        the walker), else through the IOVA map, else refused (never a guess)."""
        if self.identity_sys:
            return iova
        return self.iova(iova) if self.iova is not None else None

    # ------------------------------------------------------------------ ranges
    def pieces(self, va: int, length: int, ignore_errors: bool = False) -> Iterator[Piece]:
        """Contiguous translated pieces of [va, va+length). With ignore_errors, untranslatable parts are skipped;
        otherwise the first one raises GpuUnmapped. Skipped bytes are accumulated by
        reason in stats(); repeat calls count repeat omissions."""
        a, end = va, va + max(length, 0)
        while a < end:
            m = self.find(a)
            if m is None or self._ambiguous(a):
                reason = "unmapped" if m is None else "covered by two mappings"
                if not ignore_errors:
                    raise GpuUnmapped(a, reason, m)
                if m is None:
                    nxt = self._next_start(a)
                else:                                    # ambiguous: skip the whole overlap interval, no further
                    nxt = self._overlap_end(a)
                self.skipped_bytes[reason] += (end if nxt is None else min(nxt, end)) - a
                if nxt is None or nxt >= end:
                    return
                a = nxt
                continue
            stop = min(end, m.va + m.size, self._next_overlap(a))
            if m.ap == VID:
                yield Piece(a, stop - a, VID, m.pa + (a - m.va), m)
                a = stop
            elif m.ap == "PEER":
                if not ignore_errors:
                    raise GpuUnmapped(a, "PEER aperture (another GPU's memory)", m)
                self.skipped_bytes["PEER"] += stop - a
                a = stop
            else:
                while a < stop:
                    page_end = min(stop, (a & ~(PAGE - 1)) + PAGE)
                    iova = m.pa + (a - m.va)
                    phys = self.sys_phys(iova)
                    if phys is None:
                        if not ignore_errors:
                            why = "no IOVA map for a SYS mapping" if self.iova is None else \
                                f"IOVA {iova:#x} not in the IOMMU map"
                            raise GpuUnmapped(a, why, m)
                        self.skipped_bytes["SYS untranslated"] += page_end - a
                    else:
                        yield Piece(a, page_end - a, SYS, phys, m)
                    a = page_end

    def stats(self) -> dict:
        r = self.walk_result
        return {"mappings": len(self.mappings), "overlaps": len(self.overlaps),
                "skipped_bytes": dict(self.skipped_bytes),
                "missing": dict(r.missing) if r else None, "ptes": dict(r.ptes) if r else None}
