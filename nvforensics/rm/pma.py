"""RM's physical memory allocator (PMA): the state of every framebuffer frame, read from RAM.

RM hands out FB through the PMA. Its state is plain kernel memory, reachable from any FBMEM memory descriptor:

    MEMORY_DESCRIPTOR.pHeap -> Heap (an NVOC object; its own RTTI at +0 names the class)
      .pmaObject (PMA, embedded) .regSize regions; for region i:
        .pRegDescriptors[i] -> PMA_REGION_DESCRIPTOR {base, limit (inclusive), bProtected}
        .pRegions[i]        -> PMA_REGMAP {totalFrames, mapLength, map[PMA_BITS_PER_PAGE]}

Each map[k] is a bitmap of mapLength NvU64 words. For a frame index i,
bit (i & 63) of word (i >> 6) gives that frame's attribute k. The reader
stores the attributes as one byte per frame. Padding beyond the final
frame is discarded.

The pma section of the profile's rm_tables.json supplies MAP_IDX_* values
and frame granularity. A frame is free when both allocation bits are known
and clear. The reader rejects unsupported allocation indices and reports
unknown state when an allocation bitmap cannot be read.

    pma = nvforensics.vol.pma.read_pma(r, nvoc, walker.heaps, RmTables(tag))   (the reading)
    pma.runs()        -> [(start, end, state byte)] over the PMA regions, merged
    pma.free_frames() -> readable, undisputed frame subtotal; a total only if pma.allocation_state_complete
    pma.region_free_frames(region) -> count, or None for unreadable or overlapping regions
"""
from __future__ import annotations

from collections.abc import Iterator
from dataclasses import dataclass, field
from functools import cached_property

import numpy as np


MAX_FRAMES = 1 << 24        # Bound allocations even when a regmap header is corrupt.
STATE_BYTE_BITS = 8         # the reader's state byte per frame: bit k = map[k] (vol/pma.py reads at most this many)
ALLOC_STATES = ("ALLOC_UNPIN", "ALLOC_PIN")      # MAP_IDX_* names (without the prefix) of RM's two allocation states


class PmaStateUnsupported(ValueError):
    """A tag's MAP_IDX_* the reader cannot hold: an allocation state missing, two states on one bitmap, or a state
    outside the reader's state byte (PMA_STATE_UNSUPPORTED). Refused before anything is read or classified."""
    code = "PMA_STATE_UNSUPPORTED"


def state_names(pma_table: dict, tag: str | None = None) -> dict[int, str]:
    """{bitmap index: MAP_IDX name without the prefix} from a tag's generated `pma` table, refused by name
    (PmaStateUnsupported) when the allocation states are not two distinct indices inside the state byte, or when two
    MAP_IDX_* share an index (the names would hide one)."""
    who = f"tag {tag}" if tag else "the RM tables"
    out: dict[int, str] = {}
    for k, v in sorted(pma_table.items()):
        if not k.startswith("MAP_IDX_"):
            continue
        name = k[len("MAP_IDX_"):]
        if not isinstance(v, int) or v < 0:
            raise PmaStateUnsupported(f"PMA_STATE_UNSUPPORTED: {who}: {k} is {v!r}, not a bitmap index")
        if v in out:
            raise PmaStateUnsupported(f"PMA_STATE_UNSUPPORTED: {who}: MAP_IDX_{out[v]} and {k} are both bitmap {v}")
        out[v] = name
    idx = {n: i for i, n in out.items()}
    missing = [n for n in ALLOC_STATES if n not in idx]
    if missing:
        raise PmaStateUnsupported(f"PMA_STATE_UNSUPPORTED: {who} names no {', '.join('MAP_IDX_' + n for n in missing)}:"
                                  " allocated frames cannot be told from free ones")
    beyond = [f"MAP_IDX_{n} {idx[n]}" for n in ALLOC_STATES if idx[n] >= STATE_BYTE_BITS]
    if beyond:
        raise PmaStateUnsupported(f"PMA_STATE_UNSUPPORTED: {who}: {', '.join(beyond)} outside the reader's "
                                  f"{STATE_BYTE_BITS}-bit state byte")
    return out


def allocation_bits(names: dict[int, str]) -> tuple[int, ...]:
    """The bitmap indices of the allocation states (ALLOC_UNPIN, ALLOC_PIN), from state_names()."""
    idx = {n: i for i, n in names.items()}
    return tuple(idx[n] for n in ALLOC_STATES)


@dataclass
class PmaRegion:
    index: int
    base: int
    limit: int                      # inclusive, as RM keeps it
    frames: int
    protected: bool | None          # None: the descriptor's bProtected byte was unreadable
    state: np.ndarray               # uint8 per frame; bit k = map[k]
    unreadable: list = field(default_factory=list)      # map indices whose bitmap could not be read
    alloc_bits: tuple | None = None                     # the tag's allocation-state indices (allocation_bits)

    @property
    def state_known(self) -> bool:
        """False when an allocation-state bitmap (MAP_IDX_ALLOC_UNPIN / _PIN, the tag's indices) was unreadable: the
        frames of this region are then neither free nor allocated, but unknown. A region with an unreadable bitmap and
        no allocation indices to tell which one it was is unknown too."""
        if not self.unreadable:
            return True
        if self.alloc_bits is None:
            return False
        return not any(k in self.alloc_bits for k in self.unreadable)

    @property
    def end(self) -> int:
        return self.limit + 1


@dataclass
class Pma:
    heap: int | None = None
    heap_class: str | None = None
    heap_base: int | None = None
    heap_total: int | None = None
    heap_free: int | None = None
    granularity: int = 0x10000
    names: dict = field(default_factory=dict)            # bit -> MAP_IDX name without the prefix
    regions: list = field(default_factory=list)
    stats_free_frames: int | None = None
    heap_candidates: dict = field(default_factory=dict)  # pHeap -> FBMEM memdescs pointing at it
    anomalies: list = field(default_factory=list)
    rejected: list = field(default_factory=list)         # regions read but refused: {index, base, end,
    # reason}; base/end None when the descriptor itself could not be read (then nothing says where the region is)

    @property
    def found(self) -> bool:
        return bool(self.regions)

    @property
    def coverage_known(self) -> bool:
        """False when a refused region's span is unknown: no frame outside the accepted regions can then be called
        "outside the PMA"; it may sit in that region."""
        return all(r["end"] is not None for r in self.rejected)

    @property
    def allocation_state_complete(self) -> bool:
        """Every listed region has readable allocation bits and a nonoverlapping accepted span.

        This is independent of coverage_known (which only locates refused spans), unreadable
        non-allocation attributes, and whether RM's saved free counter agrees with the bitmaps.
        """
        if not self.found or self.rejected or not all(r.state_known for r in self.regions):
            return False
        return all(len(regions) == 1 for _, _, regions in self._partitions())

    def rejected_spans(self) -> list[tuple[int, int]]:
        """[start, end) of the refused regions with a known span, minus what an accepted region covers."""
        ok = sorted((r.base, r.end) for r in self.regions)
        out = []
        for r in self.rejected:
            if r["end"] is None:
                continue
            pos, end = r["base"], r["end"]
            for a, b in ok:
                if b <= pos or a >= end:
                    continue
                if a > pos:
                    out.append((pos, a))
                pos = max(pos, b)
            if pos < end:
                out.append((pos, end))
        return sorted(out)

    @cached_property
    def alloc_bits(self) -> tuple[int, ...]:
        """(MAP_IDX_ALLOC_UNPIN, MAP_IDX_ALLOC_PIN) of the tag, from `names` (refused when they cannot be held)."""
        state_names({f"MAP_IDX_{n}": i for i, n in self.names.items()})
        return allocation_bits(self.names)

    @cached_property
    def alloc_mask(self) -> int:
        """The state byte's allocation bits: a frame is allocated when any is set, free when none is."""
        return sum(1 << k for k in self.alloc_bits)

    def _partitions(self) -> Iterator[tuple[int, int, list[PmaRegion]]]:
        """Split accepted regions at every descriptor boundary, retaining all claims in each interval."""
        points = sorted({x for r in self.regions for x in (r.base, r.end)})
        for a, b in zip(points, points[1:]):
            regions = [r for r in self.regions if r.base <= a < r.end]
            if regions:
                yield a, b, regions

    def _frames(self, r: PmaRegion, a: int, b: int) -> np.ndarray:
        return r.state[(a - r.base) // self.granularity:(b - r.base) // self.granularity]

    def _resolved(self) -> Iterator[tuple[int, int, np.ndarray | None]]:
        """A frame's state is usable only with one covering region and readable allocation bits."""
        for a, b, regions in self._partitions():
            r = regions[0]
            yield a, b, self._frames(r, a, b) if len(regions) == 1 and r.state_known else None

    def state_at(self, offset: int) -> str:
        """Use the same accepted spans as the run and free-frame reports."""
        for a, b, states in self._resolved():
            if a <= offset < b:
                return "unknown" if states is None else self.state_name(int(states[(offset - a) // self.granularity]))
        if not self.found or not self.coverage_known or any(a <= offset < b for a, b in self.rejected_spans()):
            return "unknown"
        return "outside"

    def overlap_claims(self) -> list[dict]:
        """Keep per-descriptor frame counts within disputed intervals, separate from resolved totals."""
        out = []
        for a, b, regions in self._partitions():
            if len(regions) < 2:
                continue
            claims = []
            for r in sorted(regions, key=lambda item: item.index):
                if r.state_known:
                    values, counts = np.unique(self._frames(r, a, b), return_counts=True)
                    states = {self.state_name(int(v)): int(n) for v, n in zip(values, counts)}
                else:
                    states = {"unknown": (b - a) // self.granularity}
                claims.append({"index": r.index, "states": states})
            out.append({"start": hex(a), "end": hex(b), "regions": claims})
        return out

    def free_frames(self) -> int:
        """Count each unambiguous free frame once, including usable parts of overlapping regions."""
        m = self.alloc_mask if self.regions else 0
        return int(sum(np.count_nonzero((states & m) == 0) for _, _, states in self._resolved() if states is not None))

    def region_free_frames(self, r: PmaRegion) -> int | None:
        if not r.state_known or any(len(regions) > 1 and r.base < b and a < r.end
                                    for a, b, regions in self._partitions()):
            return None
        return int(np.count_nonzero((r.state & self.alloc_mask) == 0))

    def unknown_spans(self) -> list[tuple[int, int]]:
        """[start, end) of regions whose allocation state could not be read, and of refused regions (a region
        whose header fails the sanity check is unknown, not "outside the PMA"). Overlapping claims are unknown too."""
        return sorted([(a, b) for a, b, states in self._resolved() if states is None] + self.rejected_spans())

    def state_name(self, st: int) -> str:
        """'free' | 'unpinned' | 'pinned' | 'pinned+unpinned' (from the tag's allocation bits), then '+attribute' for
        each other bit set, in bit order, by the tag's MAP_IDX_* name."""
        unpin, pin = self.alloc_bits
        base = {(0, 0): "free", (1, 0): "unpinned", (0, 1): "pinned", (1, 1): "pinned+unpinned"}[
            (st >> unpin & 1, st >> pin & 1)]
        attrs = [self.names.get(k, f"bit{k}").lower() for k in range(STATE_BYTE_BITS)
                 if k not in (unpin, pin) and st >> k & 1]
        return "+".join([base] + attrs)

    def runs(self) -> list[tuple[int, int, int]]:
        """Sorted (start, end, state byte) runs on resolved spans, merging adjacent equal states."""
        out: list[list[int]] = []
        g = self.granularity
        for base, _, st in self._resolved():
            if st is None or not len(st):
                continue
            cut = np.flatnonzero(np.diff(st.astype(np.int16))) + 1
            starts = np.concatenate(([0], cut))
            ends = np.concatenate((cut, [len(st)]))
            for a, b in zip(starts.tolist(), ends.tolist()):
                s, e, v = base + a * g, base + b * g, int(st[a])
                if out and out[-1][1] == s and out[-1][2] == v:
                    out[-1][1] = e
                else:
                    out.append([s, e, v])
        return [tuple(x) for x in out]


def _bits(raw: bytes, frames: int) -> np.ndarray:
    return np.unpackbits(np.frombuffer(raw, dtype=np.uint8), bitorder="little")[:frames]
