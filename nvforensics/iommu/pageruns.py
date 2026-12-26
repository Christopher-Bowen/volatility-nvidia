"""Read-only page mapping backed by disjoint runs, including VT-d superpages."""
from __future__ import annotations

import bisect
from collections import Counter
from collections.abc import Mapping

PAGE = 4096


class PageRuns(Mapping):
    """Disjoint, unambiguous runs. Equal claims coalesce, different ones leave holes.

    A compact sweep counts active address deltas, never the pages of a superpage.
    Priority is explicit between RM and hardware, never implicit in row order.
    """

    def __init__(self, runs, *, hardware=None):
        events = {}

        def add(io, size, delta, priority):
            events.setdefault(io, []).append((priority, delta, 1))
            events.setdefault(io + size, []).append((priority, delta, -1))

        for io, pa, size in runs:
            if min(io, pa, size) < 0 or (io | pa | size) & (PAGE - 1):
                raise ValueError("page runs must be nonnegative lengths and page aligned")
            if max(io, pa) + size > 1 << 64:
                raise ValueError("page run exceeds the 64-bit address space")
            if size:
                add(io, size, pa - io, 0)
        if hardware is not None:
            for io, pa, size in hardware.runs:
                add(io, size, pa - io, 1)
            # A conflict is evidence against choosing *either* hardware claim.
            # Falling back to RM here could silently reinstate one of them.
            for io, size in hardware.conflicts:
                add(io, size, None, 1)
        self.runs = []
        self.conflicts = []
        active = (Counter(), Counter())
        previous = None
        for at in sorted(events):
            choices = active[1] or active[0]
            if previous is not None and choices:
                delta = next(iter(choices)) if len(choices) == 1 else None
                if delta is None:
                    if self.conflicts and sum(self.conflicts[-1]) == previous:
                        previous = self.conflicts.pop()[0]
                    self.conflicts.append((previous, at - previous))
                elif (self.runs and self.runs[-1][0] + self.runs[-1][2] == previous
                      and self.runs[-1][1] - self.runs[-1][0] == delta):
                    io, pa, size = self.runs[-1]
                    self.runs[-1] = (io, pa, size + at - previous)
                else:
                    self.runs.append((previous, previous + delta, at - previous))
            for priority, delta, count in events[at]:
                bucket = active[priority]
                bucket[delta] += count
                if not bucket[delta]:
                    del bucket[delta]
            previous = at
        self._starts = [io for io, _, _ in self.runs]
        self._length = sum(size // PAGE for _, _, size in self.runs)
        self.conflict_pages = sum(size // PAGE for _, size in self.conflicts)

    def disputed(self, io):
        i = bisect.bisect_left(self.conflicts, (io + 1,)) - 1
        return i >= 0 and io < sum(self.conflicts[i])

    def __len__(self):
        return self._length

    def __iter__(self):
        for io, _, size in self.runs:
            yield from range(io, io + size, PAGE)

    def __getitem__(self, key):
        i = bisect.bisect_right(self._starts, key) - 1
        if i >= 0 and not key & (PAGE - 1):
            io, pa, size = self.runs[i]
            if key < io + size:
                return pa + key - io
        raise KeyError(key)

    def overlap_counts(self, other):
        """(common pages, equal translations) without visiting individual pages."""
        i = j = both = agree = 0
        while i < len(self.runs) and j < len(other.runs):
            a, pa, n = self.runs[i]
            b, pb, m = other.runs[j]
            size = max(0, min(a + n, b + m) - max(a, b))
            both += size // PAGE
            if pa - a == pb - b:
                agree += size // PAGE
            if a + n <= b + m:
                i += 1
            else:
                j += 1
        return both, agree


def as_runs(pages):
    """Avoid expanding an already compact mapping when overlaying two sources."""
    if isinstance(pages, PageRuns):
        yield from pages.runs
    else:
        for io, pa in pages.items():
            yield io, pa, PAGE
