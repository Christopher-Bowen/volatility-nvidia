"""Format-driven GMMU page-table walker.

One algorithm for VER1/VER2/VER3: the Format (generated from the driver source) says how many levels there are,
which VA bits each covers, how big an entry is, which levels are directories, which may hold a PTE, and how every
field is laid out. The walker follows RM's own rule for mixed levels (gmmuFmtEntryIsPte): at a level that is both
a directory and a page table, an entry is a PTE iff its PTE VALID bit is set.

Reads go through an ApertureReader: VID addresses read the framebuffer image; SYS addresses are IOVAs when an
IOMMU is on and are translated through an IovaMap before reading the RAM image. Anything that cannot be read is
counted in `missing` under the legacy walker's key convention (<level>, <level>@SYS, <level>@SYS-untranslated), so a
walk that silently loses part of the tree is impossible. A SYS directory with no IOVA map is untranslated unless the
caller says SYS addresses are host physical (`identity_sys`: VT-d pass-through, or no IOMMU); it is never read at
the bus address by guess.

The walk is bounded. Every generated format's levels strictly descend, so it cannot cycle, but image
bytes can make it fan out: one table referenced from many entries is read again for each, and each read yields its
entries again. A table referenced twice is legitimate (it maps two VA ranges; both mappings are real), so there is
no visited set; repeats are counted (`aliased_tables`), and two budgets stop the walk with `truncated` and an
anomaly: tables read (`max_tables`) and mappings produced (`max_mappings`).
"""
from __future__ import annotations

import collections
import struct
from dataclasses import dataclass, field
from typing import Callable, Iterator

from ..anomalies import coded
from .fmt import Format, Level


@dataclass(frozen=True)
class Mapping:
    va: int
    size: int
    ap: str                  # VID | PEER | SYS_COH | SYS_NONCOH
    pa: int                  # FB offset (VID), IOVA or bus address (SYS), peer address (PEER)
    kind: int
    level: int               # level index the PTE was found at
    flags: tuple             # sorted (name, value) pairs from the PTE

    def flag(self, name: str, default=None):
        return dict(self.flags).get(name, default)


@dataclass(frozen=True)
class MissingTable:
    """One table the walk could not read: which, why, and the VA extent its entries would have
    covered — what the walk did not see, by address, not only a count. `why` is the `missing` key the table counts
    under: <level> (a VID table not in the image), <level>@SYS (translated, not in the RAM image),
    <level>@SYS-untranslated (no IOVA map translates it), <level>@PEER (not read)."""
    level: str
    why: str
    ap: str                  # VID | PEER | SYS_COH | SYS_NONCOH, as the parent entry named it
    addr: int                # FB offset (VID), IOVA or bus address (SYS), peer address (PEER)
    bytes: int               # the table's size: entries × entry size
    va: int                  # first VA its entries covered
    va_bytes: int            # the extent: entries << the level's VA shift

    def as_json(self) -> dict:
        return {"level": self.level, "why": self.why, "ap": self.ap, "addr": f"{self.addr:#x}", "bytes": self.bytes,
                "va": f"{self.va:#x}", "va_end": f"{self.va + self.va_bytes:#x}", "va_bytes": self.va_bytes}


@dataclass
class WalkResult:
    mappings: list[Mapping] = field(default_factory=list)
    levels: collections.Counter = field(default_factory=collections.Counter)    # tables read, by level name
    ptes: collections.Counter = field(default_factory=collections.Counter)      # PTEs found, by PTE name
    missing: collections.Counter = field(default_factory=collections.Counter)   # tables not readable
    missing_tables: list[MissingTable] = field(default_factory=list)            # each of them, with its VA extent
    anomalies: collections.Counter = field(default_factory=collections.Counter)
    tables: list = field(default_factory=list)          # (aperture, address, bytes, level name) of every table read
    truncated: bool = False                             # a budget stopped the walk: mappings are incomplete
    aliased_tables: collections.Counter = field(default_factory=collections.Counter)   # by level: reads of a table
    # already read at that level (one table referenced from several entries; each reference maps its own VA range)
    shadowed: collections.Counter = field(default_factory=collections.Counter)         # by level: nonzero small-page
    # entries below a nonzero big-page entry. The MMU never reads them, so they are counted and map nothing.


class ApertureReader:
    """read(ap, addr, n) for directory/table fetches. ap: 'VID' or one of the SYS apertures."""

    def __init__(self, vid, ram=None, iova: Callable[[int], int | None] | None = None, identity_sys: bool = False):
        self.vid = vid
        self.ram = ram
        self.iova = iova
        self.identity_sys = identity_sys      # SYS addresses are host physical (pass-through / no IOMMU)

    def read(self, ap: str, addr: int, n: int, what: str, missing: collections.Counter,
             why: list | None = None) -> bytes | None:
        """The table's bytes, or None counted in `missing` under its key (and the key appended to `why`, when given,
        so the caller can say which table and why: MissingTable)."""
        def miss(key: str) -> None:
            missing[key] += 1
            if why is not None:
                why.append(key)
        if ap == "VID":
            b = self.vid.read(addr, n) if self.vid is not None else None
            if b is None:
                miss(what)
            return b
        if ap == "PEER":
            miss(what + "@PEER")
            return None
        if self.iova is None and not self.identity_sys:  # no route: do not guess
            miss(what + "@SYS-untranslated")
            return None
        # A table can span several IOVA pages (notably VER1). Adjacent IOVAs
        # need not map to adjacent host pages, and each page must be acquired.
        pieces = []
        end = addr + n
        while addr < end:
            length = min(end - addr, 4096 - (addr & 4095))
            pa = addr if self.identity_sys else self.iova(addr)
            if pa is None:
                miss(what + "@SYS-untranslated")
                return None
            b = self.ram.read(pa, length) if self.ram is not None else None
            if b is None or len(b) != length:
                miss(what + "@SYS")
                return None
            pieces.append(b)
            addr += length
        return b"".join(pieces)


def _entries(data: bytes, size: int) -> Iterator[tuple[int, int]]:
    if size == 8:
        for i, (q,) in enumerate(struct.iter_unpack("<Q", data)):
            if q:
                yield i, q
    elif size == 16:
        for i, (lo, hi) in enumerate(struct.iter_unpack("<QQ", data)):
            if lo or hi:
                yield i, lo | (hi << 64)
    else:
        for i in range(len(data) // size):
            v = int.from_bytes(data[i * size:(i + 1) * size], "little")
            if v:
                yield i, v


MAX_TABLES = 1 << 20
MAX_MAPPINGS = 1 << 23          # 32 GiB of 4 KiB pages, 512 GiB of 64 KiB pages in one VA space


class Walker:
    def __init__(self, fmt: Format, reader: ApertureReader, max_tables: int = MAX_TABLES,
                 max_mappings: int = MAX_MAPPINGS):
        self.fmt = fmt
        self.reader = reader
        self.max_tables = max_tables
        self.max_mappings = max_mappings

    def walk(self, pdb: int, pdb_ap: str = "VID") -> WalkResult:
        res = WalkResult()
        self._tables = 0
        self._seen: set = set()
        self._level(res, 0, pdb_ap, pdb, 0, self.fmt.root.n_entries)
        return res

    # ------------------------------------------------------------------ internals
    def _level(self, res: WalkResult, idx: int, ap: str, addr: int, va_base: int, n_entries: int,
               blocked: set[int] | None = None) -> None:
        fmt = self.fmt
        lv: Level = fmt.levels[idx]
        name = fmt.level_name(idx)
        if res.truncated:
            return
        self._tables += 1
        if self._tables > self.max_tables:
            res.anomalies[coded("VAS_TABLE_BUDGET", f"table budget exceeded ({self.max_tables:,} tables read)")] += 1
            res.truncated = True
            return
        why: list[str] = []
        data = self.reader.read(ap, addr, n_entries * lv.entry_size, name, res.missing, why)
        if data is None:
            res.missing_tables.append(MissingTable(level=name, why=why[0] if why else name, ap=ap, addr=addr,
                                                   bytes=n_entries * lv.entry_size, va=va_base,
                                                   va_bytes=n_entries << lv.va_lo))
            if blocked is not None and lv.va_lo == fmt.big_page_shift:
                # An unreadable big table cannot establish that any 4 KiB fallback is active.
                blocked.update(range(n_entries))
            return
        key = (ap, addr, idx)
        if key in self._seen:
            res.aliased_tables[name] += 1
        else:
            self._seen.add(key)
        res.levels[name] += 1
        res.tables.append((ap, addr, len(data), name))
        for i, e in _entries(data, lv.entry_size):
            if res.truncated:
                return
            va = va_base | (i << lv.va_lo)
            if not lv.is_dir:                                  # pure page table
                if blocked is not None:
                    if lv.va_lo == fmt.big_page_shift:
                        # NVIDIA UVM (570.133.07, uvm_mmu.h 194-214) only promises
                        # fallback for a zero big entry. _entries skips zeros, so
                        # every big entry seen here governs its range. A valid one
                        # maps it. A nonzero invalid one (unmapped, sparse or
                        # damaged) maps nothing. UVM leaves the small entries of a
                        # merged range in memory (uvm_va_block.c 6388-6461,
                        # block_gpu_pte_merge_big_and_end), so they are no mapping.
                        blocked.add(i)
                        if not fmt.pte.is_valid(e):
                            continue
                    elif (i >> (fmt.big_page_shift - lv.va_lo)) in blocked:
                        res.shadowed[name] += 1
                        continue
                self._pte(res, idx, va, e)
                continue
            low = e & 0xFFFFFFFFFFFFFFFF
            if lv.mixed and fmt.pte.is_valid(low):             # RM: gmmuFmtEntryIsPte
                self._pte(res, idx, va, low)
                continue
            if len(lv.sub_levels) == 1:
                if fmt.version >= 2 and (low & 1):
                    # bit 0 is IS_PTE/VALID (VER2 and VER3); at a pure directory level RM ignores it. The legacy walker
                    # dropped these.
                    res.anomalies[coded("VAS_DIRECTORY_BIT0", f"{name}: bit0 set at directory level")] += 1
                d = fmt.pde.decode(low)
                if d:
                    sub = fmt.levels[lv.sub_levels[0]]
                    self._level(res, sub.index, d[0], d[1], va, sub.n_entries)
                continue
            exp = fmt.pde_size_recip_exp.get(e) if fmt.pde_size_recip_exp is not None else 0
            # VER2/3 dual PDEs visit the big table before its small sibling.
            # Keep this protection for diagnostic 128 KiB walks too. Scope
            # the mask to this PDE, even when the tables have other aliases.
            mask = set() if fmt.version in (2, 3) else None
            for k, sub_idx in enumerate(lv.sub_levels):
                d = fmt.pde_multi[k].decode(e)
                if d:
                    sub = fmt.levels[sub_idx]
                    self._level(res, sub_idx, d[0], d[1], va, max(1, sub.n_entries >> exp), mask)

    def _pte(self, res: WalkResult, idx: int, va: int, e: int) -> None:
        p = self.fmt.pte.decode(e)
        if p is None:
            return
        if p["pa"] is None:                       # the format defines no address field for this aperture
            res.anomalies[coded("VAS_PTE_NO_ADDRESS",
                                f"{p['ap']} PTE at {va:#x}: no address field in this format")] += 1
            return
        if len(res.mappings) >= self.max_mappings:
            res.anomalies[coded("VAS_MAPPING_BUDGET", f"mapping budget exceeded ({self.max_mappings:,} mappings)")] += 1
            res.truncated = True
            return
        size = self.fmt.levels[idx].page_size
        flags = tuple(sorted((k, v) for k, v in p.items() if k not in ("ap", "pa", "kind")))
        res.mappings.append(Mapping(va=va, size=size, ap=p["ap"], pa=p["pa"], kind=p["kind"], level=idx,
                                    flags=flags))
        res.ptes[self.fmt.pte_name(idx)] += 1
