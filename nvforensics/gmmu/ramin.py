"""The instance block's page-directory base and address limit, decoded one way for every reader:
the instance-block sweep (gmmu.instblk, numpy columns) and the channel decoder
(channels.instance, one block's bytes) both take their fields, enums and composition from here.

Everything comes from the tag's generated RAMIN table (gmmu.fmt.ramin_fields: dev_ram.h at the tag), and the
composition is RM's own, cited at 570.133.07 (c5e439f):

    PDB    kgmmuInstBlkPageDirBaseGet_GP100 (kern_gmmu_gp100.c:154-178) writes
             PAGE_DIR_BASE_LO = NvU64_LO32(pa >> NV_RAMIN_BASE_SHIFT)   and   PAGE_DIR_BASE_HI = NvU64_HI32(pa),
           each through SF_NUM (masked to the field, placed at its in-word shift); so
             pa = (LO << BASE_SHIFT) | (HI << 32).
           TARGET is RM's aperture: VID_MEM, SYS_MEM_COHERENT or SYS_MEM_NONCOHERENT, the table's enum; any other
           value is not one RM writes.
    LIMIT  kgmmuInstBlkVaLimitGet_GP100 (kern_gmmu_gp100.c:89-102) writes one 64-bit word at ADR_LIMIT_LO,
             (vaLimit & ((SF_SHIFTMASK(HI) << 32) | SF_SHIFTMASK(LO))) | 0xfff,
           with HI the next dword (ct_assert, :89); so the limit is the two dwords masked in place (the low 0xfff
           RM sets is not part of it).
    STRIDE kfifoGetInstMemInfo_GM107 (kernel_fifo_gm107.c:321-322) aligns instance memory to 1 << NV_RAMIN_BASE_SHIFT,
           so a block starts on that boundary and the sweep steps by it.

The 32 is NvU64_HI32/LO32's split of a 64-bit value, not a layout. A field that spans two dwords, a TARGET enum
missing, or an ADR_LIMIT pair not in consecutive dwords is refused by name (RaminUnsupported) before any block is read.
"""
from __future__ import annotations

import numpy as np

HI32 = 32                     # NvU64_HI32 / NvU64_LO32: the split of a 64-bit value into two NvU32 halves
TARGETS = {"VID_MEM": "VID", "SYS_MEM_COHERENT": "SYS_COH", "SYS_MEM_NONCOHERENT": "SYS_NONCOH"}


class RaminUnsupported(ValueError):
    """The tag's RAMIN table has a shape this decoder cannot read (RAMIN_UNSUPPORTED)."""
    code = "RAMIN_UNSUPPORTED"


def _refuse(what: str):
    raise RaminUnsupported(f"RAMIN_UNSUPPORTED: {what}")


def dword_field(rf: dict, name: str) -> tuple[int, int, int]:
    """(dword index, in-word shift, width) of an absolute [hi, lo] RAMIN field, refused when it spans dwords."""
    if name not in rf:
        _refuse(f"the RAMIN table has no {name}")
    hi, lo = rf[name]
    if not 0 <= lo <= hi:
        _refuse(f"{name} is [{hi}, {lo}]")
    if hi // 32 != lo // 32:
        _refuse(f"{name} [{hi}, {lo}] spans dwords")
    return lo // 32, lo % 32, hi - lo + 1


def mask(width: int) -> int:
    return (1 << width) - 1


class Ramin:
    """The decode of one tag's RAMIN table (VER2: Pascal to Blackwell's base PDB)."""

    def __init__(self, rf: dict):
        self.rf = rf
        for k in ("BASE_SHIFT",):
            if not isinstance(rf.get(k), int):
                _refuse(f"the RAMIN table has no {k}")
        self.base_shift = rf["BASE_SHIFT"]
        self.stride = 1 << self.base_shift                      # kfifoGetInstMemInfo_GM107: the block alignment
        self.target = dword_field(rf, "PAGE_DIR_BASE_TARGET")
        self.lo = dword_field(rf, "PAGE_DIR_BASE_LO")
        self.hi = dword_field(rf, "PAGE_DIR_BASE_HI")
        self.new_fmt = dword_field(rf, "USE_NEW_PT_FORMAT")
        self.big = dword_field(rf, "BIG_PAGE_SIZE")
        self.lim_lo = dword_field(rf, "ADR_LIMIT_LO")
        self.lim_hi = dword_field(rf, "ADR_LIMIT_HI")
        if self.lim_hi[0] != self.lim_lo[0] + 1:              # kern_gmmu_gp100.c:89, one 64-bit word
            _refuse(f"ADR_LIMIT_HI (dword {self.lim_hi[0]}) does not follow ADR_LIMIT_LO (dword {self.lim_lo[0]})")
        self.targets: dict[int, str] = {}
        for k, name in TARGETS.items():
            v = rf.get(f"PAGE_DIR_BASE_TARGET_{k}")
            if not isinstance(v, int):
                _refuse(f"the RAMIN table has no PAGE_DIR_BASE_TARGET_{k}")
            if v in self.targets:
                _refuse(f"PAGE_DIR_BASE_TARGET_{k} and _{[a for a, b in TARGETS.items() if b == self.targets[v]][0]} "
                        f"are both {v}")
            self.targets[v] = name
        self.vid = rf["PAGE_DIR_BASE_TARGET_VID_MEM"]
        self.new_fmt_true = rf.get("USE_NEW_PT_FORMAT_TRUE")
        self.big64 = rf.get("BIG_PAGE_SIZE_64KB")
        if not isinstance(self.new_fmt_true, int) or not isinstance(self.big64, int):
            _refuse("the RAMIN table has no USE_NEW_PT_FORMAT_TRUE / BIG_PAGE_SIZE_64KB")

    @staticmethod
    def word(words, dw: int):
        """Dword `dw` of a block: a Python int from a sequence of dwords (or one row), a uint64 column from a 2-D
        numpy array of rows of dwords (so the 64-bit compositions below cannot wrap)."""
        if getattr(words, "ndim", 0) == 2:
            return words[:, dw].astype(np.uint64)
        return int(words[dw])

    @classmethod
    def get(cls, words, f: tuple[int, int, int]):
        """The field's value from dword-indexed `words` (see `word`)."""
        dw, shift, width = f
        return (cls.word(words, dw) >> shift) & mask(width)

    def pdb(self, lo, hi):
        """RM's PDB address from the LO and HI field values (ints, or numpy uint64 columns)."""
        return (lo << self.base_shift) | (hi << HI32)

    def limit(self, words):
        """The address limit as RM wrote it, masked in place: ints or numpy uint64 columns."""
        dlo, slo, wlo = self.lim_lo
        dhi, shi, whi = self.lim_hi
        lo, hi = self.word(words, dlo), self.word(words, dhi)
        return ((hi & (mask(whi) << shi)) << HI32) | (lo & (mask(wlo) << slo))

    def words_of(self, data: bytes) -> list[int]:
        """A block's bytes as little-endian dwords (the instance block is a dword array, dev_ram.h)."""
        n = len(data) // 4
        return list(np.frombuffer(data[:4 * n], dtype="<u4").tolist())
