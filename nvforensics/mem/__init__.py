"""Memory access for the library: one tiny interface, a few backends.

Everything in nvforensics reads bytes through ``MemoryAccess.read(offset, n)``, which returns the
bytes or ``None`` when any part of the range is not in the image. Backends:

    RawFile   a flat image (vram.raw): file offset == address, or address = base + offset
    Sparse    an address space assembled from (start, bytes-like) regions: carved res_<pa>_<len>.bin files,
              a split VRAM capture (part A + tail), or any set of ranges
    ReadView  u64 / u32 / cstr over any of these, or over a Volatility layer through the plugins' adapter

RAM images are Volatility's business (LiME, Intel layers); the library reads RAM only through a Volatility layer
handed to it by a plugin. VRAM comes from the acquisition (nvforensics.acq) — "reads zero" and "not acquired" must
stay distinct, which is why an absent range returns None rather than zero bytes.
"""
from __future__ import annotations

import bisect
import glob
import mmap
import os
import re
import struct
from pathlib import Path
from typing import Protocol, Sequence, runtime_checkable


@runtime_checkable
class MemoryAccess(Protocol):
    def read(self, offset: int, n: int) -> bytes | None:
        """Bytes at [offset, offset+n) or None if any byte is not in the image."""
        ...

    def regions(self) -> Sequence[tuple[int, int]]:
        """Covered address ranges as sorted, non-overlapping [start, end)."""
        ...


class _Region:
    __slots__ = ("start", "end", "buf", "buf_off")

    def __init__(self, start: int, buf, buf_off: int = 0, length: int | None = None):
        self.start = start
        self.buf = buf
        self.buf_off = buf_off
        n = len(buf) - buf_off if length is None else length
        if buf_off < 0 or n < 0 or buf_off + n > len(buf):
            raise ValueError(f"region {start:#x}+{n:#x} needs buffer bytes [{buf_off:#x}, {buf_off + n:#x}) of "
                             f"{len(buf):#x}")
        self.end = start + n


class Sparse:
    """Address space made of regions; reads never cross a gap."""

    def __init__(self, regions: Sequence[tuple[int, object]] | None = None):
        self._regions: list[_Region] = []
        self._starts: list[int] = []
        self._mmaps: list[mmap.mmap] = []
        for start, buf in regions or []:
            self.add(start, buf)

    def add(self, start: int, buf, buf_off: int = 0, length: int | None = None) -> None:
        r = _Region(start, buf, buf_off, length)
        i = bisect.bisect_left(self._starts, r.start)
        for o in self._regions[max(0, i - 1):i + 1]:           # only the neighbours can overlap a sorted list
            if r.start < o.end and o.start < r.end:
                raise ValueError(f"region {r.start:#x}-{r.end:#x} overlaps {o.start:#x}-{o.end:#x}")
        self._regions.insert(i, r)
        self._starts.insert(i, r.start)

    def regions(self) -> list[tuple[int, int]]:
        return [(r.start, r.end) for r in self._regions]

    def size(self) -> int:
        return self._regions[-1].end if self._regions else 0

    def _find(self, offset: int) -> _Region | None:
        i = bisect.bisect_right(self._starts, offset) - 1
        if i < 0:
            return None
        r = self._regions[i]
        return r if r.start <= offset < r.end else None

    def read(self, offset: int, n: int) -> bytes | None:
        if n < 0:
            raise ValueError("negative length")
        if n == 0:
            return b""
        r = self._find(offset)
        if r is None or offset + n > r.end:
            return None
        s = r.buf_off + (offset - r.start)
        return bytes(r.buf[s:s + n])

    def contains(self, offset: int, n: int) -> bool:
        r = self._find(offset)
        return r is not None and offset + n <= r.end

    def close(self) -> None:
        for m in self._mmaps:
            try:
                m.close()
            except Exception:
                pass
        self._mmaps.clear()

    # ------------------------------------------------------------ constructors
    @classmethod
    def from_region_files(cls, directory: str | Path, pattern: str = "res_*.bin") -> "Sparse":
        """Load split capture regions named res_<hexpa>_<hexlen>.bin."""
        sp = cls()
        for f in sorted(glob.glob(os.path.join(str(directory), pattern))):
            m = re.match(r"res_([0-9a-fA-F]+)_([0-9a-fA-F]+)\.bin$", os.path.basename(f))
            if not m:
                continue
            start, declared = int(m.group(1), 16), int(m.group(2), 16)
            mm = _mmap_file(f)
            if len(mm) != declared:
                raise ValueError(f"{f}: {len(mm):#x} bytes, the name declares {declared:#x}")
            sp._mmaps.append(mm)
            sp.add(start, mm)
        if not sp._regions:
            raise FileNotFoundError(f"no {pattern} files in {directory}")
        return sp


class RawFile(Sparse):
    """A flat image: address = base + file offset."""

    def __init__(self, path: str | Path, base: int = 0):
        super().__init__()
        self.path = str(path)
        mm = _mmap_file(self.path)
        self._mmaps.append(mm)
        self.add(base, mm)


def open_image(path: str | Path, base: int = 0) -> Sparse:
    """A VRAM image: a directory of res_<pa>_<len>.bin regions, or a flat file."""
    p = Path(path)
    if p.is_dir():
        return Sparse.from_region_files(p)
    return RawFile(p, base)


class ReadView:
    """Typed reads over any read(addr, n) -> bytes | None. None means unreadable (never zeros)."""

    def __init__(self, mem):
        self.mem = mem

    def read(self, va: int, n: int) -> bytes | None:
        return self.mem.read(va, n)

    def is_valid(self, va: int, n: int = 1) -> bool:
        return self.read(va, n) is not None

    def u64(self, va: int) -> int | None:
        b = self.read(va, 8)
        return None if b is None else struct.unpack("<Q", b)[0]

    def u32(self, va: int) -> int | None:
        b = self.read(va, 4)
        return None if b is None else struct.unpack("<I", b)[0]

    def cstr(self, va: int, maxlen: int = 64) -> str | None:
        """NUL-terminated string at va: "" for a NULL pointer, None when its first byte is unreadable. Read 8 bytes
        at a time so a string at a page end does not fault the rest (v17), then byte by byte where 8 do not fit; a
        string cut by unreadable memory is returned as far as it was read."""
        if not va:
            return ""
        out = bytearray()
        while len(out) < maxlen:
            b = self.read(va + len(out), 8)
            if b is None:
                b = self.read(va + len(out), 1)
                if b is None:
                    break
            if b"\0" in b:
                out += b.split(b"\0", 1)[0]
                break
            out += b
        if not out and self.read(va, 1) is None:
            return None
        return out[:maxlen].decode("ascii", errors="replace")


def _mmap_file(path: str) -> mmap.mmap:
    with open(path, "rb") as f:
        size = os.fstat(f.fileno()).st_size
        if size == 0:
            raise ValueError(f"{path}: empty file")
        return mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
