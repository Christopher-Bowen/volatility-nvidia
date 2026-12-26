"""NVOC object identity and casts, from the objects themselves.

NVOC lays out a derived object (VideoMemory) as its own `__nvoc_rtti` pointer at +0 followed by its embedded bases
(StandardMemory -> Memory -> RmResource -> RsResource -> Object), each of which also starts with an `__nvoc_rtti`.
__nvoc_initRtti points every one of those at the class's RTTI for that relative (g_*_nvoc.c):

    __nvoc_rtti_VideoMemory_VideoMemory   = { pClassDef = &__nvoc_class_def_VideoMemory, offset = 0 }
    __nvoc_rtti_VideoMemory_RsResource    = { pClassDef = &__nvoc_class_def_RsResource,  offset = offsetof(..RsResource) }
    __nvoc_castinfo_VideoMemory.relatives = { every one of those RTTIs }

So from an RsResource* alone (as NVOC's own dynamic cast does):

    rs_off   = (*(pResource + __nvoc_rtti)).offset          the RsResource RTTI's offset
    object   = pResource - rs_off                           the most-derived object
    classdef = (*(object + 0)).pClassDef                    its own RTTI (offset 0) -> classId, size, name
    base_off = ISF __nvoc_base_* chain of <name> down to the wanted base (Memory, ...)

The NVOC_CASTINFO in the image supplies an independent check of base offsets
and a fallback for classes absent from the symbol file. The reader resolves
class IDs from the image. The v17 table supports legacy CSV formatting.

Use the most-derived object's RTTI for the class definition. The embedded
RsResource has its own definition. If the RTTI chain is unreadable, a bounded
backward scan checks canonical pointers from the stored words because Volatility
may mask their upper bits when presenting a pointer.

Cache a cast only after it succeeds. Each subsequent object must have the same
RTTI pointer at its most-derived base. Count mismatches in rtti_mismatch and
skip those casts. Retry direct RTTI lookup per object, but perform the 4 KiB
fallback scan at most once per class. The relatives_cut count reports arrays
that exceed the traversal limit.

An unreadable own RTTI leaves this object's identity unverified. Refuse its cast
and count it in `failures`, independently of readable RTTI mismatches.

Reads go through nvforensics.vol.reader.Reader (layouts from Volatility's symbol table, bytes through its layer).
"""
from __future__ import annotations

import collections
from dataclasses import dataclass

from ..addr import is_kernel


@dataclass(frozen=True)
class ClassInfo:
    class_id: int
    name: str
    size: int
    rs_off: int                       # RsResource inside the derived object
    cdef: int                         # VA of the class's NVOC_CLASS_DEF
    how: str                          # rtti | scan
    rtti: int = 0                     # VA of the class's own RTTI (offset 0): what every object of it starts with


class Unreadable(Exception):
    pass


class Nvoc:
    _SCAN_MAX_BACK = 0x1000           # Maximum backward scan distance in bytes
    _SCAN_MAX_CLASS = 0x10000         # Upper bound for NVOC_CLASS_INFO.size
    _MAX_RELATIVES = 64

    def __init__(self, r):
        """r: nvforensics.vol.reader.Reader over the kernel layer (bytes and the nvidia layouts)."""
        self.sp = r
        self.isf = r
        isf = r
        f = isf.field_offset
        self.o_rtti_cdef = f("NVOC_RTTI", "pClassDef")
        self.o_rtti_off = f("NVOC_RTTI", "offset")
        self.o_cdef_info = f("NVOC_CLASS_DEF", "classInfo")
        self.o_cdef_cast = f("NVOC_CLASS_DEF", "pCastInfo")
        self.o_ci_size = f("NVOC_CLASS_INFO", "size")
        self.o_ci_id = f("NVOC_CLASS_INFO", "classId")
        # 595+: classId:24 shares its u32 with visibility:2 (prelude.h:243-253); read the word, keep classId's bits
        bits = isf.bitfield("NVOC_CLASS_INFO", "classId")
        if bits is not None and bits[2] != 4:
            raise ValueError(f"NVOC_CLASS_INFO.classId is a bitfield in a {bits[2]}-byte word; the class id is read "
                             "from a u32")
        self.ci_id_bits = bits[:2] if bits else None
        # Absent when the build lacks NV_PRINTF_STRINGS_ALLOWED; then names are "" and bases match by size.
        self.o_ci_name = f("NVOC_CLASS_INFO", "name") if isf.has_field("NVOC_CLASS_INFO", "name") else None
        self.o_cast_n = f("NVOC_CASTINFO", "numRelatives")
        self.o_cast_rel = f("NVOC_CASTINFO", "relatives")
        self.o_rs_rtti = f("RsResource", "__nvoc_rtti")
        self.classes: dict[int, ClassInfo] = {}                   # class id -> identity (first success)
        self.relatives: dict[int, dict[str, int]] = {}            # class id -> {base name: offset} from castinfo
        self._cast: dict[tuple[int, str], tuple[int, int | None]] = {}
        self.failures: collections.Counter = collections.Counter()    # (class id, base) -> objects not cast
        self.disagree: collections.Counter = collections.Counter()    # (class, base, image off, isf off) -> 1
        self.rtti_mismatch: collections.Counter = collections.Counter()   # (class id, base) -> objects whose own
        #                                                               RTTI is not their class's: not cast
        self.relatives_cut: dict[int, int] = {}                       # class id -> numRelatives beyond the cap
        self._scanned: set[int] = set()                               # class ids whose backward scan found nothing

    # -------------------------------------------------------------- reads
    def _required_kptr(self, va: int) -> int:
        v = self._kptr(va)
        if v is None:
            raise Unreadable(va)
        return v

    def _u32(self, va: int) -> int:
        v = self.sp.u32(va)
        if v is None:
            raise Unreadable(va)
        return v

    def _kptr(self, va: int) -> int | None:
        """Canonical kernel pointer stored at va, or None (unreadable, NULL or not a kernel address)."""
        v = self.sp.u64(va)
        if not v or not is_kernel(v, self.sp.virtual_bits):
            return None
        return v

    def _classdef(self, cdef: int) -> tuple[int, int, str]:
        info = cdef + self.o_cdef_info
        size = self._u32(info + self.o_ci_size)
        cid = self._u32(info + self.o_ci_id)
        if self.ci_id_bits:
            start, end = self.ci_id_bits
            cid = (cid & ((1 << end) - 1)) >> start
        name = ""
        if self.o_ci_name is not None:
            name, cut = self.sp.cstr_cut_at(self._required_kptr(info + self.o_ci_name))
            if name is None or cut:           # unreadable, or cut by unreadable memory: not the class's name
                raise Unreadable(info + self.o_ci_name)
        return cid, size, name

    # -------------------------------------------------------------- identity
    def object_class(self, obj: int) -> tuple[int, int, str] | None:
        """(class id, size, name) of an NVOC object whose own RTTI is at +0 (offset 0, as __nvoc_initRtti writes it),
        or None when obj does not start like one."""
        try:
            r = self._kptr(obj)
            if r is None or self._u32(r + self.o_rtti_off) != 0:
                return None
            cdef = self._kptr(r + self.o_rtti_cdef)
            return None if cdef is None else self._classdef(cdef)
        except Unreadable:
            return None

    def identify(self, p_resource: int, class_id: int) -> ClassInfo | None:
        ci = self.classes.get(class_id)
        if ci is not None:
            return ci
        routes = (self._by_rtti,) if class_id in self._scanned else (self._by_rtti, self._by_scan)
        for route in routes:
            try:
                ci = route(p_resource, class_id)
            except Unreadable:
                ci = None
            if ci is not None:
                break
        if ci is None:
            if len(routes) == 2:
                self._scanned.add(class_id)     # the 4 KiB scan runs once per class, the RTTI route per object
            return None
        self.classes[class_id] = ci
        self._check_against_isf(ci)
        return ci

    def _by_rtti(self, p_resource: int, class_id: int) -> ClassInfo | None:
        r_rs = self._kptr(p_resource + self.o_rs_rtti)
        if r_rs is None:
            return None
        rs_off = self._u32(r_rs + self.o_rtti_off)
        obj = p_resource - rs_off
        r_obj = self._kptr(obj)                    # the most-derived object's own RTTI (__nvoc_rtti at +0)
        if r_obj is None or self._u32(r_obj + self.o_rtti_off) != 0:
            return None
        cdef = self._kptr(r_obj + self.o_rtti_cdef)
        if cdef is None:
            return None
        cid, size, name = self._classdef(cdef)
        if cid != class_id or not size or size > self._SCAN_MAX_CLASS or rs_off >= size:
            return None
        return ClassInfo(class_id=cid, name=name, size=size, rs_off=rs_off, cdef=cdef, how="rtti", rtti=r_obj)

    def _by_scan(self, p_resource: int, class_id: int) -> ClassInfo | None:
        """Look for the class's offset-zero RTTI within its declared size, checking canonical pointers."""
        for p in range(p_resource, p_resource - self._SCAN_MAX_BACK - 1, -8):
            if self.sp.u64(p) is None:
                break
            rp = self._kptr(p)
            if rp is None:
                continue
            cdef = self._kptr(rp + self.o_rtti_cdef)
            off = self.sp.u32(rp + self.o_rtti_off)
            if cdef is None or off is None:
                continue
            try:
                cid, size, name = self._classdef(cdef)
            except Unreadable:
                continue
            if size == 0 or size > self._SCAN_MAX_CLASS or off >= size:
                continue
            if cid == class_id and off == 0 and p_resource - p < size:
                return ClassInfo(class_id=cid, name=name, size=size, rs_off=p_resource - p, cdef=cdef, how="scan",
                                 rtti=rp)
        return None

    def classdef(self, cdef: int) -> tuple[int, int, str]:
        """(class id, size, name) of the NVOC_CLASS_DEF at cdef (595+: classId by its bits; name "" when the build keeps
        none). Raises Unreadable."""
        return self._classdef(cdef)

    def castinfo(self, cdef: int, on_cut=None) -> tuple[list[tuple[int, int, int]], int]:
        """([(RTTI address, that RTTI's pClassDef, its offset)] in NVOC_CASTINFO's order, relatives past
        _MAX_RELATIVES not read). The class itself is one of them (offset 0, its own class def). From 575 each RTTI
        sits inside a metadata block; the pointers are what the castinfo holds either way. on_cut(n) is told how many
        relatives are past the cap before any is read (so a castinfo unreadable further on still counts them).
        Raises Unreadable."""
        cast = self._required_kptr(cdef + self.o_cdef_cast)
        n = self._u32(cast + self.o_cast_n)
        if n > self._MAX_RELATIVES and on_cut is not None:
            on_cut(n - self._MAX_RELATIVES)
        out = []
        for i in range(min(n, self._MAX_RELATIVES)):
            rel = self._required_kptr(cast + self.o_cast_rel + 8 * i)
            out.append((rel, self._required_kptr(rel + self.o_rtti_cdef),
                        self._u32(rel + self.o_rtti_off)))
        return out, max(0, n - self._MAX_RELATIVES)

    def castinfo_slots(self, cdef: int) -> list[int]:
        """The address of each NVOC_CASTINFO.relatives[i] slot castinfo() reads: where the class def's pointers to its
        relatives' RTTIs are stored. Each slot holds an RTTI address, so a scan for anchors finds one in it; the
        object scan treats every slot as not an object. Raises Unreadable."""
        cast = self._required_kptr(cdef + self.o_cdef_cast)
        n = min(self._u32(cast + self.o_cast_n), self._MAX_RELATIVES)
        return [cast + self.o_cast_rel + 8 * i for i in range(n)]

    def _castinfo(self, ci: ClassInfo) -> dict[str, int] | None:
        """{relative class name: offset in the derived object} from the class's NVOC_CASTINFO, or None."""
        if ci.class_id in self.relatives:
            return self.relatives[ci.class_id]
        try:
            rels, _cut = self.castinfo(ci.cdef, lambda cut: self.relatives_cut.__setitem__(ci.class_id, cut))
            out: dict[str, int] = {}
            for _rtti, rcdef, off in rels:
                _, size, name = self._classdef(rcdef)
                out.setdefault(name or f"#size={size}", off)
        except Unreadable:
            return None
        self.relatives[ci.class_id] = out
        return out

    def _check_against_isf(self, ci: ClassInfo) -> None:
        """Every relative the image lists must sit where the ISF's __nvoc_base_* chain puts it."""
        if not ci.name or not self.isf.has_type(ci.name):
            return
        rel = self._castinfo(ci)
        if rel is None:
            return
        isf = {ci.name: 0, **{b: o for b, o in reversed(self.isf.nvoc_chain(ci.name))}}
        for base, off in rel.items():
            want = isf.get(base)
            if want != off:
                self.disagree[(ci.name, base, off, want)] += 1
        if rel.get("RsResource", ci.rs_off) != ci.rs_off:
            self.disagree[(ci.name, "RsResource(rtti)", ci.rs_off, rel.get("RsResource"))] += 1

    # -------------------------------------------------------------- casts
    def cast(self, p_resource: int, class_id: int, base: str = "Memory") -> int | None:
        """Address of the `base` base of the object whose RsResource is at p_resource, or None (not that kind of
        object, or unresolved; unresolved objects are counted in `failures`)."""
        key = (class_id, base)
        offs = self._cast.get(key)
        if offs is None:
            ci = self.identify(p_resource, class_id)
            if ci is None:
                self.failures[key] += 1
                return None
            disagrees = any(k[0] == ci.name for k in self.disagree)
            if ci.name and self.isf.has_type(ci.name) and not disagrees:
                boff = self.isf.nvoc_base_offset(ci.name, base)
            else:
                # no ISF layout for the class, or the image's castinfo disagrees with the ISF for it: both offsets
                # then come from the image (never one from each)
                rel = self._castinfo(ci)
                if rel is None:
                    self.failures[key] += 1
                    return None
                if self.o_ci_name is None and self.isf.has_type(base):
                    boff = rel.get(f"#size={self.isf.sizeof(base)}")
                else:
                    boff = rel.get(base)
            offs = (ci.rs_off, boff, ci.rtti)
            self._cast[key] = offs
        rs_off, boff, rtti = offs
        if boff is None:
            return None
        own = self.sp.u64(p_resource - rs_off)             # this object's own RTTI, not only its class's first
        if own is None:
            self.failures[key] += 1
            return None
        if own != rtti:
            self.rtti_mismatch[key] += 1
            return None
        return p_resource - rs_off + boff

    def name_of(self, class_id: int) -> str | None:
        ci = self.classes.get(class_id)
        return ci.name if ci else None
