"""The image side of the NVOC object scan (nvforensics.scan.nvoc), through Volatility.

    ObjScan(reader, phys_layer, module_symbols, direct_map=None)
    .class_table()          the classes to look for, from the image: the nvidia module's own symbol table names every
                            NVOC class def (__nvoc_class_def_<Class>); each is read by nvforensics.vol.nvoc.Nvoc (the
                            one reader of class defs: class id by its bits from 595, size, name, castinfo); the ISF
                            gives each class's __nvoc_pbase_* members (Reader.nvoc_pbase). The module's own
                            __nvoc_rtti_<C>_<R> symbols, where present (570 and before), are checked against the
                            castinfo (`notes`). The physical address of every castinfo slot is kept: an anchor there is
                            a class def's pointer, never an object.
    .hints(listed)          physical address -> address of every object the walk lists
    .scan(table, regions)   every anchor in the physical layer's `regions` (read in chunks through Volatility),
                            assessed (nvoc.assess): the bytes to the end of the anchor's page, the object's address
                            from its pbase pointers (or the walk's / the direct-map alias, checked), the checks on the
                            bytes at that address through the kernel layer, and whether it maps back to the anchor
    .describe(found, listed)   for resources, check the RsResource.pResourceRef backlink and report
                            the handle, class ID and client. For clients, report the handle, activity
                            flag, process ID and name.
    .memory_of(f, walker)   a Memory object's descriptor as the walk reads one (RmWalker.memory_info: aperture, size,
                            pteArray runs), for an object the walk does not list
    .why_missing(va, ...)   for an object the walk lists and the scan did not find: what is at its address

Layouts come from the nvidia ISF loaded as a Volatility symbol table (nvforensics.vol.reader.Reader); no offset is
written here.
"""
from __future__ import annotations

import collections
import time
from typing import Callable, Iterator, Optional

from volatility3.framework import exceptions

from ..addr import canon
from ..anomalies import coded
from ..host.uva import PAGE
from ..scan import nvoc
from . import bulk
from .nvoc import Nvoc, Unreadable
from .reader import Reader

CDEF = "__nvoc_class_def_"               # the generated symbol of every NVOC class def (g_*_nvoc.c)
RTTI = "__nvoc_rtti_"                    # __nvoc_rtti_<Class>_<Relative> (g_*_nvoc.c up to 570)


class ObjScan:
    CHUNK = 16 << 20                     # bytes per physical read

    def __init__(self, r: Reader, phys_layer: str, module_symbols: dict[str, int], direct_map: Optional[int] = None):
        self.r = r
        self.ctx, self.kernel, self.phys = r.context, r.layer, phys_layer
        self.nv = Nvoc(r)
        self.syms = module_symbols
        self.direct_map = direct_map
        self.notes: collections.Counter = collections.Counter()       # what the class table says, counted
        self.anomalies: list = []                                     # what limits the scan, coded, by class
        self.stats: dict = {}

    # ------------------------------------------------------------------------------------------ the class table
    def class_table(self) -> nvoc.ClassTable:
        cdefs = {n[len(CDEF):]: canon(a, self.r.virtual_bits) for n, a in self.syms.items() if n.startswith(CDEF)}
        if not cdefs:
            self.notes[f"no {CDEF}* in the nvidia module's symbol table"] += 1
        by_cdef = {a: n for n, a in cdefs.items()}
        classes, slots = [], set()
        for name, cdef in sorted(cdefs.items()):
            c = self._class(name, cdef, by_cdef)
            if c is not None:
                classes.append(c)
                slots.update(pa for pa in map(self._translate, self.nv.castinfo_slots(cdef)) if pa is not None)
        table = nvoc.ClassTable(classes, castinfo=slots)
        self.stats["castinfo_slots"] = len(table.castinfo)
        for name, why in table.left_out:
            self.anomalies.append(coded("SCAN_CLASS_LEFT_OUT", f"{name}: {why}"))
        return table

    def _class(self, name: str, cdef: int, by_cdef: dict[int, str]) -> Optional[nvoc.NvocClass]:
        try:
            cid, size, info_name = self.nv.classdef(cdef)
            if not nvoc.WORD <= size <= nvoc.MAX_OBJECT_SIZE:
                self.anomalies.append(coded("SCAN_CLASS_LEFT_OUT", f"{name}: class size {size} is outside "
                                           f"{nvoc.WORD}..{nvoc.MAX_OBJECT_SIZE} bytes"))
                return None
            rels, cut = self.nv.castinfo(cdef)
        except Unreadable as e:
            self.anomalies.append(coded("SCAN_CLASS_LEFT_OUT", f"{name}: class def or castinfo unreadable at "
                                                               f"{int(e.args[0]):#x}"))
            return None
        if info_name and info_name != name:
            self.notes["NVOC_CLASS_INFO.name differs from the symbol's class name"] += 1
        if cut:
            self.anomalies.append(coded("SCAN_CLASS_LEFT_OUT", f"{name}: {len(rels) + cut} relatives, {cut} past the "
                                                               f"reader's cap of {len(rels)}"))
            return None
        rel = [nvoc.Relative(rtti=r, cdef=c, offset=o, name=by_cdef.get(c, "")) for r, c, o in rels]
        for x in rel:
            sym = self.syms.get(f"{RTTI}{name}_{x.name}") if x.name else None
            if sym is None:
                continue
            sym = canon(sym, self.r.virtual_bits)
            if sym == x.rtti:
                self.notes["module RTTI symbol = castinfo"] += 1
            else:
                self.anomalies.append(coded("SCAN_RTTI_SYMBOL_DIFFERS", f"{RTTI}{name}_{x.name} is {sym:#x}; "
                                                                        f"{name}'s castinfo holds {x.rtti:#x}"))
        pbase = []
        if self.r.has_type(name):
            if self.r.sizeof(name) != size:
                self.anomalies.append(coded("SCAN_ISF_SIZE_DIFFERS", f"{name}: {self.r.sizeof(name):#x} bytes in the "
                                                                     f"ISF, {size:#x} in the image"))
            else:
                offs = {x.name: x.offset for x in rel if x.name}
                for moff, base in self.r.nvoc_pbase(name):
                    if base not in offs:
                        self.notes["pbase member names no relative in castinfo"] += 1
                        continue
                    pbase.append((moff, offs[base]))
        else:
            self.notes["class not in the ISF: no pbase layout"] += 1
        cls = nvoc.NvocClass(name=name, cdef=cdef, class_id=cid, size=size, relatives=tuple(rel),
                             pbase=tuple(sorted(pbase)))
        if cls.layout_error:
            self.anomalies.append(coded("SCAN_CLASS_LEFT_OUT", f"{name}: {cls.layout_error}"))
            return None
        return cls

    # ------------------------------------------------------------------------------------------ the scan
    def anchors(self, table: nvoc.ClassTable, regions: list[tuple[int, int]],
                progress: Optional[Callable[[float, str], None]] = None) -> Iterator[tuple[int, int]]:
        total = sum(b - a for a, b in regions) or 1
        done = 0
        self.stats.update(regions=len(regions), bytes=sum(b - a for a, b in regions))
        for pos, n in nvoc.chunks(regions, self.CHUNK):
            # Large physical reads otherwise remain in Volatility's entry-count
            # cache (512 * 16 MiB). Keep its normal cache for small tail reads.
            buf = (bulk.read(self.ctx.layers[self.phys], pos, n, pad=True) if n > 64 << 10
                   else self.ctx.layers.read(self.phys, pos, n, pad=True))
            yield from nvoc.anchor_hits(buf, pos, table)
            done += n
            if progress is not None:
                progress(100.0 * done / total, "Scanning physical memory for NVOC objects")

    def _read_va(self, va: int, n: int) -> bytes:
        """n bytes at va through the kernel's tables, zeros where nothing is mapped (nvoc.assess's read_va)."""
        try:
            return self.ctx.layers.read(self.kernel, va, n, pad=True)
        except exceptions.InvalidAddressException:
            return bytes(n)

    def _translate(self, va: int) -> Optional[int]:
        try:
            off, layer = self.ctx.layers[self.kernel].translate(va)
        except exceptions.InvalidAddressException:
            return None
        return off if layer == self.phys else None

    def hints(self, listed: nvoc.Listed) -> dict[int, int]:
        """Physical address -> object address of every object the walk lists (a client's RmClient; a resource's
        object, from its RsResource part and that part's RTTI offset), for objects whose pbase pointers lie past
        their first page (nvoc.assess)."""
        out = {}
        for va in listed.clients:
            pa = self._translate(va)
            if pa is not None:
                out[pa] = va
        for rs in listed.resources:
            w = self.nv._kptr(rs + self.nv.o_rs_rtti)                       # the part's own RTTI (through the ISF)
            off = None if not w else self.r.u32(w + self.nv.o_rtti_off)
            if off is None:
                continue
            pa = self._translate(rs - off)
            if pa is not None:
                out[pa] = rs - off
        return out

    def scan(self, table: nvoc.ClassTable, regions: list[tuple[int, int]], hints: Optional[dict[int, int]] = None,
             progress: Optional[Callable[[float, str], None]] = None) -> list[nvoc.Found]:
        t0 = time.monotonic()
        hints = hints or {}
        out = []
        for pa, anchor in self.anchors(table, regions, progress):
            cls = table.by_anchor[anchor]
            first = self.ctx.layers.read(self.phys, pa, max(8, min(cls.size, PAGE - pa % PAGE)), pad=True)
            if pa in table.castinfo:
                out.append(nvoc.at_castinfo(pa, cls, first))
                continue
            out.append(nvoc.assess(pa, cls, first, self._read_va, self._translate, self.direct_map, hints.get(pa),
                                   virtual_bits=self.r.virtual_bits))
        self.stats.update(anchors=len(out), seconds=round(time.monotonic() - t0, 1))
        return out

    # ------------------------------------------------------------------------------------------ what an object says
    def describe(self, found: list[nvoc.Found], listed: nvoc.Listed) -> None:
        """Fill `detail` of every object in place (not copies, not "va-unmapped": their addresses do not hold them):
        resources {"ref": "back" | "other" | "null" | "unreadable", "h", "class_id", "client_rs", "client_listed"}
        and the object's own ref's address (`ref_va`); clients {"h", "active", "pid", "name"}. Runs before
        nvoc.compare, which checks a listed resource by these facts."""
        r = self.r
        o_ref = r.field_offset("RsResource", "pResourceRef")
        o_pres = r.field_offset("RsResourceRef", "pResource")
        o_h = r.field_offset("RsResourceRef", "hResource")
        o_cid = r.field_offset("RsResourceRef", "internalClassId")
        o_pcl = r.field_offset("RsResourceRef", "pClient")
        o_hc = r.field_offset("RsClient", "hClient")
        o_act = r.field_offset("RsClient", "bActive") if r.has_field("RsClient", "bActive") else None
        for f in found:
            if not f.is_object or f.where in ("copy", "va-unmapped"):
                continue
            d = f.detail
            if f.cls.scope == "resource":
                rs = f.part_va("RsResource")
                ref = r.kernel_link(r.u64(rs + o_ref), "RsResource.pResourceRef", rs + o_ref)
                if ref is None or not ref:
                    d["ref"] = "unreadable" if ref is None else "null"
                    continue
                f.ref_va = ref                                       # its own ref, which compare checks by
                p = r.u64(ref + o_pres)
                d["ref"] = "unreadable" if p is None else ("back" if p == rs else "other")
                d["h"], d["class_id"] = r.u32(ref + o_h), r.u32(ref + o_cid)
                pc = r.kernel_link(r.u64(ref + o_pcl), "RsResourceRef.pClient", ref + o_pcl)
                if pc:
                    d["client_rs"] = pc
                    d["client_listed"] = pc in listed.clients_rs
                else:                                                # the ref names no client, or cannot say
                    d["client"] = "unreadable" if pc is None else "null"
            elif f.cls.scope == "client":
                rs = f.part_va("RsClient")
                d["h"] = r.u32(rs + o_hc)
                if o_act is not None:
                    b = r.read(rs + o_act, 1)
                    d["active"] = None if b is None else b[0]
                rm = f.part_va("RmClient")
                if rm is not None:
                    d["pid"] = r.get("RmClient", rm, "ProcID")
                    d["name"] = r.cstr("RmClient", rm, "name")

    def memory_of(self, f: nvoc.Found, walker):
        """walker.memory_info for a found Memory object (its class derives from Memory), or None: the descriptor as the
        walk reads one, through the same NVOC cast (its own RTTI checked). `walker` is an RmWalker kept apart from
        the one that listed the objects, so its counters do not mix with the walk's."""
        if f.cls.part("Memory") is None or not f.is_object or f.where:      # in place only (not a copy, mapped)
            return None
        return walker.memory_info(f.part_va("RsResource"), f.cls.class_id)

    def why_missing(self, va: int, table: nvoc.ClassTable, part: bool) -> str:
        """For an address the walk lists and the scan did not find. part: va is an RsResource part (resources);
        else the object itself (clients)."""
        obj = va
        if part:
            w = self.nv._kptr(va + self.nv.o_rs_rtti)
            off = None if not w else self.r.u32(w + self.nv.o_rtti_off)
            if off is None:
                return "the part's RTTI pointer is unreadable"
            obj = va - off
        if self._translate(obj) is None:
            return f"object {obj:#x} unmapped"
        w = self.r.u64(obj)
        if w is None:
            return f"object {obj:#x} unreadable"
        cls = table.by_anchor.get(w)
        if cls is not None:                    # the scan saw this anchor; what is there did not make it an object
            r_ok, r_n, p_ok, p_n = nvoc.check(cls, obj, self._read_va(obj, cls.size))
            return f"a {cls.name} anchor at {obj:#x}, but rtti {r_ok}/{r_n} and pbase {p_ok}/{p_n} there: not an object"
        return f"word at {obj:#x} is {w:#x}, no class's own RTTI"
