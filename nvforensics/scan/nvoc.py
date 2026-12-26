"""Find candidate NVOC objects and compare them with the Resource Manager walk.

nvforensics.vol.objscan supplies the bytes. The scanner uses the class
metadata and offsets associated with the selected driver. For an example
of the layout, see nvoc/rtti.h, __nvoc_initRtti in runtime.c and the
generated g_mem_nvoc.c in NVIDIA's 570.133.07 open kernel modules.

The first word of an object points to its class's runtime type information
(RTTI). At each relative's offset the scanner checks for the corresponding
RTTI address from NVOC_CASTINFO. Layouts that place RTTI at the start of
a metadata block use the same address for both. The __nvoc_pbase_<B>
members identify the object's base classes by their addresses.

An object is found by an anchor (an 8-byte-aligned word equal to a class's own RTTI address) and checked twice:
`rtti k/n` (every relative's RTTI at its offset) and `pbase k/m` (every ancestor pointer names this object). The
pbase pointers also give the object's address as the kernel holds it, whichever mapping it was allocated in (kmalloc's
direct map or vmalloc), so a scan of physical memory needs no reverse mapping. MEMORY_DESCRIPTOR is not an NVOC class
(no RTTI): it is reached from a found Memory object's pMemDesc, never scanned for.

States (a found anchor is one of them):
    intact       every relative's RTTI and every pbase pointer as NVOC wrote them
    damaged      the anchor and at least one pbase pointer name the object, something else differs (e.g. a freed
                 object whose middle the slab allocator reused)
    rtti-only    the class has no pbase layout (not in the ISF); every relative's RTTI holds and there are >= 2
    anchor-only  nothing but the anchor: not an object (a stored pointer to the RTTI; every castinfo slot, by its
                 address, whatever the checks say)

After __nvoc_objDelete in runtime.c releases an object, its anchor and some
of its pointers can remain until the memory is reused. A scan hit absent
from the walk is "not listed". The scanner cannot tell whether the object
was freed or simply unlinked.
"""
from __future__ import annotations

import collections
import struct
from dataclasses import dataclass, field
from typing import Iterable

import numpy as np

from ..addr import is_kernel

WORD = 8                                 # the anchor is one pointer, aligned as the allocator aligns every object
MAX_OBJECT_SIZE = 16 << 20                # Per-object read budget, not a hardware or ABI limit
M64 = 0xFFFFFFFFFFFFFFFF
OBJECT_STATES = ("intact", "damaged", "rtti-only")


@dataclass(frozen=True)
class Relative:
    rtti: int                            # address of the NVOC_RTTI
    cdef: int                            # its pClassDef
    offset: int                          # where that relative's part sits in the object
    name: str = ""                       # the relative's class name ("" when unknown)


@dataclass(frozen=True)
class NvocClass:
    name: str
    cdef: int                            # address of NVOC_CLASS_DEF
    class_id: int
    size: int                            # NVOC_CLASS_INFO.size
    relatives: tuple[Relative, ...]      # from NVOC_CASTINFO, in its order
    pbase: tuple[tuple[int, int], ...] = ()   # (member offset in the object, offset of the part it points to)

    @property
    def layout_error(self) -> str | None:
        if type(self.size) is not int or not WORD <= self.size <= MAX_OBJECT_SIZE:
            return f"class size must be {WORD}..{MAX_OBJECT_SIZE} bytes"
        offsets = [r.offset for r in self.relatives]
        offsets.extend(o for pair in self.pbase for o in pair)
        if any(type(o) is not int or not 0 <= o <= self.size - WORD for o in offsets):
            return "relative or pbase pointer lies outside the class"
        return None

    @property
    def own(self) -> Relative | None:
        """The class's own RTTI (offset 0, its own class def): the anchor."""
        return next((r for r in self.relatives if r.offset == 0 and r.cdef == self.cdef), None)

    def part(self, name: str) -> int | None:
        """Offset of the relative `name` in the object, or None when the class does not derive from it."""
        return next((r.offset for r in self.relatives if r.name == name), None)

    @property
    def castinfo_shaped(self) -> bool:
        """Whether a copy of the class's castinfo array passes its RTTI check: every relative's RTTI pointer sits in the
        castinfo as many 8-byte slots after the class's own as its offset in the object.
        Without a pbase layout such a class cannot tell its objects from a copy of that array."""
        own = self.own
        if own is None:
            return False
        k = self.relatives.index(own)
        n = len(self.relatives)
        return all(r.offset % WORD == 0 and 0 <= k + r.offset // WORD < n
                   and self.relatives[k + r.offset // WORD].rtti == r.rtti for r in self.relatives)

    @property
    def scope(self) -> str:
        """What the RM walk could list it as: "client" (an RsClient), "resource" (an RsResource), else "other"."""
        if self.part("RsClient") is not None:
            return "client"
        if self.part("RsResource") is not None:
            return "resource"
        return "other"


class ClassTable:
    """The classes the scan looks for, by anchor. `left_out`: (class, why) for each class it cannot look for.
    `castinfo`: the physical address of every castinfo slot (NVOC_CASTINFO.relatives[i], read from the image): each
    holds a relative's RTTI address, so the scan finds anchors there; none is an object (`at_castinfo`)."""

    def __init__(self, classes: Iterable[NvocClass], castinfo: Iterable[int] = ()):
        self.castinfo: frozenset[int] = frozenset(castinfo)
        self.classes: list[NvocClass] = []
        self.by_anchor: dict[int, NvocClass] = {}
        self.left_out: list[tuple[str, str]] = []
        for c in classes:
            if c.layout_error:
                self.left_out.append((c.name, c.layout_error))
                continue
            own = c.own
            if own is None:
                self.left_out.append((c.name, "no own RTTI (offset 0, its own class def) in its castinfo"))
                continue
            if own.rtti in self.by_anchor:
                self.left_out.append((c.name, f"its anchor is {self.by_anchor[own.rtti].name}'s too"))
                continue
            self.classes.append(c)
            self.by_anchor[own.rtti] = c
        self.anchors = np.array(sorted(self.by_anchor), dtype=np.uint64)
        self.lo = int(self.anchors[0]) if len(self.anchors) else 0
        self.hi = int(self.anchors[-1]) if len(self.anchors) else -1

    def __len__(self) -> int:
        return len(self.classes)


def at_castinfo(pa: int, cls: NvocClass, first: bytes) -> Found:
    """An anchor in a castinfo slot: a class def's pointer to a relative's RTTI, never an object, whatever the class's
    layout (a class without a pbase layout would otherwise pass its RTTI check on the slots that follow).
    Its RTTI count is read over the slot's page, as for every anchor-only hit."""
    f = Found(pa=pa, cls=cls, detail={"at": "castinfo"})
    f.rtti_ok, f.rtti_n, f.pbase_ok, f.pbase_n = check(cls, None, first)
    return f


def u64(b: bytes, off: int) -> int | None:
    if off < 0 or off + 8 > len(b):
        return None
    return struct.unpack_from("<Q", b, off)[0]


# ---------------------------------------------------------------------------------------------- finding
def anchor_hits(buf: bytes, base: int, table: ClassTable) -> list[tuple[int, int]]:
    """(address, anchor) for every WORD-aligned word of `buf` equal to a class's own RTTI address; `base` is the
    address of buf[0]. Alignment is by address, so a buffer may start anywhere."""
    if not len(table.anchors):
        return []
    skip = (-base) % WORD
    n = (len(buf) - skip) // WORD
    if n <= 0:
        return []
    a = np.frombuffer(buf, dtype="<u8", count=n, offset=skip)
    cand = np.flatnonzero((a >= np.uint64(table.lo)) & (a <= np.uint64(table.hi)))
    if not cand.size:
        return []
    vals = a[cand]
    keep = np.isin(vals, table.anchors)
    return [(base + skip + WORD * int(i), int(v)) for i, v in zip(cand[keep], vals[keep])]


def chunks(ranges: Iterable[tuple[int, int]], size: int) -> Iterable[tuple[int, int]]:
    """(start, length) pieces of each [a, b) range, each at most `size` bytes and ending on a WORD boundary by address
    (except at the range's end), so no aligned word straddles two pieces."""
    if size < WORD or size % WORD:
        raise ValueError(f"chunk size {size} is not a positive multiple of {WORD}")
    for a, b in ranges:
        pos = a
        while pos < b:
            end = min(b, pos + size - (pos % WORD))
            yield pos, end - pos
            pos = end


def object_va(cls: NvocClass, data: bytes, virtual_bits: int = 48) -> tuple[int | None, int]:
    """(the object's address as its pbase pointers name it, how many name it) from the object's bytes; (None, 0) when
    none does or two addresses tie."""
    votes: collections.Counter = collections.Counter()
    for m, part in cls.pbase:
        v = u64(data, m)
        if v is None or not is_kernel(v, virtual_bits):
            continue
        votes[(v - part) & M64] += 1
    if not votes:
        return None, 0
    ranked = votes.most_common(2)
    if len(ranked) > 1 and ranked[1][1] == ranked[0][1]:
        return None, 0
    return ranked[0]


def check(cls: NvocClass, va: int | None, data: bytes) -> tuple[int, int, int, int]:
    """(rtti ok, rtti n, pbase ok, pbase n) of the object whose bytes are `data` and whose address is `va` (pbase
    pointers are not checked without one). A word past the end of `data` counts as not ok."""
    r_ok = sum(1 for r in cls.relatives if u64(data, r.offset) == r.rtti)
    p_ok = 0 if va is None else sum(1 for m, part in cls.pbase if u64(data, m) == (va + part) & M64)
    return r_ok, len(cls.relatives), p_ok, len(cls.pbase)


def state_of(cls: NvocClass, r_ok: int, r_n: int, p_ok: int, p_n: int, votes: int) -> str:
    """votes: how many pbase pointers named the address (0: none did)."""
    if p_n:
        if votes == 0:
            return "anchor-only"
        return "intact" if (r_ok == r_n and p_ok == p_n) else "damaged"
    if r_n >= 2 and r_ok == r_n:
        return "rtti-only"
    return "anchor-only"


@dataclass
class Found:
    pa: int                              # where the anchor is (physical)
    cls: NvocClass
    va: int | None = None                # the object's address (see va_how)
    va_how: str = ""                     # "pbase" (its own pointers) | "walk" | "direct-map" (see assess)
    rtti_ok: int = 0
    rtti_n: int = 0
    pbase_ok: int = 0
    pbase_n: int = 0
    state: str = "anchor-only"
    where: str = ""                      # "" va maps to pa | "copy": va maps elsewhere | "va-unmapped"
    listed: str = ""                     # "client" | "resource" | "" (not listed, or not a kind the walk lists)
    detail: dict = field(default_factory=dict)
    ref_va: int | None = None            # a resource's own RsResource.pResourceRef (describe), checked against the walk

    @property
    def is_object(self) -> bool:
        return self.state in OBJECT_STATES and self.va is not None

    def part_va(self, name: str) -> int | None:
        off = self.cls.part(name)
        return None if off is None or self.va is None else self.va + off


def assess(pa: int, cls: NvocClass, first: bytes, read_va, translate, direct_map: int | None = None,
           hint: int | None = None, *, virtual_bits: int = 48) -> Found:
    """One anchor at `pa`. `first`: the bytes from pa to the end of its page (read physically; the next page may
    belong to another mapping). read_va(va, n) -> n bytes through the kernel's tables, zeros where nothing is mapped
    (as Volatility's padded reads: never None), so a read is made only at an address that maps to pa: the walk's or
    the direct-map alias (checked), or the object's own when its pointers name it (else it is a copy, read at the
    alias, checked);
    translate(va) -> the physical address, or None when unmapped; direct_map: the kernel's direct-map base; hint: the address the RM walk
    lists for the object at this physical address, if any.

    The object's address is what its pbase pointers name: read in `first`, or, when they lie past the first page,
    through the walk's address or the direct-map alias of pa (each used only if it maps to pa). A class without a
    pbase layout takes the walk's address or the alias as it is; when its castinfo array would pass its RTTI check
    (`castinfo_shaped`) an rtti-only hit at the alias cannot be told from a copy of that array, so it is not an object
    but counted apart (`rtti_only_unconfirmed`). An anchor-only hit has no address. Both checks then run on the bytes at the address, so
    an object in a vmalloc mapping is read as the kernel sees it.

    When the address the pointers name does not map to pa, the bytes here are a copy of an object that lives
    elsewhere ("copy"), or of one whose mapping is gone ("va-unmapped": e.g. a freed vmalloc area); either is accepted
    only intact and named by >= 2 pointers, else the hit is anchor-only (memory full of pointers, such as the castinfo
    arrays, can make one pointer agree by chance). Neither is matched to the walk (`compare`): the walk lists by pointer
    value, so it can list an address that maps nowhere, but such an address does not hold the object. Limit: an
    object the walk does not list, outside the direct map, whose pbase pointers all lie past its first page, stays
    anchor-only."""
    if cls.layout_error:
        raise ValueError(cls.layout_error)
    f = Found(pa=pa, cls=cls)
    va, votes = object_va(cls, first, virtual_bits)
    how = "pbase" if va is not None else ""
    data = None
    if va is None:
        alias = None if direct_map is None else (direct_map + pa) & M64
        for cand, label in ((hint, "walk"), (alias, "direct-map")):
            if cand is None or translate(cand) != pa:
                continue
            d = read_va(cand, cls.size)
            if not cls.pbase:
                va, how, data = cand, label, d
                break
            v2, n2 = object_va(cls, d, virtual_bits)
            if v2 is None:
                continue
            va, votes, data = v2, n2, d
            how = label if v2 == cand else "pbase"
            break
    if va is not None and how == "pbase":
        t = translate(va)
        if t == pa:
            data = read_va(va, cls.size)
        else:
            f.where = "va-unmapped" if t is None else "copy"
            alias = None if direct_map is None else (direct_map + pa) & M64
            if data is None and alias is not None and translate(alias) == pa:
                data = read_va(alias, cls.size)
    f.va, f.va_how = va, how
    if data is None:
        data = first
    f.rtti_ok, f.rtti_n, f.pbase_ok, f.pbase_n = check(cls, va, data)
    f.state = "anchor-only" if va is None else state_of(cls, f.rtti_ok, f.rtti_n, f.pbase_ok, f.pbase_n, votes)
    if f.where and (f.state != "intact" or votes < 2):
        f.state, f.where, f.va, f.va_how = "anchor-only", "", None, ""
    if f.state == "rtti-only" and how == "direct-map" and cls.castinfo_shaped:
        f.state = "anchor-only"                            # A copy of the castinfo array would read the same.
        f.detail["rtti_only_unconfirmed"] = True
    if f.state == "anchor-only":                           # An anchor alone cannot establish an object address.
        f.va, f.va_how = None, ""
    return f


# ---------------------------------------------------------------------------------------------- the walk
@dataclass
class Listed:
    """What the RM walk lists, by address: clients by their RmClient object, resources by their RsResource part
    (RsResourceRef.pResource), each with what the walk knows about it. `refs`: every walk row that names a resource
    address, with the address of its ref (RsResourceRef, after its map node) when the walk's node size is known: one
    object has one ref, so a second row names a stale one."""
    clients: dict[int, dict] = field(default_factory=dict)
    clients_rs: dict[int, int] = field(default_factory=dict)       # RsClient part -> RmClient object
    resources: dict[int, dict] = field(default_factory=dict)
    refs: dict[int, list[dict]] = field(default_factory=dict)


def listed_from_walk(clients, value_off: int | None = None) -> Listed:
    """Listed from the RM walk's records (nvforensics.rm.walk.ClientRec with their RefRow rows); rows without a
    pResource (the walk's "tree-freed") list nothing. value_off: where a map node's RsResourceRef starts (the walker's
    `o_value`, sizeof(MapNode)); with it each row carries its ref's address, which compare checks an object by."""
    out = Listed()
    for c in clients:
        out.clients[c.rm] = {"h": c.h_client, "pid": c.pid, "process": c.proc}
        out.clients_rs[c.rs] = c.rm
        for r in c.rows:
            if r.p_resource:
                row = {"h": r.h_resource, "class_id": r.class_id, "client": c.h_client}
                out.resources[r.p_resource] = row
                out.refs.setdefault(r.p_resource, []).append(
                    {**row, "ref": None if value_off is None else r.base + value_off})
    return out


def _walk_client_h(listed: Listed, client_rs: int | None) -> int | None:
    rm = listed.clients_rs.get(client_rs) if client_rs is not None else None
    return None if rm is None else listed.clients[rm].get("h")


def _rows_at(listed: Listed, addr: int) -> list[dict]:
    """The walk's rows that name a resource address (one per ref; a Listed built by hand may carry only `resources`)."""
    rows = listed.refs.get(addr)
    return rows if rows else [{**listed.resources[addr], "ref": None}]


def _is_its_ref(f: Found, row: dict) -> bool:
    """Whether the walk row names the found object as its own: the object's own ref (RsResource.pResourceRef) is the
    row's ref (when the row has its address) and points back at it with the row's handle, and the object's class (its
    own RTTI's) is the class the row lists."""
    d = f.detail
    if d.get("ref") != "back" or d.get("h") != row.get("h") or f.cls.class_id != row.get("class_id"):
        return False
    return row.get("ref") is None or f.ref_va == row["ref"]


def compare(found: list[Found], listed: Listed) -> dict:
    """Marks each found object `listed`, and returns the diff: per class and in total, objects found (by state),
    copies, "va-unmapped" objects, anchor-only hits, listed-and-found, found-not-listed, and the listed objects not
    found (by address; `listed_not_found["resource_rows"]`: the walk rows not found).

    A resource object at a listed address is what a walk row lists only when it names that row as its own, so
    `describe` must have filled its facts first (a ValueError otherwise): its own ref (RsResource.pResourceRef) is the
    row's ref, points back at it and carries the row's handle, and its own class is the row's. One object has one ref,
    so of two rows naming one address at most one is found; a row whose object says otherwise lists something not
    there (e.g. a stale ref over a reused slot): it is not found (`listed_other` names what is at its address) and an
    object no row names counts as not listed. A row found whose ref names another client than the walk's is counted
    (`listed_client_differs`). A client is matched by its address: the client list names the RmClient object itself
    and the walk reads its handle from it, so nothing else in the image says which client the list meant.

    Copies and "va-unmapped" objects are counted apart and never matched: the walk's address must hold the object.
    `listed_elsewhere` names the listed addresses not found in place that such an object names."""
    per: dict[str, collections.Counter] = collections.defaultdict(collections.Counter)
    seen_clients: set[int] = set()
    seen_rows: set[tuple[int, int]] = set()
    other: dict[int, dict] = {}
    elsewhere: dict[int, dict] = {}
    for f in found:
        c = per[f.cls.name or f"#{f.cls.class_id:#x}"]
        if not f.is_object:
            c["rtti_only_unconfirmed" if f.detail.get("rtti_only_unconfirmed") else "anchor_only"] += 1
            continue
        scope = f.cls.scope
        addr = None
        if scope == "client":
            addr = f.part_va("RmClient") if f.cls.part("RmClient") is not None else f.va
        elif scope == "resource":
            addr = f.part_va("RsResource")
        if f.where in ("copy", "va-unmapped"):
            c["copies" if f.where == "copy" else "va_unmapped"] += 1
            if addr is not None and (addr in listed.clients or addr in listed.resources):
                elsewhere.setdefault(addr, {"pa": f.pa, "where": f.where, "class": f.cls.name})
            continue
        c["found"] += 1
        c[f.state] += 1
        d = f.detail
        if scope == "client" and addr in listed.clients:
            f.listed = "client"
            seen_clients.add(addr)
        elif scope == "resource" and addr in listed.resources:
            if "ref" not in d:
                raise ValueError("compare needs describe() first: a resource at a listed address has no facts")
            rows = _rows_at(listed, addr)
            mine = [i for i, row in enumerate(rows) if _is_its_ref(f, row)]
            if mine:
                f.listed = "resource"
                seen_rows.add((addr, mine[0]))
                if _walk_client_h(listed, d.get("client_rs")) != rows[mine[0]].get("client"):
                    c["listed_client_differs"] += 1
            if len(mine) != len(rows):
                other[addr] = {"class": f.cls.name, "class_id": f.cls.class_id, "ref": d["ref"],
                               "ref_va": f.ref_va, "h": d.get("h")}
                if not mine:
                    d["walk_lists_here"] = [{"h": r.get("h"), "class_id": r.get("class_id")} for r in rows]
        if scope == "other":
            c["other"] += 1
        elif f.listed:
            c["listed_found"] += 1
        else:
            c["not_listed"] += 1
    missing_clients = sorted(set(listed.clients) - seen_clients)
    missing_rows = [(a, i, row) for a in sorted(listed.resources) for i, row in enumerate(_rows_at(listed, a))
                    if (a, i) not in seen_rows]
    tot: collections.Counter = collections.Counter()
    for c in per.values():
        tot.update(c)
    tot["listed_clients"] = len(listed.clients)
    tot["listed_resources"] = len(listed.resources)
    tot["listed_not_found"] = len(missing_clients) + len(missing_rows)
    missing = set(missing_clients) | {a for a, _i, _r in missing_rows}
    return {"per_class": {k: dict(v) for k, v in sorted(per.items())}, "total": dict(tot),
            "listed_not_found": {"clients": missing_clients, "resources": [a for a, _i, _r in missing_rows],
                                 "resource_rows": [{"address": a, **row} for a, _i, row in missing_rows]},
            "listed_other": {a: v for a, v in sorted(other.items()) if a in missing},
            "listed_elsewhere": {a: v for a, v in sorted(elsewhere.items()) if a in missing}}


# Objects found by the scan and absent from the walk
def not_listed_kind(f: Found) -> str:
    """A short, factual label for a found object the walk does not list (from `detail`, filled by the reader):
    resources: whether RsResource.pResourceRef's ref points back at the object and whether its client is listed;
    clients: whether RsClient.bActive is set. Never "freed" or "hidden": the image alone does not tell them apart."""
    d = f.detail
    if f.cls.scope == "client":
        act = d.get("active")
        return "client" if act is None else ("client, active" if act else "client, not active")
    ref = d.get("ref", "?")
    if ref != "back":
        return f"ref {ref}"
    if "client_listed" not in d:                                     # the ref's pClient is null or unreadable
        return f"ref back, client {d.get('client', '?')}"
    return "ref back, client listed" if d["client_listed"] else "ref back, client not listed"


@dataclass
class ListedMemory:
    """Listed ranges, with framebuffer offsets separated by descriptor GPU."""
    runs: dict[int, list[tuple[int, int]]] = field(default_factory=dict)
    memdescs: set[int] = field(default_factory=set)
    fbmem: int | None = None
    framebuffers: dict[int, list[tuple[int, int]]] = field(default_factory=dict)
    unknown_fb: list[tuple[int, int]] = field(default_factory=list)


def _merge(runs: Iterable[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[list[int]] = []
    for a, b in sorted(runs):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return [(a, b) for a, b in out]


def listed_memory(clients, *, fbmem: int) -> ListedMemory:
    """ListedMemory from the walk's records (rows whose descriptor the walk read whole: pte "ok")."""
    per: dict[int, list] = collections.defaultdict(list)
    fb: dict[int, list] = collections.defaultdict(list)
    lm = ListedMemory(fbmem=fbmem)
    for c in clients:
        for r in c.rows:
            m = r.mem
            if m.memdesc:
                lm.memdescs.add(m.memdesc)
            if m.pte == "ok" and isinstance(m.aspace, int):
                if m.aspace == fbmem:
                    gpu = (m.gpu or {}).get("objgpu")
                    if gpu:
                        fb[gpu].extend(m.runs)
                    else:
                        lm.unknown_fb.extend(m.runs)
                else:
                    per[m.aspace].extend(m.runs)
    lm.runs = {k: _merge(v) for k, v in per.items()}
    lm.framebuffers = {k: _merge(v) for k, v in fb.items()}
    lm.unknown_fb = _merge(lm.unknown_fb)
    return lm


def placement(aspace, runs: list[tuple[int, int]], lm: ListedMemory, *, gpu: dict | None = None) -> str:
    """Compare pages within one aperture and, for FBMEM, one descriptor GPU.

    Unknown framebuffer residency cannot establish placement; it is reported as
    unverified, including incomplete coverage when listed residency is unknown.
    """
    runs = _merge(runs)
    total = sum(b - a for a, b in runs)
    if not total or not isinstance(aspace, int):
        return "no pages"
    if aspace == lm.fbmem:
        objgpu = (gpu or {}).get("objgpu")
        if not objgpu:
            return "unverified GPU residency"
        listed = lm.framebuffers.get(objgpu, ())
    else:
        listed = lm.runs.get(aspace, ())
    covered, j = 0, 0
    for a, b in runs:                          # both sorted and disjoint: one sweep
        while j < len(listed) and listed[j][1] <= a:
            j += 1
        k = j
        while k < len(listed) and listed[k][0] < b:
            covered += min(b, listed[k][1]) - max(a, listed[k][0])
            k += 1
    if covered == total:
        return "inside listed memory"
    if aspace == lm.fbmem and lm.unknown_fb:
        return "unverified GPU residency"
    return "partly inside listed memory" if covered else "outside listed memory"
