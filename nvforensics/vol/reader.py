"""Read named fields with Volatility symbol layouts and layer bytes.

Pointers retain all 64 stored bits. Integer signedness follows the base type,
and enum values are unsigned. Failed typed reads return None and add the
type, field path and address to the unreadable list.

    Reader(context, table, layer)
    has_type / has_member / sizeof / member(type, "a.b.c") -> (offset, template) / array(type, addr, path)
    get / ptr (canonical, 0 for NULL) / scalars / scalar_at / struct (every field, nested to a depth) / raw / cstr
    global_ptr(symbol, addr)      the pointer stored at a global's runtime address, typed by the table's symbol
    enum_name(marker, value)      a constant's name in the enum that holds `marker` (anonymous enums included)

The Resource Manager, NVOC and PMA readers also use the following helpers.

    read / is_valid / u64 / u32 / cstr_at        bytes at an address; None where the layer cannot read (not listed)
    cstr_cut_at                                  a string and whether it was cut (no NUL before unreadable / maxlen)
    field_offset / has_field / field_type        layouts by (dotted) member path; field_type gives an array's count
    nvoc_bases / nvoc_base_offset / nvoc_chain   NVOC's embedded bases (__nvoc_base_* members) of a type
    nvoc_pbase                                   its ancestor pointers (__nvoc_pbase_* members; the object scan)

A layout the table does not have raises LayoutError (a KeyError), so a caller can turn one missing type into one
section's error instead of ending the whole read.
"""
from __future__ import annotations

import struct
from typing import Iterator, Optional

from volatility3.framework import constants, exceptions, interfaces, objects
from volatility3.framework.objects import templates

from ..addr import canon, is_kernel
from .intel import virtual_bits

PBASE = "__nvoc_pbase_"                  # NVOC's generated name for an ancestor pointer member (g_*_nvoc.h)


class LayoutError(KeyError):
    """The symbol table has no such type or member, or the member is not the kind asked for."""

    def __str__(self) -> str:
        return str(self.args[0]) if self.args else "layout"


def kind(t) -> str:
    """The ISF kind of a template: base, pointer, enum, bitfield, array, struct, union, class, function."""
    c = t.vol.object_class
    for cls, k in ((objects.Pointer, "pointer"), (objects.Enumeration, "enum"), (objects.BitField, "bitfield"),
                   (objects.Array, "array"), (objects.UnionType, "union"), (objects.ClassType, "class"),
                   (objects.StructType, "struct"), (objects.Function, "function")):
        if issubclass(c, cls):
            return k
    return "base"


class Reader:
    def __init__(self, context: interfaces.context.ContextInterface, table: str, layer: str):
        self.context, self.table, self.layer = context, table, layer
        self.virtual_bits = virtual_bits(context.layers[layer]) if layer in context.layers else None
        self.unreadable: list[str] = []
        self._types: dict = {}

    # ------------------------------------------------------------------ layouts
    def _resolve(self, t):
        if isinstance(t, templates.ReferenceTemplate):
            return self._type_full(t.vol.type_name)
        return t

    def _type_full(self, full: str):
        if full not in self._types:
            try:
                self._types[full] = self.context.symbol_space.get_type(full)
            except exceptions.SymbolError:
                self._types[full] = None
        t = self._types[full]
        if t is None:
            raise LayoutError(f"{self.table}: no type {full.split(constants.BANG, 1)[-1]!r}")
        return t

    def type(self, name: str):
        return self._type_full(self.table + constants.BANG + name)

    def has_type(self, name: str) -> bool:
        try:
            self.type(name)
            return True
        except LayoutError:
            return False

    def sizeof(self, name: str) -> int:
        return int(self.type(name).size)

    @staticmethod
    def type_name(t) -> str:
        return t.vol.type_name.split(constants.BANG, 1)[-1]

    def member(self, type_name: str, path: str) -> tuple[int, object]:
        """(offset from the start of `type_name`, resolved template) of a dotted member path."""
        t, off = self.type(type_name), 0
        for part in path.split("."):
            members = getattr(t.vol, "members", None)
            if members is None or part not in members:
                raise LayoutError(f"{type_name}.{path}: no member {part!r} in {self.type_name(t)}")
            o, sub = members[part]
            off, t = off + int(o), self._resolve(sub)
        return off, t

    def has_member(self, type_name: str, path: str) -> bool:
        try:
            self.member(type_name, path)
            return True
        except LayoutError:
            return False

    def array(self, type_name: str, addr: int, path: str) -> tuple[int, Optional[str], int, int, object]:
        """(address of element [0], element type name or None for a scalar element, element size, count, element
        template) of an array member."""
        off, t = self.member(type_name, path)
        if kind(t) != "array":
            raise LayoutError(f"{type_name}.{path} is a {kind(t)}, not an array")
        sub = self._resolve(t.vol.subtype)
        name = self.type_name(sub) if kind(sub) in ("struct", "union", "class") else None
        return addr + off, name, int(sub.size), int(t.vol.count), sub

    # ------------------------------------------------------------------ reads
    def _bytes(self, addr: int, n: int, what: str) -> bytes | None:
        try:
            return self.context.layers.read(self.layer, addr, n, pad=False)
        except exceptions.InvalidAddressException:
            self.unreadable.append(f"{what} @ {addr:#x}")
            return None

    def scalar_at(self, addr: int, t, what: str) -> int | None:
        k, n = kind(t), int(t.size)
        if k not in ("base", "pointer", "enum"):
            raise LayoutError(f"{what} is a {k}, not a scalar")
        b = self._bytes(addr, n, what)
        if b is None:
            return None
        fmt = getattr(t.vol, "data_format", None) if k == "base" else None
        return int.from_bytes(b, "little", signed=bool(fmt and fmt.signed))

    def get(self, type_name: str, addr: int, path: str) -> int | None:
        off, t = self.member(type_name, path)
        return self.scalar_at(addr + off, t, f"{type_name}.{path}")

    def kernel_link(self, value: int | None, what: str, addr: int) -> int | None:
        """Validate a stored kernel link before traversal. A masked layer address is not a stored link."""
        if not value or (self.virtual_bits in (48, 57) and is_kernel(value, self.virtual_bits)):
            return value
        self.unreadable.append(f"{what} @ {addr:#x}: invalid kernel pointer {value:#x}")
        return None

    def ptr(self, type_name: str, addr: int, path: str, *, kernel: bool = False) -> int | None:
        """0 for NULL, None when unreadable. Use kernel=True to reject incomplete stored kernel links."""
        v = self.get(type_name, addr, path)
        if kernel:
            return self.kernel_link(v, f"{type_name}.{path}", addr)
        return None if v is None else (canon(v, self.virtual_bits) if v else 0)

    def scalars(self, type_name: str, addr: int, names) -> dict:
        return {n: self.get(type_name, addr, n) for n in names if self.has_member(type_name, n)}

    def raw(self, type_name: str, addr: int, path: str) -> bytes | None:
        off, t = self.member(type_name, path)
        return self._bytes(addr + off, int(t.size), f"{type_name}.{path}")

    def cstr(self, type_name: str, addr: int, path: str) -> str | None:
        """A char array member as Volatility's string object reads it (to its NUL, UTF-8 with replacement), stripped;
        None when unreadable or empty."""
        off, t = self.member(type_name, path)
        try:
            s = self.context.object(t, self.layer, addr + off).cast("string", max_length=int(t.size),
                                                                     errors="replace")
        except exceptions.InvalidAddressException:
            self.unreadable.append(f"{type_name}.{path} @ {addr + off:#x}")
            return None
        s = str(s).split("\0", 1)[0].strip()
        return s or None

    def struct(self, type_name: str, addr: int, depth: int = 2) -> dict:
        """Every field of a struct: scalars as values, nested structs as dicts (to `depth`), arrays of scalars as
        lists (up to 32 entries), arrays of structs and anything deeper as a note. Fields named __* (NVOC vtable
        slots, base-class bookkeeping) are skipped."""
        out: dict = {}
        members = self.type(type_name).vol.members
        for name, (off, sub) in sorted(members.items(), key=lambda kv: kv[1][0]):
            if name.startswith("__"):
                continue
            t, a = self._resolve(sub), addr + int(off)
            k = kind(t)
            if k in ("base", "pointer", "enum"):
                out[name] = self.scalar_at(a, t, f"{type_name}.{name}")
            elif k in ("struct", "union") and depth > 0:
                out[name] = self.struct(self.type_name(t), a, depth - 1)
            elif k == "array" and kind(self._resolve(t.vol.subtype)) in ("base", "pointer", "enum") \
                    and int(t.vol.count) <= 32:
                el = self._resolve(t.vol.subtype)
                sz = int(el.size)
                out[name] = [self.scalar_at(a + i * sz, el, f"{type_name}.{name}[{i}]")
                             for i in range(int(t.vol.count))]
            else:
                out[name] = f"<{k} not read>"
        return out

    def global_ptr(self, symbol: str, addr: int | None, *, kernel: bool = False) -> int | None:
        """The pointer stored at a global's runtime address (its type from the table's symbol entry; a pointer if the
        symbol carries none). As with ptr, kernel=True requires an intact stored kernel link."""
        if addr is None:
            return None
        try:
            t = self.context.symbol_space.get_symbol(self.table + constants.BANG + symbol).type
        except exceptions.SymbolError:
            t = None
        t = self._resolve(t) if t is not None else self.type("pointer")
        v = self.scalar_at(addr, t, symbol)
        if kernel:
            return self.kernel_link(v, symbol, addr)
        return None if v is None else (canon(v, self.virtual_bits) if v else 0)

    def enum_name(self, marker: str, value: int | None) -> str | None:
        """The name of `value` in the enum whose constants include `marker` (found by content: the enum may be
        anonymous in DWARF), `marker` itself excluded; None when no such enum or value."""
        if value is None:
            return None
        space = self.context.symbol_space
        for name in space[self.table].enumerations:
            choices = space.get_enumeration(self.table + constants.BANG + name).choices
            if marker in choices:
                hits = [k for k, x in choices.items() if x == value and k != marker]
                return hits[0] if hits else None
        return None

    # ------------------------------------------------------------------ the RM walk's terms
    def read(self, va: int, n: int) -> bytes | None:
        try:
            return self.context.layers.read(self.layer, va, n, pad=False)
        except exceptions.InvalidAddressException:
            return None

    def is_valid(self, va: int, n: int = 1) -> bool:
        return self.read(va, n) is not None

    def u64(self, va: int) -> int | None:
        b = self.read(va, 8)
        return None if b is None else struct.unpack("<Q", b)[0]

    def u32(self, va: int) -> int | None:
        b = self.read(va, 4)
        return None if b is None else struct.unpack("<I", b)[0]

    def cstr_at(self, va: int, maxlen: int = 64) -> str | None:
        """NUL-terminated string at va: "" for a NULL pointer, None when its first byte is unreadable; a string cut by
        unreadable memory or by maxlen is returned as far as it was read (cstr_cut_at says whether it was cut)."""
        return self.cstr_cut_at(va, maxlen)[0]

    def cstr_cut_at(self, va: int, maxlen: int = 64) -> tuple[str | None, bool]:
        """Return (string, cut). Read eight bytes at a time and fall back to single bytes at a boundary.
        If a read fails or maxlen is reached before the NUL, cut marks the result as a prefix.
        """
        if not va:
            return "", False
        out = bytearray()
        ended = False
        while len(out) < maxlen:
            b = self.read(va + len(out), 8)
            if b is None:
                b = self.read(va + len(out), 1)
                if b is None:
                    break
            if b"\0" in b:
                out += b.split(b"\0", 1)[0]
                ended = True
                break
            out += b
        if not out and not ended and self.read(va, 1) is None:
            return None, True
        return out[:maxlen].decode("ascii", errors="replace"), not ended or len(out) > maxlen

    def field_offset(self, type_name: str, path: str) -> int:
        return self.member(type_name, path)[0]

    def has_field(self, type_name: str, path: str) -> bool:
        return self.has_member(type_name, path)

    def bitfield(self, type_name: str, path: str) -> tuple[int, int, int] | None:
        """(start bit, end bit, storage bytes) of a bitfield member, None for any other member: Volatility's BitField
        value is (word & ((1 << end) - 1)) >> start."""
        t = self.member(type_name, path)[1]
        if kind(t) != "bitfield":
            return None
        return int(t.vol.start_bit), int(t.vol.end_bit), int(t.vol.base_type.size)

    def field_type(self, type_name: str, path: str) -> dict:
        """{"count": n} for an array member, {} otherwise."""
        t = self.member(type_name, path)[1]
        return {"count": int(t.vol.count)} if kind(t) == "array" else {}

    def nvoc_bases(self, type_name: str) -> Iterator[tuple[str, int]]:
        """(base type, offset) of each embedded NVOC base (__nvoc_base_* members that are structs)."""
        if not self.has_type(type_name):
            return
        for fname, (off, sub) in self.type(type_name).vol.members.items():
            if not fname.startswith("__nvoc_base_"):
                continue
            base = sub.vol.get("type_name", "").split(constants.BANG, 1)[-1]
            if base and self.has_type(base) and kind(self.type(base)) == "struct":
                yield base, int(off)

    def nvoc_pbase(self, type_name: str) -> list[tuple[int, str]]:
        """(member offset, ancestor class) of each `__nvoc_pbase_<Ancestor>` member of type_name: the pointers
        __nvoc_init_<Class> sets to the object's own parts ("ancestor object pointers for staticCast", g_*_nvoc.h).
        [] when the ISF has no such type."""
        if not self.has_type(type_name):
            return []
        return sorted((int(off), fname[len(PBASE):]) for fname, (off, _sub) in self.type(type_name).vol.members.items()
                      if fname.startswith(PBASE))

    def nvoc_base_offset(self, derived: str, base: str, _depth: int = 0) -> Optional[int]:
        if _depth > 8 or not self.has_type(derived):
            return None
        if derived == base:
            return 0
        for bname, off in self.nvoc_bases(derived):
            if bname == base:
                return off
            sub = self.nvoc_base_offset(bname, base, _depth + 1)
            if sub is not None:
                return off + sub
        return None

    def nvoc_chain(self, derived: str) -> list[tuple[str, int]]:
        out: list[tuple[str, int]] = []

        def walk(t: str, base_off: int, depth: int) -> None:
            if depth > 8:
                return
            for bname, off in self.nvoc_bases(t):
                out.append((bname, base_off + off))
                walk(bname, base_off + off, depth + 1)

        walk(derived, 0, 0)
        return out

