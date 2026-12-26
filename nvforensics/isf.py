"""Read Volatility intermediate symbol format (ISF) JSON from dwarf2json.

The reader exposes types, fields, sizes, enums, symbols and producer
metadata. For an NVOC object it can locate an embedded base class, such
as Memory within VideoMemory. Symbol inspection runs directly on the
ISF file without a memory image or running Volatility process.
"""
from __future__ import annotations

import gzip
import json
import lzma
from pathlib import Path
from typing import Any, Iterator


class IsfError(KeyError):
    """A type, field, enum or symbol the caller asked for is not in this ISF."""


class Isf:
    """One loaded ISF."""

    def __init__(self, data: dict[str, Any], path: str | Path | None = None):
        self.data = data
        self.path = str(path) if path is not None else None
        self.user_types: dict[str, Any] = data.get("user_types", {})
        self.base_types: dict[str, Any] = data.get("base_types", {})
        self.enums: dict[str, Any] = data.get("enums", {})
        self.symbols: dict[str, Any] = data.get("symbols", {})
        self.metadata: dict[str, Any] = data.get("metadata", {})

    # ------------------------------------------------------------------ loading
    @classmethod
    def load(cls, path: str | Path) -> "Isf":
        p = Path(path)
        opener = {".gz": gzip.open, ".xz": lzma.open}.get(p.suffix, open)
        with opener(p, "rt", encoding="utf-8") as f:
            return cls(json.load(f), p)

    # ------------------------------------------------------------------ metadata
    @property
    def producer(self) -> str:
        pr = self.metadata.get("producer", {})
        return f"{pr.get('name', '?')} {pr.get('version', '?')}"

    @property
    def format(self) -> str:
        return str(self.metadata.get("format", "?"))

    def module_hashes(self) -> dict[str, str]:
        """{'symbols/dwarf': sha256, 'types/dwarf': sha256, ...} as recorded by dwarf2json."""
        out = {}
        linux = self.metadata.get("linux", {})
        for section in ("symbols", "types"):
            for ent in linux.get(section, []):
                out[f"{section}/{ent.get('kind')}"] = ent.get("hash_value", "")
        return out

    def pointer_size(self) -> int:
        """base_types.pointer.size; an ISF without it is refused, not read as 8."""
        try:
            return int(self.base_types["pointer"]["size"])
        except (KeyError, TypeError, ValueError):
            raise IsfError("the ISF gives no base_types.pointer.size") from None

    def endian(self) -> str:
        """base_types.pointer.endian ("little" / "big"); every base type must agree, or the ISF is refused."""
        found = {str(v.get("endian")) for v in self.base_types.values() if isinstance(v, dict) and v.get("endian")}
        if len(found) != 1:
            raise IsfError(f"the ISF's base types give endianness {sorted(found) or 'none'}, not one value")
        return found.pop()

    # ------------------------------------------------------------------ types
    def has_type(self, name: str) -> bool:
        return name in self.user_types

    def type(self, name: str) -> dict[str, Any]:
        try:
            return self.user_types[name]
        except KeyError:
            raise IsfError(f"no type {name!r}") from None

    def sizeof(self, name: str) -> int:
        return int(self.type(name)["size"])

    def fields(self, name: str) -> dict[str, dict[str, Any]]:
        return self.type(name).get("fields", {})

    def has_field(self, type_name: str, field: str) -> bool:
        return self.has_type(type_name) and field in self.fields(type_name)

    def field(self, type_name: str, field: str) -> dict[str, Any]:
        try:
            return self.fields(type_name)[field]
        except KeyError:
            raise IsfError(f"no field {type_name}.{field}") from None

    def field_offset(self, type_name: str, field: str) -> int:
        return int(self.field(type_name, field)["offset"])

    def field_type(self, type_name: str, field: str) -> dict[str, Any]:
        return self.field(type_name, field)["type"]

    def field_type_name(self, type_name: str, field: str) -> str:
        """Flat description of a field's type: 'unsigned int', 'char[100]', 'struct NVOC_RTTI *', ..."""
        return describe_type(self.field_type(type_name, field))

    def member(self, type_name: str, path: str) -> tuple[int, dict[str, Any]]:
        """(offset, type) of a member addressed as C would: `mm_struct`, `pgd` finds the field inside the anonymous
        struct/union dwarf2json names `unnamed_field_N`; dots descend (`maple_node`, `mr64.slot`)."""
        off = 0
        t = type_name
        ty: dict[str, Any] = {}
        for part in path.split("."):
            hit = self._find_member(t, part)
            if hit is None:
                raise IsfError(f"no member {type_name}.{path}")
            o, ty = hit
            off += o
            t = ty.get("name", "")
        return off, ty

    def member_offset(self, type_name: str, path: str) -> int:
        return self.member(type_name, path)[0]

    def has_member(self, type_name: str, path: str) -> bool:
        try:
            self.member(type_name, path)
            return True
        except IsfError:
            return False

    def type_size(self, ty: dict[str, Any]) -> int:
        """Size in bytes of an ISF type node (a field's `type`): base types from base_types, pointers from the
        pointer base type, structs/unions by name, enums by their own size, arrays as count x element. A bitfield has
        no byte size and raises."""
        kind = ty.get("kind")
        if kind == "base":
            try:
                return int(self.base_types[ty["name"]]["size"])
            except KeyError:
                raise IsfError(f"no base type {ty.get('name')!r}") from None
        if kind == "pointer":
            return self.pointer_size()
        if kind in ("struct", "union", "class"):
            return self.sizeof(ty["name"])
        if kind == "enum":
            try:
                return int(self.enums[ty["name"]]["size"])
            except KeyError:
                raise IsfError(f"no enum {ty.get('name')!r}") from None
        if kind == "array":
            return int(ty["count"]) * self.type_size(ty["subtype"])
        raise IsfError(f"type of kind {kind!r} has no byte size")

    def member_size(self, type_name: str, path: str) -> int:
        return self.type_size(self.member(type_name, path)[1])

    def _find_member(self, type_name: str, name: str, _depth: int = 0) -> tuple[int, dict[str, Any]] | None:
        if _depth > 6 or not self.has_type(type_name):
            return None
        fields = self.fields(type_name)
        if name in fields:
            return int(fields[name]["offset"]), fields[name]["type"]
        for fname, f in fields.items():
            ty = f["type"]
            if fname.startswith("unnamed_field") and ty.get("kind") in ("struct", "union"):
                hit = self._find_member(ty["name"], name, _depth + 1)
                if hit is not None:
                    return int(f["offset"]) + hit[0], hit[1]
        return None

    # ------------------------------------------------------------------ enums / symbols
    def has_enum(self, name: str) -> bool:
        return name in self.enums

    def enum(self, name: str) -> dict[str, int]:
        try:
            return dict(self.enums[name]["constants"])
        except KeyError:
            raise IsfError(f"no enum {name!r}") from None

    def find_enum_with(self, constant: str) -> str | None:
        """Name of the (possibly anonymous) enum that defines `constant`, or None."""
        for name, e in self.enums.items():
            if constant in e.get("constants", {}):
                return name
        return None

    def has_symbol(self, name: str) -> bool:
        return name in self.symbols

    def symbol(self, name: str) -> int:
        try:
            return int(self.symbols[name]["address"])
        except KeyError:
            raise IsfError(f"no symbol {name!r}") from None

    # ------------------------------------------------------------------ NVOC
    def nvoc_bases(self, type_name: str) -> Iterator[tuple[str, int]]:
        """Direct NVOC bases of a type: (base type name, offset) for each __nvoc_base_* member."""
        for fname, f in self.fields(type_name).items():
            if not fname.startswith("__nvoc_base_"):
                continue
            t = f["type"]
            if t.get("kind") == "struct":
                yield t["name"], int(f["offset"])

    def nvoc_base_offset(self, derived: str, base: str, _depth: int = 0) -> int | None:
        """offsetof(derived, <embedded base>) following __nvoc_base_* members, or None.

        Mirrors the plugin's static cast: VideoMemory -> StandardMemory -> Memory -> RmResource
        -> RsResource. Depth-first, first match wins (NVOC objects embed each base once).
        """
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
        """All NVOC bases of `derived`, transitively, as (name, absolute offset) in declaration order."""
        out: list[tuple[str, int]] = []

        def walk(t: str, base_off: int, depth: int) -> None:
            if depth > 8:
                return
            for bname, off in self.nvoc_bases(t):
                out.append((bname, base_off + off))
                walk(bname, base_off + off, depth + 1)

        walk(derived, 0, 0)
        return out


def describe_type(t: dict[str, Any]) -> str:
    """Render an ISF type node as a C-ish string, for reports and contract comparisons."""
    kind = t.get("kind")
    if kind == "base":
        return t["name"]
    if kind in ("struct", "union", "enum", "class"):
        return f"{kind} {t['name']}"
    if kind == "pointer":
        return describe_type(t["subtype"]) + " *"
    if kind == "array":
        return f"{describe_type(t['subtype'])}[{t.get('count', '')}]"
    if kind == "bitfield":                       # position matters: a bitfield can move inside its word
        return f"{describe_type(t['type'])}:{t.get('bit_length')}@{t.get('bit_position')}"
    if kind == "function":
        return "function"
    return str(t)
