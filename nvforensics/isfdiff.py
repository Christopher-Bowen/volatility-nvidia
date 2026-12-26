"""Diff two ISFs: sizes, field offsets and field types of user types; presence of enums and symbols.

    nvf-isfdiff a.json.gz b.json.gz                 # every user type both files define
    nvf-isfdiff a.json.gz b.json.gz --contract contract/nvidia_core.yaml   # only the contract's types and the types
                                                                           # its item paths pass through

Used to check an ISF build (does nv-kernel.o alone reproduce the layouts of a profile built from
nvidia.ko?) and to see what moved between driver tags. Symbol addresses are never
compared — they move with every build; only presence is.

Anonymous members (dwarf2json's `unnamed_field_N`, of a type named `unnamed_<hash>`) are compared by position, not by
name: N and the hash are the producer's numbering, not the layout. The k-th anonymous member of a type, in
offset order, is `Type.<anonymous #k>`; its type is described with `<anonymous>` for the hash and compared with its size.
"""
from __future__ import annotations

import argparse
import re
import sys
from dataclasses import dataclass, field

import yaml

from .isf import Isf, describe_type


@dataclass
class Diff:
    types_only_a: list[str] = field(default_factory=list)
    types_only_b: list[str] = field(default_factory=list)
    size_changed: list[tuple[str, int, int]] = field(default_factory=list)
    fields_only_a: list[str] = field(default_factory=list)
    fields_only_b: list[str] = field(default_factory=list)
    offset_changed: list[tuple[str, int, int]] = field(default_factory=list)
    type_changed: list[tuple[str, str, str]] = field(default_factory=list)
    enums_only_a: list[str] = field(default_factory=list)
    enums_only_b: list[str] = field(default_factory=list)
    symbols_only_a: list[str] = field(default_factory=list)
    symbols_only_b: list[str] = field(default_factory=list)
    types_compared: int = 0
    fields_compared: int = 0

    restricted_types: bool = False
    restricted_symbols: bool = False

    def identical_layout(self) -> bool:
        """No size, offset or type change and no field on one side only, over the types compared. When the comparison
        was restricted to named types or symbols (a contract), one of them missing on a side also decides: a type the
        contract names that B lacks is the largest difference there is. An unrestricted diff compares the shared
        types and only reports what each side has alone; enums never decide."""
        return not (self.size_changed or self.offset_changed or self.type_changed
                    or self.fields_only_a or self.fields_only_b
                    or (self.restricted_types and (self.types_only_a or self.types_only_b))
                    or (self.restricted_symbols and (self.symbols_only_a or self.symbols_only_b)))


_ANON_TYPE = re.compile(r"unnamed_[0-9A-Za-z_]+")


def _anonymous(name: str) -> bool:
    return name.startswith("unnamed_field_")


def _describe(isf: Isf, ty: dict) -> str:
    """describe_type with dwarf2json's hash for an anonymous type replaced by `<anonymous>` and that type's size added
    (its layout is what can change; its name cannot be compared across builds)."""
    d = describe_type(ty)
    if not _ANON_TYPE.search(d):
        return d
    size = isf.sizeof(ty["name"]) if ty.get("name") and isf.has_type(ty["name"]) else None
    return _ANON_TYPE.sub("<anonymous>", d) + (f" ({size:#x} bytes)" if size is not None else "")


def _anonymous_order(isf: Isf, t: str) -> list[str]:
    """A type's anonymous members (dwarf2json's unnamed_field_N) in offset order: `<anonymous #k>` is the k-th."""
    fields = isf.fields(t)
    return sorted((k for k in fields if _anonymous(k)),
                  key=lambda k: (int(fields[k]["offset"]), int(k.rsplit("_", 1)[1]) if k.rsplit("_", 1)[1].isdigit()
                                 else 0))


def _members(isf: Isf, t: str) -> dict[str, dict]:
    """A type's fields keyed for comparison: named ones by name, anonymous ones as `<anonymous #k>` in offset order."""
    fields = isf.fields(t)
    anon = _anonymous_order(isf, t)
    out = {k: v for k, v in fields.items() if not _anonymous(k)}
    out.update({f"<anonymous #{i}>": fields[k] for i, k in enumerate(anon)})
    return out


def _compare(d: Diff, a: Isf, b: Isf, label: str, ta: str, tb: str) -> None:
    """One type of A (named ta) against one of B (tb), reported under `label`: its size and every member."""
    d.types_compared += 1
    sa, sb = a.sizeof(ta), b.sizeof(tb)
    if sa != sb:
        d.size_changed.append((label, sa, sb))
    fa, fb = _members(a, ta), _members(b, tb)
    for f in sorted(set(fa) | set(fb)):
        if f in fa and f not in fb:
            d.fields_only_a.append(f"{label}.{f}"); continue
        if f in fb and f not in fa:
            d.fields_only_b.append(f"{label}.{f}"); continue
        d.fields_compared += 1
        oa, ob = int(fa[f]["offset"]), int(fb[f]["offset"])
        if oa != ob:
            d.offset_changed.append((f"{label}.{f}", oa, ob))
        da, db = _describe(a, fa[f]["type"]), _describe(b, fb[f]["type"])
        if da != db:
            d.type_changed.append((f"{label}.{f}", da, db))


def diff_isf(a: Isf, b: Isf, types: list[str] | None = None, symbols: list[str] | None = None,
             anonymous: list[str] | None = None) -> Diff:
    """anonymous: places (path_places) of anonymous types an item path passes through, each resolved in A and in B by
    its position under its named parent and compared like a named type; one that resolves on one side only is a type
    on that side only."""
    d = Diff()
    names = set(types) if types is not None else set(a.user_types) | set(b.user_types)
    d.restricted_types = types is not None
    for t in sorted(names):
        ina, inb = a.has_type(t), b.has_type(t)
        if ina and not inb:
            d.types_only_a.append(t); continue
        if inb and not ina:
            d.types_only_b.append(t); continue
        if not ina:
            continue
        _compare(d, a, b, t, t, t)
    for place in sorted(set(anonymous or ())):
        ta, tb = resolve_place(a, place), resolve_place(b, place)
        if ta and not tb:
            d.types_only_a.append(place); continue
        if tb and not ta:
            d.types_only_b.append(place); continue
        if ta:
            _compare(d, a, b, place, ta, tb)
    ea, eb = set(a.enums), set(b.enums)
    d.enums_only_a = sorted(x for x in ea - eb if not x.startswith("unnamed_"))
    d.enums_only_b = sorted(x for x in eb - ea if not x.startswith("unnamed_"))
    sa_, sb_ = set(a.symbols), set(b.symbols)
    if symbols is not None:
        sa_, sb_ = set(symbols) & sa_, set(symbols) & sb_
        d.restricted_symbols = True
    d.symbols_only_a = sorted(sa_ - sb_)
    d.symbols_only_b = sorted(sb_ - sa_)
    return d


def contract_names(contract_path: str, required_only: bool = False) -> tuple[list[str], list[str]]:
    """Types and symbols the driver sections of a contract name (required_only: without `required: false` items)."""
    with open(contract_path, "r", encoding="utf-8") as f:
        c = yaml.safe_load(f)
    types: list[str] = []
    symbols: list[str] = []
    keep = lambda spec: not required_only or (spec or {}).get("required", True)        # noqa: E731
    for sec in (c.get("sections") or {}).values():
        sec = sec or {}
        if sec.get("target") == "kernel":
            continue
        types += [k for k, v in (sec.get("types") or {}).items() if keep(v)]
        types += list(sec.get("rtti_at_zero") or [])
        for cast in sec.get("casts") or []:
            types += [cast["derived"], cast["base"]]
        symbols += [k for k, v in (sec.get("symbols") or {}).items() if keep(v)]
    return sorted(set(types)), sorted(set(symbols))


_ANON_STEP = re.compile(r"<anonymous #(\d+)>")


def _containers(isf: Isf, t: str, name: str, _depth: int = 0) -> list[tuple[int, str]] | None:
    """The anonymous members of `t` that `name` is found through, as Isf._find_member finds it, each as (its position
    k among its type's anonymous members, as `<anonymous #k>`; its type): [] when `name` is t's own field, None when it
    is not found."""
    if _depth > 6 or not isf.has_type(t):
        return None
    fields = isf.fields(t)
    if name in fields:
        return []
    for k, fname in enumerate(_anonymous_order(isf, t)):
        ty = fields[fname]["type"]
        if ty.get("kind") in ("struct", "union"):
            inner = _containers(isf, ty["name"], name, _depth + 1)
            if inner is not None:
                return [(k, ty["name"]), *inner]
    return None


def resolve_place(isf: Isf, place: str) -> str | None:
    """The type a place names in this ISF, by position (by what it held, an item moved
    to another anonymous member of the same size would pass): `T.m.<anonymous #k>` is, from named type T, member m's type,
    then that type's k-th anonymous member in offset order (dwarf2json's unnamed_field_N; its hash is the producer's).
    None where the ISF has no such member, or it is not a struct, union or class."""
    parts = place.split(".")
    cur = parts[0]
    for p in parts[1:]:
        if not cur or not isf.has_type(cur):
            return None
        m = _ANON_STEP.fullmatch(p)
        if m:
            order = _anonymous_order(isf, cur)
            k = int(m.group(1))
            ty = isf.fields(cur)[order[k]]["type"] if k < len(order) else {}
            cur = ty.get("name", "") if ty.get("kind") in ("struct", "union") else ""
            continue
        if p not in isf.fields(cur):
            return None
        ty = isf.fields(cur)[p]["type"]
        cur = ty.get("name", "") if ty.get("kind") in ("struct", "union", "class") else ""
    return cur if cur and isf.has_type(cur) else None


def path_places(contract_path: str, *isfs: Isf, required_only: bool = False) -> tuple[list[str], list[str]]:
    """(named, anonymous): the types the driver sections' item paths pass through (each dotted item and each of its
    routes, followed through every ISF given), the contract's own types left out. A member that moves inside one of
    them moves the item as surely as one of the contract type's own fields (otherwise `MemoryManager.Ram.
    fbTotalMemSizeMb` and `OBJGPU.idInfo.PCIDeviceID` moved inside their nested structs would pass). An anonymous type
    (dwarf2json's unnamed_<hash>) is a place, named by its position under the last named type: by the member that has
    it (`__nvoc_inner_struc_OBJGPU_1__.named`, OBJGPU.children.named), or as `T.<anonymous #k>`, T's k-th anonymous
    member in offset order, for one an item is found through (580's NVOC types hold `__nvoc_rtti` so), and diff_isf
    resolves it in each ISF (left out, a swap inside `children.named`, the struct every
    map's MemoryManager and KernelGmmu pointers sit in, would pass). Each ISF's walk adds its own places, so an item found
    through anonymous member #0 in one and #1 in the other gives both, and each differs. A place's label is
    also its parent's member label: one size change of it is reported as both (the parent's member type, the place's
    size)."""
    with open(contract_path, "r", encoding="utf-8") as f:
        c = yaml.safe_load(f)
    keep = lambda spec: not required_only or (spec or {}).get("required", True)        # noqa: E731
    own, named, anon = set(), set(), set()
    for sec in (c.get("sections") or {}).values():
        sec = sec or {}
        if sec.get("target") == "kernel":
            continue
        for tname, spec in (sec.get("types") or {}).items():
            own.add(tname)
            if not keep(spec):
                continue
            for fname, fspec in ((spec or {}).get("fields") or {}).items():
                if not keep(fspec):
                    continue
                for path in [fname, *[str(r) for r in ((fspec or {}).get("routes") or [])]]:
                    for isf in isfs:
                        cur, place = tname, tname
                        parts = path.split(".")
                        for i, part in enumerate(parts):
                            chain = _containers(isf, cur, part) if cur else None
                            if chain is None:
                                break
                            for k, ctype in chain:                    # anonymous members the part is found through
                                place = f"{place}.<anonymous #{k}>"
                                anon.add(place)
                                cur = ctype
                            if i == len(parts) - 1:
                                break
                            ty = isf.fields(cur)[part]["type"]
                            nxt = ty.get("name", "") if ty.get("kind") in ("struct", "union", "class") else ""
                            if not nxt:
                                break
                            if _ANON_TYPE.search(nxt):
                                place = f"{place}.{part}"
                                anon.add(place)
                            else:
                                place = nxt
                                named.add(nxt)
                            cur = nxt
    return sorted(named - own), sorted(anon)


def path_types(contract_path: str, *isfs: Isf, required_only: bool = False) -> list[str]:
    """The named types of path_places."""
    return path_places(contract_path, *isfs, required_only=required_only)[0]


def format_diff(d: Diff, limit: int = 40) -> str:
    out = [f"types compared {d.types_compared}, fields compared {d.fields_compared}; "
           f"layout identical: {d.identical_layout()}"]

    def block(title, items, fmt=lambda x: x):
        if items:
            out.append(f"  {title} ({len(items)}):")
            for x in items[:limit]:
                out.append("    " + fmt(x))
            if len(items) > limit:
                out.append(f"    … +{len(items) - limit}")

    block("size changed", d.size_changed, lambda x: f"{x[0]}: {x[1]:#x} -> {x[2]:#x}")
    block("offset changed", d.offset_changed, lambda x: f"{x[0]}: {x[1]:#x} -> {x[2]:#x}")
    block("type changed", d.type_changed, lambda x: f"{x[0]}: {x[1]} -> {x[2]}")
    block("fields only in A", d.fields_only_a)
    block("fields only in B", d.fields_only_b)
    block("types only in A", d.types_only_a)
    block("types only in B", d.types_only_b)
    block("enums only in A", d.enums_only_a)
    block("enums only in B", d.enums_only_b)
    block("symbols only in A", d.symbols_only_a)
    block("symbols only in B", d.symbols_only_b)
    return "\n".join(out)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("a")
    ap.add_argument("b")
    ap.add_argument("--contract", help="restrict to the types and symbols this contract names")
    ap.add_argument("--limit", type=int, default=40)
    args = ap.parse_args(argv)
    types = symbols = anonymous = None
    a, b = Isf.load(args.a), Isf.load(args.b)
    if args.contract:
        types, symbols = contract_names(args.contract)
        named, anonymous = path_places(args.contract, a, b)
        types = sorted(set(types) | set(named))
    d = diff_isf(a, b, types, symbols, anonymous)
    print(f"A = {args.a}\nB = {args.b}")
    print(format_diff(d, args.limit))
    return 0 if d.identical_layout() else 1


if __name__ == "__main__":
    sys.exit(main())
