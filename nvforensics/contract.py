"""Evaluate contract/nvidia_core.yaml against an ISF.

    nvf-contract contract/nvidia_core.yaml "$PROFILE/nvidia.json.gz" --nvidia-profile "$PROFILE"
    nvf-contract contract/nvidia_core.yaml driver.json --kernel-isf linux.json --compat observed.json

Statuses per item (contract/README.md):
    ok       present, and layout equals the baseline (or no baseline recorded)
    missing  required name does not resolve                                   -> failure
    fail     layout drifted where the code carries a literal (a `literals:` entry names the item and the aspect:
             offset, type or size)                                            -> failure
    warn     layout drifted on an item the code reads through the ISF or the tag's tables
                                                                              -> failure only with --strict
    route    the item is not where the reference tag has it, but at one of its `routes:` (another member the code
             reads it through: nvforensics.rm.routes)                        -> failure only with --strict
    note     an expect_absent item is present                                  -> never a failure
    info     an optional item is absent
    skipped  the required ISF or generated RM tables were unavailable

Use --nvidia-profile DIR to check constants and class IDs against the matching
profile's RM tables. The --tag option verifies the driver version against that
profile. This package includes no per-version RM tables.

The ISF's pointer size and byte order must match the contract. Use --compat to
write the observed layout as JSON for comparisons across driver versions.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field, asdict
from pathlib import Path
from typing import Any

import yaml

from .isf import Isf, IsfError, describe_type

FAIL_STATUSES = ("missing", "fail")
ASPECTS = ("offset", "type", "size", "stride", "pointee", "storage", "width")
# stride: the bytes between an array field's elements; pointee: the size of what a pointer field (or an array of
# pointers) points to. Both carry their number in the literal (`stride: 8`): the code fixes that, not the array's count.
# storage: the type the code reads a field as (`storage: "unsigned int"`); a bitfield's storage is its base type, so a
# field that becomes a bitfield of the same word is read by its bits (the code takes them from the ISF).
# width: the bytes the code reads a field as (`width: 8`, a u64 read): the field's size, a
# bitfield's its storage word's; any other size fails, whatever the type is called (every
# fixed-width read site is tied to such an entry).


def fixed_aspects(contract: dict[str, Any]) -> dict[str, dict[str, Any]]:
    """{"section/Type" or "section/Type.field": {aspect: value}} from the `literals:` entries that name an item: where
    the code carries the number literally, drift is a failure. The value is the literal's number for `stride` and
    `pointee`, True otherwise. A `fixed:` key on an item is refused: the literal and its reason live in `literals:`,
    so a mark cannot outlive the code that justified it unnoticed."""
    for sec, body in (contract.get("sections") or {}).items():
        for tname, spec in ((body or {}).get("types") or {}).items():
            if (spec or {}).get("fixed") is not None or any((f or {}).get("fixed") is not None
                                                            for f in ((spec or {}).get("fields") or {}).values()):
                raise ValueError(f"{sec}/{tname}: `fixed:` on an item; name the literal in `literals:` instead")
    out: dict[str, dict[str, Any]] = {}
    for lit in contract.get("literals") or []:
        if lit.get("item"):
            aspect = lit.get("aspect")
            if aspect not in ASPECTS:
                raise ValueError(f"literal {lit.get('item')}: aspect {aspect!r} is not one of {ASPECTS}")
            value: Any = True
            if aspect in ("stride", "pointee", "width"):
                value = lit.get(aspect)
                if not isinstance(value, int):
                    raise ValueError(f"literal {lit['item']}: aspect {aspect} needs its number (`{aspect}: 8`)")
            if aspect == "storage":
                value = lit.get(aspect)
                if not isinstance(value, str):
                    raise ValueError(f"literal {lit['item']}: aspect storage needs its type (`storage: \"unsigned "
                                     "int\"`)")
            if out.get(lit["item"], {}).get(aspect, value) != value:   # any aspect, not only storage
                raise ValueError(f"literal {lit['item']}: two {aspect} values ({out[lit['item']][aspect]!r} and "
                                 f"{value!r}); one item has one {aspect}")
            out.setdefault(lit["item"], {})[aspect] = value
    return out


def _element(isf: Isf, ty: dict[str, Any]) -> dict[str, Any] | None:
    return ty.get("subtype") if ty.get("kind") == "array" else None


def _stride_and_pointee(isf: Isf, ty: dict[str, Any]) -> tuple[int | None, int | None]:
    """(bytes between an array's elements, size of what the pointer — or each pointer element — points to)."""
    def size(t):                     # None where the ISF cannot size it (no pointer size: reported as `global`)
        try:
            return isf.type_size(t)
        except Exception:
            return None
    el = _element(isf, ty)
    stride = size(el) if el else None
    ptr = el if el and el.get("kind") == "pointer" else ty if ty.get("kind") == "pointer" else None
    pointee = size(ptr["subtype"]) if ptr and ptr.get("subtype") else None
    return stride, pointee


@dataclass
class Item:
    section: str
    kind: str          # symbol | type | field | enum | cast | rtti_at_zero
    name: str
    status: str
    observed: Any = None
    expected: Any = None
    note: str = ""


@dataclass
class Report:
    contract: str
    isf_path: str
    isf_producer: str
    isf_module_hashes: dict[str, str]
    items: list[Item] = field(default_factory=list)
    compat: dict[str, Any] = field(default_factory=dict)

    def counts(self) -> dict[str, int]:
        out: dict[str, int] = {}
        for it in self.items:
            out[it.status] = out.get(it.status, 0) + 1
        return out

    def failed(self, strict: bool = False) -> bool:
        bad = set(FAIL_STATUSES) | ({"warn", "route"} if strict else set())
        return any(it.status in bad for it in self.items)


def _hex(v: Any) -> Any:
    return hex(v) if isinstance(v, int) else v


def _mismatch_status(spec: dict[str, Any], fixed: bool = False) -> str:
    return "fail" if fixed else "warn"


def _check_type(rep: Report, sec: str, tname: str, spec: dict[str, Any], isf: Isf,
                fixed: dict[str, set[str]] | None = None) -> None:
    fixed = fixed or {}
    spec = spec or {}
    required = spec.get("required", True)
    note = spec.get("note", "")
    if not isf.has_type(tname):
        rep.items.append(Item(sec, "type", tname, "missing" if required else "info", note=note))
        return
    size = isf.sizeof(tname)
    comp = rep.compat.setdefault("types", {}).setdefault(tname, {"size": size, "fields": {}})
    status = "ok"
    exp_size = spec.get("size")
    if exp_size is not None and int(exp_size) != size:
        status = _mismatch_status(spec, "size" in fixed.get(f"{sec}/{tname}", ()))
    rep.items.append(Item(sec, "type", tname, status, observed=_hex(size), expected=_hex(exp_size), note=note))
    for fname, fspec in (spec.get("fields") or {}).items():
        lit = fixed.get(f"{sec}/{tname}.{fname}", set())
        fspec = fspec or {}
        fnote = fspec.get("note", "")
        # members inside anonymous structs/unions (vm_area_struct.vm_start, page.index) resolve as C names them
        if not isf.has_member(tname, fname):
            route = next((r for r in fspec.get("routes") or [] if isf.has_member(tname, r)), None)
            if route is not None:                    # read through another member at this tag (rm/routes.py)
                roff, rty = isf.member(tname, route)
                comp["fields"][fname] = {"route": route, "offset": roff, "type": describe_type(rty)}
                rep.items.append(Item(sec, "field", f"{tname}.{fname}", "route",
                                      observed={"route": route, "offset": hex(roff), "type": describe_type(rty)},
                                      note=fnote))
                continue
            rep.items.append(Item(sec, "field", f"{tname}.{fname}",
                                  "missing" if fspec.get("required", True) else "info", note=fnote))
            continue
        off, fty = isf.member(tname, fname)
        ftype = describe_type(fty)
        comp["fields"][fname] = {"offset": off, "type": ftype}
        fstatus = "ok"
        exp = fspec.get("offset")
        exp_t = fspec.get("type")
        observed: dict[str, Any] = {"offset": hex(off), "type": ftype}
        expected: dict[str, Any] = {}
        if exp is not None:
            expected["offset"] = hex(int(exp))
            if int(exp) != off:
                fstatus = _mismatch_status(fspec, "offset" in lit)
        if exp_t is not None:
            expected["type"] = exp_t
            if exp_t != ftype and fstatus != "fail":
                fstatus = _mismatch_status(fspec, "type" in lit)
        if "storage" in lit:                                        # the word the code reads; a bitfield's base
            got = describe_type(fty["type"] if fty.get("kind") == "bitfield" else fty)
            observed["storage"], expected["storage"] = got, lit["storage"]
            if got != lit["storage"]:
                fstatus = "fail"
        if "width" in lit:                                          # the bytes a fixed-width read takes
            try:                                                    # no pointer size: reported as `global`, and
                got = isf.type_size(fty["type"] if fty.get("kind") == "bitfield" else fty)   # the width is unknown
            except IsfError:
                got = None
            observed["width"], expected["width"] = got, lit["width"]
            if got != lit["width"]:
                fstatus = "fail"
        if "stride" in lit or "pointee" in lit:                     # what the code fixes, not the array's count
            stride, pointee = _stride_and_pointee(isf, fty)
            for aspect, got in (("stride", stride), ("pointee", pointee)):
                if aspect in lit:
                    observed[aspect], expected[aspect] = got, lit[aspect]
                    if got != lit[aspect]:
                        fstatus = "fail"
        rep.items.append(Item(sec, "field", f"{tname}.{fname}", fstatus, observed=observed,
                              expected=expected or None, note=fnote))


def _check_symbol(rep: Report, sec: str, sname: str, spec: dict[str, Any], isf: Isf) -> None:
    spec = spec or {}
    required = spec.get("required", True)
    note = spec.get("note", "")
    if not isf.has_symbol(sname):
        rep.items.append(Item(sec, "symbol", sname, "missing" if required else "info", note=note))
        return
    addr = isf.symbol(sname)
    stype = isf.symbols[sname].get("type")
    tdesc = describe_type(stype) if stype else None
    rep.compat.setdefault("symbols", {})[sname] = {"address": addr, "type": tdesc}
    status = "ok"
    expected: dict[str, Any] = {}
    if spec.get("type") is not None:
        expected["type"] = spec["type"]
        if tdesc != spec["type"]:
            status = _mismatch_status(spec, False)
    if spec.get("baseline") is not None:
        expected["baseline"] = hex(int(spec["baseline"]))   # addresses move between builds: recorded, never judged
    rep.items.append(Item(sec, "symbol", sname, status, observed={"address": hex(addr), "type": tdesc},
                          expected=expected or None, note=note))


def _check_enum(rep: Report, sec: str, ename: str, spec: dict[str, Any], isf: Isf) -> None:
    spec = spec or {}
    note = spec.get("note", "")
    if spec.get("by_constant"):                      # an anonymous enum (dwarf2json names it unnamed_<hash>)
        found = isf.find_enum_with(spec["by_constant"])
        label = ename
        ename = found or ename
        present = found is not None
        if present:
            values = isf.enum(ename)
            rep.compat.setdefault("enums", {})[label] = values
            status = "ok"
            for k, v in (spec.get("values") or {}).items():
                if values.get(k) != v:
                    status = _mismatch_status(spec, False)
            rep.items.append(Item(sec, "enum", label, status, observed={k: values.get(k) for k in spec.get("values")
                                                                           or {}}, expected=spec.get("values"),
                                  note=note))
            return
        ename = label
    present = isf.has_enum(ename)
    if spec.get("expect_absent"):
        rep.items.append(Item(sec, "enum", ename, "note" if present else "ok",
                              observed="present" if present else "absent", expected="absent", note=note))
        if present:
            rep.compat.setdefault("enums", {})[ename] = isf.enum(ename)
        return
    if not present:
        rep.items.append(Item(sec, "enum", ename, "missing" if spec.get("required", True) else "info", note=note))
        return
    values = isf.enum(ename)
    rep.compat.setdefault("enums", {})[ename] = values
    status = "ok"
    for k, v in (spec.get("values") or {}).items():
        if values.get(k) != v:
            status = _mismatch_status(spec, False)
    rep.items.append(Item(sec, "enum", ename, status, observed=values, expected=spec.get("values"), note=note))


def _check_cast(rep: Report, sec: str, cast: dict[str, Any], isf: Isf) -> None:
    derived, base = cast["derived"], cast["base"]
    name = f"{derived}->{base}"
    off = isf.nvoc_base_offset(derived, base)
    if off is None:
        rep.items.append(Item(sec, "cast", name, "missing", note="no __nvoc_base_* chain in the ISF"))
        return
    rep.compat.setdefault("casts", {})[name] = off
    exp = cast.get("baseline")
    status = "ok" if exp is None or int(exp) == off else _mismatch_status(cast, False)
    rep.items.append(Item(sec, "cast", name, status, observed=hex(off), expected=_hex(exp)))


def _check_rtti_at_zero(rep: Report, sec: str, tname: str, isf: Isf) -> None:
    if not isf.has_type(tname):
        rep.items.append(Item(sec, "rtti_at_zero", tname, "missing"))
        return
    fields = isf.fields(tname)
    cand = [n for n, f in fields.items() if n in ("__nvoc_rtti", "__nvoc_metadata_ptr") and int(f["offset"]) == 0]
    # from 575.64.05 the word at +0 is `union { NVOC_METADATA__<C> *__nvoc_metadata_ptr; NVOC_RTTI *__nvoc_rtti; }`
    # (DWARF: an anonymous member), and the metadata struct starts with the RTTI itself: the word still leads to the
    # class's RTTI, so the RTTI read at +0 holds (g_mem_nvoc.h:169-175, :259-260 at 575.64.05)
    if not cand:
        for n, f in fields.items():
            ty = f.get("type") or {}
            if int(f["offset"]) == 0 and ty.get("kind") == "union" and isf.has_type(ty.get("name", "")):
                inner = isf.fields(ty["name"])
                if "__nvoc_rtti" in inner and int(inner["__nvoc_rtti"]["offset"]) == 0:
                    cand = ["__nvoc_rtti (in the metadata union)"]
                    break
    rep.compat.setdefault("rtti_at_zero", {})[tname] = cand[0] if cand else None
    if cand == ["__nvoc_rtti"]:
        rep.items.append(Item(sec, "rtti_at_zero", tname, "ok", observed="__nvoc_rtti@0"))
    elif cand == ["__nvoc_rtti (in the metadata union)"]:
        rep.items.append(Item(sec, "rtti_at_zero", tname, "ok", observed="union{__nvoc_metadata_ptr, __nvoc_rtti}@0",
                              note="575+: the metadata struct starts with the RTTI, so +0 still leads to it"))
    elif cand:
        rep.items.append(Item(sec, "rtti_at_zero", tname, "warn", observed=f"{cand[0]}@0",
                              expected="__nvoc_rtti@0", note="header renamed; needs a quirk"))
    else:
        first = min(fields.items(), key=lambda kv: int(kv[1]["offset"]))[0] if fields else None
        rep.items.append(Item(sec, "rtti_at_zero", tname, "fail", observed=f"{first}@0",
                              expected="__nvoc_rtti@0", note="no RTTI/metadata pointer at +0"))


def _check_constants(rep: Report, sec: str, values: dict[str, Any], tables) -> None:
    """A constant is its reference value, or {value:, required: false} for one whose absence from a tag's table the
    code reports instead of failing on (a table generated before the generator read it)."""
    for name, spec in values.items():
        exp, required = (spec["value"], spec.get("required", True)) if isinstance(spec, dict) else (spec, True)
        if tables is None:
            rep.items.append(Item(sec, "constant", name, "skipped", expected=_hex(exp),
                                  note="no RM tables supplied. Use --nvidia-profile DIR to check constants"))
            continue
        got = tables.constant(name)
        status = ("missing" if required else "info") if got is None else "ok" if got == int(exp) else "warn"
        rep.compat.setdefault("constants", {})[name] = got
        rep.items.append(Item(sec, "constant", name, status, observed=_hex(got), expected=_hex(exp),
                              note=f"driver {tables.tag} RM tables"))


def _check_class_ids(rep: Report, sec: str, values: dict[str, Any], tables) -> None:
    for name, exp in values.items():
        if tables is None:
            rep.items.append(Item(sec, "class_id", name, "skipped", expected=_hex(exp),
                                  note="no RM tables supplied. Use --nvidia-profile DIR to check class IDs"))
            continue
        got = (tables.nvoc_class_ids or {}).get(name)
        status = "missing" if got is None else "ok" if got == int(exp) else "warn"
        rep.compat.setdefault("class_ids", {})[name] = got
        rep.items.append(Item(sec, "class_id", name, status, observed=_hex(got), expected=_hex(exp),
                              note=f"__nvoc_class_id_{name} at {tables.tag}"))


def _check_global(rep: Report, contract: dict[str, Any], isf: Isf) -> None:
    """The ISF's pointer size and endianness against the contract's: both required on both sides."""
    for key, read in (("pointer_size", isf.pointer_size), ("endian", isf.endian)):
        if contract.get(key) is None:
            raise ValueError(f"the contract states no {key}")
        try:
            got = read()
        except IsfError as e:
            rep.items.append(Item("global", key, key, "missing", note=str(e)))
            continue
        want = int(contract[key]) if key == "pointer_size" else str(contract[key])
        rep.items.append(Item("global", key, key, "ok" if got == want else "fail", observed=got, expected=want))


def evaluate(contract: dict[str, Any], isf: Isf, kernel_isf: Isf | None = None, tables=None) -> Report:
    """tables: the ISF's tag's rm.tables.RmTables (constants and class ids); without it they are `skipped`."""
    rep = Report(contract=contract.get("contract", "?"), isf_path=isf.path or "<memory>",
                 isf_producer=f"{isf.producer} format {isf.format}", isf_module_hashes=isf.module_hashes())
    fixed = fixed_aspects(contract)
    _check_global(rep, contract, isf)
    for sec, body in (contract.get("sections") or {}).items():
        body = body or {}
        target = isf
        if body.get("target") == "kernel":
            if kernel_isf is None:
                rep.items.append(Item(sec, "section", sec, "skipped", note="no --kernel-isf given"))
                continue
            target = kernel_isf
        for sname, spec in (body.get("symbols") or {}).items():
            _check_symbol(rep, sec, sname, spec, target)
        for tname, spec in (body.get("types") or {}).items():
            _check_type(rep, sec, tname, spec, target, fixed)
        for ename, spec in (body.get("enums") or {}).items():
            _check_enum(rep, sec, ename, spec, target)
        for cast in body.get("casts") or []:
            _check_cast(rep, sec, cast, target)
        for tname in body.get("rtti_at_zero") or []:
            _check_rtti_at_zero(rep, sec, tname, target)
        if body.get("constants"):
            _check_constants(rep, sec, body["constants"], tables)
        if body.get("class_ids"):
            _check_class_ids(rep, sec, body["class_ids"], tables)
    return rep


# ---------------------------------------------------------------------- the code's literals
STRIDE = re.compile(r"\b8 \* \w|\* 8\b")                      # an 8-byte stride in the walkers' arithmetic
STRIDE_DIRS = ("nvforensics/vol", "nvforensics/rm", "nvforensics/iommu", "nvforensics/gmmu")
STRIDE_EXEMPT = ("legacy_v17.py",)                   # Only reader code is subject to the stride check.
_PAIR = re.compile(r'\(\s*"([A-Za-z_]\w*)"\s*,\s*"([\w.]+)"')                    # f("T", "path")
_PAIR_AT = re.compile(r'\(\s*"([A-Za-z_]\w*)"\s*,\s*[^"()]{1,80}?,\s*"([\w.]+)"\s*\)')   # get("T", addr, "path")
_SIZEOF = re.compile(r'sizeof\(\s*"([A-Za-z_]\w*)"\s*\)')


def isf_reads(root: Path, isf: Isf, files=None) -> tuple[set[tuple[str, str]], set[str]]:
    """What the library and the plugins read through the ISF, found in their source: every (type, member) a call names
    with literal strings — each step of a dotted path resolved through `isf` — and every type whose sizeof they take.
    files: only these source files (default: every .py under nvforensics/ and plugins/)."""
    pairs: set[tuple[str, str]] = set()
    sizes: set[str] = set()
    if files is None:
        files = [*(root / "nvforensics").rglob("*.py"), *(root / "plugins").rglob("*.py")]
    for p in sorted(files):
        text = p.read_text(errors="replace")
        sizes.update(_SIZEOF.findall(text))
        for t, path in [*_PAIR.findall(text), *_PAIR_AT.findall(text)]:
            if not isf.has_type(t):
                continue
            pairs.add((t, path))
            cur = t
            for part in path.split("."):
                if not isf.has_member(cur, part):
                    break
                pairs.add((cur, part))
                cur = isf.member(cur, part)[1].get("name", "")
    return pairs, sizes


def check_literals(contract: dict[str, Any], root: Path, isf: Isf) -> list[str]:
    """What makes `literals:` true: each entry's text is in its file; each item it names is in the contract;
    no item fixed on its offset or size is read through the ISF by the code (a stale mark); every 8-byte stride in the
    walkers is one of the entries. Returns the problems, empty when there are none."""
    problems: list[str] = []
    items = {f"{sec}/{t}" for sec, b in (contract.get("sections") or {}).items() for t in ((b or {}).get("types") or {})}
    items |= {f"{sec}/{t}.{f}" for sec, b in (contract.get("sections") or {}).items()
              for t, spec in ((b or {}).get("types") or {}).items() for f in ((spec or {}).get("fields") or {})}
    by_file: dict[str, list[re.Pattern]] = {}
    for lit in contract.get("literals") or []:
        f, pat = lit.get("file"), lit.get("pattern")
        if not f or not pat or not (lit.get("reason") and (lit.get("item") or lit.get("source"))):
            problems.append(f"literal {lit}: needs file, pattern, reason and an item or a source")
            continue
        rx = re.compile(pat)
        by_file.setdefault(f, []).append(rx)
        src = root / f
        if not src.exists() or not rx.search(src.read_text(errors="replace")):
            problems.append(f"literal {f}: {pat!r} is not in the code")
        if lit.get("item") and lit["item"] not in items:
            problems.append(f"literal {f}: item {lit['item']} is not in the contract")
    pairs, sizes = isf_reads(root, isf)
    for item, aspects in fixed_aspects(contract).items():
        tf = item.split("/", 1)[1]
        t, _, fld = tf.partition(".")
        if "offset" in aspects and fld and (t, fld) in pairs:
            problems.append(f"{item}: fixed on its offset, but the code reads it through the ISF")
        if "size" in aspects and t in sizes:
            problems.append(f"{item}: fixed on its size, but the code takes sizeof({t}) from the ISF")
    for d in STRIDE_DIRS:
        for p in sorted((root / d).glob("*.py")):
            if p.name in STRIDE_EXEMPT:
                continue
            rel = str(p.relative_to(root))
            for n, line in enumerate(p.read_text(errors="replace").splitlines(), 1):
                code = line.split("#", 1)[0]
                if STRIDE.search(code) and not any(rx.search(code) for rx in by_file.get(rel, [])):
                    problems.append(f"{rel}:{n}: an 8-byte stride no `literals:` entry names: {code.strip()}")
    return problems


def load_contract(path: str | Path) -> dict[str, Any]:
    with open(path, "r", encoding="utf-8") as f:
        return yaml.safe_load(f)


def format_report(rep: Report, verbose: bool = False) -> str:
    lines = [f"contract {rep.contract} vs {rep.isf_path}", f"  isf: {rep.isf_producer}; module hashes {rep.isf_module_hashes}"]
    for it in rep.items:
        if not verbose and it.status == "ok":
            continue
        obs = f" observed={it.observed}" if it.observed is not None else ""
        exp = f" expected={it.expected}" if it.expected is not None else ""
        note = f"  # {it.note}" if it.note else ""
        lines.append(f"  [{it.status:7}] {it.section}/{it.kind} {it.name}{obs}{exp}{note}")
    c = rep.counts()
    lines.append("  " + " ".join(f"{k}={v}" for k, v in sorted(c.items())))
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("contract")
    ap.add_argument("isf", nargs="+", help="driver ISF JSON (.json or .json.gz); several allowed")
    ap.add_argument("--kernel-isf", help="Linux kernel ISF for sections with target: kernel")
    ap.add_argument("--nvidia-profile", metavar="DIR", help="verify one ISF against a generated profile "
                    "and check constants and class IDs with its RM tables")
    ap.add_argument("--tag", help="driver version to check against the generated profile supplied with --nvidia-profile")
    ap.add_argument("--strict", action="store_true", help="treat warn (ISF-read layout drift) as failure")
    ap.add_argument("--compat", help="write observed layout JSON here (one file, or a directory for several ISFs "
                    "with distinct names after removing .json or .json.gz)")
    ap.add_argument("-v", "--verbose", action="store_true", help="list ok items too")
    args = ap.parse_args(argv)

    # Plan the entire batch before writing anything. Separate driver profiles
    # often use the same ISF basename, even when they describe different builds.
    outputs = [Path(args.compat) if args.compat else None] * len(args.isf)
    if args.compat and len(args.isf) > 1:
        outputs = []
        for path in args.isf:
            stem = Path(path).name.removesuffix(".json.gz").removesuffix(".json")
            out = Path(args.compat) / (stem + ".compat.json")
            if out in outputs:
                ap.error(f"--compat output collision at {out}. Use distinct ISF names or run each ISF separately.")
            outputs.append(out)

    contract = load_contract(args.contract)
    kisf = Isf.load(args.kernel_isf) if args.kernel_isf else None
    tables = None
    if args.nvidia_profile or args.tag:
        from . import profile
        from .rm.tables import RmTables
        try:
            if args.nvidia_profile:
                prof = profile.Profile.load(args.nvidia_profile)
                if args.tag and args.tag != prof.tag:
                    ap.error(f"PROFILE_MISMATCH: --tag {args.tag} disagrees with profile {prof.tag}")
                if len(args.isf) != 1 or profile.sha256(Path(args.isf[0])) != prof.doc["files"]["isf"]["sha256"]:
                    ap.error("PROFILE_MISMATCH: provide the single ISF recorded in --nvidia-profile")
                tables = RmTables(prof.tag, path=prof.path("rm_tables"))
            else:
                tables = RmTables(args.tag)
        except (OSError, ValueError, KeyError) as exc:
            ap.error(f"{exc} (supply a complete profile with --nvidia-profile DIR)")
    rc = 0
    for path, out in zip(args.isf, outputs):
        rep = evaluate(contract, Isf.load(path), kisf, tables)
        print(format_report(rep, args.verbose))
        if out is not None:
            if len(args.isf) > 1:
                out.parent.mkdir(parents=True, exist_ok=True)
            payload = {"isf": rep.isf_path, "producer": rep.isf_producer, "module_hashes": rep.isf_module_hashes,
                       "counts": rep.counts(), "compat": rep.compat,
                       "items": [asdict(it) for it in rep.items if it.status != "ok"]}
            out.write_text(json.dumps(payload, indent=1))
            print(f"  compat -> {out}")
        if rep.failed(args.strict):
            rc = 1
    return rc


if __name__ == "__main__":
    sys.exit(main())
