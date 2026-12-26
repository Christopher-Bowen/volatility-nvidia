#!/usr/bin/env python3
"""repair_isf.py — rewrite the null type subtypes dwarf2json 0.9.0 writes for C11 `_Atomic` types to `void`.

    python3 tools/isf_build/repair_isf.py IN.json OUT.json      # .json or .json.gz on either side

dwarf2json 0.9.0 can emit a null subtype for pointers and arrays involving C11
`_Atomic` types. Volatility's ISF schema requires a type descriptor. For entries
under `symbols/`, this script substitutes the `void` base type and prints every
affected path. The original element type cannot be recovered from the null value.
Review the affected symbols before interpreting them.

A null subtype elsewhere, such as a structure member, stops the repair. The input
must round-trip through dwarf2json's two-space JSON format byte for byte. When
there are no null subtypes the decompressed JSON is unchanged. Both successful
cases return exit status 0.
"""
from __future__ import annotations

import gzip
import json
import sys
from pathlib import Path

VOID = {"kind": "base", "name": "void"}


def null_subtypes(o, path: str = "") -> list[str]:
    """The path of every type descriptor whose `subtype` is null."""
    out: list[str] = []
    if isinstance(o, dict):
        if "subtype" in o and o["subtype"] is None:
            out.append(path)
        for k, v in o.items():
            out += null_subtypes(v, f"{path}/{k}" if path else str(k))
    elif isinstance(o, list):
        for i, v in enumerate(o):
            out += null_subtypes(v, f"{path}[{i}]")
    return out


def _set_void(o) -> None:
    if isinstance(o, dict):
        if "subtype" in o and o["subtype"] is None:
            o["subtype"] = dict(VOID)
        for v in o.values():
            _set_void(v)
    elif isinstance(o, list):
        for v in o:
            _set_void(v)


def dump(isf: dict) -> bytes:
    """dwarf2json's own layout (two-space indent, no trailing newline)."""
    return json.dumps(isf, indent=2).encode()


def repair(raw: bytes) -> tuple[bytes, list[str]]:
    """(the repaired JSON bytes, the repaired paths). Refuses input that does not round-trip through dump()."""
    isf = json.loads(raw)
    if dump(isf) != raw:
        raise SystemExit("the input is not in dwarf2json's two-space layout: refusing to rewrite it (only null "
                         "subtypes may change)")
    paths = null_subtypes(isf)
    if not paths:
        return raw, []
    outside = [q for q in paths if not q.startswith("symbols/")]
    if outside:                                         # a type the core may read: its layout would change
        raise SystemExit(f"null subtypes outside symbols/ ({len(outside)}): {', '.join(outside[:8])}"
                         f"{f' (+{len(outside) - 8} more)' if len(outside) > 8 else ''}; not repaired: a struct "
                         "member or type set to void would read at another layout")
    if isf.get("base_types", {}).get("void", {}).get("kind") != "void":
        raise SystemExit("the profile has no `void` base type to point the null subtypes at")
    _set_void(isf)
    return dump(isf), paths


def _read(p: Path) -> bytes:
    b = p.read_bytes()
    return gzip.decompress(b) if p.suffix == ".gz" else b


def _write(p: Path, b: bytes) -> None:
    p.write_bytes(gzip.compress(b, compresslevel=9, mtime=0) if p.suffix == ".gz" else b)


def main(argv=None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        print(__doc__.split("\n\n")[1], file=sys.stderr)
        return 2
    out, paths = repair(_read(Path(args[0])))
    _write(Path(args[1]), out)
    for p in paths:
        print(p)
    return 0


if __name__ == "__main__":
    sys.exit(main())
