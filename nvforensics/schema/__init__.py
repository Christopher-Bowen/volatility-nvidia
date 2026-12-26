"""Validate and compare GpuMemoryMap JSON documents.

    from nvforensics.schema import validate, normalise
    errors = validate(doc)            # Returns an empty list for a valid document.
    canon = normalise(doc)            # Prepare a copy for comparison.

The validator implements the JSON Schema 2020-12 keywords used in
gpu_memory_map.v1.json. SUPPORTED lists the validation keywords.
"""
from __future__ import annotations

import copy
import json
import re
from functools import lru_cache
from pathlib import Path
from typing import Any

SCHEMA_FILE = Path(__file__).resolve().parent / "gpu_memory_map.v1.json"
SCHEMA_ID = "nvforensics/gpu-memory-map"
VERSION = "1.0.0"                  # Map schema version, independent of package releases.
SUPPORTED = {"type", "required", "properties", "additionalProperties", "items", "prefixItems", "minItems",
             "maxItems", "enum", "const", "pattern", "minimum", "oneOf", "$ref"}
ANNOTATIONS = {"$schema", "$id", "title", "description", "$defs"}

_TYPES = {
    "object": lambda v: isinstance(v, dict),
    "array": lambda v: isinstance(v, list),
    "string": lambda v: isinstance(v, str),
    "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
    "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
    "boolean": lambda v: isinstance(v, bool),
    "null": lambda v: v is None,
}


@lru_cache(maxsize=None)
def load_schema() -> dict:
    return json.loads(SCHEMA_FILE.read_text())


def keywords_used(node: Any, out: set | None = None) -> set:
    out = set() if out is None else out
    if isinstance(node, dict):
        for k, v in node.items():
            out.add(k)
            if k in ("properties", "$defs"):
                for sub in v.values():
                    keywords_used(sub, out)
            elif k in ("items", "additionalProperties") and isinstance(v, dict):
                keywords_used(v, out)
            elif k in ("prefixItems", "oneOf"):
                for sub in v:
                    keywords_used(sub, out)
    return out


def _resolve(root: dict, ref: str) -> dict:
    if not ref.startswith("#/"):
        raise ValueError(f"only local refs are supported: {ref}")
    node: Any = root
    for part in ref[2:].split("/"):
        node = node[part]
    return node


def _json_equal(a: Any, b: Any) -> bool:
    """JSON equality keeps booleans distinct from numbers, including nested values."""
    if isinstance(a, bool) or isinstance(b, bool):
        return type(a) is type(b) and a == b
    if isinstance(a, (int, float)) and isinstance(b, (int, float)):
        return a == b
    if type(a) is not type(b):
        return False
    if isinstance(a, dict):
        return a.keys() == b.keys() and all(_json_equal(v, b[k]) for k, v in a.items())
    if isinstance(a, list):
        return len(a) == len(b) and all(_json_equal(x, y) for x, y in zip(a, b))
    return a == b


def _check(root: dict, s: dict, v: Any, path: str, errs: list[str]) -> None:
    if len(errs) > 200:
        return
    if "$ref" in s:
        _check(root, _resolve(root, s["$ref"]), v, path, errs)
    if "type" in s:
        types = s["type"] if isinstance(s["type"], list) else [s["type"]]
        if not any(_TYPES[t](v) for t in types):
            errs.append(f"{path}: expected {'/'.join(types)}, got {type(v).__name__}")
            return
    if "const" in s and not _json_equal(v, s["const"]):
        errs.append(f"{path}: expected {s['const']!r}")
    if "enum" in s and not any(_json_equal(v, candidate) for candidate in s["enum"]):
        errs.append(f"{path}: {v!r} not in {s['enum']}")
    if "pattern" in s and isinstance(v, str) and not re.search(s["pattern"], v):
        errs.append(f"{path}: {v!r} does not match {s['pattern']}")
    if "minimum" in s and isinstance(v, (int, float)) and not isinstance(v, bool) and v < s["minimum"]:
        errs.append(f"{path}: {v} < {s['minimum']}")
    if "oneOf" in s:
        ok = 0
        for sub in s["oneOf"]:
            e: list[str] = []
            _check(root, sub, v, path, e)
            ok += not e
        if ok != 1:
            errs.append(f"{path}: matches {ok} of the oneOf alternatives (need exactly 1)")
    if isinstance(v, dict):
        for k in s.get("required", []):
            if k not in v:
                errs.append(f"{path}: missing {k!r}")
        props = s.get("properties", {})
        for k, sub in props.items():
            if k in v:
                _check(root, sub, v[k], f"{path}.{k}", errs)
        extra = s.get("additionalProperties")
        if isinstance(extra, dict):
            for k, val in v.items():
                if k not in props:
                    _check(root, extra, val, f"{path}.{k}", errs)
        elif extra is False:
            for k in v:
                if k not in props:
                    errs.append(f"{path}: unexpected {k!r}")
    if isinstance(v, list):
        if "minItems" in s and len(v) < s["minItems"]:
            errs.append(f"{path}: {len(v)} items < {s['minItems']}")
        if "maxItems" in s and len(v) > s["maxItems"]:
            errs.append(f"{path}: {len(v)} items > {s['maxItems']}")
        pre = s.get("prefixItems", [])
        for i, sub in enumerate(pre[:len(v)]):
            _check(root, sub, v[i], f"{path}[{i}]", errs)
        if "items" in s:
            for i in range(len(pre), len(v)):
                _check(root, s["items"], v[i], f"{path}[{i}]", errs)


def validate(doc: Any, schema: dict | None = None) -> list[str]:
    """Errors (empty list = valid). Stops collecting after ~200."""
    root = schema or load_schema()
    errs: list[str] = []
    _check(root, root, doc, "$", errs)
    return errs


def check_physical_pages(mapping: dict) -> int:
    """Check the two alternative SYS translation forms before using either of them."""
    size = mapping["size"]
    if type(size) is not int or size <= 0 or size % 4096:
        raise ValueError("invalid SYS mapping size, expected whole 4 KiB pages")
    count = size // 4096
    if "phys" in mapping and "phys_pages" in mapping:
        raise ValueError("conflicting phys and phys_pages in SYS mapping")
    if "phys_pages" in mapping:
        pages = mapping["phys_pages"]
        if not isinstance(pages, list) or len(pages) != count:
            raise ValueError("phys_pages must contain exactly one entry per 4 KiB page")
        addresses = (p for p in pages if p is not None)
    elif "phys" in mapping:
        addresses = (mapping["phys"],)
    else:
        return count
    for address in addresses:
        if not isinstance(address, str) or re.fullmatch(r"0x[0-9a-fA-F]{1,16}", address) is None:
            raise ValueError("invalid SYS physical address")
        base = int(address, 16)
        if base % 4096 or base + (size if "phys" in mapping else 4096) > 1 << 64:
            raise ValueError("unaligned or out-of-range SYS physical address")
    return count


def check_replay_mappings(doc: dict, *, max_pages=None) -> None:
    """Check saved translation claims even if the later walk would refuse a page."""
    for space in doc.get("va_spaces", []):
        for mapping in space["mappings"]:
            if mapping["ap"] in ("VID", "PEER"):
                if "phys" in mapping or "phys_pages" in mapping:
                    raise ValueError("a non-SYS mapping cannot claim SYS physical pages")
                continue
            count = check_physical_pages(mapping)
            if max_pages is not None and count > max_pages:
                raise ValueError(f"SYS mapping exceeds replay limit of {max_pages} pages")


# ---------------------------------------------------------------------- normalisation for map comparison
VOLATILE = {("producer",), ("capture", "ram", "path"), ("capture", "vram", "path")}


def normalise(doc: dict) -> dict:
    """Return a copy with the producer and input paths removed and key lists sorted.

    Use this to compare maps. The result can still contain sensitive image data.
    """
    d = copy.deepcopy(doc)
    d.pop("producer", None)
    for p in VOLATILE:
        node = d
        for k in p[:-1]:
            node = node.get(k, {})
        if isinstance(node, dict):
            node.pop(p[-1], None)
    d["clients"] = sorted(d.get("clients", []), key=lambda c: int(c["h_client"], 16))
    d["resources"] = sorted(d.get("resources", []),
                            key=lambda r: (int(r["h_client"], 16), int(r["h_resource"], 16), int(r["node"], 16)))
    for s in d.get("va_spaces", []):
        s["mappings"] = sorted(s.get("mappings", []), key=lambda m: (int(m["va"], 16), m["size"]))
    d["va_spaces"] = sorted(d.get("va_spaces", []), key=lambda s: (s["pdb_aperture"], int(s["pdb"], 16)))
    for h in d.get("host", []):
        h["pages"] = sorted(h.get("pages", []), key=lambda p: int(p[0], 16))
    # a pid that owns no VA space has no pdb (legacy imports): it sorts first among its pid's entries
    d["host"] = sorted(d.get("host", []), key=lambda h: (h["pid"], int(h["pdb"], 16) if h.get("pdb") else -1))
    return d


def diff(a: Any, b: Any, path: str = "$", out: list[str] | None = None, limit: int = 50) -> list[str]:
    """Paths where two (normalised) documents differ, first `limit`."""
    out = [] if out is None else out
    if len(out) >= limit:
        return out
    if isinstance(a, dict) and isinstance(b, dict):
        for k in sorted(set(a) | set(b)):
            if k not in a or k not in b:
                out.append(f"{path}.{k}: only in {'b' if k not in a else 'a'}")
            else:
                diff(a[k], b[k], f"{path}.{k}", out, limit)
    elif isinstance(a, list) and isinstance(b, list):
        if len(a) != len(b):
            out.append(f"{path}: {len(a)} vs {len(b)} items")
        for i, (x, y) in enumerate(zip(a, b)):
            diff(x, y, f"{path}[{i}]", out, limit)
            if len(out) >= limit:
                break
    elif not _json_equal(a, b):
        out.append(f"{path}: {a!r} vs {b!r}")
    return out
