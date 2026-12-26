"""The nvidia ISF as a Volatility symbol table.

    bundled_isf(tag)                                   resolve the active profile's ISF or a local reference
    load_nvidia_symbols(context, config_path, tag, isf) add a table to the symbol space; returns its name
    nvidia_table(context, config_path, tag, isf)       the same, loaded once per context, tag and file
    nvidia_layout(tag, isf)                            nvforensics.layout.assess() for that ISF and tag (cached)

Types are looked up when a reader asks for them (Volatility resolves them lazily), so a tag whose ISF lacks a type
fails only the read that needs it.
"""
from __future__ import annotations

import hashlib
import json
import tempfile
import weakref
from contextlib import contextmanager
from pathlib import Path
from typing import Optional
from urllib.parse import unquote, urlparse

from volatility3.framework import interfaces
from volatility3.framework.layers import resources
from volatility3.framework.symbols import intermed

from .. import layout
from ..isf import Isf
from ..resources import asset

_TABLES: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()


def bundled_isf(tag: str) -> Path:
    """Resolve the active profile's ISF, falling back to a local reference when present."""
    from ..profile import active
    prof = active(tag)
    if prof is not None:
        return prof.path("isf")
    ko = asset("isf") / f"nvidia-{tag}.json.gz"
    matrix = asset("isf") / "matrix" / f"nvidia-{tag}.json.gz"
    return ko if ko.exists() or not matrix.exists() else matrix


def isf_url(tag: str, isf: Optional[str] = None) -> str:
    """The URL of the ISF a run reads: `isf` (a path or URL), else the ISF selected for `tag`."""
    return isf if isf and "://" in isf else Path(isf or bundled_isf(tag)).resolve().as_uri()


def _source(tag: str, isf: Optional[str]) -> tuple[str, bytes | None, str | None]:
    """Bind both consumers to the file bytes, including rebuilds with unchanged size and mtime."""
    from ..profile import ProfileError, active
    url = isf_url(tag, isf)
    u = urlparse(url)
    if u.scheme != "file":
        return url, None, None     # a URL alone is never a content identity
    path = Path(unquote(u.path))
    if not path.is_file():
        raise FileNotFoundError(f"no ISF file {path} (check the ISF path or supply a complete --nvidia-profile DIR)")
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    prof = active(tag)
    if prof is not None and (not isf or path.resolve() == prof.path("isf").resolve()):
        if digest != prof.doc["files"]["isf"]["sha256"]:
            raise ProfileError(f"{path}: ISF sha256 changed since profile verification")
    return url, raw, digest


@contextmanager
def _snapshot(url: str, raw: bytes | None):
    """Volatility takes a URL. Give it exactly the bytes hashed, preserving its decompression rules."""
    if raw is None:
        yield url
        return
    with tempfile.TemporaryDirectory() as folder:
        p = Path(folder) / Path(unquote(urlparse(url).path)).name
        p.write_bytes(raw)
        yield p.resolve().as_uri()


def _load(context, config_path, url, raw):
    name = context.symbol_space.free_table_name("nvidia")
    with _snapshot(url, raw) as source:
        table = intermed.IntermediateSymbolTable(context, interfaces.configuration.path_join(config_path, name),
                                                 name, isf_url=source)
    table.config["isf_url"] = url  # keep the original provenance, never a temporary file
    context.symbol_space.append(table)
    return name


def load_nvidia_symbols(context: interfaces.context.ContextInterface, config_path: str,
                        tag: str, isf: Optional[str] = None) -> str:
    """Add a new table for the selected ISF, independently of any cached table."""
    url, raw, _ = _source(tag, isf)
    return _load(context, config_path, url, raw)


def nvidia_table(context: interfaces.context.ContextInterface, config_path: str, tag: str,
                 isf: Optional[str] = None) -> str:
    """Reuse only a registered table for these exact symbol bytes."""
    url, raw, digest = _source(tag, isf)
    if digest is None:
        return _load(context, config_path, url, raw)
    cache = _TABLES.setdefault(context, {})
    key = (tag, url, digest)
    entry = cache.get(key)
    if entry is not None:
        name, ref = entry
        if name in context.symbol_space and ref() is context.symbol_space[name]:
            return name
    name = _load(context, config_path, url, raw)
    cache[key] = (name, weakref.ref(context.symbol_space[name]))
    return name


_LAYOUT: dict = {}


def nvidia_layout(tag: str, isf: Optional[str] = None) -> dict:
    """Assess exactly the symbol bytes used for the reader. A changed profile requires a fresh assessment."""
    url, raw, digest = _source(tag, isf)
    from ..profile import active
    prof = active(tag)
    # The assessment also depends on the selected RM tables and reference layout.
    key = (url, tag, digest, prof.manifest_sha256 if prof is not None else None)
    if digest is not None and key in _LAYOUT:
        return _LAYOUT[key]
    with _snapshot(url, raw) as source, resources.ResourceAccessor().open(source) as f:
        assessed = layout.assess(Isf(json.load(f), url), tag)
    if digest is not None:
        _LAYOUT[key] = assessed
    return assessed
