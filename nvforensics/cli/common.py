"""Shared CLI plumbing for the offline tools: values from a saved Volatility config (vol -c / --save-config), file
hashes for run metadata. Images are opened by Volatility (the linux.nvidia plugins), not here."""
from __future__ import annotations

import hashlib
import json
from pathlib import Path

REPO = Path(__file__).resolve().parents[2]

VOL_KEYS = {
    "dtb": "kernel.layer_name.page_map_offset",
    "kaslr": "kernel.layer_name.kernel_virtual_offset",
    "base": "base",
    "kernel_isf": "kernel.symbol_table_name.isf_url",
    "image": "kernel.layer_name.memory_layer.base_layer.location",
    "ranges_max": "ranges_max",
    "verify_parent": "verify_parent",
}


def int0(s: str) -> int:
    return int(s, 0)


def pci(name: str):
    """argparse type: a PCI bus or devfn, 0..255 (nvforensics.iommu.vtd.check_pci)."""
    import argparse

    from ..iommu.vtd import check_pci

    def parse(s: str) -> int:
        try:
            return check_pci(name, int(s, 0))
        except ValueError as e:
            raise argparse.ArgumentTypeError(str(e)) from None
    parse.__name__ = name
    return parse


def _path_from_url(u: str) -> str:
    """A Volatility location (file:// URL, percent-encoded) as a path."""
    from urllib.parse import unquote, urlparse
    if u.startswith("file://"):
        return unquote(urlparse(u).path)
    return u


def from_vol_config(path: str) -> dict:
    c = json.loads(Path(path).read_text())
    out = {k: c[key] for k, key in VOL_KEYS.items() if key in c}
    for k in ("kernel_isf", "image"):
        if k in out:
            out[k] = _path_from_url(out[k])
    layer = c.get("kernel.layer_name.class", "")
    if layer and not layer.endswith("Intel32e"):
        raise SystemExit(f"{path}: kernel layer {layer} is not 4-level x86-64 (Intel32e)")
    out["layer_class"] = layer
    return out


def sha256_file(p: str | Path) -> str:
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for b in iter(lambda: f.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def check_output_paths(outputs, inputs) -> None:
    """Refuse input/output and output/output aliases before writing evidence."""
    protected = [Path(p) for p in inputs if p is not None]
    for value in outputs:
        if value is None:
            continue
        path = Path(value)
        for other in protected:
            if path.resolve() == other.resolve() or (path.exists() and other.exists() and path.samefile(other)):
                raise ValueError(f"output {path} aliases another input or output: {other}")
        protected.append(path)
