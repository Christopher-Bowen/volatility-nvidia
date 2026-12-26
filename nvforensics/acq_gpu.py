"""Select a PCI-labelled VRAM input set before opening any framebuffer bytes.

The registry is an explicit input association, not proof that raw bytes came from
that device. Its hash and selected PCI address are retained in acquisition.source.
"""
from __future__ import annotations
import hashlib
from pathlib import Path
import re

from .acq import Acquisition, evidence_json, manifest_pci, manifest_ranges, validate_bases
from .pci import normalize_pci


def vram_mode(config):
    """Resolve the combined saved configuration and command-line arguments before reading VRAM."""
    selected = [key for key in ("gpu_data", "vram_manifest", "vram") if config.get(key)]
    if len(selected) > 1:
        raise ValueError("GPU_DATA_AMBIGUOUS: choose only one of --gpu-data, --vram-manifest or --vram")
    return selected[0] if selected else None


def recorded_pci(doc):
    """Replay compares the capture and image independently of the VRAM manifest."""
    gpu = doc["capture"]["gpu"]
    producer = doc.get("producer") or {}
    summary = (producer.get("identity") or {}).get("summary") or {}
    observed = (summary.get("pci") or {}).get("value")
    candidates = (gpu.get("pci"), observed, (producer.get("inputs") or {}).get("gpu_pci"))
    addresses = {normalize_pci(value) for value in candidates if value is not None}
    if len(addresses) > 1:
        raise ValueError("GPU_DATA_MISMATCH: capture and producer identify different GPUs")
    return next(iter(addresses), None)


def _selection(path, pci, expected_registry_sha256=None):
    try:
        return _read_selection(path, pci, expected_registry_sha256)
    except (AttributeError, IndexError, KeyError, TypeError) as error:
        raise ValueError(f"GPU_DATA_INVALID: malformed selected input ({type(error).__name__}: {error})") from error


def _read_selection(path, pci, expected_registry_sha256):
    path = Path(path)
    raw = path.read_bytes()
    digest = hashlib.sha256(raw).hexdigest()
    if expected_registry_sha256 is not None and digest != expected_registry_sha256:
        raise ValueError("GPU_DATA_CHANGED: registry hash differs from the map")
    doc = evidence_json(raw)
    if not isinstance(doc, dict) or doc.get("schema") != "nvforensics/gpu-data/1" or not isinstance(doc.get("gpus"), list):
        raise ValueError("GPU_DATA_INVALID: expected nvforensics/gpu-data/1 and gpus[]")
    entries = {}
    for entry in doc["gpus"]:
        key = entry.get("pci") if isinstance(entry, dict) else None
        if not isinstance(key, str) or not re.fullmatch(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.0", key):
            raise ValueError("GPU_DATA_INVALID: PCI addresses must be canonical domain:bus:device.0")
        if key in entries:
            raise ValueError("GPU_DATA_AMBIGUOUS: duplicate PCI address")
        entries[key] = entry
    if pci not in entries:
        raise ValueError("GPU_DATA_MISSING: no input set for the selected GPU")
    entry = entries[pci]
    def local(name):
        p = Path(name)
        return str(p if p.is_absolute() else path.parent / p)
    if bool(entry.get("files")) == bool(entry.get("manifest")):
        raise ValueError("GPU_DATA_INVALID: provide exactly one of files or manifest")
    if entry.get("manifest"):
        manifest = local(entry["manifest"])
        metadata = evidence_json(Path(manifest).read_bytes())
        manifest_pci(metadata, pci)
        specs = [(p, start) for p, start, _ in manifest_ranges(metadata, Path(manifest).parent)]
    else:
        manifest = None
        specs = [(local(e["path"]), int(e["fb_start"], 0) if isinstance(e["fb_start"], str) else e["fb_start"])
                 for e in entry["files"]]
        validate_bases(specs)
    return digest, manifest, specs


def input_paths(path, pci):
    """Custody paths for one explicitly selected input, without opening framebuffer bytes.

    This is a proposed input association only. Plugins still verify selection from
    the RAM image, and replay checks bind the registry hash to the resulting map.
    Foreign entries' manifests and data are never opened.
    """
    _digest, manifest, specs = _selection(path, pci)
    return [Path(path)] + ([Path(manifest)] if manifest else []) + [Path(p) for p, _ in specs]


def select_acquisition(path, pci, fb_size, *, expected_registry_sha256=None, expected_manifest_sha256=None):
    digest, manifest, specs = _selection(path, pci, expected_registry_sha256)
    if manifest:
        acq = Acquisition.from_manifest(manifest, fb_size=fb_size, expected_sha256=expected_manifest_sha256,
                                           expected_pci=pci)
    else:
        if expected_manifest_sha256 is not None:
            raise ValueError("VRAM manifest SHA-256 recorded but the selected GPU has no manifest")
        acq = Acquisition.from_files(specs, fb_size=fb_size)
    acq.source.update(gpu_pci=pci, gpu_data=str(path), gpu_data_sha256=digest)
    return acq


def recorded_acquisition(doc, path=None):
    """Reopen the map's PCI-labelled input with identity, path and digest checks."""
    inputs = doc.get("producer", {}).get("inputs", {})
    digest = inputs.get("gpu_data_sha256")
    if not digest:
        if path is not None:
            raise ValueError("GPU_DATA_MISSING: map has no recorded registry binding")
        return None
    gpu = doc["capture"]["gpu"]
    pci = gpu.get("pci")
    # Single-GPU maps predate capture.gpu.pci; their verified selection is
    # recorded in producer inputs. Partitioned maps must name their capture GPU.
    if not pci and "gpu_partition" not in (doc.get("attribution") or {}):
        pci = inputs.get("gpu_pci")
    if not pci or pci != inputs.get("gpu_pci"):
        raise ValueError("GPU_DATA_MISMATCH: capture and producer identify different GPUs")
    recorded_pci(doc)  # Refuse a conflicting image identity before opening the registry.
    recorded = doc["capture"]["vram"]["path"]
    if path is not None and Path(path).resolve() != Path(recorded).resolve():
        raise ValueError("GPU_DATA_MISMATCH: registry path differs from the map")
    return select_acquisition(recorded, pci, int(gpu["fb_size"], 16), expected_registry_sha256=digest,
                              expected_manifest_sha256=inputs.get("vram_manifest_sha256"))
