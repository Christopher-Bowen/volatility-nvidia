"""Metadata-only inventory of the core's observed client/resource graph.

No process-name classification, capture reads, new ownership decisions or driver
walks. Input maps are evidence indexes, not fresh verification of their sources.
All IDs are local to this result and qualified by its source-map identity.
"""
from __future__ import annotations

import collections
import copy
import gzip
import hashlib
import io
import json
import math
import re
from pathlib import Path

from nvforensics.schema import validate
from nvforensics.allocation import attribution_refusal
from nvforensics import __version__

SCHEMA = "nvforensics/allocation-inventory/1"
MAX_MAP_BYTES = 64 << 20
MAX_ITEMS = 1_000_000
MAX_DEPTH = 128
LIMIT = 1 << 64


class InventoryError(ValueError):
    """A named input or budget refusal; no successful report is emitted."""


def _fail(code, message):
    raise InventoryError(f"{code}: {message}")


def _number(value, label, maximum=(1 << 53) - 1):
    if isinstance(value, bool) or not isinstance(value, int) or not 0 <= value <= maximum:
        _fail("INVENTORY_INVALID_RANGE", label)
    return value


def _addr(value):
    if not isinstance(value, str) or not re.fullmatch(r"0x[0-9a-f]+", value) or int(value, 16) >= LIMIT:
        _fail("INVENTORY_INVALID_ADDRESS", repr(value))
    return int(value, 16)


def _positive_pointer(value):
    return value is not None and _addr(value) != 0


def _runs(values, maximum=(1 << 53) - 1):
    out = []
    for address, size in values:
        start, size = _addr(address), _number(size, "run length", maximum)
        if start + size > LIMIT or not size:
            _fail("INVENTORY_INVALID_RANGE", "empty or overflowing physical run")
        out.append((start, start + size))
    return out


def _merge(ranges):
    out = []
    for a, b in sorted(ranges):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(b, out[-1][1]))
        else:
            out.append((a, b))
    return out


def _length(ranges):
    return sum(b-a for a, b in _merge(ranges))


def _encoded(ranges):
    return [[hex(a), b-a] for a, b in _merge(ranges)]


def _regions(values):
    out = []
    for lo, hi in values:
        a, b = _addr(lo), _addr(hi)
        if b <= a:
            _fail("INVENTORY_INVALID_RANGE", "empty or reversed acquisition interval")
        out.append((a, b))
    return _merge(out)


def _overlap_size(left, right):
    left, right = _merge(left), _merge(right)
    i = j = total = 0
    while i < len(left) and j < len(right):
        a, b = left[i]; c, d = right[j]
        total += max(0, min(b, d)-max(a, c))
        if b <= d:
            i += 1
        else:
            j += 1
    return total


def _residency(memory, selected):
    tag = memory.get("gpu") or {}
    resident = tag.get("objgpu")
    if not _positive_pointer(selected):
        return "unknown"
    if _positive_pointer(resident) and resident == selected:
        return "selected"
    # This is the core's recorded selected-GPU IOVA-list decision, not a new
    # inference from identical host addresses or the referencing Memory.pGpu.
    io = memory.get("gpu_iova") or {}
    if (memory["aperture"] == "SYSMEM" and io.get("complete") is True
            and io.get("iovaspace_id") is not None and memory.get("iova_state") == "ok"
            and memory.get("iova_runs")):
        return "selected_shared_host"
    return "other_gpu" if _positive_pointer(resident) else "unknown"


def _unique_pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            _fail("INVENTORY_INVALID_MAP", f"duplicate JSON key {key!r}")
        result[key] = value
    return result


def load_map(path, max_bytes=MAX_MAP_BYTES):
    """Bound both compressed input and decoded JSON; hash exact supplied bytes."""
    if not isinstance(max_bytes, int) or isinstance(max_bytes, bool) or max_bytes <= 0:
        _fail("INVENTORY_BUDGET", "max map bytes must be positive")
    path = Path(path)
    with path.open("rb") as stream:
        raw = stream.read(max_bytes + 1)
    if len(raw) > max_bytes:
        _fail("INVENTORY_BUDGET", "input map exceeds byte limit")
    decoded = raw
    if raw.startswith(b"\x1f\x8b"):
        with gzip.GzipFile(fileobj=io.BytesIO(raw)) as stream:
            decoded = stream.read(max_bytes + 1)
    if len(decoded) > max_bytes:
        _fail("INVENTORY_BUDGET", "decoded map exceeds byte limit")
    try:
        doc = json.loads(decoded, object_pairs_hook=_unique_pairs,
                         parse_constant=lambda value: _fail("INVENTORY_INVALID_MAP", value))
    except (ValueError, UnicodeError, RecursionError) as exc:
        if isinstance(exc, InventoryError):
            raise
        _fail("INVENTORY_INVALID_MAP", str(exc))
    return doc, {"path": str(path.resolve()), "sha256": hashlib.sha256(raw).hexdigest(),
                 "bytes": len(raw), "decoded_bytes": len(decoded)}


def build_inventory(doc, *, source=None, max_items=MAX_ITEMS):
    """Consume a 1.0.0 map. Completeness of processing is not completeness of RAM/RM."""
    if not isinstance(doc, dict) or doc.get("schema") != "nvforensics/gpu-memory-map" or doc.get("version") != "1.0.0":
        _fail("INVENTORY_SCHEMA_UNSUPPORTED", "requires GpuMemoryMap 1.0.0")
    if not isinstance(max_items, int) or isinstance(max_items, bool) or max_items <= 0:
        _fail("INVENTORY_BUDGET", "max items must be positive")
    # Bound all containers before schema traversal or constructing a report.
    stack, count = [(doc, 0)], 0
    while stack:
        item, depth = stack.pop(); count += 1
        if count > max_items:
            _fail("INVENTORY_BUDGET", "map item limit reached")
        if depth > MAX_DEPTH:
            _fail("INVENTORY_BUDGET", "map nesting limit reached")
        if isinstance(item, float) and not math.isfinite(item):
            _fail("INVENTORY_INVALID_MAP", "nonfinite JSON number")
        if isinstance(item, dict):
            stack.extend((value, depth + 1) for value in item.values())
        elif isinstance(item, list):
            stack.extend((value, depth + 1) for value in item)
    errors = validate(doc)
    if errors:
        _fail("INVENTORY_INVALID_MAP", "; ".join(errors[:5]))
    if source is None:
        canonical = json.dumps(doc, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()
        source = {"binding": "in_memory_document", "canonical_sha256": hashlib.sha256(canonical).hexdigest()}
    doc = copy.deepcopy(doc)
    capture = doc["capture"]; selected = capture["gpu"].get("objgpu")
    copied = _regions(capture["vram"]["regions"])
    unverified = _regions(capture["vram"].get("acquisition", {}).get("unverified", []))
    if _overlap_size(copied, unverified):
        _fail("INVENTORY_INVALID_RANGE", "copied and copied-unverified intervals overlap")
    client_by = {}
    for c in doc["clients"]:
        h = c["h_client"]; _addr(h)
        if h in client_by: _fail("INVENTORY_INVALID_MAP", "duplicate client handle")
        client_by[h] = {**c, "resource_ids": [], "allocation_ids": []}
    views = doc["attribution"].get("fb_views", [])
    view_roots = {v["allocation"] for v in views if v.get("allocation")}
    view_refs = {(v["h_client"], v["h_resource"]) for v in views}
    resources, groups, seen, diagnostics = [], {}, set(), []
    for index, r in enumerate(doc["resources"]):
        hc, hr = r["h_client"], r["h_resource"]; _addr(hc); _addr(hr)
        if (hc, hr) in seen: _fail("INVENTORY_INVALID_MAP", "duplicate client/resource identity")
        seen.add((hc, hr))
        rid = f"resource:{hc}:{hr}"
        row = {**r, "id": rid, "source_pointer": f"/resources/{index}", "allocation_id": None,
               "content_inspection": "not_attempted"}
        resources.append(row)
        m = r.get("memory")
        if hc not in client_by:
            diagnostics.append({"code": "CLIENT_NOT_IN_MAP", "resource_id": rid})
        elif not m or m.get("resource_link_verified") is not False:
            client_by[hc]["resource_ids"].append(rid)
        if m is None: continue
        virtual = m["aperture"] == "VIRTUAL"
        # A 57-bit reservation is address-space metadata, never physical capacity
        # or a request to read that many bytes. Physical input bounds stay strict.
        maximum = LIMIT - 1 if virtual else (1 << 53) - 1
        _number(m["size"], "resource size", maximum)
        runs = _runs(m["runs"], maximum)
        if m["pte_walk"] != "ok" and runs:
            _fail("INVENTORY_INVALID_MAP", "physical runs accompany unsuccessful PTE walk")
        md, root = m.get("memdesc"), m.get("memdesc_root")
        if md is not None: _addr(md)
        if root is not None: _addr(root)
        if _positive_pointer(md):
            if _positive_pointer(root) and m.get("memdesc_root_verified") is True:
                identity, basis = root, "verified_root"
            else:
                identity, basis = md, "descriptor_only"
        else:
            identity, basis = rid, "unresolved_resource"
        resident = (m.get("gpu") or {}).get("objgpu")
        residency = _residency(m, selected)
        key = (m["aperture"], resident or "unknown", basis, identity)
        is_view = ((hc, hr) in view_refs or (basis == "verified_root" and root in view_roots)
                   or (_positive_pointer(md) and md in view_roots))
        row.update(residency=residency, physical_bytes=0 if virtual else _length(runs),
                   root_identity=basis, recorded_view=is_view)
        if virtual:
            row.update(range_domain="virtual_reservation", virtual_ranges=_encoded(runs))
        if m["aperture"] == "FBMEM" and residency == "selected":
            # The core records copied and copied-unverified intervals separately.
            row["coverage"] = {"basis": "source_map_only", "reported_copied_bytes": _overlap_size(runs, copied),
                               "reported_unverified_bytes": _overlap_size(runs, unverified),
                               "not_reported_copied_bytes": _length(runs)-_overlap_size(runs, _merge(copied+unverified)),
                               "bytes_reread": 0}
        else:
            row["coverage"] = {"basis": "unknown_for_this_domain", "bytes_reread": 0}
        group = groups.setdefault(key, {"key": key, "identity_basis": basis, "identity": identity,
                                        "aperture": m["aperture"], "resident_objgpu": resident,
                                        "resources": [], "ranges": [], "virtual_ranges": []})
        group["resources"].append(row)
        group["virtual_ranges" if virtual else "ranges"].extend(runs)
    allocations = []
    selected_ranges = collections.defaultdict(list)
    for number, (_key, g) in enumerate(sorted(groups.items())):
        rows = g["resources"]; aid = f"allocation:{number}"
        linked = [r for r in rows if not attribution_refusal(r["memory"])]
        holders = sorted({r["h_client"] for r in linked})
        descriptors = sorted({r["memory"]["memdesc"] for r in rows if r["memory"].get("memdesc")})
        kinds = {r["recorded_view"] for r in rows}
        view = "recorded_view" if kinds == {True} else "conflicting_view_evidence" if True in kinds else "not_reported_as_view"
        if view == "conflicting_view_evidence": diagnostics.append({"code": "VIEW_CONFLICT", "allocation_id": aid})
        # Report owner flags per descriptor. A subdescriptor owner is not proof
        # of exclusive root ownership, nor of an active process or AI workload.
        owners = {md: [r["id"] for r in linked if r["memory"].get("memdesc") == md
                       and r["memory"].get("memdesc_owner") is True] for md in descriptors}
        for md, refs in owners.items():
            if len(refs) > 1: diagnostics.append({"code": "MULTIPLE_OWNER_FLAGS", "allocation_id": aid, "descriptor": md})
        a = {"id": aid, "identity_basis": g["identity_basis"], "identity": g["identity"],
             "aperture": g["aperture"], "resident_objgpu": g["resident_objgpu"], "view_status": view,
             "resource_ids": [r["id"] for r in rows], "client_handles": holders, "descriptors": descriptors,
             "owner_flag_resource_ids_by_descriptor": owners, "residency": sorted({r["residency"] for r in rows}),
             "physical_ranges": _encoded(g["ranges"]), "observed_physical_bytes": _length(g["ranges"]),
             "resource_reference_bytes": sum(r["memory"]["size"] for r in rows),
             "content_inspection": "not_attempted", "application": None, "lifetime": "unknown"}
        if g["aperture"] == "VIRTUAL":
            a.update(range_domain="virtual_reservation", virtual_ranges=_encoded(g["virtual_ranges"]))
        allocations.append(a)
        for row in rows:
            row["allocation_id"] = aid
            reason = attribution_refusal(row["memory"])
            if reason:
                diagnostics.append({"code": reason.upper(), "allocation_id": aid, "resource_id": row["id"]})
                continue
            if row["h_client"] in client_by:
                client_by[row["h_client"]]["allocation_ids"].append(aid)
            if (view == "not_reported_as_view" and row["residency"] in ("selected", "selected_shared_host")
                    and g["aperture"] in ("FBMEM", "SYSMEM")):
                selected_ranges[g["aperture"]].extend(_runs(row["memory"]["runs"]))
        # Contradictory duplicate descriptors remain visible; do not silently
        # choose one size/range and make it the authoritative allocation extent.
        for md in descriptors:
            variants = {(r["memory"]["size"], tuple(_runs(r["memory"]["runs"], LIMIT-1 if g["aperture"] == "VIRTUAL" else (1 << 53)-1)))
                        for r in rows if r["memory"].get("memdesc") == md}
            if len(variants) > 1: diagnostics.append({"code": "DESCRIPTOR_EXTENT_CONFLICT", "allocation_id": aid, "descriptor": md})
    for c in client_by.values():
        c["allocation_ids"] = sorted(set(c["allocation_ids"]))
        c["observed_resource_count"] = len(c["resource_ids"])
        if c["refs"] != len(c["resource_ids"]):
            diagnostics.append({"code": "CLIENT_REFERENCE_COUNT_DIFFERS", "client": c["h_client"]})
    return {"schema": SCHEMA, "producer": {"version": __version__}, "processing_status": "complete",
            "mode": "metadata_only", "source_map": source or {"binding": "in_memory_document"},
            "capture": capture, "core_producer": doc["producer"],
            "core_checks": doc["checks"], "core_attribution": doc["attribution"],
            "core_anomalies": doc.get("anomalies", []),
            "clients": list(client_by.values()), "resources": resources, "allocations": allocations,
            "va_spaces": doc["va_spaces"], "diagnostics": diagnostics,
            "summary": {"clients": len(client_by), "resources": len(resources), "allocation_groups": len(allocations),
                        "memory_references": sum(r.get("memory") is not None for r in resources),
                        "residency_counts": dict(collections.Counter(r["residency"] for r in resources if r.get("memory") is not None)),
                        "resource_reference_bytes": sum(r["memory"]["size"] for r in resources if r.get("memory") is not None),
                        "selected_observed_physical_union_bytes": {k: _length(v) for k, v in sorted(selected_ranges.items())},
                        "bytes_reread": 0},
            "limits": ["Only clients/resources present in the input core map; reachable RM inventory is not exhaustive.",
                       "Processing completion does not establish capture, mapping or ownership completeness.",
                       "Core observations and process associations are preserved, not independently reverified.",
                       "Reference sizes are not unique physical capacity; unions exclude recorded views and unknown GPU residency.",
                       "No evidence bytes read; reported acquisition coverage does not establish current readability.",
                       "No runtime recognition, model matching, tensor discovery or live/stale classification."]}
