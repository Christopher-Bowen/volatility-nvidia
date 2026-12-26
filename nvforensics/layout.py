"""Check that the selected NVIDIA driver layout supports a given reader.

    assessed = assess(isf, tag)
    require(assessed, tag, reader)

The local profile supplies generated RM tables and the layout reference
in layout.json. The historical summary in compat/compat.md describes
past compatibility checks. This distribution includes no per-tag layout
snapshots.

Each reader relies on the global pointer size and byte order, plus the
contract sections listed in READERS. A missing required item or a layout
change that breaks a fixed assumption raises LayoutUnsupported for affected
readers. Optional fields and changes handled through the ISF can still
produce diagnostic messages.

The comparison against the reference checks only items it records.
Differences in the reader's sections raise IsfMismatch. If no reference
is available, assess reports None for the comparison in `differs`.
"""
from __future__ import annotations

import json
from pathlib import Path

from .contract import evaluate, load_contract
from .isf import Isf
from .resources import asset

CONTRACT = asset("contract")
COMPAT = asset("compat")
SHOWN = 8                  # items named per section in a refusal; the rest are counted ("+N more")
READERS = {
    "rm_walk": ("client_list", "resource_tree", "nvoc", "memdesc"),
    "scan": ("client_list", "resource_tree", "nvoc", "memdesc", "scan"),
    "pma": ("pma",),
    "identity": ("gpu_identity",),
    "channels": ("client_list", "resource_tree", "nvoc", "memdesc", "channels"),
}
_CONTRACT: dict = {}


class LayoutUnsupported(ValueError):
    """A reader refused because the tag's layout breaks an item it reads (LAYOUT_UNSUPPORTED)."""
    code = "LAYOUT_UNSUPPORTED"


class IsfMismatch(ValueError):
    """A reader refused because the ISF's layout is not the tag's where it reads (ISF_MISMATCH)."""
    code = "ISF_MISMATCH"


def _contract() -> dict:
    if "c" not in _CONTRACT:
        _CONTRACT["c"] = load_contract(CONTRACT)
    return _CONTRACT["c"]


def reference(tag: str) -> dict | None:
    """Read the active profile's layout or an optional local reference, if present."""
    from .profile import active
    prof = active(tag)
    if prof is not None:
        return json.loads(prof.verified_bytes("layout"))["compat"]
    p = COMPAT / f"{tag}.json"
    return json.loads(p.read_text())["compat"] if p.exists() else None


def _field(d: dict | None) -> str:
    if d is None:
        return "absent"
    return f"{d['type']}@{d['offset']:#x}" + (f" via {d['route']}" if d.get("route") else "")


def differences(given: dict, ref: dict, contract: dict) -> dict[str, tuple[str, ...]]:
    """{section: (contract items whose layout in `given` is not `ref`'s)}: both are an evaluation's compat record.
    Only what the reference has is compared."""
    out: dict[str, list[str]] = {}
    gt, rt = given.get("types") or {}, ref.get("types") or {}
    for sec, body in (contract.get("sections") or {}).items():
        body = body or {}
        if body.get("target") == "kernel":
            continue
        for tname, spec in (body.get("types") or {}).items():
            r, g = rt.get(tname), gt.get(tname)
            if r is None:
                continue
            if g is None:
                out.setdefault(sec, []).append(f"type {tname} absent (the tag's is {r['size']:#x} bytes)")
                continue
            if g["size"] != r["size"]:
                out.setdefault(sec, []).append(f"type {tname} size {g['size']:#x} (the tag's {r['size']:#x})")
            for fname in ((spec or {}).get("fields") or {}):
                rf, gf = r["fields"].get(fname), g["fields"].get(fname)
                if rf is not None and gf != rf:
                    out.setdefault(sec, []).append(f"field {tname}.{fname} {_field(gf)} (the tag's {_field(rf)})")
        for cast in body.get("casts") or []:
            name = f"{cast['derived']}->{cast['base']}"
            r, g = (ref.get("casts") or {}).get(name), (given.get("casts") or {}).get(name)
            if r is not None and g != r:
                out.setdefault(sec, []).append(f"cast {name} {g if g is None else hex(g)} (the tag's {r:#x})")
        for tname in body.get("rtti_at_zero") or []:
            r, g = (ref.get("rtti_at_zero") or {}).get(tname), (given.get("rtti_at_zero") or {}).get(tname)
            if r is not None and g != r:
                out.setdefault(sec, []).append(f"rtti_at_zero {tname} {g} (the tag's {r})")
        for ename in body.get("enums") or {}:
            r, g = (ref.get("enums") or {}).get(ename), (given.get("enums") or {}).get(ename)
            if r is not None and g != r:
                diff = sorted(k for k in set(r) | set(g or {}) if (g or {}).get(k) != r.get(k))
                out.setdefault(sec, []).append(f"enum {ename} differs at {', '.join(diff[:3])}"
                                               + (f" +{len(diff) - 3} more" if len(diff) > 3 else ""))
    return {k: tuple(v) for k, v in out.items()}


def assess(isf: Isf, tag: str) -> dict:
    """{"breaks": what the code cannot read at this tag, "differs": where the ISF is not the tag's (None: no
    reference)}, both {section: (items)}."""
    from .rm.tables import RmTables
    rep = evaluate(_contract(), isf, None, RmTables(tag))
    out: dict[str, list[str]] = {}
    for it in rep.items:
        if it.status in ("fail", "missing"):
            out.setdefault(it.section, []).append(f"{it.kind} {it.name} ({it.status})")
    ref = reference(tag)
    return {"breaks": {k: tuple(v) for k, v in out.items()},
            "differs": None if ref is None else differences(rep.compat, ref, _contract())}


def breaks(isf: Isf, tag: str) -> dict[str, tuple[str, ...]]:
    """{section: (the items that fail, or are required and missing, at this tag)} for every section with one."""
    return assess(isf, tag)["breaks"]


def _named(hit: list[tuple[str, tuple[str, ...]]]) -> str:
    return "; ".join(f"{sec}: {', '.join(items[:SHOWN])}" + (f" +{len(items) - SHOWN} more" if len(items) > SHOWN
                                                             else "") for sec, items in hit)


def refusal(found: dict[str, tuple[str, ...]], tag: str, reader: str) -> str | None:
    """Why `reader` is refused by global invariants or its own contract sections, or None."""
    hit = [(sec, found[sec]) for sec in ("global", *READERS[reader]) if sec in found]
    if not hit:
        return None
    return (f"LAYOUT_UNSUPPORTED: tag {tag}'s layout breaks what the {reader.replace('_', ' ')} reads ({_named(hit)}; "
            "compat/compat.md); refused rather than read as another tag's layout")


def mismatch(differs: dict[str, tuple[str, ...]] | None, tag: str, reader: str) -> str | None:
    """Why `reader` is refused because the ISF is not the tag's where it reads, or None."""
    hit = [(sec, differs[sec]) for sec in READERS[reader] if sec in (differs or {})]
    if not hit:
        return None
    return (f"ISF_MISMATCH: driver {tag}, {reader.replace('_', ' ')} layout mismatch ({_named(hit)}). "
            f"Check the ISF against the {tag} reference in layout.json. Use --nvidia-profile DIR with a profile "
            f"built from the matching {tag} driver sources.")


def require(assessed: dict, tag: str, reader: str) -> None:
    """Refuse `reader`: LayoutUnsupported when the tag's layout breaks an item it reads, IsfMismatch when the ISF is
    not the tag's there. assessed: assess()'s record."""
    why = refusal(assessed["breaks"], tag, reader)
    if why:
        raise LayoutUnsupported(why)
    why = mismatch(assessed["differs"], tag, reader)
    if why:
        raise IsfMismatch(why)
