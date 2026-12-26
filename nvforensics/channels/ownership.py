"""Driver-derived process associations, separate from allocation ownership.

The caller supplies inventory and spaces from the same analysis. This module
does not load/join captured files. Missing ATS/applicability is never verified.
"""
from collections import Counter, defaultdict
import json

from ..anomalies import page_size_conflict

SCHEMA = "nvforensics-process-association/0.2"
LINK_CHECKS = ("resource_backref", "ref_resource", "ref_client", "ref_handle", "ref_class",
               "node_key", "client_base", "client_handle", "client_pid")
WALK_LINK_COUNTERS = ("nodes_unmapped", "nodes_unreadable", "cycles", "pruned", "root_parent_nonnull",
                      "key_mismatch", "parent_unreadable", "node_map_mismatch", "node_offset_mismatch",
                      "memdesc_parent_loop", "memdesc_parent_chain_cut", "memdesc_parent_unreadable",
                      "client_duplicate", "list_node_offset_mismatch", "list_count_mismatch",
                      "map_count_mismatch", "rtti_mismatch", "nvoc_relatives_cut")


def _positive(value):
    return isinstance(value, int) and not isinstance(value, bool) and value > 0


def _hex(value):
    return hex(value) if isinstance(value, int) and not isinstance(value, bool) else None


def _heuristic_pid(label):
    try:
        return int(label.rsplit("/", 1)[1])
    except (AttributeError, ValueError, IndexError):
        return None


def verified_resource_link(link):
    """Require explicit local proof; old inventories have no such proof."""
    if not isinstance(link, dict) or link.get("verified") is not True:
        return False
    checks = link.get("checks") or {}
    return (all(checks.get(k) is True for k in LINK_CHECKS) and
            ((link.get("node_map_available") is True and link.get("node_map") is True) or
             (link.get("node_map_available") is False and link.get("node_map") is None)))


def _valid_subcontext(pdb):
    return (pdb.get("valid") is True and pdb.get("format_ver2") is True
            and type(pdb.get("index")) is int and 0 <= pdb["index"] < 64)


def channel_page_shifts(inventory):
    """Collect readable RAMIN geometry independently of ring readability or PID verification."""
    shifts = defaultdict(set)
    for ch in inventory.get("channels", []):
        for slot in ch.get("slots", []):
            for role in ("pdb", "subcontext_pdb"):
                pdb = slot.get(role, {})
                if pdb.get("ats") is not False:
                    continue
                if role == "subcontext_pdb":
                    # A bound VER2 entry with unsupported page geometry still
                    # contradicts a supported size claimed for the same root.
                    if not _valid_subcontext(pdb) or pdb.get("status") not in ("read", "unsupported_subcontext_format"):
                        continue
                elif pdb.get("status") != "read":
                    continue
                key = (pdb.get("pdb_aperture"), pdb.get("pdb"))
                shifts[key].add(pdb.get("big_page_shift"))
    return shifts


def _disputed_roots(inventory, spaces):
    shifts = channel_page_shifts(inventory)
    disputed = set()
    for space in spaces:
        key = (space["pdb_aperture"], int(space["pdb"], 16))
        if page_size_conflict(space):
            disputed.add(key)
        if "big_page_kib" in space:
            shifts[key].add({64: 16, 128: 17}.get(space["big_page_kib"]))
        if "big64k" in space:
            shifts[key].add({True: 16, False: 17}.get(space["big64k"]))
    return disputed | {key for key, sizes in shifts.items() if len(sizes) > 1}


def associations(inventory: dict, gpu_map: dict, *, walk_status: dict | None = None) -> dict:
    """Per-space process evidence and summary; neither input is mutated.

    `resolved` means one PID among verified links in a completed inventory, not
    exclusive ownership or proof that the process issued/executed a command.
    `partial` retains a verified observed route without claiming enumeration
    is complete. Its top-level pid/process stay null; the route is explicit.
    """
    disputed = _disputed_roots(inventory, gpu_map["va_spaces"])
    links = defaultdict(list)
    refused = Counter()
    unresolved = 0
    mode = inventory.get("ring_discovery")
    supported = mode in ("referenced_ramfc", "referenced_instance")
    complete = mode == "referenced_ramfc" and inventory.get("cut") is False
    reason = (inventory.get("reason") or "unsupported_or_unavailable_inventory") if not supported else (
        "base_pdb_only" if mode == "referenced_instance" else "inventory_incomplete" if not complete else None)
    incomplete_walk = bool(walk_status and (walk_status.get("stopped") or
                           any(walk_status.get(k, 0) for k in WALK_LINK_COUNTERS)))
    if incomplete_walk:
        complete, reason = False, "rm_walk_incomplete"
    for ch in inventory.get("channels", []):
        if not supported:
            refused[reason] += 1
            unresolved += 1
            continue
        if not verified_resource_link(ch.get("resource_link")):
            refused["resource_client_link_unverified"] += 1
            unresolved += 1
            continue
        pid = ch.get("client_pid")
        vas = (ch.get("vaspace") or {}).get("address")
        if ch.get("process_id_matches_client") is not True or not _positive(pid):
            refused["channel_client_pid_unverified"] += 1
            unresolved += 1
            continue
        if not _positive(vas) or not _positive(ch.get("address")):
            refused["missing_channel_or_vaspace"] += 1
            unresolved += 1
            continue
        linked = False
        for slot in ch.get("slots", []):
            inst = slot.get("instance", {})
            if inst.get("status") != "read" or inst.get("domain") != "VID":
                refused["instance_descriptor_unverified"] += 1
                continue
            for role in ("pdb", "subcontext_pdb"):
                pdb = slot.get(role, {})
                if pdb.get("status") != "read":
                    refused[role + ":" + str(pdb.get("status", "absent"))] += 1
                    continue
                if pdb.get("ats") is not False:
                    refused["ats_enabled" if pdb.get("ats") is True else "ats_unknown"] += 1
                    continue
                if (not _positive(pdb.get("pdb")) or pdb.get("pdb_aperture") not in ("VID", "SYS_COH", "SYS_NONCOH")
                        or pdb.get("big_page_shift") not in (16, 17)):
                    refused["pdb_format_unverified"] += 1
                    continue
                if role == "pdb" and pdb.get("channel_va_link") not in ("base_pdb", "base_subcontext"):
                    refused["base_link_unverified"] += 1
                    continue
                if role == "subcontext_pdb" and not _valid_subcontext(pdb):
                    refused["subcontext_unverified"] += 1
                    continue
                key = (pdb["pdb_aperture"], pdb["pdb"])
                if key in disputed:
                    refused["big_page_size_conflict"] += 1
                    continue
                links[key].append({"pid": pid, "process": ch.get("client_process"),
                    "channel": _hex(ch["address"]), "client": _hex(ch.get("client")),
                    "resource": _hex(ch.get("resource")), "channel_id": ch.get("fields", {}).get("ChID"),
                    "vaspace": _hex(vas), "fifo_instance_block": _hex(slot.get("fifo_instance_block")),
                    "instance_memdesc": _hex(inst.get("memdesc")), "slot": slot.get("slot"),
                    "role": "base" if role == "pdb" else "selected_subcontext",
                    "subcontext_index": pdb.get("index") if role != "pdb" else None,
                    "pdb": hex(pdb["pdb"]), "pdb_aperture": key[0], "ats": False,
                    "resource_link": ch["resource_link"]})
                linked = True
        if not linked:
            unresolved += 1
    rows = []
    comparisons = Counter()
    for space in gpu_map["va_spaces"]:
        key = (space["pdb_aperture"], int(space["pdb"], 16))
        witnesses = [json.loads(s) for s in sorted({json.dumps(w, sort_keys=True) for w in links.get(key, [])})]
        pids = sorted({w["pid"] for w in witnesses})
        status = "unresolved" if not pids else "ambiguous" if len(pids) > 1 else "resolved" if complete else "partial"
        pid = pids[0] if status == "resolved" else None
        route_pid = pids[0] if len(pids) == 1 else None
        names = {w["process"] for w in witnesses if w["pid"] == route_pid and w["process"]}
        process = next(iter(names)) if len(names) == 1 else None
        route = {"pid": route_pid, "process": process, "basis": "verified_observed_link"} if route_pid else None
        label = space.get("owner")
        voted = _heuristic_pid(label)
        comparison = ("unresolved" if status == "unresolved" else "multiple_structural_pids" if status == "ambiguous"
                      else "heuristic_unknown" if voted is None else "agree" if voted == route_pid else "disagree")
        comparisons[comparison] += 1
        refusal = "big_page_size_conflict" if key in disputed else reason
        rows.append({"schema": SCHEMA, "status": status, "pid": pid, "process": process if pid else None, "pids": pids,
                     "inventory_complete": complete, "route": route,
                     "source": "rm_channel", "reason": refusal or ("no_verified_link" if not pids else
                                      "multiple_structural_pids" if len(pids) > 1 else None),
                     "heuristic": {"label": label, "pid": voted, "comparison": comparison}, "witnesses": witnesses})
    return {"spaces": rows, "summary": {"schema": SCHEMA, "source": "same_analysis_rm_channels" if supported else "unavailable",
        "driver": inventory.get("driver"), "chip": inventory.get("chip"),
        "inventory_status": "read" if complete else reason, "channels": len(inventory.get("channels", [])),
        "cut": inventory.get("cut") is not False or incomplete_walk, "unresolved_channels": unresolved,
        "resolved_spaces": sum(r["status"] == "resolved" for r in rows),
        "partial_spaces": sum(r["status"] == "partial" for r in rows),
        "ambiguous_spaces": comparisons["multiple_structural_pids"], "unresolved_spaces": comparisons["unresolved"],
        "comparisons": dict(sorted(comparisons.items())), "refusals": dict(sorted(refused.items()))}}


def compare(inventory: dict, gpu_map: dict) -> dict:
    """Compatibility comparison view; original map and heuristic are preserved."""
    result = associations(inventory, gpu_map)
    rows = [{"pdb": s["pdb"], "pdb_aperture": s["pdb_aperture"], "structural_pids": a["pids"],
             "heuristic": s.get("owner"), "status": a["heuristic"]["comparison"]}
            for s, a in zip(gpu_map["va_spaces"], result["spaces"])]
    summary = result["summary"]
    return {"spaces": rows, "unresolved_channels": summary["unresolved_channels"],
            "disagreements": summary["comparisons"].get("disagree", 0),
            "ambiguous": summary["ambiguous_spaces"], "unresolved_spaces": summary["unresolved_spaces"]}
