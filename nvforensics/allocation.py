"""Allocation identity in a GpuMemoryMap: which Memory objects are one allocation, and whether RM's own reference
count agrees with what the walk found. Standard library only.

RM's structures (570.133.07 source):

    Memory.pMemDesc -> MEMORY_DESCRIPTOR   the allocation. A dup (NvRmDupObject) is a second Memory object pointing
                                           at the same descriptor (mem.c memCopyConstruct: memdescAddRef,
                                           DupCount++); a sub-allocation is a descriptor whose _pParentDescriptor
                                           names its parent. The walk records the descriptor and the root of the
                                           parent chain (memory.memdesc, memory.memdesc_root): the root is the
                                           allocation, the Memory objects sharing it are references to it.
    MEMORY_DESCRIPTOR.DupCount             RM's count of the Memory objects sharing the descriptor: 1 at
                                           memdescCreate (mem_desc.c:373, the allocating object), +1 per copy
                                           construct (mem.c:1060), -1 per destruct (mem.c:739).

So where the walk found every Memory object that holds a descriptor, DupCount equals the number of references it
found. A DupCount above that is a reference the walk did not see (a client it missed, an object it could not read);
below it, a reference RM does not count (an object the walk should not have listed). Some classes construct on a
descriptor RM created for itself and keep the count their own way. In 570.133.07 there are three:

    UserModeApi        no increment   gpu/fifo/usermode_api.c:103: ordinary construction on the per-GPU
                                      pRegVF / pBar1VF descriptor adds a reference without DupCount++.
                                      Copies still increment in Memory.memCopyConstruct; destruction decrements.
    GpuUserSharedData  no increment   gpu/gpu_user_shared_data.c:96: pGpu->userSharedData.pMemDesc, the same
    ConsoleMemory      plus one       mem_mgr/console_mem.c:61: the reserved console descriptor, created by RM
                                      (DupCount 1); each ConsoleMemory adds one, so DupCount = references + 1

The rules are the map's driver tag's (rm/tables/<tag>.json "dupcount_rules": every constructor in the tag's
src/nvidia/src/kernel that calls memConstructCommon and memdescAddRef, with or without DupCount++). A map whose tag
has no rules generated is not checked (`refused`), never checked under 570's.

RM also records who constructed on a descriptor and who shares it by dup (ring_check): Memory.isMemDescOwner and the
circular list Memory.dupListItem (mem.c memConstructCommon / memCopyConstruct / memDestructCommon).

DupCount, the owner flag and the dup ring belong to each descriptor: a sub-allocation (memdescCreateSubMem) is a
descriptor of its own with its own count and ring, so dup_check and ring_check group by descriptor. The
root of the parent chain is the allocation for ownership, overlap and size only (fb_per_client, gmmu Owners).

A compatible class count is `explained` (with its rule and source line), not `agree`: agree means DupCount equals
the references the walk found. For no-increment constructors, copies can raise the count above one. Under the
checker's signed-counter interpretation, a count above the observed references indicates unseen references;
a compatible count does not prove a complete walk or a particular lifetime history. Copies and destruction can
cancel, and the u32 counter wraps, so destroyed_since_created is unknown, not 1 - DupCount.
"""
from __future__ import annotations

import collections

from .rm.tables import RmTables, TagUnsupported

LISTED = 20


def dupcount_rules(doc: dict) -> tuple[dict | None, str]:
    """(class -> {rule, source, function}, the tag) for the map's driver tag (capture.driver.tag), or (None, why) when
    the map names no tag or the tag's tables carry no rules: the caller refuses rather than apply another tag's."""
    tag = ((doc.get("capture") or {}).get("driver") or {}).get("tag")
    if not tag:
        return None, "the map names no driver tag (capture.driver.tag): no DupCount rules to apply"
    try:
        rules = RmTables(tag).dupcount_rules
    except TagUnsupported:
        return None, f"TAG_UNSUPPORTED: no RM tables for tag {tag}: no DupCount rules to apply"
    if rules is None:
        return None, f"the RM tables of tag {tag} have no DupCount rules (generated before them): regenerate them"
    return rules, tag


def signed32(v: int) -> int:
    """DupCount is an NvU32: a count that went below zero reads as 2**32 - n."""
    return v - (1 << 32) if v >= 1 << 31 else v


def _labels(doc: dict) -> dict[str, str]:
    return {c["h_client"]: f'{c.get("process") or "?"}/{c.get("pid")}' for c in doc.get("clients", [])}


def attribution_refusal(memory: dict) -> str | None:
    """An explicit failure overrides an owner flag. Legacy maps may omit both proofs."""
    if memory.get("resource_link_verified") is False:
        return "resource_link_unverified"
    if memory.get("memdesc_root_verified") is False:
        return "allocation_root_unverified"
    return None


def allocations(doc: dict) -> dict[str, list[dict]]:
    """Root descriptor -> the resource rows (Memory objects) that reference it or a descriptor under it; rows without
    a descriptor (no Memory object, or a map from an input that does not carry one) are left out."""
    groups: dict[str, list[dict]] = collections.defaultdict(list)
    for r in doc["resources"]:
        m = r.get("memory")
        if m and m.get("memdesc") and not attribution_refusal(m):
            groups[m.get("memdesc_root") or m["memdesc"]].append(r)
    return dict(groups)


def descriptors(doc: dict) -> dict[str, list[dict]]:
    """Descriptor -> the Memory objects pointing at that descriptor itself (the unit DupCount and the dup ring count:
    a sub-allocation's objects are its own, not its root's)."""
    groups: dict[str, list[dict]] = collections.defaultdict(list)
    # The ring and DupCount describe the whole group. Checking a partial set
    # after dropping a failed link could manufacture a mismatch.
    incomplete = set()
    for r in doc["resources"]:
        m = r.get("memory")
        if m and m.get("memdesc"):
            if attribution_refusal(m):
                incomplete.add(m["memdesc"])
            else:
                groups[m["memdesc"]].append(r)
    return {md: rows for md, rows in groups.items() if md not in incomplete}


def dup_check(doc: dict) -> dict:
    """Compare each allocation's DupCount with the references the walk found, under the map's tag's DupCount rules
    (dupcount_rules; without them nothing is checked and `refused` says why).

    Per descriptor. Returns counts (descriptors; allocations = their roots; shared, checked, agree = DupCount
    equals the references found, explained = a class rule holds, unread = no DupCount read), the descriptors a class
    rule explains (by_rule: class, rule, source, references, DupCount as signed, and for no-increment
    destroyed_since_created=None because current counts do not establish history), and the unexplained ones
    (mismatch = how many;
    mismatches = the first LISTED, each with its classes, clients, references, DupCount, what was expected and which
    way it is off: `unseen` references RM counts and the walk did not find, `uncounted` references the walk found and
    RM does not count)."""
    names = _labels(doc)
    rules, source = dupcount_rules(doc)
    out: dict = {"source": source if rules is not None else None, "descriptors": len(descriptors(doc)),
                 "allocations": len(allocations(doc)), "shared": 0, "checked": 0, "agree": 0, "explained": 0,
                 "unread": 0, "by_rule": [], "mismatch": 0, "mismatches": []}
    if rules is None:
        out["refused"] = source
        return out
    out["descriptors"] = 0
    for root, rows in sorted(descriptors(doc).items()):
        out["descriptors"] += 1
        refs = len(rows)
        out["shared"] += refs > 1
        dup = rows[0]["memory"].get("dup_count")
        if dup is None:
            out["unread"] += 1
            continue
        out["checked"] += 1
        dup = signed32(dup)
        classes = sorted({r.get("class") or r.get("class_id") or "?" for r in rows})
        rule = rules.get(classes[0]) if len(classes) == 1 else None
        rule = (rule["rule"], rule["source"]) if rule else None
        if rule and rule[0] == "no-increment":
            # Ordinary constructions add zero; copies add one and destruction subtracts one.
            # This diagnoses counts beyond the observed references, not a lifetime history.
            ok, expected = dup <= refs, f"<= {refs}"
        elif rule and rule[0] == "plus-one":
            ok, expected = dup == refs + 1, refs + 1
        else:
            ok, expected = dup == refs, refs
        if ok and not rule:
            out["agree"] += 1
            continue
        if ok:
            out["explained"] += 1
            e = {"memdesc": root, "class": classes[0], "rule": rule[0], "source": rule[1], "references": refs,
                 "dup_count": dup}
            if rule[0] == "no-increment":
                e["destroyed_since_created"] = None
            out["by_rule"].append(e)
            continue
        out["mismatch"] += 1
        if len(out["mismatches"]) < LISTED:
            more = dup > (refs + 1 if rule and rule[0] == "plus-one" else refs)
            out["mismatches"].append({
                "memdesc": root, "classes": classes, "aperture": rows[0]["memory"].get("aperture"),
                "clients": sorted({names.get(r["h_client"], r["h_client"]) for r in rows}),
                "references": refs, "dup_count": dup, "expected": expected,
                "way": "unseen" if more else "uncounted"})
    return out


def _ring_of(start: str, by_obj: dict, cap: int) -> tuple[list[str], list[str], bool]:
    """Follow dup_next from `start`: (members in order, addresses outside the walk, closed). Stops at the start, at
    an address the walk has no Memory object for (listed), at an unlinked or unread link, or after `cap` steps."""
    ring, outside, cur = [start], [], start
    for _ in range(cap):
        nxt = by_obj[cur]["memory"].get("dup_next")
        if nxt in (None, "0x0"):
            return ring, outside, nxt == "0x0" and cur == start
        if nxt == start:
            return ring, outside, True
        if nxt not in by_obj:
            outside.append(nxt)
            return ring, outside, False
        if nxt in ring:
            return ring, outside, False
        ring.append(nxt)
        cur = nxt
    return ring, outside, False


def ring_check(doc: dict) -> dict:
    """RM's dup ring and owner flag against the allocations the walk found (Memory.dupListItem, isMemDescOwner).

    From the source (mem.c): memConstructCommon makes an object the owner of its memdesc and a ring of itself;
    memCopyConstruct (a dup) shares the memdesc, is not the owner and joins the source's ring; memDestructCommon
    unlinks and passes ownership to the next. So for an ordinary allocation the ring is every Memory object holding
    it, with one owner. The classes the tag's DupCount rules name construct several times on one RM-made memdesc:
    each construction is its own ring with its own owner, and the rings together are the allocation's references.
    Without the tag's rules nothing is checked (`refused`, as dup_check).

    Per allocation: the rings (following dup_next), each ring's owners, links that leave the walk (`outside`: a
    Memory object RM links and the walk did not find, by address), and links whose neighbour does not point back
    (`broken`: dup_prev of the next is not this one). A row whose links are 0 (memConstructCommon returned before
    setting them) is a ring of itself (`unlinked`). Returns counts and the first LISTED mismatches."""
    names = _labels(doc)
    rules, why = dupcount_rules(doc)
    out: dict = {"descriptors": 0, "allocations": len(allocations(doc)), "checked": 0, "agree": 0, "unread": 0,
                 "rings": 0, "unlinked": 0, "outside": 0, "broken": 0, "mismatch": 0, "mismatches": []}
    groups = descriptors(doc)                         # a descriptor's ring, not its root's
    if rules is None:
        out.update(descriptors=len(groups), refused=why)
        return out
    by_obj = {r["memory"]["memory_obj"]: r for rows in groups.values() for r in rows if r["memory"].get("memory_obj")}
    for root, rows in sorted(groups.items()):
        out["descriptors"] += 1
        objs = [r["memory"].get("memory_obj") for r in rows]
        # a ring is checked only when every link and every owner flag of its rows was read: an unread dup_prev is
        # not a broken link and an unread owner flag is not one owner
        if not all(objs) or any(r["memory"].get(k) is None for r in rows
                                for k in ("dup_next", "dup_prev", "memdesc_owner")):
            out["unread"] += 1
            continue
        out["checked"] += 1
        classes = sorted({r.get("class") or r.get("class_id") or "?" for r in rows})
        several = len(classes) == 1 and classes[0] in rules                # independent constructions allowed
        seen: set = set()
        rings, outside, broken, open_ = [], [], 0, 0
        for o in sorted(objs):
            if o in seen:
                continue
            ring, out_, closed = _ring_of(o, by_obj, len(by_obj) + 1)
            seen.update(ring)
            rings.append(ring)
            outside += out_
            open_ += not closed
        for o in objs:
            m = by_obj[o]["memory"]
            if m["dup_next"] == "0x0":
                out["unlinked"] += 1
            elif m["dup_next"] in by_obj and by_obj[m["dup_next"]]["memory"].get("dup_prev") != o:
                broken += 1
        owners = [sum(by_obj[x]["memory"].get("memdesc_owner") is True for x in ring) for ring in rings]
        in_group = all(x in set(objs) for ring in rings for x in ring)
        ok = (not outside and not broken and not open_ and in_group
              and (several or len(rings) == 1)
              and all(n == 1 for n in owners))
        out["rings"] += len(rings)
        out["outside"] += len(outside)
        out["broken"] += broken
        if ok:
            out["agree"] += 1
            continue
        out["mismatch"] += 1
        if len(out["mismatches"]) < LISTED:
            out["mismatches"].append({
                "memdesc": root, "classes": classes, "aperture": rows[0]["memory"].get("aperture"),
                "clients": sorted({names.get(r["h_client"], r["h_client"]) for r in rows}),
                "references": len(rows), "rings": [len(r) for r in rings], "owners_per_ring": owners,
                "outside": outside[:LISTED], "outside_more": max(0, len(outside) - LISTED), "broken": broken,
                "open": open_})
    return out


def fb_per_client(doc: dict) -> dict:
    """FB bytes per client counted once per allocation it references (root descriptor), however many Memory objects
    of the client point at it; a row without a descriptor counts as its own allocation. Also the FB-wide total of
    distinct allocations (each counted once over all clients). An allocation's size is its root's: the size of a row
    on the root descriptor itself, else the largest row under it (a sub-allocation is part of its root: the
    size used to be whichever row came last). `root_size_inferred` counts the allocations sized from a child.
    An FB view (attribution.fb_views: FB a class describes without allocating it, gpumap.fb_views) is no client's
    allocation: left out of every sum, and counted with its bytes under `views` when the map has one."""
    views = (doc.get("attribution") or {}).get("fb_views") or []
    view_keys = {v["allocation"] for v in views if v.get("allocation")}
    view_rows = {(v["h_client"], v["h_resource"]) for v in views if not v.get("allocation")}
    per: dict[str, set] = collections.defaultdict(set)
    size: dict = {}
    own: dict = {}
    without = 0
    for r in doc["resources"]:
        m = r.get("memory")
        if not m or m.get("aperture") != "FBMEM" or attribution_refusal(m):
            continue
        key = m.get("memdesc_root") or m.get("memdesc")
        if (key in view_keys) if key else ((r["h_client"], r["h_resource"]) in view_rows):
            continue
        if not key:
            without += 1
            key = ("row", r["h_client"], r["h_resource"])
        per[r["h_client"]].add(key)
        if not isinstance(key, tuple) and m.get("memdesc") == key:
            own[key] = m["size"]                          # a row on the root itself: the allocation's size
        size[key] = max(size.get(key, 0), m["size"])
    every = {k: own.get(k, v) for k, v in size.items()}
    inferred = sum(1 for k in every if not isinstance(k, tuple) and k not in own)
    return {"per_client": {c: sum(every[k] for k in ks) for c, ks in per.items()}, "allocations": len(every),
            "total": sum(every.values()), "without_identity": without, "root_size_inferred": inferred,
            **({"views": len(views), "view_bytes": sum(v["size"] for v in views)} if views else {})}


def aliases(clients, tables: RmTables) -> dict[int, collections.Counter]:
    """For an RM walk (rm.walk.ClientRec list): client index -> Counter of 'process/pid' of the clients that own the
    FB allocations this client holds without owning them (its FBMEM references whose Memory object RM does not mark
    isMemDescOwner, counted under the client of the reference that is the owner, or '?' when the walk did not
    find exactly one owning client). A client's own dups of its own memory are not aliases. Where the walk read
    no owner flag (older layout), the legacy comparison uses a handle RM generated (the tag's RS_UNIQUE_HANDLE range,
    0xcaf00000 + 0x80000 in 570) to FBMEM ranges that a client-chosen handle of another
    client holds. tables: the walk's driver tag's (ADDR_FBMEM and the handle range)."""
    fbmem = tables.addr("FBMEM")
    fb = [(i, r) for i, c in enumerate(clients) for r in c.rows
          if r.mem.aspace == fbmem and r.mem.attributable and r.mem.pte == "ok" and r.mem.runs]
    out = {i: collections.Counter() for i in range(len(clients))}
    label = lambda j: f"{clients[j].proc}/{clients[j].pid}"                # noqa: E731
    if any(r.mem.memdesc_owner is not None for _i, r in fb):
        owners = collections.defaultdict(set)
        for i, r in fb:
            root = r.mem.memdesc_root or r.mem.memdesc
            if root and r.mem.memdesc_owner is True:
                owners[root].add(i)
        for i, r in fb:
            if r.mem.memdesc_owner is False:
                claims = owners.get(r.mem.memdesc_root or r.mem.memdesc, ())
                j = next(iter(claims)) if len(claims) == 1 else None
                if j != i:
                    out[i]["?" if j is None else label(j)] += 1
        return out
    held = collections.defaultdict(set)
    for i, r in fb:
        if not tables.rm_handle(r.h_resource):
            held[tuple(r.mem.runs)].add(i)
    for i, r in fb:
        if tables.rm_handle(r.h_resource):
            for j in held.get(tuple(r.mem.runs), ()):
                if j != i:
                    out[i][label(j)] += 1
    return out

