"""GPU-scoped RM inputs. Residency is MEMORY_DESCRIPTOR.pGpu, not Memory.pGpu.

Memory.pGpu describes the referencing resource's GPU; a cross-device reference
need not be resident there (mem.c memCopyConstruct). IOVA selection follows
mem_desc.c memdescGetIommuMap / memdescAddIommuMap: root descriptors have a
pNext list; subdescriptors have one mapping whose pNext links sibling submaps.
All fields are typed ISF reads. Unknown identity never becomes a selected FB owner.
"""
from __future__ import annotations

from collections import Counter
from dataclasses import replace

from ..rm.walk import PastArray, Unreadable

# Traversal work budget, not a hardware limit. A hit refuses the entire route.
IOVA_MAPPING_BUDGET = 4096


def tag_memory(r, memory, md):
    descriptor = r.ptr("MEMORY_DESCRIPTOR", md, "pGpu", kernel=True)
    reference = r.ptr("Memory", memory, "pGpu", kernel=True) if r.has_field("Memory", "pGpu") else None
    heap = r.ptr("MEMORY_DESCRIPTOR", md, "pHeap", kernel=True) if r.has_field("MEMORY_DESCRIPTOR", "pHeap") else None
    return {"objgpu": descriptor, "reference_objgpu": reference, "heap": heap,
            "status": "descriptor" if descriptor else "unreadable" if descriptor is None else "unbound"}


def selected_iova(walker, m, iovaspace_id):
    """(runs, state, note, evidence) for exactly this GPU's I/O address space.

    Validate the whole root list before accepting a match: cycles, duplicates,
    unreadable tails and wrong descriptor backlinks invalidate it. Foreign arrays
    are not read. A subdescriptor's sibling link is never interpreted as another
    mapping of this allocation.
    """
    r = walker.r
    evidence = {"iovaspace_id": iovaspace_id, "mappings": [], "complete": False}
    def refused(note):
        return [], "?", note, evidence
    if iovaspace_id is None:
        return refused("GPU I/O address-space identity is unverified")
    if not r.has_field("MEMORY_DESCRIPTOR", "_pIommuMappings"):
        return refused("MEMORY_DESCRIPTOR._pIommuMappings is absent")
    parent = r.ptr("MEMORY_DESCRIPTOR", m.memdesc, "_pParentDescriptor", kernel=True)
    p = r.ptr("MEMORY_DESCRIPTOR", m.memdesc, "_pIommuMappings", kernel=True)
    if parent is None or p is None:
        return refused("IOVA list head or descriptor parent is unreadable")
    seen, ids, match = set(), set(), None
    while p:
        if p in seen or len(seen) >= IOVA_MAPPING_BUDGET:
            return refused("IOVA list cycle or traversal budget reached")
        seen.add(p)
        sid = r.get("IOVAMAPPING", p, "iovaspaceId")
        md = r.get("IOVAMAPPING", p, "pPhysMemDesc")
        nxt = 0 if parent else r.ptr("IOVAMAPPING", p, "pNext", kernel=True)
        evidence["mappings"].append({"address": p, "iovaspace_id": sid, "memdesc": md})
        if sid is None or nxt is None or md != m.memdesc:
            return refused("IOVA list is unreadable or has a wrong descriptor backlink")
        if sid in ids:
            return refused("IOVA list contains duplicate I/O address-space IDs")
        ids.add(sid)
        if sid == iovaspace_id:
            match = p
        p = nxt
    evidence["complete"] = True
    evidence["mapping"] = match
    if match is None:
        return [], "none", "no mapping for the selected GPU I/O address space", evidence
    try:
        runs, state, note = walker._iova_runs(m.memdesc, m.size, m.page_count, mapping=match)
        return runs, state, note, evidence
    except PastArray as error:
        return [], "past_array", error.why, evidence
    except Unreadable:
        return [], "?", "selected GPU IOVA array is unreadable", evidence


def fb_root_refusal(walker, md, scope, *, root=None, verified=None):
    """A verified FB allocation root must belong to the selected GPU too.

    A subdescriptor may name a different pGpu while retaining its parent's physical offsets. Callers that
    already walked the ancestry pass that result; channel descriptors use the same bounded root traversal.
    """
    if root is None and verified is None:
        root, verified = walker._memdesc_root(md)
    if verified is not True or not root:
        return "parent_unverified"
    if scope and root != md and walker.r.get("MEMORY_DESCRIPTOR", root, "pGpu") != scope["objgpu"]:
        return "parent_gpu_mismatch"
    return None


def partition(walker, clients, scope):
    """Copy the selected view, keeping the original walk and its counters intact.

    Host allocations are included when their selected IOVA mapping exists, even
    when the Memory reference or allocating descriptor names a different GPU.
    Non-Memory refs remain available for structural channel association; channel
    descriptor reads independently enforce the same scope before touching VRAM.
    """
    selected, inventory = scope["objgpu"], set(scope["inventory"])
    if selected not in inventory:
        raise ValueError("GPU_SCOPE_INVALID: selected GPU is outside the verified inventory")
    out, counts, heaps = [], Counter(), Counter()
    cache = {}
    for c in clients:
        rows = []
        for row in c.rows:
            m = row.mem
            if not m.memdesc:
                rows.append(row)
                continue
            tag = m.gpu or {}
            resident = tag.get("objgpu")
            known = resident in inventory
            keep = known and resident == selected
            if m.aspace == walker.sysmem and m.pte == "ok":
                if m.memdesc not in cache:
                    cache[m.memdesc] = selected_iova(walker, m, scope.get("iovaspace_id"))
                runs, state, note, evidence = cache[m.memdesc]
                m = replace(m, iova=runs, iova_state=state, iova_note=note, gpu_iova=evidence)
                keep = keep or evidence.get("mapping") is not None and evidence["complete"]
                if state in ("?", "past_array"):
                    counts["iova_refused"] += 1
            elif keep and m.aspace == walker.fbmem:
                refusal = fb_root_refusal(walker, m.memdesc, scope, root=m.memdesc_root,
                                          verified=m.memdesc_root_verified)
                if refusal:
                    keep = False
                    counts[refusal] += 1
                if keep and tag.get("heap"):
                    heaps[tag["heap"]] += 1
            if keep:
                rows.append(replace(row, mem=m))
                counts["selected_allocations"] += 1
            else:
                counts["other_gpu" if known and resident != selected else "unresolved"] += 1
        out.append(replace(c, rows=rows))
    walker.gpu_scope = dict(scope)
    walker.gpu_partition = dict(counts)
    # Identity follows OBJGPU -> MemoryManager -> pHeap, independent of frequency.
    walker.heaps = Counter({scope["heap"]: heaps.get(scope["heap"], 0)}) if scope.get("heap") else heaps
    return out
