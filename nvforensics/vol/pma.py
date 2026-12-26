"""RM's PMA read from RAM through Volatility (nvforensics.vol.reader.Reader): the Heap an FBMEM memory descriptor points
at, its PMA (embedded in the Heap up to 575, behind Heap.pPmaObject from 580: nvforensics.rm.routes), every region's
descriptor and per-frame bitmaps. The record, its decoding and the layout notes
are nvforensics.rm.pma.
"""
from __future__ import annotations

from collections import Counter

import numpy as np

from ..addr import is_kernel
from ..anomalies import coded
from ..rm.pma import MAX_FRAMES, STATE_BYTE_BITS, Pma, PmaRegion, PmaStateUnsupported, _bits, allocation_bits, state_names
from ..rm.routes import HEAP_PMA, NoRoute, first


def _anom(out: Pma, code: str, detail: str) -> None:
    out.anomalies.append(coded(code, detail))


def read_pma(r, nvoc, heaps: Counter, tables) -> Pma:
    """r: nvforensics.vol.reader.Reader over the kernel layer (bytes and the nvidia layouts); nvoc:
    nvforensics.vol.nvoc.Nvoc (identifies the Heap); heaps: pHeap counts from the RM walk; tables: RmTables."""
    view = types = r
    t = tables.pma
    missing = [k for k in ("PMA_GRANULARITY", "PMA_BITS_PER_PAGE", "PMA_REGION_SIZE") if not isinstance(t.get(k), int)]
    if missing:                                     # no 570 value stands in for the tag's own
        raise ValueError(f"the RM tables of tag {tables.tag} have no {', '.join(missing)} (map_defines.h, "
                         "phys_mem_allocator.h): regenerate them (tools/rm_tables/gen_rm_tables.py)")
    names = state_names(t, tables.tag)             # PMA_STATE_UNSUPPORTED before anything is read
    alloc = allocation_bits(names)
    out = Pma(granularity=t["PMA_GRANULARITY"], names=names,
              heap_candidates={f"{h:#x}": n for h, n in heaps.most_common()})
    nbits = t["PMA_BITS_PER_PAGE"]
    pma_t = "PMA" if types.has_type("PMA") else "_PMA"
    map_t = "PMA_REGMAP" if types.has_type("PMA_REGMAP") else "pma_regmap"
    f = types.field_offset
    isf_bits = types.field_type(map_t, "map").get("count")
    if isf_bits is not None and int(isf_bits) != nbits:         # source and layout from different builds
        _anom(out, "PMA_ISF_BITMAP_COUNT", f"PMA_REGMAP.map has {isf_bits} bitmaps in the ISF, the source says "
                             f"PMA_BITS_PER_PAGE {nbits}: reading {min(nbits, int(isf_bits))}")
        nbits = min(nbits, int(isf_bits))
    if nbits > STATE_BYTE_BITS:                                 # the reader keeps one state byte per frame
        beyond = sorted(n for i, n in out.names.items() if i >= STATE_BYTE_BITS)
        if beyond:
            raise ValueError(f"PMA_BITS_UNSUPPORTED: tag {tables.tag} keeps {nbits} PMA state bits per frame and names "
                             f"{', '.join(beyond)} beyond the eight this reader holds: the fbmap would miss them")
        _anom(out, "PMA_BITS_UNREAD", f"PMA_BITS_PER_PAGE {nbits}: bitmaps {STATE_BYTE_BITS}..{nbits - 1} not read "
                                      "(no MAP_IDX_* names them; one state byte per frame)")
        nbits = STATE_BYTE_BITS
    unread_alloc = [f"MAP_IDX_{names[k]} {k}" for k in alloc if k >= nbits]
    if unread_alloc:                                            # the ISF holds fewer bitmaps than the state needs
        raise PmaStateUnsupported(f"PMA_STATE_UNSUPPORTED: tag {tables.tag}: {', '.join(unread_alloc)} is not among the "
                                  f"{nbits} bitmaps read: allocated frames cannot be told from free ones")
    heap = None
    others = []
    for cand, _n in heaps.most_common():
        # Stored kernel pointers must already have the high bits required by this layer.
        if not is_kernel(cand, r.virtual_bits):
            _anom(out, "PMA_HEAP_NOT_HEAP", f"pHeap {cand:#x}: invalid kernel pointer")
            continue
        cls = nvoc.object_class(cand)
        is_heap = bool(cls) and (cls[2] == "Heap" or (not cls[2] and cls[1] == types.sizeof("Heap")))
        if is_heap and heap is None:
            heap, out.heap_class = cand, cls[2] or f"size {cls[1]:#x}"
        elif is_heap:
            others.append(cand)
        else:
            _anom(out, "PMA_HEAP_NOT_HEAP",
                  f"pHeap {cand:#x}: not a Heap object ({cls[2] if cls else 'no NVOC RTTI'})")
    if others:                                       # several GPUs, or several heaps: only the first is mapped
        _anom(out, "PMA_OTHER_HEAPS", "other Heap objects referenced by FBMEM allocations, not mapped: "
                             + ", ".join(f"{h:#x} ({heaps[h]} memdescs)" for h in others))
    if heap is None:
        _anom(out, "PMA_NO_HEAP", "no Heap reachable from an FBMEM memory descriptor")
        return out
    out.heap = heap
    # typed reads: each scalar at the width and signedness its ISF type gives (contract `type` on each)
    out.heap_base, out.heap_total, out.heap_free = (r.get("Heap", heap, "base"), r.get("Heap", heap, "total"),
                                                    r.get("Heap", heap, "free"))
    try:
        route = first(types.has_field, "Heap", HEAP_PMA)
    except NoRoute as e:                             # past the layout gate only (it refuses this first); say it by name
        raise ValueError(f"PMA_ROUTE_UNKNOWN: {e.args[0]}: this reader knows the embedded pmaObject (to 575) and the "
                         "pPmaObject pointer (580+)") from None
    if route == "pmaObject":
        pma = heap + f("Heap", "pmaObject")
    else:                                            # 580+: the Heap holds a pointer to a PMA allocated apart
        p = r.get("Heap", heap, "pPmaObject")       # the pointer as stored (64 bits), tested for a kernel pointer
        if not p or not is_kernel(p, r.virtual_bits):
            _anom(out, "PMA_POINTER_INVALID", f"Heap {heap:#x}: pPmaObject {p if p is None else hex(p)} is not a "
                                              "kernel pointer")
            return out
        pma = p
    nreg = r.get(pma_t, pma, "regSize")
    maxreg = int(types.field_type(pma_t, "pRegions").get("count") or t["PMA_REGION_SIZE"])
    if nreg is None or not 0 < nreg <= maxreg:
        _anom(out, "PMA_REGSIZE_INVALID", f"PMA regSize {nreg!r} unreadable or out of range (max {maxreg})")
        return out
    out.stats_free_frames = r.get(pma_t, pma, "pmaStats.numFreeFrames")
    g = out.granularity
    for i in range(nreg):
        d = view.u64(pma + f(pma_t, "pRegDescriptors") + 8 * i)
        m = view.u64(pma + f(pma_t, "pRegions") + 8 * i)
        if not d or not m or not is_kernel(d, r.virtual_bits) or not is_kernel(m, r.virtual_bits):
            reason = "descriptor or map missing" if not d or not m else "invalid descriptor or map pointer"
            _anom(out, "PMA_REGION_REFUSED", f"region {i}: {reason} (descriptor {d!r}, map {m!r})")
            out.rejected.append({"index": i, "base": None, "end": None, "reason": reason})
            continue
        base = r.get("PMA_REGION_DESCRIPTOR", d, "base")
        limit = r.get("PMA_REGION_DESCRIPTOR", d, "limit")
        prot = view.read(d + f("PMA_REGION_DESCRIPTOR", "bProtected"), 1)
        frames = r.get(map_t, m, "totalFrames")
        length = r.get(map_t, m, "mapLength")
        span = (base, limit + 1) if base is not None and limit is not None and limit >= base else (None, None)
        if None in (base, limit, frames, length):
            _anom(out, "PMA_REGION_REFUSED", f"region {i}: descriptor or map header unreadable")
            out.rejected.append({"index": i, "base": span[0], "end": span[1], "reason": "header unreadable"})
            continue
        if base % g or (limit + 1) % g or (limit + 1 - base) // g != frames or length != ((frames - 1) >> 6) + 1:
            _anom(out, "PMA_REGION_REFUSED", f"region {i}: [{base:#x}, {limit:#x}] does not match {frames} frames / "
                                 f"{length} map words")
            out.rejected.append({"index": i, "base": span[0], "end": span[1],
                                 "reason": "span does not match its frames / map words"})
            continue
        if frames == 0 or frames > MAX_FRAMES:          # values read from memory bound every allocation below
            _anom(out, "PMA_REGION_REFUSED",
                  f"region {i}: {frames} frames is not a framebuffer region (limit {MAX_FRAMES})")
            out.rejected.append({"index": i, "base": span[0], "end": span[1], "reason": "frame count out of range"})
            continue
        state = np.zeros(frames, dtype=np.uint8)
        unread = []
        for k in range(nbits):
            p = view.u64(m + f(map_t, "map") + 8 * k)
            raw = view.read(p, 8 * length) if p and is_kernel(p, r.virtual_bits) else None
            if raw is None:
                unread.append(k)
                continue
            state |= (_bits(raw, frames) << k).astype(np.uint8)
        if unread:
            _anom(out, "PMA_BITMAP_UNREADABLE", f"region {i}: bitmaps {unread} unreadable"
                                 + (" — allocation state unknown" if any(k in alloc for k in unread) else ""))
        if prot is None:
            _anom(out, "PMA_PROTECTED_UNREADABLE", f"region {i}: bProtected unreadable")
        out.regions.append(PmaRegion(index=i, base=base, limit=limit, frames=frames,
                                     protected=None if prot is None else bool(prot[0]), state=state,
                                     unreadable=unread, alloc_bits=alloc))
    spans = sorted((r.base, r.end) for r in out.regions)
    for (a0, b0), (a1, b1) in zip(spans, spans[1:]):
        if a1 < b0:
            _anom(out, "PMA_REGIONS_OVERLAP", f"PMA regions overlap: [{a0:#x}, {b0:#x}) and [{a1:#x}, {b1:#x})")
    # Compare like-for-like only: a partial decode is not a counter contradiction.
    if (out.stats_free_frames is not None and len(out.regions) == nreg
            and all(r.state_known for r in out.regions)
            and not any(a1 < b0 for (_a0, b0), (a1, _b1) in zip(spans, spans[1:]))):
        free = out.free_frames()
        if free != out.stats_free_frames:
            _anom(out, "PMA_FREE_COUNT_MISMATCH", f"bitmap free frames {free} != saved counter "
                  f"{out.stats_free_frames} (bitmap minus counter {free - out.stats_free_frames}); "
                  "captured state is inconsistent; neither value is corrected")
    return out
