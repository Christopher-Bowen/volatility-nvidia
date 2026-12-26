"""Read the NVIDIA Resource Manager and Linux driver state in a RAM image.

The nvforensics.rm.gpuid module evaluates the identity fields read here.

    discover(r, invalid_id=, g_psys=, nv_linux_devices=)   RM's GPU lists from the two globals (runtime addresses from
                                                           the nvidia module's own symbol table): GPU manager handles
                                                           and probed slots, the glue's nv_linux_devices list
    read_identity(r, objgpu)                               the values gpuid.identify() decides from, as read
    gmmu_formats(r, objgpu)                                the page-table formats RM built (version, level tree)
    find_gpus(r, clients)                                  OBJGPU addresses as the walk's Memory objects and
                                                           descriptors name them
    facts(r, clients, ...)                                 the record returned by linux.nvidia.facts

Every value is the integer as stored, None when unreadable (listed in r.unreadable); a layout the symbol table lacks
turns its section into {"error": ...} instead of ending the read. Canonical pointers retain all LA48 or LA57 bits.
"""
from __future__ import annotations

import collections
import hashlib

from .. import lists
from ..addr import is_kernel
from ..rm.gpu import decode_bdf, hexify
from ..rm.routes import CHIPHAL_VAR, NoRoute, first, objgpu_child
from .reader import LayoutError, Reader

OBJGPU_SCALARS = ("halImpl", "gpuId", "gpuInstance", "deviceInstance", "subdeviceInstance", "boardId", "chipId0",
                  "chipId1", "fbLength", "isGspClient", "gspRmInitialized", "bIsSOC", "bIsPassthru", "bIsMigRm",
                  "bIsVirtualWithSriov", "bIsSimulation")
OBJGPU_STRUCTS = ("chipInfo", "busInfo")
OBJGPU_CHILDREN = ("pMemoryManager", "pKernelMemorySystem", "pKernelGmmu")
ID_SCALARS = ("chipId0", "chipId1", "halImpl", "gpuId", "gpuInstance", "isGspClient", "bIsVirtualWithSriov")
MM_SCALARS = ("pHeap", "heapStartOffset", "rsvdMemorySize", "sysmemPageSize", "bFbRegionsSupported",
              "bReservedMemAtBottom")
RAM_SCALARS = ("fbUsableMemSize", "fbTotalMemSizeMb", "fbAddrSpaceSizeMb", "mapRamSizeMb", "fbOverrideSizeMb",
               "reservedMemSize", "numFBRegions", "maxFBPSize", "minFBPSize", "ReservedConsoleDispMemSize")
HEAP_SCALARS = ("base", "total", "free", "reserved")
KGMMU_SCALARS = ("defaultBigPageSize", "overrideBigPageSize", "bEnablePerVaspaceBigPage", "bPageSize512mbSupported",
                 "bPageSize256gbSupported")
LEVEL_FIELDS = ("virtAddrBitLo", "virtAddrBitHi", "entrySize", "bPageTable", "numSubLevels", "pageLevelIdTag")
MEMDESC_SCALARS = ("_addressSpace", "Size", "_flags", "PteAdjust", "PageCount", "pageArraySize",
                   "pageArrayGranularity", "_pteKind", "DupCount", "pGpu", "pHeap", "_pParentDescriptor",
                   "_pIommuMappings")
IOVAMAP_SCALARS = ("iovaspaceId", "refcount", "pPhysMemDesc", "pNext")
# GspFwWprMeta fields in gsp_fw_wpr_meta.h identify the record format and framebuffer layout.
WPR_META_FIELDS = ("magic", "revision", "gspFwRsvdStart", "nonWprHeapOffset", "gspFwWprStart", "frtsOffset",
                   "gspFwWprEnd", "fbSize", "vgaWorkspaceOffset")
WPR_META_CHECKED = (("magic", "GSP_FW_WPR_META_MAGIC"), ("revision", "GSP_FW_WPR_META_REVISION"))
PTE_SHOWN = 4              # pteArray / iovaArray entries reported per descriptor
CHAIN_MAX = 8              # IOVAMAPPING list entries followed per descriptor
LEVELS_MAX = 32            # MMU_FMT_LEVEL nodes followed per format
CONTENT_MAX = 0x1000       # bytes read from RAM for a placement check (hashed, never reported)
LIST_MAX = 64              # nv_linux_devices entries followed; a longer list is reported cut


def _route(r: Reader, type_name: str, routes: tuple[str, ...]) -> str:
    """The first of an item's routes (nvforensics.rm.routes) this symbol table has; a LayoutError naming them all
    when it has none, so the section that needs it says so."""
    try:
        return first(r.has_member, type_name, routes)
    except NoRoute as e:
        raise LayoutError(str(e)) from None


def _child(r: Reader, g: int, name: str) -> int | None:
    """An OBJGPU child pointer: children.named.<name> from 555, a direct member up to 550."""
    return r.ptr("OBJGPU", g, _route(r, "OBJGPU", objgpu_child(name)), kernel=True)


def _section(fn, *args) -> dict:
    """One part of a record; a layout this symbol table does not have becomes {"error": ...}."""
    try:
        return fn(*args)
    except LayoutError as e:
        return {"error": f"ISF: {e}"}


def _ptrs(r: Reader, type_name: str, addr: int, path: str) -> list[int | None]:
    """Only complete stored kernel links may select format families or formats."""
    base, _name, esz, n, el = r.array(type_name, addr, path)
    out = []
    for i in range(n):
        slot = base + i * esz
        what = f"{type_name}.{path.rsplit('.', 1)[-1]}[{i}]"
        out.append(r.kernel_link(r.scalar_at(slot, el, what), what, slot))
    return out


# ---------------------------------------------------------------------------------------------- discovery
def discover(r: Reader, *, invalid_id: int, g_psys: int | None, nv_linux_devices: int | None) -> dict:
    """RM's GPU lists from the two globals (runtime addresses, or None when the module's symbol table lacks them).
    objgpus: every OBJGPU either list names, GPU manager order first; found_by: which lists name each. invalid_id:
    NV0000_CTRL_GPU_INVALID_ID from the per-tag table (an empty probedGpus slot)."""
    out: dict = {"gpu_mgr": _section(_gpu_mgr, r, invalid_id, g_psys),
                 "nv_linux_devices": _section(_linux_devices, r, nv_linux_devices)}
    order: list[int] = []
    found: dict[int, list[str]] = {}
    for h in out["gpu_mgr"].get("handles", []):
        if h.get("pGpu"):
            found.setdefault(h["pGpu"], []).append(f"gpuHandleIDList[{h['index']}]")
            if h["pGpu"] not in order:
                order.append(h["pGpu"])
    for e in out["nv_linux_devices"].get("entries", []):
        if e.get("pGpu"):
            found.setdefault(e["pGpu"], []).append(f"nv_linux_devices[{e['index']}]")
            if e["pGpu"] not in order:
                order.append(e["pGpu"])
    out["objgpus"] = order
    out["found_by"] = {g: found[g] for g in order}
    return out


def _gpu_mgr(r: Reader, invalid_id: int, g_psys: int | None) -> dict:
    d: dict = {"g_pSys": g_psys}
    if g_psys is None:
        d["note"] = "g_pSys is not in the nvidia module's symbol table"
        return d
    sysobj = d["objsys"] = r.global_ptr("g_pSys", g_psys, kernel=True)
    if not sysobj:
        d["note"] = "g_pSys unreadable or NULL"
        return d
    mgr = d["pGpuMgr"] = r.ptr("OBJSYS", sysobj, "pGpuMgr", kernel=True)
    if not mgr:
        d["note"] = "OBJSYS.pGpuMgr unreadable or NULL"
        return d
    d.update(r.scalars("OBJGPUMGR", mgr, ("numGpuHandles", "gpuAttachCount", "gpuAttachMask", "deviceCount")))
    base, et, esz, cap, _el = r.array("OBJGPUMGR", mgr, "gpuHandleIDList")
    n = d.get("numGpuHandles")
    handles = []
    for i in range(min(n or 0, cap)):
        a = base + i * esz
        handles.append({"index": i, "pGpu": r.ptr(et, a, "pGpu", kernel=True),
                        "gpuInstance": r.get(et, a, "gpuInstance")})
    d["handles"] = handles
    if n is not None and n > cap:
        d["handles_cut"] = f"numGpuHandles {n} > gpuHandleIDList size {cap}: first {cap} read"
    base, et, esz, cap, _el = r.array("OBJGPUMGR", mgr, "probedGpus")
    probed, empty = [], 0
    for i in range(cap):
        a = base + i * esz
        gid = r.get(et, a, "gpuId")
        if gid is None or gid == invalid_id:
            empty += gid is not None
            continue
        probed.append({"index": i, "gpuId": gid, **r.scalars(et, a, ("gpuDomainBusDevice", "bInitAttempted",
                                                                       "bExcluded", "bUuidValid", "initStatus"))})
    d["probed"], d["probed_empty_slots"] = probed, empty
    return d


def _linux_devices(r: Reader, head_addr: int | None) -> dict:
    d: dict = {"nv_linux_devices": head_addr, "entries": []}
    if head_addr is None:
        d["available"] = False
        d["note"] = "nv_linux_devices is not in the nvidia module's symbol table"
        return d
    if not r.has_type("nv_linux_state_t"):          # a profile of nv-kernel.o alone has no Linux glue types
        d["available"] = False
        d["note"] = "the ISF has no nv_linux_state_t (a profile of nv-kernel.o alone): nv_linux_devices not read"
        return d
    p = r.global_ptr("nv_linux_devices", head_addr, kernel=True)
    if p is None:
        d["note"] = "nv_linux_devices unreadable"
        return d
    seen: set[int] = set()
    while p and len(d["entries"]) < LIST_MAX:
        if p in seen:
            d["loop"] = f"entry {p:#x} repeats"
            break
        seen.add(p)
        nv = p + r.member("nv_linux_state_t", "nv_state")[0]
        priv = r.ptr("nv_state_t", nv, "priv", kernel=True)
        e = {"index": len(d["entries"]), "nvl": p, "priv": priv,
             "pGpu": r.ptr("nv_priv_t", priv, "pGpu", kernel=True) if priv else None,
             "pci_info": {f: r.get("nv_state_t", nv, f"pci_info.{f}")
                          for f in ("domain", "bus", "slot", "function", "vendor_id", "device_id")},
             **r.scalars("nv_state_t", nv, ("subsystem_vendor", "subsystem_id", "gpu_id", "iovaspace_id"))}
        d["entries"].append(e)
        p = r.ptr("nv_linux_state_t", p, "next", kernel=True)
        if p is None:
            d["note"] = "nv_linux_state_t.next unreadable"
            break
    if p and len(d["entries"]) >= LIST_MAX:
        d["cut"] = f"more than {LIST_MAX} entries"
    return d


# ---------------------------------------------------------------------------------------------- identity values
def read_identity(r: Reader, g: int) -> dict:
    """What nvforensics.rm.gpuid.identify() decides from, for the OBJGPU at `g`, in the order it was always read:
    ids (OBJGPU scalars), chip (HalVarIdx, the HAL enum's name for halImpl), pci (busInfo, idInfo), gsp (name
    strings), fb (FB size fields, region table end, Heap, GSP fb_length, fbLength), gmmu_formats."""
    ids = r.scalars("OBJGPU", g, ID_SCALARS)
    return {"objgpu": g, "ids": ids, "chip": _section(_read_chip, r, g, ids), "pci": _section(_read_pci, r, g),
            "gsp": _section(_read_gsp, r, g), "fb": _section(_read_fb, r, g),
            "gmmu_formats": _section(gmmu_formats, r, g)}


def _read_chip(r: Reader, g: int, ids: dict) -> dict:
    var = r.get("OBJGPU", g, _route(r, "OBJGPU", CHIPHAL_VAR))            # GpuHalspecOwner from 580
    name = r.enum_name("HAL_IMPL_MAXIMUM", ids.get("halImpl"))
    return {"hal_var_idx": var, "hal_impl_name": name[len("HAL_IMPL_"):] if name and name.startswith("HAL_IMPL_")
            else None}


def _read_pci(r: Reader, g: int) -> dict:
    out = {"busdevice": r.get("OBJGPU", g, "busInfo.nvDomainBusDeviceFunc"),
           "iovaspace_id": r.get("OBJGPU", g, "busInfo.iovaspaceId")}
    out["PCIDeviceID"] = r.get("OBJGPU", g, "idInfo.PCIDeviceID")
    out["PCISubDeviceID"] = r.get("OBJGPU", g, "idInfo.PCISubDeviceID")
    out["PCIRevisionID"] = r.get("OBJGPU", g, "idInfo.PCIRevisionID")
    return out


def _kgsp(r: Reader, g: int) -> int | None:
    return _child(r, g, "pKernelGsp")


def _read_gsp(r: Reader, g: int) -> dict:
    kgsp = _kgsp(r, g)
    return {"name": r.cstr("KernelGsp", kgsp, "gspStaticInfo.gpuNameString") if kgsp else None,
            "short_name": r.cstr("KernelGsp", kgsp, "gspStaticInfo.gpuShortNameString") if kgsp else None}


def _read_fb(r: Reader, g: int) -> dict:
    f: dict = {"mm": _child(r, g, "pMemoryManager")}
    mm = f["mm"]
    if mm:
        f["fbAddrSpaceSizeMb"] = r.get("MemoryManager", mm, "Ram.fbAddrSpaceSizeMb")
        n = f["numFBRegions"] = r.get("MemoryManager", mm, "Ram.numFBRegions")
        base, et, esz, cap, _el = r.array("MemoryManager", mm, "Ram.fbRegion")
        f["last_region_limit"] = r.get(et, base + (n - 1) * esz, "limit") if n and n <= cap else None
        heap = f["pHeap"] = r.ptr("MemoryManager", mm, "pHeap", kernel=True)
        f["heapStartOffset"] = r.get("MemoryManager", mm, "heapStartOffset")
        if heap:
            f["Heap.total"] = r.get("Heap", heap, "total")
            f["Heap.base"] = r.get("Heap", heap, "base")
        f["fbTotalMemSizeMb"] = r.get("MemoryManager", mm, "Ram.fbTotalMemSizeMb")
    kgsp = _kgsp(r, g)
    f["gsp_fb_length"] = r.get("KernelGsp", kgsp, "gspStaticInfo.fb_length") if kgsp else None
    f["fbLength"] = r.get("OBJGPU", g, "fbLength")
    return f


def _levels(r: Reader, root: int) -> list[dict]:
    out, stack, seen = [], [(root, "0")], set()
    cut = False
    while stack and len(out) < LEVELS_MAX:
        a, path = stack.pop()
        if a in seen:
            out.append({"path": path, "addr": a, "repeat": True})
            continue
        seen.add(a)
        lv = {"path": path, "addr": a, **r.scalars("MMU_FMT_LEVEL", a, LEVEL_FIELDS)}
        out.append(lv)
        n, sub = lv.get("numSubLevels"), r.ptr("MMU_FMT_LEVEL", a, "subLevels", kernel=True)
        if n and sub:
            remaining = LEVELS_MAX - len(out)
            count = min(n, remaining)
            cut |= n > remaining
            size = r.sizeof("MMU_FMT_LEVEL")
            stack.extend((sub + i * size, f"{path}.{i}") for i in reversed(range(count)))
            # Keep the next depth-first visits, including children before older
            # siblings, without allocating work proportional to image counts.
            if len(stack) > remaining:
                del stack[:len(stack) - remaining]
                cut = True
    if stack or cut:
        out.append({"truncated": f"more than {LEVELS_MAX} levels"})
    return out


def _sig(x: dict) -> list | str:
    if "repeat" in x or "truncated" in x:
        return "repeat" if "repeat" in x else "truncated"
    flag = x.get("bPageTable")
    return [x.get("virtAddrBitLo"), x.get("virtAddrBitHi"), x.get("entrySize"), None if flag is None else int(bool(flag)),
            x.get("numSubLevels")]


def gmmu_formats(r: Reader, g: int) -> dict:
    """Every format RM built, by (family index, format index): its version and level tree as (virtAddrBitLo,
    virtAddrBitHi, entrySize, bPageTable, numSubLevels) in depth-first order. Which index holds which big page size is
    RM's g_gmmuFmtBigPageShifts (gmmu_fmt.c); it is not read: gpuid.gmmu_check matches by content."""
    kg = _child(r, g, "pKernelGmmu")
    if not kg:
        return {"kernel_gmmu": kg, "formats": []}
    out: dict = {"kernel_gmmu": kg, "defaultBigPageSize": r.get("KernelGmmu", kg, "defaultBigPageSize"),
                 "formats": []}
    for i, fam in enumerate(_ptrs(r, "KernelGmmu", kg, "pFmtFamilies")):
        if not fam:
            continue
        for j, f in enumerate(_ptrs(r, "GMMU_FMT_FAMILY", fam, "pFmts")):
            if not f:
                continue
            root = r.ptr("GMMU_FMT", f, "pRoot", kernel=True)
            lv = _levels(r, root) if root else []
            out["formats"].append({"family": i, "fmt": j, "version": r.get("GMMU_FMT", f, "version"),
                                   "levels": [_sig(x) for x in lv]})
    return out


# GPU facts
def walk_gpu_refs(r: Reader, clients) -> dict[int, collections.Counter]:
    """Count raw nonzero pGpu words for diagnostics. Never follow or canonicalize these values."""
    seen: dict[int, collections.Counter] = collections.defaultdict(collections.Counter)
    mds: set[int] = set()
    has = r.has_member("Memory", "pGpu")
    for c in clients:
        for row in c.rows:
            m = row.mem
            if m.memory_obj and has:
                g = r.get("Memory", m.memory_obj, "pGpu")
                if g:
                    seen[g]["Memory.pGpu"] += 1
            if m.memdesc and m.memdesc not in mds:
                mds.add(m.memdesc)
                g = r.get("MEMORY_DESCRIPTOR", m.memdesc, "pGpu")
                if g:
                    seen[g]["MEMORY_DESCRIPTOR.pGpu"] += 1
    return dict(seen)


def find_gpus(r: Reader, clients) -> dict[int, collections.Counter]:
    """Return only complete kernel addresses for callers inspecting candidate objects."""
    return {addr: refs for addr, refs in walk_gpu_refs(r, clients).items()
            if r.virtual_bits in (48, 57) and is_kernel(addr, r.virtual_bits)}


def read_kernel_gmmu(r: Reader, kg: int) -> dict:
    out = {"addr": kg, **r.scalars("KernelGmmu", kg, KGMMU_SCALARS), "families": []}
    for i, fam in enumerate(_ptrs(r, "KernelGmmu", kg, "pFmtFamilies")):
        if not fam:
            out["families"].append({"index": i, "addr": fam})
            continue
        fmts = []
        for j, f in enumerate(_ptrs(r, "GMMU_FMT_FAMILY", fam, "pFmts")):
            if not f:
                fmts.append({"index": j, "addr": f})
                continue
            root = r.ptr("GMMU_FMT", f, "pRoot", kernel=True)
            fmts.append({"index": j, "addr": f, **r.scalars("GMMU_FMT", f, ("version", "bSparseHwSupport")),
                         "levels": _levels(r, root) if root else []})
        out["families"].append({"index": i, "addr": fam, "fmts": fmts})
    return out


def read_memory_manager(r: Reader, mm: int) -> dict:
    out = {"addr": mm, **r.scalars("MemoryManager", mm, MM_SCALARS)}
    out["Ram"] = {n: r.get("MemoryManager", mm, f"Ram.{n}") for n in RAM_SCALARS
                  if r.has_member("MemoryManager", f"Ram.{n}")}
    n = out["Ram"].get("numFBRegions")
    base, et, esz, cap, _el = r.array("MemoryManager", mm, "Ram.fbRegion")
    out["fbRegion"] = [r.struct(et, base + i * esz, depth=0) for i in range(min(n or 0, cap))]
    if n is not None and n > cap:
        out["fbRegion_note"] = f"numFBRegions {n} > array size {cap}: first {cap} read"
    heap = out["pHeap"] = r.kernel_link(out.get("pHeap"), "MemoryManager.pHeap", mm)
    if heap:
        out["heap"] = {"addr": heap, **r.scalars("Heap", heap, HEAP_SCALARS)}
    return out


def read_wpr_meta(r: Reader, kgsp: int, expect: dict | None) -> dict:
    """The GSP firmware's WPR layout as CPU-RM computed it for this boot: the GspFwWprMeta page
    KernelGsp.pWprMeta maps, 4 KiB of contiguous system memory allocated by kgspAllocBootArgs_TU102 and freed only
    when the module tears down (kernel_gsp_tu102.c), written by kgspCalculateFbLayout_TU102 (from 580
    kgspPopulateWprMeta_TU102). The named fields are read one by one and the page whole (`record`; its two unions are
    not read). `expect`: the tag's GSP_FW_WPR_META_MAGIC and _REVISION (its generated tables: RmTables.gsp_wpr_meta),
    None for a table generated before them. `valid`: True when the page reads and its magic and revision are the
    table's, False with `why` naming each that differs, None with `why` when nothing could be checked."""
    p = r.ptr("KernelGsp", kgsp, "pWprMeta", kernel=True)
    out: dict = {"pWprMeta": p}
    if not p:
        return {**out, "valid": None, "why": f"KernelGsp.pWprMeta is {'unreadable' if p is None else 'NULL'}"}
    vals = r.scalars("GspFwWprMeta", p, WPR_META_FIELDS)
    out.update(vals)
    if any(vals.get(f) is None for f, _ in WPR_META_CHECKED):
        return {**out, "valid": None, "why": f"the GspFwWprMeta page at {p:#x} does not read"}
    out["record"] = r.struct("GspFwWprMeta", p, depth=0)
    if not expect or any(not isinstance(expect.get(n), int) for _, n in WPR_META_CHECKED):
        return {**out, "valid": None, "why": "the tag's RM tables have no GSP_FW_WPR_META_MAGIC / _REVISION (generated "
                                             "before them): regenerate them (tools/rm_tables/gen_rm_tables.py)"}
    out["expected"] = {f: expect[n] for f, n in WPR_META_CHECKED}
    bad = [f"{f} {vals[f]:#x}, the tag's {n} is {expect[n]:#x}" for f, n in WPR_META_CHECKED if vals[f] != expect[n]]
    return {**out, "valid": not bad, **({"why": "; ".join(bad)} if bad else {})}


def read_gsp(r: Reader, g: int, wpr_expect: dict | None) -> dict:
    kg = _kgsp(r, g)
    if not kg:
        why = f"OBJGPU's pKernelGsp is {'unreadable' if kg is None else 'NULL'}"
        return {"addr": kg, "wpr_meta": {"valid": None, "why": why}}
    meta = _section(read_wpr_meta, r, kg, wpr_expect)
    prop = "PDB_PROP_GPU_FW_WPR_OFFSET_SET_BY_ACR"
    if r.has_member("OBJGPU", prop) and r.get("OBJGPU", g, prop) == 1:
        # Hopper/Blackwell: kgspPopulateWprMeta_GH100 supplies sizes, leaving
        # most CPU metadata offsets zero. _kgspSetFwWprLayoutOffset copies
        # these two offsets from the firmware's static config after boot.
        # Retain both the original CPU fields and the firmware's offsets.
        meta["acr_layout"] = {"enabled": True, "source": "KernelGsp.gspStaticInfo",
                              "fbSize": r.get("KernelGsp", kg, "gspStaticInfo.fb_length"),
                              **{name: r.get("KernelGsp", kg, "gspStaticInfo.fwWprLayoutOffset." + name)
                                 for name in ("nonWprHeapOffset", "frtsOffset")}}
    return {"addr": kg, "wpr_meta": meta}


def read_gpu(r: Reader, g: int, wpr_expect: dict | None = None) -> dict:
    out: dict = {"addr": g, **r.scalars("OBJGPU", g, OBJGPU_SCALARS)}
    for s in OBJGPU_STRUCTS:
        off, t = r.member("OBJGPU", s)
        out[s] = r.struct(r.type_name(t), g + off)
    out["busInfo_decoded"] = decode_bdf(out["busInfo"].get("nvDomainBusDeviceFunc"))
    ub = r.raw("OBJGPU", g, "gpuUuid.uuid")
    out["gpuUuid"] = {"isInitialized": r.get("OBJGPU", g, "gpuUuid.isInitialized"),
                      "uuid": ub.hex() if ub is not None else None}
    kids = out["children"] = _section(lambda: {n: _child(r, g, n) for n in OBJGPU_CHILDREN})
    if kids.get("pMemoryManager"):
        out["memoryManager"] = _section(read_memory_manager, r, kids["pMemoryManager"])
    if kids.get("pKernelGmmu"):
        out["kernelGmmu"] = _section(read_kernel_gmmu, r, kids["pKernelGmmu"])
    kms = kids.get("pKernelMemorySystem")
    if kms:
        sc = r.ptr("KernelMemorySystem", kms, "pStaticConfig", kernel=True)
        out["memsysStaticConfig"] = ({"addr": sc, **r.struct("NV2080_CTRL_INTERNAL_MEMSYS_GET_STATIC_CONFIG_PARAMS",
                                                             sc, depth=0)} if sc else {"addr": sc})
    out["gsp"] = _section(read_gsp, r, g, wpr_expect)
    return out


def read_memdesc(r: Reader, md: int, contiguous_bit: int | None = None) -> dict:
    out = {"addr": md, **r.scalars("MEMORY_DESCRIPTOR", md, MEMDESC_SCALARS)}
    if contiguous_bit is not None and out.get("_flags") is not None:
        out["contiguous"] = bool((out["_flags"] >> contiguous_bit) & 1)
    base, _n, esz, _cap, el = r.array("MEMORY_DESCRIPTOR", md, "_pteArray")
    pc = out.get("PageCount")
    big = bool(pc) and pc > (1 << 20)            # a PageCount above 2^20 is not trusted to size a read: entry 0 only
    # A contiguous descriptor holds one entry; unreadable contiguity cannot authorize another.
    n = 1 if not pc or big or out.get("contiguous") is not False else min(pc, PTE_SHOWN)
    # IOVAMAPPING has its own allocation rule; pageArraySize bounds only _pteArray.
    n_iova = 1 if out.get("contiguous") is not False else (pc if pc and pc <= (1 << 20) else n)
    notes = []
    if out.get("contiguous") is None:
        notes.append("contiguity is unknown: at most entry 0 is sampled")
    if "pageArraySize" in out:
        allocated = out["pageArraySize"]
        if allocated is None or allocated < 1:
            n = 0
            why = "is unreadable" if allocated is None else f"{allocated} is not positive"
            notes.append(f"pageArraySize {why}: no pteArray entries sampled")
        elif n > allocated:
            n = allocated
            notes.append(f"pteArray sample limited to pageArraySize {allocated}; PageCount is not an allocated bound")
    out["pteArray"] = [r.scalar_at(base + i * esz, el, f"MEMORY_DESCRIPTOR._pteArray[{i}]") for i in range(n)]
    if pc and out.get("contiguous") is False and pc > n:
        out["pteArray_more"] = pc - n           # entries not read (a cut list says what it cut)
        if big:                                 # this cut must not be silent
            out["pteArray_note"] = f"PageCount {pc:#x} is above 2^20, the bound this reader trusts: entry 0 only"
    if notes:
        out["pteArray_note"] = "; ".join(([out["pteArray_note"]] if "pteArray_note" in out else []) + notes)
    out["iommu"] = read_iommu_chain(r, out.get("_pIommuMappings"), md, n_iova)
    return out


def read_iommu_chain(r: Reader, head: int | None, md: int, n_iova: int = 1) -> list[dict]:
    """The descriptor's IOVAMAPPING list from `head`: each entry's scalars, whether it points back at `md`, and its
    first `n_iova` IOVAs (the caller bounds n_iova by the descriptor's own size: 1 for a contiguous descriptor)."""
    chain, seen = [], set()
    p = r.kernel_link(head, "MEMORY_DESCRIPTOR._pIommuMappings", md)
    off, _n, esz, _cap, el = r.array("IOVAMAPPING", 0, "iovaArray")
    while p and len(chain) < CHAIN_MAX:
        if p in seen:
            chain.append({"addr": p, "repeat": True})
            break
        seen.add(p)
        e = {"addr": p, **r.scalars("IOVAMAPPING", p, IOVAMAP_SCALARS)}
        back = e.get("pPhysMemDesc")
        e["pPhysMemDesc_is_this"] = None if back is None else back == md
        # A foreign descriptor does not prove this array's bounds or placement.
        if e["pPhysMemDesc_is_this"]:
            e["iovaArray"] = [r.scalar_at(p + off + i * esz, el, f"IOVAMAPPING.iovaArray[{i}]")
                              for i in range(max(1, min(n_iova, PTE_SHOWN)))]
            if n_iova > PTE_SHOWN:
                e["iovaArray_more"] = n_iova - PTE_SHOWN
        chain.append(e)
        nxt = e.get("pNext")
        p = r.kernel_link(nxt, "IOVAMAPPING.pNext", p)
    if p and len(chain) >= CHAIN_MAX:
        chain.append({"truncated": f"more than {CHAIN_MAX} mappings"})
    return chain


def iommu_summary(r: Reader, clients, sysmem: int) -> dict:
    """Every distinct SYSMEM descriptor in the walk: how many carry IOVAMAPPINGs, the list lengths, the IOVA-space ids,
    and whether each mapping points back at its descriptor. Unreadable IDs are counted separately from
    known numeric IDs in the optional iovaspace_ids_unread field."""
    mds = sorted({row.mem.memdesc for c in clients for row in c.rows
                  if row.mem.memdesc and row.mem.aspace == sysmem})
    lengths, ids = collections.Counter(), collections.Counter()
    back = collections.Counter()
    with_maps = 0
    for md in mds:
        head = r.ptr("MEMORY_DESCRIPTOR", md, "_pIommuMappings", kernel=True)
        if not head:
            continue
        with_maps += 1
        chain = read_iommu_chain(r, head, md)
        real = [e for e in chain if "iovaspaceId" in e]
        lengths[len(real)] += 1
        for e in real:
            ids[e["iovaspaceId"]] += 1
            back[{True: "yes", False: "no", None: "unread"}[e["pPhysMemDesc_is_this"]]] += 1
        if any("truncated" in e or "repeat" in e for e in chain):
            lengths["cut"] += 1
    unread_ids = ids.pop(None, 0)
    return {"sysmem_memdescs": len(mds), "with_iommu_mappings": with_maps,
            "chain_lengths": dict(sorted(lengths.items(), key=lambda kv: str(kv[0]))),
            "iovaspace_ids": dict(sorted(ids.items())), "points_back": dict(back),
            **({"iovaspace_ids_unread": unread_ids} if unread_ids else {})}


def placement(md_facts: dict, translate, phys_view) -> dict:
    """Where a descriptor's first page is, by every route the image offers: pteArray[0] read as a host address,
    pteArray[0] and iovaArray[0] through the VT-d map (`translate`: iova -> host phys or None), and whether RAM holds
    the bytes (sha256 of up to CONTENT_MAX bytes; the bytes themselves are not reported). phys_view: .read(pa, n) ->
    bytes or None over the physical layer."""
    pte0 = (md_facts.get("pteArray") or [None])[0]
    chain = md_facts.get("iommu", [])
    iova0 = chain[0]["iovaArray"][0] if chain and "iovaArray" in chain[0] else None
    out = {"pteArray0": pte0, "iovaArray0": iova0,
           "vtd(pteArray0)": translate(pte0) if (translate and pte0) else None,
           "vtd(iovaArray0)": translate(iova0) if (translate and iova0) else None}
    t = out["vtd(iovaArray0)"]
    out["pteArray0_equals_vtd(iovaArray0)"] = (None if t is None or pte0 is None
                                               else (pte0 & ~0xFFF) == (t & ~0xFFF))
    size = md_facts.get("Size") or 0
    n = max(1, min(size, CONTENT_MAX))
    for key, a in (("ram_at_pteArray0", pte0), ("ram_at_vtd(iovaArray0)", t)):
        if not a or phys_view is None:
            out[key] = None
            continue
        b = phys_view.read(a, n)
        out[key] = None if b is None else {"bytes": n, "nonzero": sum(1 for x in b if x),
                                           "sha256": hashlib.sha256(b).hexdigest()[:16]}
    return out


def facts(r: Reader, clients, *, no_ptearray: frozenset, sysmem: int, contiguous_bit: int | None = None,
          translate=None, phys_view=None, vtd: dict | None = None, wpr_expect: dict | None = None,
          objgpus=None) -> dict:
    """Read GPU and memory descriptor details for the clients returned by RmWalker.walk().

    The no_ptearray set selects classes for detailed placement checks. The driver
    profile supplies the SYSMEM address space value and expected WPR magic and
    revision. Placement checks need both a translation function and a physical view.
    The facts plugin supplies the verified inventory in objgpus. If omitted, the
    reader inspects descriptor references as diagnostic candidates only.
    """
    gpus = find_gpus(r, clients) if objgpus is None else walk_gpu_refs(r, clients)
    out: dict = {"gpus": [], "gpu_refs": {f"{g:#x}": dict(c) for g, c in sorted(gpus.items())}}
    for g in sorted(gpus if objgpus is None else objgpus):
        out["gpus"].append(read_gpu(r, g, wpr_expect))
    heaps = collections.Counter()
    for c in clients:
        for row in c.rows:
            if row.mem.memdesc:
                h = r.ptr("MEMORY_DESCRIPTOR", row.mem.memdesc, "pHeap", kernel=True)
                if h:
                    heaps[h] += 1
    out["memdesc_heaps"] = {f"{h:#x}": n for h, n in sorted(heaps.items())}
    # Inspect each selected memory descriptor once, even if several resources share it.
    skipped, done = [], set()
    for c in clients:
        for row in c.rows:
            if row.class_name in no_ptearray and row.mem.memdesc and row.mem.memdesc not in done:
                done.add(row.mem.memdesc)
                md = read_memdesc(r, row.mem.memdesc, contiguous_bit)
                refs = sum(1 for cc in clients for rr in cc.rows if rr.mem.memdesc == row.mem.memdesc)
                skipped.append({"class": row.class_name, "client": f"{c.h_client:#x}", "process": c.proc,
                                "h_resource": f"{row.h_resource:#x}", "references": refs, "memdesc": md,
                                "placement": placement(md, translate, phys_view)})
    out["no_ptearray_descriptors"] = skipped
    # one ordinary SYSMEM descriptor with an IOMMU mapping, as the control for the placement routes
    control = None
    for md in sorted({row.mem.memdesc for c in clients for row in c.rows
                      if row.mem.memdesc and row.mem.aspace == sysmem and row.class_name not in no_ptearray}):
        if r.ptr("MEMORY_DESCRIPTOR", md, "_pIommuMappings", kernel=True):
            f = read_memdesc(r, md, contiguous_bit)
            control = {"memdesc": f, "placement": placement(f, translate, phys_view)}
            break
    out["control_sysmem_descriptor"] = control
    out["iommu_lists"] = iommu_summary(r, clients, sysmem)
    out["vtd"] = vtd
    out["unreadable"] = lists.first(r.unreadable, 200)
    return hexify(out)
