"""Identify the GPUs registered with the Resource Manager in a memory image.

The discover() and read_identity() functions in nvforensics.vol.gpu read
the image through Volatility. Here, identify() decodes their results using
the selected profile's rm_tables.json and reports the source of each value.

Discovery starts from two globals whose runtime addresses the caller takes from the nvidia module's own symbol table in
the image (module.kallsyms), never from an ISF:

    g_pSys            system.c:73      -> OBJSYS.pGpuMgr -> OBJGPUMGR.gpuHandleIDList[0, numGpuHandles).pGpu: the list
                                          gpumgrGetGpu iterates (gpu_mgr.c:451); probedGpus[]: every GPU the OS layer
                                          registered (gpumgrRegisterGpuId, gpu_mgr.c:712), empty slots hold
                                          NV0000_CTRL_GPU_INVALID_ID (gpu_mgr.c:266)
    nv_linux_devices  nv.c:158         -> nv_linux_state_t list (->next) -> nv_state.priv -> nv_priv_t.pGpu
                                          (NV_GET_NV_PRIV_PGPU, nv-priv.h:355): the Linux glue layer's own list
A walk's Memory.pGpu / MEMORY_DESCRIPTOR.pGpu (nvforensics.vol.gpu.find_gpus) is the third route when the caller has
walked.

Per GPU (identify, from vol.gpu.read_identity's values), each attribute is a dict {value, agree, checked, sources, primary, ...}: `sources` maps every route
to what it gives (None: not readable), `value` is the first readable route in order, `agree` says whether every
readable route gives the same, `checked` how many were readable:

    chip       PMC_BOOT_42 (OBJGPU.chipId1, gpu.c:626) by nv_ref.h's fields -> RM's chip table
               (g_chips2halspec_nvoc.c); OBJGPU.halImpl -> HAL_IMPLEMENTATION (the ISF's enum; RM chose it from the same
               register: hal_mgr.c:141); OBJGPU.chipHal.__nvoc_HalVarIdx (set from the same register at objCreate,
               gpu_mgr.c:1262) -> RM's chip table
    pci        OBJGPU.busInfo.nvDomainBusDeviceFunc, probedGpus[k].gpuDomainBusDevice (k: the slot holding OBJGPU's
               gpuId), nv_state_t.pci_info (nv-pci.c:798-800): (domain, bus, device). The PCI function is recorded
               nowhere RM keeps it (nv_encode_pci_info drops it; nv-pci.c never sets pci_info.function), so devfn is
               device << 3 with function 0, said so in `function_assumed`
    gpu_id     OBJGPU.gpuId, nv_state_t.gpu_id (osinit.c:1383); iovaspace_id: busInfo.iovaspaceId, nv_state_t's
    pci_ids    OBJGPU.idInfo (PCI config dwords 0 and 11; on a GSP client GSP's answer: gpu.c:821) and nv_state_t's
               pci_info / subsystem_* (the kernel's pci_dev: nv-pci.c:792-795): two readers of config space
    product    rm_get_device_name over sChipsReleased (osapi.c:3352), the README's Compatible GPUs table, GSP's
               gpuNameString; reported, never decoded with
    fb_size    MemoryManager.Ram.fbAddrSpaceSizeMb (mem_mgr_gsp_client.c:119: the last FB region's limit, MiB-rounded),
               that region itself, Heap.total + heapStartOffset (mem_mgr.c:973-996: the heap is the address space
               less reserved memory, none with FB regions); fbTotalMemSizeMb and GSP's fb_length (memory present: at
               most the address space, mem_mgr_gsp_client.c:118, :122) are reported; OBJGPU.fbLength never (the BAR1
               aperture: osinit.c:712)
    gmmu       the page-table formats RM built (KernelGmmu.pFmtFamilies[v].pFmts[b], kern_gmmu.c:614-645) against the
               generated format of a chip, for each big page size (gmmu_check)

settle() picks the GPU (select) and turns its attributes and the user's overrides into the options a map is built with
(resolve): an image value whose routes agree is used; an override equal to it is noted; an override that differs, or
any value where the image's own routes disagree, is refused unless trusted (--trust-override), and then recorded as an
anomaly; a value the image does not give needs an override; a value only one route gives needs an override to confirm
it. The chip in use must then have the page-table format RM built (gmmu_check), and an image with more than one GPU is
refused by legacy unpartitioned callers unless trusted. Partition-aware plugins require a verified selected GPU and return its allocation/IOVA scope; trust cannot bypass inventory or selection. summary() renders a GPU for a map's producer block and
for linux.nvidia.info: addresses and ids as hex strings, sizes as integers, the PCI address as DDDD:BB:DD.F.
"""
from __future__ import annotations

from typing import Any

from ..anomalies import coded
from ..gmmu.fmt import Format
from .tables import RmTables

OPTIONS = ("tag", "chip", "fb_size", "bus", "devfn")
MIB = 1 << 20


class IdentityError(ValueError):
    """The options cannot be settled from the image and the overrides; `reasons` lists why, one per option."""

    def __init__(self, reasons: list[str], record: dict | None = None):
        self.reasons, self.record = reasons, record or {}
        super().__init__("GPU identity: " + "; ".join(reasons))


class DriverUnsupported(IdentityError):
    """The image runs NVIDIA's closed kernel module (DRIVER_NOT_SUPPORTED): the core reads the open modules only, so no
    option settles, overrides included."""
    code = "DRIVER_NOT_SUPPORTED"


class ProfileRefused(IdentityError):
    """The profile given for the run cannot read this image (PROFILE_MISMATCH, PROFILE_NOT_FOUND, PROFILE_AMBIGUOUS, a
    damaged profile; nvforensics.profile.select): no option settles."""
    code = "PROFILE_REFUSED"


def closed_driver(nvrm_id: str) -> str:
    """Why an image with NVIDIA's closed module is not read."""
    return (f"DRIVER_NOT_SUPPORTED: the image runs NVIDIA's closed kernel module ({' '.join(nvrm_id.split())}): not "
            "supported. This release supports NVIDIA open kernel modules only.")


# ---------------------------------------------------------------------------------------------- attributes
def attr(sources: dict[str, Any], order: list[str] | None = None, **extra) -> dict:
    """value: the first readable source in `order` (default: insertion order); agree: every readable source gives it
    (None when none is readable); checked: how many were readable; disagree: the routes that differ."""
    order = order or list(sources)
    seen = [(k, sources[k]) for k in order if sources.get(k) is not None]
    if not seen:
        return {"value": None, "agree": None, "checked": 0, "primary": None, "disagree": [], "sources": sources,
                **extra}
    primary, value = seen[0]
    differ = [k for k, v in seen if v != value]
    return {"value": value, "agree": not differ, "checked": len(seen), "primary": primary, "disagree": differ,
            "sources": sources, **extra}


# ---------------------------------------------------------------------------------------------- one GPU
def identify(raw: dict, tables: RmTables, disc: dict, walk_refs: dict | None = None) -> dict:
    """Every attribute of one GPU (see the module doc). raw: nvforensics.vol.gpu.read_identity()'s values for its
    OBJGPU; disc: vol.gpu.discover()'s result; walk_refs: vol.gpu.find_gpus' result when the caller walked."""
    g = raw["objgpu"]
    out: dict = {"objgpu": g, "found_by": list(disc.get("found_by", {}).get(g, []))}
    if walk_refs is not None:
        out = with_walk(out, walk_refs)
    ids = raw["ids"]
    out["raw"] = ids
    out["chip"] = raw["chip"] if "error" in raw["chip"] else _chip(raw["chip"], tables, ids)
    probed = next((p for p in disc.get("gpu_mgr", {}).get("probed", []) if p.get("gpuId") == ids.get("gpuId")),
                  None)
    linux = next((e for e in disc.get("nv_linux_devices", {}).get("entries", []) if e.get("pGpu") == g), None)
    out["probed_slot"] = None if probed is None else probed["index"]
    out["nv_linux_entry"] = None if linux is None else linux["index"]
    out.update(raw["pci"] if "error" in raw["pci"] else _pci(raw["pci"], tables, ids, probed, linux))
    out["product"] = raw["gsp"] if "error" in raw["gsp"] else _product(raw["gsp"], tables,
                                                                       out.get("pci_ids", {}).get("value"))
    out["fb_size"] = raw["fb"] if "error" in raw["fb"] else _fb_size(raw["fb"])
    out["heap"] = raw["fb"].get("pHeap")
    out["gmmu_formats"] = raw["gmmu_formats"]
    chip = out["chip"].get("value") if isinstance(out["chip"], dict) else None
    out["gmmu"] = gmmu_check(out["gmmu_formats"], chip, tables.tag)
    return out


def with_walk(gp: dict, walk_refs: dict) -> dict:
    """gp with the walk's references to its OBJGPU (nvforensics.vol.gpu.find_gpus: {objgpu: Counter(route)}) as the
    third discovery route."""
    refs = dict(walk_refs.get(gp["objgpu"]) or {})
    found = list(gp.get("found_by") or [])
    if refs:
        found.append("walk (Memory.pGpu / MEMORY_DESCRIPTOR.pGpu)")
    return {**gp, "found_by": found, "walk_refs": refs}


def inventory_gpus(identity: dict) -> list[int]:
    """Complete driver roots, independent of option overrides and descriptor-reference voting.

    Require a readable GPU manager and agreement with the Linux list whenever that route is available. A profile
    without Linux glue can use the manager alone. Counting readable identities alone cannot prove a single GPU.
    """
    def refuse(why):
        raise ValueError(f"GPU_INVENTORY_UNVERIFIED: {why}")

    if identity.get("error"):
        refuse(identity["error"])
    disc = identity.get("discovery") or {}
    mgr = disc.get("gpu_mgr") or {}
    if any(mgr.get(k) for k in ("error", "note", "handles_cut")) or not mgr.get("pGpuMgr"):
        refuse("GPU manager unavailable or incomplete")
    handles = mgr.get("handles")
    if not isinstance(handles, list) or mgr.get("numGpuHandles") != len(handles):
        refuse("GPU manager handle count is unreadable or incomplete")

    def pointers(rows, route):
        values = [row.get("pGpu") for row in rows]
        if any(not isinstance(g, int) or g <= 0 for g in values) or len(set(values)) != len(values):
            refuse(f"{route} has unreadable, NULL or duplicate GPU pointers")
        return values

    roots = pointers(handles, "GPU manager")
    linux = disc.get("nv_linux_devices") or {}
    if linux.get("available") is not False:
        if any(linux.get(k) for k in ("error", "note", "loop", "cut")) or "entries" not in linux:
            refuse("Linux GPU list unavailable or incomplete")
        if set(pointers(linux["entries"], "Linux GPU list")) != set(roots):
            refuse("GPU manager and Linux GPU list disagree")
    gpus = identity.get("gpus") or []
    if len(gpus) != len(roots) or {g["objgpu"] for g in gpus} != set(roots):
        refuse("GPU identity records do not match the complete driver lists")
    return roots


def facts_gpus(identity: dict) -> list[int]:
    """Complete driver inventory plus corroborated identities for bound-producing facts.

    Return one entry per GPU so callers can select a device explicitly.
    Inventory completeness alone does not establish the chip, PCI address or framebuffer bound.
    """
    roots = inventory_gpus(identity)
    def refuse(why):
        raise ValueError(f"GPU_INVENTORY_UNVERIFIED: {why}")

    for g in identity.get("gpus") or []:
        for name in ("chip", "pci", "fb_size", "gpu_id"):
            a = g.get(name) or {}
            if a.get("value") is None or a.get("agree") is not True:
                refuse(f"{g['objgpu']:#x} {name} is unreadable or conflicting")
            if name != "gpu_id" and (a.get("checked") or 0) < 2:
                refuse(f"{g['objgpu']:#x} {name} lacks corroboration")
    return roots


def _chip(c: dict, tables: RmTables, ids: dict) -> dict:
    b42 = ids.get("chipId1")
    dec = tables.decode_boot42(b42) if b42 is not None else None
    var = c["hal_var_idx"]
    return attr({"PMC_BOOT_42 (OBJGPU.chipId1) -> RM chip table":
                 tables.chip_by_arch_impl(dec["architecture"], dec["implementation"]) if dec else None,
                 "OBJGPU.halImpl -> HAL_IMPLEMENTATION": c["hal_impl_name"],
                 "OBJGPU.chipHal.__nvoc_HalVarIdx -> RM chip table":
                 tables.chip_by_hal_var_idx(var) if var is not None else None},
                pmc_boot_42=dec, hal_impl=ids.get("halImpl"), hal_var_idx=var)


def _pci(p: dict, tables: RmTables, ids: dict, probed: dict | None, linux: dict | None) -> dict:
    raw = p["busdevice"]
    bdf = (lambda d: (d["domain"], d["bus"], d["device"]))                              # noqa: E731
    li = (linux or {}).get("pci_info") or {}
    lin = None if li.get("bus") is None else (li["domain"], li["bus"], li["slot"])
    pci = attr({"OBJGPU.busInfo.nvDomainBusDeviceFunc": None if raw is None else bdf(tables.decode_busdevice(raw)),
                "OBJGPUMGR.probedGpus[gpuId].gpuDomainBusDevice":
                None if not probed or probed.get("gpuDomainBusDevice") is None
                else bdf(tables.decode_busdevice(probed["gpuDomainBusDevice"])),
                "nv_linux_devices -> nv_state_t.pci_info": lin},
               function_assumed=0, function_read=li.get("function"),
               function_note="no RM or glue structure records the PCI function (osinit.c nv_encode_pci_info, "
                             "nv-pci.c:798-800 set domain/bus/slot only); 0 is assumed")
    gid = attr({"OBJGPU.gpuId": ids.get("gpuId"), "nv_state_t.gpu_id": (linux or {}).get("gpu_id")})
    iova = attr({"OBJGPU.busInfo.iovaspaceId": p["iovaspace_id"],
                 "nv_state_t.iovaspace_id": (linux or {}).get("iovaspace_id")})
    idw, sdw = p["PCIDeviceID"], p["PCISubDeviceID"]
    rm_ids = tables.decode_pci_ids(idw, sdw) if idw is not None and sdw is not None else None
    lx = None
    if linux and li.get("device_id") is not None:
        lx = {"vendor": li.get("vendor_id"), "device": li.get("device_id"),
              "subsystem_vendor": linux.get("subsystem_vendor"), "subsystem": linux.get("subsystem_id")}
    pids = attr({"OBJGPU.idInfo (config dwords 0, 11)": rm_ids, "nv_state_t.pci_info / subsystem_* (pci_dev)": lx},
                revision=p["PCIRevisionID"])
    return {"pci": pci, "gpu_id": gid, "iovaspace_id": iova, "pci_ids": pids}


def _product(gsp: dict, tables: RmTables, ids: dict | None) -> dict:
    dev = sv = sd = None
    if ids:
        dev, sv, sd = ids.get("device"), ids.get("subsystem_vendor"), ids.get("subsystem")
    return attr({"rm_get_device_name (sChipsReleased)": tables.product_name(dev, sv, sd) if dev is not None else None,
                 "README Compatible GPUs": tables.readme_name(dev, sv, sd) if dev is not None else None,
                 "GSP gpuNameString": gsp["name"]},
                gsp_short_name=gsp["short_name"], readme_lists_device=tables.readme_lists(dev) if dev is not None
                else None, informational=True)


def _fb_size(f: dict) -> dict:
    src: dict[str, Any] = {"MemoryManager.Ram.fbAddrSpaceSizeMb": None, "FB region table end (MiB-rounded)": None,
                           "Heap.total + MemoryManager.heapStartOffset": None}
    info: dict[str, Any] = {}
    if f.get("mm"):
        mb = f["fbAddrSpaceSizeMb"]
        src["MemoryManager.Ram.fbAddrSpaceSizeMb"] = None if mb is None else mb * MIB
        last = f["last_region_limit"]
        if last is not None:
            src["FB region table end (MiB-rounded)"] = ((last + MIB - 1) // MIB) * MIB
        info["numFBRegions"] = f["numFBRegions"]
        start = f["heapStartOffset"]
        if f["pHeap"]:
            tot = f["Heap.total"]
            info["Heap.base"] = f["Heap.base"]
            info["Heap.total"] = tot
            src["Heap.total + MemoryManager.heapStartOffset"] = None if tot is None or start is None else tot + start
        tm = f["fbTotalMemSizeMb"]
        info["MemoryManager.Ram.fbTotalMemSizeMb (memory present)"] = None if tm is None else tm * MIB
    info["KernelGsp.gspStaticInfo.fb_length (memory present)"] = f["gsp_fb_length"]
    info["OBJGPU.fbLength (BAR1 aperture, never an FB size)"] = f["fbLength"]
    a = attr(src, informational=info)
    present = [v for k, v in info.items() if "memory present" in k and v is not None]
    a["memory_present_fits"] = None if a["value"] is None or not present else all(v <= a["value"] for v in present)
    return a


def fmt_levels(fmt: Format) -> list[list]:
    """A generated format's level tree in the image's terms, depth-first from the root (sub-level 0 first)."""
    out: list[list] = []

    def visit(i: int) -> None:
        lv = fmt.levels[i]
        out.append([lv.va_lo, lv.va_hi, lv.entry_size, int(bool(lv.page_table)), len(lv.sub_levels)])
        for s in lv.sub_levels:
            visit(s)

    visit(0)
    return out


def _format_match(observed: dict, version: int, want: list) -> bool | None:
    """Compare known fields; missing evidence cannot erase a readable contradiction."""
    current = observed.get("version")
    if current is not None and current != version:
        return False
    levels = observed.get("levels")
    if not levels:
        return None
    unknown = current is None or len(levels) != len(want)
    for i, level in enumerate(levels):
        if not isinstance(level, list):                  # repeated or truncated traversal
            return None
        if i >= len(want) or len(level) != len(want[i]):
            return False
        for actual, expected in zip(level, want[i]):
            if actual is None:
                unknown = True
            elif actual != expected:
                return False
    return None if unknown else True


def gmmu_check(formats: dict, chip: str | None, tag: str) -> dict:
    """Does RM's runtime format equal the generated format of `chip` for each big page size the map decodes with
    (64 KiB and 128 KiB: gmmu/spaces.py)? agree None when comparison is incomplete or no chip is given."""
    if not chip or not isinstance(formats, dict) or not formats.get("formats"):
        return {"chip": chip, "agree": None, "by_big_page": {}}
    by = {}
    for bps in (16, 17):
        try:
            gen = Format.for_chip(chip, bps, tag)
        except (ValueError, KeyError) as e:
            by[f"{1 << (bps - 10)}K"] = {"match": False, "error": str(e)}
            continue
        want = fmt_levels(gen)
        compared = [(f, _format_match(f, gen.version, want)) for f in formats["formats"]]
        hit = [f"{f['family']}.{f['fmt']}" for f, result in compared if result is True]
        match = True if hit else None if any(result is None for _, result in compared) else False
        by[f"{1 << (bps - 10)}K"] = {"match": match, "version": gen.version, "image_formats": hit}
    states = [v["match"] for v in by.values()]
    agree = False if False in states else None if None in states else True
    return {"chip": chip, "agree": agree, "by_big_page": by}


# ---------------------------------------------------------------------------------------------- options
def select(gpus: list[dict], bus: int | None = None, devfn: int | None = None, *,
           strict: bool = False) -> tuple[int | None, str]:
    """(index into gpus, why) of the GPU the options describe: the only one (with --bus/--devfn or not: resolve()
    then compares them with it); among several, the one at --bus/--devfn; else None.
    With strict=True an explicit selector must match even when only one GPU is present."""
    if not gpus:
        return None, "the image names no GPU (no GPU manager handle, no nv_linux_devices entry)"
    if len(gpus) == 1 and (not strict or bus is None and devfn is None):
        return 0, "the only GPU in the image"
    if bus is None and devfn is None:
        return None, f"{len(gpus)} GPUs in the image ({describe(gpus)}); choose one with --bus/--devfn"
    hits = [i for i, gp in enumerate(gpus) if _at(gp, bus, devfn)]
    if len(hits) == 1:
        return hits[0], f"the GPU at --bus/--devfn among {len(gpus)} ({describe(gpus)})"
    return None, (f"no GPU at --bus {bus} --devfn {devfn}" if not hits else "several GPUs at --bus/--devfn") + \
        f" (the image has {describe(gpus)})"


def _at(gp: dict, bus: int | None, devfn: int | None) -> bool:
    v = (gp.get("pci") or {}).get("value")
    if not v:
        return False
    return (bus is None or v[1] == bus) and (devfn is None or (v[2] << 3) == devfn)


def describe(gpus: list[dict]) -> str:
    parts = []
    for gp in gpus:
        v = (gp.get("pci") or {}).get("value")
        c = (gp.get("chip") or {}).get("value")
        parts.append(f"{'%04x:%02x:%02x' % tuple(v) if v else '?'} {c or '?'}")
    return ", ".join(parts)


def image_options(gp: dict | None, tag_attr: dict | None) -> dict[str, dict]:
    """Per option: {value, agree, checked, sources} from one GPU's identity (and the driver tag's attribute); bus and
    devfn both come from the PCI address (devfn = device << 3, function 0 assumed)."""
    out: dict[str, dict] = {}
    t = tag_attr or {}
    out["tag"] = {k: t.get(k) for k in ("value", "agree", "checked", "sources")}
    gp = gp or {}
    for opt, key in (("chip", "chip"), ("fb_size", "fb_size")):
        a = gp.get(key) or {}
        out[opt] = {k: a.get(k) for k in ("value", "agree", "checked", "sources")}
    p = gp.get("pci") or {}
    v = p.get("value")
    for opt, val in (("bus", None if not v else v[1]), ("devfn", None if not v else (v[2] << 3) | 0)):
        out[opt] = {"value": val, "agree": p.get("agree"), "checked": p.get("checked"), "sources": p.get("sources")}
    return out


def _fmt(opt: str, v) -> str:
    if v is None:
        return "none"
    if opt == "fb_size":
        return f"{v:#x}"
    if opt == "devfn":
        return f"{v:#x} ({v >> 3:02x}.{v & 7})"
    return str(v)


IMAGE_AT_OVERRIDE_TAG = "image, read at the trusted --tag's layout"   # a provenance source


def resolve(image: dict[str, dict], overrides: dict[str, Any], *, trust_override: bool = False,
            need=OPTIONS) -> dict:
    """{option: value} plus provenance from the image's values and the overrides (see the module doc). Raises
    IdentityError with one reason per needed option it cannot settle; an option not in `need` that cannot be settled
    is None, its reason kept in the provenance."""
    opts: dict[str, Any] = {}
    prov: dict[str, dict] = {}
    reasons: list[str] = []
    anomalies: list[str] = []
    for k in OPTIONS:
        before = len(reasons)
        img = image.get(k) or {}
        iv, agree, checked = img.get("value"), img.get("agree"), img.get("checked") or 0
        ov = overrides.get(k)
        rec = {"image": iv, "image_agree": agree, "image_checked": checked, "override": ov}
        if ov is not None:
            if iv is None:
                opts[k], rec["source"] = ov, "override"
                rec["note"] = "the image does not give it"
            elif ov == iv and agree:
                opts[k], rec["source"] = ov, "image"
                rec["note"] = "the override agrees"
            elif trust_override:
                opts[k], rec["source"] = ov, "override (trusted)"
                why = (f"--{k.replace('_', '-')} {_fmt(k, ov)} differs from the image ({_fmt(k, iv)})" if ov != iv
                       else f"the image's routes for {k} disagree ({_disagree(img)})")
                rec["anomaly"] = why
                anomalies.append(coded("ID_OVERRIDE_TRUSTED", why))
            else:
                reasons.append(f"--{k.replace('_', '-')} {_fmt(k, ov)} " + (
                    f"differs from the image ({_fmt(k, iv)}: {_routes(img)})" if ov != iv else
                    f"is one of the image's readings, but its routes disagree ({_disagree(img)})")
                    + "; --trust-override to use it anyway")
        else:
            if iv is None:
                reasons.append(f"{k}: the image does not give it; give --{k.replace('_', '-')}")
            elif not agree:
                reasons.append(f"{k}: the image's routes disagree ({_disagree(img)}); give --{k.replace('_', '-')} "
                               "and --trust-override")
            elif checked < 2:
                reasons.append(f"{k}: only one place in the image gives it ({_fmt(k, iv)}: {_routes(img)}); confirm "
                               f"with --{k.replace('_', '-')}")
            else:
                opts[k], rec["source"] = iv, "image"
        if len(reasons) > before and k not in need:
            rec["source"], rec["unsettled"] = "unsettled (not needed here)", reasons.pop()
        rec["value"] = opts.get(k)
        prov[k] = rec
    record = {"options_provenance": prov, "anomalies": anomalies}
    if reasons:
        raise IdentityError(reasons, record)
    return {"options": {k: opts.get(k) for k in OPTIONS}, **record}


def _routes(img: dict) -> str:
    return ", ".join(k for k, v in (img.get("sources") or {}).items() if v is not None) or "no route"


def _disagree(img: dict) -> str:
    return "; ".join(f"{k}: {v}" for k, v in (img.get("sources") or {}).items() if v is not None)


# ---------------------------------------------------------------------------------------------- the whole decision
def settle(ident: dict, overrides: dict[str, Any], *, trust_override: bool = False, need=OPTIONS, partitioned: bool = False) -> dict:
    """The options a map is built with. ident: {"tag": attr, "gpus": [identify()...], "error": str?, "profile_note":
    str? (a profile taken by its version alone, trusted: an anomaly here)} as the plugin layer reads it; overrides:
    option -> value or None; need: the options the caller uses (all of them for a map: then the page-table format
    check and the one-GPU rule refuse too; a view that uses fewer gets them as notes).
    Returns {"options", "provenance", "gpu", "selected", "gmmu", "anomalies", "notes", "summary"}; raises
    IdentityError listing every reason it refuses."""
    builds_map = set(need) >= set(OPTIONS)
    gpus = ident.get("gpus") or []
    explicit = overrides.get("bus") is not None or overrides.get("devfn") is not None
    idx, why = select(gpus, overrides.get("bus"), overrides.get("devfn"), strict=partitioned)
    if partitioned and (builds_map or explicit):
        try:
            roots = inventory_gpus(ident)
            if not roots:
                raise ValueError("GPU_INVENTORY_UNVERIFIED: the driver inventory is empty")
        except ValueError as error:
            raise IdentityError([str(error)]) from None
        if explicit and idx is None:
            raise IdentityError(["GPU_SELECTION_UNVERIFIED: " + why])
    gp = gpus[idx] if idx is not None else None
    notes = [n for n in (ident.get("error"), None if gp else why) if n]
    multi = len(gpus) > 1
    try:
        res = resolve(image_options(gp, ident.get("tag")), overrides, trust_override=trust_override, need=need)
    except IdentityError as e:
        raise IdentityError(notes + e.reasons, {**e.record, "gpu": idx, "selected": why,
                                                "summary": summary(gp)}) from None
    opts, anomalies = res["options"], list(res["anomalies"])
    img_tag = (ident.get("tag") or {}).get("value")
    if opts.get("tag") and img_tag and opts["tag"] != img_tag:
        # under a trusted --tag the GPU's own records were read with that tag's ISF and tables, not the
        # image's: say so where their values are taken "from the image"
        for k in ("chip", "fb_size", "bus", "devfn"):
            rec = res["options_provenance"][k]
            if rec.get("source") == "image":
                rec["source"] = IMAGE_AT_OVERRIDE_TAG
                rec["note"] = (f"read from the image with tag {opts['tag']}'s ISF and tables, not those of the image's "
                               f"{img_tag} (--tag, --trust-override)")
    if ident.get("profile_note"):                 # the named profile taken by its version alone
        anomalies.append(coded("ID_PROFILE_BY_VERSION_TRUSTED", ident["profile_note"]))
    reasons: list[str] = []
    scope = None
    if multi and partitioned:
        if gp is None and builds_map:
            raise IdentityError([why])
        if gp is not None:
            try:
                inventory = facts_gpus(ident)
            except ValueError as error:
                raise IdentityError([str(error)]) from None
            # The multi-GPU selector accepts bus and devfn only. It cannot
            # disambiguate devices that share these values across domains.
            if any(g["pci"]["value"][0] != 0 for g in gpus):
                raise IdentityError(["GPU_PCI_DOMAIN_UNSUPPORTED: --bus and --devfn select only PCI domain 0000 in multi-GPU analysis"])
            io = gp.get("iovaspace_id") or {}
            scope = {"objgpu": gp["objgpu"], "pci": summary(gp)["pci"]["value"],
                     "inventory": inventory, "heap": gp.get("heap"),
                     "iovaspace_id": io.get("value") if io.get("agree") is True else None}
            notes.append("allocations and IOVA mappings are partitioned for the selected GPU")
    elif multi:
        m = (f"{len(gpus)} GPUs in the image ({describe(gpus)}): the RM walk does not separate their allocations yet "
             "(MEMORY_DESCRIPTOR.pGpu)")
        if trust_override:
            anomalies.append(coded("ID_MULTI_GPU_TRUSTED", m + "; mapped as one (trusted)"))
        elif builds_map:
            reasons.append(m + "; --trust-override to map them as one anyway")
        else:
            notes.append(m)
    g = gmmu_check(gp.get("gmmu_formats") if gp else None, opts.get("chip"), opts.get("tag"))
    if g["agree"] is False:
        m = (f"the page-table formats RM built for this GPU are not the generated format of {opts['chip']} at "
             f"{opts['tag']} ({', '.join(k for k, v in g['by_big_page'].items() if not v['match'])} big pages)")
        if trust_override:
            anomalies.append(coded("ID_GMMU_FORMAT_TRUSTED", m + " (trusted)"))
        elif builds_map:
            reasons.append(m + "; --trust-override to decode with it anyway")
        else:
            notes.append(m)
    elif g["agree"] is None:
        note = "page-table formats not checked: " + ("no chip settled" if not opts.get("chip") else
                                                     "the image's KernelGmmu formats were not readable")
        notes.append(note)
        if builds_map:
            anomalies.append(coded("ID_GMMU_FORMAT_UNVERIFIED", note))
    out = {"options": opts, "provenance": res["options_provenance"], "gpu": idx, "selected": why, "gmmu": g,
           "anomalies": anomalies, "notes": notes, "summary": summary(gp), "scope": scope}
    if reasons:
        raise IdentityError(reasons, out)
    return out


# ---------------------------------------------------------------------------------------------- rendering
def _hx(v):
    return None if v is None else f"{v:#x}"


def _bdf(v, fn: int | None = None) -> str | None:
    if not v:
        return None
    s = f"{v[0]:04x}:{v[1]:02x}:{v[2]:02x}"
    return s if fn is None else f"{s}.{fn}"


def _ids(v: dict | None) -> dict | None:
    return None if v is None else {k: _hx(x) for k, x in v.items()}


def _render(a: dict | None, f, **keep) -> dict | None:
    if not isinstance(a, dict):
        return None
    if "error" in a and "sources" not in a:
        return {"error": a["error"]}
    out = {"value": f(a.get("value")), "agree": a.get("agree"), "checked": a.get("checked"),
           "sources": {k: f(v) for k, v in (a.get("sources") or {}).items()}}
    out.update({k: a.get(k) for k in keep if a.get(k) is not None})
    return out


def summary(gp: dict | None) -> dict | None:
    """One GPU's identity for a producer block or a report (see the module doc for the conventions)."""
    if not gp:
        return None
    pci = _render(gp.get("pci"), _bdf)
    if pci and gp["pci"].get("value"):
        pci["value"] = _bdf(gp["pci"]["value"], gp["pci"].get("function_assumed"))
        pci["function_assumed"] = gp["pci"].get("function_assumed")
    chip = _render(gp.get("chip"), lambda v: v)
    if chip and isinstance(gp.get("chip"), dict):
        chip["pmc_boot_42"] = {k: _hx(v) for k, v in (gp["chip"].get("pmc_boot_42") or {}).items()} or None
        chip["hal_impl"], chip["hal_var_idx"] = gp["chip"].get("hal_impl"), gp["chip"].get("hal_var_idx")
    fb = _render(gp.get("fb_size"), lambda v: v)
    if fb and isinstance(gp.get("fb_size"), dict):
        fb["informational"] = gp["fb_size"].get("informational")
        fb["memory_present_fits"] = gp["fb_size"].get("memory_present_fits")
    prod = _render(gp.get("product"), lambda v: v)
    if prod and isinstance(gp.get("product"), dict):
        prod["gsp_short_name"] = gp["product"].get("gsp_short_name")
        prod["readme_lists_device"] = gp["product"].get("readme_lists_device")
    pids = _render(gp.get("pci_ids"), _ids)
    if pids and isinstance(gp.get("pci_ids"), dict):
        pids["revision"] = _hx(gp["pci_ids"].get("revision"))
    return {"objgpu": _hx(gp.get("objgpu")), "found_by": gp.get("found_by"), "walk_refs": gp.get("walk_refs"),
            "chip": chip, "pci": pci, "pci_ids": pids, "product": prod, "fb_size": fb,
            "gpu_id": _render(gp.get("gpu_id"), _hx), "iovaspace_id": _render(gp.get("iovaspace_id"), _hx),
            "gmmu_formats": [{"family": f["family"], "fmt": f["fmt"], "version": f["version"],
                              "levels": len(f["levels"])} for f in (gp.get("gmmu_formats") or {}).get("formats", [])]}
