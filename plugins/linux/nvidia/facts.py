"""linux.nvidia.facts — what RM records about the GPU, read raw from RAM.

See docs/plugins/facts.md for example invocations and input requirements.

RAM only: no VRAM input. After the RM walk (the same walker as every other plugin), it reads through Volatility
(nvforensics.vol.gpu; layouts from the nvidia ISF as a Volatility symbol table):
  - OBJGPU (verified against RM's complete driver-root lists): halImpl, chipInfo (pmcBoot0/42), busInfo and its
    decode, gpuId and the other ids, the UUID, fbLength (the BAR1 aperture, osinit.c:712 — never the FB size);
  - its MemoryManager (Ram.fbTotalMemSizeMb, fbAddrSpaceSizeMb, fbUsableMemSize, the FB region table) and Heap
    (base, total, free, reserved), its KernelGmmu (big-page size, the page-table formats RM built: version and level
    tree) and the memsys static config;
  - its KernelGsp's WPR metadata (`gsp.wpr_meta`): the GspFwWprMeta page KernelGsp.pWprMeta maps, the
    GSP firmware's FB layout CPU-RM computed for this boot (the non-WPR heap, WPR2, FRTS, the VGA workspace, fbSize),
    named fields and the page whole, with `valid`: its magic and revision against the tag's generated tables
    (True; False naming what differs; None with `why` when the pointer or page does not read or the table predates
    them);
  - OsDescMemory and GpuUserSharedData descriptors, with
    PageCount, flags, pteArray[0..], IOMMU mappings, and where their first page is by every route the image offers;
    one ordinary SYSMEM descriptor as the control for those routes;
  - every SYSMEM descriptor's IOVAMAPPING list (lengths, IOVA-space ids, back pointers).
The VT-d map uses the image's PCI address (busInfo) with function 0. The record also carries
`identity`: the GPU identity as linux.nvidia.info reports it (nvforensics.rm.gpuid: RM's GPU lists from g_pSys and
nv_linux_devices, every attribute by every route) with the walk's Memory.pGpu / MEMORY_DESCRIPTOR.pGpu references as a
third reference route. Walk-only references are retained as unverified diagnostics, not counted as GPUs. Incomplete
or conflicting driver lists refuse facts; a real multi-GPU inventory stays multiple. Nothing here feeds the map.
Before reading OBJGPU, MemoryManager and Heap fields, the plugin checks the driver profile.
A layout error (LAYOUT_UNSUPPORTED or ISF_MISMATCH) prevents writing the facts document.
The kernel section records uname fields, the boot ID, boot time and the clock at capture.
The rows show Section, Field and Value. Use --json to write the complete nvidia_facts.json
record. Treat the result as sensitive because it identifies the system and boot.
"""
from __future__ import annotations

import json
import logging
from pathlib import Path
from typing import List
from urllib.parse import urlparse

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements

from nvforensics import anomalies, lists
from nvforensics.iommu.iovamap import IovaMap
from nvforensics.iommu.vtd import device_map
from nvforensics.mem import ReadView
from nvforensics.rm import gpu, gpuid
from nvforensics.rm.tables import RmTables
from nvforensics.rm.walk import NO_PTEARRAY
from nvforensics.vol import gpu as vol_gpu
from nvforensics.vol.reader import Reader as VolReader
from nvforensics.vol.symbols import bundled_isf, nvidia_table

from . import adapters
from .base import check_walk, gpu_identity, gpu_options, make_walker, require_layout, rm_requirements

vollog = logging.getLogger(__name__)


def _kernel_block(k: dict) -> dict:
    """The kernel identity as JSON: uname fields, boot id (sysctl_bootid, what /proc/sys/kernel/random/boot_id
    prints), boot time and the clock at capture as ISO strings, the monotonic seconds."""
    out = {}
    for key in ("sysname", "release", "version", "machine", "boot_id", "monotonic_s", "isf"):
        if key in k:
            out[key] = k[key]
    for key in ("boot_time", "captured_at"):
        v = k.get(key)
        out[key] = v.isoformat() if hasattr(v, "isoformat") else v
    return out


def _isf_name(config, tag: str) -> str:
    spec = config.get("nvidia_isf") or str(bundled_isf(tag))
    u = urlparse(spec)
    return Path(u.path if u.scheme else spec).name


def _rows(prefix: str, v):
    """Flatten the record into (section, field, value) rows; lists of dicts get [i] in the field name."""
    if isinstance(v, dict):
        for k, x in v.items():
            yield from _rows(f"{prefix}.{k}" if prefix else str(k), x)
    elif isinstance(v, list) and any(isinstance(x, (dict, list)) for x in v):
        for i, x in enumerate(v):
            yield from _rows(f"{prefix}[{i}]", x)
    else:
        yield prefix, v


class Facts(interfaces.plugins.PluginInterface):
    """Raw GPU identity, FB size sources, page-table formats and partly-read descriptors, as RM holds them in RAM."""

    _version = (1, 0, 0)
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return rm_requirements() + [
            requirements.BooleanRequirement(name="json", description="also write nvidia_facts.json", optional=True,
                                            default=None),
        ]

    def _record(self) -> dict:
        cfg = self.config
        kernel = self.context.modules[cfg["kernel"]]
        walker = make_walker(self.context, self.config_path, cfg)
        clients = walker.walk()
        check_walk(walker, clients)
        o = gpu_options(self.context, cfg, need=("tag",))
        tag = o["tag"]
        # Check layouts before reading GPU identity, framebuffer regions or allocator state.
        require_layout(cfg, tag, "identity", self.context)
        require_layout(cfg, tag, "pma", self.context)
        tables = RmTables(tag)                   # address spaces, descriptor flags, the WPR metadata's magic
        sysmem = tables.addr("SYSMEM")
        table = nvidia_table(self.context, self.config_path, tag, cfg.get("nvidia_isf"))
        pre = VolReader(self.context, table, kernel.layer_name)
        phys = ReadView(adapters.LayerAccess(self.context, adapters.physical_layer_name(self.context, kernel)))
        units = adapters.dmar_units(self.context, kernel)
        sm = adapters.iommu_scalable_mode(kernel)

        # the PCI address the image records, before anything is translated
        ident = gpu_identity(self.context, cfg)
        found = gpuid.facts_gpus(ident)
        bdf = None
        if len(found) == 1:
            bdf = gpu.decode_bdf(pre.get("OBJGPU", found[0], "busInfo.nvDomainBusDeviceFunc"))
        unread = [u for u in units if u.error]          # a DMAR unit that did not read is named, not counted
        vtd = {"options": {"bus": o["bus"], "devfn": o["devfn"]}, "units": len(units) - len(unread),
               "scalable_mode": sm}
        if unread:
            vtd["units_unreadable"] = [{"name": u.name, "error": u.error} for u in unread]
            for u in unread:
                vollog.warning(f"VT-d: {anomalies.text(anomalies.coded('VTD_UNIT_UNREADABLE', f'{u.name}: {u.error}'))}")
        translate = None
        if bdf is not None:
            bus, devfn = bdf["bus"], bdf["device"] << 3
            res = device_map(units, phys.mem, bus, devfn, scalable_mode=sm, segment=bdf["domain"])
            vtd.update({"from_image": {"domain": bdf["domain"], "bus": bus, "devfn": devfn, "function_assumed": 0},
                        "contexts": len(res.contexts), "runs": len(res.runs), "messages": lists.first(res.messages, 20),
                        "image_equals_options": (bus, devfn) == (o["bus"], o["devfn"])})
            if res.runs:
                translate = IovaMap.from_runs((io, pa, n) for _u, _d, io, pa, n in res.runs).translate
        rec = vol_gpu.facts(VolReader(self.context, table, kernel.layer_name), clients, no_ptearray=NO_PTEARRAY,
                            sysmem=sysmem,
                        contiguous_bit=tables.flag_bit.get("MEMDESC_FLAGS_PHYSICALLY_CONTIGUOUS"),
                        translate=translate, phys_view=phys, vtd=vtd, wpr_expect=tables.gsp_wpr_meta,
                        objgpus=found)
        refs = vol_gpu.walk_gpu_refs(pre, clients)
        rec = {"schema": "nvforensics-facts/2", "tag": tag, "isf": _isf_name(cfg, tag), "clients": len(clients),
               "kernel": _kernel_block(adapters.kernel_identity(self.context, kernel)),
               "objgpu_count": len(found), **rec,
               "gpu_inventory": {"source": "verified driver-root lists",
                                 "linux_list_available": ident["discovery"]["nv_linux_devices"].get("available", True),
                                 "linux_list_note": ident["discovery"]["nv_linux_devices"].get("note"),
                                 "unverified_walk_refs": {f"{g:#x}": dict(refs[g]) for g in sorted(refs)
                                                          if g not in found}},
               "identity": {"options": o["identity"],
                            "gpus": [gpuid.summary(gpuid.with_walk(gp, refs)) for gp in ident.get("gpus") or []],
                            "walk_objgpus_not_in_rm_lists": sorted(f"{g:#x}" for g in refs
                                                                   if g not in {gp["objgpu"] for gp in
                                                                                ident.get("gpus") or []})}}
        if len(found) != 1:
            vollog.warning(f"{len(found)} OBJGPU addresses in the verified driver inventory (expected 1)")
        if rec["gpu_inventory"]["unverified_walk_refs"]:
            vollog.warning("Walk-only GPU references are unverified; retained as diagnostics, not GPU inventory")
        return rec

    def _generator(self):
        rec = self._record()
        if self.config.get("json"):
            with self.open("nvidia_facts.json") as f:
                f.write((json.dumps(rec, indent=1, sort_keys=False) + "\n").encode())
        for path, v in _rows("", rec):
            section, _, field = path.partition(".")
            yield 0, (section, field, "None" if v is None else str(v))

    def run(self):
        return renderers.TreeGrid([("Section", str), ("Field", str), ("Value", str)], self._generator())
