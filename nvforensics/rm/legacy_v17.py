"""Names, numeric codes and CSV parsing for the v17 compatibility format.

The Resources plugin uses these mappings for --names v17. Standard
decoding uses the selected driver profile.
"""
from __future__ import annotations

import csv
import io
import re

from .walk import ClientRec, MemInfo, RefRow

# Class identifiers and display names used by v17 CSV files.
classID_to_className = {
    "0x37a701": "RmClientResource", "0x88441b": "ContextDma", "0xb13ac4": "TimerApi", "0xa4ecfc": "Event",
    "0xdfbd08": "FmSessionApi", "0x376305": "GpuManagementApi", "0x7a98": "SystemMemory",
    "0x40d457": "RegisterMemory", "0xed948f": "VideoMemory", "0xeffa5c": "ExtendedGpuMemory",
    "0xc7e30b": "SyncGpuBoost", "0x7032c6": "VirtualMemoryRange", "0xb3dacd": "OsDescMemory",
    "0x41f4f2": "DispCommon", "0xaac69e": "ConsoleMemory", "0xdea092": "SoftwareMethodTest", "0xe0ac20": "Device",
    "0x298f78": "MemoryList", "0x7ead09": "KernelGraphicsContext", "0xa3ff1c": "RgLineCallback",
    "0x9a2a71": "MemoryHwResources", "0x5fccf2": "PhysicalMemory", "0x529def": "SyncpointMemory",
    "0xeabc69": "SemaphoreSurface", "0x5e7a1b": "DebugBufferApi", "0x5e7d1f": "GpuUserSharedData",
    "0xe7ac53": "MemoryExport", "0xb4748b": "ImexSessionApi", "0xe61ee1": "FlaMemory", "0x127499": "MemoryFabric",
    "0xf96871": "MemoryFabricImportV2", "0x189bad": "MemoryFabricImportedRef", "0x130210": "MemoryMulticastFabric",
    "0xb8e4a2": "MemoryMapper", "0xecce10": "LockStressObject", "0x4b01b3": "Subdevice", "0xb7a47c": "BinaryApi",
    "0x1c0579": "BinaryApiPrivileged", "0xaa3066": "DiagApi", "0x214628": "GSyncApi", "0xceb8f6": "I2cApi",
    "0x3982b7": "P2PApi", "0x34d08b": "ThirdPartyP2P", "0x8ea933": "DeferredApiObject", "0x2aea5c": "VirtualMemory",
    "0x4adc81": "KernelSMDebuggerSession", "0x4bc43b": "PerfBuffer", "0x22ce42": "MpsApi",
    "0x4c1997": "VblankCallback", "0x97648": "KernelGraphicsObject", "0x1f9af1": "KernelCtxShareApi",
    "0x5d8d70": "KernelChannel", "0x99ad6d": "DispSwObject", "0x335775": "TimedSemaSwObject", "0x397ee3": "ZbcApi",
    "0x65b4c7": "Profiler", "0x63502b": "EventBuffer", "0x6c0832": "NoDeviceMemory", "0x4bc329": "GenericEngineApi",
    "0xf59a20": "Hdacodec", "0xcd048b": "VaSpaceApi", "0x2b5b80": "KernelChannelGroupApi", "0x7774f5": "VgpuApi",
    "0x4d560a": "VgpuConfigApi", "0xb12d7d": "KernelHostVgpuDeviceApi", "0x3434af": "NvencSession",
    "0xcbde75": "NvfbcSession", "0x2d0ee9": "KernelCeContext", "0xe99229": "ProfilerCtx", "0x54d077": "ProfilerDev",
    "0x88c92a": "MsencContext", "0x70d2be": "NvdecContext", "0xc35503": "UvmSwObject", "0x6f57ec": "UserModeApi",
    "0x1f0074": "AccessCounterBuffer", "0x7e1829": "MmuFaultBuffer", "0xba7439": "DispSfUser",
    "0x6aa5e2": "DispSwObj", "0x36aa0b": "NvDispApi", "0x99db3e": "DispCapabilities",
    "0xa3f03a": "UvmChannelRetainer", "0x10dec3": "DispChannelPio", "0xfe3d2e": "DispChannelDma",
    "0x91fde7": "GPUInstanceSubscription", "0xd1f238": "ComputeInstanceSubscription",
    "0x36a941": "MIGConfigSession", "0x29e15c": "MIGMonitorSession", "0xebb6da": "VidmemAccessBitBuffer",
    "0xea5cb0": "ConfidentialComputeApi", "0x4c3439": "Sec2Context", "0x3abed3": "KernelCcuApi",
    "0x8c1ce": "NvjpgContext", "0xf63d99": "OfaContext", "0x0": "?",
}
_NVOS32_TYPE = {0: "IMAGE", 1: "DEPTH", 2: "TEXTURE", 3: "VIDEO", 4: "FONT", 5: "CURSOR", 6: "DMA", 7: "INSTANCE",
                8: "PRIMARY", 9: "ZCULL", 11: "SHADER_PROGRAM", 13: "NOTIFIER", 14: "RESERVED", 15: "PMA"}
_ATTR_DEPTH_BPP = {1: 8, 2: 16, 3: 24, 4: 32, 5: 64, 6: 128}
_ATTR_FORMAT = {0: "PITCH", 1: "SWIZZLED", 2: "BLOCK_LINEAR"}
_ATTR_COMPR = {0: "NONE", 1: "REQUIRED", 2: "ANY"}
_PTE_KIND_TURING = {0x00: "PITCH", 0x01: "Z16", 0x02: "S8", 0x03: "S8Z24", 0x04: "ZF32_X24S8", 0x05: "Z24S8",
                    0x06: "GENERIC", 0x08: "GENERIC_COMPR", 0x09: "GENERIC_COMPR_NOPLC", 0x0a: "S8_COMPR_NOPLC",
                    0x0b: "Z16_COMPR_NOPLC", 0x0c: "S8Z24_COMPR_NOPLC", 0x0d: "ZF32_X24S8_COMPR_NOPLC",
                    0x0e: "Z24S8_COMPR_NOPLC", 0xca: "SMSKED_MESSAGE", 0xcb: "SMHOST_MESSAGE", 0xff: "INVALID",
                    0x100: "DEFAULT"}
_ADDR_SPACE_FALLBACK = {0: "UNKNOWN", 1: "SYSMEM", 2: "FBMEM", 3: "REGMEM", 4: "VIRTUAL",
                        5: "FABRIC", 6: "FABRIC_V2", 7: "EGM", 8: "FABRIC_MC"}
V17_MAX_PTES = 1 << 18      # The v17 renderer uses "?" above this limit.
# -----------------------------------------------------------------------------------------------------------------


class V17Names:
    """Decode numeric fields using the v17 naming conventions."""

    def aspace(self, v: int) -> str:
        return _ADDR_SPACE_FALLBACK.get(v, f"{v:#x}")      # the ISF has no NV_ADDRESS_SPACE enum (a typedef NvU32)

    def type(self, v: int) -> str:
        return _NVOS32_TYPE.get(v, f"{v:#x}")

    def bpp(self, attr: int) -> int:
        return _ATTR_DEPTH_BPP.get(attr & 0x7, 0)

    def layout(self, attr: int) -> str:
        return _ATTR_FORMAT.get((attr >> 16) & 0x3, "?")

    def compr(self, attr: int) -> str:
        return _ATTR_COMPR.get((attr >> 12) & 0x3, "?")

    def kind(self, v: int) -> str:
        return _PTE_KIND_TURING.get(v, f"{v:#x}")

    def class_name(self, row: RefRow) -> str:
        return classID_to_className.get(hex(row.class_id), "Unknown")



_INV_ASPACE = {v: k for k, v in _ADDR_SPACE_FALLBACK.items()}
_INV_TYPE = {v: k for k, v in _NVOS32_TYPE.items()}
_INV_KIND = {v: k for k, v in _PTE_KIND_TURING.items()}
_RUN = re.compile(r"0x([0-9a-f]+)-0x([0-9a-f]+)")


def _named(v: str, inv: dict) -> int:
    return inv[v] if v in inv else int(v, 16)


def _runs(s: str) -> list:
    if "more" in s:
        raise ValueError("ranges truncated (re-run the plugin with a larger --ranges-max)")
    return [(int(a, 16), int(b, 16)) for a, b in _RUN.findall(s)]


def parse_csv(text: str) -> list[ClientRec]:
    """v17's CSV (-r csv, a large --ranges-max) back into the walk's raw records: names mapped back through v17's own
    tables. Fields v17 did not print (class names from RTTI) are taken from its class table."""
    clients: list[ClientRec] = []
    for r in csv.DictReader(io.StringIO(text), escapechar="\\"):     # Volatility's renderer escapes "\\" as "\\\\"
        if not r.get("TreeDepth"):
            continue
        h = lambda k: int(r[k], 16)        # noqa: E731
        if r["TreeDepth"] == "0":
            clients.append(ClientRec(rm=h("Base"), rs=h("pResource"), proc=r["Process"], thread=r["Thread"],
                                     pid=int(r["PID"]), h_client=h("hResource")))
            continue
        a = r["AddrSpace"]
        m = MemInfo()
        if a:
            m.aspace = a if a in ("NULL", "?") else _named(a, _INV_ASPACE)
            m.size = int(r["Size"])
            m.type = _named(r["Type"], _INV_TYPE) if r["Type"] else None
            m.attr_dec = h("Attr") if r["Layout"] else None
            m.pitch, m.attr, m.attr2 = int(r["Pitch"]), h("Attr"), h("Attr2")
            m.kind = _named(r["Kind"], _INV_KIND) if r["Kind"] else None
            ranges = r["PhysRanges"]
            if isinstance(m.aspace, int):
                m.pte = ranges if ranges in ("-", "?") else "ok"
            if m.pte == "ok":
                m.runs, m.pages = _runs(ranges), int(r["Pages"])
                if m.aspace == _INV_ASPACE["SYSMEM"]:           # v17's own aperture numbers (its table above)
                    m.iova = _runs(r["IovaRanges"])
        cid = h("classID")
        clients[-1].rows.append(RefRow(base=h("Base"), h_resource=h("hResource"), parent=h("Parent"), class_id=cid,
                                       p_resource=h("pResource"), mem=m,
                                       class_name="" if r["Class Name"] == "Unknown" else r["Class Name"],
                                       src=r["Src"]))
    return clients
