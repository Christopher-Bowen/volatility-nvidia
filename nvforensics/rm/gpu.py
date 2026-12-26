"""Decode PCI addresses and format GPU records read by nvforensics.vol.gpu.

The following source references describe the 570.133.07 driver layout.

    nvDomainBusDeviceFunc   g_gpu_nvoc.h NVGPU_BUSDEVICE_DOMAIN 63:32, _BUS 15:8, _DEVICE 7:0; osinit.c
                            nv_encode_pci_info() stores pci_info->slot in the DEVICE field, so the PCI function is not
                            recorded (the GPU's display/3D controller is function 0 by PCI convention)
    OBJGPU.fbLength         osinit.c:712 fbLength = nv->fb->size; nv-pci.c:827 nv->fb = &nv->bars[NV_GPU_BAR_INDEX_FB]:
                            the BAR1 aperture, NOT the framebuffer size (reported so that it is never used as one)
    MMU_FMT_LEVEL tree      mmu_fmt.h: subLevels points at numSubLevels consecutive levels

The reader preserves pointer values as stored and uses the selected layer's
address width (LA48 or LA57) for dereferencing. An unreadable value is None
and its path is listed in `unreadable`.
"""

from __future__ import annotations

MASK48 = (1 << 48) - 1


def decode_bdf(raw: int | None) -> dict | None:
    """GPUBUSINFO.nvDomainBusDeviceFunc per g_gpu_nvoc.h NVGPU_BUSDEVICE_* (domain 63:32, bus 15:8, device 7:0)."""
    if raw is None:
        return None
    return {"domain": (raw >> 32) & 0xFFFFFFFF, "bus": (raw >> 8) & 0xFF, "device": raw & 0xFF,
            "function": None, "source": "g_gpu_nvoc.h NVGPU_BUSDEVICE_*; function not encoded (osinit.c "
                                        "nv_encode_pci_info)"}


def hexify(v):
    """A record with addresses and large values as hex strings (negative values as decimal), for the facts output."""
    if isinstance(v, dict):
        return {k: hexify(x) for k, x in v.items()}
    if isinstance(v, list):
        return [hexify(x) for x in v]
    if isinstance(v, int) and not isinstance(v, bool) and (v > 0xFFFF or v < 0):
        return f"{v:#x}" if v >= 0 else str(v)
    return v
