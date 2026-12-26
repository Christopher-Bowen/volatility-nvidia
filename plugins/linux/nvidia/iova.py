"""linux.nvidia.iova — the GPU's Intel VT-d map: IOVA -> physical runs, from RAM.

See docs/plugins/iova.md for example invocations and input requirements.

To select a PCI device, supply both --bus and --devfn. Otherwise the plugin
requires a uniquely identified GPU and corroborated PCI address in the image.

The Intel decoder uses the kernel's DMAR units and supports legacy translation.
It reports unit and context details as warnings. If no supported context is
available, it refuses unless --allow-missing is given.
The output columns remain IOMMU, DID, IOVA, Phys and Length.
"""
from __future__ import annotations

import logging
from typing import List

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from nvforensics import anomalies
from nvforensics.iommu.vtd import check_device, device_map
from nvforensics.rm import gpuid

from . import adapters
from .base import gpu_identity, host_requirements, image_checks, profile_requirements

vollog = logging.getLogger(__name__)


class Iova(interfaces.plugins.PluginInterface):
    """IOVA -> physical runs of one PCI device's hardware-IOMMU context (default: the GPU, at the address the image records)."""

    _version = (1, 0, 0)
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return host_requirements() + profile_requirements() + [
            requirements.IntRequirement(name="bus", description="PCI bus of the device (default: the GPU's, from the "
                                        "image)", optional=True, default=None),
            requirements.IntRequirement(name="devfn", description="PCI devfn ((dev<<3)|fn; default: the GPU's, from "
                                        "the image)", optional=True, default=None),
            requirements.IntRequirement(name="segment", description="PCI segment (default: inferred GPU segment, or 0 with explicit bus/devfn)", optional=True, default=None),
            requirements.BooleanRequirement(name="allow_missing", description="exit 0 with no rows when the device "
                                            "has no context entry", optional=True, default=None),
        ]

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        image_checks(self.context, self.config)                         # a damaged image says so
        phys = adapters.LayerAccess(self.context, adapters.physical_layer_name(self.context, kernel))
        bus, devfn = self._device()
        segment = self._segment()
        units, _ = adapters.hardware_inputs(self.context, kernel, phys, bus=bus, devfn=devfn, segment=segment)
        res = device_map(units, phys, bus, devfn, segment=segment,
                         scalable_mode=adapters.iommu_scalable_mode(kernel))
        label = "VT-d"
        for m in res.messages:
            vollog.warning(m)
        for a in res.anomalies():                                        # VTD_UNIT_UNREADABLE, by name
            vollog.warning(f"{label}: {anomalies.text(a)}")
        if not res.contexts and not self.config.get("allow_missing"):
            raise ValueError(f"no {label} context for {bus:02x}:{devfn >> 3:02x}.{devfn & 7} in this "
                             "image (see the warnings); --allow-missing to get an empty table instead")
        if res.conflicting_pages:
            raise ValueError("VTD_MAPPING_CONFLICT: cannot export conflicting IOVA translations as a device map")
        for name, did, iova, pa, n in res.runs:
            yield 0, (name, did, format_hints.Hex(iova), format_hints.Hex(pa), n)

    def _segment(self):
        segment = self.config.get("segment")
        if segment is None:
            return self._inferred_segment
        if self.config.get("bus") is None and segment != self._inferred_segment:
            raise ValueError("--segment contradicts the inferred GPU; give --bus and --devfn for another device")
        return segment

    def _device(self) -> tuple[int, int]:
        """--bus/--devfn as given (both), or the GPU's address as the image records it."""
        self._inferred_segment = 0
        bus, devfn = self.config.get("bus"), self.config.get("devfn")
        if bus is not None and devfn is not None:
            return check_device(int(bus), int(devfn))
        if bus is not None or devfn is not None:
            raise ValueError("give both --bus and --devfn (any PCI device), or neither (the GPU, from the image)")
        ident = gpu_identity(self.context, self.config)
        gpus = ident.get("gpus") or []
        idx, why = gpuid.select(gpus)
        p = (gpus[idx].get("pci") or {}) if idx is not None else {}
        if not p.get("value") or not p.get("agree") or (p.get("checked") or 0) < 2:
            detail = ident.get("error") or why if idx is None else "; ".join(
                f"{k}: {v}" for k, v in (p.get("sources") or {}).items())
            raise ValueError(f"the GPU's PCI address is not settled by the image ({detail}); give --bus and --devfn")
        _dom, bus, dev = p["value"]
        self._inferred_segment = _dom
        vollog.info(f"device: the GPU at {_dom:04x}:{bus:02x}:{dev:02x}.0 ({why}; function 0 assumed: no structure "
                    "records it)")
        return bus, dev << 3

    def run(self):
        return renderers.TreeGrid([("IOMMU", str), ("DID", int), ("IOVA", format_hints.Hex),
                                   ("Phys", format_hints.Hex), ("Length", int)], self._generator())
