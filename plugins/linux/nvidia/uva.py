"""linux.nvidia.uva — a GPU VA space's SYS pages through the owning process (CUDA unified addressing).

See docs/plugins/uva.md for example invocations and input requirements.

A pinned host buffer has the same virtual address on the GPU and in the process, so each 4 KiB page of a SYS mapping
is translated through the process's layer (Volatility), else through the page cache of the file-backed VMA holding
it (a MAP_SHARED /dev/zero buffer is shmem), else the reason neither applies.
Layer is the physical layer's name for the page-table route.
"""
from __future__ import annotations

import json
import logging
from typing import List

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from nvforensics import anomalies
from nvforensics.host import uva as host_uva
from nvforensics.host.uva import select_maps

from . import adapters
from .base import host_requirements, image_checks, select_space

vollog = logging.getLogger(__name__)


class Uva(interfaces.plugins.PluginInterface):
    """GPU VA -> host physical through the owning process, per 4 KiB page."""

    _version = (1, 0, 0)
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return host_requirements() + [
            requirements.IntRequirement(name="pid", description="owning process", optional=False),
            requirements.StringRequirement(name="vaspaces", description="VA-space JSON (e.g. the "
                                           "map plugin's nvidia_vaspaces.json)", optional=False),
            requirements.StringRequirement(name="pdb", description="VA space to process (its pdb field, hex)",
                                           optional=False),
            requirements.BooleanRequirement(name="all_sys", description="every SYS mapping, not only those without "
                                            "an IOMMU translation", optional=True, default=None),
        ]

    def _generator(self):
        kernel = self.context.modules[self.config["kernel"]]
        image_checks(self.context, self.config)                         # a damaged image says so
        with open(self.config["vaspaces"]) as f:
            spaces = json.load(f)
        pdb = int(self.config["pdb"], 16)
        sp = select_space(spaces, pdb)
        pages, _n, notes = adapters.uva_pages(self.context, kernel, self.config["pid"],
                                              select_maps(sp, bool(self.config.get("all_sys"))),
                                              budget=host_uva.UVA_PAGE_BUDGET)
        for a in notes:                                 # UVA_PAGE_BUDGET, UVA_VMA_LIST_CUT
            vollog.warning(anomalies.text(anomalies.coded(anomalies.code_of(a), f"pid {self.config['pid']}: {a}")))
        phys_name = adapters.physical_layer_name(self.context, kernel)
        for p in pages:
            yield 0, (format_hints.Hex(p.gpu_va), format_hints.Hex(p.iova),
                      format_hints.Hex(p.phys) if p.phys is not None else renderers.NotAvailableValue(),
                      phys_name if p.route == "pt" else p.route, p.iova_map_phys)

    def run(self):
        return renderers.TreeGrid([("GpuVA", format_hints.Hex), ("IOVA", format_hints.Hex),
                                   ("Phys", format_hints.Hex), ("Layer", str), ("IovaMapPhys", str)],
                                  self._generator())
