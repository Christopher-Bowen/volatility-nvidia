"""linux.nvidia.vaspaces — every GPU VA space: its page directory, instance blocks, owner and what it maps.

See docs/plugins/vaspaces.md for example invocations and input requirements.

The plugin walks each page directory found through the instance blocks in VRAM.
It matches VID pages to framebuffer allocations and translates SYS pages through
the IOVA map. LikelyOwner identifies the client holding the most VID bytes in
the address space. It cannot establish who created that address space.
With --json, nvidia_vaspaces.json also lists unreadable tables, the reason
for each failure and the virtual ranges omitted from the walk.
"""
from __future__ import annotations

import json
import logging
from typing import List

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from .base import analyse, rm_requirements, vram_requirements

vollog = logging.getLogger(__name__)


def _hex(v) -> format_hints.Hex | renderers.NotAvailableValue:
    return format_hints.Hex(int(v, 16)) if v else renderers.NotAvailableValue()


class VaSpaces(interfaces.plugins.PluginInterface):
    """GPU VA spaces (one row each)."""

    _version = (1, 0, 0)
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return rm_requirements() + vram_requirements() + [
            requirements.BooleanRequirement(name="json", description="also write nvidia_vaspaces.json",
                                            optional=True, default=None)]

    def _generator(self):
        an, _acq, _k = analyse(self.context, self.config_path, self.config, vollog.info)
        if self.config.get("json"):
            with self.open("nvidia_vaspaces.json") as f:
                f.write(json.dumps(an.spaces.spaces, indent=1).encode())
        for s in an.spaces.spaces:
            yield 0, (format_hints.Hex(int(s["pdb"], 16)), s["pdb_aperture"], s["likely_owner"], len(s["inst_blocks"]),
                      renderers.NotAvailableValue() if s.get("big64k") is None else 64 if s["big64k"] else 128,
                      s["vid_pages"], float(s["vid_MiB"]), s["sys_pages"],
                      s["sys_pages_translated"], json.dumps(s["missing"], sort_keys=True),
                      _hex(s.get("va_lo")), _hex(s.get("va_hi")))
        for reason, n in sorted(an.spaces.rejected.items()):
            vollog.info(f"rejected instance-block candidates: {reason}: {n}")

    def run(self):
        return renderers.TreeGrid([("PDB", format_hints.Hex), ("Aperture", str), ("LikelyOwner", str),
                                   ("InstBlocks", int),
                                   ("BigPageKiB", int), ("VidPages", int), ("VidMiB", float), ("SysPages", int),
                                   ("SysTranslated", int), ("Missing", str), ("VaLow", format_hints.Hex),
                                   ("VaHigh", format_hints.Hex)], self._generator())
