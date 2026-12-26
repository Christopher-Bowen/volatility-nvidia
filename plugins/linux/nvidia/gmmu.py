"""linux.nvidia.gmmu — every GPU mapping: VA -> aperture and address, page size, kind, flags, and who owns it.

See docs/plugins/gmmu.md for example invocations and input requirements.

One row per PTE of each VA space (or of --pdb). PA is what the PTE holds: an FB offset (VID), an IOVA (SYS behind an
IOMMU) or a peer address (PEER). Phys is the host physical address of a SYS page's first 4 KiB, through the IOVA map
("-" when the IOVA does not translate). Owner is the FB allocation holding the whole VID mapping
(Process/PID/hResource), or MIXED when ownership changes.
"""
from __future__ import annotations

import logging
from typing import List

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from .base import analyse, rm_requirements, space_report, vram_requirements

vollog = logging.getLogger(__name__)


def _owner_label(owners, pa: int, size: int) -> str:
    """One PTE may span allocations and gaps; only a uniform range has one owner."""
    identities = {(o[2], o[3], o[4], o[6] if len(o) > 6 else None) if o else None
                  for _a, _b, o in owners.intersections(pa, size)}
    if len(identities) != 1:
        return "MIXED"
    owner = next(iter(identities))
    return f"{owner[0]}/{owner[1]}/{owner[2]}" if owner else "UNATTRIBUTED"


class Gmmu(interfaces.plugins.PluginInterface):
    """GPU page-table mappings, one row per PTE."""

    _version = (1, 0, 0)
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return rm_requirements() + vram_requirements() + [
            requirements.StringRequirement(name="pdb", description="select one VA space by a unique PDB (hex)",
                                           optional=True, default=None)]

    def _generator(self):
        an, _acq, _k = analyse(self.context, self.config_path, self.config, vollog.info)
        want = int(self.config["pdb"], 16) if self.config.get("pdb") else None
        spaces = an.spaces.spaces if want is None else [space_report(an, want)]
        for s in spaces:
            pdb = int(s["pdb"], 16)
            for m in s["maps"]:
                pa = int(m["pa"], 16)
                owner = ""
                if m["ap"] == "VID":
                    owner = _owner_label(an.owners, pa, m["size"])
                yield 0, (format_hints.Hex(pdb), format_hints.Hex(int(m["va"], 16)), m["size"], m["ap"],
                          format_hints.Hex(pa), format_hints.Hex(int(m["kind"], 16)),
                          format_hints.Hex(int(m["phys"], 16)) if "phys" in m else renderers.NotAvailableValue(),
                          owner, " ".join(f"{k}={m[j]}" for k, j in (("vol", "vol"), ("ro", "ro"),
                                                                     ("comptag", "comptag")) if m[j] is not None),
                          s["pdb_aperture"])

    def run(self):
        return renderers.TreeGrid([("PDB", format_hints.Hex), ("VA", format_hints.Hex), ("Size", int),
                                   ("Aperture", str), ("PA", format_hints.Hex), ("Kind", format_hints.Hex),
                                   ("Phys", format_hints.Hex), ("Owner", str), ("Flags", str),
                                   ("PDBAperture", str)], self._generator())
