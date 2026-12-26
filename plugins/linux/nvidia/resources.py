"""linux.nvidia.resources — every RM client and resource ref, with Memory objects' allocation and placement.

See docs/plugins/resources.md for example invocations and input requirements.

The walker uses each object's NVOC RTTI and the generated profile for the
captured driver. --base is the runtime address of g_clientListBehindGpusLock.
--ranges-max defaults to 8 unless set by configuration or the command line.

By default, display names come from the generated tables and placement comes
from the walk. Use --names v17 for legacy CSV compatibility. This mode uses
the v17 names and prints "-" for OsDescMemory and GpuUserSharedData placement.
"""
from __future__ import annotations

import logging
from typing import List

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from nvforensics.rm import render
from nvforensics.rm.legacy_v17 import V17Names
from nvforensics.rm.tables import RmTables

from .base import check_walk, gpu_options, make_walker, rm_requirements

vollog = logging.getLogger(__name__)

COLUMNS = [("Base", format_hints.Hex), ("Process", str), ("Thread", str), ("PID", int),
           ("hResource", format_hints.Hex), ("Parent", format_hints.Hex), ("classID", format_hints.Hex),
           ("Class Name", str), ("pResource", format_hints.Hex), ("AddrSpace", str), ("Size", int), ("Type", str),
           ("Bpp", int), ("Layout", str), ("Compr", str), ("Pitch", int), ("Attr", format_hints.Hex),
           ("Attr2", format_hints.Hex), ("Kind", str), ("PhysAddr", format_hints.Hex), ("Pages", int), ("Runs", int),
           ("PhysRanges", str), ("IovaRanges", str), ("Src", str), ("File", str)]


def _cell(value, typ):
    if typ is format_hints.Hex:
        return format_hints.Hex(int(value, 16) if isinstance(value, str) else int(value))
    if typ is int:
        return int(value)
    return str(value)


class Resources(interfaces.plugins.PluginInterface):
    """RM clients and resources (Memory objects: aperture, size, NVOS32 type/attrs, PTE kind, physical and IOMMU
    runs), from the driver's own structures in RAM."""

    _version = (1, 0, 0)
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return rm_requirements() + [
            requirements.IntRequirement(name="ranges_max", description="max physical runs listed per allocation "
                                        "(default 8; a config value is honoured)", optional=True, default=None),
            requirements.ChoiceRequirement(name="names", choices=["generated", "v17"], optional=True, default=None,
                                           description="use names from the generated driver tables (default) "
                                                       "or the v17 names and placement conventions for legacy CSVs"),
        ]

    def _generator(self):
        walker = make_walker(self.context, self.config_path, self.config)
        clients = walker.walk()
        check_walk(walker, clients)
        o = gpu_options(self.context, self.config, need=("tag", "chip"))
        if o.get("scope"):
            clients = walker.for_gpu(clients, o["scope"])
        names = V17Names() if self.config.get("names") == "v17" else render.GeneratedNames(RmTables(o["tag"],
                                                                                                  o["chip"]))
        tags = {r.base: r.mem.gpu for c in clients for r in c.rows}
        types = [t for _n, t in COLUMNS]
        v17 = self.config.get("names") == "v17"
        for row in render.rows(clients, names, int(self.config.get("ranges_max") or 8), v17=v17):
            values = tuple(_cell(v, t) for v, t in zip(row[1:], types))
            if not v17:
                tag = tags.get(int(row[1], 16)) or {}
                values += tuple(format_hints.Hex(tag[k]) if tag.get(k) else renderers.NotAvailableValue()
                                for k in ("objgpu", "reference_objgpu"))
            yield row[0], values

    def run(self):
        if self.config.get("names") == "v17":
            return renderers.TreeGrid(COLUMNS, self._generator())
        return renderers.TreeGrid(COLUMNS + [("MemDescGPU", format_hints.Hex),
                                             ("MemoryGPU", format_hints.Hex)], self._generator())
