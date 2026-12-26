"""Byte columns sum resource references, including duplicates/suballocations/views, not unique physical capacity.

linux.nvidia.clients — one row per RM client: who it is, what it holds, and whose allocations it references.

See docs/plugins/clients.md for example invocations and input requirements.

PID is RmClient.ProcID (the tgid); Process is that thread group's leader comm from Volatility's task list ("(exited)"
when the process is gone); Thread is RmClient.name, the comm of the thread that created the client. Bytes are summed
per aperture over the client's Memory objects. AliasOf names the clients that own (RM's Memory.isMemDescOwner) FB
allocations this client holds by dup — UVM's references to a CUDA process's allocations, surfaces shared between
display clients — with how many of its FBMEM references are such aliases (nvforensics.allocation.aliases).
"""
from __future__ import annotations

import collections
from typing import List

from volatility3.framework import interfaces, renderers
from volatility3.framework.renderers import format_hints

from nvforensics.allocation import aliases
from nvforensics.rm.render import GeneratedNames
from nvforensics.rm.tables import RmTables

from .base import check_walk, gpu_options, make_walker, rm_requirements


class Clients(interfaces.plugins.PluginInterface):
    """RM clients: handle, process, creating thread, refs, bytes per aperture, dup'd references to others' memory."""

    _version = (1, 0, 0)
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return rm_requirements()

    def _generator(self):
        walker = make_walker(self.context, self.config_path, self.config)
        clients = walker.walk()
        check_walk(walker, clients)
        o = gpu_options(self.context, self.config, need=("tag",))
        if o.get("scope"):
            clients = walker.for_gpu(clients, o["scope"])
        tables = RmTables(o["tag"])
        names = GeneratedNames(tables)                                # address-space names only
        mir = aliases(clients, tables)
        for i, c in enumerate(clients):
            by = collections.Counter()
            for r in c.rows:
                if isinstance(r.mem.aspace, int) and r.mem.attributable:
                    by[names.aspace(r.mem.aspace)] += r.mem.size
            other = sum(v for k, v in by.items() if k not in ("FBMEM", "SYSMEM", "VIRTUAL"))
            alias_of = ", ".join(f"{k}:{n}" for k, n in sorted(mir[i].items(), key=lambda kv: (-kv[1], kv[0])))
            yield 0, (format_hints.Hex(c.h_client), c.pid, c.proc, c.thread, len(c.rows), by.get("FBMEM", 0),
                      by.get("SYSMEM", 0), by.get("VIRTUAL", 0), other, alias_of,
                      format_hints.Hex(c.rm))

    def run(self):
        return renderers.TreeGrid([("Client", format_hints.Hex), ("PID", int), ("Process", str), ("Thread", str),
                                   ("Refs", int), ("FBMEM", int), ("SYSMEM", int), ("VIRTUAL", int),
                                   ("OtherBytes", int), ("AliasOf", str), ("RmClient", format_hints.Hex)],
                                  self._generator())
