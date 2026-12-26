"""linux.nvidia.translate — where a GPU virtual address or a framebuffer offset is, and whose it is.

See docs/plugins/translate.md for example invocations and input requirements.

Each --va is translated through the VA space's page tables (the NvidiaGMMULayer the plugins build: VID pages to
the framebuffer, SYS pages through the IOMMU map to host physical memory) and each --fb looked up directly. A row
gives the mapping that covers the address (page VA, size, aperture, PTE kind), the resolved address and the layer
it is in, the client allocation holding that framebuffer byte (RM walk; RM's owner of the allocation), RM's
allocator state for its frame (PMA), and whether the acquisition holds it. An address that does not translate gets
its reason in Status and nothing else, never a guess.
"""
from __future__ import annotations

import logging
from typing import List

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from nvforensics.vol.pma import read_pma
from nvforensics.rm.tables import RmTables

from .base import analyse, gpu_layers, gpu_options, require_layout, rm_requirements, vram_requirements

vollog = logging.getLogger(__name__)
NA = renderers.NotAvailableValue


def _hexlist(values) -> List[int]:
    return [int(v, 16) if isinstance(v, str) else int(v) for v in values or []]


class Translate(interfaces.plugins.PluginInterface):
    """GPU VA / FB offset -> physical location, owner, allocator state, acquisition status."""

    _version = (1, 0, 0)
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return rm_requirements() + vram_requirements() + [
            requirements.StringRequirement(name="pdb", description="VA space (its PDB, hex); needed for --va",
                                           optional=True, default=None),
            requirements.ListRequirement(name="va", element_type=str, optional=True, default=None,
                                         description="GPU virtual addresses (hex) to translate in --pdb"),
            requirements.ListRequirement(name="fb", element_type=str, optional=True, default=None,
                                         description="framebuffer offsets (hex) to look up"),
        ]

    def _fb_facts(self, an, acq, pma, fb_off: int):
        o = an.owners.owner_of(fb_off)
        owner = f"{o[2]}/{o[3]}/{o[4]}" if o else "UNATTRIBUTED"
        state = "unknown"
        if pma.found:
            # outside only when every region RM lists was read and none holds it
            state = pma.state_at(fb_off)
        e = acq.status_at(fb_off)
        return owner, state, e.status + (f" ({e.reason})" if e.reason and e.status != "copied" else "")

    def _generator(self):
        cfg = self.config
        vas, fbs = _hexlist(cfg.get("va")), _hexlist(cfg.get("fb"))
        if not vas and not fbs:
            raise ValueError("nothing to translate: give --va (with --pdb) and/or --fb")
        if vas and not cfg.get("pdb"):
            raise ValueError("--va needs --pdb (the VA space)")
        options = gpu_options(self.context, cfg)
        tag = options["tag"]
        gpu_pci = ((options["identity"].get("summary") or {}).get("pci") or {}).get("value")
        require_layout(cfg, tag, "pma", self.context)                    # before the walk, as fbmap
        an, acq, kernel = analyse(self.context, self.config_path, cfg, vollog.info)
        w = an.walker
        pma = read_pma(w.r, w.nvoc, w.heaps, RmTables(tag))
        for a in pma.anomalies:
            vollog.warning(f"PMA: {a}")
        rows = []
        if vas:
            pdb = int(cfg["pdb"], 16)
            fb_name, gpu_name = gpu_layers(self.context, kernel, cfg, an, acq, pdb)
            gpu = self.context.layers[gpu_name]
            for va in vas:
                m = gpu.vaspace.find(va)
                try:
                    (_o, _n, pa, _m, layer) = next(iter(gpu.mapping(va, 1)))
                except exceptions.InvalidAddressException as e:
                    rows.append(("VA", va, pdb, m, None, None, None, None, None, str(e).split(": ", 1)[-1]))
                    continue
                if layer == fb_name:
                    owner, state, acq_st = self._fb_facts(an, acq, pma, pa)
                    rows.append(("VA", va, pdb, m, "FB", pa, owner, state, acq_st, "ok"))
                else:
                    rows.append(("VA", va, pdb, m, "RAM", pa, None, None, "host memory", "ok"))
        for fb_off in fbs:
            owner, state, acq_st = self._fb_facts(an, acq, pma, fb_off)
            rows.append(("FB", fb_off, None, None, "FB", fb_off, owner, state, acq_st, "ok"))
        for kind, addr, pdb, m, where, pa, owner, state, acq_st, status in rows:
            yield 0, (kind, format_hints.Hex(addr), format_hints.Hex(pdb) if pdb is not None else NA(),
                      format_hints.Hex(m.va) if m else NA(), m.size if m else NA(), m.ap if m else NA(),
                      format_hints.Hex(m.kind) if m else NA(), where or NA(),
                      format_hints.Hex(pa) if pa is not None else NA(), owner or NA(), state or NA(),
                      acq_st or NA(), status, gpu_pci or NA())

    def run(self):
        return renderers.TreeGrid([("Kind", str), ("Address", format_hints.Hex), ("PDB", format_hints.Hex),
                                   ("MapVA", format_hints.Hex), ("MapSize", int), ("Aperture", str),
                                   ("PTEKind", format_hints.Hex), ("Target", str), ("Physical", format_hints.Hex),
                                   ("Owner", str), ("PMA", str), ("Acquisition", str), ("Status", str), ("GPU", str)],
                                  self._generator())
