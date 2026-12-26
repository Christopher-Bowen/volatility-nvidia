"""linux.nvidia.fbmap — every framebuffer byte, accounted for: who owns it, what RM's allocator says about it,
what maps it, what GPU structures sit in it, whether it was acquired and whether it holds data.

See docs/plugins/fbmap.md for example invocations and input requirements.

Runs tile [0, fb_size). Each run has one class (nvforensics.fbmap): owned (a client FB allocation, labelled with
RM's owner of it), rm-structure (instance block or page-table page found by the GMMU walk), rm-allocated (RM's PMA has
the frame allocated but no client owns it), outside-pma (no PMA region covers it), free (PMA free), unattributed (PMA
state unknown). Free, outside-pma and unattributed runs are split where the acquired content changes between zero and
nonzero 4 KiB pages, so data left in free memory stands out. An FB view (nvforensics.gpumap.fb_views: an object whose
class describes FB without allocating it, PhysicalMemory; 580's CeUtils aliases the whole heap) owns nothing and
classifies no run; the JSON lists it under `views` when there is one.

The PMA (RM's physical allocator) is read from RAM: the Heap an FBMEM memory descriptor points at (verified by its
NVOC class), its embedded PMA, every region's descriptor and per-frame bitmaps (nvforensics.rm.pma); layouts from
the ISF, bit meanings from the generated driver profile. --summary prints bytes per class and content instead of
the runs; --json also writes nvidia_fbmap.json.gz (runs, totals, checks, PMA regions); --no-content skips reading
the VRAM image for zero/nonzero pages.
"""
from __future__ import annotations

import gzip
import json
import logging

import numpy as np
from typing import List

from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from nvforensics import anomalies, fbmap
from nvforensics.gmmu.fmt import Format, ramin_fields
from nvforensics.vol.pma import read_pma
from nvforensics.rm.tables import RmTables

from .base import analyse, gpu_options, require_layout, rm_requirements, vram_requirements

vollog = logging.getLogger(__name__)
MUST_BE_ZERO = ("owner_overlap_bytes", "owned_but_pma_free_bytes", "structure_in_pma_free_bytes")


def _copied_pages(acq, fb_size: int) -> np.ndarray:
    """One bool per 4 KiB page: wholly inside a copied range."""
    out = np.zeros(-(-fb_size // 4096), dtype=bool)
    for lo, hi in acq.copied():
        a, b = -(-lo // 4096), min(hi, fb_size) // 4096
        if a < b:
            out[a:b] = True
    return out


class FbMap(interfaces.plugins.PluginInterface):
    """Physical framebuffer map: owner, PMA state, structures, mappings, acquisition and content per run."""

    _version = (1, 0, 0)
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return rm_requirements() + vram_requirements() + [
            requirements.BooleanRequirement(name="summary", description="bytes per class and content instead of runs",
                                            optional=True, default=None),
            requirements.BooleanRequirement(name="json", description="also write nvidia_fbmap.json.gz",
                                            optional=True, default=None),
            requirements.BooleanRequirement(name="no_content", description="do not read VRAM for zero/nonzero pages",
                                            optional=True, default=None)]

    def _map(self) -> fbmap.FbMap:
        o = gpu_options(self.context, self.config)
        tag, chip, fb_size = o["tag"], o["chip"], o["fb_size"]
        require_layout(self.config, tag, "pma", self.context)           # before the walk: a PMA this tag lays out otherwise is refused
        an, acq, _kernel = analyse(self.context, self.config_path, self.config, vollog.info)
        w = an.walker
        pma = read_pma(w.r, w.nvoc, w.heaps, RmTables(tag))
        for a in pma.anomalies:
            vollog.warning(f"PMA: {anomalies.text(a)}")
        if pma.found:
            free = pma.free_frames() if pma.allocation_state_complete else "unknown"
            vollog.info(f"PMA: Heap {pma.heap:#x}, {len(pma.regions)} regions, {free} free frames "
                        f"(RM's count {pma.stats_free_frames})")
        nz = scanned = None
        if not self.config.get("no_content"):
            vollog.info("reading the acquired VRAM for zero/nonzero pages")
            nz, scanned = fbmap.scan_nonzero(acq.open(), acq, fb_size)
            unread = int(np.count_nonzero(~scanned[:min(len(scanned), -(-fb_size // 4096))]
                                          & _copied_pages(acq, fb_size)))
            if unread:
                vollog.warning(f"{unread} pages the acquisition calls copied could not be read from the image")
        alloc = ramin_fields(Format.for_chip(chip, 16, tag).version, tag)["ALLOC_SIZE"]
        m = fbmap.build(fb_size=fb_size, acq=acq, owners=an.owners.rng,
                        structures=fbmap.structures_from(an.spaces, alloc), mappings=fbmap.vid_mappings(an.spaces),
                        pma=pma, nonzero=nz, scanned=scanned, views=an.views)
        if o.get("scope"):
            m.gpu = {"pci": o["scope"]["pci"], "objgpu": hex(o["scope"]["objgpu"]),
                     "partition": dict(w.gpu_partition)}
        if not m.checks["coverage"]["complete"]:
            vollog.warning(f"fbmap does not cover the FB: {m.checks['coverage']}")
        for k in MUST_BE_ZERO:
            if m.checks[k]:
                vollog.warning(f"fbmap check {k}: {m.checks[k]:#x}")
        if self.config.get("json"):
            with self.open("nvidia_fbmap.json.gz") as f:
                f.write(gzip.compress(json.dumps(m.to_json(), indent=1).encode(), mtime=0))
        return m

    def _runs(self):
        for r in self._map().runs:
            yield 0, (format_hints.Hex(r.start), format_hints.Hex(r.end), r.size, r.cls, r.content,
                      renderers.NotAvailableValue() if r.nonzero is None else r.nonzero, r.acquisition, r.pma,
                      r.owner, r.owners, r.refs, r.structure, r.spaces)

    def _summary(self):
        m = self._map()
        for cls in fbmap.CLASSES:
            for content, n in sorted(m.totals.get(cls, {}).items()):
                yield 0, (cls, content, n, round(n / 2**20, 1), round(100 * n / m.fb_size, 3))
        yield 0, ("total", "", m.checks["coverage"]["bytes"], round(m.checks["coverage"]["bytes"] / 2**20, 1),
                  round(100 * m.checks["coverage"]["bytes"] / m.fb_size, 3))

    def run(self):
        if self.config.get("summary"):
            return renderers.TreeGrid([("Category", str), ("Content", str), ("Bytes", int), ("MiB", float),
                                       ("Percent", float)], self._summary())
        return renderers.TreeGrid([("Start", format_hints.Hex), ("End", format_hints.Hex), ("Size", int),
                                   ("Category", str), ("Content", str), ("NonzeroBytes", int), ("Acquisition", str),
                                   ("PMA", str), ("Owner", str), ("Owners", int), ("Refs", int), ("Structure", str),
                                   ("Spaces", str)], self._runs())
