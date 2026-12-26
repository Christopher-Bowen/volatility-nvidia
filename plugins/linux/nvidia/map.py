"""Build a GpuMemoryMap from a RAM image and its matching VRAM inputs.

See docs/plugins/map.md for example invocations and input requirements.
Keep the map and logs confidential. They contain evidence paths, symbol
references, process identifiers and memory addresses.

RAM through Volatility (kernel layer, symbol tables, tasks, process layers, page cache); VRAM through the acquisition
(a manifest, or files with their FB base; nvforensics.acq: unacquired ranges are never read as zeros); the NVIDIA
logic in nvforensics. The driver tag, chip, FB size and PCI address come from the image (base.gpu_options,
nvforensics.rm.gpuid); --tag/--chip/--fb-size/--bus/--devfn override them only where they agree, or with
--trust-override, and the producer block's `identity` records where each value came from. No map is written when
they cannot be settled. The plugin writes a validated nvidia_map.json.gz and logs the run.
Use --no-legacy to omit the additional per-component reports.
"""
from __future__ import annotations

import hashlib
import logging
import os
from pathlib import Path
from typing import List


from volatility3.framework import constants as vol_constants, interfaces, renderers
from volatility3.framework.configuration import requirements

from nvforensics import __version__, anomalies, gpumap, lists, profile, provenance
from nvforensics.acq import COPIED
from nvforensics.cli.common import REPO
from nvforensics.rm.tables import RmTables
from nvforensics.schema import validate
from nvforensics.vol.intel import paging_levels

from . import adapters
from .base import (gpu_options, make_walker, open_vram, process_inventory, ram_file, rm_requirements, url_path as _url_path,
                   vram_label, vram_requirements)

vollog = logging.getLogger(__name__)


def _sha256(path: str) -> str | None:
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for b in iter(lambda: f.read(1 << 20), b""):
                h.update(b)
        return h.hexdigest()
    except OSError:
        return None


def _provenance() -> dict:
    """commit, dirty and the diff hash of the repo the plugin runs from; None outside a git tree."""
    g = provenance.git_state(REPO)
    return {"commit": g["commit"], "dirty": g["dirty"], "diff_sha256": g["diff_sha256"]}


class Map(interfaces.plugins.PluginInterface):
    """GpuMemoryMap v1 of one capture (RAM + VRAM acquisition)."""

    _version = (1, 3, 0)
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return rm_requirements() + vram_requirements() + [
            requirements.ListRequirement(name="uva_pid", element_type=int, optional=True, default=None,
                                         description="translate each requested PID through its process page "
                                                     "tables for the three-way check, sharing the UVA page budget"),
            requirements.BooleanRequirement(name="uva_auto", description="also every live structurally associated process found "
                                            "in the image (most SYS pages first; after any --uva-pid)", optional=True,
                                            default=None),
            requirements.StringRequirement(name="capture_id", description="capture label recorded in the map",
                                           optional=True, default=None),
            requirements.BooleanRequirement(name="no_legacy", description="do not write the record-format part "
                                            "files (nvidia_walk.csv, nvidia_vaspaces.json, ...)", optional=True,
                                            default=None),
            requirements.BooleanRequirement(name="allow_empty", description="write a map even when the RM walk "
                                            "found no clients", optional=True, default=None),
        ]

    def _write(self, name: str, data: bytes) -> None:
        with self.open(name) as f:
            f.write(data)

    def _generator(self):
        ctx, cfg = self.context, self.config
        if cfg.get("base") is None:
            raise ValueError("--base (runtime address of g_clientListBehindGpusLock) is required, on the command "
                             "line or in the config")
        kernel = ctx.modules[cfg["kernel"]]
        klayer = ctx.layers[kernel.layer_name]
        phys_name = adapters.physical_layer_name(ctx, kernel)
        o = gpu_options(ctx, cfg)
        tag, fb_size, chip = o["tag"], o["fb_size"], o["chip"]
        log_lines: List[str] = []

        def log(msg: str) -> None:
            msg = lists.printable(msg)
            log_lines.append(msg)
            vollog.info(msg)

        def warn(msg: str) -> None:
            msg = lists.printable(msg)
            log_lines.append("WARNING " + msg)
            vollog.warning(msg)

        acq = open_vram(ctx, cfg)
        for a in acq.anomalies:
            warn(f"acquisition anomaly: {anomalies.text(a)}")
        fb = acq.open()
        ram_path = ram_file(ctx, phys_name)
        isf = cfg.get("nvidia_isf") or str(adapters.bundled_isf(tag))
        kisf = ctx.symbol_space[kernel.symbol_table_name].config.get("isf_url", "")
        capture = {
            "id": cfg.get("capture_id") or (f"{Path(ram_path).parent.name}/{Path(ram_path).name}" if ram_path
                                            else vram_label(cfg)),
            "ram": {"path": ram_path or phys_name, "size": os.stat(ram_path).st_size if ram_path else None},
            "vram": {"path": vram_label(cfg),
                     "regions": [[f"0x{e.fb_start:x}", f"0x{e.fb_end:x}"] for e in acq.extents if e.status == COPIED],
                     "acquisition": acq.summary()},         # statuses, unverified ranges, anomalies
            "driver": {"tag": tag, "nvrm_id": o["nvrm_id"]},
            "gpu": {"chip": chip, "fb_size": f"0x{fb_size:x}"},
            "kernel": {"dtb": f"0x{int(klayer.config['page_map_offset']):x}", "kaslr": f"0x{kernel.offset:x}",
                       "levels": paging_levels(klayer)},
        }
        log(f"capture {capture['id']}: RAM {capture['ram']['path']}, VRAM {capture['vram']['path']}")   # the inputs
        for note in o["identity"].get("notes", []):
            log("identity: " + note)
        for item in o["identity"].get("anomalies", []):
            log("identity anomaly: " + anomalies.text(anomalies.from_json([item])[0]))
        producer = {
            "tool": "linux.nvidia.map", "version": __version__, **_provenance(),
            "volatility3": vol_constants.PACKAGE_VERSION, "identity": o["identity"],
            "tables": profile.tables_record(tag),       # provenance for the tables used by this run
            "inputs": {"nvidia_isf": isf, "nvidia_isf_sha256": _sha256(_url_path(isf)), "kernel_isf": kisf,
                       "kernel_isf_sha256": _sha256(_url_path(kisf)) if kisf else None,
                       "vram_manifest_sha256": acq.source.get("manifest_sha256"),
                       "manifest_pci": acq.source.get("manifest_pci"),
                       "manifest_pci_verified": acq.source.get("manifest_pci_verified"),
                       "gpu_data_sha256": acq.source.get("gpu_data_sha256"), "gpu_pci": acq.source.get("gpu_pci"), "base": f"0x{cfg['base']:x}"},
            "options": {"uva_pids": list(cfg.get("uva_pid") or []), "uva_auto": bool(cfg.get("uva_auto")),
                        "bus": o["bus"], "devfn": o["devfn"],
                        "sweep_ram": bool(cfg.get("sweep_ram"))},
        }
        phys = adapters.LayerAccess(ctx, phys_name)
        units, _ = adapters.hardware_inputs(ctx, kernel, phys, bus=o["bus"], devfn=o["devfn"], options=o)
        doc, legacy = gpumap.build(
            walker=make_walker(ctx, self.config_path, cfg), units=units,
            phys=phys, fb=fb, capture=capture, producer=producer,
            tables=RmTables(tag, chip), uva_pids=list(cfg.get("uva_pid") or []),
            uva=lambda pid, maps, budget: adapters.uva_pages(ctx, kernel, pid, maps, budget=budget), chip=chip, fb_size=fb_size, tag=tag,
            uva_auto=bool(cfg.get("uva_auto")),
            bus=o["bus"], devfn=o["devfn"], gpu_scope=o.get("scope"), sweep_ram=bool(cfg.get("sweep_ram")), log=log,
            segment=adapters.gpu_segment(o), scalable_mode=adapters.iommu_scalable_mode(kernel), warn=warn,
            channel_inventory=lambda w, c, fb: process_inventory(ctx, cfg, tag, chip, w, c, fb))
        if not doc["clients"] and not cfg.get("allow_empty"):
            raise ValueError("the RM walk found no clients (see the warnings): no map written; --allow-empty to "
                             "write it anyway")
        errs = validate(doc)
        if errs:
            for e in lists.first(errs, 20):
                log(f"schema: {e}")
            raise ValueError(f"the map does not validate ({len(errs)} errors); not written")
        self._write("nvidia_map.json.gz", gpumap.dumps(doc))
        written = ["nvidia_map.json.gz"]
        if not cfg.get("no_legacy"):
            for name, text in legacy.items():
                self._write(f"nvidia_{name}", text.encode())
                written.append(f"nvidia_{name}")
        for line in doc["checks"]["three_way"]["report"]:
            log(line)                                   # a line each: log() escapes a newline inside one
        log(f"wrote {', '.join(written)} (Volatility suffixes a name that already exists in the output directory: "
            f"use an empty one): {len(doc['clients'])} clients, {len(doc['resources'])} resources, "
            f"{len(doc['va_spaces'])} VA spaces (missing {doc['checks']['missing_total']}), {len(doc['host'])} host "
            f"route(s); valid")                    # the run's seconds are in producer.seconds, not the rows
        self._write("nvidia_map.log", ("\n".join(log_lines) + "\n").encode())
        for line in log_lines:                          # one row a line: each is printable, one line
            yield 0, (line,)

    def run(self):
        return renderers.TreeGrid([("Log", str)], self._generator())
