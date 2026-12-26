"""Volatility 3 layers over nvforensics (thin adapters; the logic is in the library).

NvidiaFBLayer   the framebuffer as acquired (nvforensics.acq): copied ranges map onto the image files' layers; a read
                that touches a hole, a zero-filled range or an absent range raises UnacquiredAddressException
                (an InvalidAddressException) instead of returning zeros. pad=True zero-fills, as everywhere in
                Volatility, so callers that pad must not read the zeros as content.
NvidiaGMMULayer one GPU VA space (nvforensics.gmmu.vaspace): mapping() yields, per piece, the FB layer for VID
                pages and the RAM layer for SYS pages (each 4 KiB IOVA page translated through the IOMMU map);
                unmapped, untranslated, PEER and doubly-mapped addresses raise GpuUnmappedAddressException.

Both layers are read-only. Plugins create them explicitly from the VRAM inputs,
the RAM layer, the selected GPU's profile and the page directory under analysis.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable, List, Optional, Tuple

from volatility3.framework import exceptions, interfaces
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import linear, physical

from nvforensics.acq import READABLE, Acquisition, Extent
from nvforensics.gmmu.fmt import Format
from nvforensics.gmmu.vaspace import VID, GpuUnmapped, VaSpace
from nvforensics.iommu.iovamap import IovaMap

from .adapters import LayerAccess

Mapped = Tuple[int, int, int, int, str]


class UnacquiredAddressException(exceptions.InvalidAddressException):
    """The framebuffer address exists but the acquisition does not hold its bytes."""

    def __init__(self, layer_name: str, invalid_address: int, extent: Extent):
        self.extent = extent
        why = f"{extent.status} [{extent.fb_start:#x}, {extent.fb_end:#x})" + (f": {extent.reason}" if extent.reason
                                                                                 else "")
        super().__init__(layer_name, invalid_address, f"FB {invalid_address:#x} not acquired ({why})")


class GpuUnmappedAddressException(exceptions.InvalidAddressException):
    def __init__(self, layer_name: str, invalid_address: int, reason: str):
        self.reason = reason
        super().__init__(layer_name, invalid_address, f"GPU VA {invalid_address:#x}: {reason}")


class _ReadOnly:
    def write(self, offset: int, value: bytes) -> None:
        raise exceptions.LayerException(self.name, f"{self.name} is read-only (evidence)")


def _config_path(name: str) -> str:
    return interfaces.configuration.path_join("nvidia", name)


class NvidiaFBLayer(_ReadOnly, linear.LinearlyMappedLayer):
    # The inherited cache limits entry count. Large reads can therefore hold
    # an entire image in memory. Stream them and cache only small reads.
    CACHE_READ_MAX = 64 << 10

    def read(self, offset: int, length: int, pad: bool = False) -> bytes:
        if length <= self.CACHE_READ_MAX:
            return super().read(offset, length, pad)
        return linear.LinearlyMappedLayer.read.__wrapped__(self, offset, length, pad)

    def __init__(self, context: interfaces.context.ContextInterface, config_path: str, name: str,
                 metadata: Optional[dict] = None) -> None:
        super().__init__(context, config_path, name, metadata)
        self.acquisition = Acquisition.from_json(json.loads(self.config["acquisition"]))
        self._layer_of = json.loads(self.config["file_layers"])
        missing = {e.file for e in self.acquisition.extents if e.status in READABLE} - set(self._layer_of)
        if missing:
            raise exceptions.LayerException(name, f"no file layer for {sorted(missing)}")

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [requirements.StringRequirement(name="acquisition", description="nvforensics Acquisition (JSON)"),
                requirements.StringRequirement(name="file_layers", description="{image file: layer name} (JSON)")]

    @classmethod
    def create(cls, context: interfaces.context.ContextInterface, acquisition: Acquisition,
               name: Optional[str] = None) -> "NvidiaFBLayer":
        """Add a FileLayer per image file and the FB layer over them; returns the FB layer."""
        name = name or context.layers.free_layer_name("nvidia_fb")
        layers = {}
        for f in sorted({e.file for e in acquisition.extents if e.status in READABLE}):
            lname = context.layers.free_layer_name(f"{name}_file")
            cp = _config_path(lname)
            context.config[interfaces.configuration.path_join(cp, "location")] = Path(f).resolve().as_uri()
            context.add_layer(physical.FileLayer(context, cp, lname))
            layers[f] = lname
        cp = _config_path(name)
        context.config[interfaces.configuration.path_join(cp, "acquisition")] = json.dumps(acquisition.to_json())
        context.config[interfaces.configuration.path_join(cp, "file_layers")] = json.dumps(layers)
        layer = cls(context, cp, name)
        context.add_layer(layer)
        return layer

    @property
    def dependencies(self) -> List[str]:
        return sorted(set(self._layer_of.values()))

    @property
    def minimum_address(self) -> int:
        return 0

    @property
    def maximum_address(self) -> int:
        a = self.acquisition
        return (a.fb_size if a.fb_size is not None else a.extents[-1].fb_end) - 1

    def mapping(self, offset: int, length: int, ignore_errors: bool = False) -> Iterable[Mapped]:
        for e in self.acquisition.covering(offset, offset + max(length, 1)):
            if e.status not in READABLE:
                if not ignore_errors:
                    raise UnacquiredAddressException(self.name, e.fb_start, e)
                continue
            n = min(e.fb_end, offset + length) - e.fb_start
            yield e.fb_start, n, e.file_offset, n, self._layer_of[e.file]

    def is_valid(self, offset: int, length: int = 1) -> bool:
        return all(e.status in READABLE for e in self.acquisition.covering(offset, offset + max(length, 1)))


class NvidiaGMMULayer(_ReadOnly, linear.LinearlyMappedLayer):
    def __init__(self, context: interfaces.context.ContextInterface, config_path: str, name: str,
                 metadata: Optional[dict] = None) -> None:
        super().__init__(context, config_path, name, metadata)
        self._fb = self.config["fb_layer"]
        self._ram = self.config.get("ram_layer") or None
        fmt = Format.for_chip(self.config["chip"], self.config["big_page_shift"], self.config["tag"])
        runs = json.loads(self.config.get("iova_runs") or "null")
        iova = IovaMap.from_runs(runs).translate if runs is not None else None
        ram = LayerAccess(context, self._ram) if self._ram else None
        self.vaspace = VaSpace.walk(fmt, LayerAccess(context, self._fb), self.config["pdb"], ram, iova,
                                    self.config.get("pdb_aperture", VID), bool(self.config.get("identity_sys")))

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return [
            requirements.TranslationLayerRequirement(name="fb_layer", description="NvidiaFBLayer"),
            requirements.TranslationLayerRequirement(name="ram_layer", optional=True,
                                                     description="host physical memory (SYS aperture)"),
            requirements.IntRequirement(name="pdb", description="page directory base"),
            requirements.StringRequirement(name="pdb_aperture", default=VID, optional=True),
            requirements.StringRequirement(name="chip", description="GPU chip (selects the GMMU format)"),
            requirements.StringRequirement(name="tag", description="driver tag of the format tables (no default: "
                                           "the layer decodes with the tables of the build that wrote them)"),
            requirements.IntRequirement(name="big_page_shift", description="the VA space's big-page shift (16 or 17: its "
                                        "instance block's BIG_PAGE_SIZE; no default)"),
            requirements.StringRequirement(name="iova_runs", optional=True,
                                           description="IOVA map as JSON [[iova, phys, length], ...]"),
            requirements.BooleanRequirement(name="identity_sys", default=False, optional=True,
                                            description="SYS PTEs hold host physical addresses (no IOMMU)"),
        ]

    @classmethod
    def create(cls, context: interfaces.context.ContextInterface, fb_layer: str, ram_layer: Optional[str], pdb: int,
               chip: str, iova_runs: Optional[list] = None, name: Optional[str] = None, pdb_aperture: str = VID, *,
               tag: str, big_page_shift: int, identity_sys: bool = False) -> "NvidiaGMMULayer":
        name = name or context.layers.free_layer_name(f"nvidia_gpu_{pdb:x}")
        cp = _config_path(name)
        put = lambda k, v: context.config.__setitem__(interfaces.configuration.path_join(cp, k), v)  # noqa: E731
        put("fb_layer", fb_layer)
        if ram_layer:
            put("ram_layer", ram_layer)
        put("pdb", pdb)
        put("pdb_aperture", pdb_aperture)
        put("chip", chip)
        put("tag", tag)
        put("big_page_shift", big_page_shift)
        if iova_runs is not None:
            put("iova_runs", json.dumps([[int(a), int(b), int(n)] for a, b, n in iova_runs]))
        put("identity_sys", identity_sys)
        layer = cls(context, cp, name)
        context.add_layer(layer)
        return layer

    @property
    def dependencies(self) -> List[str]:
        return [x for x in (self._fb, self._ram) if x]

    @property
    def minimum_address(self) -> int:
        return 0

    @property
    def maximum_address(self) -> int:
        return (1 << (self.vaspace.va_bits or 49)) - 1

    def mapping(self, offset: int, length: int, ignore_errors: bool = False) -> Iterable[Mapped]:
        try:
            for p in self.vaspace.pieces(offset, max(length, 1), ignore_errors):
                lay = self._fb if p.target == VID else self._ram
                if lay is None:
                    if ignore_errors:
                        continue
                    raise GpuUnmapped(p.va, "SYS page and no RAM layer", p.mapping)
                n = min(p.va + p.length, offset + length) - p.va
                yield p.va, n, p.pa, n, lay
        except GpuUnmapped as e:
            raise GpuUnmappedAddressException(self.name, e.va, e.reason) from None

    def is_valid(self, offset: int, length: int = 1) -> bool:
        try:
            return all(self.context.layers[lay].is_valid(pa, max(n, 1))
                       for _o, n, pa, _m, lay in self.mapping(offset, length))
        except exceptions.InvalidAddressException:
            return False
