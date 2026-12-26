"""linux.nvidia.dump — read a range of a GPU VA space, or of the framebuffer, out of the images into a file.

See docs/plugins/dump.md for example invocations and input requirements.
Write extracted bytes to an access-controlled directory outside the source tree.

The plugin reads through the same GPU and host layers as the other plugins.
By default it refuses an unmapped address, untranslated SYS page or unacquired
framebuffer byte. With --pad it fills gaps with zeros and reports the padded
ranges. It reports a SHA-256 digest of the file, including any padding.
"""
from __future__ import annotations

import hashlib
import logging
from typing import List

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.layers import linear
from volatility3.framework.renderers import format_hints

from .base import analyse, gpu_layers, rm_requirements, vram_requirements

vollog = logging.getLogger(__name__)
CHUNK = 64 << 20


class Dump(interfaces.plugins.PluginInterface):
    """Dump a GPU VA range (through its page tables) or an FB range to a file."""

    _version = (1, 0, 0)
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return rm_requirements() + vram_requirements() + [
            requirements.StringRequirement(name="pdb", description="VA space (its PDB, hex); needed for --va",
                                           optional=True, default=None),
            requirements.StringRequirement(name="va", description="GPU virtual address (hex) to start at",
                                           optional=True, default=None),
            requirements.StringRequirement(name="fb", description="framebuffer offset (hex) to start at",
                                           optional=True, default=None),
            requirements.StringRequirement(name="size", description="bytes to read (hex or decimal)",
                                           optional=False),
            requirements.BooleanRequirement(name="pad", description="zero-fill what cannot be read instead of "
                                            "refusing; every padded piece is listed", optional=True, default=None),
        ]

    def _generator(self):
        cfg = self.config
        size = int(cfg["size"], 0)
        if size <= 0:
            raise ValueError("--size must be positive")
        if bool(cfg.get("va")) == bool(cfg.get("fb")):
            raise ValueError("give exactly one of --va (with --pdb) or --fb")
        an, acq, kernel = analyse(self.context, self.config_path, cfg, vollog.info)
        if cfg.get("va"):
            if not cfg.get("pdb"):
                raise ValueError("--va needs --pdb (the VA space)")
            pdb, start = int(cfg["pdb"], 16), int(cfg["va"], 16)
            _fb_name, layer = gpu_layers(self.context, kernel, cfg, an, acq, pdb)
            name = f"nvidia_dump_{pdb:x}_va{start:x}_{size:x}.bin"
        else:
            from .layers import NvidiaFBLayer
            start = int(cfg["fb"], 16)
            layer = NvidiaFBLayer.create(self.context, acq).name
            name = f"nvidia_dump_fb{start:x}_{size:x}.bin"
        pad = bool(cfg.get("pad"))
        lay = self.context.layers[layer]
        # the pieces first, down to the bytes the target layer holds (a VID page whose frame was not acquired, a RAM
        # page outside the image): refuse, or list the gaps, before anything is written
        pieces, gaps, pos = [], [], start
        by_target = {}

        def gap(end):
            if end < pos or end > start + size:
                raise ValueError("overlapping or out-of-range dump mapping")
            if end > pos:
                if not pad:
                    raise exceptions.InvalidAddressException(layer, pos, f"missing bytes at {pos:#x}")
                gaps.append((pos, end - pos))
                pieces.append((None, 0, end - pos))

        try:
            for off, n, pa, _m, target in lay.mapping(start, size, ignore_errors=pad):
                for a, b in self._held(target, pa, n, pad):
                    gap(off + a - pa)
                    pos = off + b - pa
                    pieces.append((target, a, b - a))
                    by_target[target] = by_target.get(target, 0) + b - a
            gap(start + size)
        except exceptions.InvalidAddressException as e:
            raise ValueError(f"cannot dump [{start:#x}, {start + size:#x}): {e}; --pad to zero-fill") from None

        # Use exactly the coverage reported above. Raw layers can reject even
        # padded reads crossing EOF, and implicit padding hides which bytes
        # actually came from the image.
        h = hashlib.sha256()
        written = 0
        with self.open(name) as f:
            # Volatility commits on close even on error. Reserve the final
            # name only after the last complete read and write.
            if hasattr(f, "preferred_filename"):
                f.preferred_filename = name + ".partial"
            for target, addr, count in pieces:
                for offset in range(0, count, CHUNK):
                    n = min(CHUNK, count - offset)
                    data = bytes(n) if target is None else self.context.layers[target].read(addr + offset, n, pad=False)
                    if len(data) != n or f.write(data) != n:
                        raise IOError("incomplete dump read or write")
                    h.update(data)
                    written += n
            if hasattr(f, "preferred_filename"):
                f.preferred_filename = name
        yield 0, ("file", getattr(f, "preferred_filename", name), format_hints.Hex(start), written, h.hexdigest())
        for target, n in sorted(by_target.items()):
            if n:
                yield 0, ("from", target, format_hints.Hex(start), n, "")
        for off, n in gaps:
            yield 0, ("padded", "zeros (not mapped or not acquired)", format_hints.Hex(off), n, "")

    def _held(self, target: str, pa: int, n: int, pad: bool) -> list[tuple[int, int]]:
        """[a, b) runs of [pa, pa + n) the target layer can read; raises (with the layer's reason) unless pad."""
        tl = self.context.layers[target]
        if isinstance(tl, interfaces.layers.TranslationLayerInterface):
            out = []
            for off, size, source, length, child in tl.mapping(pa, n, ignore_errors=pad):
                if not size:
                    continue
                # A LiME segment may declare more RAM than its backing file
                # contains. Intersect every linear mapping with its backing.
                held = self._held(child, source, length, pad)
                if isinstance(tl, linear.LinearlyMappedLayer):
                    out.extend((off + a - source, off + b - source) for a, b in held)
                elif sum(b - a for a, b in held) == length:
                    # Encoded blocks must be available in full for decoding.
                    out.append((off, off + size))
            return out
        lo = max(pa, tl.minimum_address) if pad else pa
        hi = min(pa + n, tl.maximum_address + 1) if pad else pa + n
        if lo < hi and tl.is_valid(lo, hi - lo):
            return [(lo, hi)]
        if not pad:
            raise exceptions.InvalidAddressException(target, pa, f"{target} does not hold [{pa:#x}, {pa + n:#x})")
        return []

    def run(self):
        return renderers.TreeGrid([("Item", str), ("Detail", str), ("Address", format_hints.Hex), ("Bytes", int),
                                   ("SHA256", str)], self._generator())
