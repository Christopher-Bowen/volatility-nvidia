"""Stream bulk reads without retaining Volatility's 512-entry byte cache."""
from volatility3.framework import interfaces
from volatility3.framework.layers import linear


def read(layer, offset: int, length: int, pad: bool = False) -> bytes:
    """Bypass only the two known base read caches, preserving custom overrides.

    Mapping, decoding, padding and errors still use the original implementation.
    This avoids caching whole scan chunks on LiME and other standard translation
    layers; it does not alter the layer or clear unrelated small-read caches.
    """
    reader = layer.read
    implementation = getattr(reader, "__func__", None)
    if implementation in (linear.LinearlyMappedLayer.read,
                          interfaces.layers.TranslationLayerInterface.read):
        return implementation.__wrapped__(layer, offset, length, pad)
    return reader(offset, length, pad)
