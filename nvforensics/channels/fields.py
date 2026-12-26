"""Shared extraction of a published bit range from a little-endian record."""


def extract(data: bytes, definition) -> int:
    hi, lo = definition
    if not 0 <= lo <= hi:
        raise ValueError("invalid hardware field")
    if hi >= len(data) * 8:
        raise ValueError("short hardware record")
    value = int.from_bytes(data[lo // 8:hi // 8 + 1], "little") >> (lo % 8)
    return value & ((1 << (hi - lo + 1)) - 1)
