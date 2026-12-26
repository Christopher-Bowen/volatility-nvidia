"""Canonical kernel pointers, retaining complete LA48 and LA57 addresses.

Volatility masks addresses to the layer's virtual width; raw pointer fields
already hold the sign extension. Never truncate those stored pointers.
"""
from __future__ import annotations

MASK48 = (1 << 48) - 1


def canon(va: int, virtual_bits: int | None = None) -> int:
    """Restore a masked address at the selected width, retaining full stored pointers.

    With no width, preserve the legacy LA48/LA57 symbol-address heuristic. Readers
    with a selected layer must supply its width: bit 47 can be a user bit in LA57.
    """
    va &= 0xFFFFFFFFFFFFFFFF
    if virtual_bits is not None:
        if virtual_bits not in (48, 57):
            raise ValueError(f"unsupported x86-64 virtual width: {virtual_bits}")
        if va >> virtual_bits == 0 and va & (1 << (virtual_bits - 1)):
            va |= ((1 << 64) - 1) ^ ((1 << virtual_bits) - 1)
    elif va >> 57 == 0 and (va >> 56) & 1:
        va |= 0x7F << 57
    elif va >> 48 == 0 and (va >> 47) & 1:
        va |= 0xFFFF << 48
    return va


def is_kernel(v: int, virtual_bits: int = 48) -> bool:
    """A complete, canonical kernel-half pointer at the active x86-64 width.

    Do not mask or sign-extend an untrusted pointer to make it pass this gate.
    The default retains the pure LA48 callers' contract.
    """
    if virtual_bits not in (48, 57):
        raise ValueError(f"unsupported x86-64 virtual width: {virtual_bits}")
    return (1 << 64) - (1 << (virtual_bits - 1)) <= v < (1 << 64)
