"""Select RM field paths from the layout in the driver's symbol file.

Each route lists candidate member paths in priority order. The reader takes
the first one present in the ISF. The `routes` entries in contract/nvidia_core.yaml
describe the same alternatives. See compat/compat.md for layout differences.

    OBJGPU child pointers  children.named.<n> from 555.58.02 (the `children` union, g_gpu_nvoc.h:936-969 at 555);
                           a direct OBJGPU member <n> up to 550.163.01 (g_gpu_nvoc.h:1147-1153 at 550)
    ChipHal's index        __nvoc_base_RmHalspecOwner.chipHal up to 575.64.05; __nvoc_base_GpuHalspecOwner.chipHal
                           from 580.178.04 (g_gpu_halspec_nvoc.h:64-78, :134-148 at 580)
    the Heap's PMA         Heap.pmaObject (struct PMA, embedded) up to 575.64.05; Heap.pPmaObject (struct PMA *) from
                           580.178.04 (g_heap_nvoc.h:329 at 580; struct _PMA in phys_mem_allocator_private.h)
"""
from __future__ import annotations

from typing import Callable

CHIPHAL_VAR = ("__nvoc_base_RmHalspecOwner.chipHal.__nvoc_HalVarIdx",
               "__nvoc_base_GpuHalspecOwner.chipHal.__nvoc_HalVarIdx")
HEAP_PMA = ("pmaObject", "pPmaObject")                    # embedded, then a pointer


def objgpu_child(name: str) -> tuple[str, str]:
    return (f"children.named.{name}", name)


class NoRoute(KeyError):
    """None of an item's routes is in this layout."""


def first(has_member: Callable[[str, str], bool], type_name: str, routes: tuple[str, ...]) -> str:
    """The first route `has_member(type_name, path)` resolves; NoRoute names them all when none does."""
    for p in routes:
        if has_member(type_name, p):
            return p
    raise NoRoute(f"{type_name}: none of {', '.join(routes)} in this layout")
