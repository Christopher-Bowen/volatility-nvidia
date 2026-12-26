"""Explicit Linux LA57 layer for saved Volatility configurations.

Use only when the image's VMCOREINFO reports pgtable_l5_enabled=1. The DTB
is still swapper_pg_dir; adding a PML5 level preserves all 57 virtual bits.
This does not change Volatility's automatic choice for four-level images.
"""
from volatility3.framework import exceptions
from volatility3.framework.layers import intel

from ..addr import canon, is_kernel


class LinuxIntel57(intel.LinuxIntel32e):
    _maxvirtaddr = 57
    _structure = [("page map layer 5", 9, False), *intel.Intel32e._structure]


def virtual_bits(layer) -> int | None:
    """Supported x86-64 width from layer capabilities, including Linux wrappers."""
    if not isinstance(layer, intel.Intel32e) or layer.bits_per_register != 64:
        return None
    bits = layer.maximum_address.bit_length()
    levels = len(layer.structure)
    return bits if (bits, levels) in ((48, 4), (57, 5)) else None


def paging_levels(layer) -> int | None:
    return {48: 4, 57: 5}.get(virtual_bits(layer))


def _vmcoreinfo(probe, kernel, symbol_mask: int) -> int:
    """Read one bounded, corroborated kernel-owned VMCOREINFO record.

    Linux kernel/vmcore_info.c allocates vmcoreinfo_data as one zeroed page;
    vmcoreinfo_size is the used byte count. arch/x86/kernel/vmcore_info_64.c
    exports NUMBER(pgtable_l5_enabled) and KERNELOFFSET; the common code exports
    SYMBOL(swapper_pg_dir).
    Sizes/addresses come from the kernel ISF, not NVIDIA layouts or capture notes.
    """
    bits = virtual_bits(probe)

    if symbol_mask not in (0, (1 << 48) - 1, (1 << 57) - 1):
        raise ValueError("unsupported kernel symbol mask")
    values = {}
    for name in ("vmcoreinfo_data", "vmcoreinfo_size"):
        size = kernel.get_symbol(name).type.size
        # These are a kernel pointer and size_t, respectively, on x86-64.
        if size != probe.bits_per_register // 8:
            raise ValueError("VMCOREINFO global has an unexpected scalar width")
        va = kernel.get_absolute_symbol_address(name)
        # Symbol offsets may still have the misconfigured layer's mask. Restore
        # their declared representation; validate stored pointers at probe width.
        if symbol_mask:
            va = canon(va, symbol_mask.bit_length())
        if not is_kernel(va, bits):
            raise ValueError("VMCOREINFO global is not a kernel address")
        values[name] = int.from_bytes(probe.read(va, size, pad=False), "little")

    ptr, size = values["vmcoreinfo_data"], values["vmcoreinfo_size"]
    if not is_kernel(ptr, bits) or not 0 < size <= probe.page_size:
        raise ValueError("VMCOREINFO pointer or size is invalid")
    data = probe.read(ptr, size, pad=False).decode("ascii")
    if not data.endswith("\n"):
        raise ValueError("VMCOREINFO record is incomplete")
    fields = {}
    for line in data.splitlines():
        key, sep, value = line.partition("=")
        if not sep or not key or not value or key in fields:
            raise ValueError("VMCOREINFO record has malformed or duplicate fields")
        fields[key] = value
    if not fields.get("OSRELEASE") or int(fields["PAGESIZE"]) != probe.page_size:
        raise ValueError("VMCOREINFO page size is not corroborated")
    if int(fields["KERNELOFFSET"], 16) != kernel.offset:
        raise ValueError("VMCOREINFO KASLR offset differs from the configured kernel")
    root = int(fields["SYMBOL(swapper_pg_dir)"], 16)
    if not is_kernel(root, bits) or probe.translate(root) != (
            probe.config["page_map_offset"] & probe.page_mask, probe.config["memory_layer"]):
        raise ValueError("VMCOREINFO kernel root does not translate to the configured DTB")
    flag = fields["NUMBER(pgtable_l5_enabled)"]
    if flag not in ("0", "1"):
        raise ValueError("VMCOREINFO paging flag is not Boolean")
    levels = 5 if flag == "1" else 4
    if levels != paging_levels(probe):
        raise ValueError("VMCOREINFO paging flag disagrees with the probe that read it")
    return levels


def kernel_paging(context, kernel) -> dict:
    """Compare the selected layer with image evidence, without selecting a layer.

    Try both four- and five-level readers over the SAME physical backing and DTB.
    They are temporary objects: no layer registration or config mutation. This
    avoids trusting a failed read through the misconfigured active layer as proof
    of an absent flag. Only a complete record corroborated by KASLR and root
    translation supplies evidence. Missing/malformed evidence is unverified.
    At most one page of VMCOREINFO plus two ISF-sized scalars per probe is read.
    """
    layer = context.layers[kernel.layer_name]
    configured = paging_levels(layer)
    out = {"configured": configured, "observed": None, "source": None,
           "detail": "kernel paging: VMCOREINFO unavailable or uncorroborated; not compared"}
    if configured is None:
        out["detail"] = "kernel paging: unsupported translation layer; not compared"
        return out
    observed = set()
    table = getattr(kernel, "symbol_table_name", None)
    symbol_mask = context.symbol_space[table].config.get("symbol_mask", 0) if table else 0
    for cls in (intel.LinuxIntel32e, LinuxIntel57):
        try:
            probe = cls(context, layer.config_path, layer.name)
            observed.add(_vmcoreinfo(probe, kernel, symbol_mask))
        except (exceptions.VolatilityException, AttributeError, KeyError, TypeError, ValueError):
            continue
    if len(observed) == 1:
        out.update(observed=observed.pop(), source="VMCOREINFO")
        out["detail"] = (f"kernel paging: configured {configured} levels; VMCOREINFO reports {out['observed']} "
                         "(KASLR and DTB corroborated)")
    elif observed:
        out["detail"] = "kernel paging: conflicting corroborated VMCOREINFO records; not compared"
    return out
