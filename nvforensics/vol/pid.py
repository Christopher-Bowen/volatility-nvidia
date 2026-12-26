"""Bounded exact-PID recovery when a saved Linux task list omits a task.

Supports the modern IDR xarray layout in the initial PID namespace only.
Linux v6.17 lib/idr.c (idr_find), lib/radix-tree.c (lookup) and kernel/pid.c
(find_pid_ns/pid_task) define this route. This is not a process inventory.
"""
from volatility3.framework import exceptions

from nvforensics.addr import is_kernel
from nvforensics.vol.intel import virtual_bits


def task_from_pid_index(context, kernel, number: int):
    """Return one corroborated initial-namespace process leader, else None.

    Read at most six radix nodes on the requested index path. Do not scan RAM,
    enumerate all PIDs, retry unstable entries, or relax task.is_valid().
    Unsupported layouts, nested namespaces and inconsistent links refuse.
    """
    if type(number) is not int or not 0 < number < (1 << 31):
        return None
    try:
        layer = context.layers[kernel.layer_name]
        bits = virtual_bits(layer)
        if bits is None or kernel.get_type("pointer").size != 8:
            return None
        mask = layer.address_mask

        def pointer(obj):
            # Volatility masks Pointer values; validate the stored representation
            # before comparing masked object addresses (including LA57).
            value = int.from_bytes(layer.read(obj.vol.offset, 8, pad=False), "little")
            if value and not is_kernel(value & ~3, bits):
                raise ValueError("noncanonical or user-space pointer")
            return value

        def matches(value, address):
            return bool(value) and not value & 7 and (value & mask) == (address & mask)

        ns = kernel.object_from_symbol("init_pid_ns")
        if int(ns.level) != 0:
            return None
        root = ns.idr.idr_rt
        # Do not infer IDR storage from the unrelated page-cache layout.
        if not root.has_member("xa_head"):
            return None
        if kernel.get_type("xa_node").child_template("slots").count != 64:
            return None
        base = int(ns.idr.idr_base)
        if not 0 <= base <= number:
            return None
        index = number - base
        entry = pointer(root.xa_head)
        expected_shift = parent = parent_slot = None
        seen = set()
        for depth in range(6):
            if entry & 3 != 2:
                # A direct root entry represents index zero only.
                if depth == 0 and index != 0:
                    return None
                break
            address = entry & ~3
            if address in seen or address & 7:
                return None
            seen.add(address)
            node = kernel.object("xa_node", offset=address, absolute=True)
            shift = int(node.shift)
            if shift not in (0, 6, 12, 18, 24, 30):
                return None
            if expected_shift is not None and shift != expected_shift:
                return None
            if depth == 0 and index >= (1 << (shift + 6)):
                return None
            if not matches(pointer(node.array), root.vol.offset):
                return None
            if parent is None:
                if pointer(node.parent) != 0:
                    return None
            elif not matches(pointer(node.parent), parent) or int(node.offset) != parent_slot:
                return None
            slot = (index >> shift) & 63
            entry = pointer(node.slots[slot])
            if shift == 0:
                break
            if entry & 3 != 2:
                return None
            expected_shift, parent, parent_slot = shift - 6, address, slot
        else:
            return None
        if not entry or entry & 7:
            return None
        pid = kernel.object("pid", offset=entry, absolute=True)
        if int(pid.level) != 0:
            return None
        # numbers[] is a flexible array; its ISF count can legitimately be zero.
        upid = kernel.object("upid", offset=pid.vol.offset +
                             kernel.get_type("pid").relative_child_offset("numbers"), absolute=True)
        if int(upid.nr) != number or not matches(pointer(upid.ns), ns.vol.offset):
            return None
        if kernel.get_enumeration("pid_type").choices["PIDTYPE_PID"] != 0:
            return None
        first = pointer(pid.tasks[0].first)
        if not first or first & 7:
            return None
        offset = kernel.get_type("task_struct").relative_child_offset("pid_links")
        address = first - offset
        if not is_kernel(address, bits) or address & 7:
            return None
        task = kernel.object("task_struct", offset=address, absolute=True)
        if int(task.pid) != number or int(task.tgid) != number or int(task.exit_state) != 0:
            return None
        if not task.is_valid() or not pointer(task.mm):
            return None
        if pointer(task.mm) != pointer(task.active_mm):
            return None
        if not matches(pointer(task.thread_pid), pid.vol.offset):
            return None
        link = task.pid_links[0]
        if not matches(first, link.vol.offset) or not matches(pointer(link.pprev), pid.tasks[0].vol.offset):
            return None
        # A second candidate can occur during de_thread(); do not choose one.
        if pointer(link.next) != 0:
            return None
        return task
    except (exceptions.VolatilityException, AttributeError, KeyError, IndexError, TypeError, ValueError):
        return None
