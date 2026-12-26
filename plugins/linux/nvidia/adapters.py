"""Volatility -> nvforensics: what the NVIDIA walks need from a memory image, taken from Volatility.

Volatility does the host side (LiME/Intel layers, the kernel symbol table and its objects, the task list, process
layers, VMAs, page cache); these functions hand the results to the library in its terms:

    LayerAccess(context, layer)        MemoryAccess over any layer: bytes, or None where the layer cannot read
    load_nvidia_symbols(...)           the nvidia ISF as a Volatility symbol table (nvforensics.vol.symbols;
                                       re-exported here). The RM walk reads through nvforensics.vol.
    leader_comms(context, kernel)      tgid -> thread-group-leader comm, from Volatility's pslist
    dmar_units(context, kernel)        Intel IOMMU units listed by the kernel
    uva_pages(context, kernel, ...)    GPU SYS pages through the owning process
    physical_layer_name(...)           the kernel layer's memory_layer
    kernel_identity(context, kernel)   uname, boot time (Volatility's task.get_boottime) and boot id
    kernel_modules(context, kernel)    the modules list (Volatility's Modules.list_modules)
    module_record(context, kernel, m)  one module: version, srcversion, taints, memory regions, section bases
    module_symbols(m)                  its own symbol table (module.kallsyms: what /proc/kallsyms prints for it)
    nvidia_module(context, kernel)     the nvidia module's record, symbol table and NVRM_ID together
"""
from __future__ import annotations

import datetime
import sys
import logging
from typing import Dict, List, Optional, Tuple

from volatility3.framework import constants, exceptions, interfaces
from volatility3.framework.objects import utility
from volatility3.plugins.linux import pslist

from nvforensics import identity
from nvforensics.addr import canon, is_kernel
from nvforensics.anomalies import coded
from nvforensics.host.uva import PAGE, UVA_PAGE_BUDGET, UvaPage
from nvforensics.iommu.vtd import Unit
from nvforensics.vol import symbols as _symbols
from nvforensics.vol.intel import kernel_paging, virtual_bits
from nvforensics.vol.pid import task_from_pid_index

vollog = logging.getLogger(__name__)
# Re-export symbol helpers for callers of the adapters.
bundled_isf, load_nvidia_symbols = _symbols.bundled_isf, _symbols.load_nvidia_symbols


class LayerAccess:
    """nvforensics MemoryAccess over a Volatility layer."""

    def __init__(self, context: interfaces.context.ContextInterface, layer_name: str):
        self.context, self.layer_name = context, layer_name

    def read(self, offset: int, n: int) -> Optional[bytes]:
        try:
            return self.context.layers.read(self.layer_name, offset, n, pad=False)
        except exceptions.InvalidAddressException:
            return None

    def regions(self) -> List[Tuple[int, int]]:
        layer = self.context.layers[self.layer_name]
        lo, hi = layer.minimum_address, layer.maximum_address + 1
        try:
            out: List[List[int]] = []
            for off, n, *_ in layer.mapping(lo, hi - lo, ignore_errors=True):
                if out and off <= out[-1][1]:
                    out[-1][1] = max(out[-1][1], off + n)
                else:
                    out.append([off, off + n])
            return [(a, b) for a, b in out]
        except (AttributeError, NotImplementedError):
            return [(lo, hi)]


# ---------------------------------------------------------------------- nvidia types
# ---------------------------------------------------------------------- kernel
def physical_layer_name(context: interfaces.context.ContextInterface, kernel) -> str:
    return context.layers[kernel.layer_name].config["memory_layer"]


def leader_comms(context: interfaces.context.ContextInterface, kernel) -> Dict[int, str]:
    """Map each task group ID to the leader's command name using Volatility's pslist.
    RmClient.name describes the thread that created the client.
    """
    comms: Dict[int, str] = {}
    for task in pslist.PsList.list_tasks(context, kernel.name):
        try:
            comms[int(task.tgid)] = utility.array_to_string(task.comm)
        except exceptions.InvalidAddressException:
            continue
    return comms


def _iommu_name(iommu) -> str:
    try:
        return utility.array_to_string(iommu.name) or f"iommu{int(iommu.seq_id)}"
    except Exception:
        return "iommu"


def _stored_pointer(pointer) -> int:
    """Volatility masks pointer objects on conversion to int. Validate the stored bits first."""
    if pointer is None:
        return 0
    # Pointer is itself an int subclass, but only a plain integer already holds the stored value.
    return pointer if type(pointer) is int else int(pointer.get_raw_value())


DMAR_UNIT_BUDGET = 4096


def dmar_units(context: interfaces.context.ContextInterface, kernel) -> List[Unit]:
    """Read DMAR units in kernel list order and record their root table addresses.

    Linux calls alloc_iommu before dmar_register_drhd_unit, so a NULL iommu pointer
    indicates missing information. Keep an error record for an unreadable unit or
    incomplete list. This lets the translator report partial coverage without
    assuming pass-through for an unknown unit.
    """
    klayer = context.layers[kernel.layer_name]
    out = []
    try:
        head = kernel.object_from_symbol("dmar_drhd_units")
        # Resolve the required layout before lazy traversal. A missing symbol/type
        # is not an empty IOMMU inventory and must not imply identity translation.
        kernel.get_type("dmar_drhd_unit")
        kernel.get_type("intel_iommu")
    except (exceptions.SymbolError, exceptions.InvalidAddressException) as error:
        raise ValueError(f"VTD_LAYOUT_UNSUPPORTED: required kernel DMAR symbols/types are unavailable: {error}") from None
    width = virtual_bits(klayer)
    if width is None:
        raise ValueError("VTD_LAYOUT_UNSUPPORTED: unknown kernel address width")
    # The list-head address is a layer address, unlike the stored links below.
    head_va = canon(int(head.vol.offset), width)
    units = iter(head.to_list(kernel.symbol_table_name + constants.BANG + "dmar_drhd_unit", "list"))
    position, last = 0, None                            # list entries read

    def list_break(why: str) -> Unit:
        return Unit(name="dmar_drhd_units", reg_base=0, ecap=0, root_va=0, root_pa=None,
                    error=f"the list does not return to its head after entry {position} ({why})")
    while True:
        try:
            # Check before advancing the lazy iterator: even a bad final link can
            # alias the sentinel after masking and make a corrupt list look closed.
            nxt = _stored_pointer(last.list.next if last is not None else head.next)
            # At either stop the units already read stand, as at any other break; only the entries past it are lost.
            # The unit whose own link is no kernel address is not one of them: Volatility read it through a masked
            # pointer, so a link that lost its high bits cannot lend the unit's contents to the map.
            if not is_kernel(nxt, width):
                if last is not None:
                    out.pop()
                out.append(list_break(f"next {nxt:#x}, head {head_va:#x}"))
                break
            if position >= DMAR_UNIT_BUDGET and nxt != head_va:
                out.append(list_break("DMAR unit budget reached"))
                break
            unit = next(units)
        except StopIteration:
            if nxt != head_va:
                out.append(list_break(f"next {nxt:#x}, head {head_va:#x}"))
            break
        except exceptions.InvalidAddressException as e:
            out.append(list_break(str(e)))
            break
        position, last = position + 1, unit
        name = f"dmar_drhd_unit {canon(int(unit.vol.offset), width):#x}"
        try:
            ptr = unit.iommu
            addr = _stored_pointer(ptr)
            if not addr:
                out.append(Unit(name, 0, 0, 0, None, error="its iommu pointer is NULL (Linux lists no DRHD without one)"))
                continue
            if not is_kernel(addr, width):
                out.append(Unit(name, 0, 0, 0, None, error=f"invalid kernel iommu pointer {addr:#x}"))
                continue
            try:
                segment = int(unit.segment)
            except (AttributeError, exceptions.SymbolError):
                segment = None
            iommu = ptr.dereference()
            root_va = _stored_pointer(iommu.root_entry)
            if root_va and (not is_kernel(root_va, width) or root_va % PAGE):
                out.append(Unit(name, 0, 0, 0, None, error=f"invalid root_entry pointer {root_va:#x}"))
                continue
            ecap, reg_base = int(iommu.ecap), int(unit.reg_base_addr)
        except exceptions.InvalidAddressException as e:
            out.append(Unit(name, 0, 0, 0, None, error=f"does not read from the image ({e})"))
            continue
        try:
            root_pa = klayer.translate(root_va)[0] if root_va else None
        except exceptions.InvalidAddressException:
            root_pa = None
        out.append(Unit(name=_iommu_name(iommu), reg_base=reg_base, ecap=ecap, root_va=root_va, root_pa=root_pa,
                        segment=segment))
    return out


def iommu_scalable_mode(kernel) -> Optional[bool]:
    """The kernel's `intel_iommu_sm` (scalable mode in use), or None when the symbol is not in the ISF."""
    try:
        return bool(int(kernel.object_from_symbol("intel_iommu_sm")))
    except (exceptions.SymbolError, exceptions.InvalidAddressException):
        return None


def nvidia_module(context: interfaces.context.ContextInterface, kernel_name: str) -> Optional[Dict[str, object]]:
    """The nvidia module as the image holds it: {"module", "record" (module_record), "symbols" (its own symbol table:
    module_symbols), "nvrm_id" (the NVRM_ID string, read to its NUL)}; None when the module list has no nvidia."""
    try:
        mods = kernel_modules(context, kernel_name)
    except (exceptions.SymbolError, exceptions.InvalidAddressException) as e:
        vollog.debug(f"module list: {e}")
        return None
    for mod in mods:
        if mod.get_name() == "nvidia":
            syms = module_symbols(mod)
            layer = context.modules[kernel_name].layer_name
            return {"module": mod, "record": module_record(context, kernel_name, mod), "symbols": syms,
                    "nvrm_id": read_cstr_nul(context, layer, syms["NVRM_ID"]) if "NVRM_ID" in syms else None}
    return None


def nvidia_module_anchor(context: interfaces.context.ContextInterface, kernel_name: str,
                         symbol: str = "g_clientListBehindGpusLock") -> Optional[int]:
    """`symbol`'s address in the nvidia module's own symbol table (what /proc/kallsyms prints), or None when the
    module or the symbol is not there. A check against --base, never a substitute for it."""
    try:
        for mod in kernel_modules(context, kernel_name):
            if mod.get_name() == "nvidia":
                return module_symbols(mod).get(symbol)
    except (exceptions.SymbolError, exceptions.InvalidAddressException) as e:
        vollog.debug(f"module list: {e}")
    return None


def find_task(context: interfaces.context.ContextInterface, kernel, pid: int):
    tasks = list(pslist.PsList.list_tasks(context, kernel.name,
                                          filter_func=pslist.PsList.create_pid_filter([pid])))
    if tasks:
        return tasks[0]
    task = task_from_pid_index(context, kernel, pid)
    if task is not None:
        vollog.warning("TASK_PID_INDEX_RECOVERY: pid %d absent from pslist; recovered through the initial "
                       "PID namespace with reciprocal links and task validity; task-list completeness is unverified", pid)
    return task


def uva_pages(context: interfaces.context.ContextInterface, kernel, pid: int, maps: List[dict],
              budget: int = UVA_PAGE_BUDGET) -> Tuple[List[UvaPage], int, list]:
    """Resolve 4 KiB GPU system pages through the process layer or a file-backed VMA's page cache.

    Return page records, the number of VMAs read and any anomalies. If traversal fails,
    keep the preceding VMAs and report UVA_VMA_LIST_CUT. Unmatched pages then carry
    a vma-list-error label because the missing VMAs might cover them. Stop after
    the page budget (UVA_PAGE_BUDGET). Intern repeated route strings to limit memory use.
    """
    task = find_task(context, kernel, pid)
    if task is None:
        raise ValueError(f"pid {pid} not found")
    layer_name = task.add_process_layer()
    if layer_name is None:
        raise ValueError(f"pid {pid}: no process layer (mm or pgd unreadable)")
    layer = context.layers[layer_name]
    # A process layer can mask away upper bits, including the sign of a malformed saved VA.
    # The low canonical half is the architectural limit. A task can impose a smaller one.
    bits = virtual_bits(layer)
    user_end = (1 << (bits - 1)) if bits is not None else 0
    try:
        task_end = int(task.mm.task_size)
    except (AttributeError, exceptions.InvalidAddressException):
        task_end = 0
    if task_end > 0:
        user_end = min(user_end, task_end)
    try:
        it = task.mm.get_vma_iter()
    except AttributeError:
        it = task.mm.get_mmap_iter()
    vmas, vma_cut = [], None
    it = iter(it)
    while True:
        try:
            v = next(it)
            vmas.append((int(v.vm_start), int(v.vm_end), v))
        except StopIteration:
            break
        except (MemoryError, RecursionError):            # a blow-up is not a damaged VMA
            raise
        except Exception as e:                           # noqa: BLE001 - Volatility's own walk on a damaged mm
            vma_cut = f"{type(e).__name__}: {e}"
            break
    notes: list = []
    if vma_cut:
        notes.append(coded("UVA_VMA_LIST_CUT", f"the VMA list does not read past VMA {len(vmas)} ({vma_cut}); "
                                               f"vmas counts the {len(vmas)} before it"))
    no_vma = sys.intern(f"vma-list-error:{vma_cut}"[:76] if vma_cut else "no-vma")
    cache: Dict[int, dict] = {}

    def pagecache_paddr(addr: int):
        for a, b, v in vmas:
            if a <= addr < b:
                try:
                    if not v.vm_file:
                        return None, "anon-not-present"
                    f = v.vm_file.dereference()
                    ino = f.f_inode.dereference() if f.has_member("f_inode") else \
                        f.f_mapping.dereference().host.dereference()
                    key = int(ino.vol.offset)
                    pgoff = int(v.vm_pgoff)
                    mapping = int(ino.i_mapping)
                    if not mapping:
                        return None, "pagecache-error:inode mapping unavailable"
                except (exceptions.InvalidAddressException, AttributeError, TypeError, ValueError) as e:    # a VMA's file does not read
                    return None, f"pagecache-error:{type(e).__name__}: {e}"[:76]
                if key not in cache:
                    cache[key] = inode_page_index(lambda: ino.get_pages(), mapping=mapping)
                return pagecache_route(cache[key], ((addr - a) >> 12) + pgoff)
        return None, no_vma

    pages: List[UvaPage] = []
    outside = False
    total = sum(-(-int(m["size"]) // PAGE) for m in maps)
    for m in maps:
        va, size, iova = int(m["va"], 16), int(m["size"]), int(m["pa"], 16)
        carried = m.get("phys", "")
        for off in range(0, size, PAGE):
            if len(pages) >= budget:
                notes.append(coded("UVA_PAGE_BUDGET", f"stopped after {len(pages):,} of {total:,} pages (the UVA "
                                                       "page budget)"))
                return pages, len(vmas), notes
            addr = va + off
            if not 0 <= addr < user_end or addr + min(PAGE, size - off) > user_end:
                if not outside:
                    notes.append(coded("UVA_OUTSIDE_USER", f"cannot verify a user address for GPU VA {addr:#x} "
                                       f"(process limit {user_end:#x}, virtual bits {bits})"))
                    outside = True
                pages.append(UvaPage(addr, iova + off, None, "outside-user-range", carried))
                continue
            try:
                phys, _layer = layer.translate(addr)
                pages.append(UvaPage(va + off, iova + off, phys, "pt", carried))
            except exceptions.InvalidAddressException:
                p, why = pagecache_paddr(va + off)
                pages.append(UvaPage(va + off, iova + off, p, sys.intern(why), carried))
    return pages, len(vmas), notes


# ---------------------------------------------------------------------------------------------- identity and modules
MOD_MEM = ("MOD_TEXT", "MOD_DATA", "MOD_RODATA", "MOD_RO_AFTER_INIT")


def _pstr(ptr, n: int = 256) -> Optional[str]:
    try:
        return utility.pointer_to_string(ptr, n) if ptr else None
    except exceptions.InvalidAddressException:
        return None


def kernel_identity(context: interfaces.context.ContextInterface, kernel) -> Dict[str, object]:
    """uname fields (init_uts_ns), boot time (Volatility's own computation, from tk_core), the clock at capture
    (tk_core.timekeeper xtime_sec / ktime_sec), boot id (sysctl_bootid), and where the kernel symbols came from. A
    value the image cannot give is None."""
    out: Dict[str, object] = {}
    try:
        name = kernel.object_from_symbol("init_uts_ns").name
        for f in ("release", "version", "machine", "nodename"):
            out[f] = utility.array_to_string(getattr(name, f))
    except (exceptions.SymbolError, exceptions.InvalidAddressException, TypeError):   # TypeError: an untyped symbol
        pass
    try:
        bt = kernel.object_from_symbol("init_task").get_boottime(root_time_namespace=True)
        out["boot_time"] = bt if isinstance(bt, datetime.datetime) else None   # May be UnparsableValue.
    except (exceptions.SymbolError, exceptions.InvalidAddressException, exceptions.VolatilityException,
            AttributeError):
        out["boot_time"] = None
    try:                        # the kernel's clock at capture (timekeeping.c tk_core.timekeeper): wall seconds and
        tk = kernel.object_from_symbol("tk_core").timekeeper   # CLOCK_MONOTONIC seconds, which orders one boot's images
        out["captured_at"] = datetime.datetime.fromtimestamp(int(tk.xtime_sec), tz=datetime.timezone.utc)
        out["monotonic_s"] = int(tk.ktime_sec)
    except (exceptions.SymbolError, exceptions.InvalidAddressException, AttributeError, OverflowError, ValueError,
            OSError):
        out["captured_at"] = out["monotonic_s"] = None
    try:
        raw = context.layers.read(kernel.layer_name, kernel.get_absolute_symbol_address("sysctl_bootid"), 16)
        out["boot_id"] = identity.boot_id(raw)
        out["boot_id_status"] = "present" if out["boot_id"] is not None else "zero"
    except (exceptions.SymbolError, exceptions.InvalidAddressException):
        out["boot_id"] = None
        out["boot_id_status"] = "unavailable"
    try:
        out["isf"] = context.symbol_space[kernel.symbol_table_name].config.get("isf_url")
    except (KeyError, AttributeError):
        out["isf"] = None
    out["kaslr"] = kernel.offset
    return out


def inode_page_index(pages, *, mapping: int | None = None) -> dict:
    """An inode's page cache as the UVA route reads it: {"phys": {index: physical}, "errors": {index: message} for
    pages whose address did not resolve, "stopped": message or None when the walk of the pages itself raised (the
    pages after that point are unknown)}. `pages` is a callable returning the iterator (Volatility's get_pages)."""
    # The process fallback always supplies the expected inode address_space.
    # Iteration alone does not prove that each page still belongs to that file.
    out: dict = {"phys": {}, "errors": {}, "stopped": None}
    try:  # Propagate memory and recursion errors to the caller.
        for pg in pages():
            try:
                idx = int(pg.index)
            except (MemoryError, RecursionError):
                raise
            except Exception as e:                       # noqa: BLE001 - the page cannot even say where it is
                out["stopped"] = out["stopped"] or f"{type(e).__name__}: {e}"
                continue
            try:
                if idx in out["errors"]:
                    continue
                if mapping is not None and (not mapping or int(pg.mapping) != mapping):
                    out["stopped"] = out["stopped"] or "page mapping does not match inode"
                    raise ValueError("page mapping does not match inode")
                pa = int(pg.to_paddr())
                if idx in out["phys"] and out["phys"][idx] != pa:
                    out["stopped"] = out["stopped"] or "conflicting pages for one file index"
                    raise ValueError("conflicting pages for one file index")
                out["phys"][idx] = pa
            except (MemoryError, RecursionError):
                raise
            except Exception as e:                       # noqa: BLE001
                out["phys"].pop(idx, None)
                out["errors"][idx] = f"{type(e).__name__}: {e}"
    except (MemoryError, RecursionError):
        raise
    except Exception as e:                               # noqa: BLE001
        out["stopped"] = f"{type(e).__name__}: {e}"
    return out


def pagecache_route(entry: dict, idx: int) -> tuple:
    """(physical or None, route) for page `idx` of a file. A page whose address failed is `pagecache-error`, not a
    miss ("cached but unreadable" is not "not cached"); with the walk stopped early, a page it did not reach is
    `pagecache-error` too, since absent is no longer shown."""
    if idx in entry["errors"]:
        return None, "pagecache-error:" + entry["errors"][idx][:60]
    if idx in entry["phys"]:
        return entry["phys"][idx], "pagecache"
    if entry["stopped"]:
        return None, "pagecache-error:" + entry["stopped"][:60]
    return None, "pagecache-miss"


def kernel_modules(context: interfaces.context.ContextInterface, kernel_name: str) -> list:
    """struct module objects in the order of the kernel's modules list."""
    from volatility3.framework.symbols.linux.utilities import modules as linux_modules
    return list(linux_modules.Modules.list_modules(context, kernel_name))


def module_record(context: interfaces.context.ContextInterface, kernel_name: str, mod) -> Dict[str, object]:
    """name, address, version, srcversion, taints (value and Volatility's letters), mem {region: (base, size)} with
    the kernel's own region names (MOD_* on 6.4+, core_layout/init_layout on 4.5-6.3, module_core/module_init
    before), sections {name: load address} (module.sect_attrs)."""
    rec: Dict[str, object] = {"name": mod.get_name(), "address": canon(mod.vol.offset), "version": None,
                              "srcversion": None, "taints": None, "taint_letters": None, "mem": {}, "sections": {}}
    for f in ("version", "srcversion"):
        if mod.has_member(f):
            rec[f] = _pstr(getattr(mod, f))
    try:
        rec["taints"] = int(mod.taints)
        from volatility3.framework.symbols.linux.utilities import tainting
        rec["taint_letters"] = tainting.Tainting.get_taints_as_plain_string(context, kernel_name, rec["taints"], True)
    except Exception as e:                                          # letters are cosmetic; the value is reported
        vollog.debug(f"module taints: {e}")
    if mod.has_member("mem"):                                       # 6.4+: module.mem[MOD_*]
        types = mod.mod_mem_type
        for t in MOD_MEM:
            if t in types:
                m = mod.mem[types[t]]
                if int(m.size):
                    rec["mem"][t] = (canon(int(m.base)), int(m.size))
    elif mod.has_member("core_layout"):                             # 4.5-6.3: core_layout / init_layout
        for nm in ("core_layout", "init_layout"):
            if mod.has_member(nm):
                lay = getattr(mod, nm)
                if int(lay.size):
                    rec["mem"][nm] = (canon(int(lay.base)), int(lay.size))
    elif mod.has_member("module_core"):                             # before 4.5
        for nm, sz in (("module_core", "core_size"), ("module_init", "init_size")):
            if mod.has_member(nm) and mod.has_member(sz) and int(getattr(mod, sz)):
                rec["mem"][nm] = (canon(int(getattr(mod, nm))), int(getattr(mod, sz)))
    try:
        for sec in mod.get_sections():
            nm = sec.get_name()
            if nm:
                rec["sections"][nm] = canon(int(sec.address))
    except (exceptions.InvalidAddressException, AttributeError) as e:
        vollog.debug(f"{rec['name']}: sections unreadable: {e}")
    return rec


# Traversal work budget, not a hardware/layout limit. Refuse the whole table above it.
MODULE_SYMBOL_BUDGET = 1 << 20


def module_symbols(mod) -> Dict[str, int]:
    """name -> absolute address for the names that occur once in the module's own symbol table."""
    try:
        n = mod.num_symtab or 0
    except (AttributeError, exceptions.InvalidAddressException):
        return {}
    if n < 1:
        return {}
    if n > MODULE_SYMBOL_BUDGET:
        raise identity.ModuleSymbolBudgetExceeded(
            f"MODULE_SYMBOL_BUDGET: {n} symbols exceeds limit {MODULE_SYMBOL_BUDGET}")
    return identity.unique_names((name, canon(addr)) for name, addr in mod.get_symbols_names_and_addresses(
        max_symbols=n))


def read_cstr(context: interfaces.context.ContextInterface, layer_name: str, addr: int, n: int) -> Optional[str]:
    try:
        b = context.layers.read(layer_name, addr, n)
    except exceptions.InvalidAddressException:
        return None
    return b.split(b"\0", 1)[0].decode("utf-8", "replace")


def read_cstr_nul(context: interfaces.context.ContextInterface, layer_name: str, addr: int,
                  limit: int = 512) -> Optional[str]:
    """A NUL-terminated string read a page at a time, for a string whose array size is not known yet (NVRM_ID is read
    before the driver tag, and so the ISF, is known; its size differs between builds: char[144], char[141])."""
    out, a = b"", addr
    while len(out) < limit:
        n = min(0x1000 - (a & 0xFFF), limit - len(out))
        try:
            b = context.layers.read(layer_name, a, n)
        except exceptions.InvalidAddressException:
            return None
        i = b.find(b"\0")
        if i >= 0:
            return (out + b[:i]).decode("utf-8", "replace")
        out, a = out + b, a + n
    return None


# ---------------------------------------------------------------------- the RAM image and the kernel ISF
def ram_image_facts(context: interfaces.context.ContextInterface, kernel) -> Dict[str, object]:
    """What the image says about its own extent and kernel, for nvforensics.identity's checks: for a LiME image or an
    ELF core, its segments as (physical start, file offset, length in the file) and the size of the file they are read
    from (the base layer's, so a .gz/.xz image is its decompressed size); None for any other image, or when
    Volatility's segment list is not in the form read here (a private attribute: never fatal). The kernel ISF's
    symbol-source names; the uname release read through it, and whether it was read ("read"), did not read from the
    image ("unreadable": an address the layer does not hold) or cannot be read through this ISF ("absent": no
    init_uts_ns, or no type for it: not compared)."""
    from volatility3.framework.layers import elf, lime
    out: Dict[str, object] = {"segments": None, "file_size": None, "format": None, "isf_names": [], "release": None,
                              "release_state": "absent", "paging": kernel_paging(context, kernel)}
    name, seen = physical_layer_name(context, kernel), set()
    while name and name not in seen:
        seen.add(name)
        layer = context.layers[name]
        if isinstance(layer, (lime.LimeLayer, elf.Elf64Layer)):
            out["format"] = "LiME" if isinstance(layer, lime.LimeLayer) else "ELF"
            try:
                out["segments"] = [(int(sg[0]), int(sg[1]), int(sg[3])) for sg in layer._segments]
                out["file_size"] = int(context.layers[layer.config["base_layer"]].maximum_address) + 1
            except (AttributeError, IndexError, KeyError, TypeError, ValueError):
                out["segments"] = out["file_size"] = None
            break
        name = layer.config.get("base_layer")
    try:
        md = context.symbol_space[kernel.symbol_table_name].metadata
        out["isf_names"] = [s.get("name") for s in (md.get_symbols_sources() if md is not None and
                                                    hasattr(md, "get_symbols_sources") else []) if s]
    except (KeyError, AttributeError):
        out["isf_names"] = []
    try:
        out["release"] = utility.array_to_string(kernel.object_from_symbol("init_uts_ns").name.release) or None
        out["release_state"] = "read" if out["release"] else "unreadable"
    except exceptions.InvalidAddressException:
        out["release"], out["release_state"] = None, "unreadable"
    except (exceptions.SymbolError, TypeError, AttributeError):
        out["release"], out["release_state"] = None, "absent"
    return out


def image_anomalies(facts: Dict[str, object]) -> list:
    """The coded anomalies of nvforensics.identity's checks over ram_image_facts."""
    found = []
    paging = facts.get("paging") or {}
    if paging.get("configured") in (4, 5) and paging.get("observed") in (4, 5) \
            and paging["configured"] != paging["observed"]:
        found.append(coded("KERNEL_PAGING_MISMATCH", f"configured {paging['configured']}-level kernel layer; "
                            f"{paging.get('source')} reports {paging['observed']} levels; kernel/GPU reads refused"))
    if facts.get("segments") is not None and facts.get("file_size") is not None:
        found.append(identity.segment_truncation(facts["segments"], facts["file_size"], facts.get("format") or "LiME"))
    if facts.get("release_state") != "absent":
        found.append(identity.kernel_isf_mismatch(facts.get("isf_names"), facts.get("release")))
    return [a for a in found if a is not None]


def image_check_states(facts: Dict[str, object]) -> dict:
    """Which comparisons had inputs, independently of whether a mismatch fired."""
    paging = facts.get("paging") or {}
    return {"length": facts.get("segments") is not None and facts.get("file_size") is not None,
            "kernel_isf": facts.get("release_state") != "absent" and
                          bool(identity.kernel_isf_releases(facts.get("isf_names"))),
            "paging": paging.get("configured") in (4, 5) and paging.get("observed") in (4, 5)}


def image_checked(facts: Dict[str, object]) -> tuple:
    """What the checks compared, for info's row when nothing fired, never more than was checked; and whether anything
    was compared at all."""
    states = image_check_states(facts)
    from nvforensics.anomalies import code_of
    failures = {code_of(a) for a in image_anomalies(facts)}
    if states["length"]:
        seg, n = f"{facts['format']}: every declared segment is in the file (a cut between segments is not seen)", 1
    elif facts.get("format"):
        seg, n = f"{facts['format']}: its segment list does not read here: its length is not compared", 0
    else:
        seg, n = "not a LiME image or an ELF core: its length is not compared", 0
    named = identity.kernel_isf_releases(facts.get("isf_names"))
    if facts.get("release_state") == "absent":
        isf = "uname does not read through the kernel ISF (no init_uts_ns, or no type for it): not compared"
    elif not named:
        isf = "the kernel ISF's kernel sources name no release: not compared"
    else:
        isf, n = f"the kernel ISF names {facts.get('release')}, the image's release", n + 1
    if "RAM_IMAGE_TRUNCATED" in failures:
        seg = f"{facts.get('format')}: declared segment exceeds the file; length check failed (RAM_IMAGE_TRUNCATED)"
    if "KERNEL_ISF_MISMATCH" in failures:
        isf = "kernel ISF/image release comparison failed (KERNEL_ISF_MISMATCH)"
    paging = facts.get("paging") or {}
    detail = paging.get("detail", "kernel paging: no image evidence; not compared")
    return f"{seg}; {isf}; {detail}", any(states.values())


def gpu_segment(options):
    """A numeric bus and devfn alone cannot establish an Intel device's PCI segment."""
    from nvforensics.pci import selected_pci
    pci = selected_pci({"capture": {"gpu": options.get("scope") or {}},
                        "producer": {"identity": options.get("identity") or {}}})
    return int(pci.split(":")[0], 16) if pci else None


def hardware_inputs(context, kernel, phys, *, bus, devfn, options=None, segment=0):
    """The image's Intel DMAR units. This release decodes no other host IOMMU, so the second value is always None."""
    return dmar_units(context, kernel), None
