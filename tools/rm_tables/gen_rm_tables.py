#!/usr/bin/env python3
"""gen_rm_tables.py — generate the RM decode tables the core needs from an open-gpu-kernel-modules checkout.

    python3 tools/rm_tables/gen_rm_tables.py "$OUT/source" -o "$OUT/rm_tables.json"

Set OUT to a directory outside the package containing the tagged driver checkout in source/.

The generated tables supplement DWARF with definitions and rules from the source.
  * NV_ADDRESS_SPACE         `typedef NvU32 NV_ADDRESS_SPACE` + ADDR_* defines   (generated/g_mem_desc_nvoc.h)
  * MEMDESC_FLAGS_*          NVBIT64(n) defines                                   (generated/g_mem_desc_nvoc.h)
  * NVOS32_TYPE_* / NVOS32_ATTR_* / NVOS32_ATTR2_*  allocation request fields       (sdk/nvidia/inc/nvos.h)
  * NV_MMU_PTE_KIND_*        PTE kind names, Turing+ and Hopper+                   (swref/published/*/dev_mmu.h);
                             a family whose header the tag does not ship (Hopper+ before R520) is listed in
                             `absent`, never filled from another tag
  * RM_DEFAULT_PTE_KIND      the "resolve at map time" sentinel                     (generated/g_mem_mgr_nvoc.h)
  * PMA frame map            PMA_GRANULARITY, MAP_IDX_* (one bitmap per state/attribute bit), STATE_*/ATTRIB_*,
                             PMA_*_BITS_PER_PAGE (phys_mem_allocator/map_defines.h), PMA_REGION_SIZE (the one header
                             in phys_mem_allocator/ that defines it: phys_mem_allocator_private.h from R580)
  * memdesc_size_max         the largest MEMORY_DESCRIPTOR memdescCreate allocates (`MdSize > ...` refused): the
                             bound on a live descriptor's pageArraySize (mem_desc.c memdescCreate)
  * pte_array_bound          what bounds a descriptor's _pteArray: {"field": "pageArraySize"} where MEMORY_DESCRIPTOR
                             has it (570.133.07 on), else {"rule": "PageCount"} with its sources, after checking the
                             shapes that make the rule hold (memdescCreate's sizing, every PageCount rewrite, no
                             caller that clears PHYSICALLY_CONTIGUOUS)
  * RM_PAGE_SIZE             RM's page: the descriptor's pageArrayGranularity at memdescCreate. Defined in
                             rm_page_size.h from R535, in virt_mem_allocator_common.h before: the one header under
                             src/nvidia/inc that defines it is found and recorded
  * NVOC class ids           every `__nvoc_class_id_<Class>` define in src/nvidia/generated (the classId each
                             __nvoc_class_def_<Class> carries; `0x...u` from R595); one value per class, and every
                             such define parsed, or the generator stops
  * RS_UNIQUE_HANDLE_*       the handle range RM gives the objects it creates itself (generated/g_rs_client_nvoc.h)
  * DupCount rules           Memory-derived constructors that construct on a descriptor RM already holds
                             (memConstructCommon + memdescAddRef): "no-increment" without DupCount++, "plus-one" with
                             it in ordinary construction. Copies use the base Memory path; these rules do not
                             determine lifetime counts. The scan records the constructor's file and line.
  * FB view classes          Constructors that describe framebuffer memory without allocating it
                             (memdescDescribe with ADDR_FBMEM and memConstructCommon, no allocator).

GPU identification uses additional source declarations and comments.
  * chip_hal                 RM's chip table: (PMC_BOOT_42 architecture, implementation) -> chip name and NVOC
                             ChipHal index, from __nvoc_init_halspec_ChipHal's branches  (generated/g_chips2halspec_nvoc.c);
                             branches that also test `hidrev` (Tegra display, arch 0 impl 0, from R580) go to
                             `chip_hal_hidrev`, so the (arch, impl) table never matches them
  * pmc_boot_42              NV_PMC_BOOT_42_* field positions                        (swref/published/nv_ref.h);
                             `spelled` names a field the header spells with a suffix (560.35.03: _NEW)
  * pci_config               NV_CONFIG_PCI_NV_0_{VENDOR,DEVICE}_ID, NV_CONFIG_PCI_NV_11_SUBSYSTEM_{VENDOR_ID,ID}:
                             how OBJGPU.idInfo holds config dwords 0 and 11             (swref/published/nv_ref.h)
  * busdevice                NVGPU_BUSDEVICE_DOMAIN/_BUS/_DEVICE: GPUBUSINFO.nvDomainBusDeviceFunc and
                             PROBEDGPU.gpuDomainBusDevice                              (generated/g_gpu_nvoc.h)
  * gpu_invalid_id           NV0000_CTRL_GPU_INVALID_ID: an empty OBJGPUMGR.probedGpus[] slot (ctrl0000gpu.h)
  * pci_names                PCI ids -> product name: sChipsReleased rows (rm_get_device_name's table, osapi.c) for
                             every device id the README's "Compatible GPUs" table lists, in table order, and the
                             README rows themselves                     (generated/g_nv_name_released.h, README.md)

Firmware metadata checks use the definitions for a WPR page written by CPU-RM.
  * gsp_wpr_meta             GSP_FW_WPR_META_MAGIC and GSP_FW_WPR_META_REVISION: the magic and revision of the
                             GspFwWprMeta that KernelGsp.pWprMeta points at (gsp_fw_wpr_meta.h: the one header under
                             src that defines them; libos-v2.0.0's include/ up to R520, nvalloc/common/inc/gsp/ from
                             R525), with that header's path

The JSON records the release commit and SHA-256 hashes for the selected source files.
Scans of entire directories record just the matches. For NVOC class IDs, CLASS_IDS_KEY
identifies a combined hash of the names and hashes of the defining headers.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import re
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from nvforensics.srcparse import defines, parse_defines, safe_eval  # noqa: E402

MEMDESC_H = "src/nvidia/generated/g_mem_desc_nvoc.h"
MEMMGR_H = "src/nvidia/generated/g_mem_mgr_nvoc.h"
NVOS_H = "src/common/sdk/nvidia/inc/nvos.h"
PMA_MAP_H = "src/nvidia/inc/kernel/gpu/mem_mgr/phys_mem_allocator/map_defines.h"
PMA_DIR = "src/nvidia/inc/kernel/gpu/mem_mgr/phys_mem_allocator"     # PMA_REGION_SIZE: the one header there
KIND_HEADERS = {"turing+": "src/common/inc/swref/published/turing/tu102/dev_mmu.h",
                "hopper+": "src/common/inc/swref/published/hopper/gh100/dev_mmu.h"}
CHIPS2HALSPEC_C = "src/nvidia/generated/g_chips2halspec_nvoc.c"
NV_REF_H = "src/common/inc/swref/published/nv_ref.h"
GPU_NVOC_H = "src/nvidia/generated/g_gpu_nvoc.h"
CTRL0000GPU_H = "src/common/sdk/nvidia/inc/ctrl/ctrl0000/ctrl0000gpu.h"
NAMES_H = "src/nvidia/generated/g_nv_name_released.h"
README = "README.md"
RS_CLIENT_H = "src/nvidia/generated/g_rs_client_nvoc.h"
MEMDESC_C = "src/nvidia/src/kernel/gpu/mem_mgr/mem_desc.c"
RM_PAGE_SIZE_DIR = "src/nvidia/inc"                        # the one header under it that defines RM_PAGE_SIZE
GENERATED = "src/nvidia/generated"
CLASS_IDS_KEY = "src/nvidia/generated/*.h (__nvoc_class_id_*)"     # one hash over the headers that define them
KERNEL_SRC = "src/nvidia/src/kernel"
GSP_WPR_DIR = "src"                          # GSP_FW_WPR_META_*: the one header under it (it moved at R525)
GSP_WPR_NAMES = ("GSP_FW_WPR_META_MAGIC", "GSP_FW_WPR_META_REVISION")
BOOT42_FIELDS = ("ARCHITECTURE", "IMPLEMENTATION", "MAJOR_REVISION", "MINOR_REVISION", "MINOR_EXTENDED_REVISION",
                 "CHIP_ID")                     # NV_PMC_BOOT_42_*: the GPU identity
PCI_FIELDS = {"NV_CONFIG_PCI_NV_0_": ("VENDOR_ID", "DEVICE_ID"),
              "NV_CONFIG_PCI_NV_11_": ("SUBSYSTEM_VENDOR_ID", "SUBSYSTEM_ID")}
BUSDEVICE_FIELDS = ("DOMAIN", "BUS", "DEVICE")  # NVGPU_BUSDEVICE_*
APERTURES_NEEDED = ("SYSMEM", "FBMEM", "VIRTUAL")          # the address spaces the walk branches on


def _body(text: str, start: int) -> tuple[int, int]:
    """[open, close] of the brace block that starts at or after `start`."""
    i = text.index("{", start)
    depth = 0
    for j in range(i, len(text)):
        depth += {"{": 1, "}": -1}.get(text[j], 0)
        if depth == 0:
            return i, j
    raise ValueError("unbalanced braces")


def dupcount_rules(tree: Path) -> tuple[dict, dict]:
    """Every `<prefix>Construct_IMPL(<Class> *p, ...)` in src/nvidia/src/kernel whose body calls memConstructCommon
    and memdescAddRef: it constructs on a descriptor RM already holds. `DupCount++` in the ordinary constructor
    selects "plus-one"; its absence selects "no-increment". These labels describe ordinary construction only:
    base Memory copies can still increment the count, and current counts do not determine destruction history.
    Returns ({class: {rule, source "dir/file.c:line" of memdescAddRef, function}}, {file: sha256})."""
    rules, files = {}, {}
    root = tree / KERNEL_SRC
    for p in sorted(root.rglob("*.c")):
        text = p.read_text(errors="replace")
        for m in re.finditer(r"\n(\w+Construct_IMPL)\s*\(\s*(\w+)\s*\*", text):
            a, b = _body(text, m.end())
            body = text[a:b]
            if "memConstructCommon" not in body or "memdescAddRef" not in body:
                continue
            cls = m.group(2)
            if cls in rules:
                raise SystemExit(f"{cls}: two constructors call memdescAddRef ({rules[cls]['source']}, {p})")
            line = text[:a + body.index("memdescAddRef")].count("\n") + 1
            rel = str(p.relative_to(root))
            rules[cls] = {"rule": "plus-one" if re.search(r"DupCount\s*(\+\+|\+=)", body) else "no-increment",
                          "source": f"{rel}:{line}", "function": m.group(1)}
            files[f"{KERNEL_SRC}/{rel}"] = hashlib.sha256(p.read_bytes()).hexdigest()
    if not rules:
        raise SystemExit(f"no constructor in {KERNEL_SRC} calls memConstructCommon and memdescAddRef: check the scan")
    return dict(sorted(rules.items())), files


# RM's calls that allocate the pages a descriptor describes (mem_desc.c memdescAlloc, memdescAllocList and their tagged
# forms, the heap and the PMA, video_mem.c's own): a constructor that calls one owns what it describes. Matched as text
# anywhere in the body, comments and other-aperture branches included: an error makes a class not a view, which keeps
# it an owner (as before the rule), never the other way
FB_ALLOCATORS = ("memdescAlloc", "memdescTagAlloc", "memdescAllocList", "memdescTagAllocList", "heapAlloc",
                 "pmaAllocatePages", "vidmemAllocResources", "_vidmemPmaAllocate")
_FB_DESCRIBE = re.compile(r"\bmemdescDescribe\s*\(\s*[^,()]+,\s*ADDR_FBMEM\b")
_FB_ALLOC = re.compile(r"\b(?:" + "|".join(FB_ALLOCATORS) + r")\s*\(")


def fb_view_classes(tree: Path) -> tuple[dict, dict]:
    """Find framebuffer views by matching driver constructor bodies.

    A matching constructor calls memdescDescribe with ADDR_FBMEM and
    memConstructCommon without calling a known framebuffer allocator. The
    descriptor can name a view of existing backing. Other constructor patterns
    can also share backing, so descriptor ownership alone cannot establish
    that a new allocation occurred.

    Return each class with its rule, source location and function, plus the
    SHA-256 hashes of the matched files.
    """
    views, files = {}, {}
    root = tree / KERNEL_SRC
    for p in sorted(root.rglob("*.c")):
        text = p.read_text(errors="replace")
        for m in re.finditer(r"\n(\w+Construct_IMPL)\s*\(\s*(\w+)\s*\*", text):
            a, b = _body(text, m.end())
            body = text[a:b]
            d = _FB_DESCRIBE.search(body)
            if not d or "memConstructCommon" not in body or _FB_ALLOC.search(body):
                continue
            cls = m.group(2)
            if cls in views:
                raise SystemExit(f"{cls}: two constructors describe FB without allocating ({views[cls]['source']}, {p})")
            line = text[:a + d.start()].count("\n") + 1
            rel = str(p.relative_to(root))
            views[cls] = {"rule": "fb-view", "source": f"{rel}:{line}", "function": m.group(1)}
            files[f"{KERNEL_SRC}/{rel}"] = hashlib.sha256(p.read_bytes()).hexdigest()
    if not views:
        raise SystemExit(f"no constructor in {KERNEL_SRC} describes FB without allocating (memdescDescribe ADDR_FBMEM "
                         "+ memConstructCommon): check the scan")
    return dict(sorted(views.items())), files


def nvoc_class_ids(tree: Path) -> tuple[dict[str, int], str, int]:
    """{class: id} from every `#define __nvoc_class_id_<Class> 0x...` in src/nvidia/generated/*.h (the headers repeat
    them under #ifndef guards; two values for one class stop the generator), one sha256 over (file, sha256) of the
    headers that define any, and how many headers that is."""
    ids: dict[str, int] = {}
    h = hashlib.sha256()
    n = 0
    for p in sorted((tree / GENERATED).glob("*.h")):
        text = p.read_text(errors="replace")
        found = re.findall(r"^#define\s+__nvoc_class_id_(\w+)\s+(0x[0-9a-fA-F]+)[uUlL]*\s*$", text, re.M)
        lines = re.findall(r"^#define\s+__nvoc_class_id_\w+\b.*$", text, re.M)
        if len(found) != len(lines):          # e.g. the `u` suffix R595 added: never drop a class silently
            bad = [ln for ln in lines if not re.match(r"#define\s+__nvoc_class_id_\w+\s+0x[0-9a-fA-F]+[uUlL]*\s*$", ln)]
            raise SystemExit(f"{p.name}: {len(lines) - len(found)} __nvoc_class_id_ defines not parsed: {bad[:3]}")
        if not found:
            continue
        n += 1
        h.update(f"{p.name}\0{hashlib.sha256(p.read_bytes()).hexdigest()}\n".encode())
        for cls, v in found:
            v = int(v, 16)
            if ids.setdefault(cls, v) != v:
                raise SystemExit(f"__nvoc_class_id_{cls}: {ids[cls]:#x} and {v:#x} ({p.name})")
    if not ids:
        raise SystemExit(f"no __nvoc_class_id_* define in {GENERATED}")
    return dict(sorted(ids.items())), h.hexdigest(), n


def gsp_wpr_meta(tree: Path, defines) -> tuple[str, dict[str, int]]:
    """main's WPR step: the one header under GSP_WPR_DIR that defines the magic, and its magic and revision through
    gsp_wpr_values. `defines(rel, name_re)` is main's."""
    wpr_h = defining_header(tree, GSP_WPR_DIR, GSP_WPR_NAMES[0])
    return wpr_h, gsp_wpr_values(defines(wpr_h, r"GSP_FW_WPR_META_(?:MAGIC|REVISION)"), wpr_h)


def gsp_wpr_values(wpr: dict, header: str) -> dict[str, int]:
    """The magic and revision facts compares KernelGsp.pWprMeta's page with: each an integer define
    of `header`, or the generator stops by name (a value it could not evaluate is never written)."""
    if not all(isinstance(wpr.get(n), int) for n in GSP_WPR_NAMES):
        raise SystemExit(f"{header}: {' / '.join(GSP_WPR_NAMES)} are not integer defines here ({wpr})")
    return {n: wpr[n] for n in GSP_WPR_NAMES}


def defining_header(tree: Path, under: str, name: str) -> str:
    """The one header under `under` that #defines `name`; none or several stop the generator. RM_PAGE_SIZE is in
    rm_page_size.h from R535 and virt_mem_allocator_common.h before; PMA_REGION_SIZE in phys_mem_allocator.h up to
    R575 and phys_mem_allocator_private.h from R580."""
    found = defining_headers(tree, under, (name,))[name]
    if len(found) != 1:
        raise SystemExit(f"{under}: {name} defined in {len(found)} headers {found}, expected 1")
    return found[0]


def defining_headers(tree: Path, under: str, names) -> dict[str, list[str]]:
    """{name: every header under `under` that #defines it (object-like)}, each header read once."""
    pats = {n: re.compile(rf"^\s*#\s*define\s+{n}\s", re.M) for n in names}
    found: dict[str, list[str]] = {n: [] for n in names}
    for f in sorted((tree / under).rglob("*.h")):
        text = f.read_text(errors="replace")
        for n, p in pats.items():
            if p.search(text):
                found[n].append(str(f.relative_to(tree)))
    return found


_NVBIT = re.compile(r"\bNVBIT(?:32|64)?\(\s*(\d+)\s*\)")
_CAST = re.compile(r"\(\s*NvU(?:8|16|32|64)\s*\)")
_CALL = re.compile(r"\b([A-Za-z_]\w*)\s*\(([^()]*)\)")        # a call whose arguments hold no parentheses


def _object_define(text: str, name: str) -> str | None:
    """Return the last active object-like definition, with inline comments treated as whitespace."""
    d = defines(text, re.escape(name)).get(name)
    return d[1] if d is not None and d[0] is None and d[1] else None


def _function_define(text: str, name: str) -> tuple[list[str], str] | None:
    """(parameters, replacement text) of the function-like macro `name`, by the same reader."""
    d = defines(text, re.escape(name)).get(name)
    return (d[0], d[1]) if d is not None and d[0] is not None and d[1] else None


def define_value(text: str, name: str, where: str, depth: int = 0) -> int:
    """The integer value of the object-like define `name` in one header's `text`, as the preprocessor computes it for
    the forms these headers use: NVBIT / NVBIT32 / NVBIT64(n); a call of a function-like macro the same header defines
    (its parameters replaced by the parenthesised arguments); names the same header defines. Anything else stops the
    generator, by name (never dropped without a word)."""
    if depth > 8:
        raise SystemExit(f"{where}: {name}: definitions nest deeper than 8")
    expr = _object_define(text, name)
    if expr is None:
        raise SystemExit(f"{where}: no `#define {name} <value>`")
    expr = _CAST.sub("", _NVBIT.sub(r"(1 << \1)", expr))
    for _ in range(8):
        m = _CALL.search(expr)
        if not m:
            break
        fn = _function_define(text, m.group(1))
        if fn is None:
            raise SystemExit(f"{where}: {name} = {expr!r}: {m.group(1)}() is not a macro this header defines")
        params, body = fn
        args = [x.strip() for x in m.group(2).split(",")]
        if len(args) != len(params):
            raise SystemExit(f"{where}: {name}: {m.group(1)} takes {len(params)} arguments, given {len(args)}")
        for p, x in zip(params, args):
            body = re.sub(rf"\b{re.escape(p)}\b", f"({x})", body)
        body = _CAST.sub("", _NVBIT.sub(r"(1 << \1)", body))
        expr = expr[:m.start()] + "(" + body + ")" + expr[m.end():]
    names = {}
    for n in set(re.findall(r"\b[A-Za-z_]\w*\b", expr)):
        names[n] = define_value(text, n, where, depth + 1)
    try:
        return safe_eval(expr, names)
    except (ValueError, SyntaxError) as e:
        raise SystemExit(f"{where}: {name} = {expr!r} cannot be evaluated: {e}")


# memdescCreate's sizing, as at every tag from 515 to 570 (mem_desc.c): the shapes the PageCount rule depends on
_CREATE_SHAPES = {
    "page_count": r"PageCount\s*=\s*\(\(allocSize\s*-\s*1\)\s*>>\s*RM_PAGE_SHIFT\)\s*\+\s*1\s*;",
    "contiguous": r"if\s*\(\s*PhysicallyContiguous\s*\)\s*\{\s*MdSize\s*=\s*sizeof\(MEMORY_DESCRIPTOR\)\s*;",
    "paged": r"MdSize\s*=\s*sizeof\(MEMORY_DESCRIPTOR\)\s*\+\s*\(\s*sizeof\(RmPhysAddr\)\s*\*\s*PageCount\s*\)\s*;",
    "stored": r"pMemDesc->PageCount\s*=\s*PageCount\s*;",
}
# a write of a descriptor's PageCount, in every C form: plain assignment (not `==`), compound assignment (+= -= *= /=
# %= &= |= ^= <<= >>=), and the increments (pre and post). Matching plain `=` only, a `+=` or
# `++` would pass as "no write" and the PageCount bound be derived without it.
_PAGECOUNT_WRITE = re.compile(r"\w+\s*->\s*PageCount\s*(?:(?:[-+*/%&|^]|<<|>>)?=(?!=)[^;]*|\+\+|--)\s*;"
                              r"|(?:\+\+|--)\s*\w+\s*->\s*PageCount\s*;")
# writes the shape audit cannot read by name: through a parenthesised or indexed pointer, or a struct member
# (`(*ppMemDesc)->PageCount = n`, `pArr[i]->PageCount += n`, `memDesc.PageCount = n`, `++(*pp)->PageCount`). Any
# such write stops the generator.
_PAGECOUNT_OTHER_WRITE = re.compile(r"(?:[)\]]\s*->|\.)\s*PageCount\s*(?:(?:[-+*/%&|^]|<<|>>)?=(?!=)|\+\+|--)"
                                    r"|(?:\+\+|--)\s*[^;\s]*(?:[)\]]\s*->|\.)\s*PageCount\b")
# every later write of a descriptor's PageCount (mem_desc.c, whitespace removed) the audit found to stay within the
# allocated entries and to cover what a walk of Size + PteAdjust reads; any other stops the generator
_REWRITES = {
    "alloc_fb": r"pMemDesc->PageCount=\(\(pMemDesc->Size\+pMemDesc->PteAdjust\+(?:pMemDesc->pageArrayGranularity|"
                r"RM_PAGE_SIZE)-1\)>>(?:BIT_IDX_32\(pMemDesc->pageArrayGranularity\)|RM_PAGE_SHIFT)\);",
    "free_actual": r"pMemDesc->PageCount=\(\(pMemDesc->ActualSize\+(?:pMemDesc->pageArrayGranularity|RM_PAGE_SIZE)-1\)"
                   r">>(?:BIT_IDX_64\(pMemDesc->pageArrayGranularity\)|RM_PAGE_SHIFT)\);",
    "free_restore": r"pMemDesc->PageCount=\(\(oldSize\+(?:pMemDesc->pageArrayGranularity|RM_PAGE_SIZE)-1\)"
                    r">>(?:BIT_IDX_64\(pMemDesc->pageArrayGranularity\)|RM_PAGE_SHIFT)\);",
    "describe": r"pMemDesc->PageCount=\(\(Size\+pMemDesc->PteAdjust\+RM_PAGE_SIZE-1\)>>RM_PAGE_SHIFT\);",
}


def pte_array_bound(tree: Path) -> tuple[dict, list[str]]:
    """What bounds the _pteArray walk at this tag, and the files it read. Where MEMORY_DESCRIPTOR has pageArraySize
    (570.133.07 on) that member does. Before, memdescCreate allocates the same entries (PageCount + 1, 1 when
    contiguous) but stores no count; the walk is then bounded by the current PageCount, which holds only if: the
    sizing is memdescCreate's known shape; every later PageCount write is one of the audited ones (mem_desc.c) and
    nothing outside mem_desc.c writes it; and nothing clears PHYSICALLY_CONTIGUOUS after create (memdescSetContiguity
    has no caller). Any other shape stops the generator rather than derive a bound it cannot vouch for."""
    md_h = (tree / MEMDESC_H).read_text(errors="replace")
    st = re.search(r"\bstruct\s+MEMORY_DESCRIPTOR\s*\{", md_h)
    if not st:
        raise SystemExit(f"{MEMDESC_H}: struct MEMORY_DESCRIPTOR not found")
    a, b = _body(md_h, st.start())
    c = (tree / MEMDESC_C).read_text(errors="replace")
    line = lambda pos: c[:pos].count("\n") + 1                     # noqa: E731
    name = MEMDESC_C.rsplit("/", 1)[1]
    if re.search(r"\bpageArraySize\s*;", md_h[a:b]):
        m = re.search(r"pageArraySize\s*=\s*PageCount\s*\+\s*1\s*;", c)
        if not m:
            raise SystemExit(f"{MEMDESC_C}: MEMORY_DESCRIPTOR has pageArraySize but memdescCreate does not set it to "
                             "PageCount + 1")
        return {"field": "pageArraySize", "source": f"{name}:{line(m.start())}"}, [MEMDESC_H, MEMDESC_C]
    cm = re.search(r"\nmemdescCreate\s*\(", c)
    if not cm:
        raise SystemExit(f"{MEMDESC_C}: memdescCreate not found")
    ca, cb = _body(c, cm.end())
    sources = {}
    for key, pat in _CREATE_SHAPES.items():
        m = re.search(pat, c[ca:cb])
        if not m:
            raise SystemExit(f"{MEMDESC_C}: memdescCreate has no `{key}` of the shape the PageCount rule needs")
        sources[key] = f"{name}:{line(ca + m.start())}"
    rewrites = []
    for m in _PAGECOUNT_WRITE.finditer(c):
        if ca <= m.start() <= cb:
            continue
        text = re.sub(r"\s+", "", m.group(0))
        kind = next((k for k, pat in _REWRITES.items() if re.fullmatch(pat, text)), None)
        if kind is None:
            raise SystemExit(f"{MEMDESC_C}:{line(m.start())}: a PageCount write the rule was not audited for: {text}")
        rewrites.append(f"{name}:{line(m.start())} {kind}")
    m = _PAGECOUNT_OTHER_WRITE.search(c)
    if m:
        text = " ".join(c[m.start():c.find(";", m.start()) + 1].split())
        raise SystemExit(f"{MEMDESC_C}:{line(m.start())}: a PageCount write the rule was not audited for: {text}")
    read = [MEMDESC_H, MEMDESC_C]
    for f in sorted((tree / "src/nvidia").rglob("*.[ch]")):
        rel = str(f.relative_to(tree))
        t = f.read_text(errors="replace")
        if rel != MEMDESC_C and (_PAGECOUNT_WRITE.search(t) or _PAGECOUNT_OTHER_WRITE.search(t)):
            raise SystemExit(f"{rel}: writes a descriptor's PageCount outside mem_desc.c")
        for m in re.finditer(r"memdescSetContiguity\s*\(", t):
            ln = t[t.rfind("\n", 0, m.start()) + 1:t.find("\n", m.start())]
            if re.match(r"\s*(?://|\*|/\*)", ln) or re.match(r"\s*void\s+memdescSetContiguity\s*\(", ln):
                continue
            raise SystemExit(f"{rel}: calls memdescSetContiguity, which can clear PHYSICALLY_CONTIGUOUS after create")
    sources["rewrites"] = rewrites
    sources["contiguity"] = "memdescSetContiguity has no caller in src/nvidia"
    return {"rule": "PageCount", "sources": sources}, read


def rm_page_header(tree: Path) -> str:
    return defining_header(tree, RM_PAGE_SIZE_DIR, "RM_PAGE_SIZE")


def by_value(defs: dict, prefix: str, what: str) -> dict[int, str]:
    """Map integer values to names without the prefix. Reject duplicate values."""
    out: dict[int, str] = {}
    for k, v in sorted(defs.items()):
        if k.startswith(prefix) and isinstance(v, int):
            if v in out:
                raise SystemExit(f"{what}: {prefix}{out[v]} and {k} share the value {v}")
            out[v] = k[len(prefix):]
    return out


def chip_hal(path: Path) -> tuple[list[dict], list[dict]]:
    """__nvoc_init_halspec_ChipHal(arch, impl, hidrev): one `// NAME` comment and `if(arch == A && impl == I)
    { __nvoc_HalVarIdx = N; }` per chip; from R580 also `if(arch == A && impl == I && hidrev == H)` (Tegra display,
    arch 0 impl 0). Returns (the (arch, impl) rows, the hidrev rows). Every branch must parse as one or the other."""
    text = path.read_text(errors="replace")
    m = re.search(r"void\s+__nvoc_init_halspec_ChipHal\s*\([^)]*\)\s*\{(.*?)\n\}", text, re.S)
    if not m:
        raise SystemExit(f"{path}: __nvoc_init_halspec_ChipHal not found")
    body = m.group(1)
    rows, hid = [], []
    for n, a, i, h, x in re.findall(
            r"//\s*(\w+)\s*\n\s*(?:else\s+)?if\s*\(\s*arch\s*==\s*(0x[0-9A-Fa-f]+)\s*&&\s*impl\s*==\s*(0x[0-9A-Fa-f]+)"
            r"\s*(?:&&\s*hidrev\s*==\s*(0x[0-9A-Fa-f]+)\s*)?\)\s*\{\s*pChipHal->__nvoc_HalVarIdx\s*=\s*(\d+)\s*;\s*\}", body):
        row = {"name": n, "arch": int(a, 16), "impl": int(i, 16), "hal_var_idx": int(x)}
        if h:
            hid.append({**row, "hidrev": int(h, 16)})
        else:
            rows.append(row)
    branches = len(re.findall(r"\bif\s*\(", body))
    if not rows or len(rows) + len(hid) != branches:
        raise SystemExit(f"{path}: parsed {len(rows) + len(hid)} of {branches} ChipHal branches")
    for k in ("name", "hal_var_idx"):
        if len({r[k] for r in rows + hid}) != len(rows) + len(hid):
            raise SystemExit(f"{path}: duplicate {k} in the ChipHal table")
    if len({(r["arch"], r["impl"]) for r in rows}) != len(rows):
        raise SystemExit(f"{path}: two chips share (arch, impl)")
    if len({(r["arch"], r["impl"], r["hidrev"]) for r in hid}) != len(hid):
        raise SystemExit(f"{path}: two chips share (arch, impl, hidrev)")
    if {(r["arch"], r["impl"]) for r in hid} & {(r["arch"], r["impl"]) for r in rows}:
        raise SystemExit(f"{path}: an (arch, impl) is decided both with and without hidrev")
    return rows, hid


def readme_gpus(path: Path) -> list[dict]:
    """The README's "Compatible GPUs" table: product name, PCI device id and, when listed, subsystem vendor and
    subsystem device ids (the README: "the first is the PCI Device ID, the second is the PCI Subsystem Vendor ID, and
    the third is the PCI Subsystem Device ID")."""
    text = path.read_text(errors="replace")
    i = text.find("## Compatible GPUs")
    if i < 0:
        raise SystemExit(f"{path}: no '## Compatible GPUs' section")
    sec = text[i:]
    nxt = re.search(r"^## ", sec[3:], re.M)
    sec = sec[:nxt.start() + 3] if nxt else sec
    if "the second is the PCI Subsystem Vendor ID" not in " ".join(sec.split()):
        raise SystemExit(f"{path}: the Compatible GPUs table no longer says its column order")
    out = []
    for line in sec.splitlines():
        m = re.match(r"^\|\s*(.+?)\s*\|\s*([0-9A-Fa-f]{4})(?:\s+([0-9A-Fa-f]{4})\s+([0-9A-Fa-f]{4}))?\s*\|\s*$", line)
        if m:
            out.append({"name": m.group(1), "device": int(m.group(2), 16),
                        "subsystem_vendor": int(m.group(3), 16) if m.group(3) else None,
                        "subsystem": int(m.group(4), 16) if m.group(4) else None})
        elif line.startswith("|") and "---" not in line and "Product Name" not in line:
            raise SystemExit(f"{path}: Compatible GPUs row not understood: {line!r}")
    if not out:
        raise SystemExit(f"{path}: Compatible GPUs table is empty")
    return out


def chips_released(path: Path) -> list[dict]:
    """sChipsReleased[]: { devID, subSystemID, subSystemVendorID, name } (the CHIPS_RELEASED field order)."""
    text = path.read_text(errors="replace")
    if not re.search(r"unsigned short devID;\s*unsigned short subSystemID;\s*unsigned short subSystemVendorID;\s*"
                     r"const char \*name;", text):
        raise SystemExit(f"{path}: CHIPS_RELEASED is no longer (devID, subSystemID, subSystemVendorID, name)")
    body = text[text.index("sChipsReleased[]"):]
    body = body[body.index("{") + 1:body.index("};")]                  # the rows, without the array's own brace
    rows = [{"device": int(d, 16), "subsystem": int(s, 16), "subsystem_vendor": int(v, 16), "name": n}
            for d, s, v, n in re.findall(r'\{\s*0x([0-9A-Fa-f]+),\s*0x([0-9A-Fa-f]+),\s*0x([0-9A-Fa-f]+),\s*'
                                         r'"((?:[^"\\]|\\.)*)"\s*\}', body)]
    if len(rows) != body.count("{"):
        raise SystemExit(f"{path}: parsed {len(rows)} of {body.count('{')} sChipsReleased rows")
    return rows


def fields(defs: dict, prefix: str, names, spelled: dict | None = None) -> dict[str, list[int]]:
    """{name: [hi, lo]} of the hi:lo fields prefix+name. Where the header spells a field with a suffix instead (one
    hi:lo field prefix+name_<suffix> and no prefix+name in force: 560.35.03's nv_ref.h has
    NV_PMC_BOOT_42_ARCHITECTURE_NEW under `#if BUG_4574714_TEMPORARY_WAR`, and RM reads that one,
    gpuGetArchitectureFromPmcBoot42), that one is taken and recorded in `spelled`; none or several stop the generator."""
    out = {}
    for n in names:
        v = defs.get(prefix + n)
        if not isinstance(v, tuple):
            alts = sorted(k for k, x in defs.items() if k.startswith(f"{prefix}{n}_") and isinstance(x, tuple))
            if len(alts) != 1:
                raise SystemExit(f"{prefix}{n} is not a hi:lo field at this tag"
                                 + (f" (hi:lo fields spelled {alts})" if alts else ""))
            v = defs[alts[0]]
            if spelled is not None:
                spelled[prefix + n] = alts[0]
        out[n] = list(v)
    return out


def default_pte_kind(defs: dict, absent: dict) -> int | None:
    """Return RM_DEFAULT_PTE_KIND or record its absence and return None."""
    v = defs.get("RM_DEFAULT_PTE_KIND")
    if isinstance(v, int):
        return v
    absent["rm_default_pte_kind"] = f"RM_DEFAULT_PTE_KIND is not an integer define in {MEMMGR_H} at this tag ({v!r})"
    return None


def nvbit_defines(path: Path, prefix: str) -> dict[str, int]:
    out = {}
    for m in re.finditer(rf"#define\s+({prefix}\w+)\s+NVBIT(?:64)?\((\d+)\)", path.read_text(errors="replace")):
        out[m.group(1)] = int(m.group(2))
    return out


def fields_with_values(defs: dict, prefix: str) -> dict[str, dict]:
    """NVOS32_ATTR_<FIELD> hi:lo plus NVOS32_ATTR_<FIELD>_<VALUE> ints; longest field name wins a value."""
    fields = {k[len(prefix):]: {"hi": v[0], "lo": v[1], "values": {}} for k, v in defs.items()
              if k.startswith(prefix) and isinstance(v, tuple)}
    names = sorted(fields, key=len, reverse=True)
    for k, v in defs.items():
        if not k.startswith(prefix) or not isinstance(v, int):
            continue
        rest = k[len(prefix):]
        if rest.endswith(("_LOW_FIELD", "_HIGH_FIELD")):     # bit positions (e.g. FORMAT_LOW_FIELD 16), not values
            continue
        for f in names:
            if rest.startswith(f + "_"):
                fields[f]["values"][rest[len(f) + 1:]] = v
                break
    return fields


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("tree")
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--commit", help="the tag's commit, when the tree is not a git checkout (it is never left "
                    "empty silently)")
    args = ap.parse_args(argv)
    tree = Path(args.tree)
    inputs = {}
    unparsed: dict[str, list[str]] = {}
    absent: dict[str, str] = {}          # what this tag does not ship, by output key: never filled from another tag

    def defines(rel: str, name_re: str = r"NV_\w+") -> dict:
        """Keep the names that parse_defines could not evaluate."""
        lost: list[str] = []
        d = parse_defines(note(rel), name_re, lost)
        if lost:
            unparsed.setdefault(rel, []).extend(lost)
        return d

    def note(rel: str) -> Path:
        p = tree / rel
        inputs[rel] = hashlib.sha256(p.read_bytes()).hexdigest()
        return p

    tag = re.search(r"^NVIDIA_VERSION\s*=\s*(\S+)", (tree / "version.mk").read_text(), re.M).group(1)
    r = subprocess.run(["git", "-C", str(tree), "rev-parse", "HEAD"], capture_output=True, text=True)
    commit = r.stdout.strip() if r.returncode == 0 else None
    if args.commit and commit and args.commit != commit:
        raise SystemExit(f"--commit {args.commit} but the checkout is at {commit}")
    commit = commit or args.commit
    if not commit:
        raise SystemExit(f"{tree} is not a git checkout: give the tag's commit with --commit")

    md = note(MEMDESC_H)
    aspace = by_value(defines(MEMDESC_H, r"ADDR_\w+"), "ADDR_", "NV_ADDRESS_SPACE")
    missing = [a for a in APERTURES_NEEDED if a not in aspace.values()]
    if missing or unparsed.get(MEMDESC_H):
        raise SystemExit(f"{MEMDESC_H}: ADDR_* missing {missing}, not evaluated {unparsed.get(MEMDESC_H)} (the walk "
                         "branches on every aperture in APERTURES_NEEDED)")
    if not re.search(r"typedef\s+NvU32\s+NV_ADDRESS_SPACE\s*;", md.read_text(errors="replace")):
        raise SystemExit("NV_ADDRESS_SPACE is no longer a typedef NvU32 at this tag: check whether it reached DWARF")
    memdesc_flags = nvbit_defines(md, "MEMDESC_FLAGS_")
    if "MEMDESC_FLAGS_PHYSICALLY_CONTIGUOUS" not in memdesc_flags:     # the one flag the walk reads
        raise SystemExit(f"{MEMDESC_H}: MEMDESC_FLAGS_PHYSICALLY_CONTIGUOUS is not an NVBIT/NVBIT64 define here: the "
                         "walk needs its bit; read how this tag defines it before generating")

    nv = defines(NVOS_H, r"NVOS32_\w+")
    types = by_value(nv, "NVOS32_TYPE_", "NVOS32_TYPE")
    attr = fields_with_values(nv, "NVOS32_ATTR_")
    attr2 = fields_with_values(nv, "NVOS32_ATTR2_")

    kinds = {}
    for fam, rel in KIND_HEADERS.items():
        if not (tree / rel).exists():
            absent[f"pte_kind.{fam}"] = f"no {rel} at this tag"
            continue
        kinds[fam] = by_value(defines(rel), "NV_MMU_PTE_KIND_", f"PTE kinds ({fam})")
    if "turing+" not in kinds:
        raise SystemExit(f"{KIND_HEADERS['turing+']}: the Turing+ PTE kinds are needed at every tag")
    default_kind = default_pte_kind(defines(MEMMGR_H, r"RM_DEFAULT_PTE_KIND"), absent)

    pmad = defines(PMA_MAP_H, r"(?:PMA_|MAP_IDX_|STATE_FREE)\w*")
    pmad.update(defines(defining_header(tree, PMA_DIR, "PMA_REGION_SIZE"), r"PMA_REGION_SIZE"))
    if not isinstance(pmad.get("PMA_BITS_PER_PAGE"), int):       # defined as STATE + ATTRIB
        pmad["PMA_BITS_PER_PAGE"] = pmad["PMA_STATE_BITS_PER_PAGE"] + pmad["PMA_ATTRIB_BITS_PER_PAGE"]
        lost = unparsed.get(PMA_MAP_H, [])
        if "PMA_BITS_PER_PAGE" in lost:                                 # evaluated here from its definition
            lost.remove("PMA_BITS_PER_PAGE")
            if not lost:
                del unparsed[PMA_MAP_H]
    pma = {k: v for k, v in sorted(pmad.items()) if isinstance(v, int) and (
        k.startswith(("MAP_IDX_", "PMA_GRANULARITY", "PMA_PAGE_SHIFT", "PMA_REGION_SIZE")) or
        k in ("PMA_STATE_BITS_PER_PAGE", "PMA_ATTRIB_BITS_PER_PAGE", "PMA_BITS_PER_PAGE", "STATE_FREE"))}
    for need in ("PMA_GRANULARITY", "PMA_BITS_PER_PAGE", "MAP_IDX_ALLOC_UNPIN", "MAP_IDX_ALLOC_PIN",
                 "PMA_REGION_SIZE"):                # all five read by vol/pma.py, which raises without them
        if need not in pma:
            raise SystemExit(f"{need} not found in {PMA_MAP_H} or {PMA_DIR}")

    # ---- GPU identity
    chips, chips_hidrev = chip_hal(note(CHIPS2HALSPEC_C))
    ref = defines(NV_REF_H, r"NV_(?:PMC_BOOT_42|CONFIG_PCI_NV_0|CONFIG_PCI_NV_11)_\w+")
    spelled: dict[str, str] = {}
    boot42 = fields(ref, "NV_PMC_BOOT_42_", BOOT42_FIELDS, spelled)
    pci_config = {k: v for prefix, names in PCI_FIELDS.items() for k, v in fields(ref, prefix, names, spelled).items()}
    busdevice = fields(defines(GPU_NVOC_H, r"NVGPU_BUSDEVICE_\w+"), "NVGPU_BUSDEVICE_", BUSDEVICE_FIELDS, spelled)
    invalid_id = defines(CTRL0000GPU_H, r"NV0000_CTRL_GPU_INVALID_ID").get("NV0000_CTRL_GPU_INVALID_ID")
    if not isinstance(invalid_id, int):
        raise SystemExit(f"NV0000_CTRL_GPU_INVALID_ID not found in {CTRL0000GPU_H}")
    readme = readme_gpus(note(README))
    released = chips_released(note(NAMES_H))
    devices = {r["device"] for r in readme}
    rm_rows = [r for r in released if r["device"] in devices]
    rm_keys = {(r["device"], r["subsystem_vendor"] or 0, r["subsystem"] or 0, r["name"]) for r in rm_rows}
    readme_missing = [r for r in readme if (r["device"], r["subsystem_vendor"] or 0, r["subsystem"] or 0, r["name"])
                      not in rm_keys]

    mdc = note(MEMDESC_C).read_text(errors="replace")
    sm = list(re.finditer(r"if\s*\(\s*MdSize\s*>\s*(0x[0-9a-fA-F]+)U?L*\s*\)", mdc))
    if len(sm) != 1:
        raise SystemExit(f"{MEMDESC_C}: {len(sm)} `if (MdSize > ...)` limits, expected 1")
    md_size_max = {"value": int(sm[0].group(1), 16),
                   "source": f"{MEMDESC_C.rsplit('/', 1)[1]}:{mdc[:sm[0].start()].count(chr(10)) + 1}"}

    page_h = [rm_page_header(tree)]
    rm_page = defines(page_h[0], r"RM_PAGE_(?:SIZE|SHIFT)")
    if not (isinstance(rm_page.get("RM_PAGE_SIZE"), int) and isinstance(rm_page.get("RM_PAGE_SHIFT"), int)
            and rm_page["RM_PAGE_SIZE"] == 1 << rm_page["RM_PAGE_SHIFT"]):
        raise SystemExit(f"{page_h[0]}: RM_PAGE_SIZE / RM_PAGE_SHIFT not found or not consistent ({rm_page})")
    bound, bound_files = pte_array_bound(tree)
    for rel in bound_files:
        note(rel)
    class_ids, class_ids_sha, class_ids_files = nvoc_class_ids(tree)
    inputs[CLASS_IDS_KEY] = class_ids_sha

    rs = defines(RS_CLIENT_H, r"RS_UNIQUE_HANDLE_\w+")
    if not all(isinstance(rs.get(f"RS_UNIQUE_HANDLE_{k}"), int) for k in ("BASE", "RANGE")):
        raise SystemExit(f"RS_UNIQUE_HANDLE_BASE / _RANGE not found in {RS_CLIENT_H}")
    rules, rule_files = dupcount_rules(tree)
    inputs.update(rule_files)
    views, view_files = fb_view_classes(tree)
    inputs.update(view_files)

    # ---- the GSP firmware's WPR metadata: the magic and revision KernelGsp.pWprMeta's page holds
    wpr_h, wpr = gsp_wpr_meta(tree, defines)

    out = {
        "schema": "nvforensics-rm-tables/1", "tag": tag, "commit": commit,
        "generator": "tools/rm_tables/gen_rm_tables.py",
        "inputs_sha256": dict(sorted(inputs.items())),
        "address_space": {str(k): v for k, v in sorted(aspace.items())},
        "memdesc_size_max": md_size_max,
        "pte_array_bound": bound,
        "rm_page_size": rm_page["RM_PAGE_SIZE"],
        "nvoc_class_ids": {k: v for k, v in class_ids.items()},
        "rs_unique_handle": {"base": rs["RS_UNIQUE_HANDLE_BASE"], "range": rs["RS_UNIQUE_HANDLE_RANGE"]},
        "dupcount_rules": rules,
        "fb_view_classes": views,
        "memdesc_flags_bit": dict(sorted(memdesc_flags.items())),
        "nvos32_type": {str(k): v for k, v in sorted(types.items())},
        "nvos32_attr": attr, "nvos32_attr2": attr2,
        "pte_kind": {fam: {str(k): v for k, v in t.items()} for fam, t in kinds.items()},
        "rm_default_pte_kind": default_kind,
        "pma": pma,
        "chip_hal": chips,
        "chip_hal_hidrev": chips_hidrev,
        "pmc_boot_42": boot42,
        "pci_config": pci_config,
        "busdevice": busdevice,
        **({"spelled": dict(sorted(spelled.items()))} if spelled else {}),
        "gpu_invalid_id": invalid_id,
        "pci_names": {
            "scope": "sChipsReleased rows whose device id the README's Compatible GPUs table lists",
            "rm": [[r["device"], r["subsystem_vendor"], r["subsystem"], r["name"]] for r in rm_rows],
            "readme": [[r["device"], r["subsystem_vendor"], r["subsystem"], r["name"]] for r in readme],
            "readme_rows_not_in_rm": len(readme_missing),
        },
        "gsp_wpr_meta": {**{n: wpr[n] for n in GSP_WPR_NAMES}, "header": wpr_h},
        "unparsed":{k: sorted(v) for k, v in sorted(unparsed.items())},
        "absent": dict(sorted(absent.items())),
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    # one line per name-table row (indent=1 would spend six lines on each of ~1,800 rows)
    shell = {**out, "pci_names": {**out["pci_names"], "rm": "@RM@", "readme": "@README@"}}
    text = json.dumps(shell, indent=1)
    for key, mark in (("rm", '"@RM@"'), ("readme", '"@README@"')):
        rows = ",\n".join("   " + json.dumps(r, ensure_ascii=False) for r in out["pci_names"][key])
        text = text.replace(mark, "[\n" + rows + "\n  ]")
    if json.loads(text) != out:
        raise SystemExit("compact rendering of pci_names changed the content")
    Path(args.out).write_text(text + "\n")
    print(f"{args.out}: tag {tag}; address spaces {len(aspace)}, memdesc flags {len(memdesc_flags)}, "
          f"types {len(types)}, ATTR fields {len(attr)}, ATTR2 fields {len(attr2)}, "
          f"kinds {', '.join(f'{k} {len(v)}' for k, v in kinds.items())}; chips {len(chips)}, PCI names: "
          f"{len(readme)} README rows ({len(devices)} device ids, {len(readme_missing)} not in sChipsReleased), "
          f"{len(rm_rows)} sChipsReleased rows for those ids; NVOC class ids {len(class_ids)} from {class_ids_files} "
          f"headers; FB view classes {', '.join(views)}; GSP WPR meta magic {wpr[GSP_WPR_NAMES[0]]:#x} revision {wpr[GSP_WPR_NAMES[1]]} ({wpr_h})")
    return 0


if __name__ == "__main__":
    sys.exit(main())
