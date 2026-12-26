"""Who and what a capture is, from values already read out of it: the boot it belongs to, the driver build loaded, and
whether an nvidia ISF describes that build. No reading here and no Volatility import; the plugin `linux.nvidia.info`
reads the values through Volatility's own module list and kernel objects and hands them in.

    boot_id(raw16)                          /proc/sys/kernel/random/boot_id as the kernel prints it, or None
    driver_version(nvrm_id)                 "570.133.07" out of the module's NVRM_ID string
    driver_build(nvrm_id)                   {flavor: open | closed, arch, version, build} out of the same string
    isf_agreement(isf, runtime, sections, regions=)   does the ISF put each symbol where the loaded module has it?
    segment_truncation(segments, size)      RAM_IMAGE_TRUNCATED: a LiME image / ELF core ends inside a segment it declares
    kernel_isf_releases(names)              the releases a kernel ISF's vmlinux / System.map sources name
    kernel_isf_mismatch(names, release)     KERNEL_ISF_MISMATCH: the kernel ISF names another release than uname's

The ISF check rests on how dwarf2json reads a kernel module: `nvidia.ko` is a relocatable object, so a symbol's address
in the ISF is its st_value, an offset into its own ELF section. The kernel loads each section at a base it records in
`module.sect_attrs` (/sys/module/nvidia/sections/*) and keeps the module's symbol table with absolute addresses
(`module.kallsyms`, what /proc/kallsyms prints). A symbol agrees when its runtime address minus the base of the section
that holds it (the highest section base at or below the address) equals the ISF's offset; matching any other
section's base would be a coincidence, and over ~19,000 symbols coincidences happen. An ISF built from this exact module agrees for every symbol it shares
with the module; one built from other sources or another build disagrees wherever the layout moved.

sect_attrs gives section bases, not sizes. The next section's base bounds a section from above (the bisect), but the
last section of a memory region has no next base: a symbol whose offset runs past that section's end would still
"agree". The module's memory regions (`module.mem[MOD_*]` on 6.4+, core_layout/init_layout before: base
and size) close that: a section ends, at the latest, where the region holding its base ends.
"""
from __future__ import annotations

import bisect
import os
import re
import uuid
from collections import Counter
from typing import Mapping

_VERSION = re.compile(r"\b(\d{3}\.\d{1,3}(?:\.\d{1,3})?)\b")
# The open modules name themselves "NVIDIA UNIX Open Kernel Module for <arch>  <version>  Release Build  (<builder>)"
# (src/nvidia/Makefile, GENERATE_NVIDSTRING); NVIDIA's closed module "NVIDIA UNIX <arch> Kernel Module  <version>
# <date>", with no build type or builder. "Open Kernel Module" is the open module even without "for <arch>" (its arch
# is then unknown): "Open" is never read as a closed module's arch.
_BUILD = re.compile(r"NVIDIA UNIX (?:(?P<open>Open) Kernel Module(?: for (?P<oarch>\S+))?|(?!Open\s)(?P<carch>\S+) "
                    r"Kernel Module)\s+(?P<version>\d{3}\.\d{1,3}(?:\.\d{1,3})?)(?:\s+(?P<build>\w+) Build)?")


def boot_id(raw: bytes) -> str | None:
    """The kernel's boot UUID (random.c sysctl_bootid, printed with %pU); None when never generated (all zero)."""
    if len(raw) != 16:
        raise ValueError("boot_id: need 16 bytes")
    return None if not any(raw) else str(uuid.UUID(bytes=bytes(raw)))


def driver_version(nvrm_id: str | None) -> str | None:
    """The driver version in an NVRM_ID string ("NVRM version: NVIDIA UNIX Open Kernel Module for x86_64  570.133.07
    Release Build ..."), or None."""
    if not nvrm_id:
        return None
    m = _VERSION.search(nvrm_id.split("Module", 1)[-1])
    return m.group(1) if m else None


def driver_build(nvrm_id: str | None) -> dict | None:
    """{"flavor": "open" or "closed", "arch" (None when the open module's string names none), "version", "build"
    (Release, Debug, ...; None for the closed module)} from an NVRM_ID string, or None when it names neither module."""
    m = _BUILD.search(nvrm_id or "")
    if m is None:
        return None
    return {"flavor": "open" if m["open"] else "closed", "arch": m["oarch"] or m["carch"], "version": m["version"],
            "build": m["build"]}


class ModuleSymbolBudgetExceeded(ValueError):
    """The image declares more module symbols than the traversal work budget permits."""


def unique_names(pairs) -> dict[str, int]:
    """name -> address for names that occur once (a module's symbol table repeats file-local names)."""
    pairs = list(pairs)
    n = Counter(name for name, _ in pairs)
    return {name: addr for name, addr in pairs if n[name] == 1}


def isf_agreement(isf: Mapping[str, int], runtime: Mapping[str, int], sections: Mapping[str, int],
                  anchors=(), regions: Mapping[str, tuple[int, int]] | None = None) -> dict:
    """Compare an ISF's section offsets with a loaded module's symbols.

    isf       name -> ISF address (a section offset, for a module ISF)
    runtime   name -> absolute address in the module (names unique in its symbol table)
    sections  section name -> load address (module.sect_attrs)
    anchors   names to report one by one (the globals a plugin reads)
    regions   region name -> (base, size) (module.mem): a symbol at or past the end of the region holding its
              section's base does not agree. None: not checked (bounds are then "not checked").

    Returns matched (names in both), agree, disagree, per_section {section: agreeing symbols}, bounds {checked,
    past_end (symbols whose offset fits the section base but lie past its region), no_region (agreeing symbols whose
    section base is in no region: unbounded)}, and for each anchor its runtime address, ISF offset, the section it
    agrees in (or None) and agree True/False/None (None: not in both).
    """
    by_base: dict[int, list[str]] = {}
    for name, base in sections.items():
        by_base.setdefault(base, []).append(name)

    bases = sorted(by_base)
    ends: dict[int, int | None] = {}
    if regions is not None:
        for base in bases:
            hold = [b + n for b, n in regions.values() if b <= base < b + n]
            ends[base] = min(hold) if hold else None
    past: set[str] = set()
    unbounded: set[str] = set()

    def where(name: str) -> str | None:
        i = bisect.bisect_right(bases, runtime[name]) - 1
        if i < 0 or runtime[name] - isf[name] != bases[i]:
            return None
        if regions is not None:
            end = ends[bases[i]]
            if end is None:
                unbounded.add(name)
            elif runtime[name] >= end:
                past.add(name)
                return None
        return min(by_base[bases[i]])

    matched = sorted(set(isf) & set(runtime))
    per: Counter = Counter()
    agree = 0
    for name in matched:
        sec = where(name)
        if sec is not None:
            agree += 1
            per[sec] += 1
    out_anchors = {}
    for a in anchors:
        if a in isf and a in runtime:
            sec = where(a)
            out_anchors[a] = {"runtime": runtime[a], "isf": isf[a], "section": sec, "agree": sec is not None}
        else:
            out_anchors[a] = {"runtime": runtime.get(a), "isf": isf.get(a), "section": None, "agree": None}
    return {"matched": len(matched), "agree": agree, "disagree": len(matched) - agree,
            "per_section": dict(sorted(per.items(), key=lambda kv: (-kv[1], kv[0]))),
            "bounds": {"checked": regions is not None, "past_end": len(past), "no_region": len(unbounded)},
            "anchors": out_anchors}


# ---------------------------------------------------------------------- the RAM image and the kernel ISF
def segment_truncation(segments, file_size: int, fmt: str = "LiME"):
    """A segmented RAM image cut short: segments as (physical start, file offset, length in the file), the size of the
    file they are read from (Volatility's base layer: decompressed when the image is .gz/.xz/.bz2). The first segment
    the file ends inside (or before) is named with the bytes of it the file does not hold; None when every declared
    segment is whole. Used for LiME and ELF cores (`fmt` names which); an AVML image cut short never reaches here
    under Volatility 2.28.2 (AVMLLayer refuses it or does not return), nor does a cut .gz stream: LIMITS. A cut that
    falls exactly between segments, or inside a header, leaves nothing here to compare: LIMITS. (The kernel's max_pfn
    is not a reference: device-private memory, nvidia-uvm's HMM among it, raised it on kernels without upstream
    7170130e4c72, and avml drops all-zero chunks.)"""
    from .anomalies import coded
    for start, off, length in segments:
        if off + length > file_size:
            held = max(0, file_size - off)
            return coded("RAM_IMAGE_TRUNCATED", f"the RAM image ends at {file_size:#x}, inside the {fmt} segment for "
                         f"physical [{start:#x}, {start + length:#x}): {length - held:#x} bytes of it are not in the "
                         "file and read as unreadable")
    return None


_RELEASE = re.compile(r"\d+\.\d+(?:\.\d+)?[\w.+~-]*")
_KERNEL_SOURCE = re.compile(r"^(vmlinu[xz]|System\.map)")


def _names_release(release: str, name: str) -> bool:
    """`name`'s release is `release`, whole: equal, or followed only by a file suffix (`.debug`); never a prefix of a
    longer release (6.8.0-10 is not 6.8.0-107; 6.8.0 is not 6.8.0-107-generic)."""
    m = _RELEASE.search(name)
    if m is None:
        return False
    token = m.group(0)
    return token == release or (token.startswith(release) and re.match(r"\.[A-Za-z]", token[len(release):]) is not None)


def kernel_isf_releases(source_names) -> list[str]:
    """The releases the kernel ISF's kernel sources name: dwarf2json's `vmlinux-<release>` / `vmlinuz-<release>` /
    `System.map-<release>` (base names, paths stripped); any other source (a module, a package file) is not read."""
    kernel = [os.path.basename(str(n)) for n in source_names or () if _KERNEL_SOURCE.match(os.path.basename(str(n)))]
    return sorted({m.group(0) for n in kernel for m in [_RELEASE.search(n)] if m})


def kernel_isf_mismatch(source_names, release: str | None):
    """The kernel ISF describes another kernel: the release its kernel symbol sources name (dwarf2json's
    `vmlinux-<release>`, `System.map-<release>`, by base name; any other source, a module or a package file, is not
    read) against the image's uname release (init_uts_ns, read through that ISF). None when they agree, or when no
    kernel source names a release (nothing to compare); named when they differ, or when uname does not read through
    the ISF (another kernel's ISF, or the page holding init_uts_ns damaged: the text says both; an ISF without the
    symbol or its type is not compared: the caller passes no release then). A same-kernel ISF with
    a wrong layout is not seen here (LIMITS)."""
    from .anomalies import coded
    named = kernel_isf_releases(source_names)
    if not named:
        return None
    if release is None:
        return coded("KERNEL_ISF_MISMATCH", f"the kernel ISF names {', '.join(named)}; the image's uname release does "
                     "not read through it (the ISF is for another kernel, or the page holding init_uts_ns is damaged)")
    if any(_names_release(release, n) for n in named):
        return None
    return coded("KERNEL_ISF_MISMATCH", f"the kernel ISF is for {', '.join(named)}; the image's uname "
                 f"release is {release}")
