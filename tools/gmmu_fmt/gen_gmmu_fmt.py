#!/usr/bin/env python3
"""gen_gmmu_fmt.py — generate GMMU page-table format tables from an open-gpu-kernel-modules checkout.

    python3 tools/gmmu_fmt/gen_gmmu_fmt.py "$OUT/source" -o "$OUT/gmmu_formats.json"

Set OUT to a directory outside the package containing the tagged driver checkout in source/.

Nothing is hand-copied. The generator reads, at the tag:
  1. the hardware field definitions  src/common/inc/swref/published/<arch>/<chip>/dev_mmu.h  (NV_MMU_*)
     and the instance-block fields   src/common/inc/swref/published/<arch>/<chip>/dev_ram.h  (NV_RAMIN_*);
  2. RM's own format initialisers     src/nvidia/src/kernel/gpu/mmu/arch/*/kern_gmmu_fmt_*.c:
     every INIT_FIELD_* call (which define fills which format field) and every kgmmuFmtInitLevels_*
     body (VA bit ranges, entry sizes, sub-levels, which levels may hold a PTE), evaluated for big-page
     shifts 16 and 17;
  3. the HAL dispatch                  src/nvidia/generated/g_kern_gmmu_nvoc.c:
     which chips get which initialiser (ChipHal comments);
  4. the GPU's system physical address width, the bound a SYS-aperture
     PDB lies below: RM's own HAL, gpuGetPhysAddrWidth(pGpu, ADDR_SYSMEM) (g_gpu_nvoc.c; 515 names one implementation
     for every chip in g_gpu_nvoc.h) or, from 580, gpuarchGetSystemPhysAddrWidth (g_gpu_arch_nvoc.c), each
     implementation's returned expression evaluated with the hwproject.h its file includes
     (NV_CHIP_EXTENDED_SYSTEM_PHYSICAL_ADDRESS_BITS: TU102 47, GH100 52, GB10B 41 at 570) -> `sys_phys_addr_width`.

and writes one JSON with the evaluated tables plus the sha256 of each file a value is read from (chip_names scans
every generated g_*_nvoc.c for chips_known and names none of them; the commit pins them), the tag and
its commit (a tree without either is refused; --commit for a tree that is not a git checkout). A family whose
initialiser file the tag does not ship (Hopper before R520, Blackwell before R560) is listed in `families_absent` and
contributes nothing; every initialiser the HAL dispatch names must then still be found, or the generator stops.
The runtime (nvforensics/gmmu/fmt.py) only ever reads that JSON.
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
from nvforensics.srcparse import parse_defines, safe_eval  # noqa: E402

ARCH = "src/nvidia/src/kernel/gpu/mmu/arch"
PUB = "src/common/inc/swref/published"
HAL = "src/nvidia/generated/g_kern_gmmu_nvoc.c"
HAL_H = "src/nvidia/generated/g_kern_gmmu_nvoc.h"
SLOTS = ("kgmmuFmtInitLevels", "kgmmuFmtInitPte", "kgmmuFmtInitPde", "kgmmuFmtInitPdeMulti",
         "kgmmuFmtInitPteComptagLine", "kgmmuFmtInitPeerPteFld", "kgmmuFmtInitPteApertures",
         "kgmmuFmtInitPdeApertures", "kgmmuFmtInitCaps")
SLOTS_NEEDED = ("kgmmuFmtInitLevels", "kgmmuFmtInitPte", "kgmmuFmtInitPdeMulti")   # what gmmu/fmt.py composes from

# dev_mmu.h each kern_gmmu_fmt_*.c is compiled against (from its own #include, or the function it delegates to)
FMT_SOURCES = {
    "GM10X": ("maxwell/kern_gmmu_fmt_gm10x.c", "maxwell/gm107/dev_mmu.h"),
    "GM20X": ("maxwell/kern_gmmu_fmt_gm20x.c", "maxwell/gm107/dev_mmu.h"),
    "GP10X": ("pascal/kern_gmmu_fmt_gp10x.c", "pascal/gp100/dev_mmu.h"),
    "TU10X": ("turing/kern_gmmu_fmt_tu10x.c", "turing/tu102/dev_mmu.h"),
    "GA10X": ("ampere/kern_gmmu_fmt_ga10x.c", None),
    "GH10X": ("hopper/kern_gmmu_fmt_gh10x.c", "hopper/gh100/dev_mmu.h"),
    "GB10X": ("blackwell/kern_gmmu_fmt_gb10x.c", None),
}
RAM_SOURCES = {"VER1": "maxwell/gm107/dev_ram.h", "VER2": "pascal/gp100/dev_ram.h"}

def func_bodies(src: str) -> dict[str, str]:
    """Top-level C function bodies by name (brace matching; good enough for these files)."""
    out = {}
    for m in re.finditer(r"^\s*(?:void|NV_STATUS|NvU32|NvBool|static\s+\w+)\s+(\w+)\s*\(", src, re.M):
        name = m.group(1)
        i = src.find("{", m.end())
        semi = src.find(";", m.end())
        if i < 0 or (0 <= semi < i):
            continue                       # a prototype, not a definition
        depth, j = 0, i
        while j < len(src):
            if src[j] == "{":
                depth += 1
            elif src[j] == "}":
                depth -= 1
                if depth == 0:
                    break
            j += 1
        out[name] = src[i + 1:j]
    return out


INIT_RE = re.compile(r"INIT_FIELD_(BOOL|APERTURE|ADDRESS|DESC32)\(\s*&\s*(p\w+)->(\w+)\s*,\s*(NV_\w+)\s*(?:,\s*(NV_\w+|\w+))?\s*\)")


DISCONTIG_RE = re.compile(
    r"NV_FIELD_DESC64\s*\*\s*(\w+)\s*=\s*&\s*(p\w+)->(\w+)\.desc\s*;.*?"
    r"(p\w+)->(\w+)\.shift\s*=\s*(NV_\w+)\s*;.*?BEGIN_DISCONTIG_FIELD_DESC64\(\s*\1\s*\)(.*?)"
    r"END_FIELD_DESC64_DISCONTIGUOUS\(\s*\1\s*\)", re.S)
DISCONTIG_PART_RE = re.compile(r"DRF_DISCONTIG_FIELD_DESC64\(\s*\w+\s*,\s*(NV_\w+)\s*\)")


def parse_init_fields(body: str) -> list[dict]:
    out = []
    for m in INIT_RE.finditer(body):
        kind, target, field, define, extra = m.groups()
        out.append({"kind": kind, "target": target, "field": field, "define": define,
                    "shift_define": extra if kind == "ADDRESS" else None})
    # BEGIN_DISCONTIG_FIELD_DESC64 ... DRF_DISCONTIG_FIELD_DESC64(pField, DEF) ... END: a 64-bit field made of
    # several bit ranges, concatenated low to high in the order given (nvFieldGet64, field_desc.h); the shift is
    # assigned beside it. Turing+ peer addresses are built this way (kgmmuFmtInitPeerPteFld_TU10X).
    for m in DISCONTIG_RE.finditer(body):
        _pf, target, field, target2, field2, shift_define, parts = m.groups()
        if (target, field) != (target2, field2):
            raise SystemExit(f"discontiguous field {target}->{field}: shift assigned to {target2}->{field2}")
        out.append({"kind": "DISCONTIG", "target": target, "field": field, "define": None,
                    "shift_define": shift_define, "parts": DISCONTIG_PART_RE.findall(parts)})
    return out


def resolve_field(rec: dict, defs: dict[str, object]) -> dict:
    if rec["kind"] == "DISCONTIG":
        parts = []
        for name in rec["parts"]:
            d = defs.get(name)
            if not isinstance(d, tuple):
                raise KeyError(f"{name} is not a bit-range define in this header")
            parts.append({"hi": d[0], "lo": d[1], "define": name})
        if not parts:
            raise KeyError(f"{rec['field']}: no DRF_DISCONTIG_FIELD_DESC64 parts")
        sd = rec["shift_define"]
        return {"parts": parts, "define": "+".join(rec["parts"]), "shift_define": sd,
                "shift": defs[sd] if isinstance(defs.get(sd), int) else safe_eval(sd)}
    d = defs.get(rec["define"])
    if not isinstance(d, tuple):
        raise KeyError(f"{rec['define']} is not a bit-range define in this header")
    r = {"hi": d[0], "lo": d[1], "define": rec["define"]}
    if rec["kind"] == "ADDRESS":
        sd = rec["shift_define"]
        r["shift"] = defs[sd] if isinstance(defs.get(sd), int) else safe_eval(sd)
        r["shift_define"] = sd
    return r


LEVEL_ASSIGN = re.compile(r"pLevels\[(\d+)\]\.(\w+)\s*=\s*([^;]+);")
LEVEL_CALL = re.compile(r"(kgmmuFmtInitLevels_\w+)\s*\(")


def eval_levels(func: str, bodies: dict[str, str], defs: dict[str, object], big_shift: int) -> list[dict]:
    levels: dict[int, dict] = {}

    def run(name: str):
        body = bodies[name]
        for call in LEVEL_CALL.finditer(body):
            callee = call.group(1)
            if callee != name and callee in bodies:
                run(callee)
        for m in LEVEL_ASSIGN.finditer(body):
            idx, attr, expr = int(m.group(1)), m.group(2), m.group(3).strip()
            lv = levels.setdefault(idx, {"index": idx})
            if attr in ("subLevels",):
                lv["subLevels"] = expr
                continue
            if attr == "pageLevelIdTag":
                lv["tag"] = expr
                continue
            names = {"bigPageShift": big_shift, "NV_TRUE": 1, "NV_FALSE": 0}
            for k, v in defs.items():
                if isinstance(v, int):
                    names[k] = v
            for i2, l2 in levels.items():
                for k2, v2 in l2.items():
                    if isinstance(v2, int):
                        names[f"pLevels[{i2}].{k2}"] = v2
            lv[attr] = safe_eval(expr, names)

    run(func)
    out = []
    for idx in sorted(levels):
        lv = levels[idx]
        sub = lv.get("subLevels")
        first = None
        if sub:
            m = re.match(r"pLevels\s*\+\s*(\d+)", sub)
            first = int(m.group(1)) if m else None
        n_sub = lv.get("numSubLevels", 0)
        out.append({
            "index": idx, "tag": lv.get("tag"),
            "va_hi": lv["virtAddrBitHi"], "va_lo": lv["virtAddrBitLo"],
            "entry_size": lv["entrySize"], "num_sub_levels": n_sub,
            "sub_levels": list(range(first, first + n_sub)) if first is not None else [],
            "page_table": bool(lv.get("bPageTable", 0)),
        })
    return out


def parse_hal(path: Path) -> dict[str, list[dict]]:
    """slot -> [{'chips': [...] or ['*'], 'impl': 'kgmmuFmtInitLevels_GA10X'}] in dispatch order."""
    src = path.read_text(errors="replace")
    out: dict[str, list[dict]] = {}
    pat = re.compile(
        r"(?:if\s*\(.*?\)\s*/\*\s*ChipHal:\s*([A-Z0-9 |]+?)\s*\*/|else)\s*\{\s*pThis->__(kgmmuFmt\w+?)__\s*=\s*&(\w+);",
        re.S)
    for m in pat.finditer(src):
        chips, slot, impl = m.group(1), m.group(2), m.group(3)
        out.setdefault(slot, []).append({"chips": [c.strip() for c in chips.split("|")] if chips else ["*"],
                                         "impl": impl})
    return out


def static_slots(path: Path) -> dict[str, str]:
    """slot -> what the header's `#define <slot>(...) <impl>(...)` names. A slot with one implementation for every
    chip at the tag is not dispatched at run time: NVOC writes the call into this macro (`kgmmuFmtInitPte_GP10X` at
    515.105.01), and `<slot>_DISPATCH` when the .c file dispatches it."""
    out: dict[str, str] = {}
    for m in re.finditer(r"^#define\s+(kgmmuFmtInit[A-Za-z]+)\([^)]*\)\s+(kgmmuFmtInit[A-Za-z]+_[A-Za-z0-9]+)\(",
                         path.read_text(errors="replace"), re.M):
        slot, impl = m.group(1), m.group(2)
        if not impl.startswith(slot + "_"):
            raise SystemExit(f"{path}: {slot} is defined as {impl}")
        if out.get(slot, impl) != impl:
            raise SystemExit(f"{path}: {slot} is defined as both {out[slot]} and {impl}")
        out[slot] = impl
    return out


def merge_static(hal: dict[str, list[dict]], static: dict[str, str]) -> dict[str, list[dict]]:
    """The .c dispatch plus the slots NVOC resolved at build time (one implementation for every chip), in SLOTS order.
    A slot the header says is dispatched must be in the .c dispatch, one it names statically must not be, and the
    slots gmmu/fmt.py composes a format from must all be there."""
    hal = {k: v for k, v in hal.items() if k in SLOTS}
    for slot, impl in sorted(static.items()):
        if slot not in SLOTS:
            continue
        if impl == f"{slot}_DISPATCH":
            if slot not in hal:
                raise SystemExit(f"{HAL_H}: {slot} is dispatched but {HAL} has no dispatch for it")
        elif slot in hal:
            raise SystemExit(f"{HAL_H}: {slot} is {impl} for every chip but {HAL} also dispatches it")
        else:
            hal[slot] = [{"chips": ["*"], "impl": impl}]
    missing = [k for k in SLOTS_NEEDED if k not in hal]
    if missing:
        raise SystemExit(f"{HAL} / {HAL_H}: no dispatch for {missing} (gmmu/fmt.py composes a format from them)")
    return {k: hal[k] for k in SLOTS if k in hal}


def chip_names(tree: Path) -> list[str]:
    """Every chip the generated HAL code names anywhere at this tag: the GMMU dispatch's `else` branch is the newest
    architecture, whose chips appear in other dispatches (e.g. g_uvm_nvoc.c names GB100..GB207 at 570.133.07)."""
    chips = set()
    for gen in sorted((tree / "src/nvidia/generated").glob("g_*_nvoc.c")):
        for m in re.finditer(r"/\*\s*ChipHal:\s*([A-Z0-9 |]+?)\s*\*/", gen.read_text(errors="replace")):
            chips.update(c.strip() for c in m.group(1).split("|"))
    return sorted(chips)


# the system physical address width HAL, by the name each release gives it (generated .c, .h)
SYS_WIDTH_SLOTS = (("gpuGetPhysAddrWidth", "src/nvidia/generated/g_gpu_nvoc.c", "src/nvidia/generated/g_gpu_nvoc.h"),
                   ("gpuarchGetSystemPhysAddrWidth", "src/nvidia/generated/g_gpu_arch_nvoc.c",
                    "src/nvidia/generated/g_gpu_arch_nvoc.h"))
GPU_ARCH = "src/nvidia/src/kernel/gpu/arch"


def parse_slot(path: Path, slot: str) -> list[dict]:
    """One slot's dispatch rows in a generated g_*_nvoc.c, in order (parse_hal's form, any slot)."""
    if not path.is_file():
        return []
    pat = re.compile(r"(?:if\s*\(.*?\)\s*/\*\s*ChipHal:\s*([A-Z0-9 |]+?)\s*\*/|else)\s*\{\s*pThis->__"
                     + re.escape(slot) + r"__\s*=\s*&(\w+);", re.S)
    return [{"chips": [c.strip() for c in m.group(1).split("|")] if m.group(1) else ["*"], "impl": m.group(2)}
            for m in pat.finditer(path.read_text(errors="replace"))]


def static_slot(path: Path, slot: str) -> str | None:
    """The implementation a generated header names for every chip (`#define slot(...) impl(...)`), or None (the slot
    is dispatched, or absent)."""
    if not path.is_file():
        return None
    m = re.search(rf"^#define\s+{re.escape(slot)}\([^)]*\)\s+({re.escape(slot)}_\w+)\(",
                  path.read_text(errors="replace"), re.M)
    if m is None or m.group(1) == f"{slot}_DISPATCH":
        return None
    return m.group(1)


def sys_width_dispatch(tree: Path) -> tuple[str, list[dict], list[Path]]:
    """(slot, dispatch rows, the generated files read): exactly one of SYS_WIDTH_SLOTS must be dispatched or named
    statically at the tag, or the generator stops."""
    found = []
    for slot, c, h in SYS_WIDTH_SLOTS:
        rows = parse_slot(tree / c, slot)
        static = static_slot(tree / h, slot)
        if rows and static:
            raise SystemExit(f"{h}: {slot} is {static} for every chip but {c} also dispatches it")
        if static:
            rows = [{"chips": ["*"], "impl": static}]
        if rows:
            found.append((slot, rows, [tree / x for x in (c, h) if (tree / x).is_file()]))
    if len(found) != 1:
        raise SystemExit(f"the system physical address width HAL: {len(found)} of {[x[0] for x in SYS_WIDTH_SLOTS]} "
                         "dispatched at this tag (one is needed: the SYS PDB bound, gmmu/spaces.py)")
    return found[0]


def sys_width_impl(tree: Path, impl: str, note) -> dict:
    """{file, header, expr, bits} for one implementation: the expression its body returns, evaluated with the
    hwproject.h its file includes (none: a plain number)."""
    hits = []
    for f in sorted((tree / GPU_ARCH).rglob("*.c")):
        text = f.read_text(errors="replace")
        if re.search(rf"^\s*NvU32\s+{re.escape(impl)}\s*\(", text, re.M):
            body = func_bodies(text).get(impl)
            if body is not None:
                hits.append((f, text, body))
    if len(hits) != 1:
        raise SystemExit(f"{impl}: defined in {len(hits)} files under {GPU_ARCH}")
    f, text, body = hits[0]
    code = re.sub(r"/\*.*?\*/|//[^\n]*", "", body, flags=re.S)
    rets = re.findall(r"\breturn\s+([^;]+);", code)
    others = [r for r in rets if r.strip() != "0"]          # NV_ASSERT_OR_RETURN(ADDR_SYSMEM == addrSp, 0)
    asserts = re.findall(r"NV_ASSERT_OR_RETURN\(([^;]*)\);", code)
    if len(others) != 1 or any("ADDR_SYSMEM" not in a for a in asserts):
        raise SystemExit(f"{impl} ({f.relative_to(tree)}): not one width returned for ADDR_SYSMEM: {rets} {asserts}")
    expr = others[0].strip()
    headers = re.findall(r'#include\s+"published/([\w/]+/hwproject\.h)"', text)
    defs: dict = {}
    for h in headers:
        defs.update({k: v for k, v in parse_defines(note(tree / PUB / h)).items() if isinstance(v, int)})
    note(f)
    try:
        bits = safe_eval(expr, defs)
    except (ValueError, SyntaxError, KeyError) as e:
        raise SystemExit(f"{impl}: cannot evaluate {expr!r} with {headers}: {e}") from None
    return {"file": str(f.relative_to(tree)), "header": headers[0] if len(headers) == 1 else headers or None,
            "expr": expr, "bits": bits}


def sha256(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("tree", help="open-gpu-kernel-modules checkout at a tag")
    ap.add_argument("-o", "--out", required=True)
    ap.add_argument("--commit", help="the tag's commit, when the tree is not a git checkout (as gen_rm_tables.py: it "
                    "is never left null)")
    args = ap.parse_args(argv)
    tree = Path(args.tree)

    # Both the release and the commit are required for source provenance.
    vmk = tree / "version.mk"
    m = re.search(r"^NVIDIA_VERSION\s*=\s*(\S+)", vmk.read_text(), re.M) if vmk.is_file() else None
    if m is None:
        raise SystemExit(f"{tree}: no NVIDIA_VERSION in version.mk: not an open-gpu-kernel-modules tree at a tag")
    tag = m.group(1)
    r = subprocess.run(["git", "-C", str(tree), "rev-parse", "HEAD"], capture_output=True, text=True)
    commit = r.stdout.strip() if r.returncode == 0 else None
    if args.commit and commit and args.commit != commit:
        raise SystemExit(f"--commit {args.commit} but the checkout is at {commit}")
    commit = commit or args.commit
    if not commit:
        raise SystemExit(f"{tree} is not a git checkout: give the tag's commit with --commit")

    inputs: dict[str, str] = {}

    def note(p: Path) -> Path:
        inputs[str(p.relative_to(tree))] = sha256(p)
        return p

    families = {}
    all_bodies: dict[str, str] = {}
    fam_defs: dict[str, dict] = {}
    absent: dict[str, str] = {}
    for fam, (cfile, header) in FMT_SOURCES.items():
        if not (tree / ARCH / cfile).exists():
            absent[fam] = f"no {ARCH}/{cfile} at this tag"
            continue
        src = note(tree / ARCH / cfile).read_text(errors="replace")
        bodies = func_bodies(src)
        all_bodies.update(bodies)
        families[fam] = {"bodies": bodies, "header": header}
        if header:
            fam_defs[fam] = parse_defines(note(tree / PUB / header))
    # GA10X / GB10X delegate to GP10X / GH10X and are compiled against the same field headers
    for fam, base in (("GA10X", "GP10X"), ("GB10X", "GH10X")):
        if fam in families:
            if base not in fam_defs:
                raise SystemExit(f"{fam} is at this tag but {base}, whose fields it is compiled against, is not")
            fam_defs[fam] = fam_defs[base]
    for need in ("GM10X", "GP10X"):                      # the VER1/VER2 apertures and sizes come from these
        if need not in fam_defs:
            raise SystemExit(f"{need}: {absent.get(need)}; the VER1/VER2 tables need it at every tag")

    impls: dict[str, dict] = {}
    for fam, info in families.items():
        defs = fam_defs[fam]
        for fname, body in info["bodies"].items():
            if not fname.startswith("kgmmuFmtInit"):
                continue
            ent: dict = {"family": fam, "header": FMT_SOURCES[fam][1] or FMT_SOURCES[
                {"GA10X": "GP10X", "GB10X": "GH10X"}[fam]][1]}
            if fname.startswith("kgmmuFmtInitLevels_"):
                ent["levels"] = {str(s): eval_levels(fname, all_bodies, defs, s) for s in (16, 17)}
            else:
                fields = []
                for rec in parse_init_fields(body):
                    try:
                        r = resolve_field(rec, defs)
                    except KeyError:
                        # e.g. GM20X's NV_MMU_PTE_COMPTAG_USABLE, defined under #ifndef in the .c file rather than
                        # a shipped header; no open-modules chip dispatches to it. Recorded, never guessed.
                        r = {"define": rec["define"] or "+".join(rec.get("parts", [])), "unresolved": True}
                    r.update({"kind": rec["kind"], "target": rec["target"], "field": rec["field"]})
                    fields.append(r)
                if fields:
                    ent["fields"] = fields
            impls[fname] = ent

    # aperture enums (field value per aperture) from the headers each version uses
    def enum(defs, prefix):
        return {k[len(prefix):]: v for k, v in defs.items() if k.startswith(prefix) and isinstance(v, int)}
    apertures = {
        "VER1": {"pde": enum(fam_defs["GM10X"], "NV_MMU_PDE_APERTURE_BIG_"),
                 "pte": enum(fam_defs["GM10X"], "NV_MMU_PTE_APERTURE_")},
        # VER2 apertures: RM initialises them with the GM10X helpers (kgmmuFmtInitPdeApertures_GM10X /
        # kgmmuFmtInitPteApertures_GM10X) for every VER2 chip; the values are the VER1 enum values.
        "VER2": {"pde": enum(fam_defs["GM10X"], "NV_MMU_PDE_APERTURE_BIG_"),
                 "pte": enum(fam_defs["GM10X"], "NV_MMU_PTE_APERTURE_")},
    }
    if "GH10X" in fam_defs:                               # VER3 (Hopper+) only where the tag ships it
        apertures["VER3"] = {"pde": enum(fam_defs["GH10X"], "NV_MMU_VER3_PDE_APERTURE_"),
                             "pte": enum(fam_defs["GH10X"], "NV_MMU_VER3_PTE_APERTURE_")}
    sizes = {k: v for k, v in {**fam_defs["GM10X"], **fam_defs["GP10X"], **fam_defs.get("GH10X", {})}.items()
             if k.endswith("__SIZE") and isinstance(v, int)}

    ramin = {}
    for ver, header in RAM_SOURCES.items():
        d = parse_defines(note(tree / PUB / header))
        ramin[ver] = {k[len("NV_RAMIN_"):]: (list(v) if isinstance(v, tuple) else v) for k, v in d.items()
                      if k.startswith(("NV_RAMIN_PAGE_DIR_BASE", "NV_RAMIN_USE_NEW_PT_FORMAT", "NV_RAMIN_BIG_PAGE_SIZE",
                                       "NV_RAMIN_ADR_LIMIT", "NV_RAMIN_BASE_SHIFT",
                                       "NV_RAMIN_ALLOC_SIZE"))}

    hal = parse_hal(note(tree / HAL))
    chips_known = chip_names(tree)
    hal = merge_static(hal, static_slots(note(tree / HAL_H)))
    # NVOC's generated stubs (`<slot>_<6 hex>`, e.g. kgmmuFmtInitPeerPteFld_b3696a) have no body to parse: the
    # runtime leaves those slots out (gmmu/fmt.py); every other initialiser the dispatch names must have been parsed
    unfound = sorted({r["impl"] for rows in hal.values() for r in rows
                      if not re.search(r"_[0-9a-f]{6}$", r["impl"]) and r["impl"] not in impls})
    if unfound:
        raise SystemExit(f"{HAL}: the dispatch names initialisers no parsed file defines: {unfound}")

    slot, rows, gen_files = sys_width_dispatch(tree)
    for g in gen_files:
        note(g)
    sys_width = {"slot": slot, "dispatch": rows,
                 "impls": {r["impl"]: sys_width_impl(tree, r["impl"], note) for r in rows}}

    out = {
        "schema": "nvforensics-gmmu-fmt/1",
        "tag": tag, "commit": commit,
        "generator": "tools/gmmu_fmt/gen_gmmu_fmt.py",
        "inputs_sha256": dict(sorted(inputs.items())),
        "impls": impls, "apertures": apertures, "entry_sizes": sizes, "ramin": ramin, "hal": hal,
        "chips_known": chips_known,
        "families_absent": absent,
        "sys_phys_addr_width": sys_width,
    }
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(json.dumps(out, indent=1, sort_keys=False) + "\n")
    n_fields = sum(len(v.get("fields", [])) for v in impls.values())
    print(f"{args.out}: tag {tag} commit {commit}; {len(impls)} initialisers, {n_fields} fields, "
          f"{len(hal)} HAL slots, {len(inputs)} input files")
    return 0


if __name__ == "__main__":
    sys.exit(main())
