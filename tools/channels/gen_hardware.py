#!/usr/bin/env python3
"""Generate chip-specific channel fields from pinned manuals and tagged drivers.

The reference directory contains manifest.json and repository/path files. See
REBUILD.md for the pinned NVIDIA manuals and Linux reference files.
No image bytes or capture addresses enter this generator.
"""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[2]))
from nvforensics.srcparse import parse_defines, safe_eval
from nvforensics.channels.profiles import PROFILES, for_chip

DRIVER_RAM = "src/common/inc/swref/published/volta/gv100/dev_ram.h"
DRIVER_ATS = "src/nvidia/src/kernel/gpu/mmu/arch/volta/kern_gmmu_gv100.c"
DRIVER_DISPATCH = "src/nvidia/generated/g_kern_gmmu_nvoc.h"
DRIVER_DISPATCH_IMPL = "src/nvidia/generated/g_kern_gmmu_nvoc.c"
SC = ("PAGE_DIR_BASE_TARGET", "PAGE_DIR_BASE_LO", "PAGE_DIR_BASE_HI",
      "USE_VER2_PT_FORMAT", "BIG_PAGE_SIZE", "ENABLE_ATS", "PASID", "PDB_VALID")


def arrays(text, names, count):
    result = {}
    for name in names:
        m = re.search(r"^#define\s+" + name + r"\(i\)\s+([^\n/]+)", text, re.M)
        if not m:
            raise ValueError(f"missing indexed field {name}")
        hi, lo = m[1].strip().split(":")
        result[name] = [[safe_eval(hi, {"i": i}), safe_eval(lo, {"i": i})] for i in range(count)]
    return result


def generate_layout(source, tag, refs, check_dir, chip, manifest):
    profile = for_chip(chip, tag)
    route = profile.source
    manual, device = route.manual, route.linux_device
    fifo, ramfc = route.linux_fifo, route.linux_ramfc
    class_name, class_header = route.class_name, route.class_header
    paths = [("NVIDIA/open-gpu-doc", f"manuals/{manual}/{name}.ref.txt") for name in ("dev_ram", "dev_pbdma")]
    paths += [("torvalds/linux", "drivers/gpu/drm/nouveau/nvkm/engine/" + name) for name in
              ("device/base.c", f"fifo/{fifo}.c", f"fifo/{ramfc}.c")]
    provenance = []
    for repo, name in paths:
        matches = [r for r in manifest if r["repository"] == repo and r["path"] == name]
        if len(matches) != 1:
            raise ValueError(f"expected exactly one reference: {repo}/{name}")
        rec = matches[0]
        if hashlib.sha256((refs / repo / name).read_bytes()).hexdigest() != rec["sha256"]:
            raise ValueError(f"reference hash mismatch: {repo}/{name}")
        provenance.append({k: v for k, v in rec.items() if k != "local"})
    ram, pbdma = [refs / repo / name for repo, name in paths[:2]]
    # Strip prose before parsing: these are documented #defines, not C headers.
    check_dir.mkdir(parents=True, exist_ok=True)
    headers = []
    definitions = {}
    for path in (ram, pbdma):
        header = check_dir / (path.name + ".h")
        header.write_text("\n".join(line for line in path.read_text().splitlines() if line.startswith("#define")) + "\n")
        headers.append(header)
        definitions.update(parse_defines(header))
    fields = {k: v for k, v in definitions.items() if k.startswith((
        "NV_RAMFC_GP_", "NV_RAMFC_SIGNATURE", "NV_RAMUSERD_GP_", "NV_RAMUSERD_CHAN_SIZE",
        "NV_PPBDMA_GP_BASE_", "NV_PPBDMA_GP_BASE_HI_", "NV_PPBDMA_GP_ENTRY__SIZE", "NV_PPBDMA_SIGNATURE_HW",
        "NV_RAMFC_PB_", "NV_RAMFC_SUBDEVICE", "NV_RAMFC_METHOD", "NV_RAMFC_DATA",
        "NV_PPBDMA_GET_", "NV_PPBDMA_PUT_", "NV_PPBDMA_TOP_LEVEL_GET_", "NV_PPBDMA_PB_FETCH_",
        "NV_PPBDMA_PB_HEADER_", "NV_PPBDMA_PB_COUNT_", "NV_PPBDMA_SUBDEVICE_",
        "NV_PPBDMA_METHOD", "NV_PPBDMA_DATA",
        "NV_RAMIN_SC_", "NV_RAMIN_ENABLE_ATS", "NV_RAMIN_BASE_SHIFT"))}
    count = definitions["NV_RAMIN_SC_PAGE_DIR_BASE_TARGET__SIZE_1"]
    indexed = arrays(ram.read_text(), ["NV_RAMIN_SC_" + x for x in SC], count)
    driver = source / DRIVER_RAM
    class_path = "src/common/sdk/nvidia/inc/class/" + class_header
    driver_paths = (DRIVER_RAM, DRIVER_ATS, DRIVER_DISPATCH, DRIVER_DISPATCH_IMPL, class_path)
    if subprocess.check_output(["git", "-C", str(source), "status", "--porcelain", "--", *driver_paths], text=True):
        raise ValueError("driver hardware inputs have local changes")
    driver_fields = parse_defines(driver)
    driver_indexed = arrays(driver.read_text(), ["NV_RAMIN_SC_" + x for x in SC if x != "PDB_VALID"], count)
    for name, value in driver_indexed.items():
        if value != indexed[name]:
            raise ValueError(f"manual/driver mismatch: {name}")
    for name, value in driver_fields.items():
        if name in fields and value != fields[name]:
            raise ValueError(f"manual/driver mismatch: {name}")
    # Confirm the reviewed Linux dispatch and RAMFC base/limit writes still match.
    linux = refs / "torvalds/linux/drivers/gpu/drm/nouveau/nvkm"
    base = (linux / "engine/device/base.c").read_text()
    fifo_text = (linux / f"engine/fifo/{fifo}.c").read_text()
    ramfc_text = (linux / f"engine/fifo/{ramfc}.c").read_text()
    block = re.search(device + r'_chipset = \{(.*?)\n\};', base, re.S)[1]
    assert f'.name = "{chip}"' in block and f"{fifo}_fifo_new" in block
    chan = route.linux_channel
    assert re.search(r"\.chan\s*=.*&" + chan + "_chan", fifo_text)
    channel_text = (linux / f"engine/fifo/{chan}.c").read_text()
    assert any(repo == "torvalds/linux" and name.endswith(f"/fifo/{chan}.c") for repo, name in paths)
    assert f".ramfc = &{ramfc}_chan_ramfc" in channel_text
    assert f".write = {ramfc}_chan_ramfc_write" in ramfc_text
    for name, operand in (("NV_RAMFC_GP_BASE", "lower_32_bits(offset)"), ("NV_RAMFC_GP_BASE_HI", "upper_32_bits(offset) | (limit2 << 16)")):
        offset = fields[name][1] // 8
        assert f"nvkm_wo32(chan->inst, 0x{offset:03x}, {operand});" in ramfc_text
    assert fields["NV_PPBDMA_GP_BASE_HI_LIMIT2"][1] == 16
    assert "ilog2(length / 8)" in ramfc_text
    assert fields["NV_PPBDMA_SIGNATURE_HW_HOST_CLASS_ID"] == parse_defines(source / class_path, name_re=class_name)[class_name]
    assert fields["NV_PPBDMA_SIGNATURE_HW_HOST_CLASS_ID"] == profile.channel_class
    # The tagged NVIDIA driver uses the shared GV100 base/selected-subcontext
    # ATS implementation. Do not infer ATS from a missing field or a chip name.
    dispatch = (source / DRIVER_DISPATCH).read_text()
    ats = (source / DRIVER_ATS).read_text()
    for method in ("kgmmuInstBlkAtsGet", "kgmmuInstBlkPageDirBaseGet"):
        if re.search(r"^#define " + method + r"\([^\n]+\) " + method + r"_GV100\(", dispatch, re.M):
            continue
        # 580 adds Tegra alternatives. The reviewed dispatch excludes only
        # T234D/T264D; TU106 and GA106 still select the GV100 implementation.
        assert tag == "580.178.04"
        assert re.search(r"^#define " + method + r"\([^\n]+\) " + method + r"_DISPATCH\(", dispatch, re.M)
        impl = (source / DRIVER_DISPATCH_IMPL).read_text()
        block = re.search(r"// " + method + r" --[^\n]+\n(.*?)\n    //", impl, re.S)[1]
        assert "if (( ((chipHal_HalVarIdx >> 5) == 3UL) && ((1UL << (chipHal_HalVarIdx & 0x1f)) & 0x00005000UL) )) /* ChipHal: T234D | T264D */" in block
        assert re.search(r"else\s*\{\s*pThis->__" + method + r"__ = &" + method + r"_GV100;\s*\}", block)
    for term in ('#include "published/volta/gv100/dev_ram.h"',
                 "subctxId == FIFO_PDB_IDX_BASE", "SF_OFFSET(NV_RAMIN_ENABLE_ATS)",
                 "SF_OFFSET(NV_RAMIN_SC_ENABLE_ATS(subctxId))"):
        assert term in ats
    # Turing publishes four explicit METHOD/DATA pairs, without Ampere's
    # METHOD_FIFO_SIZE macro. Enumerate published pairs, never borrow a count.
    slots = sorted(int(m[1]) for k in fields if (m := re.fullmatch(r"NV_RAMFC_METHOD(\d+)", k)))
    assert tuple(slots) == profile.packet_layout.method_fifo_slots
    for i in slots:
        assert f"NV_RAMFC_DATA{i}" in fields and f"NV_PPBDMA_METHOD{i}_VALID" in fields
    if "NV_PPBDMA_METHOD_FIFO_SIZE" in fields:
        assert fields["NV_PPBDMA_METHOD_FIFO_SIZE"] == len(slots)
    prefetched = sorted(int(m[1]) for k in fields if (m := re.fullmatch(r"NV_PPBDMA_PB_COUNT_DATAVAL(\d+)", k)))
    assert tuple(prefetched) == profile.packet_layout.prefetched_slots
    for i in prefetched:
        assert all(f"NV_PPBDMA_PB_COUNT_{name}{i}" in fields for name in ("LEVEL", "CONDITIONAL", "FINAL"))
    # Source capabilities are kept separate even when the core ring fields match.
    if profile.userd.location == "ramfc_and_runlist":
        assert "NV_RAMFC_USERD" in definitions and "NV_RAMFC_USERD_HI" in definitions
    elif profile.userd.location == "runlist":
        assert "NV_RAMFC_USERD" not in definitions and "NV_RAMFC_USERD_HI" not in definitions
        assert "NV_RAMFC_RESERVED2" in definitions and "NV_RAMFC_RESERVED3" in definitions
    else:
        raise ValueError("unverified USERD source route")
    assert ("NV_RAMFC_METHOD_CRC" in fields) == profile.method_crc_saved
    # Compile every emitted field against the original manual macro expression;
    # separately compare the overlapping driver definitions above.
    code = [f'#include "{p.resolve()}"' for p in headers]
    tests = []
    for name, value in fields.items():
        tests.extend([(name, value)] if isinstance(value, int) else [(f"(1 ? {name})", value[0]), (f"(0 ? {name})", value[1])])
    for name, values in indexed.items():
        for i, (hi, lo) in enumerate(values):
            tests.extend([(f"(1 ? {name}({i}))", hi), (f"(0 ? {name}({i}))", lo)])
    code.extend(f'_Static_assert(({expr}) == {expected}, "hardware field {i}");' for i, (expr, expected) in enumerate(tests))
    c = check_dir / "assertions.c"; c.write_text("\n".join(code) + "\n")
    subprocess.run(["cc", "-std=c11", "-Werror", "-c", str(c), "-o", str(check_dir / "assertions.o")], check=True)
    (check_dir / "result.json").write_text(json.dumps({"tag": tag, "compiler_assertions": len(tests), "driver_arrays_compared": len(driver_indexed), "exit": 0}, indent=2) + "\n")
    return {"supported_chips": [chip], "method_fifo_slots": slots,
            "driver_header": DRIVER_RAM, "driver_header_sha256": hashlib.sha256(driver.read_bytes()).hexdigest(),
            "driver_sources": {p: hashlib.sha256((source / p).read_bytes()).hexdigest() for p in driver_paths},
            "references": provenance, "fields": fields, "indexed": indexed}


def generate(source, tag, refs, check_dir):
    if not __debug__:
        raise RuntimeError("Source checks require assertions. Disable -O and unset PYTHONOPTIMIZE.")
    head = subprocess.check_output(["git", "-C", str(source), "rev-parse", "HEAD"], text=True).strip()
    tagged = subprocess.check_output(["git", "-C", str(source), "rev-parse", f"refs/tags/{tag}^{{commit}}"], text=True).strip()
    if head != tagged:
        raise ValueError("source HEAD must match the requested tag")
    manifest = json.loads((refs / "manifest.json").read_text())
    chips = [chip for chip, profile in PROFILES.items() if tag in profile.tags]
    if not chips:
        raise ValueError(f"no channel profiles verified for driver {tag}")
    layouts = {chip: generate_layout(source, tag, refs, check_dir / chip, chip, manifest) for chip in chips}
    return {"schema": 2, "tag": tag, "driver_commit": head, "layouts": layouts}


if __name__ == "__main__":
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("source", type=Path, help="clean open-gpu-kernel-modules Git checkout")
    p.add_argument("references", type=Path, help="directory prepared by prepare_references.py")
    p.add_argument("--tag", required=True, help="exact NVIDIA release tag at HEAD")
    p.add_argument("--out", type=Path, required=True, help="channel hardware JSON file to write")
    p.add_argument("--check-dir", type=Path, required=True, help="scratch directory for per-chip C11 checks")
    a = p.parse_args()
    result = generate(a.source, a.tag, a.references, a.check_dir)
    a.out.parent.mkdir(parents=True, exist_ok=True)
    a.out.write_text(json.dumps(result, indent=1, sort_keys=True) + "\n")
