"""check_layers — do NvidiaFBLayer and NvidiaGMMULayer reproduce a GpuMemoryMap from the images?

    python "$(nvf-paths check_layers)" --map out/nvidia_map.json.gz \\
        --nvidia-profile "$PROFILE" --report out/layers.json

Use the same driver profile and images as the map. Treat the report and console
output as sensitive. They can include file paths, process information and addresses.

Needs Volatility 3 (read-only use of the images). Builds, in one Volatility context:
  - the FB layer from the VRAM the map was made from (the map's capture.vram.path: a manifest or FILE@FB_BASE specs),
    or from --vram-manifest / --vram / --capture-dir's manifest.json (fb_size from the map), every image file scanned
    for sparse holes; the acquisition's bytes per status must equal the map's, or the run stops (VRAM_SOURCE_MISMATCH:
    those are not the images the map read);
  - the RAM layer: LiME over the map's RAM image;
  - one GMMU layer per VA space, using the map's page directory, aperture, chip, big-page size
    and IOVA mappings from RM and the selected hardware IOMMU.
Per space it checks: the layer's own walk finds the map's mappings (same VA/size/aperture/PA multiset, same `missing`); every mapping
translates to the map's PA (VID -> FB layer) or host phys (SYS -> RAM layer; refused where the map has none); each
4 KiB page of a larger SYS mapping translated or refused; the first 64 bytes of every mapping read through the GMMU
layer equal the bytes read directly from the FB / RAM layer, or both reads refuse.
Overlaps are derived independently from the saved mappings. An ambiguous address/probe must refuse specifically
for overlap; expected_refusals counts these separately. A changed raw mapping still fails even when its VA is
ambiguous. These checks compare tool paths, not candidate validity or capture consistency.
Replay checks the manifest SHA-256 when the map records one. A legacy manifest without a recorded digest is
marked unverified. Verify the raw image hashes separately, even when the manifest matches.
Exit 0 iff every translation matches or refuses as expected, every walk agrees and no read differs.
"""
from __future__ import annotations

import argparse
import bisect
from collections import Counter
import gzip
import importlib
import json
import sys
import time
from pathlib import Path

from nvforensics.acq import evidence_json, verify_coverage, verify_ram_size
from nvforensics.gmmu.spaces import MAX_SYS_PAGE_DETAILS
from nvforensics.resources import asset
from nvforensics.schema import check_physical_pages, check_replay_mappings


def load_layers_module():
    """Import the adapter the way `vol -p plugins` does."""
    import volatility3.plugins
    from volatility3.framework import constants
    plugins = str(asset("plugins"))
    if plugins not in volatility3.plugins.__path__:
        volatility3.plugins.__path__ = [plugins] + list(constants.PLUGINS_PATH)
        for m in [k for k in sys.modules if k.startswith("volatility3.plugins.linux")]:
            del sys.modules[m]
    return importlib.import_module("volatility3.plugins.linux.nvidia.layers")


def read_map(path: str) -> dict:
    op = gzip.open if str(path).endswith(".gz") else open
    with op(path, "rt") as f:
        return evidence_json(f.read())


def _read(ctx, layer, addr, n):
    from volatility3.framework import exceptions
    try:
        return ctx.layers.read(layer, addr, n)
    except exceptions.InvalidAddressException as e:
        return type(e).__name__


def _read_status(result) -> str:
    """Summarize mismatched reads without including image bytes in reports or console output."""
    return f"read {len(result)} bytes" if isinstance(result, (bytes, bytearray, memoryview)) else "refused"


def _want_pages(m: dict, ram: str | None) -> list:
    """What the map says each 4 KiB page of a SYS mapping translates to: `phys` (one contiguous host run) or
    `phys_pages` (one entry per page, null where untranslated), as (host pa, layer) or None."""
    count = check_physical_pages(m)
    if count > MAX_SYS_PAGE_DETAILS:
        raise ValueError(f"SYS mapping exceeds replay limit of {MAX_SYS_PAGE_DETAILS} pages")
    size = m["size"]
    if "phys" in m:
        base = int(m["phys"], 16)
        return [(base + off, ram) for off in range(0, size, 4096)]
    pages = m.get("phys_pages")
    if pages is not None:
        return [(int(p, 16), ram) if p is not None else None for p in pages]
    return [None] * count


def _overlap_ranges(mappings: list[dict]) -> list[tuple[int, int]]:
    """Union of ambiguous intervals in the saved map, independent of the layer under test."""
    out = []
    end = -1
    for va, size in sorted((int(m["va"], 16), m["size"]) for m in mappings):
        if va < end:
            hi = min(va + size, end)
            if out and va <= out[-1][1]:
                out[-1] = (out[-1][0], max(out[-1][1], hi))
            else:
                out.append((va, hi))
        end = max(end, va + size)
    return out


def _intersects_overlap(ranges, va: int, size: int = 1) -> bool:
    i = bisect.bisect_left(ranges, (va + size,)) - 1
    return i >= 0 and ranges[i][1] > va


def check_space(ctx, L, vs: dict, fb: str, ram: str | None, chip: str, runs, tag: str,
                identity_sys: bool = False) -> dict:
    from volatility3.framework import exceptions
    t0 = time.time()
    from nvforensics.gmmu.spaces import page_size_conflict
    if page_size_conflict(vs):
        raise SystemExit(f"VAS_BIG_PAGE_DISAGREE: space {vs.get('pdb')} has conflicting big-page sizes, replay refused")
    if vs.get("big_page_kib") not in (64, 128):        # never assumed
        raise SystemExit(f"space {vs.get('pdb')}: no big-page size in the map; refused")
    shift = {64: 16, 128: 17}[vs["big_page_kib"]]
    gpu = L.NvidiaGMMULayer.create(ctx, fb, ram, int(vs["pdb"], 16), chip, runs,
                                   pdb_aperture=vs.get("pdb_aperture", "VID"), tag=tag, big_page_shift=shift,
                                   identity_sys=identity_sys)
    st = gpu.vaspace.stats()
    overlaps = _overlap_ranges(vs["mappings"])
    saved = Counter((int(m["va"], 16), m["size"], m["ap"], int(m["pa"], 16)) for m in vs["mappings"])
    fresh = Counter((m.va, m.size, m.ap, m.pa) for m in gpu.vaspace.mappings)
    mappings_match = saved == fresh
    del saved, fresh
    out = {"pdb": vs["pdb"], "owner": vs.get("owner"), "mappings_map": len(vs["mappings"]),
           "mappings_layer": st["mappings"], "overlaps_layer": st["overlaps"], "missing_map": vs.get("missing", {}),
           "missing_layer": st["missing"], "translate": {"ok": 0, "bad": 0}, "bad_examples": [],
           "sys_big_pages": {"translated": 0, "refused": 0}, "reads": {"equal": 0, "both_refuse": 0, "differ": 0},
           "read_examples": [], "walk_mappings_match": mappings_match}
    for m in vs["mappings"]:
        va, size, pa = int(m["va"], 16), m["size"], int(m["pa"], 16)
        if m["ap"] == "VID":
            want = (pa, fb)
            want_pages = None
        elif m["ap"] == "PEER":
            want = None
            want_pages = None
        else:
            want_pages = _want_pages(m, ram)
            want = want_pages[0]
        ambiguous = _intersects_overlap(overlaps, va)
        reason = None
        try:
            got = gpu.translate(va)
        except exceptions.InvalidAddressException as e:
            got = None
            reason = e.reason if isinstance(e, L.GpuUnmappedAddressException) else None
        expected_refusal = ambiguous and got is None and reason == "covered by two mappings"
        if expected_refusal:
            out["translate"]["expected_refusals"] = out["translate"].get("expected_refusals", 0) + 1
        if expected_refusal or (not ambiguous and got == want):
            out["translate"]["ok"] += 1
        else:
            out["translate"]["bad"] += 1
            if len(out["bad_examples"]) < 10:
                out["bad_examples"].append({"va": m["va"], "ap": m["ap"], "want": str(want), "got": str(got)})
        if want_pages is not None and size > 4096:
            # every 4 KiB page of a SYS mapping: the layer must translate exactly where the map has a host page
            # and refuse exactly where it has none
            for i, off in enumerate(range(0, size, 4096)):
                ambiguous_page = _intersects_overlap(overlaps, va + off)
                reason = None
                try:
                    g = gpu.translate(va + off)
                except exceptions.InvalidAddressException as e:
                    g = None
                    reason = e.reason if isinstance(e, L.GpuUnmappedAddressException) else None
                w = want_pages[i]
                refused = ambiguous_page and g is None and reason == "covered by two mappings"
                if refused or (not ambiguous_page and g == w):
                    out["sys_big_pages"]["translated" if w is not None and not refused else "refused"] += 1
                else:
                    out["translate"]["bad"] += 1
                    if len(out["bad_examples"]) < 10:
                        out["bad_examples"].append({"va": f"{va + off:#x}", "ap": m["ap"], "want": str(w),
                                                    "got": str(g)})
        n = min(64, size)
        if _intersects_overlap(overlaps, va, n):
            try:
                ctx.layers.read(gpu.name, va, n)
                refusal = False
            except exceptions.InvalidAddressException as e:
                refusal = isinstance(e, L.GpuUnmappedAddressException) and e.reason == "covered by two mappings"
            if refusal:
                out["reads"]["expected_refusals"] = out["reads"].get("expected_refusals", 0) + 1
            else:
                out["reads"]["differ"] += 1
                if len(out["read_examples"]) < 10:
                    out["read_examples"].append({"va": m["va"], "expected": "ambiguity refusal", "got": "not refused for overlap"})
            continue
        via_gpu = _read(ctx, gpu.name, va, n)
        direct = _read(ctx, want[1], want[0], n) if want else "GpuUnmappedAddressException"
        if isinstance(via_gpu, bytes) and via_gpu == direct:
            out["reads"]["equal"] += 1
        elif isinstance(via_gpu, str) and isinstance(direct, str):
            out["reads"]["both_refuse"] += 1
            out["reads"].setdefault("refused_by", {}).setdefault(via_gpu, 0)
            out["reads"]["refused_by"][via_gpu] += 1
        else:
            out["reads"]["differ"] += 1
            if len(out["read_examples"]) < 10:
                out["read_examples"].append({"va": m["va"], "gpu": _read_status(via_gpu),
                                             "direct": _read_status(direct)})
    out["ok"] = (mappings_match and out["translate"]["bad"] == 0 and out["reads"]["differ"] == 0
                 and out["mappings_layer"] == out["mappings_map"] and out["missing_layer"] == out["missing_map"])
    out["seconds"] = round(time.time() - t0, 1)
    ctx.layers.del_layer(gpu.name)
    return out


def replay_iova_runs(doc: dict) -> list[tuple[int, int, int]]:
    """Rebuild the map's RM and IOMMU routes independently of its VA mappings.

    Resources preserve the selected GPU's RM run pairs. Pair by object-byte
    offset (including PteAdjust), then retain the runtime's hardware route precedence.
    Cross-check the saved RM counts so incomplete resource data cannot silently
    turn mapped pages into expected refusals. This is a consistency check, not
    independent validation of the RM records themselves.
    """
    from nvforensics.iommu.crosscheck import placement_refusal
    from nvforensics.iommu.iovamap import IovaMap
    from nvforensics.iommu.pageruns import as_runs

    entries = []
    for row in doc.get("resources", []):
        memory = row.get("memory") or {}
        if placement_refusal(memory) is not None:
            continue
        if memory.get("aperture") != "SYSMEM" or memory.get("pte_walk") != "ok":
            continue
        phys, iova = memory.get("runs") or [], memory.get("iova_runs") or []
        if not iova:
            continue
        if any(type(n) is not int or n <= 0 for runs in (phys, iova) for _a, n in runs):
            raise ValueError("RM_REPLAY_MISMATCH: nonpositive or invalid run length")
        if sum(n for _a, n in phys) != sum(n for _a, n in iova):
            continue  # Same byte-total gate as manifest_from_rm_counted.
        entries.append({"aspace": "SYSMEM", "runs": phys, "iova_runs": iova})
    rm = IovaMap.from_entries(entries)
    iommu = doc.get("iommu") or {}
    expected = iommu.get("rm_map")
    actual = {"objects": rm.stats["rm_objects"], "pages": len(rm)}
    if expected is not None and actual != expected:
        raise ValueError(f"RM_REPLAY_MISMATCH: reconstructed {actual}, saved {expected}")
    vtd = iommu.get("vtd")
    runs = [(int(a, 16), int(b, 16), n) for a, b, n in vtd["runs"]] if vtd else []
    if vtd:
        if "pci" in vtd:
            from nvforensics.pci import selected_pci
            if not vtd["pci"] or vtd["pci"] != selected_pci(doc):
                raise ValueError("VTD_REPLAY_UNVERIFIED: context does not match selected GPU")
        if "run_claims" in vtd:
            claims = [(int(a, 16), int(b, 16), n) for _, _, a, b, n in vtd["run_claims"]]
            pages = IovaMap.from_runs(claims).pages
            conflicts = [[hex(io), n] for io, n in pages.conflicts]
            if pages.runs != runs or conflicts != vtd.get("conflicts") or len(pages) != vtd.get("pages"):
                raise ValueError("VTD_REPLAY_UNVERIFIED: claimed and resolved translations disagree")
            runs = claims
        elif vtd.get("conflicts") or (vtd.get("contexts", 1) > 1 and "pci" in vtd):
            raise ValueError("VTD_REPLAY_UNVERIFIED: missing per-unit translation claims")
    return list(as_runs(rm.merge(IovaMap.from_runs(runs)).pages))


def check_map(ctx, L, doc: dict, fb: str, ram: str | None) -> list[dict]:
    chip = doc["capture"]["gpu"]["chip"]
    tag = doc["capture"]["driver"]["tag"]                    # required by the schema: the build the map was made with
    runs = replay_iova_runs(doc)
    route = (doc.get("iommu") or {}).get("route")

    def identity(vs: dict) -> bool:
        """Use the space's SYS translation mode. Older maps fall back to the recorded route."""
        if vs.get("sys_translation") is not None:
            return vs["sys_translation"] == "identity"
        return route == "pass-through"
    return [check_space(ctx, L, vs, fb, ram, chip, runs, tag, identity_sys=identity(vs)) for vs in doc["va_spaces"]]


def vram_specs(text: str) -> list[str]:
    """FILE@FB_BASE specs from the map's capture.vram.path (the plugins join --vram's specs with a space)."""
    return text.split()


def gpu_registry_acquisition(doc: dict):
    """Reopen exactly the registry and selected PCI recorded by a partitioned map."""
    from nvforensics.acq_gpu import recorded_acquisition
    return recorded_acquisition(doc)


def vram_acquisition(Acquisition, doc: dict, args):
    """The VRAM acquisition to check against: --vram, --vram-manifest or --capture-dir as given, else the one the map
    names (capture.vram.path) — never a manifest that merely sits beside the RAM image (a --vram cell's
    directory can hold another acquisition's manifest)."""
    from nvforensics.acq_gpu import recorded_pci, vram_mode
    mode = vram_mode(vars(args))
    if mode and args.capture_dir:
        raise ValueError("GPU_DATA_AMBIGUOUS: use --capture-dir alone for VRAM inputs")
    fb_size = int(doc["capture"]["gpu"]["fb_size"], 16)
    inputs = doc.get("producer", {}).get("inputs", {})
    expected = inputs.get("vram_manifest_sha256")
    if getattr(args, "gpu_data", None):
        from nvforensics.acq_gpu import recorded_acquisition
        return recorded_acquisition(doc, args.gpu_data)
    if not (args.vram or args.vram_manifest or args.capture_dir):
        selected = gpu_registry_acquisition(doc)
        if selected is not None:
            return selected
    elif inputs.get("gpu_data_sha256"):
        raise ValueError("selected-GPU map requires its recorded PCI-labelled registry; omit VRAM overrides")
    if args.vram:
        if expected is not None:
            raise ValueError("VRAM manifest SHA-256 recorded but raw files were supplied")
        return Acquisition.from_files([parse_spec(s) for s in args.vram], fb_size=fb_size,
                                      source={"format": "files", "specs": list(args.vram)})
    if args.capture_dir:
        return Acquisition.from_manifest(Path(args.capture_dir) / "manifest.json", args.capture_dir,
                                            fb_size=fb_size, expected_sha256=expected, expected_pci=recorded_pci(doc))
    manifest = args.vram_manifest
    if manifest is None:
        named = (doc["capture"].get("vram") or {}).get("path") or ""
        if not named:
            raise SystemExit("check_layers: the map names no VRAM (capture.vram.path): give --vram-manifest, --vram "
                             "or --capture-dir")
        if expected is None and not named.endswith(".json"):
            specs = vram_specs(named)
            if any("@" not in s for s in specs):        # a path with a space: the joined specs do not split back
                raise SystemExit(f"check_layers: the map's capture.vram.path {named!r} does not split into "
                                 "FILE@FB_BASE specs (a path with a space?): give --vram")
            return Acquisition.from_files([parse_spec(s) for s in specs], fb_size=fb_size,
                                          source={"format": "files", "specs": specs})
        manifest = named
    return Acquisition.from_manifest(manifest, fb_size=fb_size, expected_sha256=expected,
                                        expected_pci=recorded_pci(doc))


def vram_mismatch(doc: dict, args, acq) -> str | None:
    """Why the VRAM given is not the map's, or None: the map's capture.vram.path names other files (a manifest, or
    FILE@FB_BASE specs, compared resolved), or its bytes per status differ. Coverage alone cannot tell two
    acquisitions of one FB apart (one's manifest and another's files)."""
    vram = doc["capture"].get("vram") or {}
    named = vram.get("path") or ""
    inputs = doc.get("producer", {}).get("inputs", {})
    if inputs.get("gpu_data_sha256"):
        if (acq.source.get("gpu_data_sha256") != inputs["gpu_data_sha256"] or
                acq.source.get("gpu_pci") != inputs.get("gpu_pci")):
            return "selected-GPU map requires its recorded PCI-labelled registry; omit VRAM overrides"
    elif named and (args.vram or args.vram_manifest or args.capture_dir):
        if inputs.get("vram_manifest_sha256") is not None or named.endswith(".json"):
            given = Path(args.vram_manifest) if args.vram_manifest else (
                Path(args.capture_dir) / "manifest.json" if args.capture_dir else None)
            if given is None or given.resolve() != Path(named).resolve():
                return f"the map was made from {named}, not {given or ' '.join(args.vram)}"
        else:
            def norm(specs):
                return [(Path(f).resolve(), b) for f, b in (parse_spec(s) for s in specs)]
            mine = list(args.vram or [])
            if not mine or (" ".join(mine) != named and norm(mine) != norm(vram_specs(named))):
                return f"the map was made from {named}, not {' '.join(mine) or args.vram_manifest or args.capture_dir}"
    # A registry pins the manifest path, but its digest does not cover the manifest bytes.
    expected = inputs.get("vram_manifest_sha256")
    if expected is not None and expected != acq.source.get("manifest_sha256"):
        return "VRAM manifest SHA-256 differs from the map or the required manifest is missing"
    try:
        verify_coverage(doc, acq)
    except ValueError as exc:
        return str(exc)
    return None


def parse_spec(spec: str) -> tuple[str, int]:
    path, _, base = spec.rpartition("@")
    if not path:
        raise SystemExit(f"--vram {spec!r}: expected FILE@FB_BASE")
    return path, int(base, 0)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--map", required=True, help="GpuMemoryMap written by linux.nvidia.map.Map")
    src = ap.add_mutually_exclusive_group()
    src.add_argument("--gpu-data", help="the map's recorded PCI-labelled input registry")
    src.add_argument("--vram-manifest", help="the VRAM acquisition's manifest (default: the map's capture.vram.path)")
    src.add_argument("--vram", nargs="+", metavar="FILE@FB_BASE", help="VRAM image files, as the plugins take them")
    src.add_argument("--capture-dir", help="directory with manifest.json and the VRAM images it names")
    ap.add_argument("--nvidia-profile", metavar="DIR", help="generated profile for the map's driver build")
    ap.add_argument("--report", help="write the full result as JSON here")
    args = ap.parse_args(argv)

    from nvforensics import identity, profile
    from nvforensics.gmmu.fmt import FORMATS_DIR

    try:
        doc = read_map(args.map)
        driver = doc["capture"]["driver"]
        tag = driver["tag"]
        check_replay_mappings(doc, max_pages=MAX_SYS_PAGE_DETAILS)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, IndexError) as exc:
        print(f"check_layers: invalid map: {exc}", file=sys.stderr)
        return 2
    if not args.nvidia_profile:
        if not (FORMATS_DIR / f"{tag}.json").is_file():
            ap.error(f"no installed GMMU formats for {tag}. Supply --nvidia-profile DIR")
        return _replay(args, doc)

    try:
        prof = profile.Profile.load(args.nvidia_profile)
        build = identity.driver_build(driver.get("nvrm_id"))
        if prof.tag != tag or (build and not prof.matches(build)):
            ap.error(f"PROFILE_MISMATCH: {prof.root.name} does not match the map's driver build")
        recorded = (doc.get("producer", {}).get("tables") or {}).get("gmmu_formats_sha256")
        if recorded and recorded != prof.doc["files"]["gmmu_formats"]["sha256"]:
            ap.error("PROFILE_MISMATCH: GMMU format hash differs from the map")
        previous = profile.active(tag)
        profile.activate(prof)
    except (OSError, ValueError, KeyError) as exc:
        ap.error(str(exc))
    try:
        return _replay(args, doc)
    finally:
        if previous is None:
            profile.deactivate(tag)
        else:
            profile.activate(previous)


def _replay(args, doc) -> int:
    from volatility3.framework import contexts, interfaces
    from volatility3.framework.layers import lime, physical

    from nvforensics.acq import Acquisition

    t0 = time.time()
    try:
        ram_path = Path(doc["capture"]["ram"]["path"])
        verify_ram_size(doc)
    except (OSError, ValueError, TypeError, AttributeError, KeyError) as exc:
        print(f"check_layers: cannot verify RAM input: {exc}", file=sys.stderr)
        return 2
    try:
        acq = vram_acquisition(Acquisition, doc, args)
        why = vram_mismatch(doc, args, acq)
    except (OSError, ValueError, TypeError, AttributeError, KeyError, IndexError) as exc:
        print(f"check_layers {doc['capture']['id']}: VRAM_SOURCE_MISMATCH: {exc}", file=sys.stderr)
        return 2
    if why:
        print(f"check_layers {doc['capture']['id']}: VRAM_SOURCE_MISMATCH: {why}: not the images the map read",
              file=sys.stderr)
        return 2
    # A matching manifest digest and a matching PCI label are distinct checks.
    manifest_verified = None  # Raw FILE@FB_BASE inputs have no manifest.
    pci_verified = acq.source.get("manifest_pci_verified")
    if pci_verified is False:
        print("check_layers: manifest PCI unverified because the manifest or image lacks a PCI address",
              file=sys.stderr)
    if acq.source.get("manifest_sha256"):
        manifest_verified = doc.get("producer", {}).get("inputs", {}).get("vram_manifest_sha256") is not None
        if not manifest_verified:
            print("check_layers: VRAM manifest unverified because the map records no manifest SHA-256",
                  file=sys.stderr)
    if not ((doc["capture"].get("vram") or {}).get("acquisition") or {}).get("totals"):
        print(f"check_layers {doc['capture']['id']}: the map records no VRAM acquisition (capture.vram.acquisition): "
              "the VRAM given is not compared with it")
    L = load_layers_module()
    ctx = contexts.Context()
    fb = L.NvidiaFBLayer.create(ctx, acq)
    cp = interfaces.configuration.path_join("check", "ram_file")
    ctx.config[interfaces.configuration.path_join(cp, "location")] = ram_path.resolve().as_uri()
    ctx.add_layer(physical.FileLayer(ctx, cp, "ram_file"))
    cp = interfaces.configuration.path_join("check", "ram")
    ctx.config[interfaces.configuration.path_join(cp, "base_layer")] = "ram_file"
    ctx.add_layer(lime.LimeLayer(ctx, cp, "ram"))

    named = (f"manifest sha256 {acq.source['manifest_sha256'][:16]}…" if acq.source.get("manifest_sha256")
             else f"files {' '.join(acq.source.get('specs') or [])}")
    print(f"acquisition {acq.source.get('state')}: {named}; "
          + ", ".join(f"{k} {v:#x}" for k, v in acq.totals().items() if v)
          + f"; holes {[(k, s['holes']) for k, s in acq.source['scans'].items()]}; anomalies {acq.anomalies}")
    spaces = check_map(ctx, L, doc, fb.name, "ram")
    for s in spaces:
        print(f"  PDB {s['pdb']} {s['owner']}: mappings {s['mappings_layer']}/{s['mappings_map']}, missing "
              f"{s['missing_layer']}, translate ok {s['translate']['ok']} bad {s['translate']['bad']}, SYS>4K pages "
              f"{s['sys_big_pages']}, reads {s['reads']} — {'OK' if s['ok'] else 'DIFFERS'} ({s['seconds']} s)")
        for e in s["bad_examples"][:3] + s["read_examples"][:3]:
            print(f"    {e}")
    ok = all(s["ok"] for s in spaces) and not acq.anomalies
    result = "all OK" if ok else "DIFFERENCES"
    if ok and manifest_verified is False:
        result = "layers OK, manifest unverified"
    if ok and pci_verified is False:
        result = "layers OK, manifest PCI unverified" if manifest_verified else result + ", PCI unverified"
    print(f"check_layers {doc['capture']['id']}: {len(spaces)} spaces, {result}; "
          f"{time.time() - t0:.1f} s")
    if args.report:
        Path(args.report).write_text(json.dumps({"capture": doc["capture"]["id"], "acquisition": acq.to_json(),
                                                 "manifest_verified": manifest_verified,
                                                 "manifest_pci_verified": pci_verified,
                                                 "spaces": spaces, "ok": ok}, indent=1) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
