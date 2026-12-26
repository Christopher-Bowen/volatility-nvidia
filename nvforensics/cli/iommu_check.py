"""Compare VT-d translations with RM and CPU mappings for the same image.

    nvf-iommu-check --vtd "$OUT/nvidia_vtd.csv" --rm-json "$OUT/nvidia_rm.json" \\
        --nvidia-profile "$PROFILE" --vaspaces "$OUT/nvidia_vaspaces.json" -o "$OUT/iommu.txt"

For a walk JSON file, use the driver profile that produced the walk. A legacy
manifest already contains the decoded mappings. With --compare, the recorded
summary must match the current report. A difference returns exit status 1.
"""
from __future__ import annotations

import argparse
import difflib
import json
import sys
from pathlib import Path

from ..iommu.crosscheck import RUNS_RE, manifest_from_rm, report
from ..profile import Profile
from ..rm.tables import RmTables, TagUnsupported, available_tags


def rm_manifest(walk: dict, profile_path=None) -> list[dict]:
    """Decode the system aperture using the exact driver tag in the walk."""
    if not isinstance(walk, dict) or not isinstance(walk.get("tag"), str) or not walk["tag"]:
        raise SystemExit("the walk JSON names no driver tag (expected a nonempty string)")
    tag = walk["tag"]
    if profile_path is not None:
        profile = Profile.load(profile_path)
        if profile.tag != tag:
            raise ValueError(f"PROFILE_MISMATCH: profile tag {profile.tag} differs from walk tag {tag}")
        tables = RmTables(tag, path=profile.path("rm_tables"))
    elif tag in available_tags():
        tables = RmTables(tag)
    else:
        raise TagUnsupported(f"no RM tables for tag {tag!s}: --rm-json requires --nvidia-profile DIR for the walk's driver tag")
    return manifest_from_rm(walk, sysmem=tables.addr("SYSMEM"))


def legacy_equivalent(ours: str, recorded: str) -> tuple[bool, list[str]]:
    """Equal apart from the run count, which must be the recorded count minus one."""
    diff = [d for d in difflib.unified_diff(recorded.splitlines(), ours.splitlines(), "recorded", "nvf", lineterm="")]
    a, b = RUNS_RE.search(recorded), RUNS_RE.search(ours)
    if not a or not b:
        return ours == recorded, diff
    fixed = RUNS_RE.sub(lambda m: f"{m.group(1)}{int(m.group(2)) + 1}{m.group(3)}", ours, count=1)
    return fixed == recorded and int(a.group(2)) == int(b.group(2)) + 1, diff


def compare_reports(ours: str, recorded: str) -> tuple[bool, list[str]]:
    """Compare current reports without changing counts or other evidence values."""
    diff = list(difflib.unified_diff(recorded.splitlines(keepends=True), ours.splitlines(keepends=True),
                                   "recorded", "current"))
    return ours == recorded, diff


def check_output_paths(outputs, inputs) -> None:
    """Refuse input/output and output/output aliases before writing evidence."""
    protected = [Path(p) for p in inputs if p is not None]
    for value in outputs:
        if value is None:
            continue
        path = Path(value)
        for other in protected:
            if path.resolve() == other.resolve() or (path.exists() and other.exists() and path.samefile(other)):
                raise ValueError(f"output {path} aliases another input or output: {other}")
        protected.append(path)


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--vtd", required=True, help="IOVA map CSV (linux.nvidia.iova)")
    g = ap.add_mutually_exclusive_group(required=True)
    g.add_argument("--rm-json", help="walk JSON (linux.nvidia.map's nvidia_rm.json)")
    g.add_argument("--manifest", help="legacy manifest JSON")
    ap.add_argument("--nvidia-profile", metavar="DIR", help="matching driver profile for --rm-json")
    ap.add_argument("--uva", help="linux.nvidia.uva CSV (the CPU route)")
    ap.add_argument("--vaspaces", help="VA-space JSON, e.g. linux.nvidia.vaspaces' nvidia_vaspaces.json (per-space coverage)")
    ap.add_argument("-o", "--out", help="write the text report here")
    ap.add_argument("--json", help="write the numbers here")
    ap.add_argument("--compare", help="recorded report to compare with the current report; exit 1 on differences")
    args = ap.parse_args(argv)

    rd = lambda p: Path(p).read_text(encoding="utf-8", errors="surrogateescape")   # noqa: E731
    if args.manifest and args.nvidia_profile is not None:
        ap.error("--nvidia-profile can only be used with --rm-json")
    try:
        inputs = [args.vtd, args.rm_json, args.manifest, args.uva, args.vaspaces, args.compare]
        if args.nvidia_profile:
            profile = Profile.load(args.nvidia_profile)
            inputs.extend([profile.root / "profile.json", *(profile.path(k) for k in profile.doc["files"])])
        check_output_paths([args.out, args.json], inputs)
        recorded = rd(args.compare) if args.compare else None
        manifest = (rm_manifest(json.loads(rd(args.rm_json)), args.nvidia_profile)
                    if args.rm_json else json.loads(rd(args.manifest)))
        text, stats = report(rd(args.vtd), manifest, rd(args.uva) if args.uva else None,
                             json.loads(rd(args.vaspaces)) if args.vaspaces else None)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RuntimeError, SystemExit) as exc:
        ap.error(str(exc))
    stats["rm_objects"] = len(manifest)
    sys.stdout.write(text)
    if args.out:
        Path(args.out).write_text(text)
    if args.json:
        Path(args.json).write_text(json.dumps(stats, indent=1) + "\n")
    if args.compare:
        ok, diff = compare_reports(text, recorded)
        print(f"\nvs {args.compare}: {'IDENTICAL' if ok else 'DIFFERENT'}")
        for line in diff:
            print("  " + line.rstrip("\n"))
        return 0 if ok else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
