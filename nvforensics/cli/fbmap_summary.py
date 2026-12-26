"""nvf-fbmap-summary — the totals, checks and PMA facts of one or more fbmap JSON files (linux.nvidia.fbmap --json).

    nvf-fbmap-summary NAME=fbmap/nvidia_fbmap.json.gz [NAME=...] [--json out.json]

Per map: coverage, run count, the PMA (Heap class, regions, free frames from the bitmaps vs RM's own count), MiB per
class and content, and the cross-checks. Exit 0 only with complete framebuffer coverage, a PMA with complete
allocation-state evidence, and zero must-be-zero checks. Known failures take precedence; otherwise
incomplete/absent PMA state is a nonzero skip. Older fbmap files without explicit allocation_state_complete
evidence also skip.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .. import anomalies
from .common import check_output_paths
from .fbmap_ranges import load_map

MUST_BE_ZERO = ("owner_overlap_bytes", "owned_but_pma_free_bytes", "structure_in_pma_free_bytes")


def summarise(m: dict) -> dict:
    c, p = m["checks"], m["pma"]
    return {"complete": c["coverage"]["complete"], "runs": len(m["runs"]),
            "pma": {"found": p.get("found"), "heap_class": p.get("heap_class"),
                    "regions": [[r["base"], r["limit"], r["frames"]] for r in p.get("regions", [])],
                    "allocation_state_complete": p.get("allocation_state_complete"),
                    "bitmap_free_frames": p.get("bitmap_free_frames") if p.get("allocation_state_complete") is True else None,
                    "known_region_free_frames": p.get("known_region_free_frames"),
                    "stats_free_frames": p.get("stats_free_frames"),
                    "anomalies": p.get("anomalies", [])},
            "MiB": {k: {kk: round(v / 2**20, 1) for kk, v in sorted(t.items())} for k, t in m["totals"].items()},
            "checks": {k: v for k, v in c.items() if k not in ("coverage", "by_acquisition", "content_scanned")}}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("maps", nargs="+", help="NAME=path or path")
    ap.add_argument("--json")
    args = ap.parse_args(argv)
    try:
        check_output_paths([args.json], [spec.rpartition("=")[2] for spec in args.maps])
    except (OSError, ValueError, RuntimeError) as exc:
        ap.error(str(exc))
    out, ok = {}, True
    for spec in args.maps:
        name, _, path = spec.rpartition("=")
        s = summarise(load_map(path))
        out[name or path] = s
        p = s["pma"]
        # Unknown allocation state cannot turn zero observed violations into a passing check.
        if not s["complete"] or any(s["checks"][k] for k in MUST_BE_ZERO):
            state = "CHECK FAILED"                    # known failures win even when PMA evidence is absent
        elif not p["found"]:
            state = "SKIPPED: PMA not found, PMA-dependent checks not fully evaluated"
        elif p["allocation_state_complete"] is not True:
            state = "SKIPPED: PMA allocation state incomplete or unknown; checks not fully evaluated"
        else:
            state = "ok"
        ok &= state == "ok"
        print(f"== {name or path}: complete {s['complete']}, {s['runs']:,} runs, {state}")
        extra = "; " + "; ".join(anomalies.text(a) for a in p["anomalies"]) if p["anomalies"] else ""
        free = p["bitmap_free_frames"] if p["bitmap_free_frames"] is not None else "unknown"
        print(f"   PMA {p['heap_class'] if p['found'] else 'not found'}: regions {p['regions']}; free frames "
              f"{free} (RM's count {p['stats_free_frames']}){extra}")
        if p["allocation_state_complete"] is not True and p["known_region_free_frames"] is not None:
            print(f"   readable-region free-frame subtotal {p['known_region_free_frames']}; not a complete total")
        for k, t in s["MiB"].items():
            print(f"   {k:13s} " + ", ".join(f"{kk} {v:,}" for kk, v in t.items()))
        print("   checks " + ", ".join(f"{k} {v:#x}" if isinstance(v, int) and not isinstance(v, bool)
                                     else f"{k} {v}" for k, v in s["checks"].items()))
    if args.json:
        Path(args.json).write_text(json.dumps(out, indent=1) + "\n")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
