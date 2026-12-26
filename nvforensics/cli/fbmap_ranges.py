"""Check known framebuffer ranges against a framebuffer map.

Example with three synthetic rows in ranges.tsv (label, start, byte count)

    example1  0x1000  4096
    example2  0x2000  4096
    example3  0x4000  8192

    nvf-fbmap-ranges nvidia_fbmap.json.gz ranges.tsv --expect-ranges 3

Separate columns with spaces or tabs. Column numbers start at 1. Use decimal
or 0x-prefixed hexadecimal values, or pass --hex for unprefixed hexadecimal.
The report summarizes coverage, ownership and acquisition status. The command
exits with status 1 if a row fails to parse, a range is uncovered or an
expectation fails. Otherwise it exits with status 0.
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from ..fbmap.ranges import check, load_map, read_ranges, verdict
from .common import check_output_paths

__all__ = ["check", "load_map", "read_ranges", "main"]


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("fbmap")
    ap.add_argument("ranges")
    ap.add_argument("--start-col", type=int, default=2)
    ap.add_argument("--size-col", type=int, default=3)
    ap.add_argument("--hex", action="store_true", help="numbers are hex without a 0x prefix")
    ap.add_argument("--report")
    ap.add_argument("--expect-ranges", type=int,
                    help="require this many ranges (empty or header-only input otherwise permits zero)")
    ap.add_argument("--expect-class", help="every byte in this fbmap class (e.g. owned)")
    ap.add_argument("--one-owner", action="store_true", help="every range held entirely by one owner")
    ap.add_argument("--acquired", action="store_true", help="every byte in copied FB")
    args = ap.parse_args(argv)
    radix = 16 if args.hex else 0
    try:
        check_output_paths([args.report], [args.fbmap, args.ranges])
        ranges, bad, fmts = read_ranges(args.ranges, args.start_col, args.size_col, radix)
        rep = check(load_map(args.fbmap), ranges)
    except (OSError, ValueError, TypeError, KeyError, RuntimeError) as exc:
        ap.error(str(exc))
    rep.update(unparsed_lines=bad, start_formats=fmts, radix=radix)
    expect = args.expect_ranges is not None or args.expect_class or args.one_owner or args.acquired
    if expect:
        rep["verdict"] = verdict(rep, ranges=args.expect_ranges, cls=args.expect_class, one_owner=args.one_owner,
                                 acquired=args.acquired)
    if args.report:
        Path(args.report).write_text(json.dumps(rep, indent=1) + "\n")
    print(f"{rep['ranges']} ranges, {rep['bytes']:,} bytes ({bad} lines unparsed; start column {fmts})")
    print("by class:    " + ", ".join(f"{k} {v:,}" for k, v in sorted(rep["by_class"].items())))
    print("by owner:    " + (", ".join(f"{k} {v:,}" for k, v in rep["by_owner"].items()) or "none"))
    print("acquisition: " + ", ".join(f"{k} {v:,}" for k, v in sorted(rep["by_acquisition"].items())))
    print(f"held entirely by one owner: {rep['held_entirely_by_one_owner']}/{rep['ranges']}; "
          f"not covered by the map: {rep['uncovered']}")
    if expect:
        v = rep["verdict"]
        print("verdict:     " + ("pass" if v["pass"] else "FAIL: " + "; ".join(v["failed"])))
    return 0 if rep["uncovered"] == 0 and bad == 0 and (not expect or rep["verdict"]["pass"]) else 1


if __name__ == "__main__":
    sys.exit(main())
