"""nvf-map-check — validate GpuMemoryMaps, check them against a record, compare two maps.

    nvf-map-check record record.yaml STATE=map.json.gz [STATE=map.json.gz ...]
    nvf-map-check compare reference.json.gz map.json.gz           # normalised whole-map equality
    nvf-map-check validate map.json.gz [...]

record: every check in the YAML, per state and across states; exit 0 iff all pass (skipped checks for states not
given are listed). compare: exit 0 iff the normalised documents are identical (schema.normalise drops producer and
paths and orders lists); otherwise the first differing paths. --show must be positive and limits display only.
--ignore drops fields from both sides (dot paths; a list
applies the rest to each element). Against a map imported from legacy outputs, ignore what the legacy outputs never
carried: `instance_block_candidates rejected_candidates rejected_missing instance_block_filtered anomalies host.vmas
capture.vram.acquisition checks.rm_walk resources.memory.memdesc
resources.memory.memdesc_root resources.memory.dup_count resources.memory.memory_obj resources.memory.memdesc_owner
resources.memory.dup_next resources.memory.dup_prev resources.memory.page_count resources.memory.iova_state
resources.memory.iova_note resources.memory.pte_note attribution.rule attribution.owner_from_rm
attribution.owner_by_rule attribution.owner_ambiguous attribution.owner_window_misses`. Not `attribution` as a whole:
its owner-row counts (fb_owners_kept, fb_owners_dropped and the legacy rule's counts) do compare.
"""
from __future__ import annotations

import argparse
import collections
import json
import sys
from pathlib import Path

from .. import gpumap
from ..mapcheck import evaluate
from ..schema import _json_equal, diff, normalise, validate
from .common import check_output_paths


def _short(v) -> str:
    s = json.dumps(v, sort_keys=True)
    return s if len(s) <= 160 else s[:157] + "..."


def load_record(path: str) -> dict:
    """A record file: YAML (the source) or its JSON twin (same content; for environments without PyYAML)."""
    return _load_record_with_path(path)[0]


def _load_record_with_path(path: str) -> tuple[dict, Path]:
    """Return the loaded record and the actual input selected for it."""
    p = Path(path)
    if p.suffix == ".json":
        return json.loads(p.read_text()), p
    try:
        import yaml
    except ImportError:
        twin = p.with_suffix(".json")
        if twin.exists():
            print(f"(PyYAML not installed: reading {twin.name})")
            return json.loads(twin.read_text()), twin
        raise SystemExit(f"PyYAML not installed and no {twin.name} next to {p.name}")
    return yaml.safe_load(p.read_text()), p


def cmd_record(args) -> int:
    maps = [spec.split("=", 1) for spec in args.maps]
    check_output_paths([args.report], [args.record, *(path for _state, path in maps)])
    rec, record_path = _load_record_with_path(args.record)
    check_output_paths([args.report], [record_path])
    docs = {}
    for st, path in maps:
        docs[st] = gpumap.read(path)
        errs = validate(docs[st])
        if errs:
            print(f"{st}: {path} does not validate: {errs[:3]}")
            return 2
    res = evaluate(rec, docs)
    by = collections.Counter(r["status"] for r in res)
    for r in res:
        if r["status"] != "pass" or args.verbose:
            print(f"[{r['status']}] {r['id']} ({r['state']}, result {r.get('result')}): observed {_short(r.get('observed'))}"
                  + (f"  expected {_short(r.get('expected'))}" if r["status"] == "FAIL" else "")
                  + (f"  {r.get('note')}" if r["status"] == "error" else ""))
    print(f"record {rec.get('capture')} ({len(rec['checks'])} checks) on {', '.join(docs)}: "
          + ", ".join(f"{k} {v}" for k, v in sorted(by.items())))
    if args.report:
        Path(args.report).write_text(json.dumps(res, indent=1) + "\n")
    return 0 if not by.get("FAIL") and not by.get("error") else 1


def drop(node, path: list[str]) -> None:
    """Remove `path` (dot-separated keys; lists apply the rest of the path to every element)."""
    if isinstance(node, list):
        for x in node:
            drop(x, path)
    elif isinstance(node, dict) and path:
        if len(path) == 1:
            node.pop(path[0], None)
        elif path[0] in node:
            drop(node[path[0]], path[1:])


def cmd_compare(args) -> int:
    a, b = normalise(gpumap.read(args.a)), normalise(gpumap.read(args.b))
    for k in args.ignore:
        drop(a, k.split("."))
        drop(b, k.split("."))
    # The verdict is independent of the bounded diagnostic list.
    if _json_equal(a, b):
        print(f"identical after normalisation ({args.a} vs {args.b})")
        return 0
    d = diff(a, b, limit=args.show)[:args.show]
    print(f"maps differ ({args.a} vs {args.b}); {len(d)}{'+' if len(d) >= args.show else ''} differing paths shown:")
    for line in d:
        print("  " + line)
    return 1


def cmd_validate(args) -> int:
    bad = 0
    for p in args.maps:
        errs = validate(gpumap.read(p))
        print(f"{p}: {'valid' if not errs else f'{len(errs)} errors'}")
        for e in errs[:10]:
            print(f"  {e}")
        if len(errs) > 10:
            print(f"  +{len(errs) - 10} more")
        bad += bool(errs)
    return 1 if bad else 0


def _positive_show(value: str) -> int:
    value = int(value)
    if value <= 0:
        raise argparse.ArgumentTypeError("--show must be a positive integer")
    return value


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("record")
    r.add_argument("record")
    r.add_argument("maps", nargs="+", help="STATE=map.json[.gz]")
    r.add_argument("-v", "--verbose", action="store_true", help="print passing checks too")
    r.add_argument("--report", help="write every check result as JSON here")
    c = sub.add_parser("compare")
    c.add_argument("a")
    c.add_argument("b")
    c.add_argument("--ignore", nargs="*", default=[])
    c.add_argument("--show", type=_positive_show, default=30, help="maximum differing paths to display (positive)")
    v = sub.add_parser("validate")
    v.add_argument("maps", nargs="+")
    args = ap.parse_args(argv)
    if args.cmd == "record":
        try:
            return cmd_record(args)
        except (OSError, ValueError, RuntimeError) as exc:
            ap.error(str(exc))
    return {"record": cmd_record, "compare": cmd_compare, "validate": cmd_validate}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
