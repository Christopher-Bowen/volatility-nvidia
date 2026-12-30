"""Offline map-to-inventory adapter. No evidence paths inside the map are opened."""
import argparse
import json
from pathlib import Path
from .inventory import build_inventory, load_map, MAX_ITEMS, MAX_MAP_BYTES

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("map")
    p.add_argument("--output", required=True, help="new JSON file; existing files are refused")
    p.add_argument("--max-map-bytes", type=int, default=MAX_MAP_BYTES)
    p.add_argument("--max-items", type=int, default=MAX_ITEMS)
    args = p.parse_args(argv)
    try:
        doc, source = load_map(args.map, args.max_map_bytes)
        report = build_inventory(doc, source=source, max_items=args.max_items)
        with Path(args.output).open("x", encoding="utf-8") as stream:
            json.dump(report, stream, indent=2, sort_keys=True, allow_nan=False)
            stream.write("\n")
    except (OSError, ValueError, EOFError) as exc:
        p.exit(2, f"{exc}\n")
    print(json.dumps(report["summary"], sort_keys=True))
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
