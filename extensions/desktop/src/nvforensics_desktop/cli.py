"""Bounded descriptor inventory from core maps and original captured allocations."""
import argparse
import json
import sys
from pathlib import Path
from .inventory import run

OPTIONS = dict(max_map_bytes=64 << 20, max_items=2_000_000, max_pool_bytes=8 << 20,
               max_read_bytes=512 << 20, max_candidates=25_000, max_route_checks=5_000_000,
               max_surface_bytes=256 << 20, max_dimension=8192, chunk_bytes=1 << 20)

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('map')
    g = p.add_mutually_exclusive_group(required=True)
    g.add_argument('--manifest'); g.add_argument('--gpu-data')
    p.add_argument('--ram', help='same captured RAM as map; enables SYS descriptor pools')
    p.add_argument('--output', required=True, help='new JSON file; no overwrite')
    p.add_argument('--progress', action='store_true')
    for name, default in OPTIONS.items():
        p.add_argument('--'+name.replace('_','-'), type=int, default=default)
    a = p.parse_args(argv)
    try:
        if Path(a.output).exists():
            raise FileExistsError(a.output)
        progress = (lambda v: print(json.dumps(v), file=sys.stderr, flush=True)) if a.progress else None
        result = run(a.map, manifest=a.manifest, gpu_data=a.gpu_data, ram=a.ram, progress=progress,
                     **{k:getattr(a,k) for k in OPTIONS})
        with Path(a.output).open('x') as stream:
            json.dump(result, stream, indent=2, sort_keys=True, allow_nan=False); stream.write('\n')
    except (ValueError, OSError, EOFError) as exc:
        p.exit(2, str(exc)+'\n')
    print(json.dumps(result['summary'], sort_keys=True))
    return 0

if __name__ == '__main__':
    raise SystemExit(main())
