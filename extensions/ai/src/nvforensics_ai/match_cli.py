"""Match GGUF tensor bytes within inventoried framebuffer allocation streams."""
import argparse
import json
import sys
from pathlib import Path
from .gguf import GGUF
from .inventory import load_map, build_inventory
from .matching import selection, bound_acquisition, make_plan, match


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('map')
    p.add_argument('--gguf', required=True)
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument('--vram-manifest')
    source.add_argument('--gpu-data')
    p.add_argument('--output', required=True)
    p.add_argument('--max-read-bytes', type=int, default=32 << 30)
    p.add_argument('--max-map-items', type=int, default=1_000_000)
    p.add_argument('--max-candidates', type=int, default=10_000)
    p.add_argument('--chunk-bytes', type=int, default=4 << 20)
    p.add_argument('--plan-only', action='store_true', help='validate inputs and list read scope without reading raw VRAM')
    p.add_argument('--progress', action='store_true', help='write JSON progress to stderr')
    args = p.parse_args(argv)
    try:
        if Path(args.output).exists():
            raise ValueError('MATCH_OUTPUT_EXISTS: existing report is not overwritten')
        doc, provenance = load_map(args.map)
        inventory = build_inventory(doc, source=provenance, max_items=args.max_map_items)
        selected = selection(doc)
        acq = bound_acquisition(doc, selected, manifest=args.vram_manifest, gpu_data=args.gpu_data)
        with GGUF(args.gguf) as reference:
            if args.plan_only:
                result = dict(schema='nvforensics-ai/gguf-match-plan/1', status='plan_only',
                              source_map=provenance, selected_gpu=selected, plan=make_plan(inventory, acq, selected),
                              reference=dict(path=str(reference.path), bytes=reference.size,
                                             directory_sha256=reference.directory_sha256, tensors=reference.tensors),
                              raw_vram_bytes_read=0)
            else:
                progress = (lambda state: print(json.dumps(state), file=sys.stderr, flush=True)) if args.progress else None
                result = match(doc, provenance, reference, acq, max_read_bytes=args.max_read_bytes,
                               max_candidates=args.max_candidates, max_map_items=args.max_map_items, chunk_bytes=args.chunk_bytes, progress=progress)
        with Path(args.output).open('x', encoding='utf-8') as f:
            json.dump(result, f, indent=2, sort_keys=True, allow_nan=False)
            f.write('\n')
    except (OSError, ValueError, EOFError, LookupError) as exc:
        p.exit(2, f'{exc}\n')
    print(json.dumps(result.get('summary', {'status': result['status'], 'planned_scan_bytes': result['plan']['planned_scan_bytes']})))
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
