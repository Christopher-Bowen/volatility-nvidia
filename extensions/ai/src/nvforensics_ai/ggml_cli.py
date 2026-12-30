"""Recognize build-pinned GGML RAM objects and join their pointers to GPU allocations."""
import argparse
import json
import sys
from pathlib import Path
from .ggml_recognize import run_recognition


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('map');p.add_argument('--ram',required=True);p.add_argument('--kernel-isf',required=True)
    group=p.add_mutually_exclusive_group(required=True);group.add_argument('--vram-manifest');group.add_argument('--gpu-data')
    p.add_argument('--profile',action='append',help='explicit profile JSON; default uses shipped build profiles')
    p.add_argument('--max-map-items',type=int,default=1_000_000);p.add_argument('--max-scan-bytes',type=int,default=512<<20)
    p.add_argument('--max-ram-bytes',type=int,default=1<<30);p.add_argument('--max-processes',type=int,default=256)
    p.add_argument('--output',required=True);p.add_argument('--progress',action='store_true');a=p.parse_args(argv)
    try:
        if Path(a.output).exists():raise ValueError('GGML_OUTPUT_EXISTS: existing report is not overwritten')
        progress=(lambda s:print(json.dumps(s),file=sys.stderr,flush=True)) if a.progress else None
        r=run_recognition(a.map,a.ram,a.kernel_isf,manifest=a.vram_manifest,gpu_data=a.gpu_data,profile_paths=a.profile,
            max_map_items=a.max_map_items,max_scan_bytes=a.max_scan_bytes,max_ram_bytes=a.max_ram_bytes,max_processes=a.max_processes,progress=progress)
        with Path(a.output).open('x') as f:json.dump(r,f,indent=2,sort_keys=True,allow_nan=False);f.write('\n')
    except (OSError,ValueError,LookupError) as e:p.exit(2,str(e)+'\n')
    print(json.dumps(r['summary']));return 0


if __name__=='__main__':raise SystemExit(main())
