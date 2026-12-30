"""Decode supported inventoried surfaces after fresh source/target verification."""
import argparse
import json
import sys
from .decode import run, OPTIONS

def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument('inventory');p.add_argument('map');p.add_argument('--output-dir',required=True)
    g=p.add_mutually_exclusive_group(required=True);g.add_argument('--manifest');g.add_argument('--gpu-data')
    p.add_argument('--ram');p.add_argument('--progress',action='store_true')
    p.add_argument('--nvidia-profile', help='exact external NVIDIA driver profile used for the map')
    for k,v in OPTIONS.items():p.add_argument('--'+k.replace('_','-'),type=int,default=v)
    a=p.parse_args(argv)
    try:
        r=run(a.inventory,a.map,a.output_dir,manifest=a.manifest,gpu_data=a.gpu_data,ram=a.ram,nvidia_profile=a.nvidia_profile,
              progress=(lambda v:print(json.dumps(v),file=sys.stderr,flush=True)) if a.progress else None,
              **{k:getattr(a,k) for k in OPTIONS})
    except (ValueError,OSError,EOFError) as exc:p.exit(2,str(exc)+'\n')
    print(json.dumps(r['summary'],sort_keys=True));return 0

if __name__=='__main__':raise SystemExit(main())
