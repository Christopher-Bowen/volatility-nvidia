"""Offline browser recovery command-line interfaces."""
import argparse
import json
from . import inventory, extract, objects

def common(p, limits):
    p.add_argument("map")
    p.add_argument("--output",required=True,help="new evidence directory; no overwrite")
    p.add_argument("--ram",required=True);p.add_argument("--kernel-isf",required=True)
    g=p.add_mutually_exclusive_group(required=True)
    g.add_argument("--manifest");g.add_argument("--gpu-data")
    for k,v in limits.items():p.add_argument("--"+k.replace("_","-"),type=int,default=v)

def execute(kind, argv):
    module={"inventory":inventory,"extract":extract,"objects":objects}[kind]
    limits=extract.OPTIONS if kind=="extract" else inventory.OPTIONS
    p=argparse.ArgumentParser(description=module.__doc__)
    if kind=="extract":
        p.add_argument("inventory")
        p.add_argument("--pid",type=int,action="append",dest="pids",help="explicit captured resource-holder PID; default identified Chromium families")
        p.add_argument("--surfaces",help="existing same-map desktop surface inventory")
        p.add_argument("--nvidia-profile",help="exact driver profile for optional surface decoding")
    common(p,limits);a=p.parse_args(argv)
    args=dict(ram=a.ram,kernel_isf=a.kernel_isf,manifest=a.manifest,gpu_data=a.gpu_data,
              **{k:getattr(a,k) for k in limits})
    try:
        if kind=="extract":r=extract.run(a.inventory,a.map,a.output,pids=a.pids,surfaces=a.surfaces,nvidia_profile=a.nvidia_profile,**args)
        else:r=module.run(a.map,a.output,**args)
    except (ValueError,OSError,KeyError,TypeError,EOFError) as exc:p.exit(2,str(exc)+"\n")
    print(json.dumps(r["summary"],sort_keys=True));return 0

def inventory_main(argv=None):return execute("inventory",argv)
def extract_main(argv=None):return execute("extract",argv)
def objects_main(argv=None):return execute("objects",argv)
