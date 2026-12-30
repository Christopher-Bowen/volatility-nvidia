"""Recover layer-zero KV token candidates or validate a supplied sequence."""
import argparse
import json
import sys
from pathlib import Path
from volatility3.framework import exceptions
from . import __version__
from .kv_inputs import Inputs,report
from .kv_invert import recover,thresholds
from .kv_replay import replay
from .kv_membership import classify_recovery


def main(argv=None):
    p=argparse.ArgumentParser(description=__doc__);sub=p.add_subparsers(dest='mode',required=True)
    for name in ('recover','replay','membership'):
        s=sub.add_parser(name);s.add_argument('map');s.add_argument('--ggml-report',required=True);s.add_argument('--matches',required=True);s.add_argument('--gguf',required=True)
        s.add_argument('--ram',required=True);s.add_argument('--kernel-isf',required=True);s.add_argument('--pid',type=int)
        group=s.add_mutually_exclusive_group(required=True);group.add_argument('--gpu-data');group.add_argument('--vram-manifest')
        s.add_argument('--profile',action='append');s.add_argument('--owner-profile',action='append');s.add_argument('--max-map-items',type=int,default=2_000_000)
        s.add_argument('--max-relative-error',type=float,default=0.05);s.add_argument('--progress',action='store_true');s.add_argument('--output',required=True)
        if name=='recover':
            s.add_argument('--position-limit',type=int,help='exclusive upper position bound; default is GGUF context length')
            s.add_argument('--min-relative-margin',type=float,default=0.02);s.add_argument('--vocab-block-rows',type=int,default=512)
            s.add_argument('--max-work',type=int,default=2_000_000_000_000)
        elif name=='replay':s.add_argument('--sequence',required=True,help='JSON object with sequence: [{cell,token_id,position}, ...]')
    a=p.parse_args(argv)
    try:
        if Path(a.output).exists():raise ValueError('KV_OUTPUT_EXISTS: existing output is preserved')
        thresholds(a.max_relative_error, a.min_relative_margin if a.mode=='recover' else 0.02)
        if a.mode=='recover' and a.position_limit is not None and not 2<=a.position_limit<=65536:raise ValueError('KV_POSITION: bound must be 2..65536')
        progress=(lambda x:print(json.dumps(x),file=sys.stderr,flush=True)) if a.progress else None
        with Inputs(a.map,a.ggml_report,a.matches,a.gguf,a.ram,a.kernel_isf,manifest=a.vram_manifest,gpu_data=a.gpu_data,pid=a.pid,profile_paths=a.profile,max_map_items=a.max_map_items,progress=progress,require_membership=a.mode!='replay',owner_profile_paths=a.owner_profile) as inputs:
            if a.mode=='recover':
                result=recover(inputs.model,inputs.k,inputs.v,position_limit=a.position_limit if a.position_limit is not None else inputs.model.context_length,
                    max_error=a.max_relative_error,min_margin=a.min_relative_margin,block_rows=a.vocab_block_rows,max_work=a.max_work,progress=progress)
                result=classify_recovery(result,inputs.membership,inputs.model)
            elif a.mode=='membership':
                result=inputs.membership.copy();result['summary']=dict(cache_cells=len(result['cells']),used_cells=len(result['used_cells']),sequence_member_cells=len(result['sequence_member_cells']),sequences=len(result['sequence_ids']))
            else:
                doc,source=report(a.sequence,4<<20)
                if set(doc)!={'sequence'}:raise ValueError('KV_REPLAY: expected a sequence-only object')
                result=replay(inputs.model,inputs.k,inputs.v,doc['sequence'],max_error=a.max_relative_error);result['supplied_sequence']=source
            inputs.unchanged();result.update(producer=dict(version=__version__),inputs=inputs.provenance)
            with Path(a.output).open('x') as f:json.dump(result,f,sort_keys=True,indent=2,allow_nan=False);f.write('\n')
    except (OSError,ValueError,LookupError,exceptions.InvalidAddressException) as e:p.exit(2,str(e)+'\n')
    print(json.dumps(result['summary']));return 0


if __name__=='__main__':raise SystemExit(main())
