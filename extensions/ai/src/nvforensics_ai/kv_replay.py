"""Supplied-sequence consistency only. This module performs no token search."""
import numpy as np
from .gguf import fail
from .kv_invert import thresholds


def replay(model,k,v,sequence,max_error=0.05):
    thresholds(max_error)
    if not isinstance(sequence,list) or not 1<=len(sequence)<=min(len(k),16384):fail('KV_REPLAY','expected bounded nonempty list of cell/token_id/position records')
    seen=set()
    for r in sequence:
        if not isinstance(r,dict) or set(r)!={'cell','token_id','position'} or any(type(x) is not int for x in r.values()):fail('KV_REPLAY','invalid supplied sequence record')
        if not 0<=r['cell']<len(k) or r['cell'] in seen or not 0<=r['token_id']<model.vocab or not 0<=r['position']<65536:fail('KV_REPLAY','duplicate/out-of-range sequence record')
        seen.add(r['cell'])
    inv=model.base**(-np.arange(0,model.hd,2,dtype=np.float64)/model.hd);rows=[]
    for start in range(0,len(sequence),128):
        batch=sequence[start:start+128];ids=[r['token_id'] for r in batch];positions=np.array([r['position'] for r in batch])
        predv=model.project_ids(ids);predk=model.project_ids(ids,'k').reshape(-1,model.nh,model.hd//2,2)
        angles=positions[:,None,None]*inv[None,None,:];cs,sn=np.cos(angles),np.sin(angles)
        predk=np.stack((predk[...,0]*cs-predk[...,1]*sn,predk[...,0]*sn+predk[...,1]*cs),axis=-1).reshape(-1,model.dk)
        for r,pk,pv in zip(batch,predk,predv):
            cell=r['cell'];valid=np.isfinite(k[cell]).all() and np.isfinite(v[cell]).all() and np.linalg.norm(k[cell])>0 and np.linalg.norm(v[cell])>0
            ke=float(np.linalg.norm(pk-k[cell])/np.linalg.norm(k[cell])) if valid else None
            ve=float(np.linalg.norm(pv-v[cell])/np.linalg.norm(v[cell])) if valid else None
            rows.append(dict(**r,k_relative_error=ke,v_relative_error=ve,status='consistent' if valid and max(ke,ve)<=max_error else 'inconsistent'))
    return dict(schema='nvforensics-ai/kv-replay-validation/1',method='supplied_sequence_layer0_forward_projection',
        summary=dict(supplied_cells=len(rows),consistent_cells=sum(r['status']=='consistent' for r in rows),inconsistent_cells=sum(r['status']!='consistent' for r in rows)),
        comparisons=rows,max_relative_error=max_error,scope='Consistency of supplied token IDs/positions with captured layer-zero K/V; no vocabulary search, independent recovery count, live-cell proof or later-layer replay.')
