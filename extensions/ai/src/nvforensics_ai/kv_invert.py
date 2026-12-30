"""Token inversion and K-position search, with no expected sequence input."""
import collections
import math
import numpy as np
from .gguf import fail


def thresholds(max_error=0.05, min_margin=0.02):
    if any(type(v) not in (float,int) or not math.isfinite(v) or not 0<v<=1 for v in (max_error,min_margin)):
        fail('KV_THRESHOLD','error and margin thresholds must be finite in (0,1]')
    return dict(max_relative_error=max_error,min_relative_distance_margin=min_margin)


def _distance(a,b):
    return np.maximum(np.sum(a*a,axis=1)[:,None]+np.sum(b*b,axis=1)[None,:]-2*(a@b.T),0)


class VocabularySearch:
    """Stream every reference row through full-vector distance comparison.

    Only numerically identical observed vectors share work (including signed zero). No shortlist or projection
    filter removes a reference token. Two best distances/IDs are retained per
    observed vector, with a direct-residual recomputation for reported errors.
    """
    def __init__(self,model,*,block_rows=512,max_work=2_000_000_000_000,progress=None):
        if type(block_rows) is not int or not 2<=block_rows<=1024 or type(max_work) is not int or max_work<=0:
            fail('KV_BUDGET','invalid vocabulary block/work bound')
        self.model=model;self.block_rows=block_rows;self.max_work=max_work;self.progress=progress

    def search(self,queries):
        unique,inverse=np.unique(queries,axis=0,return_inverse=True);m=self.model
        work=m.vocab*m.e*m.dk+len(unique)*m.vocab*m.dk+len(unique)*2*m.e*m.dk
        if work>self.max_work:fail('KV_BUDGET','full vocabulary search exceeds work budget')
        best=np.full((len(unique),2),np.inf);ids=np.full((len(unique),2),-1,dtype=np.int64)
        for start in range(0,m.vocab,self.block_rows):
            end=min(start+self.block_rows,m.vocab)
            candidates=m.normalized(m.rows(start,end)) @ m.wv.T
            if not np.isfinite(candidates).all():fail('KV_NONFINITE','nonfinite vocabulary projection')
            for q in range(0,len(unique),128):
                stop=min(q+128,len(unique));dist=_distance(unique[q:stop],candidates)
                order=np.argsort(dist,axis=1,kind='stable')[:,:2]
                newd=np.take_along_axis(dist,order,axis=1);newi=order+start
                ds=np.concatenate((best[q:stop],newd),axis=1);ix=np.concatenate((ids[q:stop],newi),axis=1)
                rank=np.lexsort((ix,ds),axis=1)[:,:2]
                best[q:stop]=np.take_along_axis(ds,rank,axis=1);ids[q:stop]=np.take_along_axis(ix,rank,axis=1)
            if self.progress and (start%8192==0 or end==m.vocab):
                self.progress(dict(phase='full_vocabulary_search',rows=end,total=m.vocab,unique_queries=len(unique)))
        for start in range(0,len(unique),128):
            end=min(start+128,len(unique));ix=ids[start:end]
            vectors=m.project_ids(ix.ravel()).reshape(end-start,2,m.dk)
            ds=np.sum((vectors-unique[start:end,None,:])**2,axis=2);rank=np.lexsort((ix,ds),axis=1)
            best[start:end]=np.take_along_axis(ds,rank,axis=1);ids[start:end]=np.take_along_axis(ix,rank,axis=1)
        return dict(ids=ids[:,0][inverse],runner_ids=ids[:,1][inverse],distance=best[:,0][inverse],runner_distance=best[:,1][inverse],
            eligible=np.full(len(queries),m.vocab),unique_vectors=len(unique),full_projected_vocabulary_rows=m.vocab,work=work)


def position_search(model,ids,observed,limit):
    if type(limit) is not int or not 2<=limit<=65536:fail('KV_POSITION','position search requires explicit finite bound 2..65536')
    inv=model.base**(-np.arange(0,model.hd,2,dtype=np.float64)/model.hd)
    angles=np.arange(limit,dtype=np.float64)[:,None]*inv
    cs,sn=np.cos(angles),np.sin(angles);positions=[];second=[];errors=[];other_errors=[]
    for start in range(0,len(ids),128):
        token_ids=ids[start:start+128];ref=model.project_ids(token_ids,'k').reshape(-1,model.nh,model.hd//2,2)
        obs=observed[start:start+len(token_ids)].reshape(ref.shape)
        aa=(ref[...,0]*obs[...,0]+ref[...,1]*obs[...,1]).sum(axis=1)
        bb=(ref[...,0]*obs[...,1]-ref[...,1]*obs[...,0]).sum(axis=1)
        scores=cs@aa.T+sn@bb.T;idx=np.argsort(-scores,axis=0,kind='stable')[:2]
        # Direct residuals for the top two avoid cancellation in reported errors.
        for j in range(len(token_ids)):
            ds=[]
            for pos in idx[:,j]:
                a=ref[j,...,0];b=ref[j,...,1]
                pred=np.stack((a*cs[pos]-b*sn[pos],a*sn[pos]+b*cs[pos]),axis=-1)
                ds.append(float(np.sum((pred-obs[j])**2)))
            positions.append(int(idx[0,j]));second.append(int(idx[1,j]));errors.append(ds[0]);other_errors.append(ds[1])
    return np.asarray(positions),np.asarray(second),np.asarray(errors),np.asarray(other_errors)


def recover(model,k,v,*,position_limit,max_error=0.05,min_margin=0.02,block_rows=512,max_work=2_000_000_000_000,progress=None):
    settings=thresholds(max_error,min_margin)
    if type(position_limit) is not int or not 2<=position_limit<=65536:fail('KV_POSITION','position search requires finite bound 2..65536')
    if k.shape!=v.shape or k.ndim!=2 or k.shape[1]!=model.dk or not 1<=len(k)<=16384:fail('KV_LAYOUT','invalid cache shape')
    valid=np.isfinite(k).all(axis=1)&np.isfinite(v).all(axis=1)&np.any(v!=0,axis=1)&np.any(k!=0,axis=1)
    if type(max_work) is not int or max_work<=0:fail('KV_BUDGET','work bound must be positive')
    cells=np.flatnonzero(valid);rows=[];search_info=None
    if len(cells):
        # Reserve the K projection, full position-correlation search and a
        # conservative allowance for head reductions/two direct residuals.
        # Charge every cell: position_search does not deduplicate its inputs.
        position_work=len(cells)*(model.e*model.dk+position_limit*model.hd+10*model.dk)
        if position_work>=max_work:fail('KV_BUDGET','position search exceeds combined work budget')
        engine=VocabularySearch(model,block_rows=block_rows,max_work=max_work-position_work,progress=progress)
        match=engine.search(v[cells]);pos,pos2,kd,kd2=position_search(model,match['ids'],k[cells],position_limit)
        for i,cell in enumerate(cells):
            vn=float(np.linalg.norm(v[cell]));kn=float(np.linalg.norm(k[cell]))
            ve=math.sqrt(match['distance'][i])/vn;ke=math.sqrt(kd[i])/kn
            vm=(math.sqrt(match['runner_distance'][i])-math.sqrt(match['distance'][i]))/vn
            km=(math.sqrt(kd2[i])-math.sqrt(kd[i]))/kn
            accepted=ve<=max_error and ke<=max_error and vm>=min_margin and km>=min_margin
            rows.append(dict(cell=int(cell),status='recovered_candidate' if accepted else 'ambiguous_or_inconsistent',
                token_id=int(match['ids'][i]) if accepted else None,position=int(pos[i]) if accepted else None,
                best_token_id=int(match['ids'][i]),runner_up_token_id=int(match['runner_ids'][i]),best_position=int(pos[i]),runner_up_position=int(pos2[i]),
                v_relative_error=ve,k_relative_error=ke,v_relative_margin=vm,k_relative_margin=km,
                v_distance_squared=float(match['distance'][i]),runner_up_v_distance_squared=float(match['runner_distance'][i]),
                k_distance_squared=float(kd[i]),runner_up_k_distance_squared=float(kd2[i]),full_candidates=int(match['eligible'][i])))
        search_info={key:match[key] for key in ('unique_vectors','full_projected_vocabulary_rows')}
        search_info.update(vocabulary_work=match['work'],position_work=position_work,work=match['work']+position_work)
    for cell in np.flatnonzero(~valid):
        rows.append(dict(cell=int(cell),status='nonfinite_cell' if not np.isfinite(k[cell]).all() or not np.isfinite(v[cell]).all() else 'zero_key_or_value',token_id=None,position=None))
    rows.sort(key=lambda r:r['cell']);accepted=[r for r in rows if r['status']=='recovered_candidate']
    grouped=collections.defaultdict(list)
    for row in accepted:grouped[row['position']].append(row)
    collisions={p:[r['cell'] for r in rs] for p,rs in grouped.items() if len(rs)>1}
    # Ambiguous position ownership is never silently flattened into one chat.
    segments=[]
    for p in sorted(grouped):
        if p in collisions:continue
        row=grouped[p][0]
        if not segments or segments[-1]['positions'][-1]+1!=p:segments.append(dict(cells=[],positions=[],token_ids=[]))
        for key,value in [('cells',row['cell']),('positions',p),('token_ids',row['token_id'])]:segments[-1][key].append(value)
    for s in segments:s['text']=model.text(s['token_ids'])
    return dict(schema='nvforensics-ai/kv-token-recovery/1',method='layer0_V_vocabulary_inversion_with_K_position_search',
        summary=dict(cache_cells=len(k),recovered_candidate_cells=len(accepted),unresolved_cells=len(k)-len(accepted),position_collisions=len(collisions)),
        cells=rows,position_collisions=collisions,position_order_segments=segments,search=search_info,thresholds=settings,
        position_search=dict(first=0,stop=position_limit),live_prompt=None,live_membership='not_established',
        replay_validation='not_performed; separate command and schema',
        limits=['Finite nonzero cells are inversion inputs, not evidence of live membership.',
            'Text segments order recovered candidate cells by inferred RoPE position; sequence IDs, live membership and chronology remain unknown.',
            'External reference embedding and architecture settings are required. Thresholds are experimental numerical acceptance rules, not statistical confidence.',
            'Position search is bounded; runtime RoPE overrides/scaling and out-of-range positions may fail or alias.',
            'This recovers layer-zero token candidates, not later-layer semantics, sampled outputs, or older conversation absence.'])
