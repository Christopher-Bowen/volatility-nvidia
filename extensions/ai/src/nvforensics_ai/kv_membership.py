"""Build-pinned cache ownership and sequence membership, without token input.

A used bit is not a sequence membership. A consistent owner graph is not proof
of an active request. All results describe the captured runtime metadata.
"""
import collections
import hashlib
import json
import math
import struct
from pathlib import Path
import numpy as np
from volatility3.framework import exceptions
from .gguf import fail
from .ggml_objects import require, Rejected
from .ggml_profile import elf_identity, verify_module


FIELD_WIDTHS = {
    'cache_layout': dict(vptr=8,model=8,hparams=8,v_trans=1,n_seq_max=4,n_stream=4,n_pad=4,n_swa=4,swa_type=4,ctxs_bufs=24,v_heads=24,v_cells=24,seq_to_stream=24,sc_info=48,layers=24),
    'kv_layer': dict(il=4,k=8,v=8,k_stream=24,v_stream=24),
    'llama_kv_cells': dict(has_shift=1,used=48,pos=24,ext=24,shift=24,seq=24,seq_pos=256*48),
    'context_prefix': dict(model=8,params=88,cvector=80,loras=56,memory=8),
    'cparams': dict(n_ctx=4,n_ctx_seq=4,n_seq_max=4,rope_freq_base=4,rope_freq_scale=4,yarn_ext_factor=4,yarn_attn_factor=4,causal_attn=1,kv_unified=1,warmup=1),
    'model_prefix': dict(hparams=23968,layers=24),
    'llama_hparams': dict(n_layer=4,n_embd=4,n_rot=4,n_embd_head_k=4,n_embd_head_v=4,n_head_arr=4,n_head_kv_arr=4,f_norm_rms_eps=4,f_clamp_kqv=4,f_embedding_scale=4),
    'llama_layer': dict(attn_norm=8,wk=8,wv=8,attn_norm_b=8,attn_k_norm=8,wqkv=8,bk=8,bv=8,wk_b=8,wv_b=8,wk_scale=8,wv_scale=8,rope_freqs=8),
}


def profiles(paths=None):
    out=[]
    for path in paths or sorted((Path(__file__).parent/'profiles'/'kv').glob('*.json')):
        with Path(path).open('rb') as stream:
            raw=stream.read((8<<20)+1)
        require(len(raw)<=8<<20,'owner_profile_budget')
        def pairs(xs):
            d={}
            for k,v in xs:
                require(k not in d,'duplicate_profile_key');d[k]=v
            return d
        p=json.loads(raw,object_pairs_hook=pairs)
        require(p.get('schema')=='nvforensics-ai/kv-owner-profile/1' and p.get('abi')=='linux-x86_64-le','owner_profile_abi')
        # This parser implements this STL ABI, not arbitrary container layouts.
        require(p['stl']==dict(vector_bytes=24,tree_bytes=48,tree_root=16,tree_left=24,tree_right=32,tree_count=40,node_bytes=40,node_color=0,node_parent=8,node_left=16,node_right=24,node_key=32,node_value=36,sequence_bits=256),'unsupported_stl_abi')
        for name in ('cache_layout','kv_layer','llama_kv_cells','context_prefix','cparams','model_prefix','llama_hparams','llama_layer'):
            t=p['types'][name];require(type(t['size']) is int and 0<t['size']<=65536,'owner_type_size')
            require(all(type(o) is int and 0<=o<t['size'] for o in t['fields'].values()),'owner_field_bounds')
            for field,width in FIELD_WIDTHS[name].items():
                require(field in t['fields'] and t['fields'][field]+width<=t['size'],'owner_field_width')
        ident=p['identity'];loads=ident['immutable_loads'];pages=ident['immutable_pages'];code=ident['required_code']
        require(4<=len(bytes.fromhex(ident['gnu_build_id']))<=64 and 1<=len(loads)<=16,'owner_build_identity')
        require(all(0<s['bytes']<=64<<20 and s['va']>=0 and s['file_offset']>=0 and not s['flags']&2 for s in loads),'owner_elf_segments')
        require([(x['va'],x['bytes']) for x in pages]==[(s['va']+o,min(4096,s['bytes']-o)) for s in loads for o in range(0,s['bytes'],4096)],'owner_page_coverage')
        require(1<=len(code)<=64 and all(0<x['bytes']<=65536 and any(s['flags']&1 and s['va']<=x['va'] and x['va']+x['bytes']<=s['va']+s['bytes'] for s in loads) for x in code),'owner_code_coverage')
        require(all(len(bytes.fromhex(x['sha256']))==32 for x in loads+pages+code),'owner_identity_hash')
        vt=p['cache_vtable'];require(0<vt['address_point']<1<<40 and len(vt['methods'])==17,'owner_vtable')
        require(all(any(s['flags']&1 and s['va']<=a<s['va']+s['bytes'] for s in loads) for a in vt['methods']),'owner_vtable_code')
        p['_source']=dict(path=str(Path(path).resolve()),sha256=hashlib.sha256(raw).hexdigest());out.append(p)
    require(len({p['identity']['gnu_build_id'] for p in out})==len(out),'ambiguous_owner_profiles')
    return out


def off(p,t,n):return p['types'][t]['fields'][n]
def val(p,t,b,n,fmt='Q'):return struct.unpack_from('<'+fmt,b,off(p,t,n))[0]


def object_read(reads,va,n,label):
    require(va>0 and va%8==0 and reads.process.contains(va,n,'w',True),'owner_object_outside_anonymous_memory')
    return reads.read(va,n,label)


def vector(b,at,stride,limit,expected=None):
    first,end,cap=struct.unpack_from('<3Q',b,at)
    require(0<=first<=end<=cap<1<<47 and (end-first)%stride==0 and (cap-first)%stride==0,'vector_bounds')
    n=(end-first)//stride;c=(cap-first)//stride
    require(c<=limit and (not cap or first>=4096) and (expected is None or n==expected),'vector_count')
    return first,n,c


def tree(reads,va,*,mapping=False,limit=16384):
    """Strict libstdc++ RB tree, including sentinel, extremal and color invariants."""
    h=object_read(reads,va,48,'kv_tree_header');root,left,right,count=struct.unpack_from('<4Q',h,16);sentinel=va+8
    require(struct.unpack_from('<I',h,8)[0]==0 and count<=limit,'tree_header')
    if not root:
        require(count==0 and left==right==sentinel,'empty_tree_header');return {}
    require(count>0,'tree_count');seen=set();result={};ordered=[]
    def walk(at,parent,lo,hi,red=False,depth=0):
        if not at:return 1
        require(depth<=64 and at not in seen and len(seen)<count,'tree_cycle_or_count');seen.add(at)
        b=object_read(reads,at,40,'kv_tree_node');color=struct.unpack_from('<I',b)[0];pa,l,r=struct.unpack_from('<3Q',b,8);key,value=struct.unpack_from('<2i',b,32)
        require(pa==parent and color in (0,1) and lo<key<hi and not (red and color==0),'tree_parent_order_color')
        if parent==sentinel:require(color==1,'tree_root_not_black')
        a=walk(l,at,lo,key,color==0,depth+1);ordered.append(at);result[key]=value if mapping else None
        z=walk(r,at,key,hi,color==0,depth+1);require(a==z,'tree_black_height')
        return a+color
    walk(root,sentinel,-(1<<31)-1,1<<31)
    require(len(seen)==count and ordered[0]==left and ordered[-1]==right,'tree_count_or_extrema')
    return result


def parse_cells(p,reads,va,capacity):
    size=p['types']['llama_kv_cells']['size'];b=object_read(reads,va,size,'kv_cells')
    require(val(p,'llama_kv_cells',b,'has_shift','B')==0,'pending_key_shift')
    arrays={}
    for name,stride in [('pos',4),('ext',8),('shift',4),('seq',32)]:
        at,n,_=vector(b,off(p,'llama_kv_cells',name),stride,16384,capacity)
        arrays[name]=object_read(reads,at,n*stride,'kv_'+name)
    pos=list(struct.unpack('<'+'i'*capacity,arrays['pos']));shift=struct.unpack('<'+'i'*capacity,arrays['shift'])
    require(not any(shift) and not any(arrays['ext']),'pending_shift_or_spatial_positions')
    used=sorted(tree(reads,va+off(p,'llama_kv_cells','used'),limit=capacity))
    require(all(x>=-1 for x in pos) and used==[i for i,x in enumerate(pos) if x>=0],'used_position_disagreement')
    cells=[];expected=[collections.Counter() for _ in range(256)]
    for i in range(capacity):
        bits=int.from_bytes(arrays['seq'][32*i:32*(i+1)],'little');ids=[j for j in range(256) if bits>>j&1]
        require(pos[i]>=0 or not ids,'unused_cell_has_sequence')
        for sid in ids:expected[sid][pos[i]]+=1
        cells.append(dict(cell=i,used=pos[i]>=0,position=pos[i],sequence_ids=ids))
    for sid in range(256):
        actual=tree(reads,va+off(p,'llama_kv_cells','seq_pos')+48*sid,mapping=True,limit=capacity)
        require(actual==dict(expected[sid]),'sequence_position_count_disagreement')
    return dict(capacity=capacity,used_cells=used,sequence_member_cells=[c['cell'] for c in cells if c['sequence_ids']],
                used_without_sequence=[c['cell'] for c in cells if c['used'] and not c['sequence_ids']],cells=cells,
                sequence_ids=[i for i,x in enumerate(expected) if x],validated_sequence_maps=256)


def pointer_scan(reads,targets,progress=None,max_bytes=512<<20):
    proc=reads.process;vmas=[v for v in proc.vmas if not v['file'] and 'r' in v['permissions'] and 'w' in v['permissions']]
    logical=sum(v['end']-v['start'] for v in vmas);require(logical<=max_bytes,'owner_scan_budget')
    hits={int(x):[] for x in targets};scans=[];total=0
    for v in vmas:
        # Page mappings/chunks are 8-byte aligned. Never bridge a missing page.
        for at,b,tr in proc.chunks(v):
            reads.charge(len(b));total+=len(b);scans.append(dict(**tr,sha256=hashlib.sha256(b).hexdigest()))
            lead=(-at)%8;words=np.frombuffer(b[lead:len(b)-(len(b)-lead)%8],'<u8')
            for target in hits:
                for ix in np.flatnonzero(words==target):
                    require(sum(map(len,hits.values()))<1024,'owner_pointer_hit_budget');hits[target].append(at+lead+8*int(ix))
            if progress:progress(dict(phase='owner_pointer_scan',read_bytes=total,hits=sum(map(len,hits.values()))))
    return hits,dict(logical_bytes=logical,read_bytes=total,unread_bytes=logical-total,chunks=scans)


def validate_cache(p,reads,va,bias,tensors,chosen,model):
    b=object_read(reads,va,p['types']['cache_layout']['size'],'kv_cache_owner');get=lambda n,f='Q':val(p,'cache_layout',b,n,f)
    require(get('vptr')==bias+p['cache_vtable']['address_point'],'cache_vtable_mismatch')
    require(get('n_stream','I')==1 and 1<=get('n_seq_max','I')<=256 and get('v_trans','B')==0,'unsupported_cache_stream_or_transpose')
    require(get('n_swa','I')==0 and get('swa_type','i')==0,'unsupported_sliding_window')
    capacity=chosen['cache_k_l0']['dimensions'][1];require(0<get('n_pad','I')<=capacity,'cache_padding')
    root=get('model');mb=object_read(reads,root,p['types']['model_prefix']['size'],'llama_model_prefix')
    require(get('hparams')==root+off(p,'model_prefix','hparams'),'cache_model_hparams_link')
    hp=mb[off(p,'model_prefix','hparams'):];h=lambda n,f='I':val(p,'llama_hparams',hp,n,f)
    layers=h('n_layer');require(1<=layers<=512 and h('n_embd')==model.e and h('n_rot')==h('n_embd_head_k')==h('n_embd_head_v')==model.hd,'runtime_model_dimensions')
    require(h('n_head_kv_arr')==model.nh and h('n_head_arr')*model.hd==model.e,'runtime_head_dimensions')
    require(math.isclose(h('f_norm_rms_eps','f'),model.eps,rel_tol=1e-6) and h('f_clamp_kqv','f')==0 and h('f_embedding_scale','f')==0,'unsupported_runtime_projection')
    # Tie actual model fields to the same freshly walked matched projection roots.
    require(layers==model.g.metadata['llama.block_count'],'runtime_model_layer_count')
    a,n,_=vector(mb,off(p,'model_prefix','layers'),p['types']['llama_layer']['size'],512,layers)
    layer=object_read(reads,a,p['types']['llama_layer']['size'],'llama_layer0')
    require(all(val(p,'llama_layer',layer,n)==0 for n in ('attn_norm_b','attn_k_norm','wqkv','bk','bv','wk_b','wv_b','wk_scale','wv_scale','rope_freqs')),'unsupported_runtime_layer_transform')
    for field,name in [('attn_norm','blk.0.attn_norm.weight'),('wk','blk.0.attn_k.weight'),('wv','blk.0.attn_v.weight')]:
        require(val(p,'llama_layer',layer,field)==int(chosen[name]['va'],0),'model_projection_owner_mismatch')
    a,n,_=vector(b,off(p,'cache_layout','ctxs_bufs'),16,512,1);cb=object_read(reads,a,16,'kv_context_buffer_pair')
    require(struct.unpack('<2Q',cb)==(int(chosen['cache_k_l0']['contexts'][0],0),int(chosen['cache_k_l0']['buffer'],0)),'cache_ggml_owner_mismatch')
    a,n,_=vector(b,off(p,'cache_layout','layers'),p['types']['kv_layer']['size'],512,layers)
    raw=object_read(reads,a,n*p['types']['kv_layer']['size'],'kv_layer_array');links=[]
    roots={}
    for t in tensors:
        if int(t['view_source'],0)==0 and t['op']==0:roots.setdefault(t['name'],[]).append(t)
    byva={int(t['va'],0):t for t in tensors}
    for i in range(layers):
        row=raw[i*p['types']['kv_layer']['size']:];require(val(p,'kv_layer',row,'il','I')==i,'cache_layer_order')
        for kind in ('k','v'):
            name=f'cache_{kind}_l{i}';ts=roots.get(name,[]);require(len(ts)==1,'missing_or_ambiguous_cache_layer');t=ts[0]
            require(val(p,'kv_layer',row,kind)==int(t['va'],0) and t['dimensions']==chosen['cache_k_l0']['dimensions'] and t['type']=='F16' and t['contexts']==chosen['cache_k_l0']['contexts'] and t['buffer']==chosen['cache_k_l0']['buffer'] and t['relationship_status']=='validated','cache_layer_root_link')
            ptr,_,_=vector(row,off(p,'kv_layer',kind+'_stream'),8,256,1);view=struct.unpack('<Q',object_read(reads,ptr,8,'kv_stream_pointer'))[0];v=byva.get(view)
            require(v and v['view_source']==t['va'] and v['view_offset']==0 and v['data']==t['data'] and v['bytes']==t['bytes'] and v['relationship_status']=='validated','cache_stream_view_link')
            links.append(dict(layer=i,kind=kind,tensor=t['va'],view=hex(view)))
    a,_,_=vector(b,off(p,'cache_layout','v_heads'),4,256,1);head=struct.unpack('<I',object_read(reads,a,4,'kv_head'))[0];require(head<=capacity,'cache_head_bound')
    a,n,_=vector(b,off(p,'cache_layout','seq_to_stream'),4,256,256);require(not any(object_read(reads,a,4*n,'kv_sequence_streams')),'unsupported_sequence_stream_mapping')
    for delta in (0,24):vector(b,off(p,'cache_layout','sc_info')+delta,4,256,0)
    a,_,_=vector(b,off(p,'cache_layout','v_cells'),p['types']['llama_kv_cells']['size'],256,1);membership=parse_cells(p,reads,a,capacity)
    return dict(cache=hex(va),model=hex(root),cells_object=hex(a),head=head,n_seq_max=get('n_seq_max','I'),layers=links,**membership)


def validate_context(p,reads,va,cache,model):
    b=object_read(reads,va,p['types']['context_prefix']['size'],'llama_context_prefix')
    require(val(p,'context_prefix',b,'model')==int(cache['model'],0) and val(p,'context_prefix',b,'memory')==int(cache['cache'],0),'context_cache_model_link')
    cp=b[off(p,'context_prefix','params'):];get=lambda n,f='I':val(p,'cparams',cp,n,f)
    require(get('n_ctx')==get('n_ctx_seq')==cache['capacity'] and get('n_seq_max')==cache['n_seq_max'],'context_capacity')
    require(get('causal_attn','B')==1 and get('kv_unified','B') in (0,1) and (get('kv_unified','B')==1 or cache['n_seq_max']==1) and get('warmup','B')==0,'unsupported_context_mode')
    require(math.isclose(get('rope_freq_base','f'),model.base,rel_tol=1e-7) and get('rope_freq_scale','f')==1 and get('yarn_ext_factor','f')==0 and get('yarn_attn_factor','f')==1,'unsupported_runtime_rope')
    # No active LoRA or control-vector transformation of the reference inputs.
    require(struct.unpack_from('<Q',b,off(p,'context_prefix','loras')+24)[0]==0,'active_lora')
    cv=off(p,'context_prefix','cvector');require(struct.unpack_from('<2i',b,cv)==(-1,-1),'active_control_vector')
    return dict(context=hex(va),rope_base=get('rope_freq_base','f'),rope_scale=get('rope_freq_scale','f'),context_capacity=get('n_ctx'))


def discover(pths,reads,tensors,chosen,model,progress=None):
    proc=reads.process;known=profiles(pths);verified=[]
    for v in proc.vmas:
        if not v['file'] or v['pgoff']!=0 or 'r' not in v['permissions']:continue
        try:ident=elf_identity(reads.read,v['start'])
        except (exceptions.InvalidAddressException,ValueError):continue
        if not ident:continue
        for p in known:
            if ident['gnu_build_id']!=p['identity']['gnu_build_id']:continue
            require(verify_module(reads.read,ident,p),'owner_executable_byte_mismatch')
            bias=ident['load_bias'];vt=p['cache_vtable'];raw=reads.read(bias+vt['address_point'],8*17,'kv_vtable')
            require(list(struct.unpack('<17Q',raw))==[bias+x for x in vt['methods']],'owner_vtable_targets')
            verified.append((p,ident))
    require(len(verified)==1,'missing_or_ambiguous_owner_build');p,ident=verified[0];bias=ident['load_bias']
    targets,scan1=pointer_scan(reads,[bias+p['cache_vtable']['address_point']],progress);caches=[];rejected=[]
    for at in next(iter(targets.values())):
        try:caches.append(validate_cache(p,reads,at,bias,tensors,chosen,model))
        except (Rejected,exceptions.InvalidAddressException) as e:rejected.append(dict(cache=hex(at),reason=str(e)))
    require(len(caches)==1,'missing_or_ambiguous_cache_owner: '+json.dumps(dict(valid=len(caches),rejected=rejected[:8])));cache=caches[0]
    hits,scan2=pointer_scan(reads,[int(cache['cache'],0)],progress);contexts=[]
    for hit in next(iter(hits.values())):
        at=hit-off(p,'context_prefix','memory')
        try:contexts.append(validate_context(p,reads,at,cache,model))
        except (Rejected,exceptions.InvalidAddressException) as e:rejected.append(dict(context=hex(at),reason=str(e)))
    require(len(contexts)==1,'missing_or_ambiguous_context_owner: '+json.dumps(dict(valid=len(contexts),rejected=rejected[:8])))
    result=dict(schema='nvforensics-ai/kv-membership/1',status='validated_runtime_membership',profile=p['_source'],runtime_identity=ident,
        owner={k:v for k,v in cache.items() if k not in ('cells','used_cells','sequence_member_cells','used_without_sequence','sequence_ids')},
        context=contexts[0],cells=cache['cells'],used_cells=cache['used_cells'],sequence_member_cells=cache['sequence_member_cells'],
        used_without_sequence=cache['used_without_sequence'],sequence_ids=cache['sequence_ids'],discovery_scans=[scan1,scan2],rejected_candidates=rejected,
        limits=['Live means used and sequence-associated in this captured, internally consistent model/context/cache owner graph; not active inference or an active HTTP request.',
                'Current allocator lifetime and external request/chat identity are not established. Structurally intact stale owner graphs cannot be ruled out solely by these checks.',
                'Only the pinned executable, single stream, unshifted non-SWA F16 Llama cache and unscaled RoPE are supported.',
                'Snapshot atomicity/process stop is not established by this owner walk; use acquisition provenance. Membership is not an allocator-lifetime guarantee.'])
    return result


def classify_recovery(result,membership,model):
    """Join AFTER blind inversion. Metadata positions never guide the search."""
    require(membership['status']=='validated_runtime_membership','unvalidated_membership')
    rows=result['cells'];meta=membership['cells'];require(len(rows)==len(meta) and [r['cell'] for r in rows]==[r['cell'] for r in meta]==list(range(len(meta))),'recovery_membership_shape')
    live=[];other=[];gaps=[];sequences={}
    for row,m in zip(rows,meta):
        row['runtime_membership']=dict(used=m['used'],position=m['position'],sequence_ids=m['sequence_ids'])
        if m['used'] and m['sequence_ids']:
            if row['status']=='recovered_candidate' and row['position']==m['position']:live.append(row)
            else:gaps.append(dict(cell=row['cell'],sequence_ids=m['sequence_ids'],expected_position=m['position'],reason='decoded_position_mismatch' if row['status']=='recovered_candidate' else row['status']))
        elif row['status']=='recovered_candidate':other.append(dict(cell=row['cell'],token_id=row['token_id'],position=row['position'],classification='used_without_sequence' if m['used'] else 'nonlive_candidate',older_conversation='not_established'))
    for sid in membership['sequence_ids']:
        expected=[m for m in meta if sid in m['sequence_ids']];group=collections.defaultdict(list)
        for m in expected:group[m['position']].append(m['cell'])
        collisions={pos:cells for pos,cells in group.items() if len(cells)>1};good=[r for r in live if sid in r['runtime_membership']['sequence_ids'] and r['position'] not in collisions];good.sort(key=lambda r:r['position']);segments=[]
        for r in good:
            if not segments or segments[-1]['positions'][-1]+1!=r['position']:segments.append(dict(cells=[],positions=[],token_ids=[]))
            for key in ('cells','positions','token_ids'):segments[-1][key].append(r[{'cells':'cell','positions':'position','token_ids':'token_id'}[key]])
        for s in segments:s['text']=model.text(s['token_ids'])
        positions=sorted(group);holes=[[a+1,b] for a,b in zip(positions,positions[1:]) if a+1<b]
        sequences[str(sid)]=dict(position_holes=holes,member_cells=len(expected),recovered_cells=sum(sid in r['runtime_membership']['sequence_ids'] for r in live),position_collisions=collisions,segments=segments,gaps=[g for g in gaps if sid in g['sequence_ids']],complete_unambiguous=len(good)==len(expected))
    result.update(schema='nvforensics-ai/kv-token-recovery/2',live_membership='validated_runtime_membership',membership=membership,live_prompt=sequences,live_gaps=gaps,nonlive_candidates=other)
    result['summary'].update(runtime_used_cells=len(membership['used_cells']),runtime_sequence_member_cells=len(membership['sequence_member_cells']),live_recovered_cells=len(live),live_gap_cells=len(gaps),nonlive_candidate_cells=len(other),used_without_sequence_cells=len(membership['used_without_sequence']))
    result['candidate_position_order_segments']=result.pop('position_order_segments')
    result['candidate_position_collisions']=result.pop('position_collisions')
    result['summary']['candidate_position_collisions']=result['summary'].pop('position_collisions')
    result['limits']=[x for x in result['limits'] if not x.startswith('Text segments')]+membership['limits']+['Candidate-only ordering is separate from sequence-specific live_prompt. Duplicate positions are preserved as ambiguities, never silently merged.']
    return result
