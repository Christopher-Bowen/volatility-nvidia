"""Bind saved GGML/matching reports to fresh RAM objects and strict GPU reads."""
import hashlib
import json
from pathlib import Path
import numpy as np
from volatility3.framework import exceptions
from .gguf import GGUF, fail, file_identity
from .inventory import load_map,build_inventory
from .matching import selection,bound_acquisition
from .ggml_profile import profiles,elf_identity,verify_module
from .ggml_host import Host
from .ggml_objects import Reads,walk_context,validate_tensor_links
from .ggml_join import Joiner
from .kv_model import LayerZero,WEIGHTS

NAMES=(*WEIGHTS,'cache_k_l0','cache_v_l0')


def report(path,limit=256<<20):
    def unique(pairs):
        d={}
        for k,v in pairs:
            if k in d:fail('KV_REPORT','duplicate JSON key')
            d[k]=v
        return d
    with Path(path).open('rb') as f:raw=f.read(limit+1)
    if len(raw)>limit:fail('KV_BUDGET','input report exceeds byte budget')
    d=json.loads(raw,object_pairs_hook=unique)
    if not isinstance(d,dict):fail('KV_REPORT','report must be an object')
    return d,dict(path=str(Path(path).resolve()),sha256=hashlib.sha256(raw).hexdigest())


def select_tensors(recognition,pid=None):
    if recognition.get('schema')!='nvforensics-ai/ggml-tensor-inventory/1' or recognition.get('status')!='completed_bounded_recognition':
        fail('KV_REPORT','not a completed GGML inventory')
    candidates=[p for p in recognition['processes'] if p.get('status')=='bounded_recognition_complete' and (pid is None or p['pid']==pid)]
    if len(candidates)!=1:fail('KV_PROCESS','select exactly one recognized process')
    p=candidates[0];selected={}
    for name in NAMES:
        ts=[t for t in p['tensors'] if t['name']==name and int(t['view_source'],0)==0 and t['op']==0]
        if len(ts)!=1:fail('KV_TENSOR','missing or ambiguous root '+name)
        t=ts[0]
        if t['gpu']['status']!='joined' or t['relationship_status']!='validated' or t['backend_status']!='validated_header' or len(t['contexts'])!=1:
            fail('KV_TENSOR','unresolved tensor '+name)
        selected[name]=t
    if len({selected[n]['contexts'][0] for n in WEIGHTS})!=1:fail('KV_WEIGHT','projection weights span different context arenas')
    k,v=(selected[n] for n in NAMES[-2:])
    if k['contexts']!=v['contexts'] or k['buffer']!=v['buffer'] or k['dimensions']!=v['dimensions'] or k['type']!='F16' or v['type']!='F16':
        fail('KV_LAYOUT','K/V root tensors must share context/buffer and F16 layout')
    if k['dimensions'][2:]!=[1,1] or not 1<=k['dimensions'][1]<=16384:fail('KV_LAYOUT','unsupported cache layout/capacity')
    if k['gpu']['physical_segments']==v['gpu']['physical_segments']:fail('KV_LAYOUT','K and V alias')
    return p,selected


def check_weight_layout(host,reference):
    dims=reference['dimensions']+[1]*(4-len(reference['dimensions']))
    if host['type_code']!=reference['type_code'] or host['dimensions']!=dims or host['bytes']!=reference['bytes']:
        fail('KV_WEIGHT','RAM projection type/shape differs from matched GGUF tensor')


class Inputs:
    def __init__(self,map_path,recognition_path,matches_path,gguf_path,ram,kernel_isf,*,manifest=None,gpu_data=None,pid=None,profile_paths=None,max_map_items=2_000_000,progress=None,require_membership=False,owner_profile_paths=None):
        self.host=None;self.joiner=None;self.g=None;self.provenance={}
        try:
            doc,source=load_map(map_path);recognition,rs=report(recognition_path);matches,ms=report(matches_path,64<<20)
            if recognition['source_map']['sha256']!=source['sha256'] or matches['source_map']['sha256']!=source['sha256']:
                fail('KV_BINDING','recognition/reference reports belong to another map')
            if matches.get('schema')!='nvforensics-ai/gguf-reference-matches/1' or matches.get('status')!='completed_bounded_search':
                fail('KV_REPORT','not a completed reference match report')
            owner,chosen=select_tensors(recognition,pid);pid=owner['pid']
            owner={key:owner[key] for key in ('pid','cr3','task','modules','profile')}
            if progress:progress(dict(phase='bind_inputs',pid=pid))
            selected_gpu=selection(doc)
            if selected_gpu!=recognition['selected_gpu'] or selected_gpu!=matches['selected_gpu']:fail('KV_BINDING','selected GPU disagreement')
            del recognition
            ps=[p for p in profiles(profile_paths) if p['id']==owner['profile']['id'] and p['_source']['sha256']==owner['profile']['source']['sha256']]
            if len(ps)!=1:fail('KV_PROFILE','recognition profile unavailable or changed')
            profile=ps[0];self.host=Host(doc,ram,kernel_isf);tasks=self.host.tasks({pid})
            if pid not in tasks:fail('KV_PROCESS','captured task no longer enumerable')
            proc=self.host.process(tasks[pid])
            if proc.info['cr3']!=owner['cr3'] or proc.info['task']!=owner['task']:fail('KV_PROCESS','process translation/identity changed')
            modules=[m for m in owner['modules'] if m['status']=='verified_build' and m['profile']==profile['id']]
            if len(modules)!=1:fail('KV_PROFILE','ambiguous runtime module')
            base=int(modules[0]['base'],0)
            if not any(v['start']==base and v['file'] and v['pgoff']==0 for v in proc.vmas):fail('KV_PROFILE','module mapping changed')
            reads=Reads(proc,limit=2<<30);identity=elf_identity(reads.read,base)
            if not identity or not verify_module(reads.read,identity,profile):fail('KV_PROFILE','captured runtime no longer matches profile')
            contexts=[walk_context(profile,reads,int(va,0)) for va in sorted({t['contexts'][0] for t in chosen.values()})]
            fresh,_=validate_tensor_links(profile,reads,contexts);byva={t['va']:t for t in fresh}
            inventory=build_inventory(doc,source=source,max_items=max_map_items)
            acq=bound_acquisition(doc,selected_gpu,manifest=manifest,gpu_data=gpu_data)
            self.files={Path(e.file):file_identity(Path(e.file).stat()) for e in acq.extents if e.file}
            self.joiner=Joiner(doc,inventory,selected_gpu,acq);self.raw={};self.tensor_evidence={}
            if sum(t['bytes'] for t in chosen.values())>256<<20:fail('KV_BUDGET','selected GPU tensors exceed 256 MiB')
            for name,old in chosen.items():
                t=byva.get(old['va'])
                if not t or any(t[key]!=old[key] for key in ('record_sha256','name','data','buffer','bytes','dimensions','strides','type_code','contexts','view_source','op')):
                    fail('KV_TENSOR','fresh RAM object differs from recognition report')
                join=self.joiner.join(pid,t)
                if join['status']!='joined' or join['physical_segments']!=old['gpu']['physical_segments'] or join['bindings']!=old['gpu']['bindings']:
                    fail('KV_JOIN','fresh pointer/allocation join differs')
                raw=b''.join(self.joiner.fb.read_strict(int(pa,0),n) for pa,n in join['physical_segments'])
                if len(raw)!=t['bytes']:fail('KV_READ','short tensor')
                self.raw[name]=raw;self.tensor_evidence[name]=dict(va=t['va'],data=t['data'],type=t['type'],dimensions=t['dimensions'],bytes=t['bytes'],
                    sha256=hashlib.sha256(raw).hexdigest(),record_sha256=t['record_sha256'],context=t['contexts'][0],gpu=join)
            self.g=GGUF(gguf_path,retain_kv_metadata=True)
            reference_hash=self.g.sha256()
            if reference_hash!=matches['reference']['sha256'] or self.g.directory_sha256!=matches['reference']['directory_sha256']:
                fail('KV_REFERENCE','reference file differs from matched model')
            table={t['name']:t for t in self.g.tensors}
            for name in WEIGHTS:
                t=table.get(name);ev=self.tensor_evidence[name]
                if not t:fail('KV_WEIGHT','reference projection missing')
                check_weight_layout(chosen[name],t)
                full=[m for m in matches['matches'] if m['name']==name and m['physical_segments']==ev['gpu']['physical_segments'] and m['bytes']==ev['bytes']]
                if len(full)!=1 or full[0]['captured_tensor_sha256']!=ev['sha256'] or full[0]['reference_tensor_sha256']!=ev['sha256']:
                    fail('KV_WEIGHT','projection lacks an exact match at this allocation')
                if self.raw[name]!=self.g.read_at(t['file_offset'],t['bytes']):fail('KV_WEIGHT','captured projection differs from reference')
            self.model=LayerZero(self.g,{n:self.raw[n] for n in WEIGHTS})
            for name in NAMES[-2:]:
                dims=chosen[name]['dimensions']
                if dims[0]!=self.model.dk:fail('KV_LAYOUT','cache width differs from model')
            self.k=np.frombuffer(self.raw['cache_k_l0'],'<f2').reshape(-1,self.model.dk).astype(np.float64)
            self.v=np.frombuffer(self.raw['cache_v_l0'],'<f2').reshape(-1,self.model.dk).astype(np.float64)
            self.provenance=dict(source_map=source,recognition_report=rs,reference_match_report=ms,selected_gpu=selected_gpu,pid=pid,
                ram_binding=self.host.binding,process=proc.info,profile=profile['_source'],runtime_verification=identity['verification'],
                reference=dict(path=str(self.g.path),sha256=reference_hash,directory_sha256=self.g.directory_sha256,
                    embedding_basis='external reference only; embedding not claimed GPU-matched',embedding_sha256=self._embedding_hash()),
                tensors=self.tensor_evidence,host_objects=reads.evidence,core_checks=doc['checks'],core_anomalies=doc.get('anomalies',[]),
                association_basis='same captured process + unique root K/V context/buffer + compatible layout; no C++ model-owner or live-cell metadata walk',
                method_limits=['Reference embedding remains external; exact captured equality is required for the three normalization/projection weights.',
                    'Saved core map is consumed; GPU page tables are not rewalked here. Original RM/capture omissions remain.',
                    'No token IDs, prompt text, fixture or replay sequence is consumed during binding/inversion.'])
            self.membership=None
            if require_membership:
                from .kv_membership import discover
                self.membership=discover(owner_profile_paths,reads,fresh,chosen,self.model,progress)
                self.provenance['association_basis']='Pinned executable + C++ model/context/cache graph + all cache layer roots/views + complete used/sequence/position metadata'
                if progress:progress(dict(phase='membership_verified_before_inversion',used_cells=len(self.membership['used_cells']),member_cells=len(self.membership['sequence_member_cells'])))
            if progress:progress(dict(phase='inputs_verified',cache_cells=len(self.k),gpu_tensor_bytes=sum(len(b) for b in self.raw.values())))
        except Exception:
            self.close();raise

    def _embedding_hash(self):
        t=self.model.emb;h=hashlib.sha256()
        for off in range(0,t['bytes'],4<<20):h.update(self.g.read_at(t['file_offset']+off,min(4<<20,t['bytes']-off)))
        return h.hexdigest()

    def unchanged(self):
        self.host.check_unchanged();self.g.check_unchanged()
        if any(file_identity(p.stat())!=s for p,s in self.files.items()):fail('KV_CHANGED','capture changed during recovery')

    def close(self):
        if self.joiner:self.joiner.close();self.joiner=None
        if self.host:self.host.close();self.host=None
        if self.g:self.g.close();self.g=None

    def __enter__(self):return self
    def __exit__(self,*args):self.close()
