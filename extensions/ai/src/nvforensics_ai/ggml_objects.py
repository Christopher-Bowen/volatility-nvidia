"""Discover GGML contexts structurally and walk their typed arena object lists."""
import collections
import hashlib
import struct
import numpy as np
from volatility3.framework import exceptions
from .gguf import TYPES, fail
from .ggml_profile import offset


class Rejected(ValueError):
    pass


def require(value,reason):
    if not value:raise Rejected(reason)


class Reads:
    def __init__(self,process,limit=1<<30):
        self.process,self.limit,self.used=process,limit,0
        self.evidence=[]

    def charge(self,n):
        if self.used+n>self.limit:fail('GGML_BUDGET','RAM read budget exhausted')
        self.used+=n

    def read(self,va,n,label=None):
        self.charge(n);b=self.process.read(va,n)
        if label:
            self.evidence.append(dict(kind=label,va=hex(va),bytes=n,sha256=hashlib.sha256(b).hexdigest(),
                raw_hex=b.hex(),translation=self.process.translation(va,n)))
        return b


def field(p,typ,b,name,fmt='Q'):
    return struct.unpack_from('<'+fmt,b,offset(p,typ,name))


def context_values(p,b):
    ty='ggml_context'
    return {k:field(p,ty,b,k,fmt)[0] for k,fmt in [('mem_size','Q'),('mem_buffer','Q'),('mem_buffer_owned','B'),
        ('no_alloc','B'),('n_objects','i'),('objects_begin','Q'),('objects_end','Q')]}


def parse_tensor(p,b,va):
    ty='ggml_tensor';one=lambda n,fmt='Q':field(p,ty,b,n,fmt)[0]
    kind=one('type','I');ne=list(field(p,ty,b,'ne','4q'));nb=list(field(p,ty,b,'nb','4Q'))
    require(kind in TYPES,'unsupported_tensor_type')
    name,block,width=TYPES[kind]
    require(all(0<n<=1<<32 for n in ne) and ne[0]%block==0,'invalid_dimensions')
    expected=[width,width*(ne[0]//block)];expected.extend([expected[1]*ne[1],expected[1]*ne[1]*ne[2]])
    # This first recognizer joins contiguous tensors/views only. Preserve a
    # rejected reason instead of applying a contiguous formula to strided views.
    require(nb==expected,'unsupported_strided_layout')
    size=nb[3]*ne[3];require(0<size<=64<<30,'tensor_size_bound')
    op=one('op','I');allowed=p['enums']['ggml_op']['constants'];require(op in set(allowed.values())-{allowed['GGML_OP_COUNT']},'unknown_operation')
    flags=one('flags','I');require(flags&~15==0,'unknown_flags')
    buf,data,view=one('buffer'),one('data'),one('view_src');vo=one('view_offs')
    sources=list(field(p,ty,b,'src','10Q'))
    require(all(0<=v<1<<47 for v in [buf,data,view,*sources]),'non_user_pointer')
    raw=b[offset(p,ty,'name'):offset(p,ty,'name')+64];require(b'\0' in raw,'unterminated_name')
    rawname=raw.split(b'\0',1)[0]
    return dict(va=hex(va),name=rawname.decode('utf-8','replace'),name_hex=rawname.hex(),type_code=kind,type=name,
        dimensions=ne,strides=nb,bytes=size,op=op,flags=flags,buffer=hex(buf),data=hex(data),view_source=hex(view),
        view_offset=vo,sources=[hex(x) for x in sources],record_sha256=hashlib.sha256(b).hexdigest(),layout='contiguous')


def walk_context(p,reads,va,max_objects=20000):
    process=reads.process;ct='ggml_context';ot='ggml_object';ts=p['types']['ggml_tensor']['size'];osize=p['types'][ot]['size']
    require(process.contains(va,p['types'][ct]['size'],'w',True),'context_outside_writable_anonymous_vma')
    raw=reads.read(va,p['types'][ct]['size'],'context');c=context_values(p,raw)
    base,size,first,last=c['mem_buffer'],c['mem_size'],c['objects_begin'],c['objects_end']
    require(c['mem_buffer_owned'] in (0,1) and c['no_alloc'] in (0,1) and 0<c['n_objects']<=max_objects,'context_fields')
    require(base>0 and base%16==0 and 0<size<=2<<30 and first==base and base<=last<base+size,'arena_bounds')
    require(process.contains(base,size,'w',True),'arena_outside_writable_anonymous_vma')
    objects=[];tensors=[];rejected=[];at=first;seen=set();tensor_count=0
    while at:
        require(at not in seen and len(seen)<max_objects,'object_cycle_or_budget')
        require(base<=at<=base+size-osize and at%16==0,'object_outside_arena');seen.add(at)
        b=reads.read(at,osize,'arena_object');offs,n,nxt=[field(p,ot,b,k)[0] for k in ['offs','size','next']];kind=field(p,ot,b,'type','I')[0]
        require(kind in p['enums']['ggml_object_type']['constants'].values(),'unknown_object_kind')
        require(offs==at-base+osize and n>0 and n%16==0 and offs+n<=size,'object_bounds')
        require(nxt==0 or nxt==base+offs+n,'object_next_not_contiguous')
        objects.append(dict(va=hex(at),offset=offs,bytes=n,next=hex(nxt),type=kind,sha256=hashlib.sha256(b).hexdigest()))
        if kind==p['enums']['ggml_object_type']['constants']['GGML_OBJECT_TYPE_TENSOR']:
            tensor_count+=1;require(n>=ts,'short_tensor_object')
            rb=reads.read(base+offs,ts,'tensor')
            try:tensors.append(parse_tensor(p,rb,base+offs))
            except Rejected as e:rejected.append(dict(va=hex(base+offs),reason=str(e),record_sha256=hashlib.sha256(rb).hexdigest()))
        if not nxt:require(at==last,'objects_end_mismatch')
        at=nxt
    require(tensor_count==c['n_objects'],'tensor_count_mismatch')
    return dict(va=hex(va),arena=hex(base),arena_bytes=size,no_alloc=bool(c['no_alloc']),declared_tensor_count=c['n_objects'],
        object_count=len(objects),objects=objects,tensors=tensors,rejected_tensors=rejected,
        status='validated_context_object_chain',lifetime='unknown; internally consistent captured arena, not execution/liveness proof')


def scan_contexts(p,reads,max_scan_bytes=512<<20,max_candidates=512,max_objects=20000,progress=None):
    proc=reads.process;ct='ggml_context';sz=p['types'][ct]['size'];candidates=set();contexts=[];rejected=[];scans=[];total=0
    selected=[v for v in proc.vmas if not v['file'] and 'r' in v['permissions'] and 'w' in v['permissions']]
    selected_bytes=sum(v['end']-v['start'] for v in selected)
    # Preflight the selected logical scope. A refused budget is not a partial negative.
    if selected_bytes>max_scan_bytes:fail('GGML_BUDGET','anonymous VMA scan scope exceeds budget')
    for v in selected:
        tail=b'';previous=None
        for va,raw,translation in proc.chunks(v):
            reads.charge(len(raw));total+=len(raw)
            scans.append(dict(**translation,sha256=hashlib.sha256(raw).hexdigest()))
            if previous!=va:tail=b''
            data=tail+raw;origin=va-len(tail);lead=(-origin)%8;count=max(0,(len(data)-lead-sz)//8+1)
            if count:
                def arr(name,dtype):return np.ndarray((count,),dtype=dtype,buffer=data,offset=lead+offset(p,ct,name),strides=(8,))
                size=arr('mem_size','<u8');base=arr('mem_buffer','<u8');n=arr('n_objects','<i4');end=arr('objects_end','<u8')
                ok=(size>0)&(size<=2<<30)&(base>=4096)&(base<1<<47)&(base%16==0)&(n>0)&(n<=max_objects)
                ok&=(arr('mem_buffer_owned','u1')<=1)&(arr('no_alloc','u1')<=1)&(arr('objects_begin','<u8')==base)&(end>=base)&(end-base<size)
                for ix in np.flatnonzero(ok):
                    at=origin+lead+int(ix)*8
                    if at in candidates:continue
                    if len(candidates)>=max_candidates:fail('GGML_BUDGET','context candidate budget exhausted')
                    candidates.add(at)
                    try:contexts.append(walk_context(p,reads,at,max_objects))
                    except (Rejected,exceptions.InvalidAddressException) as e:rejected.append(dict(va=hex(at),reason=str(e)))
            tail=data[-(sz+7):];previous=va+len(raw)
            if progress:progress(dict(phase='context_scan',pid=proc.info['pid'],read_bytes=total,contexts=len(contexts),candidates=len(candidates)))
    return dict(contexts=contexts,rejected_contexts=rejected,candidate_count=len(candidates),scans=scans,
        coverage=dict(selected_vma_bytes=selected_bytes,read_bytes=total,unread_bytes=selected_bytes-total,
                      basis='captured readable anonymous writable VMAs; gaps never padded'))


def validate_tensor_links(p,reads,contexts):
    tensors={}
    for c in contexts:
        for t in c['tensors']:
            if t['va'] in tensors:
                tensors[t['va']]['contexts'].append(c['va'])
            else:tensors[t['va']]={**t,'contexts':[c['va']]}
    buffers={};bs=p['backend_buffer']
    for t in tensors.values():
        t['relationship_status']='validated'
        if len(t['contexts'])!=1:t['relationship_status']='ambiguous_context'
        if int(t['view_source'],0):
            parent=tensors.get(t['view_source'])
            if (not parent or int(parent['view_source'],0) or parent['buffer']!=t['buffer'] or
                int(parent['data'],0)+t['view_offset']!=int(t['data'],0) or t['view_offset']+t['bytes']>parent['bytes']):
                t['relationship_status']='unresolved_or_inconsistent_view'
        elif t['view_offset']:t['relationship_status']='offset_without_view'
        key=t['buffer'];ptr=int(key,0)
        if not ptr:
            t['backend_status']='no_buffer';continue
        if key not in buffers:
            try:
                require(reads.process.contains(ptr,bs['size'],'r',True),'buffer_not_anonymous')
                b=reads.read(ptr,bs['size'],'backend_buffer');size=struct.unpack_from('<Q',b,bs['size_offset'])[0]
                usage=struct.unpack_from('<I',b,bs['usage_offset'])[0];no_alloc=b[bs['no_alloc_offset']]
                callbacks=struct.unpack_from('<9Q',b);require(callbacks[1]!=0 and all(not x or reads.process.contains(x,1,'x') for x in callbacks),'backend_callback_not_executable')
                require(size>0 and size<=64<<30 and usage in (0,1,2) and no_alloc in (0,1),'backend_buffer_fields')
                buffers[key]=dict(status='validated_header',bytes=size,usage=usage,no_alloc=bool(no_alloc),
                    context=hex(struct.unpack_from('<Q',b,bs['context_offset'])[0]),sha256=hashlib.sha256(b).hexdigest(),
                    callback_addresses=[hex(x) for x in callbacks],basis='structural header and executable callback mappings; callbacks never invoked')
            except (Rejected,exceptions.InvalidAddressException) as e:buffers[key]=dict(status='unresolved',reason=str(e))
        t['backend_status']=buffers[key]['status']
        if t['backend_status']=='validated_header' and t['bytes']>buffers[key]['bytes']:
            t['backend_status']='tensor_larger_than_buffer'
    return list(tensors.values()),buffers
