"""Explicit GGML ABI profiles and captured ELF identity, never a version guess."""
import hashlib
import json
import struct
from volatility3.framework import exceptions
from pathlib import Path
from .gguf import fail

FIELDS = {
    'ggml_context': {'mem_size':8,'mem_buffer':8,'mem_buffer_owned':1,'no_alloc':1,'n_objects':4,'objects_begin':8,'objects_end':8},
    'ggml_object': {'offs':8,'size':8,'next':8,'type':4},
    'ggml_tensor': {'type':4,'buffer':8,'ne':32,'nb':32,'op':4,'flags':4,'src':80,'view_src':8,'view_offs':8,'data':8,'name':64,'extra':8},
}


def load_profile(path):
    with Path(path).open('rb') as stream:
        raw=stream.read((1<<20)+1)
    if len(raw)>1<<20:fail('GGML_PROFILE','profile exceeds 1 MiB')
    def unique(pairs):
        out={}
        for k,v in pairs:
            if k in out:fail('GGML_PROFILE','duplicate profile key')
            out[k]=v
        return out
    p=json.loads(raw,object_pairs_hook=unique)
    if p.get('schema')!='nvforensics-ai/ggml-profile/1' or p.get('abi')!='linux-x86_64-le':
        fail('GGML_PROFILE','unsupported profile schema/ABI')
    try:
        for name,fields in FIELDS.items():
            typ=p['types'][name];size=typ['size'];used=set()
            if type(size) is not int or not 16<=size<=4096:raise ValueError('size')
            for field,width in fields.items():
                at=typ['fields'][field]['offset']
                if type(at) is not int or not 0<=at<=size-width or used.intersection(range(at,at+width)):raise ValueError('fields')
                used.update(range(at,at+width))
        for field,count in [('ne',4),('nb',4),('src',10),('name',64)]:
            if p['types']['ggml_tensor']['fields'][field]['type']['count']!=count:raise ValueError('array ABI')
        identity=p['identity'];bid=bytes.fromhex(identity['gnu_build_id'])
        if not 4<=len(bid)<=64 or not 1<=len(identity['immutable_loads'])<=16:raise ValueError('identity')
        for seg in identity['immutable_loads']:
            if any(type(seg[k]) is not int or seg[k]<0 for k in ['va','file_offset','bytes','flags']):raise ValueError('segment')
            if not 0<seg['bytes']<=16<<20 or seg['flags']&2 or len(bytes.fromhex(seg['sha256']))!=32:raise ValueError('segment')
        if not any(s['flags']&1 for s in identity['immutable_loads']):raise ValueError('no code')
        if 'immutable_pages' in identity or 'required_code' in identity:
            expected_pages=[(s['va']+o,min(4096,s['bytes']-o)) for s in identity['immutable_loads'] for o in range(0,s['bytes'],4096)]
            pages=identity['immutable_pages'];code=identity['required_code']
            if [(x['va'],x['bytes']) for x in pages]!=expected_pages or not 1<=len(code)<=64:raise ValueError('page/code coverage')
            for x in pages+code:
                if len(bytes.fromhex(x['sha256']))!=32:raise ValueError('page/code hash')
            for x in code:
                if type(x['va']) is not int or type(x['bytes']) is not int or not 0<x['bytes']<=65536:raise ValueError('code bounds')
                if not any(s['flags']&1 and s['va']<=x['va'] and x['va']+x['bytes']<=s['va']+s['bytes'] for s in identity['immutable_loads']):raise ValueError('code outside executable segment')

        for name in ['ggml_op','ggml_type','ggml_object_type']:
            if not p['enums'][name]['constants']:raise ValueError('enums')
        b=p['backend_buffer']
        if b!=dict(size=104,context_offset=80,size_offset=88,usage_offset=96,no_alloc_offset=100):raise ValueError('backend ABI not supported')
    except (KeyError,TypeError,ValueError) as e:
        fail('GGML_PROFILE',f'invalid layout/identity: {e}')
    p['_source']=dict(path=str(Path(path).resolve()),sha256=hashlib.sha256(raw).hexdigest())
    return p


def profiles(paths=None):
    paths=paths or sorted((Path(__file__).parent/'profiles').glob('*.json'))
    out=[load_profile(p) for p in paths]
    ids=[p['identity']['gnu_build_id'] for p in out]
    if len(ids)!=len(set(ids)):fail('GGML_PROFILE','ambiguous build profiles')
    return out


def offset(p,typ,field):
    return p['types'][typ]['fields'][field]['offset']


def elf_identity(read,base):
    """Read ELF64 program headers/notes from captured memory, not file names."""
    header=read(base,64)
    if header[:6]!=b'\x7fELF\x02\x01':return None
    h=struct.unpack('<16sHHIQQQIHHHHHH',header)
    if h[1] not in (2,3) or h[2]!=62 or h[9]!=56 or not 1<=h[10]<=128 or h[5]+h[9]*h[10]>65536:return None
    ph=read(base+h[5],h[9]*h[10]);entries=[struct.unpack_from('<IIQQQQQQ',ph,i*56) for i in range(h[10])]
    roots=[x for x in entries if x[0]==1 and x[2]==0]
    if len(roots)!=1:return None
    bias=base-roots[0][3];notes=[]
    for typ,flags,off,va,pa,size,ms,al in entries:
        if typ!=4:continue
        if size>65536:fail('GGML_ELF','note budget exceeded')
        raw=read(bias+va,size);at=0
        while at+12<=len(raw):
            ns,ds,nt=struct.unpack_from('<III',raw,at);at+=12
            if ns>1024 or ds>65536 or at+((ns+3)&~3)+((ds+3)&~3)>len(raw):fail('GGML_ELF','truncated note')
            name=raw[at:at+ns];at+=(ns+3)&~3;desc=raw[at:at+ds];at+=(ds+3)&~3
            if name==b'GNU\0' and nt==3:notes.append(desc.hex())
    if len(notes)!=1:return None
    loads=[dict(va=va,file_offset=off,bytes=fs,flags=flags) for typ,flags,off,va,pa,fs,ms,al in entries if typ==1 and not flags&2]
    return dict(gnu_build_id=notes[0],load_bias=bias,immutable_loads=loads)


def verify_module(read,identity,profile):
    expected=profile['identity']
    if identity['gnu_build_id']!=expected['gnu_build_id']:return False
    fields=['va','file_offset','bytes','flags']
    if identity['immutable_loads']!=[{k:s[k] for k in fields} for s in expected['immutable_loads']]:return False
    if 'immutable_pages' in expected:
        required=[];missing=[];verified=[]
        for seg in expected['required_code']:
            # Required ABI code never permits a missing byte.
            raw=read(identity['load_bias']+seg['va'],seg['bytes'])
            if hashlib.sha256(raw).hexdigest()!=seg['sha256']:return False
            required.append(seg)
        for seg in expected['immutable_pages']:
            try:raw=read(identity['load_bias']+seg['va'],seg['bytes'])
            except exceptions.InvalidAddressException:
                missing.append(dict(va=seg['va'],bytes=seg['bytes']));continue
            if hashlib.sha256(raw).hexdigest()!=seg['sha256']:return False
            verified.append(seg)
        identity['verification']=dict(basis='GNU build ID + segment table + mandatory ABI code + all readable immutable pages',
            required_code=required,verified_pages=verified,unread_pages=missing,
            verified_bytes=sum(s['bytes'] for s in verified),unread_bytes=sum(s['bytes'] for s in missing),
            full_immutable_coverage=not missing)
        return True
    for seg in expected['immutable_loads']:
        h=hashlib.sha256()
        for at in range(0,seg['bytes'],1<<20):
            h.update(read(identity['load_bias']+seg['va']+at,min(1<<20,seg['bytes']-at)))
        if h.hexdigest()!=seg['sha256']:return False
    identity['verification']=dict(basis='all immutable PT_LOAD hashes',verified_bytes=sum(s['bytes'] for s in expected['immutable_loads']),unread_bytes=0,full_immutable_coverage=True)
    return True
