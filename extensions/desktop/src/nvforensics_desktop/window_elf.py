"""Bounded captured ELF64 module identity for desktop build profiles."""
import struct
from .descriptors import fail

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
        if size>65536:fail('DESKTOP_ELF','note budget exceeded')
        raw=read(bias+va,size);at=0
        while at+12<=len(raw):
            ns,ds,nt=struct.unpack_from('<III',raw,at);at+=12
            if ns>1024 or ds>65536 or at+((ns+3)&~3)+((ds+3)&~3)>len(raw):fail('DESKTOP_ELF','truncated note')
            name=raw[at:at+ns];at+=(ns+3)&~3;desc=raw[at:at+ds];at+=(ds+3)&~3
            if name==b'GNU\0' and nt==3:notes.append(desc.hex())
    if len(notes)!=1:return None
    loads=[dict(va=va,file_offset=off,bytes=fs,flags=flags) for typ,flags,off,va,pa,fs,ms,al in entries if typ==1 and not flags&2]
    return dict(gnu_build_id=notes[0],load_bias=bias,immutable_loads=loads)
