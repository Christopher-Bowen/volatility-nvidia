"""Audited strict captured process reads; all successful bytes saved for review."""
import hashlib
from .descriptors import fail

class Reader:
    def __init__(self, processes, output, max_bytes=32<<20, max_records=100000):
        self.processes=processes;self.output=output;self.max_bytes=max_bytes;self.max_records=max_records
        self.records=[];self.cache={};self.used=0;self.stream=(output/'ram-records.bin').open('xb')
    def read(self,pid,va,size,label):
        p=self.processes[pid]
        if type(size) is not int or not 0<size<=4<<20 or not 0<va<va+size<=getattr(p,'user_va_limit',1<<47):
            fail('WINDOW_READ','invalid user object range')
        key=(pid,va,size)
        if key in self.cache:return self.cache[key]
        if self.used+size>self.max_bytes or len(self.records)>=self.max_records:fail('WINDOW_BUDGET','RAM record/read budget')
        # Failed requests also consume the read budget.
        self.used+=size;p=self.processes[pid];raw=p.read(va,size);maps=p.translation(va,size)
        if len(raw)!=size:fail('WINDOW_READ','short captured object')
        offset=self.stream.tell();self.stream.write(raw)
        self.records.append(dict(pid=pid,va=hex(va),bytes=size,label=label,offset=offset,sha256=hashlib.sha256(raw).hexdigest(),mappings=maps))
        self.cache[key]=raw;return raw
    def kernel(self,host,va,size,label):
        key=('kernel',va,size)
        if key in self.cache:return self.cache[key]
        if not 0<size<=4096 or self.used+size>self.max_bytes or len(self.records)>=self.max_records:
            fail('WINDOW_BUDGET','kernel record/read budget')
        self.used+=size;layer=host.ctx.layers['kernel'];raw=layer.read(va,size,pad=False)
        rows=list(layer.mapping(va,size,ignore_errors=False))
        if len(raw)!=size or sum(n for _,n,_,_,_ in rows)!=size or any(n!=k for _,n,_,k,_ in rows):
            fail('WINDOW_READ','incomplete kernel evidence')
        offset=self.stream.tell();self.stream.write(raw)
        self.records.append(dict(space='kernel',va=hex(va),bytes=size,label=label,offset=offset,sha256=hashlib.sha256(raw).hexdigest(),
            mappings=[dict(va=hex(v),pa=hex(pa),bytes=n,target=t) for v,n,pa,k,t in rows]))
        self.cache[key]=raw;return raw
    def text(self,pid,va,maximum,label):
        raw=bytearray()
        while len(raw)<maximum:
            at=va+len(raw);v=next((v for v in self.processes[pid].vmas if v['start']<=at<v['end'] and 'r' in v['permissions']),None)
            if v is None:fail('WINDOW_STRING','text outside reached readable VMA')
            n=min(64,maximum-len(raw),v['end']-at,4096-at%4096)
            b=self.read(pid,at,n,label);end=b.find(b'\0')
            if end>=0:return (raw+b[:end]).decode('utf8','replace')
            raw+=b
        fail('WINDOW_STRING','unterminated bounded string')
    def close(self):self.stream.close()
