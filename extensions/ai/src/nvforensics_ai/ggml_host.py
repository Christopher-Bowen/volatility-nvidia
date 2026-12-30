"""Bound original LiME RAM + captured Linux task/VMAs. No live /proc readers."""
import hashlib
from pathlib import Path
from volatility3.framework import contexts, exceptions
from volatility3.framework.layers import physical, lime, intel
from volatility3.framework.symbols.linux import LinuxKernelIntermedSymbols
from volatility3.framework.symbols.linux.extensions import network  # initialize Volatility Linux type extensions
from volatility3.framework.objects import utility
from volatility3.plugins.linux import pslist
from .gguf import fail, file_identity


class Host:
    def __init__(self,doc,ram,kernel_isf):
        self.path=Path(ram).resolve();self.initial=file_identity(self.path.stat())
        recorded=doc['capture']['ram'];kernel=doc['capture']['kernel']
        if self.path!=Path(recorded['path']).resolve() or self.path.stat().st_size!=recorded['size']:
            fail('GGML_RAM_BINDING','explicit RAM path/size differs from map')
        isf=Path(kernel_isf).resolve();h=hashlib.sha256()
        with isf.open('rb') as f:
            for b in iter(lambda:f.read(1<<20),b''):h.update(b)
        if h.hexdigest()!=doc['producer']['inputs'].get('kernel_isf_sha256'):
            fail('GGML_RAM_BINDING','kernel symbol hash differs from map')
        if kernel.get('levels')!=4:fail('GGML_HOST_ABI','first recognizer supports x86-64 four-level paging only')
        self.ctx=c=contexts.Context()
        c.config['ggml.file.location']=self.path.as_uri();c.add_layer(physical.FileLayer(c,'ggml.file','file'))
        c.config['ggml.ram.base_layer']='file';c.add_layer(lime.LimeLayer(c,'ggml.ram','ram'))
        c.config['ggml.kernel.memory_layer']='ram';c.config['ggml.kernel.page_map_offset']=int(kernel['dtb'],0)
        c.config['ggml.kernel.kernel_virtual_offset']=int(kernel['kaslr'],0);c.add_layer(intel.Intel32e(c,'ggml.kernel','kernel'))
        tab=LinuxKernelIntermedSymbols(c,'ggml.symbols','linux',isf.as_uri(),symbol_mask=(1<<48)-1)
        c.symbol_space.append(tab);self.kernel=c.module('linux','kernel',int(kernel['kaslr'],0))
        self.binding=dict(path=str(self.path),size=self.path.stat().st_size,kernel_isf_sha256=h.hexdigest(),
                          dtb=kernel['dtb'],kaslr=kernel['kaslr'],basis='explicit map RAM path/size + captured kernel translation + kernel ISF hash; not full RAM digest')

    def tasks(self,pids):
        out={}
        for task in pslist.PsList.list_tasks(self.ctx,self.kernel.name):
            pid=int(task.pid)
            if pid not in pids:continue
            if pid in out:fail('GGML_TASK','ambiguous captured PID')
            out[pid]=task
        return out

    def process(self,task,max_vmas=65536):
        c=self.ctx;pid=int(task.pid);cpu=c.layers[task.add_process_layer()];mm=task.mm
        vmas=[]
        for v in mm.get_vma_iter():
            lo,hi=int(v.vm_start),int(v.vm_end)
            if len(vmas)>=max_vmas:fail('GGML_BUDGET','VMA budget exhausted')
            if not v.is_valid() or not 0<=lo<hi<1<<47:fail('GGML_VMA','invalid captured VMA')
            try:path=v.get_name(c,task)
            except exceptions.InvalidAddressException:path=None
            vmas.append(dict(start=lo,end=hi,permissions=v.get_protection(),file=bool(v.vm_file),
                pgoff=int(v.vm_pgoff),path=path,vma=hex(v.vol.offset)))
        vmas.sort(key=lambda x:x['start'])
        if len(vmas)!=int(mm.map_count) or any(a['end']>b['start'] for a,b in zip(vmas,vmas[1:])):
            fail('GGML_VMA','strict VMA count/overlap mismatch')
        return Process(c,cpu,vmas,dict(pid=pid,name=utility.array_to_string(task.comm),task=hex(task.vol.offset),
                      mm=hex(int(task.mm)),cr3=hex(int(cpu.config['page_map_offset'])),vma_count=len(vmas)))

    def check_unchanged(self):
        if file_identity(self.path.stat())!=self.initial:fail('GGML_RAM_CHANGED','RAM input changed')

    def close(self):
        self.ctx.layers['file'].destroy()


class Process:
    def __init__(self,ctx,cpu,vmas,info):
        self.ctx,self.cpu,self.vmas,self.info=ctx,cpu,vmas,info

    def contains(self,va,size,permission='r',anonymous=False):
        return any(v['start']<=va and va+size<=v['end'] and permission in v['permissions']
                   and (not anonymous or not v['file']) for v in self.vmas)

    def read(self,va,size):
        if not self.contains(va,size):fail('GGML_VMA','object crosses unreadable VMA')
        return self.cpu.read(va,size,pad=False)

    def translation(self,va,size):
        rows=list(self.cpu.mapping(va,size,ignore_errors=False))
        if sum(n for _,n,_,_,_ in rows)!=size or any(n!=k for _,n,_,k,_ in rows):fail('GGML_HOST_MAPPING','incomplete mapping')
        return [dict(va=hex(v),pa=hex(p),bytes=n,target=t) for v,n,p,k,t in rows]

    def chunks(self,vma,chunk=1<<20):
        """Coalesce only contiguous VA/PA mappings; never pad nonresident pages."""
        pending=None
        for va,n,pa,k,target in self.cpu.mapping(vma['start'],vma['end']-vma['start'],ignore_errors=True):
            if n!=k:fail('GGML_HOST_MAPPING','mapping size mismatch')
            if pending and pending[0]+pending[1]==va and pending[2]+pending[1]==pa and pending[3]==target:
                pending=(pending[0],pending[1]+n,pending[2],target)
            else:
                if pending:yield from self._pieces(pending,chunk)
                pending=(va,n,pa,target)
            if pending[1]>=chunk:
                whole=pending[1]//chunk*chunk
                yield from self._pieces((pending[0],whole,pending[2],target),chunk)
                pending=(pending[0]+whole,pending[1]-whole,pending[2]+whole,target) if pending[1]>whole else None
        if pending:yield from self._pieces(pending,chunk)

    def _pieces(self,p,chunk):
        va,n,pa,target=p
        for off in range(0,n,chunk):
            size=min(chunk,n-off)
            try:raw=self.ctx.layers[target].read(pa+off,size,pad=False)
            except exceptions.InvalidAddressException:continue
            yield va+off,raw,dict(va=hex(va+off),pa=hex(pa+off),bytes=size,target=target)
