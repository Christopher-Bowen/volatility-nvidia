"""Bound original LiME RAM + captured Linux task/VMAs. No live /proc readers."""
import hashlib
from pathlib import Path
from volatility3.framework import contexts, exceptions
from volatility3.framework.layers import physical, lime, intel
from volatility3.framework.symbols.linux import LinuxKernelIntermedSymbols
from volatility3.framework.symbols.linux.extensions import network  # initialize Volatility Linux type extensions
from volatility3.framework.objects import utility
from volatility3.plugins.linux import pslist
from .descriptors import fail
from nvforensics.vol.intel import LinuxIntel57, kernel_paging

def file_identity(st):
    return (st.st_dev,st.st_ino,st.st_size,st.st_mtime_ns,st.st_ctime_ns)


class Host:
    def __init__(self,doc,ram,kernel_isf,*,allow_la57=False):
        self.path=Path(ram).resolve();self.initial=file_identity(self.path.stat())
        recorded=doc['capture']['ram'];kernel=doc['capture']['kernel']
        if self.path!=Path(recorded['path']).resolve() or self.path.stat().st_size!=recorded['size']:
            fail('DESKTOP_RAM_BINDING','explicit RAM path/size differs from map')
        isf=Path(kernel_isf).resolve();h=hashlib.sha256()
        with isf.open('rb') as f:
            for b in iter(lambda:f.read(1<<20),b''):h.update(b)
        if h.hexdigest()!=doc['producer']['inputs'].get('kernel_isf_sha256'):
            fail('DESKTOP_RAM_BINDING','kernel symbol hash differs from map')
        levels=kernel.get('levels')
        if levels!=4 and not (levels==5 and allow_la57):fail('DESKTOP_HOST_ABI','unsupported or unrequested host paging mode')
        self.user_va_limit=1 << (56 if levels==5 else 47)
        self.ctx=c=contexts.Context()
        c.config['desktop.file.location']=self.path.as_uri();c.add_layer(physical.FileLayer(c,'desktop.file','file'))
        c.config['desktop.ram.base_layer']='file';c.add_layer(lime.LimeLayer(c,'desktop.ram','ram'))
        c.config['desktop.kernel.memory_layer']='ram';c.config['desktop.kernel.page_map_offset']=int(kernel['dtb'],0)
        c.config['desktop.kernel.kernel_virtual_offset']=int(kernel['kaslr'],0);c.add_layer((LinuxIntel57 if levels==5 else intel.Intel32e)(c,'desktop.kernel','kernel'))
        tab=LinuxKernelIntermedSymbols(c,'desktop.symbols','linux',isf.as_uri(),symbol_mask=(1 << (57 if levels==5 else 48))-1)
        c.symbol_space.append(tab);self.kernel=c.module('linux','kernel',int(kernel['kaslr'],0))
        paging=kernel_paging(c,self.kernel) if levels==5 else None
        if paging and (paging['observed']!=5 or paging['source']!='VMCOREINFO'):
            c.layers['file'].destroy()
            fail('DESKTOP_HOST_ABI','LA57 requires corroborated captured VMCOREINFO')
        self.binding=dict(path=str(self.path),size=self.path.stat().st_size,kernel_isf_sha256=h.hexdigest(),
                          dtb=kernel['dtb'],kaslr=kernel['kaslr'],basis='explicit map RAM path/size + captured kernel translation + kernel ISF hash; not full RAM digest')
        if paging:self.binding['paging_evidence']=paging

    def tasks(self,pids=None):
        out={}
        for task in pslist.PsList.list_tasks(self.ctx,self.kernel.name):
            pid=int(task.pid)
            if pids is not None and pid not in pids:continue
            if pid in out:fail('DESKTOP_TASK','ambiguous captured PID')
            out[pid]=task
        return out

    def process(self,task,max_vmas=65536):
        c=self.ctx;pid=int(task.pid);cpu=c.layers[task.add_process_layer()];mm=task.mm
        vmas=[]
        for v in mm.get_vma_iter():
            lo,hi=int(v.vm_start),int(v.vm_end)
            if len(vmas)>=max_vmas:fail('DESKTOP_BUDGET','VMA budget exhausted')
            if not v.is_valid() or not 0<=lo<hi<=self.user_va_limit:fail('DESKTOP_VMA','invalid captured VMA')
            try:path=v.get_name(c,task)
            except exceptions.InvalidAddressException:path=None
            vmas.append(dict(start=lo,end=hi,permissions=v.get_protection(),file=bool(v.vm_file),
                pgoff=int(v.vm_pgoff),path=path,vma=hex(v.vol.offset)))
        vmas.sort(key=lambda x:x['start'])
        if len(vmas)>int(mm.map_count) or any(a['end']>b['start'] for a,b in zip(vmas,vmas[1:])):
            fail('DESKTOP_VMA','excess VMA count or overlapping captured mappings')
        # Linux VMA iteration may omit unreadable Maple-tree branches. Preserve
        # that global gap; only individually reached VMAs and strict PTE reads
        # support positive objects. Missing mappings never permit carving/padding.
        return Process(c,cpu,vmas,dict(pid=pid,name=utility.array_to_string(task.comm),task=hex(task.vol.offset),
                      mm=hex(int(task.mm)),cr3=hex(int(cpu.config['page_map_offset'])),vma_count=len(vmas),reported_vma_count=int(mm.map_count),
                      vma_inventory_complete=len(vmas)==int(mm.map_count),
                      vma_gap=int(mm.map_count)-len(vmas)),user_va_limit=self.user_va_limit)

    def check_unchanged(self):
        if file_identity(self.path.stat())!=self.initial:fail('DESKTOP_RAM_CHANGED','RAM input changed')

    def close(self):
        self.ctx.layers['file'].destroy()


class Process:
    def __init__(self,ctx,cpu,vmas,info,*,user_va_limit=1<<47):
        self.ctx,self.cpu,self.vmas,self.info=ctx,cpu,vmas,info
        self.user_va_limit=user_va_limit

    def contains(self,va,size,permission='r',anonymous=False):
        return any(v['start']<=va and va+size<=v['end'] and permission in v['permissions']
                   and (not anonymous or not v['file']) for v in self.vmas)

    def read(self,va,size):
        if not self.contains(va,size):fail('DESKTOP_VMA','object crosses unreadable VMA')
        return self.cpu.read(va,size,pad=False)

    def translation(self,va,size):
        rows=list(self.cpu.mapping(va,size,ignore_errors=False))
        if sum(n for _,n,_,_,_ in rows)!=size or any(n!=k for _,n,_,k,_ in rows):fail('DESKTOP_HOST_MAPPING','incomplete mapping')
        return [dict(va=hex(v),pa=hex(p),bytes=n,target=t) for v,n,p,k,t in rows]
