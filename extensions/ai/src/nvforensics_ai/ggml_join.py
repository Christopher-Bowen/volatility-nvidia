"""Join captured tensor device pointers through structurally linked GPU maps."""
import hashlib
from nvforensics.attribution import process_link
from nvforensics.gmmu.vaspace import VaSpace, GpuUnmapped
from nvforensics.gmmu.walk import Mapping
from .matching import pieces, make_plan
from .gguf import fail
from .inventory import _overlap_size


def merged(pieces):
    out=[]
    for pa,n in pieces:
        if out and out[-1][0]+out[-1][1]==pa:out[-1][1]+=n
        else:out.append([pa,n])
    return out


class Joiner:
    def __init__(self,doc,inventory,selected,acquisition,max_sample_bytes=16<<20):
        self.doc,self.inventory,self.acq=doc,inventory,acquisition
        self.plan=make_plan(inventory,acquisition,selected)
        self.resources={r['id']:r for r in inventory['resources']}
        self.clients={r['h_client']:r for r in inventory['clients']}
        self.spaces=[]
        for i,s in enumerate(doc['va_spaces']):
            link=process_link(s)
            if not link or s.get('view'):continue
            maps=[Mapping(int(m['va'],0),m['size'],m['ap'],int(m['pa'],0),int(m['kind'],0),0,()) for m in s['mappings']]
            self.spaces.append((i,s,link,VaSpace(maps,pdb=int(s['pdb'],0))))
        self.fb=acquisition.open();self.sample_bytes=0;self.max_sample_bytes=max_sample_bytes

    def close(self):self.fb.close()

    def join(self,pid,tensor):
        if tensor['relationship_status']!='validated' or tensor['backend_status']!='validated_header':
            return dict(status='unresolved_host_relationship')
        start=int(tensor['data'],0);length=tensor['bytes'];routes=[];errors=[]
        if not start:return dict(status='no_data_pointer')
        for index,source,link,space in self.spaces:
            if link['pid']!=pid:continue
            try:
                pp=list(space.pieces(start,length))
                if any(p.target!='VID' for p in pp):raise GpuUnmapped(start,'not framebuffer')
                physical=merged((p.pa,p.length) for p in pp)
                if sum(n for _,n in physical)!=length:raise GpuUnmapped(start,'incomplete range')
                routes.append((index,source,physical))
            except GpuUnmapped as e:errors.append(dict(space=index,reason=e.reason))
        if len(routes)!=1:
            return dict(status='ambiguous_gpu_address_space' if len(routes)>1 else 'unmapped_or_non_fb',route_count=len(routes),reasons=errors)
        index,source,physical=routes[0];bindings=[]
        for s in self.plan['streams']:
            if not any(self.clients[h]['pid']==pid for h in s['client_handles']):continue
            for lo,hi,pa in s['segments']:
                if not pa<=physical[0][0]<pa+hi-lo:continue
                off=lo+physical[0][0]-pa
                if off+length>s['described_bytes']:continue
                if merged(pieces(s,off,length))!=physical:continue
                if _overlap_size([(off,off+length)],s['copied_islands'])!=length:continue
                bindings.append(dict(stream=s['id'],allocation_id=s['allocation_id'],logical_offset=off,
                    resource_ids=s['resource_ids'],client_handles=s['client_handles'],descriptors=s['descriptors']))
        if not bindings:return dict(status='no_complete_copied_allocation_binding',space=index,physical_segments=[[hex(a),n] for a,n in physical])
        groups={b['allocation_id'] for b in bindings}
        if len(groups)!=1:return dict(status='ambiguous_allocation_binding',space=index,bindings=bindings)
        # Check actual bytes at both ends; report samples, not a full content hash.
        samples=[]
        for at,n in dict.fromkeys([(0,min(64,length)),(max(0,length-64),min(64,length))]):
            if self.sample_bytes+n>self.max_sample_bytes:fail('GGML_BUDGET','GPU sample budget exhausted')
            data=b'';cursor=0
            for pa,size in physical:
                a,b=max(at,cursor),min(at+n,cursor+size)
                if a<b:data+=self.fb.read_strict(pa+a-cursor,b-a)
                cursor+=size
            if len(data)!=n:fail('GGML_GPU_READ','short sample')
            self.sample_bytes+=n;samples.append(dict(offset=at,bytes=n,sha256=hashlib.sha256(data).hexdigest(),raw_hex=data.hex()))
        return dict(status='joined',space=index,pdb=source['pdb'],pdb_aperture=source['pdb_aperture'],
            process_association=source['process_association'],physical_segments=[[hex(a),n] for a,n in physical],bindings=bindings,
            samples=samples,content_verification='first/last samples only; full range mapped/copied, not fully reread',
            mapping_basis='saved core map; this command does not repeat the GMMU walk')
