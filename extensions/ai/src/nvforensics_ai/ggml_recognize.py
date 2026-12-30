"""Build-pinned, read-only GGML arena recognition over core-inventoried clients."""
import collections
import hashlib
from pathlib import Path
from volatility3.framework import exceptions
from . import __version__
from .gguf import fail,file_identity,ReferenceError
from .inventory import load_map,build_inventory
from .matching import selection,bound_acquisition
from .ggml_host import Host
from .ggml_profile import profiles,elf_identity,verify_module
from .ggml_objects import Reads,scan_contexts,validate_tensor_links
from .ggml_join import Joiner


def inspect_process(process,profile_list,joiner,*,max_scan_bytes=512<<20,max_ram_bytes=1<<30,progress=None):
    reads=Reads(process,max_ram_bytes);modules=[];verified=[]
    # All file-backed ELF headers in this captured process are considered.
    # A matching filename/version string alone never selects a layout.
    for v in process.vmas:
        if not v['file'] or v['pgoff']!=0 or 'r' not in v['permissions'] or v['end']-v['start']<64:continue
        row=None
        try:
            identity=elf_identity(reads.read,v['start'])
            if identity is None:continue
            row=dict(path=v['path'],base=hex(v['start']),gnu_build_id=identity['gnu_build_id'],status='unsupported_build')
            modules.append(row)
            for p in profile_list:
                if p['identity']['gnu_build_id']!=identity['gnu_build_id']:continue
                if verify_module(reads.read,identity,p):
                    row.update(status='verified_build',profile=p['id'],load_bias=hex(identity['load_bias']),verification=identity['verification'])
                    verified.append(p)
                else:row['status']='build_bytes_mismatch'
        except exceptions.InvalidAddressException:
            if row is None:modules.append(dict(path=v['path'],base=hex(v['start']),status='unreadable_identity'))
            else:row['status']='unreadable_required_build_bytes'
        except ReferenceError as e:
            if 'BUDGET' in str(e):raise
            modules.append(dict(path=v['path'],base=hex(v['start']),status='identity_refused',reason=str(e)))
    result=dict(**process.info,modules=modules,vmas=process.vmas)
    if len(verified)!=1:
        result.update(status='unsupported_or_unverified_build' if not verified else 'ambiguous_runtime_build',ram_bytes_read=reads.used,
                      tensors=[],contexts=[],scope='No ABI interpretation or anonymous-memory scan without exactly one verified GGML module')
        return result
    p=verified[0]
    if progress:progress(dict(phase='verified_runtime',pid=process.info['pid'],profile=p['id']))
    scan=scan_contexts(p,reads,max_scan_bytes=max_scan_bytes,progress=progress)
    tensors,buffers=validate_tensor_links(p,reads,scan['contexts'])
    for t in tensors:t['gpu']=joiner.join(process.info['pid'],t)
    result.update(status='bounded_recognition_complete',profile=dict(id=p['id'],source=p['_source'],provenance=p['provenance']),
        **scan,tensors=tensors,buffers=buffers,evidence=reads.evidence,ram_bytes_read=reads.used,
        summary=dict(tensors=len(tensors),joined=sum(t['gpu']['status']=='joined' for t in tensors),
            gpu_statuses=dict(collections.Counter(t['gpu']['status'] for t in tensors))))
    return result


def run_recognition(map_path,ram,kernel_isf,*,manifest=None,gpu_data=None,profile_paths=None,max_map_items=1_000_000,
                    max_scan_bytes=512<<20,max_ram_bytes=1<<30,max_processes=256,progress=None):
    if any(type(x) is not int or x<=0 for x in [max_map_items,max_scan_bytes,max_ram_bytes,max_processes]):fail('GGML_BUDGET','budgets must be positive')
    doc,source=load_map(map_path);inventory=build_inventory(doc,source=source,max_items=max_map_items);selected=selection(doc)
    acq=bound_acquisition(doc,selected,manifest=manifest,gpu_data=gpu_data);profile_list=profiles(profile_paths)
    pids=sorted({c['pid'] for c in inventory['clients'] if type(c['pid']) is int and c['pid']>0})
    if len(pids)>max_processes:fail('GGML_BUDGET','GPU client process budget exceeded')
    paths={Path(e.file) for e in acq.extents if e.file};before={p:file_identity(p.stat()) for p in paths}
    host=Host(doc,ram,kernel_isf);joiner=None
    try:
        joiner=Joiner(doc,inventory,selected,acq);tasks=host.tasks(set(pids));rows=[]
        for pid in pids:
            if pid not in tasks:rows.append(dict(pid=pid,status='task_unavailable',tensors=[],contexts=[]));continue
            try:process=host.process(tasks[pid])
            except (exceptions.InvalidAddressException,ReferenceError) as e:
                if 'BUDGET' in str(e):raise
                rows.append(dict(pid=pid,status='process_unreadable',reason=str(e),tensors=[],contexts=[]));continue
            rows.append(inspect_process(process,profile_list,joiner,max_scan_bytes=max_scan_bytes,max_ram_bytes=max_ram_bytes,progress=progress))
        host.check_unchanged()
        if any(file_identity(p.stat())!=s for p,s in before.items()):fail('GGML_CAPTURE_CHANGED','VRAM input changed')
        return dict(schema='nvforensics-ai/ggml-tensor-inventory/1',producer=dict(version=__version__),status='completed_bounded_recognition',
            source_map=source,ram_binding=host.binding,selected_gpu=selected,acquisition=acq.to_json(),
            core_checks=doc['checks'],core_anomalies=doc.get('anomalies',[]),core_attribution=doc['attribution'],
            clients=inventory['clients'],resources=inventory['resources'],allocations=inventory['allocations'],processes=rows,
            budgets=dict(max_processes=max_processes,max_scan_bytes_per_process=max_scan_bytes,max_ram_bytes_per_process=max_ram_bytes,max_map_items=max_map_items),
            summary=dict(gpu_client_processes=len(pids),verified_runtime_processes=sum(r['status']=='bounded_recognition_complete' for r in rows),
                contexts=sum(len(r['contexts']) for r in rows),tensors=sum(len(r['tensors']) for r in rows),
                joined_tensors=sum(t['gpu']['status']=='joined' for r in rows for t in r['tensors']),gpu_sample_bytes=joiner.sample_bytes),
            limits=['Only explicit build profiles with captured GNU build ID and mandatory code hashes are interpreted; all readable immutable pages must match. Missing optional code pages remain unverified. Unknown builds are not scanned as GGML.',
                'Context/object-chain structure supports runtime-object attribution, not allocation lifetime, active graph membership or current execution.',
                'Contiguous tensor layouts only. Strided/unsupported tensors and unresolved views remain explicitly unjoined.',
                'GPU mappings and structural process associations are consumed from the bound core map; no new GMMU walk or UVM current-copy judgement.',
                'Joined tensor spans must fit one inventoried allocation group with a process reference and fully copied FB coverage. Shared references remain shared.',
                'Only first/last GPU byte samples are reread. This is not full tensor-content verification, reference matching, prompt recovery or KV live-cell validation.',
                'RAM binding checks explicit path/size, captured kernel translations and kernel ISF hash, not a full RAM digest. Core RM/capture limitations remain.',
                'All inventoried client PIDs are considered. Unsupported/absent processes and unread pages do not establish absence of AI artifacts.'])
    finally:
        if joiner:joiner.close()
        host.close()
