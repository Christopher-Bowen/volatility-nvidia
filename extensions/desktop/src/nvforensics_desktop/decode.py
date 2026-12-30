"""Revalidate inventoried descriptor targets, then decode bounded uncompressed surfaces."""
import collections
import hashlib
import json
from pathlib import Path
from nvforensics.artifacts.inventory import load_map, build_inventory, _addr
from nvforensics.artifacts.capture import selection, bound_acquisition, make_plan, pieces
from nvforensics.rm.tables import TABLES_DIR, kind_family
from .inventory import SCHEMA as INVENTORY_SCHEMA, Ram, Routes, host_streams
from .descriptors import profile, parse, fail
from .pixels import unsupported, rgba, png
from . import __version__

SCHEMA = 'nvforensics-desktop/surface-decode/1'
OPTIONS = dict(max_inventory_bytes=64 << 20, max_map_bytes=64 << 20, max_items=2_000_000,
               max_candidates=25_000, max_groups=4096, max_route_checks=5_000_000,
               max_read_bytes=512 << 20, max_output_bytes=1 << 30,
               max_surface_bytes=64 << 20, max_pixels=16_777_216, max_dimension=8192)
INTERPRETATION = ('width','height','format','layout','pitch_bytes','block_height_gobs',
                  'component_sources','srgb_conversion','data_types','extent_bytes')
sha = lambda b: hashlib.sha256(b).hexdigest()


def storage_key(d, route):
    physical, kinds = [], []
    for p in route['physical_pieces']:
        pa, n = _addr(p['physical']), p['bytes']
        if physical and _addr(physical[-1][0])+physical[-1][1] == pa: physical[-1][1] += n
        else: physical.append([hex(pa), n])
        if kinds and kinds[-1][0] == p['kind']: kinds[-1][1] += n
        else: kinds.append([p['kind'], n])
    return dict(physical=physical, pte_kind_runs=kinds, interpretation={k:d[k] for k in INTERPRETATION})


def unique(rows, label, limit):
    if not isinstance(rows, list) or len(rows)>limit: fail('SURFACE_DECODE_BUDGET', label)
    result = {}
    for row in rows:
        if not isinstance(row, dict) or not isinstance(row.get('id'), str) or row['id'] in result:
            fail('SURFACE_DECODE_INPUT', 'duplicate/invalid '+label+' ID')
        result[row['id']] = row
    return result


def prepare(saved, doc, source, acq, limits, *, nvidia_profile=None):
    if not isinstance(saved,dict) or saved.get('schema') != INVENTORY_SCHEMA or saved.get('processing_status') != 'complete_with_recorded_scope':
        fail('SURFACE_DECODE_INPUT', 'requires a completed surface inventory')
    if saved.get('source_map') != source:
        fail('SURFACE_DECODE_MAP', 'inventory source map identity differs')
    chip = doc['capture']['gpu']['chip']
    if chip not in ('GA106','TU106'):
        fail('SURFACE_DECODE_CHIP', 'decoding qualified only for GA106/TU106 descriptors')
    inv = build_inventory(doc, source=source, max_items=limits['max_items'])
    selected = selection(doc); prof = profile(chip)
    if saved.get('selected_gpu') != selected or saved.get('descriptor_profile') != {k:v for k,v in prof.items() if k not in ('fields','notice')}:
        fail('SURFACE_DECODE_PROFILE', 'GPU/profile identity differs')
    # Use the exact core source table that produced the PTE-kind observations.
    from nvforensics.profile import Profile, active
    tag = doc['capture']['driver']['tag']
    selected_profile = Profile.load(nvidia_profile) if nvidia_profile is not None else active(tag)
    if selected_profile is not None:
        if selected_profile.tag != tag:
            fail('SURFACE_DECODE_TABLE', 'driver profile tag differs from map')
        table_bytes = selected_profile.verified_bytes('rm_tables')
    else:
        table_path = TABLES_DIR/(tag+'.json')
        if not table_path.is_file():
            fail('SURFACE_DECODE_TABLE', 'supply --nvidia-profile with the exact profile used for the map')
        table_bytes = table_path.read_bytes()
    if sha(table_bytes) != doc['producer']['tables']['rm_tables_sha256']:
        fail('SURFACE_DECODE_TABLE', 'PTE-kind source table differs from map')
    table = json.loads(table_bytes)
    names = table['pte_kind'][kind_family(chip)]
    target_plan = make_plan(inv, acq, selected)
    streams = {s['id']:dict(s,domain='VID') for s in target_plan['streams']}
    streams.update({s['id']:s for s in host_streams(inv,selected)[0]})
    routes = Routes(doc,inv,selected,target_plan,acq,limits['max_route_checks'])
    candidates = unique(saved.get('candidates'), 'candidates', limits['max_candidates'])
    groups = unique(saved.get('target_groups'), 'groups', limits['max_groups'])
    if (saved['summary']['descriptor_candidates'] != len(candidates) or saved['summary']['mapped_target_groups'] != len(groups)):
        fail('SURFACE_DECODE_INPUT', 'inventory cardinality differs')
    mapped = {cid for cid,c in candidates.items() if c.get('target_group_id') is not None}
    used = set(); work = []; header_reads = {}
    for gid, group in groups.items():
        refs = group.get('descriptor_ids')
        if not isinstance(refs,list) or not refs or len(refs)!=len(set(refs)) or any(cid not in candidates or cid in used for cid in refs):
            fail('SURFACE_DECODE_INPUT', 'invalid group references')
        used.update(refs); fresh = []; key = None
        for cid in refs:
            c = candidates[cid]
            if c.get('target_group_id') != gid: fail('SURFACE_DECODE_INPUT','group reference mismatch')
            stream = streams.get(c['pool_id'])
            if stream is None: fail('SURFACE_DECODE_POOL', 'pool not in fresh resource index')
            expected = dict(pool_allocation_id=stream['allocation_id'], source_resource_ids=stream['resource_ids'],
                            source_client_handles=stream['client_handles'], source_aperture=stream['domain'])
            if any(c.get(k)!=v for k,v in expected.items()): fail('SURFACE_DECODE_POOL','source ownership differs')
            offset = c['logical_offset']
            if type(offset) is not int or offset < 0 or offset % 32: fail('SURFACE_DECODE_POOL','header offset')
            pp = [[hex(a),n] for a,n in pieces(stream,offset,32)]
            if pp != c['source_physical_pieces']: fail('SURFACE_DECODE_POOL','source physical mapping differs')
            raw = bytes.fromhex(c['header_hex'])
            if sha(raw)!=c['header_sha256']: fail('SURFACE_DECODE_HEADER','header hash')
            version = c['descriptor']['descriptor_version']
            if version not in prof['versions']: fail('SURFACE_DECODE_HEADER','version')
            d = parse(raw,prof,version,max_dimension=8192,max_surface_bytes=256 << 20)
            if d is None or d != c['descriptor']: fail('SURFACE_DECODE_HEADER','parsed metadata differs')
            target = routes.resolve(d,stream)
            if target['status']!='mapped_copied_candidate' or target != c['target']:
                fail('SURFACE_DECODE_TARGET','fresh target route differs or is incomplete')
            current = storage_key(d,target['routes'][0])
            if key is not None and key != current: fail('SURFACE_DECODE_TARGET','group contains different storage')
            key = current
            fresh.append(dict(descriptor_id=cid,source_aperture=stream['domain'],physical_pieces=pp,
                              header_hex=raw.hex(),header_sha256=sha(raw),route=target['routes'][0]))
        if any(group.get(k)!=v for k,v in key.items()): fail('SURFACE_DECODE_TARGET','saved group layout differs')
        d = key['interpretation']; kind_names = [names.get(str(_addr(k)),'UNKNOWN') for k,n in key['pte_kind_runs']]
        reason = unsupported(d,kind_names)
        if not reason and (d['extent_bytes']>limits['max_surface_bytes'] or d['width']*d['height']>limits['max_pixels']
                           or max(d['width'],d['height'])>limits['max_dimension']):
            reason = 'surface_exceeds_decode_limit'
        row = dict(target_group_id=gid, **key, pte_kind_names=kind_names, descriptor_ids=refs,
                   status='skipped' if reason else 'planned', reason=reason,
                   provenance=fresh, window_attribution='not_attempted', visibility='unknown', chronology='unknown')
        work.append(row)
        if not reason:
            for f in fresh:
                read_key=(f['source_aperture'],tuple((a,n) for a,n in f['physical_pieces']))
                if read_key in header_reads and header_reads[read_key]['header_hex']!=f['header_hex']:
                    fail('SURFACE_DECODE_HEADER','contradictory bytes')
                header_reads[read_key]=f
    if used != mapped: fail('SURFACE_DECODE_INPUT','mapped descriptor/group coverage differs')
    # All targets are processed or explicitly skipped; no hidden first-N selection.
    read_bound = 32*len(header_reads)+sum(r['interpretation']['extent_bytes'] for r in work if r['status']=='planned')
    output_bound = sum(r['interpretation']['extent_bytes']+r['interpretation']['width']*r['interpretation']['height']*4+
                       r['interpretation']['height']+65536 for r in work if r['status']=='planned')
    if read_bound>limits['max_read_bytes'] or output_bound>limits['max_output_bytes']:
        fail('SURFACE_DECODE_BUDGET','total read/output bound exceeded before target reads')
    # Round-robin by structurally linked PID, largest candidates first in each queue.
    queues = collections.defaultdict(list)
    for r in work: queues[min(f['route']['selected_pid'] for f in r['provenance'])].append(r)
    for q in queues.values(): q.sort(key=lambda r:(-r['interpretation']['width']*r['interpretation']['height'],r['target_group_id']))
    ordered=[]
    while any(queues.values()):
        for pid in sorted(queues):
            if queues[pid]: ordered.append(queues[pid].pop(0))
    return inv, selected, ordered, header_reads, dict(read_bytes=read_bound,image_output_bytes_bound=output_bound,
             pte_kind_table_sha256=sha(table_bytes),route_checks=routes.checks)


def decode(saved, doc, source, acq, output, *, ram=None, nvidia_profile=None, progress=None, **options):
    limits = dict(OPTIONS); limits.update(options)
    if any(type(v) is not int or v<=0 for v in limits.values()): fail('SURFACE_DECODE_BUDGET','positive integer limits required')
    output = Path(output)
    if output.exists(): raise FileExistsError(output)
    inv, selected, work, headers, plan = prepare(saved,doc,source,acq,limits,nvidia_profile=nvidia_profile)
    reader = fb = None
    try:
        if any(domain=='SYS' for domain,_ in headers):
            if not ram: fail('SURFACE_DECODE_RAM','same-capture RAM required for selected source headers')
            reader=Ram(ram,doc)
        fb=acq.open()
        for (domain, pp), f in headers.items():
            raw=b''.join(fb.read_strict(_addr(a),n) if domain=='VID' else reader.read(_addr(a),n) for a,n in pp)
            if raw.hex()!=f['header_hex']: fail('SURFACE_DECODE_HEADER','original source header changed')
        output.mkdir()  # Never overwrite, and only after preflight and original-header checks.
        total=32*len(headers); written=0
        for index,row in enumerate(work):
            if row['status']=='skipped': continue
            d=row['interpretation']; parts=[]; reads=[]
            for a,n in row['physical']:
                data=fb.read_strict(_addr(a),n)
                if len(data)!=n: fail('SURFACE_DECODE_READ','short original VRAM read')
                total+=n; parts.append(data); reads.append(dict(physical=a,bytes=n,sha256=sha(data)))
            raw=b''.join(parts); del parts
            pixels=rgba(raw,d); encoded=png(d['width'],d['height'],pixels)
            if written+len(raw)+len(encoded)>limits['max_output_bytes']: fail('SURFACE_DECODE_BUDGET','encoded output bound')
            # Names are generated, never supplied by candidate IDs or input paths.
            stem=f'surface-{index:04d}'
            for suffix,data in [('.bin',raw),('.png',encoded)]:
                with (output/(stem+suffix)).open('xb') as f: f.write(data)
            written+=len(raw)+len(encoded)
            row.update(status='decoded_uncompressed',source_headers_reread=True,read_log=reads,
                       raw_file=stem+'.bin',raw_sha256=sha(raw),raw_bytes=len(raw),
                       png_file=stem+'.png',png_sha256=sha(encoded),png_bytes=len(encoded),
                       rgba_sha256=sha(pixels),rgba_bytes=len(pixels),image_verification='byte_layout_only; visual_review_not_performed')
            if progress: progress(dict(group=row['target_group_id'],status=row['status'],read_bytes=total))
        return dict(schema=SCHEMA,producer=dict(version=__version__),processing_status='complete_with_recorded_scope',
                    source_map=source,selected_gpu=selected,source_inventory_summary=saved['summary'],
                    acquisition=acq.to_json(),ram_input=reader.identity if reader else None,
                    core_checks=inv['core_checks'],core_anomalies=inv['core_anomalies'],core_attribution=inv['core_attribution'],
                    budgets=limits,plan=plan,surfaces=work,summary=dict(target_groups=len(work),
                    status_counts=dict(collections.Counter(r['status'] for r in work)),
                    skip_reasons=dict(collections.Counter(r['reason'] for r in work if r['reason'])),
                    original_headers_reread=len(headers),read_bytes=total,image_output_bytes=written),
                    limits=['Only inventoried uniquely mapped, allocation-covered copied targets; no whole-VRAM search.',
                            'Compression-capable, unknown and mixed PTE kinds are refused; no decompression or padding.',
                            'UNORM8 stored component values with descriptor selectors, encoded sRGB preserved; no shader/color-management/alpha interpretation.',
                            'Decoded textures may be masks, atlases, intermediate or stale buffers, not screenshots.',
                            'Process routes and resource holders are not window attribution, exclusive ownership, active scanout or display time.',
                            'Original descriptor bytes and target bytes reread; core RM/maps reused, not freshly walked. Global capture consistency/coverage limits remain.',
                            'Byte/layout decoding is separate from independent pixel and visual verification. No OCR or window parser.'])
    finally:
        if fb is not None: fb.close()
        if reader is not None: reader.close()


def run(inventory_path,map_path,output,*,manifest=None,gpu_data=None,ram=None,nvidia_profile=None,progress=None,**options):
    limits=dict(OPTIONS);limits.update(options)
    if any(type(v) is not int or v<=0 for v in limits.values()): fail('SURFACE_DECODE_BUDGET','positive integer limits required')
    ip=Path(inventory_path)
    with ip.open('rb') as f: data=f.read(limits['max_inventory_bytes']+1)
    if len(data)>limits['max_inventory_bytes']: fail('SURFACE_DECODE_BUDGET','inventory JSON size')
    try:
        saved=json.loads(data)
        doc,source=load_map(map_path,limits['max_map_bytes'])
        build_inventory(doc,source=source,max_items=limits['max_items'])
        acq=bound_acquisition(doc,selection(doc),manifest=manifest,gpu_data=gpu_data)
        report=decode(saved,doc,source,acq,output,ram=ram,nvidia_profile=nvidia_profile,progress=progress,**options)
    except (KeyError,TypeError,IndexError,RecursionError) as exc:
        fail('SURFACE_DECODE_INPUT',str(exc))
    report['source_inventory']=dict(path=str(ip.resolve()),bytes=len(data),sha256=sha(data))
    with (Path(output)/'surface-decode.json').open('x') as f:
        json.dump(report,f,sort_keys=True,indent=2,allow_nan=False);f.write('\n')
    return report
