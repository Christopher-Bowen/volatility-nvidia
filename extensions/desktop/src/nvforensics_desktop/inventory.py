"""Inventory candidate surface descriptors in bounded RM allocation streams.

Allocation streams are searched for descriptors. Target coverage is calculated from the saved
core map and freshly bound acquisition; no target extraction, decoding or window lookup.
"""
import collections
import bisect
from volatility3.framework import exceptions
from nvforensics.acq import COPIED
from nvforensics.allocation import attribution_refusal
import hashlib
import json
from pathlib import Path
from nvforensics.artifacts.inventory import build_inventory, load_map, _addr, _merge, _overlap_size, _residency
from nvforensics.artifacts.capture import selection, bound_acquisition, make_plan, pieces
from nvforensics.attribution import process_link
from nvforensics.gmmu.vaspace import VaSpace, GpuUnmapped
from nvforensics.gmmu.walk import Mapping
from .descriptors import profile, parse, candidates, fail
from . import __version__

SCHEMA = 'nvforensics-desktop/surface-inventory/1'

class Ram:
    """Explicit same-capture LiME input; physical ranges are never padded."""
    def __init__(self, path, doc):
        from volatility3.framework import contexts
        from volatility3.framework.layers import physical, lime
        path = Path(path).resolve()
        source = doc['capture']['ram']
        if path != Path(source['path']).resolve() or path.stat().st_size != source['size']:
            fail('SURFACE_RAM_BINDING', 'RAM path/size differs from the supplied map')
        self.context = contexts.Context()
        self.context.config['surface.file.location'] = path.as_uri()
        self.context.add_layer(physical.FileLayer(self.context, 'surface.file', 'surface_file'))
        self.context.config['surface.ram.base_layer'] = 'surface_file'
        self.context.add_layer(lime.LimeLayer(self.context, 'surface.ram', 'surface_ram'))
        self.layer = self.context.layers['surface_ram']
        self.identity = dict(path=str(path), bytes=path.stat().st_size, binding='same path/size as map, not full-file rehash')
    def read(self, address, size):
        data = self.layer.read(address, size, pad=False)
        if len(data) != size:
            fail('SURFACE_RAM_READ', 'short physical read')
        return data
    def close(self):
        for name in ['surface_ram', 'surface_file']:
            self.context.layers[name].destroy()


def host_streams(inv, selected):
    """SYS MEMORY_DESCRIPTOR runs are CPU physical addresses, not GPU PTE IOVAs."""
    streams = {}; skipped = []
    conflicts = {x.get('allocation_id') for x in inv['diagnostics'] if x['code'] in ('DESCRIPTOR_EXTENT_CONFLICT', 'VIEW_CONFLICT')}
    for r in inv['resources']:
        m = r.get('memory')
        if not m or m['aperture'] != 'SYSMEM':
            continue
        reason = attribution_refusal(m)
        if reason:
            skipped.append(dict(resource_id=r['id'], reason=reason))
            continue
        if _residency(m, selected['objgpu']) not in ('selected', 'selected_shared_host'):
            reason = 'sys_gpu_residency_unresolved_or_foreign'
        elif r['allocation_id'] in conflicts:
            reason = 'conflicting_descriptor_evidence'
        elif m['pte_walk'] != 'ok' or not m['runs']:
            reason = 'no_readable_descriptor_runs'
        if reason:
            skipped.append(dict(resource_id=r['id'], reason=reason)); continue
        runs = [(_addr(a), n) for a, n in m['runs']]
        length = sum(n for _, n in runs)
        if length > m['size']:
            fail('SURFACE_ALLOCATION_RANGE', 'SYS runs exceed resource size')
        key = (r['allocation_id'], tuple(runs), m['size'])
        if key not in streams:
            segments = []; off = 0
            for pa, n in runs:
                segments.append((off, off+n, pa)); off += n
            streams[key] = dict(id=f'host-stream:{len(streams)}', allocation_id=r['allocation_id'], resource_ids=[], client_handles=[],
                                reported_bytes=m['size'], described_bytes=length, segments=segments, domain='SYS')
        s = streams[key]; s['resource_ids'].append(r['id']); s['client_handles'].append(r['h_client'])
    for s in streams.values():
        s['client_handles'] = sorted(set(s['client_handles']))
    return list(streams.values()), skipped


class Routes:
    def __init__(self, doc, inv, selected, target_plan, acq, max_checks):
        self.spaces = []; self.space_diagnostics = []; self.acq = acq; self.streams = target_plan['streams']
        self.checks = 0; self.max_checks = max_checks
        self.clients = {c['h_client']: c for c in inv['clients']}
        self.index = sorted((pa, pa+hi-lo, i) for i,s in enumerate(self.streams) for lo,hi,pa in s['segments'])
        self.starts = [x[0] for x in self.index]
        self.max_ends = []; end = 0
        for lo,hi,i in self.index:
            end = max(end,hi); self.max_ends.append(end)
        self.cache = {}
        for index, s in enumerate(doc['va_spaces']):
            link = process_link(s)
            # Legacy label/vote and whole-device views cannot establish a target process.
            reason = None
            if s.get('view'): reason = 'framebuffer_view'
            elif not link or s['process_association'].get('schema') != 'nvforensics-process-association/0.2':
                reason = 'no_supported_structural_process_route'
            elif any(w['pdb'] != s['pdb'] or w['pdb_aperture'] != s['pdb_aperture']
                     for w in s['process_association']['witnesses']):
                reason = 'witness_page_directory_mismatch'
            if reason:
                self.space_diagnostics.append(dict(space=index, pdb=s['pdb'], status='skipped', reason=reason)); continue
            self.space_diagnostics.append(dict(space=index, pdb=s['pdb'], status='eligible', pid=link['pid']))
            maps = [Mapping(_addr(m['va']), m['size'], m['ap'], _addr(m['pa']), _addr(m['kind']), 0, ()) for m in s['mappings']]
            self.spaces.append((index, s, link, VaSpace(maps, pdb=_addr(s['pdb']))))

    def charge(self, count=1):
        self.checks += count
        if self.checks > self.max_checks:
            fail('SURFACE_WORK_BUDGET', 'target mapping/allocation checks exhausted')

    def resolve(self, descriptor, pool):
        if descriptor['extent_bytes'] is None:
            return dict(status='unsupported_extent', routes=[])
        pids = {self.clients[h]['pid'] for h in pool['client_handles'] if h in self.clients}
        address, size = _addr(descriptor['gpu_va']), descriptor['extent_bytes']
        cache_key = (tuple(sorted(pids)), address, size)
        if cache_key in self.cache: return self.cache[cache_key]
        routes = []; refused = []
        for index, saved, link, space in self.spaces:
            if link['pid'] not in pids:
                continue
            self.charge()
            try:
                pp = []
                for piece in space.pieces(address, size):
                    self.charge(); pp.append(piece)
            except GpuUnmapped as e:
                refused.append(dict(space=index, reason=e.reason)); continue
            if any(p.target != 'VID' for p in pp):
                refused.append(dict(space=index, reason='non_framebuffer_target')); continue
            physical = [(p.pa, p.pa+p.length) for p in pp]
            fully_copied = all(all(e.status == COPIED for e in self.acq.covering(a, b)) for a, b in physical)
            bindings = []; owners = []; hits = collections.defaultdict(list)
            for a,b in _merge(physical):
                i = bisect.bisect_left(self.starts,b)-1
                while i >= 0 and self.max_ends[i] > a:
                    self.charge()
                    lo,hi,stream_index = self.index[i]
                    if hi > a: hits[stream_index].append((max(a,lo), min(b,hi)))
                    i -= 1
            for stream_index,ranges in sorted(hits.items()):
                stream = self.streams[stream_index]
                bindings.append(dict(stream_id=stream['id'], allocation_id=stream['allocation_id'], resource_ids=stream['resource_ids'],
                                     client_handles=stream['client_handles'], physical_overlap_bytes=sum(b-a for a,b in _merge(ranges))))
                owners.extend(ranges)
            full_binding = _overlap_size(physical, owners) == sum(b-a for a,b in _merge(physical))
            routes.append(dict(space=index, pdb=saved['pdb'], process_association=saved['process_association'],
                               selected_pid=link['pid'], physical_pieces=[dict(gpu_va=hex(p.va), physical=hex(p.pa), bytes=p.length, kind=hex(p.mapping.kind)) for p in pp],
                               acquisition_copied=fully_copied, allocation_coverage_complete=full_binding, allocation_bindings=bindings,
                               target_bytes_read=0, compression='not_interpreted'))
        status = ('ambiguous_address_space' if len(routes) > 1 else
                  'mapped_copied_candidate' if routes and routes[0]['acquisition_copied'] and routes[0]['allocation_coverage_complete'] else
                  'mapped_incomplete_evidence' if routes else 'unresolved_target')
        result = dict(status=status, routes=routes, refused_routes=refused)
        self.cache[cache_key] = result
        return result


def inventory(doc, source, acq, *, ram=None, max_items=2_000_000, max_pool_bytes=8 << 20,
              max_read_bytes=512 << 20, max_candidates=25_000, max_route_checks=5_000_000,
              max_surface_bytes=256 << 20, max_dimension=8192, chunk_bytes=1 << 20, progress=None):
    limits = dict(max_items=max_items, max_pool_bytes=max_pool_bytes, max_read_bytes=max_read_bytes,
                  max_candidates=max_candidates, max_route_checks=max_route_checks, max_surface_bytes=max_surface_bytes,
                  max_dimension=max_dimension, chunk_bytes=chunk_bytes)
    if any(type(n) is not int or n <= 0 for n in limits.values()) or chunk_bytes % 32:
        fail('SURFACE_BUDGET', 'limits must be positive integers and chunk bytes a multiple of 32')
    inv = build_inventory(doc, source=source, max_items=max_items)
    selected = selection(doc); prof = profile(doc['capture']['gpu']['chip'])
    target_plan = make_plan(inv, acq, selected)
    fbstreams = [dict(s, domain='VID') for s in target_plan['streams']]
    sysstreams, sys_skipped = host_streams(inv, selected)
    reader = None; fb = None
    pool_reports = []; candidates_out = []; read_log = []; used = 0; budget_used = 0
    routes = Routes(doc, inv, selected, target_plan, acq, max_route_checks)
    resource_skips = [r for r in target_plan['skipped_resources'] if r['reason'] != 'not_framebuffer'] + sys_skipped
    try:
        if ram:
            reader = Ram(ram, doc)
        fb = acq.open()
        # Round-robin by primary referencing client, so a budget never silently favors a single application.
        queues = collections.defaultdict(list)
        for s in fbstreams+sysstreams:
            queues[min(s['client_handles'])].append(s)
        streams = []
        while any(queues.values()):
            for key in sorted(queues):
                if queues[key]: streams.append(queues[key].pop(0))
        for stream in streams:
            r = {k:stream[k] for k in ['id','allocation_id','resource_ids','client_handles','domain','reported_bytes','described_bytes']}
            pool_reports.append(r)
            reason = None
            if stream['reported_bytes'] > max_pool_bytes:
                reason = 'larger_than_pool_budget'
            elif stream['described_bytes'] != stream['reported_bytes']:
                reason = 'incomplete_descriptor_extent'
            elif stream['domain'] == 'SYS' and reader is None:
                reason = 'ram_not_supplied'
            elif stream['domain'] == 'VID' and sum(b-a for a,b in stream['copied_islands']) != stream['reported_bytes']:
                reason = 'pool_not_fully_copied'
            if reason:
                r.update(status='skipped', reason=reason); continue
            # Exceeding total budget refuses the run. It must not become a zero-candidate result.
            if budget_used+stream['reported_bytes'] > max_read_bytes:
                fail('SURFACE_READ_BUDGET', 'descriptor scan exceeds total byte limit')
            digest = hashlib.sha256(); count = 0; read_start = len(read_log)
            pending = []
            for offset in range(0, stream['reported_bytes'], chunk_bytes):
                n = min(chunk_bytes, stream['reported_bytes']-offset)
                physical = pieces(stream, offset, n)
                # Reserve the requested chunk even when a later SYS piece is unreadable.
                # Partial failed reads must not make subsequent pools free of budget.
                budget_used += n
                try:
                    raw = b''.join(fb.read_strict(pa, size) if stream['domain']=='VID' else reader.read(pa, size) for pa,size in physical)
                except (exceptions.InvalidAddressException, OSError) as exc:
                    # Missing SYS pages are explicit per-pool outcomes. Never synthesize bytes.
                    if stream['domain'] == 'VID': raise
                    r.update(status='unreadable_pool', reason=str(exc)); break
                if len(raw) != n:
                    fail('SURFACE_SHORT_READ', stream['id'])
                used += n; digest.update(raw)
                read_log.append(dict(stream=stream['id'], offset=offset, bytes=n, aperture=stream['domain'],
                                     physical_pieces=[[hex(pa), size] for pa,size in physical], sha256=hashlib.sha256(raw).hexdigest()))
                for off, version in candidates(raw, prof):
                    header = raw[off:off+32]
                    info = parse(header, prof, version, max_dimension=max_dimension, max_surface_bytes=max_surface_bytes)
                    if info is None: continue
                    if len(candidates_out)+len(pending) >= max_candidates:
                        fail('SURFACE_CANDIDATE_BUDGET', 'descriptor candidate limit reached')
                    at = offset+off
                    result = dict(id=f'descriptor:{len(candidates_out)+len(pending)}', pool_id=stream['id'], pool_allocation_id=stream['allocation_id'],
                                  source_resource_ids=stream['resource_ids'], source_client_handles=stream['client_handles'],
                                  logical_offset=at, source_aperture=stream['domain'], source_physical_pieces=[[hex(pa),sz] for pa,sz in pieces(stream,at,32)],
                                  header_hex=header.hex(), header_sha256=hashlib.sha256(header).hexdigest(), descriptor=info,
                                  recognition='content_identified_descriptor_candidate', window_attribution='not_attempted')
                    result['target'] = routes.resolve(info, stream); pending.append(result); count += 1
            else:
                r.update(status='scanned', sha256=digest.hexdigest(), candidates=count)
                candidates_out.extend(pending)
            r['read_log_range'] = [read_start, len(read_log)]
            if progress: progress(dict(pool=stream['id'], status=r['status'], bytes_read=used, candidates=len(candidates_out)))
        # Identical mapped storage/layout is one target group, retaining every
        # descriptor reference. A group is still not a verified image/window.
        groups = {}
        for c in candidates_out:
            if c['target']['status'] != 'mapped_copied_candidate': continue
            d = c['descriptor']; route = c['target']['routes'][0]
            physical = []; kinds = []
            for p in route['physical_pieces']:
                if kinds and kinds[-1][0] == p['kind']:
                    kinds[-1][1] += p['bytes']
                else:
                    kinds.append([p['kind'], p['bytes']])
                pa = _addr(p['physical'])
                if physical and _addr(physical[-1][0])+physical[-1][1] == pa:
                    physical[-1][1] += p['bytes']
                else:
                    physical.append([hex(pa),p['bytes']])
            key = dict(physical=physical, pte_kind_runs=kinds,
                       interpretation={k:d[k] for k in ('width','height','format','layout','pitch_bytes','block_height_gobs',
                                                      'component_sources','srgb_conversion','data_types','extent_bytes')})
            encoded = json.dumps(key,sort_keys=True,separators=(',',':'))
            group = groups.setdefault(encoded,dict(id=f'target:{len(groups)}', **key, descriptor_ids=[],
                                                   recognition='mapped_storage_candidate', window_id=None))
            group['descriptor_ids'].append(c['id']); c['target_group_id'] = group['id']
        summary = dict(clients=len(inv['clients']), resources=len(inv['resources']), allocation_groups=len(inv['allocations']),
                       source_va_spaces=len(doc['va_spaces']), eligible_process_spaces=len(routes.spaces),
                       pool_status_counts=dict(collections.Counter(p['status'] for p in pool_reports)),
                       descriptor_candidates=len(candidates_out), mapped_target_groups=len(groups), target_status_counts=dict(collections.Counter(c['target']['status'] for c in candidates_out)),
                       allocation_scan_bytes=used, allocation_read_budget_bytes=budget_used, target_bytes_read=0, route_checks=routes.checks)
        return dict(schema=SCHEMA, producer=dict(version=__version__), processing_status='complete_with_recorded_scope',
                    source_map=source, capture=inv['capture'], selected_gpu=selected, core_checks=inv['core_checks'],
                    core_anomalies=inv['core_anomalies'], core_attribution=inv['core_attribution'],
                    core_mapping_outcomes={k:doc[k] for k in ('instance_block_candidates', 'rejected_candidates',
                                                             'rejected_missing', 'instance_block_filtered') if k in doc},
                    core_producer=inv['core_producer'], allocation_diagnostics=inv['diagnostics'], va_space_outcomes=routes.space_diagnostics,
                    clients=inv['clients'], resources=inv['resources'], allocations=inv['allocations'],
                    descriptor_profile={k:v for k,v in prof.items() if k not in ('fields','notice')},
                    acquisition=acq.to_json(), ram_input=reader.identity if reader else None, budgets=limits,
                    pools=pool_reports, skipped_resources=resource_skips, read_log=read_log, candidates=candidates_out, target_groups=list(groups.values()), summary=summary,
                    limits=['Content-identified candidate descriptors, not command-bound active textures or verified screenshots.',
                            'Only supported 32-byte aligned descriptors in size-bounded, fully described resources; skipped pools are not negative evidence.',
                            'Saved core RM/mapping observations are reused, not freshly walked by this extension.',
                            'No target extraction reads: allocation scans may include pixel bytes, but target images are not decoded or hashed.',
                            'Allocation holders and process routes are not window attribution, exclusive ownership, visibility or chronology.',
                            'Missing capture ranges are never padded. Global RM and capture consistency limits remain.',
                            'No whole-VRAM carving, live GPU access, OCR, decoding or window parsers.'])
    finally:
        if fb is not None: fb.close()
        if reader is not None: reader.close()


def run(map_path, *, manifest=None, gpu_data=None, ram=None, max_map_bytes=64 << 20, **options):
    doc, source = load_map(map_path, max_map_bytes)
    # Validate before binding acquisition paths.
    build_inventory(doc, source=source, max_items=options.get('max_items', 2_000_000))
    selected = selection(doc)
    acq = bound_acquisition(doc, selected, manifest=manifest, gpu_data=gpu_data)
    return inventory(doc, source, acq, ram=ram, **options)
