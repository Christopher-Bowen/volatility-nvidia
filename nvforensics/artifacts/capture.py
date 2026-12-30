"""Bound saved maps to selected-GPU acquisition and ordered allocation streams."""
import hashlib
import re
from pathlib import Path
from nvforensics.acq import Acquisition, COPIED
from nvforensics.allocation import attribution_refusal
from nvforensics.acq_gpu import select_acquisition
from .inventory import _addr, _merge

class ArtifactError(ValueError):
    """Named acquisition/index refusal."""

def fail(code, message):
    raise ArtifactError(f"{code}: {message}")

def selection(doc):
    """Use an explicit selected GPU or the core's recorded settled GPU identity.

Core 1.0 leaves capture.gpu without OBJGPU on single-GPU captures, but records
its settled identity in producer.identity.summary. Never infer it from a name,
first resource, matching address, or a reference object's GPU.
"""
    gpu = doc['capture']['gpu']
    identity = doc['producer'].get('identity') or {}
    summary = identity.get('summary') or {}
    objgpu, pci = gpu.get('objgpu'), gpu.get('pci')
    basis = '/capture/gpu'
    if objgpu:
        if summary.get('objgpu') and _addr(summary['objgpu']) != _addr(objgpu):
            fail('ARTIFACT_GPU_IDENTITY', 'conflicting selected GPU identities')
        if (summary.get('pci') or {}).get('value') and pci != summary['pci']['value']:
            fail('ARTIFACT_GPU_IDENTITY', 'conflicting selected PCI identities')
    else:
        spci, sfb = summary.get('pci') or {}, summary.get('fb_size') or {}
        if (doc['producer'].get('tool') != 'linux.nvidia.map' or doc['producer'].get('version') not in ('1.0.0', '1.0.1', '1.0.2')
                or type(identity.get('gpu')) is not int or identity['gpu'] < 0

                or identity.get('anomalies') or spci.get('agree') is not True
                or sfb.get('agree') is not True or sfb.get('value') != _addr(gpu['fb_size'])):
            fail('ARTIFACT_GPU_IDENTITY', 'no verified selected-GPU record')
        objgpu, pci, basis = summary.get('objgpu'), spci.get('value'), '/producer/identity/summary'
    if not objgpu or not _addr(objgpu) or not isinstance(pci, str) or not re.fullmatch(r'[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.0', pci):
        fail('ARTIFACT_GPU_IDENTITY', 'selected GPU must have an OBJGPU and canonical PCI address')
    return dict(objgpu=hex(_addr(objgpu)), pci=pci, basis=basis, fb_size=_addr(gpu['fb_size']))


def bound_acquisition(doc, selected, *, manifest=None, gpu_data=None):
    if bool(manifest) == bool(gpu_data):
        fail('ARTIFACT_INPUT', 'supply exactly one manifest or GPU registry')
    inputs = doc['producer'].get('inputs') or {}
    path = Path(gpu_data or manifest)
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if gpu_data:
        if digest != inputs.get('gpu_data_sha256') or inputs.get('gpu_pci') != selected['pci']:
            fail('ARTIFACT_ACQUISITION_UNBOUND', 'registry hash/PCI differs from core map')
        acq = select_acquisition(path, selected['pci'], selected['fb_size'], expected_registry_sha256=digest,
                                 expected_manifest_sha256=inputs.get('vram_manifest_sha256'))
    else:
        if inputs.get('gpu_data_sha256') or digest != inputs.get('vram_manifest_sha256'):
            fail('ARTIFACT_ACQUISITION_UNBOUND', 'manifest hash differs, or map requires its GPU registry')
        acq = Acquisition.from_manifest(path, fb_size=selected['fb_size'], expected_sha256=digest,
                                           expected_pci=selected['pci'])
    recorded_manifest = inputs.get('vram_manifest_sha256')
    if recorded_manifest and recorded_manifest != acq.source.get('manifest_sha256'):
        fail('ARTIFACT_ACQUISITION_UNBOUND', 'manifest changed since map generation')
    reported = [(_addr(a), _addr(b)) for a, b in doc['capture']['vram']['regions']]
    current = [(e.fb_start, e.fb_end) for e in acq.extents if e.status == COPIED]
    if _merge(reported) != _merge(current):
        fail('ARTIFACT_COVERAGE_CHANGED', 'fresh copied extents disagree with the source map')
    recorded_unverified = doc['capture']['vram'].get('acquisition', {}).get('unverified', [])
    if _merge([(_addr(a), _addr(b)) for a, b in recorded_unverified]) != _merge(acq.unverified()):
        fail('ARTIFACT_COVERAGE_CHANGED', 'copied-unverified extents changed')
    return acq


def make_plan(inventory, acq, selected):
    groups = {a['id']: a for a in inventory['allocations']}
    conflicts = {d.get('allocation_id') for d in inventory['diagnostics']
                 if d['code'] in ('DESCRIPTOR_EXTENT_CONFLICT', 'VIEW_CONFLICT')}
    streams, skipped = {}, []
    for r in inventory['resources']:
        m = r.get('memory')
        if m is None:
            continue
        reason = attribution_refusal(m) if m['aperture'] == 'FBMEM' else 'not_framebuffer'
        if reason:
            skipped.append(dict(resource_id=r['id'], reason=reason))
            continue
        group = groups[r['allocation_id']]
        resident = (m.get('gpu') or {}).get('objgpu')
        if not resident or not _addr(resident): reason = 'unknown_resident_gpu'
        elif _addr(resident) != _addr(selected['objgpu']): reason = 'other_gpu'
        elif group['view_status'] != 'not_reported_as_view': reason = 'framebuffer_view'
        elif group['id'] in conflicts: reason = 'conflicting_descriptor_evidence'
        elif m['pte_walk'] != 'ok' or not m['runs']: reason = 'no_readable_descriptor_runs'
        if reason:
            skipped.append(dict(resource_id=r['id'], reason=reason))
            continue
        runs = [(_addr(a), n) for a, n in m['runs']]
        length = sum(n for _, n in runs)
        if length > m['size'] or any(a+n > selected['fb_size'] for a, n in runs):
            fail('ARTIFACT_ALLOCATION_RANGE', 'descriptor runs exceed allocation/framebuffer')
        # Identical aliases share a scan. Different subdescriptor layouts stay
        # separate; their byte offsets are not interchangeable with root offsets.
        key = (group['id'], tuple(runs), m['size'])
        if key not in streams:
            offset, segments, islands = 0, [], []
            for pa, n in runs:
                segments.append((offset, offset+n, pa))
                for e in acq.covering(pa, pa+n):
                    if e.status == COPIED:
                        islands.append((offset+e.fb_start-pa, offset+e.fb_end-pa))
                offset += n
            streams[key] = dict(id=f'stream:{len(streams)}', allocation_id=group['id'],
                                resource_ids=[], client_handles=[], descriptors=[],
                                reported_bytes=m['size'], described_bytes=length,
                                segments=segments, copied_islands=_merge(islands))
        s = streams[key]
        s['resource_ids'].append(r['id'])
        s['client_handles'].append(r['h_client'])
        if m.get('memdesc'): s['descriptors'].append(m['memdesc'])
    for s in streams.values():
        for k in ('resource_ids', 'client_handles', 'descriptors'): s[k] = sorted(set(s[k]))
        s['scan_bytes'] = sum(b-a for a, b in s['copied_islands'])
    return dict(streams=list(streams.values()), skipped_resources=skipped,
                planned_scan_bytes=sum(s['scan_bytes'] for s in streams.values()),
                layout='ordered resource MEMORY_DESCRIPTOR runs; no physical-union concatenation')


def pieces(stream, offset, size):
    end = offset+size
    if offset < 0 or end > stream['described_bytes']:
        fail('ARTIFACT_ALLOCATION_RANGE', 'tensor extends beyond described allocation')
    result = []
    for lo, hi, pa in stream['segments']:
        a, b = max(lo, offset), min(hi, end)
        if a < b:
            result.append((pa+a-lo, b-a))
    if sum(n for _, n in result) != size:
        fail('ARTIFACT_ALLOCATION_RANGE', 'logical tensor range is not fully described')
    return result
