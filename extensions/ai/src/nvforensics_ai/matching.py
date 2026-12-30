"""Exact reference bytes in RM-described FB allocation streams; no framework parser.

Each stream retains the resource's page-list order. Grouped physical unions are
never used to invent a tensor layout. Anchors only nominate candidate starts.
"""
from __future__ import annotations

import collections
import hashlib
import re
from pathlib import Path

import numpy as np
from nvforensics.acq import Acquisition, COPIED
from nvforensics.acq_gpu import select_acquisition
from .gguf import GGUF, ReferenceError, fail, file_identity
from .inventory import build_inventory, load_map, _addr, _merge, _overlap_size
from . import __version__


class Budget:
    def __init__(self, limit):
        if type(limit) is not int or limit <= 0:
            fail('MATCH_BUDGET', 'read budget must be positive')
        self.limit, self.used = limit, collections.Counter()

    def charge(self, kind, n):
        if sum(self.used.values()) + n > self.limit:
            fail('MATCH_BUDGET', 'capture read budget exhausted; no negative result')
        self.used[kind] += n


# Keep the AI public error vocabulary while sharing neutral input validation.
from nvforensics.artifacts import capture as _capture

def _capture_call(name, *args, **kwargs):
    try:
        return getattr(_capture, name)(*args, **kwargs)
    except _capture.ArtifactError as exc:
        raise ReferenceError(str(exc).replace('ARTIFACT_', 'MATCH_', 1)) from exc

def selection(doc):
    return _capture_call('selection', doc)

def bound_acquisition(doc, selected, *, manifest=None, gpu_data=None):
    return _capture_call('bound_acquisition', doc, selected, manifest=manifest, gpu_data=gpu_data)

def make_plan(inventory, acq, selected):
    return _capture_call('make_plan', inventory, acq, selected)

def pieces(stream, offset, size):
    return _capture_call('pieces', stream, offset, size)


def read_stream(stream, offset, size, fb, budget, kind):
    if _overlap_size([(offset, offset+size)], stream['copied_islands']) != size:
        fail('MATCH_UNACQUIRED', 'read would cross non-copied bytes')
    budget.charge(kind, size)
    return b''.join(fb.read_strict(pa, n) for pa, n in pieces(stream, offset, size))


def anchors(reference):
    table, skipped = collections.defaultdict(list), []
    for index, t in enumerate(reference.tensors):
        if t['bytes'] < 64:
            skipped.append(dict(tensor=index, reason='shorter_than_64_byte_anchor'))
            continue
        best = None
        for off in dict.fromkeys([0, (t['bytes']//2)//32*32, t['bytes']-64]):
            off = min(off, t['bytes']-64)
            data = reference.read_at(t['file_offset']+off, 64)
            score = len(set(data))
            if best is None or score > best[0]: best = score, off, data
            if score >= 24: break
        if best[0] < 8:
            skipped.append(dict(tensor=index, reason='low_information_anchor'))
            continue
        _, off, data = best
        table[int.from_bytes(data[:4], 'little')].append((index, off, data))
    return table, skipped


def compare(reference, tensor, stream, start, fb, budget, chunk):
    expected, observed = hashlib.sha256(), hashlib.sha256()
    for off in range(0, tensor['bytes'], chunk):
        n = min(chunk, tensor['bytes']-off)
        want = reference.read_at(tensor['file_offset']+off, n)
        got = read_stream(stream, start+off, n, fb, budget, 'verification')
        if got != want:
            mismatch = next(i for i, (a, b) in enumerate(zip(want, got)) if a != b)
            return dict(status='anchor_only_mismatch', first_mismatch_offset=off+mismatch,
                        bytes_compared=off+n)
        expected.update(want); observed.update(got)
    return dict(status='exact_full_tensor', bytes_compared=tensor['bytes'],
                reference_tensor_sha256=expected.hexdigest(), captured_tensor_sha256=observed.hexdigest())


def match(doc, source, reference, acq, *, max_read_bytes=32 << 30, max_candidates=10_000,
          chunk_bytes=4 << 20, max_map_items=1_000_000, progress=None):
    if type(chunk_bytes) is not int or not 64 <= chunk_bytes <= 16 << 20 or type(max_candidates) is not int or max_candidates <= 0:
        fail('MATCH_BUDGET', 'invalid chunk/candidate budget')
    budget = Budget(max_read_bytes)
    selected = selection(doc)
    inventory = build_inventory(doc, source=source, max_items=max_map_items)
    plan = make_plan(inventory, acq, selected)
    if plan['planned_scan_bytes'] > max_read_bytes:
        fail('MATCH_BUDGET', 'planned allocation scan exceeds read budget')
    if progress: progress(dict(phase='hash_reference', planned_scan_bytes=plan['planned_scan_bytes']))
    reference_sha = reference.sha256()
    table, skipped_tensors = anchors(reference)
    # A 20-bit prefix filter evaluates every byte offset, including unaligned
    # tensors, in bounded NumPy chunks. Full 64-byte anchors follow this filter.
    mask = (1 << 20)-1
    present = np.zeros(mask+1, dtype=np.bool_)
    for prefix in table: present[prefix & mask] = True
    files = {e.file: file_identity(Path(e.file).stat()) for e in acq.extents if e.file}
    matches, candidates, seen = {}, [], set()
    fb = acq.open()
    try:
        for stream in plan['streams']:
            for lo, hi in stream['copied_islands']:
                tail = b''
                for at in range(lo, hi, chunk_bytes):
                    data = read_stream(stream, at, min(chunk_bytes, hi-at), fb, budget, 'scan')
                    block = tail+data; origin = at-len(tail)
                    if table and len(block) >= 64:
                        words = np.ndarray(shape=(len(block)-63,), dtype='<u4', buffer=block, strides=(1,))
                        positions = np.flatnonzero(present[np.bitwise_and(words, mask)])
                        for pos in positions:
                            pos = int(pos)
                            for ti, anchor_offset, anchor in table.get(int(words[pos]), ()):
                                if block[pos:pos+64] != anchor: continue
                                start = origin+pos-anchor_offset
                                key = (stream['id'], ti, start)
                                if key in seen: continue
                                if len(seen) >= max_candidates:
                                    fail('MATCH_BUDGET', 'candidate budget exhausted; no negative result')
                                seen.add(key)
                                tensor = reference.tensors[ti]
                                item = dict(tensor=ti, stream=stream['id'], logical_offset=start,
                                            anchor_offset=anchor_offset, anchor_sha256=hashlib.sha256(anchor).hexdigest())
                                if start < 0 or start+tensor['bytes'] > stream['described_bytes']:
                                    item['status'] = 'anchor_only_outside_allocation'
                                elif _overlap_size([(start, start+tensor['bytes'])], stream['copied_islands']) != tensor['bytes']:
                                    item['status'] = 'anchor_only_incomplete_capture'
                                else:
                                    item.update(compare(reference, tensor, stream, start, fb, budget, chunk_bytes))
                                candidates.append(item)
                                if item['status'] == 'exact_full_tensor':
                                    physical = pieces(stream, start, tensor['bytes'])
                                    mk = (ti, tuple(physical))
                                    result = matches.setdefault(mk, dict(tensor=ti, name=tensor['name'],
                                        bytes=tensor['bytes'], type=tensor['type'], dimensions=tensor['dimensions'],
                                        physical_segments=[[hex(pa), n] for pa, n in physical], bindings=[],
                                        reference_tensor_sha256=item['reference_tensor_sha256'],
                                        captured_tensor_sha256=item['captured_tensor_sha256']))
                                    result['bindings'].append(dict(stream=stream['id'], logical_offset=start,
                                        allocation_id=stream['allocation_id'], resource_ids=stream['resource_ids'],
                                        client_handles=stream['client_handles'], descriptors=stream['descriptors']))
                    tail = block[-63:]
                    if progress: progress(dict(phase='scan', stream=stream['id'], read_bytes=dict(budget.used),
                                               candidates=len(candidates), exact_tensor_locations=len(matches)))
        reference.check_unchanged()
        for path, initial in files.items():
            if file_identity(Path(path).stat()) != initial:
                fail('MATCH_CAPTURE_CHANGED', 'capture file changed during matching')
    finally:
        # FBImage inherits the core Sparse context's explicit close operation.
        fb.close()
    found = {m['tensor'] for m in matches.values()}
    by_client = collections.defaultdict(set)
    for m in matches.values():
        for b in m['bindings']:
            for client in b['client_handles']: by_client[client].add(m['tensor'])
    clients = []
    for c in inventory['clients']:
        hit = by_client[c['h_client']]
        blocks = sorted({int(x.group(1)) for i in hit
                         if (x := re.match(r'^blk\.(\d+)\.', reference.tensors[i]['name']))})
        clients.append(dict(h_client=c['h_client'], pid=c['pid'], process=c['process'], thread=c['thread'],
                            full_tensor_matches=len(hit), matched_reference_bytes=sum(reference.tensors[i]['bytes'] for i in hit),
                            reference_blocks_with_matches=blocks, tensor_indices=sorted(hit)))
    return dict(schema='nvforensics-ai/gguf-reference-matches/1', producer=dict(version=__version__),
        status='completed_bounded_search', source_map=source, selected_gpu=selected,
        capture=doc['capture'], core_checks=doc['checks'], core_anomalies=doc.get('anomalies', []),
        core_attribution=doc['attribution'], acquisition=acq.to_json(),
        reference=dict(path=str(reference.path), sha256=reference_sha, bytes=reference.size,
                       version=reference.version, alignment=reference.alignment,
                       directory_sha256=reference.directory_sha256, metadata=reference.metadata,
                       tensors=reference.tensors),
        plan=plan, skipped_tensors=skipped_tensors, candidates=candidates, matches=list(matches.values()), clients=clients,
        summary=dict(reference_tensors=len(reference.tensors), full_tensor_matches=len(found),
                     full_tensor_locations=len(matches), matched_reference_bytes=sum(reference.tensors[i]['bytes'] for i in found),
                     candidate_count=len(candidates), read_bytes=dict(budget.used),
                     unmatched_tensor_indices=[i for i in range(len(reference.tensors)) if i not in found]),
        limits=['Exact on-disk GGUF representation only; no dequantized/repacked/transformed matching.',
                'Only inventoried, GPU-associated FB streams and freshly verified copied ranges were searched; SYS, views and unknown residency are excluded.',
                'Missing anchors, skipped low-information tensors and coverage gaps do not establish absence or modified weights.',
                'A full byte match establishes reference-compatible tensor content, not unique model identity, execution, current offload state or exclusive process ownership.',
                'Client/PID/owner links come from the core map and are not new lifetime or capture-concurrency proofs.',
                'All references and shared bindings are retained; raw capture files were not independently rehashed in full.'])


def run_matching(map_path, gguf_path, *, manifest=None, gpu_data=None, **kwargs):
    doc, source = load_map(map_path)
    selected = selection(doc)
    # Validate all metadata before opening paths supplied by acquisition inputs.
    build_inventory(doc, source=source, max_items=kwargs.get('max_map_items', 1_000_000))
    acq = bound_acquisition(doc, selected, manifest=manifest, gpu_data=gpu_data)
    with GGUF(gguf_path) as reference:
        return match(doc, source, reference, acq, **kwargs)
