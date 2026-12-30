"""Bounded original allocation exports; holes remain separate extents."""
from pathlib import Path
import hashlib
from volatility3.framework import exceptions
from nvforensics.artifacts.inventory import load_map, build_inventory
from nvforensics.artifacts.capture import selection, bound_acquisition
from nvforensics_desktop.evidence import Ram, decode, DECODE_LIMITS
from .inventory import SCHEMA, attach
from .processes import observe
from .common import fail, positive, load, save, seal, sha
from . import __version__

OPTIONS = dict(max_input_bytes=64 << 20, max_map_bytes=64 << 20, max_items=2_000_000,
               max_read_bytes=1 << 30, max_output_bytes=1 << 30, chunk_bytes=1 << 20)


def selected_streams(rows, pids=None):
    if pids is not None and (not pids or any(type(p) is not int or p <= 0 for p in pids)):
        fail("SELECTION", "explicit PID selection must be nonempty positive integers")
    return [s for s in rows if s["default_selected"]] if pids is None else [s for s in rows if set(s["holder_pids"]) & set(pids)]


def export_stream(stream, output, index, read, charge, chunk_bytes):
    """read(domain, pa, n) must be strict; only unreadable memory produces gaps."""
    row = dict(stream_id=stream["id"], allocation_id=stream["allocation_id"], domain=stream["domain"],
               holder_pids=stream["holder_pids"], application_owner="unresolved", lifetime="unknown",
               reported_bytes=stream["reported_bytes"], extents=[], gaps=[], reads=[])
    active = None; handle = None; digest = None
    def close():
        nonlocal active, handle, digest
        if handle:
            handle.close(); active["sha256"] = digest.hexdigest()
            handle = None; active = None; digest = None
    def gap(lo, hi, reason):
        close()
        if row["gaps"] and row["gaps"][-1]["end"] == lo and row["gaps"][-1]["reason"] == reason:
            row["gaps"][-1]["end"] = hi
        else:
            row["gaps"].append(dict(start=lo, end=hi, reason=reason))
    def block(offset, pa, n):
        nonlocal active, handle, digest
        charge(n, 0)
        try:
            raw = read(stream["domain"], pa, n)
            if len(raw) != n: fail("READ", "strict reader returned short data")
        except exceptions.InvalidAddressException:
            # Localize absent LiME pages without padding or skipping readable neighbors.
            if n > 4096 or pa % 4096 + n > 4096:
                at = 0
                while at < n:
                    size = min(n-at, 4096-(pa+at)%4096)
                    block(offset+at, pa+at, size); at += size
            else: gap(offset, offset+n, "unreadable_captured_RAM")
            return
        charge(0, n)
        if active is None or active["logical_offset"] + active["bytes"] != offset:
            close(); name = f"allocation-{index:04d}-extent-{len(row['extents']):04d}.bin"
            handle = (output/name).open("xb"); digest = hashlib.sha256()
            active = dict(file=name, logical_offset=offset, bytes=0); row["extents"].append(active)
        handle.write(raw); digest.update(raw); active["bytes"] += n
        row["reads"].append(dict(logical_offset=offset, physical=hex(pa), bytes=n, sha256=sha(raw)))
    try:
        cursor = 0
        for lo, hi, pa in stream["segments"]:
            if lo != cursor or hi <= lo: fail("PLAN", "unordered logical allocation runs")
            available = [(max(lo,a),min(hi,b)) for a,b in stream.get("copied_islands",[(lo,hi)]) if a < hi and b > lo]
            at = lo
            for a,b in available:
                if a > at: gap(at,a,"not_verified_copied")
                for off in range(a,b,chunk_bytes): block(off,pa+off-lo,min(chunk_bytes,b-off))
                at = b
            if at < hi: gap(at,hi,"not_verified_copied")
            cursor = hi
        if cursor < stream["reported_bytes"]: gap(cursor,stream["reported_bytes"],"undescribed_resource_tail")
    finally: close()
    row["recovered_bytes"] = sum(e["bytes"] for e in row["extents"])
    row["status"] = "complete_bytes" if not row["gaps"] else "partial_bytes"
    return row


def filter_surfaces(saved, pids):
    """Keep entire groups only when their original structural route selects a requested PID."""
    import copy
    result = copy.deepcopy(saved)
    cids = {c["id"] for c in result["candidates"] if any(r.get("selected_pid") in pids for r in c.get("target",{}).get("routes",[]))}
    groups = []
    for g in result["target_groups"]:
        refs = [c for c in g["descriptor_ids"] if c in cids]
        if refs:
            g["descriptor_ids"] = refs
            groups.append(g)
    accepted = {c for g in groups for c in g["descriptor_ids"]}
    result["target_groups"] = groups
    result["candidates"] = [c for c in result["candidates"] if c["id"] in accepted]
    result["summary"]["descriptor_candidates"] = len(result["candidates"])
    result["summary"]["mapped_target_groups"] = len(groups)
    return result


def run(inventory_path, map_path, output, *, ram, kernel_isf, manifest=None, gpu_data=None, pids=None,
        surfaces=None, nvidia_profile=None, progress=None, **options):
    limits = dict(OPTIONS); limits.update(options); positive(limits)
    if limits["chunk_bytes"] > 4 << 20: fail("BUDGET", "chunk limit is 4 MiB")
    saved, identity = load(inventory_path, limits["max_input_bytes"])
    if saved.get("schema") != SCHEMA or saved.get("processing_status") != "complete_with_recorded_scope":
        fail("INPUT", "requires a complete browser inventory")
    doc, source = load_map(map_path, limits["max_map_bytes"])
    if source != saved["source_map"]: fail("MAP", "inventory/map identity differs")
    inv = build_inventory(doc, source=source, max_items=limits["max_items"])
    acq = bound_acquisition(doc, selection(doc), manifest=manifest, gpu_data=gpu_data)
    output = Path(output)
    if output.exists(): raise FileExistsError(output)
    output.mkdir()
    fresh_host = observe(doc,ram,kernel_isf,output,max_host_bytes=min(32 << 20,limits["max_read_bytes"]))
    # Re-derive membership, not merely hashes of fields supplied by an input report.
    import json
    if json.dumps(fresh_host,sort_keys=True) != json.dumps(saved["host"],sort_keys=True):
        fail("HOST_CHANGED", "fresh captured process identity differs from inventory")
    joined = attach(inv, fresh_host, doc, acq)
    if json.dumps(joined["streams"],sort_keys=True) != json.dumps(saved["streams"],sort_keys=True) or joined["selected_gpu"] != saved["selected_gpu"]:
        fail("PLAN", "saved allocation plan differs from fresh core inventory")
    rows = selected_streams(joined["streams"], pids)
    bound = sum(s["described_bytes"] for s in rows)
    if bound > limits["max_output_bytes"] or 2*bound + fresh_host["host_bytes"] > limits["max_read_bytes"]:
        fail("BUDGET", "allocation output/read bound exceeds limits before reads")
    chosen_pids = set(pids) if pids is not None else {p["pid"] for p in saved["host"]["processes"] if p.get("engine") == "chromium"}
    reader = Ram(ram, doc); fb = None; used = [fresh_host["host_bytes"],0]
    def charge(n, written):
        used[0] += n; used[1] += written
        if used[0] > limits["max_read_bytes"] or used[1] > limits["max_output_bytes"]:
            fail("BUDGET", "allocation read/output limit")
    def read(domain, pa, n):
        return fb.read_strict(pa,n) if domain == "VID" else reader.read(pa,n)
    report = None
    try:
        fb = acq.open()
        checked = len(fresh_host["records"])
        exports = []
        for i,s in enumerate(rows):
            exports.append(export_stream(s,output,i,read,charge,limits["chunk_bytes"]))
            if progress: progress(dict(stream=s["id"],read_bytes=used[0],output_bytes=used[1]))
        surface_report = None; surface_source = None
        if surfaces:
            if used[0]>=limits["max_read_bytes"] or used[1]>=limits["max_output_bytes"]:
                fail("BUDGET", "no read/output budget remains for surface decoding")
            sd, surface_source = load(surfaces,limits["max_input_bytes"])
            sd = filter_surfaces(sd, chosen_pids)
            surface_report = decode(sd,doc,source,acq,output/"surfaces",ram=ram,nvidia_profile=nvidia_profile,progress=progress,
                max_read_bytes=max(1,limits["max_read_bytes"]-used[0]),
                max_output_bytes=max(1,limits["max_output_bytes"]-used[1]))
            save(output/"surfaces"/"surface-decode.json",surface_report)
        report = dict(schema="nvforensics-browser/extract/1",producer=dict(version=__version__),
            processing_status="complete_with_recorded_scope", source_map=source,source_inventory=identity,
            selected_gpu=joined["selected_gpu"], selected_pids=sorted(chosen_pids), budgets=limits,
            original_host_records_rechecked=checked, host=fresh_host, allocations=exports, source_surfaces=surface_source,
            surface_summary=surface_report["summary"] if surface_report else None,
            summary=dict(allocation_streams=len(exports),complete_streams=sum(x["status"]=="complete_bytes" for x in exports),
                         recovered_bytes=sum(x["recovered_bytes"] for x in exports),allocation_read_bytes=used[0],
                         allocation_output_bytes=used[1]),
            limits=saved["limits"]+["Recovered allocation bytes are not proof of live browser objects, displayed content or chronology.",
                "Desktop surface decoder verifies its own source/route/layout; texture role remains unspecified."])
        save(output/"browser-extract.json",report); seal(output)
        return report
    finally:
        if fb: fb.close()
        reader.close()
