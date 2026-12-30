"""Application membership layered over the neutral RM allocation inventory."""
from pathlib import Path
from nvforensics.artifacts.inventory import load_map, build_inventory, _merge, _length
from nvforensics.artifacts.capture import selection, bound_acquisition, make_plan
from nvforensics.attribution import process_link
from nvforensics_desktop.evidence import host_streams
from .processes import observe
from .common import positive, save, seal, fail
from . import __version__

SCHEMA = "nvforensics-browser/inventory/1"
OPTIONS = dict(max_map_bytes=64 << 20, max_items=2_000_000, max_processes=4096, max_host_bytes=32 << 20)


def attach(inv, observations, doc, acq):
    processes = {p["pid"]: p for p in observations["processes"]}
    selected = selection(doc)
    fb = make_plan(inv, acq, selected)
    sy, skipped = host_streams(inv, selected)
    clients = {c["h_client"]: c for c in inv["clients"]}
    rows = []
    for stream in [dict(s, domain="VID") for s in fb["streams"]] + sy:
        holders = sorted({clients[h]["pid"] for h in stream["client_handles"] if h in clients})
        engines = sorted({processes[p].get("engine", "unknown") for p in holders if p in processes})
        default = any(processes.get(p, {}).get("engine") == "chromium" for p in holders)
        rows.append(dict(stream, holder_pids=holders, observed_engines=engines,
                         default_selected=default, membership="captured_resource_reference",
                         application_owner="unresolved", lifetime="unknown"))
    links = []
    for index, v in enumerate(inv["va_spaces"]):
        link = process_link(v)
        if link and link.get("pid") in processes:
            links.append(dict(space=index, pdb=v["pdb"], pdb_aperture=v["pdb_aperture"],
                pid=link["pid"], process_association=v.get("process_association"), view=v.get("view", False)))
    unions = {}
    for domain in ("VID", "SYS"):
        union = [(pa, pa + hi - lo) for s in rows if s["default_selected"] and s["domain"] == domain
                 for lo, hi, pa in s["segments"]]
        unions[domain] = _length(union)
    return dict(streams=rows, address_spaces=links, skipped_resources=fb["skipped_resources"] + skipped,
                selected_gpu=selected, default_physical_union_bytes=unions)


def run(map_path, output, *, ram, kernel_isf, manifest=None, gpu_data=None, **options):
    limits = dict(OPTIONS); limits.update(options); positive(limits)
    doc, source = load_map(map_path, limits["max_map_bytes"])
    inv = build_inventory(doc, source=source, max_items=limits["max_items"])
    acq = bound_acquisition(doc, selection(doc), manifest=manifest, gpu_data=gpu_data)
    output = Path(output); output.mkdir()
    observations = observe(doc, ram, kernel_isf, output,
                           max_processes=limits["max_processes"], max_host_bytes=limits["max_host_bytes"])
    joined = attach(inv, observations, doc, acq)
    report = dict(schema=SCHEMA, producer=dict(version=__version__),
        processing_status="complete_with_recorded_scope", source_map=source, acquisition=acq.to_json(),
        budgets=limits, core_inventory=inv, host=observations, **joined,
        summary=dict(processes=len(observations["processes"]),
            chromium_processes=sum(p.get("engine") == "chromium" for p in observations["processes"]),
            unqualified_chromium_candidates=sum(p.get("candidate_engine")=="chromium" and p.get("engine")!="chromium" for p in observations["processes"]),
            firefox_controls=sum(p.get("engine") == "firefox" for p in observations["processes"]),
            allocation_streams=len(joined["streams"]), default_selected_streams=sum(s["default_selected"] for s in joined["streams"]),
            default_physical_union_bytes=joined["default_physical_union_bytes"]),
        limits=["Reachable recorded RM resources only; this is not an exhaustive GPU inventory.",
                "Process executable/arguments are captured observations, not proof of exclusive pixel authorship.",
                "Shared references remain distinct from resource ownership; virtual reservations and whole-device views are not extracted.",
                "FB bytes and SYS physical RAM bytes are separate domains; SYS GPU PTE values are never assumed CPU physical addresses.",
                "Unknown executables remain candidates; no typed Chromium objects or tab/URL attribution in this report.",
                "Original acquisition timing/custody, map gaps and anomalies remain applicable."])
    save(output / "browser-inventory.json", report); seal(output)
    return report
