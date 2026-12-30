"""Fail-closed captured-build qualification for Chromium runtime recognizers.

Unqualified identities retain useful process/allocation observations. A build
fingerprint is not an object-layout profile, and a reference source revision is
not a captured ABI. No offset fallback or scan is performed here.
"""
from pathlib import Path
from .inventory import run as inventory_run
from .common import save, seal
from . import __version__


def qualify(process):
    if process.get("engine") != "chromium":
        return dict(pid=process["pid"],status="not_qualified_chromium",objects=[],joins=[])
    return dict(pid=process["pid"],status="unsupported_build_profile",
        executable=process.get("executable"),executable_identity=process.get("executable_identity"),
        backend_modules=process.get("modules",[]),objects=[],joins=[],
        reason="No independently accepted captured-root/backend allocation profile for this build.",
        renderer_attribution="unresolved",tab_attribution="unresolved")


def run(map_path, output, **options):
    output=Path(output);output.mkdir()
    inventory=inventory_run(map_path,output/"inventory",**options)
    outcomes=[qualify(p) for p in inventory["host"]["processes"]]
    report=dict(schema="nvforensics-browser/objects/1",producer=dict(version=__version__),
        processing_status="complete_with_unsupported_profiles",source_map=inventory["source_map"],
        selected_gpu=inventory["selected_gpu"],processes=outcomes,
        summary=dict(chromium_processes=inventory["summary"]["chromium_processes"],accepted_profiles=0,
                     rooted_objects=0,verified_allocation_joins=0,verified_video_frames=0),
        limits=["No production typed object profile is qualified yet; this is fingerprint/qualification reporting, not completed Chromium recognition.",
                "Use the nested inventory for generic allocation recovery. Unknown builds never fall back to guessed offsets."])
    save(output/"browser-objects.json",report);seal(output);return report
