"""Capture-qualified executable fingerprints, independent of typed object profiles."""
import json
from pathlib import Path
from .common import sha


def identify(reader, pid, executable_identity):
    data=(Path(__file__).parent/"profiles/executables.json").read_bytes()
    matches=[x for x in json.loads(data)["identities"] if executable_identity and
             x["gnu_build_id"]==executable_identity["gnu_build_id"] and
             x["immutable_loads"]==executable_identity["immutable_loads"]]
    result=dict(registry_sha256=sha(data),status="unknown_executable_identity")
    if len(matches)!=1:return result
    profile=matches[0]
    for probe in profile["probes"]:
        data=reader.read(pid,executable_identity["load_bias"]+probe["rva"],probe["bytes"],"browser executable code fingerprint")
        if sha(data)!=probe["sha256"]:
            return dict(result,status="executable_code_mismatch",profile_id=profile["id"])
    return dict(result,status="capture_qualified_executable",profile_id=profile["id"],engine=profile["engine"],
                basis=profile["basis"],typed_object_layout="not_qualified")
