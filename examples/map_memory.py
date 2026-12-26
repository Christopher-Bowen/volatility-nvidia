"""Read documented 1.x map fields with only Python's standard library.

Lists Memory references, not deduplicated allocations or an exhaustive inventory.
OBJGPU identities are local to the RAM image; unresolved residency stays unknown.
Usage: python examples/map_memory.py nvidia_map.json.gz
"""
import argparse
import gzip
import json


def memory_rows(doc):
    if doc["schema"] != "nvforensics/gpu-memory-map" or doc["version"].split(".")[0] != "1":
        raise ValueError("this example requires a GpuMemoryMap 1.x document")
    selected = doc["capture"]["gpu"]
    for resource in doc["resources"]:
        memory = resource.get("memory")
        if memory is None:
            continue
        gpu = memory.get("gpu", {})
        resident = gpu.get("objgpu")
        yield {
            "capture": doc["capture"]["id"],
            "selected_pci": selected.get("pci"),
            "resident_objgpu": resident,
            "reference_objgpu": gpu.get("reference_objgpu"),
            "selected_residency": (resident == selected["objgpu"]
                                   if resident is not None and selected.get("objgpu") else None),
            "client": resource["h_client"],
            "resource": resource["h_resource"],
            "class": resource["class"],
            "aperture": memory["aperture"],
            "reported_size": memory["size"],
            "pte_walk": memory["pte_walk"],
        }


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("map")
    args = parser.parse_args(argv)
    opener = gzip.open if args.map.endswith(".gz") else open
    with opener(args.map, "rt") as stream:
        doc = json.load(stream)
    for row in memory_rows(doc):
        print(json.dumps(row, sort_keys=True))


if __name__ == "__main__":
    main()
