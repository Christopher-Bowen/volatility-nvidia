"""General allocation inventory from a saved core GpuMemoryMap; no AI recognition."""
import json
from volatility3.framework import interfaces, renderers
from volatility3.framework.configuration import requirements
from nvforensics_ai.inventory import build_inventory, load_map, MAX_ITEMS, MAX_MAP_BYTES

class Inventory(interfaces.plugins.PluginInterface):
    """Inventory all reported GPU clients/resources without filtering by process name."""
    _version = (0, 4, 0)
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls):
        return [requirements.StringRequirement(name="map_file", description="core GpuMemoryMap 1.0.0 JSON or gzip"),
                requirements.IntRequirement(name="max_map_bytes", description="maximum compressed/decoded map bytes",
                                            optional=True, default=MAX_MAP_BYTES),
                requirements.IntRequirement(name="max_items", description="maximum map JSON values",
                                            optional=True, default=MAX_ITEMS)]

    def _generator(self, report):
        clients = {c["h_client"]: c for c in report["clients"]}
        for row in report["resources"]:
            c = clients.get(row["h_client"], {})
            m = row.get("memory") or {}
            yield 0, (row["h_client"], str(c.get("pid", "?")), c.get("process", "?"), row["h_resource"],
                      row["class"], m.get("aperture", ""), m.get("size", 0), row.get("residency", "not_memory"),
                      row.get("allocation_id") or "", row.get("root_identity", ""))

    def run(self):
        doc, source = load_map(self.config["map_file"], self.config["max_map_bytes"])
        report = build_inventory(doc, source=source, max_items=self.config["max_items"])
        with self.open("nvidia_ai_inventory.json") as stream:
            stream.write((json.dumps(report, indent=2, sort_keys=True, allow_nan=False) + "\n").encode())
        return renderers.TreeGrid([(name, typ) for name, typ in
                                  [("Client", str), ("PID", str), ("Process", str), ("Resource", str),
                                   ("ResourceClass", str), ("Aperture", str), ("ReferenceBytes", int), ("Residency", str),
                                   ("Allocation", str), ("IdentityBasis", str)]], self._generator(report))
