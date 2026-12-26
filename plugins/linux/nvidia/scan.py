"""linux.nvidia.scan — RM's objects found in physical memory by their NVOC type information, compared with the RM walk
(the pslist/psscan pattern).

See docs/plugins/scan.md for example invocations and input requirements.

RAM only. The classes come from the image: the nvidia module's own symbol table names every NVOC class def, read as
the walk reads class defs (nvforensics.vol.nvoc); each class def's castinfo gives every relative's RTTI; the ISF gives
each class's __nvoc_pbase_* members. The scan reads the whole physical layer for 8-byte-aligned words equal to a
class's own RTTI address (the anchor at +0 of every NVOC object), then checks each: `rtti k/n` (every relative's RTTI
at its offset), `pbase k/m` (every ancestor pointer names the object; they also give the object's kernel address).
The RM walk (`--base`, as for every RM plugin) lists the clients and resources; each found object is listed or not,
and each listed object found or not: a resource at a listed address is what a walk row lists only when its own ref
is that row's ref, points back at it with the row's handle, and its own class is the row's (a stale row is not found);
a client is matched by its address (the client list names the RmClient object itself). Copies and "va-unmapped"
objects (their address does not hold them) are counted apart, never matched.

Refused like every reader: the walk's layout (`rm_walk`) and the scan's own (`scan`: the walk's sections
client_list, resource_tree, nvoc and memdesc, and its own scan section; nvforensics.layout.READERS) are checked
before anything is read.

Each object row reports the anchor and available fields, including resource references, client handles,
activity, PID and name. Objects absent from the walk have an explanatory note. Use --all to include
anchor-only hits. An anchor-only row has no address. Its RTTI count covers only the bytes the scan read for
it. `--summary`: one row per class. `--json` also writes nvidia_scan.json (the class table's
notes and anomalies, scan stats, the per-class comparison, every object the walk does not list with its facts and, for
a Memory object, its descriptor and where its pages lie against the listed ones, every copy and "va-unmapped"
object, every listed object not found with what is at its address). Nothing here feeds the map.
"""
from __future__ import annotations

import copy
import json
import logging
from typing import List

from volatility3.framework import exceptions, interfaces, renderers
from volatility3.framework.configuration import requirements
from volatility3.framework.renderers import format_hints

from nvforensics import __version__, anomalies, lists, provenance
from nvforensics.addr import canon
from nvforensics.cli.common import REPO
from nvforensics.gpumap import memory_json
from nvforensics.rm.tables import RmTables
from nvforensics.scan import nvoc
from nvforensics.vol.objscan import ObjScan
from nvforensics.vol.reader import Reader as VolReader
from nvforensics.vol.symbols import nvidia_table

from . import adapters
from .base import check_walk, gpu_options, make_walker, require_layout, rm_requirements

vollog = logging.getLogger(__name__)

SCHEMA = "nvforensics-scan/0.2"
ROWS = [("Object", format_hints.Hex), ("Phys", format_hints.Hex), ("Class Name", str),
        ("ClassID", format_hints.Hex), ("Size", int), ("State", str), ("Where", str), ("RTTI", str), ("PBase", str),
        ("Listed", str), ("Handle", format_hints.Hex), ("Client", format_hints.Hex), ("PID", int), ("Name", str),
        ("Note", str)]
RUNS_SHOWN = 8                      # a not-listed Memory's runs written to the JSON; the rest counted
SUMMARY = [("Class Name", str), ("ClassID", format_hints.Hex), ("Scope", str), ("Found", int), ("Intact", int),
           ("Damaged", int), ("RttiOnly", int), ("Copies", int), ("VaUnmapped", int), ("AnchorOnly", int),
           ("ListedFound", int), ("NotListed", int), ("ListedNotFound", int)]


def _hx(v):
    return None if v is None else f"{v:#x}"


class Scan(interfaces.plugins.PluginInterface):
    """NVOC objects (RM clients, resources and the rest) found in physical memory, compared with the RM walk."""

    _version = (1, 0, 0)
    _required_framework_version = (2, 0, 0)

    @classmethod
    def get_requirements(cls) -> List[interfaces.configuration.RequirementInterface]:
        return rm_requirements() + [
            requirements.BooleanRequirement(name="summary", description="one row per class instead of one per object",
                                            optional=True, default=None),
            requirements.BooleanRequirement(name="all", description="also list anchor-only hits (not objects)",
                                            optional=True, default=None),
            requirements.BooleanRequirement(name="json", description="also write nvidia_scan.json", optional=True,
                                            default=None),
        ]

    @staticmethod
    def _direct_map(kernel) -> tuple:
        """(the kernel's direct-map base, None) from page_offset_base (a contract item, linux_kernel), or (None, why)
        when it cannot be had: the scan then says so (SCAN_DIRECT_MAP_UNKNOWN; the record's scan.direct_map is null).
        It is read as the address it holds (the symbol table's native pointer, then made canonical), whatever type
        the ISF gives the symbol: a symbol only in the symbol table has none."""
        if not kernel.has_symbol("page_offset_base"):
            return None, "the kernel's symbol table has no page_offset_base"
        try:
            v = int(kernel.object(object_type="pointer", offset=kernel.get_symbol("page_offset_base").address))
        except exceptions.InvalidAddressException as e:
            return None, f"page_offset_base is unreadable ({e.invalid_address:#x})"
        return (canon(v), None) if v else (None, "page_offset_base reads 0")

    def _record(self):
        cfg, ctx = self.config, self.context
        kernel = ctx.modules[cfg["kernel"]]
        walker = make_walker(ctx, self.config_path, cfg)              # the walk's own gate (rm_walk)
        options = gpu_options(ctx, cfg, need=("tag",))
        tag = options["tag"]
        require_layout(cfg, tag, "scan", ctx)                         # the scan's (READERS["scan"]), before any read
        clients = walker.walk()
        check_walk(walker, clients)
        listed = nvoc.listed_from_walk(clients, value_off=walker.o_value)   # each row with its ref's address
        r = VolReader(ctx, nvidia_table(ctx, self.config_path, tag, cfg.get("nvidia_isf")), kernel.layer_name)
        mod = adapters.nvidia_module(ctx, cfg["kernel"])
        if mod is None:
            raise ValueError("the image's module list has no nvidia module: no class defs to scan for")
        phys = adapters.physical_layer_name(ctx, kernel)
        dm, dm_why = self._direct_map(kernel)
        sc = ObjScan(r, phys, mod["symbols"], dm)
        sc.stats["direct_map"] = _hx(dm)
        if dm is None:
            sc.anomalies.append(anomalies.coded("SCAN_DIRECT_MAP_UNKNOWN", dm_why))
        table = sc.class_table()
        if not len(table):
            raise ValueError(f"no NVOC class could be read from the image (notes {dict(sc.notes)}; "
                             f"{[anomalies.text(a) for a in sc.anomalies[:5]]})")
        regions = adapters.LayerAccess(ctx, phys).regions()
        found = sc.scan(table, regions, sc.hints(listed), progress=self._progress_callback)
        sc.describe(found, listed)                                    # the facts compare checks a listed object by
        diff = nvoc.compare(found, listed)

        def why(va, part):
            o, e = diff["listed_other"].get(va), diff["listed_elsewhere"].get(va)
            if o is not None:
                said = [f"its own ref {o['ref_va']:#x}" if o.get("ref_va") is not None else "",
                        f"which points {o['ref']}" if o.get("ref") else "",
                        f"handle {o['h']:#x}" if o.get("h") is not None else ""]
                return (f"the object at its address does not say what this listing says: a {o['class']} "
                        f"(class {o['class_id']:#x}; " + ", ".join(x for x in said if x) + ")")
            if e is not None:
                return (f"not at its address; an intact object naming it is at physical {e['pa']:#x} "
                        f"({e['where']}: its address " + ("maps elsewhere)" if e["where"] == "copy" else "maps nowhere)"))
            return sc.why_missing(va, table, part=part)
        missing = [{"kind": "client", "address": _hx(va), **listed.clients[va], "why": why(va, False)}
                   for va in diff["listed_not_found"]["clients"]]
        missing += [{"kind": "resource", "address": _hx(row["address"]),
                     **{k: row[k] for k in ("h", "class_id", "client")},
                     **({"ref": _hx(row["ref"])} if row.get("ref") is not None else {}),
                     "why": why(row["address"], True)} for row in diff["listed_not_found"]["resource_rows"]]
        found_anoms = list(sc.anomalies)
        for m in missing:
            what = ", ".join(f"{k} {v:#x}" if isinstance(v, int) else f"{k} {v}" for k, v in m.items()
                             if k not in ("kind", "address", "why")) + f"; {m['why']}"
            found_anoms.append(anomalies.coded("SCAN_LISTED_NOT_FOUND", f"{m['kind']} {m['address']}: {what}"))
        for a in found_anoms:
            vollog.warning(f"object scan: {anomalies.text(a)}")
        tables = RmTables(tag)
        lm = nvoc.listed_memory(clients, fbmem=tables.addr("FBMEM"))
        mw = make_walker(ctx, self.config_path, cfg)                  # its counters stay apart from the walk's
        not_listed, kinds, elsewhere = [], {}, []
        for f in found:
            if f.is_object and f.where:
                elsewhere.append({"object": _hx(f.va), "phys": _hx(f.pa), "class": f.cls.name, "where": f.where,
                                  "rtti": f"{f.rtti_ok}/{f.rtti_n}", "pbase": f"{f.pbase_ok}/{f.pbase_n}"})
            if not f.is_object or f.where or f.listed or f.cls.scope == "other":
                continue
            x = {"object": _hx(f.va), "phys": _hx(f.pa), "class": f.cls.name, "state": f.state,
                 "where": f.where or None, "rtti": f"{f.rtti_ok}/{f.rtti_n}", "pbase": f"{f.pbase_ok}/{f.pbase_n}",
                 "kind": nvoc.not_listed_kind(f),
                 **{k: (_hx(v) if k == "client_rs" else v) for k, v in f.detail.items()}}
            m = sc.memory_of(f, mw)
            if m is not None:
                mj = memory_json(m, tables) or {}
                runs = [(int(a, 16), int(a, 16) + n) for a, n in mj.get("runs", [])]
                x["memory"] = {"memdesc": mj.get("memdesc"), "aperture": mj.get("aperture"), "size": mj.get("size"),
                               "pages": mj.get("pages"), "pte_walk": mj.get("pte_walk"),
                               "runs": lists.first(mj.get("runs", []), RUNS_SHOWN),
                               "placement": nvoc.placement(m.aspace, runs, lm, gpu=m.gpu),
                               "shares_listed_memdesc": bool(m.memdesc) and m.memdesc in lm.memdescs}
            kinds[x["kind"]] = kinds.get(x["kind"], 0) + 1
            not_listed.append(x)
        g = provenance.git_state(REPO)
        rec = {"schema": SCHEMA,
               "producer": {"tool": "linux.nvidia.scan", "version": __version__, "commit": g["commit"],
                            "dirty": g["dirty"], "diff_sha256": g["diff_sha256"]},
               "tag": tag, "classes": len(table), "table_notes": dict(sc.notes),
               "anomalies": anomalies.as_json(found_anoms), "scan": sc.stats,
               "walk": {"clients": len(listed.clients), "resources": len(listed.resources),
                        "stopped": walker.stats.stopped or None, "integrity": walker.stats.flags()},
               "total": diff["total"], "not_listed_by_kind": kinds, "per_class": diff["per_class"],
               "listed_not_found": missing, "not_listed": not_listed, "elsewhere": elsewhere}
        if options.get("scope"):
            selected = nvoc.listed_from_walk(walker.for_gpu(clients, options["scope"]), value_off=walker.o_value)
            # compare marks Found.listed and may add detail.walk_lists_here. Neither
            # may change the global rows or their classification in the CSV/JSON.
            selected_found = [copy.copy(f) for f in found]
            for f in selected_found:
                f.listed = None
                f.detail = dict(f.detail)
                f.detail.pop("walk_lists_here", None)
            selected_diff = nvoc.compare(selected_found, selected)
            miss = selected_diff["listed_not_found"]
            rec["selected_gpu"] = {
                "pci": options["scope"]["pci"], "objgpu": _hx(options["scope"]["objgpu"]),
                "partition": walker.gpu_partition,
                "walk": {"clients": len(selected.clients), "resources": len(selected.resources)},
                "client_addresses": [_hx(a) for a in sorted(selected.clients)],
                "resource_addresses": [_hx(a) for a in sorted(selected.resources)],
                "listed_not_found": [{"kind": "client", "address": _hx(a)} for a in miss["clients"]] +
                    [{**row, "kind": "resource", "address": _hx(row["address"])} for row in miss["resource_rows"]]}
        return rec, found, table

    def _generator(self):
        rec, found, table = self._record()
        if self.config.get("json"):
            with self.open("nvidia_scan.json") as f:
                f.write((json.dumps(rec, indent=1) + "\n").encode())
        if self.config.get("summary"):
            by_name = {c.name: c for c in table.classes}
            miss: dict = {}
            for m in rec["listed_not_found"]:
                k = m.get("class_id")
                name = next((c.name for c in table.classes if c.class_id == k), "?") if m["kind"] == "resource" \
                    else "RmClient"
                miss[name] = miss.get(name, 0) + 1
            for name in sorted(set(rec["per_class"]) | set(miss)):
                c, cls = rec["per_class"].get(name, {}), by_name.get(name)
                yield 0, (name, format_hints.Hex(cls.class_id if cls else 0), cls.scope if cls else "?",
                          c.get("found", 0), c.get("intact", 0), c.get("damaged", 0), c.get("rtti-only", 0),
                          c.get("copies", 0), c.get("va_unmapped", 0), c.get("anchor_only", 0),
                          c.get("listed_found", 0), c.get("not_listed", 0), miss.get(name, 0))
            return
        for f in sorted(found, key=lambda x: x.pa):
            if not f.is_object and not self.config.get("all"):
                continue
            d = f.detail
            unlisted = f.is_object and not f.listed and f.cls.scope != "other" and not f.where
            yield 0, (format_hints.Hex(f.va or 0), format_hints.Hex(f.pa), f.cls.name,
                      format_hints.Hex(f.cls.class_id), f.cls.size, f.state, f.where or "-",
                      f"{f.rtti_ok}/{f.rtti_n}", f"{f.pbase_ok}/{f.pbase_n}",
                      f.listed or ("-" if f.cls.scope == "other" or f.where else "no"),
                      format_hints.Hex(d.get("h") or 0), format_hints.Hex(d.get("client_rs") or 0),
                      int(d.get("pid") or 0), str(d.get("name") or ""), nvoc.not_listed_kind(f) if unlisted else "")

    def run(self):
        return renderers.TreeGrid(SUMMARY if self.config.get("summary") else ROWS, self._generator())
