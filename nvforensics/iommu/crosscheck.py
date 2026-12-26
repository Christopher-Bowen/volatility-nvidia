"""Three-way check of IOVA -> physical: the VT-d hardware table vs RM's own IOVA map
(MEMORY_DESCRIPTOR._pIommuMappings) vs the owning process's CPU route (page tables + page cache), and per VA space
how much of SYS is translated.

Runs and page counts are calculated from data rows; blank CSV lines are ignored.
"""
from __future__ import annotations

import collections
import csv
import io
import re

from ..lists import printable
from .iovamap import collect_claims, manifest_observations
from .pageruns import PageRuns

PAGE = 4096
PT_LABELS = ("memory_layer", "pagetable")


def _csv_rows(csv_text, source, required):
    """Validate the shape before assigning names. DictReader silently overwrites duplicate evidence."""
    rows = csv.reader(io.StringIO(csv_text.removeprefix("\ufeff"), newline=""), strict=True)
    try:
        header = next(rows, [])
        keys = {key.strip().casefold() for key in header}
        if "" in keys or len(keys) != len(header) or not set(required).issubset(header):
            raise ValueError(f"{source} CSV requires unique columns including {', '.join(required)}")
        for row in rows:
            if not row:  # Volatility writes a trailing blank line.
                continue
            where = f"{source} CSV line {rows.line_num}"
            if len(row) != len(header):
                raise ValueError(f"{where}: expected {len(header)} fields, found {len(row)}")
            yield where, {k: v.strip() for k, v in zip(header, row)}
    except csv.Error as exc:
        raise ValueError(f"{source} CSV line {rows.line_num}: {exc}") from exc


def _page(row, key, where):
    value = row[key]
    if not re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]{1,16}", value):
        raise ValueError(f"{where}: {key} must be a 64-bit hexadecimal address")
    address = int(value, 16)
    if address & (PAGE - 1):
        raise ValueError(f"{where}: {key} must be page aligned")
    return address


def vtd_rows(csv_text):
    for where, row in _csv_rows(csv_text, "VT-d", ("IOVA", "Phys", "Length")):
        io_, ph = _page(row, "IOVA", where), _page(row, "Phys", where)
        if not re.fullmatch(r"[0-9]{1,20}", row["Length"]):
            raise ValueError(f"{where}: Length must be a decimal byte count")
        n = int(row["Length"])
        if not n or n & (PAGE - 1):
            raise ValueError(f"{where}: Length must be positive and page aligned")
        if max(io_, ph) + n > 1 << 64:
            raise ValueError(f"{where}: run exceeds the 64-bit address space")
        yield row, (io_, ph, n)


def vtd_pages(csv_text: str) -> tuple[PageRuns, int]:
    """Accept a header-only map (e.g. Iova --allow-missing), never a missing header or partial run."""
    runs = [run for _, run in vtd_rows(csv_text)]
    return PageRuns(runs), len(runs)


SKIP_REASONS = ("not_memory", "no_memdesc", "memdesc_unreadable", "aspace_other", "not_sysmem", "pte_not_ok",
                "no_iova_runs", "byte_totals_differ")


def _aspace_reason(a, sysmem: int) -> str | None:
    """Why a walk row is not a SYSMEM row the three-way check can compare, from its aspace (rm/walk.py MemInfo):
    "" not a Memory object (or its NVOC cast unresolved), "NULL" no descriptor, "?" descriptor unreadable, another
    string an aperture the reader could not name, an int other than SYSMEM's. None: a SYSMEM row (before 0.7.0
    every one of these was `not_sysmem`, so a SYSMEM row the walk could not type hid there)."""
    if a == "":
        return "not_memory"
    if a == "NULL":
        return "no_memdesc"
    if a == "?":
        return "memdesc_unreadable"
    if not isinstance(a, int):
        return "aspace_other"
    return None if a == sysmem else "not_sysmem"


def placement_refusal(memory: dict) -> str | None:
    """Apply the same link checks to serialized walks, map rows and layer replay.

    A missing historical flag carries no evidence of failure. An explicit false
    flag vetoes attribution even when the row has complete, readable page runs.
    """
    if memory.get("resource_link_verified") is False:
        return "client_unverified"
    if memory.get("memdesc_root_verified") is False:
        return "parent_unverified"
    return None


def manifest_from_rm_counted(walk: dict, *, sysmem: int) -> tuple[list[dict], dict]:
    """A mapping manifest from RM walk JSON: SYSMEM objects with IOMMU runs whose byte totals match — and a
    count of the rows left out, by reason (nothing dropped without a counter). The first five
    reasons type the row (_aspace_reason); `pte_not_ok` (SYSMEM rows only) is broken down by the walk's pte state
    ("?" unreadable, "past_array" refused). sysmem: ADDR_SYSMEM of the walk's driver tag (RmTables.addr)."""
    ents = []
    skipped: dict = {k: 0 for k in SKIP_REASONS}
    skipped["pte_states"] = {}
    for c in walk["clients"]:
        for r in c["rows"]:
            m = r["mem"]
            why = _aspace_reason(m["aspace"], sysmem)
            if why is not None:
                skipped[why] += 1
                continue
            why = placement_refusal(m)
            if why is not None:
                skipped[why] = skipped.get(why, 0) + 1
                continue
            if m["pte"] != "ok":
                skipped["pte_not_ok"] += 1
                skipped["pte_states"][m["pte"]] = skipped["pte_states"].get(m["pte"], 0) + 1
                continue
            if not m["iova"]:
                skipped["no_iova_runs"] += 1
                continue
            ph = [[f"{a:#x}", b - a] for a, b in m["runs"]]
            io_ = [[f"{a:#x}", b - a] for a, b in m["iova"]]
            if sum(n for _, n in ph) != sum(n for _, n in io_):
                skipped["byte_totals_differ"] += 1
                continue
            ents.append({"aspace": "SYSMEM", "pid": str(c["pid"]), "process": c["proc"],
                         "hResource": f"{r['h_resource']:#x}", "class": r["class_name"], "runs": ph, "iova_runs": io_})
    return ents, skipped


def manifest_from_rm(walk: dict, *, sysmem: int) -> list[dict]:
    """The manifest alone (see manifest_from_rm_counted)."""
    return manifest_from_rm_counted(walk, sysmem=sysmem)[0]


def rm_pages(manifest):
    return collect_claims(manifest_observations(manifest))


def uva_rows(csv_text):
    for where, row in _csv_rows(csv_text, "UVA", ("GpuVA", "IOVA", "Phys", "Layer")):
        gpu = _page(row, "GpuVA", where)
        _page(row, "IOVA", where)
        resolved = row["Layer"] in (*PT_LABELS, "pagecache")
        if not row["Layer"] or resolved != (row["Phys"] != "-"):
            raise ValueError(f"{where}: Layer and Phys disagree")
        if resolved:
            _page(row, "Phys", where)
            if gpu >= 1 << 56:  # Outside even a 57-bit x86 user range.
                raise ValueError(f"{where}: GpuVA outside user range")
        yield row


def _cpu_pages(rows):
    return collect_claims((int(r["IOVA"], 16), int(r["Phys"], 16)) for r in rows
                          if r["Phys"] != "-")


def uva_pages(csv_text):
    rows = list(uva_rows(csv_text))
    src = collections.Counter(r["Layer"] for r in rows if r["Phys"] != "-")
    return rows, _cpu_pages(rows), src


def compare(name, d, vt, out, *, backend="vtd", hardware_complete: bool | None = None):
    """Count a disputed IOVA once, never as agreement, regardless of input order."""
    label = "VT-d"
    ag = conflicts = observations = 0
    dis = []
    for key, value in d.items():
        many = isinstance(value, set)
        disputed = isinstance(vt, PageRuns) and vt.disputed(key)
        observations += len(value) if many else 1
        conflicts += int(many or disputed)
        if key in vt or disputed:
            if not disputed and value == vt[key]:
                ag += 1
            else:
                dis.append(key)
    both = ag + len(dis)
    omitted = len(d) - both
    absent = omitted if hardware_complete is True else 0
    coverage = (f"absent from {label} {absent:,}" if hardware_complete is True else
                f"not verified against {label} {omitted:,} (hardware coverage incomplete or unknown)")
    out.append(f"{name}: {len(d):,} pages; in {label} {both:,}; agree {ag:,}; disagree {len(dis):,}; "
               f"{coverage}")
    if conflicts:
        out.append(f"   {conflicts:,} conflicting pages, {observations:,} distinct source observations")
    for k in sorted(dis)[:5]:
        targets = ", ".join(hex(p) for p in sorted(d[k])) if isinstance(d[k], set) else hex(d[k])
        hw = hex(vt[k]) if k in vt else "conflicting hardware translations"
        out.append(f"   disagree iova {k:#x}: {name} {targets} vs {label} {hw}")
    if len(dis) > 5:
        out.append(f"   +{len(dis) - 5} more")
    stats = {"pages": len(d), "in_vtd": both, "agree": ag,
             "disagree": len(dis), "absent": absent}
    if hardware_complete is not True:
        stats["unverified"] = omitted
    if conflicts:
        stats.update(conflicting_pages=conflicts, observations=observations)
    return stats


def _cpu_report(texts, vt, out, label, backend="vtd", hardware_complete: bool | None = None):
    rows = [row for text in texts for row in uva_rows(text)]
    src = collections.Counter(r["Layer"] for r in rows if r["Phys"] != "-")
    summary = compare(f"{label} CPU route {dict(src)}", _cpu_pages(rows), vt, out, backend=backend,
                      hardware_complete=hardware_complete)
    routes = {}
    for k in [pt for pt in PT_LABELS if pt in src] or [PT_LABELS[0]]:
        routes[k] = compare(f"  of which {k}", _cpu_pages(r for r in rows if r["Layer"] == k), vt, out,
                            backend=backend, hardware_complete=hardware_complete)
    routes["pagecache"] = compare("  of which pagecache", _cpu_pages(r for r in rows if r["Layer"] == "pagecache"),
                                 vt, out, backend=backend, hardware_complete=hardware_complete)
    return summary, routes


def report(vtd_csv: str, manifest: list[dict], uva_csv: str | None, vaspaces: list[dict] | None,
           *, cpu_routes: list[tuple[int, str]] | None = None, backend="vtd",
           hardware_complete: bool | None = None) -> tuple[str, dict]:
    if backend != "vtd":
        raise ValueError("unknown hardware-IOMMU backend")
    label = "VT-d"
    out: list[str] = []
    stats: dict = {}
    vt, runs = vtd_pages(vtd_csv)
    stats["vtd"] = {"pages": len(vt), "runs": runs, "complete": hardware_complete}
    out.append(f"{label} map: {len(vt):,} pages ({len(vt) * PAGE / 2**20:.1f} MiB) in {runs} runs")
    if vt.conflict_pages:
        stats["vtd"]["conflicting_pages"] = vt.conflict_pages
        out.append(f"   {vt.conflict_pages:,} conflicting hardware pages excluded")
    stats["rm"] = compare("RM IOVA map (_pIommuMappings)", rm_pages(manifest), vt, out, backend=backend,
                          hardware_complete=hardware_complete)
    if cpu_routes:
        stats["uva_by_pid"] = []
        total = collections.Counter()
        routes = collections.defaultdict(collections.Counter)
        grouped = collections.defaultdict(list)
        for pid, csv_text in cpu_routes:
            grouped[pid].append(csv_text)
        for pid, texts in grouped.items():
            summary, by_route = _cpu_report(texts, vt, out, f"pid {pid}", backend, hardware_complete)
            stats["uva_by_pid"].append({"pid": pid, **summary, "by_route": by_route})
            total.update(summary)
            if "observations" not in summary:
                total["observations"] += summary["pages"]
            for route, counts in by_route.items():
                routes[route].update(counts)
                if "observations" not in counts:
                    routes[route]["observations"] += counts["pages"]
        # Sum process-page observations, not a union that could hide a PID's disagreement.
        for counts in [total, *routes.values()]:
            if not counts["conflicting_pages"]:
                counts.pop("observations", None)
        stats["uva"] = dict(total)
        stats["uva_by_route"] = {k: dict(v) for k, v in routes.items()}
    elif uva_csv is not None:
        stats["uva"], stats["uva_by_route"] = _cpu_report([uva_csv], vt, out, "runner", backend, hardware_complete)
    if vaspaces is not None:
        out.append(f"\nper VA space after {label} merge:")
        stats["spaces"] = []
        for s in vaspaces:
            out.append(f"  PDB {s['pdb']} ({s['pdb_aperture']}) {printable(str(s['likely_owner']))}: SYS {s['sys_pages_translated']}/"
                       f"{s['sys_pages']} ({100 * s['sys_pages_translated'] / max(1, s['sys_pages']):.2f}%), VID "
                       f"{s['vid_MiB']} MiB, missing {s['missing']}, inst {len(s['inst_blocks'])}")
            stats["spaces"].append({k: s[k] for k in ("pdb", "likely_owner", "sys_pages", "sys_pages_translated",
                                                      "vid_MiB", "missing")})
    return "\n".join(out) + "\n", stats


RUNS_RE = re.compile(r"^(VT-d map: .* in )(\d+)( runs)$", re.M)
