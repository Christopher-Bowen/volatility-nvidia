"""nvf-vaspaces-diff — compare two VA-space reports (linux.nvidia.map's nvidia_vaspaces.json vs a legacy report, or two runs).

    nvf-vaspaces-diff new.json reference.json

Matches spaces by aperture and PDB, then compares every key the reference has: instance blocks, levels, missing, page
counts, MiB totals, translated SYS pages, kinds, owners, process associations, VA range, and all mapping rows
(va, size, ap, pa, kind, phys). The comptag field is compared on its low 18 bits, which is all the old walker
read. Keys only in the new report (ptes, peer_pages, anomalies, format) are listed, never counted as differences.
Exit 0 = identical on every compared key.
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter

from ..schema import _json_equal

SCALARS = ("pdb_aperture", "big64k", "likely_owner", "adr_limit", "vid_pages", "vid_MiB", "sys_pages", "sys_MiB",
           "sys_pages_translated", "va_lo", "va_hi")
DICTS = ("levels", "missing", "kinds", "vid_owners_MiB")
NEW_ONLY = ("ptes", "peer_pages", "anomalies", "format", "missing_tables")


def _map_key(m: dict) -> tuple:
    return (int(m["va"], 16), int(m["size"]), m["ap"], int(m["pa"], 16), int(m["kind"], 16),
            int(m["phys"], 16) if m.get("phys") else None,
            m.get("vol"), m.get("ro"), int(m.get("comptag") or 0) & 0x3FFFF)


def _map_counts(rows: list[dict]) -> tuple[Counter, Counter]:
    """Keep duplicate rows and associate each translation with its mapping and flags."""
    counts, pages = Counter(), Counter()
    for m in rows:
        key = _map_key(m)
        counts[key] += 1
        if "phys_pages" in m:
            pages[key, tuple(m["phys_pages"]) if m["phys_pages"] is not None else None] += 1
    return counts, pages


def _examples(rows: list[dict], surplus: Counter, limit: int):
    limit = min(limit, surplus.total())
    for m in rows:
        if limit <= 0:
            break
        key = _map_key(m)
        if surplus[key]:
            yield m
            surplus[key] -= 1
            limit -= 1


def _spaces(spaces: list[dict], other: list[dict]) -> dict:
    result = {}
    for space in spaces:
        pdb = int(space["pdb"], 16)
        aperture = space.get("pdb_aperture", "unknown")
        if "pdb_aperture" not in space:
            candidates = [s for s in other if int(s["pdb"], 16) == pdb]
            if len(candidates) > 1:
                raise ValueError(f"ambiguous legacy PDB {pdb:#x}: report omits its aperture")
            if candidates:
                aperture = candidates[0].get("pdb_aperture", "unknown")
        key = (aperture, pdb)
        if key in result:
            raise ValueError(f"duplicate VA-space identity {key[0]} PDB {key[1]:#x}")
        result[key] = space
    return result


def diff(new: list[dict], ref: list[dict], limit: int = 10) -> tuple[int, list[str]]:
    out: list[str] = []
    nd = _spaces(new, ref)
    rd = _spaces(ref, new)
    ndiff = 0
    for pdb in sorted(set(rd) - set(nd)):
        out.append(f"PDB {pdb[1]:#x} [{pdb[0]}]: only in reference ({rd[pdb].get('likely_owner')})")
        ndiff += 1
    for pdb in sorted(set(nd) - set(rd)):
        out.append(f"PDB {pdb[1]:#x} [{pdb[0]}]: only in new ({nd[pdb].get('likely_owner')})")
        ndiff += 1
    for pdb in sorted(set(nd) & set(rd)):
        n, r = nd[pdb], rd[pdb]
        lines = []
        for k in SCALARS:
            if k in r and n.get(k) != r.get(k):
                lines.append(f"  {k}: new {n.get(k)!r} ref {r.get(k)!r}")
        if "inst_blocks" in r and sorted(n.get("inst_blocks", [])) != sorted(r["inst_blocks"]):
            lines.append(f"  inst_blocks: new {n.get('inst_blocks')} ref {r['inst_blocks']}")
        for k in DICTS:
            if k in r and (n.get(k) or {}) != (r.get(k) or {}):
                lines.append(f"  {k}: new {n.get(k)} ref {r.get(k)}")
        if "process_association" in r and ("process_association" not in n or
                                           not _json_equal(n["process_association"], r["process_association"])):
            lines.append("  process_association differs")
        if "maps" in r:
            new_rows, ref_rows = n.get("maps", []), r["maps"]
            new_counts, new_pages = _map_counts(new_rows)
            ref_counts, ref_pages = _map_counts(ref_rows)
            only_n, only_r = new_counts - ref_counts, ref_counts - new_counts
            if only_n or only_r:
                lines.append(f"  maps (including vol/ro/comptag): {only_n.total()} only in new, "
                             f"{only_r.total()} only in ref (of {len(new_rows)} / {len(ref_rows)})")
                lines.extend(f"    + {m}" for m in _examples(new_rows, only_n, limit))
                lines.extend(f"    - {m}" for m in _examples(ref_rows, only_r, limit))
            # A legacy reference may omit per-page translations. Every explicit
            # translation must still match a distinct row, irrespective of order.
            pages_diff = (ref_pages - new_pages).total()
            if pages_diff:
                lines.append(f"  maps: {pages_diff} reference rows lack a match including phys_pages")
        extra = {k: n[k] for k in NEW_ONLY if k in n and n[k]}
        head = f"PDB {pdb[1]:#x} [{pdb[0]}] ({r.get('likely_owner')}): " + ("IDENTICAL" if not lines else f"{len(lines)} difference(s)")
        out.append(head)
        out.extend(lines)
        if extra:
            out.append(f"  new-only keys: {extra}")
        ndiff += len(lines)
    out.append(f"spaces: new {len(nd)} ref {len(rd)} common {len(set(nd) & set(rd))}; differences {ndiff}")
    return ndiff, out


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("new")
    ap.add_argument("ref")
    ap.add_argument("--limit", type=int, default=10)
    args = ap.parse_args(argv)
    try:
        n, lines = diff(json.load(open(args.new)), json.load(open(args.ref)), args.limit)
    except ValueError as exc:
        ap.error(str(exc))
    print("\n".join(lines))
    return 0 if n == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
