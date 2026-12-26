"""nvf-targets — what to point translate / dump / uva at, chosen from a capture's own outputs, never from a record.

    nvf-targets nvidia_vaspaces.json [--fbmap nvidia_fbmap.json.gz]

Reads the VA spaces `linux.nvidia.vaspaces --json` found in this image (and, with --fbmap, the framebuffer map
`linux.nvidia.fbmap --json` built from it) and prints one target per line, for a shell to read:

    space <pdb> <process>              structural process if available; old labels for legacy-only inputs
    uva <pid> <pdb>                    a space whose linked process is live (not "(exited)", not RM-internal), most
                                       SYS pages first; never a space that maps an FB view (RM's channel), never an
                                       unresolved one (attribution.uva_spaces)
    va <pdb> <va> ...                  per space: its first VID mapping, its first SYS mapping, and the end of its
                                       last mapping (never mapped: a probe for the refusal path)
    fb <offset> ...                    the first run of each fbmap class, and the first byte not acquired
    dump <pdb> <va>                    the first VID mapping of the space with the most VID pages

An explicit unresolved/ambiguous structural result never falls back to the legacy label. A space without SYS
mappings gets no SYS probe. An image without live processes gets no uva line. The text output escapes
control characters, line separators and backslashes to keep each target on one line.
"""
from __future__ import annotations

import argparse
import gzip
import json
import sys
from pathlib import Path

from ..attribution import live_owner, process_link, uva_spaces  # noqa: F401  (live_owner: imported from here)
from ..lists import printable

CLASS_ORDER = ("owned", "rm-structure", "rm-allocated", "outside-pma", "free", "unattributed")


def _load(path: str):
    raw = Path(path).read_bytes()
    return json.loads(gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw)


def targets(spaces: list, fbmap: dict | None = None) -> list[tuple]:
    out: list[tuple] = []
    for s in spaces:
        associated = process_link(s)
        label = (f"{associated.get('process') or '(unknown)'}/{associated['pid']}"
                 if associated else
                 "-" if "process_association" in s else s.get("likely_owner") or "-")
        if associated and s.get("process_association", {}).get("status") == "partial":
            label += " [partial inventory]"
        out.append(("space", s["pdb"], label))
    for pid, pdb in uva_spaces(spaces):           # most SYS pages first: map --uva-pid's first pid feeds its
        out.append(("uva", str(pid), pdb))           # three-way check; never a view's space, never an unresolved one
    for s in spaces:
        maps = s.get("maps") or []
        if not maps:
            continue
        vas = []
        vid = next((m for m in maps if m["ap"] == "VID"), None)
        sysm = next((m for m in maps if m["ap"] not in ("VID", "PEER")), None)
        for m in (vid, sysm):
            if m is not None:
                vas.append(m["va"])
        vas.append(hex(max(int(m["va"], 16) + m["size"] for m in maps)))
        out.append(("va", s["pdb"], *vas))
    if fbmap is not None:
        firsts = {}
        for r in fbmap["runs"]:
            firsts.setdefault(r["cls"], r["start"])
            if r["acquisition"] not in ("copied", "copied-unverified"):
                firsts.setdefault("not acquired", r["start"])
        fbs = [firsts[c] for c in (*CLASS_ORDER, "not acquired") if c in firsts]
        if fbs:
            out.append(("fb", *dict.fromkeys(fbs)))
    big = max((s for s in spaces if any(m["ap"] == "VID" for m in s.get("maps") or [])),
              key=lambda s: s.get("vid_pages", 0), default=None)
    if big is not None:
        out.append(("dump", big["pdb"], next(m["va"] for m in big["maps"] if m["ap"] == "VID")))
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("vaspaces", help="nvidia_vaspaces.json (linux.nvidia.vaspaces --json)")
    ap.add_argument("--fbmap", help="nvidia_fbmap.json.gz (linux.nvidia.fbmap --json)")
    args = ap.parse_args(argv)
    for t in targets(_load(args.vaspaces), _load(args.fbmap) if args.fbmap else None):
        line = " ".join(t).replace("\\", "\\\\")
        print(printable(line).replace("\t", r"\x09"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
