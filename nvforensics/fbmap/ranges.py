"""FB ranges known from elsewhere (a truth source independent of the RM and GMMU walks) checked against an fbmap.

The ranges file is whitespace/tab separated, one range per line: FB start and size in given 1-based columns, the
first column kept as the label. Numbers parse with Python's int(x, 0) (0x-prefixed hex or decimal), or as hex when
radix=16. Lines that do not parse are counted, never guessed at; the start tokens' formats are counted too, so a file
of unprefixed hex (which int(x, 0) reads as decimal where it has no a-f digit) shows up as 'mixed' or 'decimal'.

check() gives, per range and in total, the bytes per fbmap class, per owner and per acquisition state, and how many
ranges one owner holds entirely. verdict() turns that into pass/fail against what the truth source says to expect
(the number of ranges, one class for every byte, one owner per range, all acquired).
"""
from __future__ import annotations

import bisect
import collections
import gzip
import json
from pathlib import Path


def load_map(path) -> dict:
    raw = Path(path).read_bytes()
    return json.loads(gzip.decompress(raw) if raw[:2] == b"\x1f\x8b" else raw)


def _fmt(tok: str) -> str:
    t = tok.lower()
    if t.startswith("0x"):
        return "0x-prefixed"
    return "hex-digits" if any(c in "abcdef" for c in t) else "decimal"


def read_ranges(path, start_col: int = 2, size_col: int = 3, radix: int = 0
                ) -> tuple[list[tuple[int, int, str]], int, dict]:
    """([(start, end, label)], lines that did not parse, {start token format: count}). Blank lines are skipped, and so
    is a header: the first non-blank line, when none of its fields is a number. Every other line that does not parse
    is counted, and a verdict fails on it."""
    out, bad, fmts = [], 0, collections.Counter()
    first = True
    for line in Path(path).read_text(errors="replace").splitlines():
        f = line.split()
        if not f:
            continue
        if first:
            first = False
            if not any(_is_int(x) for x in f):
                continue
        try:
            a, n = int(f[start_col - 1], radix), int(f[size_col - 1], radix)
        except (IndexError, ValueError):
            bad += 1
            continue
        if a < 0 or n <= 0:
            bad += 1
            continue
        fmts[_fmt(f[start_col - 1])] += 1
        out.append((a, a + n, f[0]))
    return out, bad, dict(fmts)


def _is_int(tok: str) -> bool:
    for radix in (0, 16):
        try:
            int(tok, radix)
            return True
        except ValueError:
            pass
    return False


def _address(value) -> int:
    if isinstance(value, str):
        return int(value, 16)
    if type(value) is not int:
        raise ValueError("framebuffer bounds must be integers or hexadecimal strings")
    return value


def _checked_runs(doc: dict) -> list:
    limit = _address(doc["fb_size"]) if "fb_size" in doc else 1 << 64
    if not 0 <= limit <= 1 << 64:
        raise ValueError("invalid framebuffer size")
    runs, end = [], 0
    for i, r in enumerate(doc["runs"]):
        a, b = _address(r["start"]), _address(r["end"])
        if not 0 <= a < b <= limit:
            raise ValueError(f"framebuffer run {i} has invalid bounds")
        if a < end:
            raise ValueError(f"framebuffer run {i} overlaps or is out of order")
        runs.append((a, b, r))
        end = b
    return runs


def check(doc: dict, ranges) -> dict:
    runs = _checked_runs(doc)
    starts = [r[0] for r in runs]
    per, by_cls, by_owner, single, uncovered = [], collections.Counter(), collections.Counter(), 0, 0
    acq = collections.Counter()
    for a, b, label in ranges:
        if type(a) is not int or type(b) is not int or not 0 <= a < b <= 1 << 64:
            raise ValueError(f"invalid truth range {label!r}")
        cls, own, racq = collections.Counter(), collections.Counter(), collections.Counter()
        covered, multi = 0, False
        i = max(0, bisect.bisect_right(starts, a) - 1)
        while i < len(runs) and runs[i][0] < b:
            s, e, r = runs[i]
            n = min(b, e) - max(a, s)
            if n > 0:
                covered += n
                cls[r["cls"]] += n
                racq[r["acquisition"]] += n
                if r["owner"]:
                    own[r["owner"]] += n
                multi |= r.get("owners", 0) > 1
            i += 1
        if covered != b - a:
            uncovered += 1
        by_cls.update(cls)
        by_owner.update(own)
        acq.update(racq)
        if len(own) == 1 and sum(own.values()) == b - a and not multi:
            single += 1
        per.append({"label": label, "start": f"{a:#x}", "size": b - a, "classes": dict(cls), "owners": dict(own),
                    "acquisition": dict(racq)})
    return {"ranges": len(ranges), "bytes": sum(b - a for a, b, _ in ranges), "by_class": dict(by_cls),
            "by_owner": dict(by_owner.most_common()), "by_acquisition": dict(acq),
            "held_entirely_by_one_owner": single, "uncovered": uncovered, "per_range": per}


def verdict(rep: dict, *, ranges: int | None = None, cls: str | None = None, one_owner: bool = False,
            acquired: bool = False) -> dict:
    """pass/fail of a check() report against expectations; `failed` names each one that did not hold. A report with
    no ranges never passes (a truth file that did not parse is not evidence of anything), nor one with lines that did
    not parse (half a file is not the file)."""
    failed = []
    if rep["ranges"] == 0:
        failed.append("no ranges parsed")
    if rep.get("unparsed_lines"):
        failed.append(f"{rep['unparsed_lines']} lines did not parse")
    if ranges is not None and rep["ranges"] != ranges:
        failed.append(f"{rep['ranges']} ranges parsed, {ranges} expected")
    if rep["uncovered"]:
        failed.append(f"{rep['uncovered']} ranges not covered by the map")
    if cls is not None and set(rep["by_class"]) - {cls}:
        other = {k: v for k, v in rep["by_class"].items() if k != cls}
        failed.append(f"bytes outside class {cls}: {other}")
    if one_owner and rep["held_entirely_by_one_owner"] != rep["ranges"]:
        failed.append(f"{rep['ranges'] - rep['held_entirely_by_one_owner']} ranges not held entirely by one owner")
    readable = {"copied", "copied-unverified"}
    if acquired and set(rep["by_acquisition"]) - readable:
        failed.append(f"bytes not acquired: { {k: v for k, v in rep['by_acquisition'].items() if k not in readable} }")
    if rep.get("radix", 0) == 0 and len(rep.get("start_formats") or {}) > 1:
        failed.append(f"start column mixes formats {rep['start_formats']} (unprefixed hex? use radix 16)")
    return {"pass": not failed, "failed": failed,
            "expected": {"ranges": ranges, "class": cls, "one_owner": one_owner, "acquired": acquired}}
