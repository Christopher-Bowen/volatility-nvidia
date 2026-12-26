"""Find candidate instance blocks (RAMIN) and group them by page-directory base.

The sweep uses the same RAMIN decoder as the channel reader. The selected
driver's tables supply field positions, aperture values and stride. A
candidate still needs a page-table walk to establish readable mappings.

The base PDB uses USE_NEW_PT_FORMAT on VER2 only (kern_gmmu_gp100.c).
Subcontext entries have their own rules and are outside this sweep.
The scan checks ADR_LIMIT against the format's virtual address width
where applicable. It counts rejected candidates by reason in `filtered`
and aligns each region to the instance-block stride before scanning.
"""
from __future__ import annotations

import bisect
import collections
from dataclasses import dataclass

import numpy as np

from .fmt import ramin_fields
from .ramin import Ramin, RaminUnsupported
from .instance_layout import for_chip as instance_layout

CHUNK = 64 << 20


@dataclass(frozen=True)
class InstBlock:
    pa: int
    where: str               # "VID" or "SYS" (image the block was found in)
    pdb: int
    pdb_ap: str              # VID | SYS_COH | SYS_NONCOH
    big64k: bool
    limit: int | None         # absent where a qualified layout defines no limit word


def _acquired_read(img, regions, starts, offset, size):
    """Read a bounded scan chunk across adjacent extents, never across a gap.

    MemoryAccess backends may accept only reads within one copied extent.
    Retain that boundary when reading; no absent byte is padded with zero.
    """
    end, parts = offset + size, []
    i = bisect.bisect_right(starts, offset) - 1
    while offset < end:
        if i < 0 or i >= len(regions):
            return None
        lo, hi = regions[i]
        if not lo <= offset < hi:
            return None
        n = min(end, hi) - offset
        part = img.read(offset, n)
        if part is None or len(part) != n:
            return None
        parts.append(part)
        offset += n
        i += 1
    return b"".join(parts)


def find_instance_blocks(img, where: str, *, fb_size: int, version: int, tag: str, sys_limit_bits: int,
                         va_bits: int, filtered: collections.Counter | None = None, chip: str | None = None) -> list[InstBlock]:
    """va_bits: the format's VA width (its root level's top bit + 1); sys_limit_bits: a SYS PDB must lie below
    2**sys_limit_bits. Neither has a default. filtered: if given, counts pages that pass the
    target and PDB tests but fail the format flag ("USE_NEW_PT_FORMAT disagrees with the format") or the VA bound
    ("ADR_LIMIT beyond the format's VA"), plus "unreadable scan pages" when a whole chunk read fails.

    Every field, enum value and the stride come from the tag's RAMIN table through gmmu.ramin, the decode the channel
    reader uses too: the PDB as RM composes it, the TARGET among RM's three apertures, the
    address limit masked in place, one candidate per 1 << NV_RAMIN_BASE_SHIFT (RM's instance-block alignment)."""
    if version < 2:
        # VER1 lacks the USE_NEW_PT_FORMAT and BIG_PAGE_SIZE fields required by this scan.
        raise NotImplementedError("instance-block search for GMMU VER1 (Maxwell/Pascal) is not implemented")
    special = instance_layout(chip, tag)
    if special and version != special.doc["version"]:
        raise RaminUnsupported("RAMIN_UNSUPPORTED: instance profile/version mismatch")
    ri = special.ramin if special else Ramin(ramin_fields(version, tag))
    stride = ri.stride
    want_new = ri.new_fmt_true if version == 2 else ri.rf.get("USE_NEW_PT_FORMAT_FALSE")
    if not isinstance(want_new, int):
        raise RaminUnsupported("RAMIN_UNSUPPORTED: the RAMIN table has no USE_NEW_PT_FORMAT_FALSE")
    va_limit = 1 << va_bits
    valid_targets = np.array(sorted(ri.targets), dtype=np.uint64)
    filtered = filtered if filtered is not None else collections.Counter()
    hits: list[InstBlock] = []
    regions = [(a, b) for a, b in img.regions() if a < b]
    starts = [a for a, _ in regions]
    spans = []
    for a, b in regions:
        if spans and spans[-1][1] == a:
            spans[-1] = (spans[-1][0], b)
        else:
            spans.append((a, b))
    for start, end in spans:
        start = -(-start // stride) * stride                 # block-aligned sweep whatever the region's base
        for c0 in range(start, end, CHUNK):
            n = min(CHUNK, end - c0) // stride * stride
            if n == 0:
                continue
            buf = _acquired_read(img, regions, starts, c0, n)
            if buf is None:
                filtered["unreadable scan pages"] += n // stride
                continue
            d = np.frombuffer(buf, dtype=np.uint32).reshape(n // stride, stride // 4)
            d_t = ri.word(d, ri.target[0])                    # the PDB's first dword: an empty page is no block
            tgt = ri.get(d, ri.target)
            newfmt = ri.get(d, ri.new_fmt)
            pdb = ri.pdb(ri.get(d, ri.lo), ri.get(d, ri.hi))
            is_vid = tgt == np.uint64(ri.vid)
            base_ok = (d_t != 0) & np.isin(tgt, valid_targets) & (pdb > 0) & \
                ((is_vid & (pdb < np.uint64(fb_size))) | (~is_vid & (pdb < np.uint64(1 << sys_limit_bits))))
            ok = base_ok & (newfmt == np.uint64(want_new))
            n_flag = int(np.count_nonzero(base_ok & (newfmt != np.uint64(want_new))))
            if n_flag:
                filtered["USE_NEW_PT_FORMAT disagrees with the format"] += n_flag
            for i in np.flatnonzero(ok):
                row = d[i]
                if special:
                    if not special.magic_matches(row):
                        filtered["instance firmware magic mismatch"] += 1
                        continue
                    if special.ats_enabled(row):
                        filtered["ATS instance translation unsupported"] += 1
                        continue
                    limit = None
                else:
                    limit = ri.limit(row)
                    if limit >= va_limit:
                        filtered["ADR_LIMIT beyond the format's VA"] += 1
                        continue
                t = int(tgt[i])
                hits.append(InstBlock(pa=c0 + int(i) * stride, where=where, pdb=int(pdb[i]), pdb_ap=ri.targets[t],
                                      big64k=ri.get(row, ri.big) == ri.big64, limit=limit))
    return hits


def group_by_pdb(blocks: list[InstBlock]) -> dict[tuple[str, int], list[InstBlock]]:
    g: dict[tuple[str, int], list[InstBlock]] = collections.defaultdict(list)
    for b in blocks:
        g[(b.pdb_ap, b.pdb)].append(b)
    return dict(sorted(g.items(), key=lambda kv: (kv[0][0] != "VID", kv[0][1])))
