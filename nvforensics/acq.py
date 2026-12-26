"""Track the availability of each framebuffer range in a saved VRAM image.

An unavailable range can be absent, a sparse-file hole or explicitly
zero-filled. For example, a sparse image produced by gpu-tlb can contain
holes even when its file size matches the expected bound. A read returning
zeros alone cannot distinguish these cases. If the filesystem cannot
report holes or file checks were disabled, the range is copied-unverified.

    acq = Acquisition.from_files([("vram.raw", 0)])
    fb = acq.open()
    extent = acq.status_at(0)

Supply flat files and their framebuffer offsets, a VRAM manifest with
file ranges and an upper bound, or a directory of res_<pa>_<len>.bin
files. Use with_status to record ranges known to have been zero-filled.
All image files are opened read-only.
"""
from __future__ import annotations

import bisect
import errno
import hashlib
import json
import os
import re
from dataclasses import dataclass, field
from pathlib import Path

from .anomalies import as_json as anomalies_json, coded, from_json as anomalies_from_json
from .mem import Sparse, _mmap_file
from .pci import normalize_pci

COPIED, HOLE, ZERO_FILLED, ABSENT = "copied", "hole", "zero-filled", "absent"
COPIED_UNVERIFIED = "copied-unverified"
STATUSES = (COPIED, COPIED_UNVERIFIED, HOLE, ZERO_FILLED, ABSENT)
READABLE = (COPIED, COPIED_UNVERIFIED)          # statuses a read is served from


def evidence_json(raw: str | bytes):
    """Parse evidence metadata without silently letting the last duplicate key win."""
    def unique(pairs):
        fields = dict(pairs)
        if len(fields) != len(pairs):
            raise ValueError("duplicate JSON key in evidence metadata")
        return fields

    return json.loads(raw, object_pairs_hook=unique)


def _address(text):
    if not isinstance(text, str) or not re.fullmatch(r"(?:0[xX])?[0-9a-fA-F]+", text):
        raise ValueError("expected an unsigned hexadecimal address")
    return int(text, 16)


def _interval(pair, limit):
    if not isinstance(pair, list) or len(pair) != 2:
        raise ValueError("expected a framebuffer range of two addresses")
    start, end = map(_address, pair)
    if not start < end <= limit:
        raise ValueError("invalid framebuffer range or end beyond bound")
    return start, end


def manifest_ranges(metadata, directory, fb_size=None):
    """Validate all declared ranges before stat or hole scans. Custody lists may omit the bound."""
    if not isinstance(metadata, dict) or not isinstance(metadata.get("files"), dict) or not metadata["files"]:
        raise ValueError("expected a nonempty files object")
    limit = (1 << 64) if fb_size is None else fb_size
    bound = _address(metadata["bound"]) if "bound" in metadata else limit
    if not 0 < bound <= limit:
        raise ValueError("invalid bound or bound beyond the framebuffer")
    gates = metadata.get("gates", {})
    if not isinstance(gates, dict):
        raise ValueError("gates must be an object")
    files = []
    seen = set()
    for name, pair in metadata["files"].items():
        path = str(directory / name)
        if not name or "\x00" in name or path in seen:
            raise ValueError("invalid or repeated image path")
        seen.add(path)
        gate = gates.get(name, {})
        if not isinstance(gate, dict) or ("no_holes" in gate and type(gate["no_holes"]) is not bool):
            raise ValueError("invalid hole check for a manifest file")
        files.append((path, *_interval(pair, bound)))
    ordered = sorted(files, key=lambda item: item[1])
    if any(right[1] < left[2] for left, right in zip(ordered, ordered[1:])):
        raise ValueError("manifest ranges overlap")
    return ordered


def validate_bases(specs, fb_size=None, expected=None):
    """Check every raw segment start before inspecting the first file."""
    limit = (1 << 64) if fb_size is None else fb_size
    ranges = []
    for path, base in specs:
        if type(base) is not int or not 0 <= base < limit:
            raise ValueError(f"{path}: invalid framebuffer base")
        end = base + 1  # Even before stat, a start must not be inside another declared range.
        if expected is not None and str(path) in expected:
            pair = expected[str(path)]
            if (not isinstance(pair, (tuple, list)) or len(pair) != 2 or
                    any(type(n) is not int for n in pair) or pair[0] != base or not base < pair[1] <= limit):
                raise ValueError(f"{path}: invalid expected framebuffer range")
            end = pair[1]
        ranges.append((base, end))
    ranges.sort()
    if any(b[0] < a[1] for a, b in zip(ranges, ranges[1:])):
        raise ValueError("overlapping framebuffer bases or ranges")


def manifest_pci(metadata: dict, expected_pci: str | None = None) -> str | None:
    """Compare a capture's optional full PCI label with the independently selected GPU."""
    gpu = metadata.get("gpu")
    if gpu is None:
        return None
    if not isinstance(gpu, dict):
        raise ValueError("GPU_DATA_INVALID: manifest gpu must be an object")
    if "pci" not in gpu:
        return None
    try:
        stated = normalize_pci(gpu["pci"])
        expected = normalize_pci(expected_pci) if expected_pci is not None else None
    except (TypeError, ValueError) as error:
        raise ValueError("GPU_DATA_INVALID: invalid manifest or selected PCI address") from error
    if expected is not None and stated != expected:
        raise ValueError(f"GPU_DATA_MISMATCH: capture manifest PCI {stated} differs from selected GPU {expected}")
    return stated


class Unacquired(LookupError):
    """A read touched framebuffer bytes the acquisition does not hold."""

    def __init__(self, offset: int, length: int, extents: list["Extent"]):
        self.offset, self.length, self.extents = offset, length, extents
        bad = [e for e in extents if e.status not in READABLE]
        what = ", ".join(f"{e.status} [{e.fb_start:#x}, {e.fb_end:#x})" + (f" ({e.reason})" if e.reason else "")
                         for e in bad) or "outside the framebuffer"
        super().__init__(f"FB read [{offset:#x}, {offset + length:#x}) not acquired: {what}")


@dataclass(frozen=True)
class Extent:
    fb_start: int
    fb_end: int
    status: str
    file: str | None = None          # source file (copied/hole/zero-filled)
    file_offset: int | None = None   # file offset of fb_start
    reason: str = ""

    def __post_init__(self):
        if self.status not in STATUSES:
            raise ValueError(f"unknown status {self.status!r}")
        if self.fb_end <= self.fb_start:
            raise ValueError(f"empty extent [{self.fb_start:#x}, {self.fb_end:#x})")

    @property
    def length(self) -> int:
        return self.fb_end - self.fb_start

    def cut(self, lo: int, hi: int) -> "Extent":
        """The part of this extent inside [lo, hi)."""
        lo, hi = max(lo, self.fb_start), min(hi, self.fb_end)
        fo = None if self.file_offset is None else self.file_offset + (lo - self.fb_start)
        return Extent(lo, hi, self.status, self.file, fo, self.reason)


@dataclass
class Acquisition:
    extents: list[Extent]                         # sorted, non-overlapping; cover [0, fb_size) when fb_size is known
    fb_size: int | None = None
    source: dict = field(default_factory=dict)    # format, manifest path + sha256, bound, gates, scan results
    anomalies: list[str] = field(default_factory=list)

    def __post_init__(self):
        self.extents = _normalise(self.extents, self.fb_size)
        self._starts = [e.fb_start for e in self.extents]

    # ------------------------------------------------------------------ queries
    def status_at(self, addr: int, hi: int | None = None) -> Extent:
        """The extent holding addr. Past every extent: one absent extent to fb_size (or to `hi`, or one byte)."""
        i = bisect.bisect_right(self._starts, addr) - 1
        if i >= 0 and self.extents[i].fb_start <= addr < self.extents[i].fb_end:
            return self.extents[i]
        nxt = self.extents[i + 1].fb_start if i + 1 < len(self.extents) else None
        end = self.fb_size if self.fb_size is not None and addr < self.fb_size else (hi if hi else addr + 1)
        if nxt is not None:
            end = min(end, nxt)
        return Extent(addr, max(end, addr + 1), ABSENT, reason="outside every acquired file")

    def covering(self, lo: int, hi: int, cut: bool = True) -> list[Extent]:
        """The extents that cover [lo, hi) (cut to it unless cut=False), gaps reported as absent."""
        out, a = [], lo
        while a < hi:
            e = self.status_at(a, hi)
            c = e.cut(a, hi)
            out.append(c if cut else e)
            a = c.fb_end
        return out

    def copied(self) -> list[tuple[int, int]]:
        """The readable ranges: copied and copied-unverified."""
        return _merge([(e.fb_start, e.fb_end) for e in self.extents if e.status in READABLE])

    def unverified(self) -> list[tuple[int, int]]:
        return _merge([(e.fb_start, e.fb_end) for e in self.extents if e.status == COPIED_UNVERIFIED])

    def summary(self) -> dict:
        """What a map carries about the acquisition: bytes per status, the copied-unverified ranges, the anomalies."""
        return {"totals": self.totals(), "unverified": [[f"{a:#x}", f"{b:#x}"] for a, b in self.unverified()],
                "anomalies": anomalies_json(self.anomalies)}

    def totals(self) -> dict[str, int]:
        t = {s: 0 for s in STATUSES}
        for e in self.extents:
            t[e.status] += e.length
        return t

    def open(self) -> "FBImage":
        return FBImage(self)

    # ------------------------------------------------------------------ edits
    def with_status(self, ranges, status: str, reason: str = "") -> "Acquisition":
        """Override [lo, hi) ranges with `status` (file positions kept where the bytes still come from a file)."""
        ext = list(self.extents)
        for lo, hi in ranges:
            new = []
            for e in ext:
                if e.fb_end <= lo or e.fb_start >= hi:
                    new.append(e)
                    continue
                if e.fb_start < lo:
                    new.append(e.cut(e.fb_start, lo))
                mid = e.cut(lo, hi)
                new.append(Extent(mid.fb_start, mid.fb_end, status, mid.file, mid.file_offset, reason))
                if e.fb_end > hi:
                    new.append(e.cut(hi, e.fb_end))
            ext = new
        return Acquisition(ext, self.fb_size, dict(self.source), list(self.anomalies))

    # ------------------------------------------------------------------ JSON
    def to_json(self) -> dict:
        return {"fb_size": None if self.fb_size is None else f"{self.fb_size:#x}",
                "extents": [{"fb": [f"{e.fb_start:#x}", f"{e.fb_end:#x}"], "status": e.status,
                             **({"file": e.file} if e.file else {}),
                             **({"file_offset": f"{e.file_offset:#x}"} if e.file_offset is not None else {}),
                             **({"reason": e.reason} if e.reason else {})} for e in self.extents],
                "totals": self.totals(), "source": self.source, "anomalies": anomalies_json(self.anomalies)}

    @classmethod
    def from_json(cls, d: dict) -> "Acquisition":
        ext = [Extent(int(x["fb"][0], 16), int(x["fb"][1], 16), x["status"], x.get("file"),
                      int(x["file_offset"], 16) if "file_offset" in x else None, x.get("reason", ""))
               for x in d["extents"]]
        fb = d.get("fb_size")
        return cls(ext, int(fb, 16) if fb else None, d.get("source", {}), anomalies_from_json(d.get("anomalies")))

    # ------------------------------------------------------------------ sources
    @classmethod
    def from_files(cls, specs, fb_size: int | None = None, scan_holes: bool = True,
                   check_files: bool = True, source: dict | None = None,
                   expected: dict[str, tuple[int, int]] | None = None,
                   expected_names: dict[str, str] | None = None) -> "Acquisition":
        """specs: [(path, fb_base)]; expected: {path: (fb_start, fb_end)} as a manifest states it; expected_names:
        {path: name as the manifest calls it} (the scans and gates are keyed by that name)."""
        ext: list[Extent] = []
        anomalies: list[str] = []
        scans = {}
        specs = list(specs)
        validate_bases(specs, fb_size, expected)
        for path, base in specs:
            path = str(path)
            want = (expected or {}).get(path)
            if not check_files:
                if want is None:
                    raise ValueError(f"{path}: check_files=False needs the expected FB range")
                ext.append(Extent(want[0], want[1], COPIED_UNVERIFIED, path, 0, "file not opened"))
                anomalies.append(coded("ACQ_FILE_NOT_OPENED", f"{os.path.basename(path)}: not opened; copied range "
                                       "taken from the manifest, size and holes unverified"))
                continue
            if not os.path.exists(path):                 # A missing file leaves its declared range absent.
                #                                       (check_files=False above checks nothing, by design)
                if want is None:
                    raise ValueError(f"{path}: the VRAM image file is not there (no manifest range: nothing can be "
                                     "marked absent)")
                ext.append(Extent(want[0], want[1], ABSENT, reason=f"{os.path.basename(path)} is not there"))
                anomalies.append(coded("ACQ_FILE_MISSING", f"{os.path.basename(path)}: listed for "
                                       f"[{want[0]:#x}, {want[1]:#x}) but not there; that range is absent"))
                scans[(expected_names or {}).get(path, os.path.basename(path))] = {
                    "size": None, "holes_scanned": False, "holes": None, "missing": True}
                continue
            size = file_size = os.path.getsize(path)
            if want is not None:
                if size != want[1] - want[0]:
                    anomalies.append(coded("ACQ_FILE_SIZE_MISMATCH", f"{os.path.basename(path)}: size {size:#x}, "
                                           f"manifest range {want[1] - want[0]:#x}"))
                    if size < want[1] - want[0]:
                        ext.append(Extent(base + size, want[1], ABSENT, reason=f"{os.path.basename(path)} shorter "
                                                                               "than its manifest range"))
                    size = min(size, want[1] - want[0])      # bytes past the stated range are not FB bytes
            data = file_data_ranges(path) if scan_holes else None
            if data is not None:
                data = [(a, min(b, size)) for a, b in data if a < size]
            elif scan_holes:
                anomalies.append(coded("ACQ_HOLES_NOT_SCANNED", f"{os.path.basename(path)}: holes not scanned (the "
                                       "filesystem does not report them); copied-unverified: a zero page there "
                                       "reads zero, it is not known to be zero"))
            scans[os.path.basename(path)] = {"size": file_size, "holes_scanned": data is not None,
                                             "holes": None if data is None else _holes(data, size)}
            if (expected or {}).get(path) is not None:
                scans[(expected_names or {}).get(path, os.path.basename(path))] = scans.pop(os.path.basename(path))
            ext.extend(_file_extents(path, base, size, data))
        return cls(ext, fb_size, dict(source or {}, scans=scans), anomalies)

    @classmethod
    def from_manifest(cls, manifest: str | Path, directory: str | Path | None = None, fb_size: int | None = None,
                         scan_holes: bool = True, check_files: bool = True, *,
                         expected_sha256: str | None = None, expected_pci: str | None = None) -> "Acquisition":
        """Load a VRAM manifest and resolve image filenames relative to its directory by default."""
        manifest = Path(manifest)
        raw = manifest.read_bytes()
        m = evidence_json(raw)
        if not isinstance(m, dict) or "files" not in m or "bound" not in m:
            raise ValueError(f"{manifest}: VRAM manifest requires both files and bound")
        if not m["files"]:
            raise ValueError(f"{manifest}: the manifest lists no files")
        d = Path(directory) if directory is not None else manifest.parent
        try:
            files = manifest_ranges(m, d, fb_size)
            bound = _address(m["bound"])
        except (AttributeError, IndexError, KeyError, TypeError, ValueError) as e:
            raise ValueError(f"{manifest}: malformed VRAM manifest ({type(e).__name__}: {e}); 'files' must "
                             "map each name to [fb_start, fb_end] in hex and 'bound' be hex") from e
        src = {"format": "vram_manifest", "manifest": str(manifest), "manifest_sha256": hashlib.sha256(raw).hexdigest(),
               "state": m.get("state"), "bound": m["bound"], "split": m.get("split"), "gates": m.get("gates"),
               "PASS": m.get("PASS"), "note": m.get("note")}
        # Check the same bytes we parsed before opening or scanning any referenced image.
        if expected_sha256 is not None and src["manifest_sha256"] != expected_sha256:
            raise ValueError("VRAM manifest SHA-256 differs from the map")
        # A digest binds the file, not the device. Check the label on these same bytes,
        # including when a registry already inspected an earlier copy for custody.
        stated = manifest_pci(m, expected_pci)
        src.update(manifest_pci=stated, manifest_pci_verified=stated is not None and expected_pci is not None)
        acq = cls.from_files([(p, a) for p, a, _ in files], fb_size, scan_holes, check_files, src,
                             expected={p: (a, b) for p, a, b in files},
                             expected_names={str(d / name): name for name in m["files"]})
        if files[-1][2] != bound:
            acq.anomalies.append(coded("ACQ_BOUND_MISMATCH", f"last file ends at {files[-1][2]:#x}, bound {bound:#x}"))
        for (p1, _a1, b1), (p2, a2, _b2) in zip(files, files[1:]):
            if a2 != b1:
                acq.anomalies.append(coded("ACQ_FILES_DISCONTIGUOUS", f"{os.path.basename(p1)} ends {b1:#x}, "
                                           f"{os.path.basename(p2)} starts {a2:#x}"))
        for name, gate in (m.get("gates") or {}).items():
            scan = acq.source["scans"].get(name)
            if isinstance(gate, dict) and scan and scan["holes_scanned"] and gate.get("no_holes") is not None:
                if bool(gate["no_holes"]) != (not scan["holes"]):
                    acq.anomalies.append(coded("ACQ_GATE_HOLES_DISAGREE", f"{name}: manifest no_holes="
                                               f"{gate['no_holes']}, scan found {scan['holes']}"))
        if fb_size is not None and bound < fb_size:
            acq = acq.with_status([(bound, fb_size)], ABSENT, "above the acquisition bound")
        return acq

    @classmethod
    def from_region_dir(cls, directory: str | Path, fb_size: int | None = None, scan_holes: bool = True,
                        pattern: str = r"res_([0-9a-fA-F]+)_([0-9a-fA-F]+)\.bin$") -> "Acquisition":
        specs, expected = [], {}
        for f in sorted(Path(directory).iterdir()):
            mm = re.match(pattern, f.name)
            if mm:
                a, n = int(mm.group(1), 16), int(mm.group(2), 16)
                specs.append((str(f), a))
                expected[str(f)] = (a, a + n)
        if not specs:
            raise FileNotFoundError(f"no region files in {directory}")
        return cls.from_files(specs, fb_size, scan_holes, source={"format": "region_dir", "directory": str(directory)},
                              expected=expected)


class FBImage(Sparse):
    """The framebuffer as MemoryAccess: copied bytes only. read() -> None if any byte is not copied (the library's
    convention, so walkers count it as missing); read_strict() raises Unacquired naming what is there instead.
    Unlike Sparse, a read may span adjacent copied extents (e.g. across the part-A / tail split)."""

    def __init__(self, acq: Acquisition):
        super().__init__()
        self.acq = acq
        maps: dict[str, object] = {}
        for e in acq.extents:
            if e.status not in READABLE:
                continue
            if e.file not in maps:
                maps[e.file] = _mmap_file(e.file)
                self._mmaps.append(maps[e.file])
            if e.file_offset + e.length > len(maps[e.file]):        # the file is shorter than the acquisition says
                raise Unacquired(e.fb_start, e.length, [Extent(
                    e.fb_start, e.fb_end, ABSENT, e.file, e.file_offset,
                    f"{os.path.basename(e.file)} holds {len(maps[e.file]):#x} bytes, the acquisition expects "
                    f"[{e.file_offset:#x}, {e.file_offset + e.length:#x})")])
            self.add(e.fb_start, maps[e.file], e.file_offset, e.length)

    def read(self, offset: int, n: int) -> bytes | None:
        if n <= 0:
            return super().read(offset, n)
        out, a, end = [], offset, offset + n
        while a < end:
            r = self._find(a)
            if r is None:
                return None
            k = min(end, r.end) - a
            s = r.buf_off + (a - r.start)
            out.append(bytes(r.buf[s:s + k]))
            a += k
        return b"".join(out)

    def read_strict(self, offset: int, n: int) -> bytes:
        b = self.read(offset, n)
        if b is None:
            raise Unacquired(offset, n, self.acq.covering(offset, offset + n, cut=False))
        return b

    def status_at(self, addr: int) -> Extent:
        return self.acq.status_at(addr)


# ---------------------------------------------------------------------- helpers
def file_data_ranges(path: str) -> list[tuple[int, int]] | None:
    """[(start, end)] of the file's data (non-hole) ranges, or None if the filesystem cannot say.

    A filesystem without SEEK_HOLE support answers through the kernel's generic fallback (SEEK_DATA returns the
    offset, SEEK_HOLE the end of file: lseek(2)), which looks exactly like a file with no holes. So a scan that
    finds no holes is only believed when the file's allocated blocks (st_blocks) account for its size; a file that
    is sparse by its block count but "has no holes" by lseek came from such a filesystem, and the answer is None."""
    if not hasattr(os, "SEEK_DATA"):
        return None
    st = os.stat(path)
    size = st.st_size
    out = []
    with open(path, "rb") as f:
        fd, pos = f.fileno(), 0
        while pos < size:
            try:
                d = os.lseek(fd, pos, os.SEEK_DATA)
            except OSError as e:
                if e.errno == errno.ENXIO:
                    break
                if e.errno in (errno.EINVAL, errno.EOPNOTSUPP):
                    return None
                raise
            h = os.lseek(fd, d, os.SEEK_HOLE)
            out.append((d, min(h, size)))
            pos = h
    if out == [(0, size)] and size and getattr(st, "st_blocks", None) is not None:
        allocated = st.st_blocks * 512
        if allocated + (1 << 20) < size:               # a megabyte of slack for metadata / compression
            return None
    return out


def _holes(data: list[tuple[int, int]], size: int) -> list[list[str]]:
    holes, pos = [], 0
    for a, b in data:
        if a > pos:
            holes.append([f"{pos:#x}", f"{a:#x}"])
        pos = b
    if pos < size:
        holes.append([f"{pos:#x}", f"{size:#x}"])
    return holes


def _file_extents(path: str, base: int, size: int, data: list[tuple[int, int]] | None) -> list[Extent]:
    if size == 0:
        return []
    if data is None:
        return [Extent(base, base + size, COPIED_UNVERIFIED, path, 0, "holes not scanned")]
    out, pos = [], 0
    for a, b in data:
        if a > pos:
            out.append(Extent(base + pos, base + a, HOLE, path, pos, "sparse-file hole: never written"))
        out.append(Extent(base + a, base + b, COPIED, path, a))
        pos = b
    if pos < size:
        out.append(Extent(base + pos, base + size, HOLE, path, pos, "sparse-file hole: never written"))
    return out


def _merge(ranges: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[list[int]] = []
    for a, b in sorted(ranges):
        if out and a <= out[-1][1]:
            out[-1][1] = max(out[-1][1], b)
        else:
            out.append([a, b])
    return [(a, b) for a, b in out]


def verify_ram_size(doc: dict) -> None:
    """A missing or truncated image cannot corroborate an expected read refusal."""
    ram = doc["capture"].get("ram", {})
    if not isinstance(ram, dict):
        raise ValueError("invalid RAM metadata")
    size = ram.get("size")
    if size is not None and (type(size) is not int or size < 0 or Path(ram["path"]).stat().st_size != size):
        raise ValueError("RAM_SOURCE_MISMATCH: RAM file size differs from the map")


def verify_coverage(doc: dict, acq: Acquisition) -> None:
    """Compare byte positions by acquisition status, ignoring only interval boundaries."""
    vram = doc["capture"].get("vram", {})
    if not isinstance(vram, dict) or not isinstance(vram.get("acquisition", {}), dict):
        raise ValueError("invalid VRAM acquisition metadata")
    summary = vram.get("acquisition", {})
    if "totals" in summary:
        totals = summary["totals"]
        if totals != acq.totals() or any(type(n) is not int for n in totals.values()):
            raise ValueError("VRAM totals by status differ from the map")

    def compare(record, field, actual):
        if field not in record:        # Older maps can lack these fields.
            return
        ranges = record[field]
        if not isinstance(ranges, list):
            raise ValueError(f"invalid VRAM {field}")
        limit = acq.fb_size if acq.fb_size is not None else (1 << 64)
        saved = _merge([_interval(pair, limit) for pair in ranges])
        if saved != _merge(actual):
            raise ValueError(f"VRAM {field} coverage differs from the map")

    compare(vram, "regions", [(e.fb_start, e.fb_end) for e in acq.extents if e.status == COPIED])
    compare(summary, "unverified", acq.unverified())


def _normalise(ext: list[Extent], fb_size: int | None) -> list[Extent]:
    ext = sorted(ext, key=lambda e: (e.fb_start, e.fb_end))
    for x, y in zip(ext, ext[1:]):
        if y.fb_start < x.fb_end:
            raise ValueError(f"extents overlap: [{x.fb_start:#x}, {x.fb_end:#x}) {x.status} and "
                             f"[{y.fb_start:#x}, {y.fb_end:#x}) {y.status}")
    out, pos = [], 0
    for e in ext:
        if fb_size is not None and e.fb_end > fb_size:
            raise ValueError(f"extent [{e.fb_start:#x}, {e.fb_end:#x}) beyond the framebuffer ({fb_size:#x})")
        if e.fb_start > pos:
            out.append(Extent(pos, e.fb_start, ABSENT, reason="outside every acquired file"))
        out.append(e)
        pos = e.fb_end
    if fb_size is not None and pos < fb_size:
        out.append(Extent(pos, fb_size, ABSENT, reason="outside every acquired file"))
    # merge neighbours that say the same thing about the same source
    merged: list[Extent] = []
    for e in out:
        p = merged[-1] if merged else None
        if (p and p.fb_end == e.fb_start and p.status == e.status and p.file == e.file and p.reason == e.reason
                and (p.file_offset is None) == (e.file_offset is None)
                and (p.file_offset is None or p.file_offset + p.length == e.file_offset)):
            merged[-1] = Extent(p.fb_start, e.fb_end, p.status, p.file, p.file_offset, p.reason)
        else:
            merged.append(e)
    return merged


__all__ = ["Acquisition", "Extent", "FBImage", "Unacquired", "file_data_ranges", "COPIED", "COPIED_UNVERIFIED",
           "READABLE", "HOLE", "ZERO_FILLED", "ABSENT"]
