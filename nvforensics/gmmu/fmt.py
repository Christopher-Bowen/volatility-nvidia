"""Compose GMMU page-table formats from the selected driver's gmmu_formats.json.

The profile builder runs tools/gmmu_fmt/gen_gmmu_fmt.py against the matching
open kernel module sources. Format.for_chip follows the HAL dispatch in
g_kern_gmmu_nvoc.c to select levels, PTE and PDE fields, compression tags
and aperture encodings.

With a matching profile active, use the big-page shift recorded in the
address space's instance block (BIG_PAGE_SIZE).

    fmt = Format.for_chip(chip, big_page_shift, tag)
"""
from __future__ import annotations

import json
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from typing import Iterable

FORMATS_DIR = Path(__file__).resolve().parent / "formats"

APERTURES = ("VID", "PEER", "SYS_COH", "SYS_NONCOH")
_PTE_AP = {"VIDEO_MEMORY": "VID", "PEER_MEMORY": "PEER", "SYSTEM_COHERENT_MEMORY": "SYS_COH",
           "SYSTEM_NON_COHERENT_MEMORY": "SYS_NONCOH"}
_PDE_AP = {"INVALID": None, "VIDEO_MEMORY": "VID", "SYSTEM_COHERENT_MEMORY": "SYS_COH",
           "SYSTEM_NON_COHERENT_MEMORY": "SYS_NONCOH"}
# A DISCONTIG field's part as gen_gmmu_fmt writes it: one hi:lo range and
# its define, nothing else (a part that was itself DISCONTIG would otherwise be decoded from its own parts)
PART_KEYS = frozenset({"define", "hi", "lo"})
# A level's values and the one type each may have: a level is indexed and shifted by them, and 1.0 == 1 or True == 1
# would pass a comparison and then fail the walk
LEVEL_TYPES = {"index": int, "va_hi": int, "va_lo": int, "entry_size": int, "page_table": bool}

# Preserve the VER2 level and counter names used in existing reports.
LEGACY_V2_LEVEL_NAMES = {0: "PD3", 1: "PD2", 2: "PD1", 3: "PD0", 4: "PTbig", 5: "PTsmall"}
LEGACY_V2_PTE_NAMES = {3: "PTE2M", 2: "PTE512M"}


@dataclass(frozen=True)
class Field:
    """A bit range [hi:lo] of an entry; or, with `parts`, several ranges whose values are concatenated low to high
    in the given order (NV_FIELD_DESC64 with regionCount > 1: nvFieldGet64 in field_desc.h), e.g. the Turing+ peer
    address = ADDRESS_VID bits then COMPTAGLINE bits above them."""
    hi: int
    lo: int
    shift: int = 0          # for address fields: value << shift is the byte address
    define: str = ""
    parts: tuple = ()       # (Field, ...) for a discontiguous field; hi/lo then span the parts and are not used

    @property
    def width(self) -> int:
        return sum(p.width for p in self.parts) if self.parts else self.hi - self.lo + 1

    @property
    def mask(self) -> int:
        return (1 << self.width) - 1

    def get(self, v: int) -> int:
        if not self.parts:
            return (v >> self.lo) & self.mask
        out, at = 0, 0
        for p in self.parts:
            out |= p.get(v) << at
            at += p.width
        return out

    def addr(self, v: int) -> int:
        return self.get(v) << self.shift

    def put(self, v: int, x: int) -> int:
        if x & ~self.mask:
            raise ValueError(f"{x:#x} does not fit {self.define or 'field'} [{self.hi}:{self.lo}]")
        if not self.parts:
            return (v & ~(self.mask << self.lo)) | (x << self.lo)
        at = 0
        for p in self.parts:
            v = p.put(v, (x >> at) & p.mask)
            at += p.width
        return v

    def put_addr(self, v: int, a: int) -> int:
        if a & ((1 << self.shift) - 1):
            raise ValueError(f"address {a:#x} not aligned to 1<<{self.shift} for {self.define}")
        return self.put(v, a >> self.shift)


@dataclass(frozen=True)
class Level:
    index: int
    tag: str
    va_hi: int
    va_lo: int
    entry_size: int
    sub_levels: tuple[int, ...]
    page_table: bool             # may hold a PTE (pure page table, or a directory that may also hold PTEs)

    @property
    def is_dir(self) -> bool:
        return bool(self.sub_levels)

    @property
    def mixed(self) -> bool:
        """Directory that may also hold a PTE: RM decides per entry by the PTE VALID bit (gmmuFmtEntryIsPte)."""
        return self.page_table and self.is_dir

    @property
    def n_entries(self) -> int:
        return 1 << (self.va_hi - self.va_lo + 1)

    @property
    def table_bytes(self) -> int:
        return self.n_entries * self.entry_size

    @property
    def page_size(self) -> int:
        return 1 << self.va_lo


@dataclass(frozen=True)
class Pde:
    aperture: Field
    addr_vid: Field | None
    addr_sys: Field | None
    addr: Field | None           # VER3: one address field for every aperture
    pde_apertures: dict[int, str | None]

    def decode(self, v: int) -> tuple[str, int] | None:
        ap = self.pde_apertures.get(self.aperture.get(v))
        if ap is None:
            return None
        if self.addr is not None:
            return ap, self.addr.addr(v)
        f = self.addr_vid if ap == "VID" else self.addr_sys
        return ap, f.addr(v)

    def encode(self, ap: str, a: int) -> int:
        rev = {v: k for k, v in self.pde_apertures.items() if v is not None}
        v = self.aperture.put(0, rev[ap])
        if self.addr is not None:
            return self.addr.put_addr(v, a)
        return (self.addr_vid if ap == "VID" else self.addr_sys).put_addr(v, a)


@dataclass(frozen=True)
class Pte:
    valid: Field
    aperture: Field
    addr_vid: Field
    addr_sys: Field
    addr_peer: Field | None     # None when the format defines no peer address field: PEER PTEs then carry pa None
    kind: Field
    flags: dict[str, Field]          # volatile, read_only, privilege, encrypted, atomic_disable, comptag, pcf, peer_index …
    pte_apertures: dict[int, str]

    def is_valid(self, v: int) -> bool:
        return bool(self.valid.get(v))

    def decode(self, v: int) -> dict | None:
        if not self.valid.get(v):
            return None
        ap = self.pte_apertures.get(self.aperture.get(v))
        if ap is None:
            return None
        f = {"VID": self.addr_vid, "PEER": self.addr_peer}.get(ap, self.addr_sys)
        out = {"ap": ap, "pa": f.addr(v) if f is not None else None, "kind": self.kind.get(v)}
        for name, fld in self.flags.items():
            out[name] = fld.get(v)
        return out

    def encode(self, ap: str, pa: int, kind: int = 0, **flags) -> int:
        rev = {v: k for k, v in self.pte_apertures.items()}
        v = self.valid.put(0, 1)
        v = self.aperture.put(v, rev[ap])
        f = {"VID": self.addr_vid, "PEER": self.addr_peer}.get(ap, self.addr_sys)
        if f is None:
            raise ValueError(f"this format has no {ap} address field")
        v = f.put_addr(v, pa)
        v = self.kind.put(v, kind)
        for name, x in flags.items():
            v = self.flags[name].put(v, x)
        return v


@dataclass(frozen=True)
class Format:
    name: str                        # e.g. "GA106" or "GM10X"
    version: int                     # 1, 2, 3
    big_page_shift: int
    levels: tuple[Level, ...]
    pde: Pde
    pde_multi: tuple[Pde, ...]       # sub-level 0 = big, 1 = small
    pde_size_recip_exp: Field | None  # VER1 only: sub-table size = full >> exp
    pte: Pte
    tag: str                         # the driver tag whose generated tables these are
    impls: dict[str, str] = field(default_factory=dict)

    @property
    def root(self) -> Level:
        return self.levels[0]

    def level_name(self, idx: int) -> str:
        lv = self.levels[idx]
        if self.version == 2 and idx in LEGACY_V2_LEVEL_NAMES:
            return LEGACY_V2_LEVEL_NAMES[idx]
        return f"L{idx}[{lv.va_hi}:{lv.va_lo}]"

    def pte_name(self, idx: int) -> str:
        if self.version == 2 and idx in LEGACY_V2_PTE_NAMES:
            return LEGACY_V2_PTE_NAMES[idx]
        size = self.levels[idx].page_size
        unit = ("K", 10) if size < (1 << 20) else ("M", 20) if size < (1 << 30) else ("G", 30)
        return f"PTE{size >> unit[1]}{unit[0]}@L{idx}"

    def page_sizes(self) -> list[int]:
        return sorted({lv.page_size for lv in self.levels if lv.page_table})

    # ------------------------------------------------------------------ construction
    @classmethod
    def known_chips(cls, tag: str) -> list[str]:
        """Every chip the driver's generated HAL code names at this tag (TU102 … GB207 at 570.133.07)."""
        t = load_tables(tag)
        if "chips_known" in t:
            return list(t["chips_known"])
        return sorted({c for rows in t["hal"].values() for r in rows for c in r["chips"] if c != "*"})

    @classmethod
    def for_chip(cls, chip: str, big_page_shift: int, tag: str) -> "Format":
        """The format a chip uses, from the GMMU HAL dispatch: a chip named in a branch takes it, any other chip the
        driver knows takes the `else` branch (the newest architecture). A name the driver does not know is refused,
        since it would otherwise silently get that newest format."""
        t = load_tables(tag)
        if chip not in cls.known_chips(tag):
            raise ValueError(f"chip {chip!r} is not one the driver names at tag {tag}; known: "
                             + ", ".join(cls.known_chips(tag)))
        chosen = {}
        for slot, rows in t["hal"].items():
            impl = next((r["impl"] for r in rows if chip in r["chips"]), None)
            if impl is None:
                impl = next((r["impl"] for r in rows if r["chips"] == ["*"]), None)
            chosen[slot] = impl
        for slot in ("kgmmuFmtInitLevels", "kgmmuFmtInitPte", "kgmmuFmtInitPdeMulti"):
            if chosen.get(slot) not in t["impls"]:            # an NVOC stub (Tegra display from R580) or nothing
                why = ("an NVOC stub: Tegra display from R580" if chosen.get(slot) else
                       "no dispatch row names this chip and none is for every chip")      # say which
                raise ValueError(f"chip {chip} at tag {tag}: {slot} is {chosen.get(slot)!r}, not an initialiser RM "
                                 f"defines, so RM builds no GMMU page-table format for it ({why})")
        return cls._compose(chip, chosen, big_page_shift, t, tag)

    @classmethod
    def from_impls(cls, family: str, big_page_shift: int, tag: str) -> "Format":
        """Compose from one family's initialisers (e.g. GM10X for Maxwell VER1, which no open chip dispatches to)."""
        t = load_tables(tag)
        chosen = {s: f"{s}_{family}" for s in ("kgmmuFmtInitLevels", "kgmmuFmtInitPte", "kgmmuFmtInitPde",
                                                 "kgmmuFmtInitPdeMulti", "kgmmuFmtInitPteComptagLine")}
        chosen = {k: v for k, v in chosen.items() if v in t["impls"]}
        return cls._compose(family, chosen, big_page_shift, t, tag)

    @classmethod
    def _compose(cls, name: str, chosen: dict[str, str], bps: int, t: dict, tag: str) -> "Format":
        impls = t["impls"]

        def fields_of(slot: str) -> list[dict]:
            impl = chosen.get(slot)
            return impls.get(impl, {}).get("fields", []) if impl else []

        for slot in ("kgmmuFmtInitPte", "kgmmuFmtInitPde", "kgmmuFmtInitPdeMulti"):   # never dropped silently
            lost = [f"{f['field']} ({f.get('define')})" for f in fields_of(slot) if f.get("unresolved")]
            if lost:
                raise ValueError(f"{name}: {slot} ({chosen.get(slot)}) has fields unresolved in the generated tables: "
                                 f"{', '.join(lost)}; the format would be read without them. Regenerate the tables "
                                 "(tools/gmmu_fmt)")
        pte_fields = _last_by_target(fields_of("kgmmuFmtInitPte"), "pPte")
        version = _version_of(pte_fields)
        ap_tab = t["apertures"][f"VER{version}"]
        pte_aps = {v: _PTE_AP[k] for k, v in ap_tab["pte"].items() if k in _PTE_AP}
        pde_aps = {v: _PDE_AP[k] for k, v in ap_tab["pde"].items() if k in _PDE_AP}
        unknown = [k for k in list(ap_tab["pte"]) + list(ap_tab["pde"]) if k not in _PTE_AP and k not in _PDE_AP]
        if unknown or len(pte_aps) != 4 or len(pde_aps) != 4:
            raise ValueError(f"VER{version}: aperture encodings not understood: {unknown}; PTE {pte_aps}, "
                             f"PDE {pde_aps} (4 each expected)")

        for extra in ("kgmmuFmtInitPteComptagLine", "kgmmuFmtInitPeerPteFld"):
            for f in fields_of(extra):
                if f["target"] != "pPte":
                    continue
                if f.get("unresolved"):
                    raise ValueError(f"{name}: {extra} field {f['field']} ({f['define']}) is unresolved in the "
                                     f"generated tables; regenerate them (tools/gmmu_fmt)")
                pte_fields[f["field"]] = f
        flags = {}
        for key, fname in (("volatile", "fldVolatile"), ("read_only", "fldReadOnly"), ("privilege", "fldPrivilege"),
                           ("encrypted", "fldEncrypted"), ("atomic_disable", "fldAtomicDisable"),
                           ("comptag", "fldCompTagLine"), ("pcf", "fldPtePcf"), ("peer_index", "fldPeerIndex"),
                           ("locked", "fldLocked"), ("read_disable", "fldReadDisable"),
                           ("write_disable", "fldWriteDisable")):
            if fname in pte_fields:
                flags[key] = _field(pte_fields[fname])
        pte = Pte(valid=_field(pte_fields["fldValid"]), aperture=_field(pte_fields["fldAperture"]),
                  addr_vid=_field(pte_fields["fldAddrVidmem"]), addr_sys=_field(pte_fields["fldAddrSysmem"]),
                  addr_peer=_field(pte_fields["fldAddrPeer"]) if "fldAddrPeer" in pte_fields else None,
                  kind=_field(pte_fields["fldKind"]), flags=flags, pte_apertures=pte_aps)

        def pde_from(fs: dict) -> Pde:
            return Pde(aperture=_field(fs["fldAperture"]),
                       addr_vid=_field(fs["fldAddrVidmem"]) if "fldAddrVidmem" in fs else None,
                       addr_sys=_field(fs["fldAddrSysmem"]) if "fldAddrSysmem" in fs else None,
                       addr=_field(fs["fldAddr"]) if "fldAddr" in fs else None,
                       pde_apertures=pde_aps)

        single = fields_of("kgmmuFmtInitPde")
        multi = fields_of("kgmmuFmtInitPdeMulti")
        pde = pde_from(_last_by_target(single, "pPde")) if single else None
        big = pde_from(_last_by_target(multi, "pPdeBig"))
        small = pde_from(_last_by_target(multi, "pPdeSmall"))
        size_exp = _last_by_target(multi, "pPdeMulti").get("fldSizeRecipExp")

        lv_impl = chosen["kgmmuFmtInitLevels"]
        raw_levels = impls[lv_impl]["levels"][str(bps)]
        for n, l in enumerate(raw_levels):              # typed, `type(x) is`, never `==`
            bad = [k for k, ty in LEVEL_TYPES.items() if type(l.get(k)) is not ty]
            subs = l.get("sub_levels")
            if not isinstance(subs, list) or any(type(x) is not int for x in subs):
                bad.append("sub_levels")
            if bad:
                raise ValueError(f"{tag}: {lv_impl}'s level at position {n} for big-page shift {bps}: "
                                 + ", ".join(f"{k} {l.get(k)!r}" for k in bad)
                                 + f" (each of {', '.join(f'{k} {ty.__name__}' for k, ty in LEVEL_TYPES.items())}; "
                                   "sub_levels a list of int)")
        order = [l["index"] for l in raw_levels]
        if order != list(range(len(order))):            # levels are read by position
            raise ValueError(f"{tag}: {lv_impl}'s levels for big-page shift {bps} are listed as {order}; level n "
                             "must be at position n")
        levels = tuple(Level(index=l["index"], tag=l["tag"] or "", va_hi=l["va_hi"], va_lo=l["va_lo"],
                             entry_size=l["entry_size"], sub_levels=tuple(l["sub_levels"]),
                             page_table=l["page_table"]) for l in raw_levels)
        return cls(name=name, version=version, big_page_shift=bps, levels=levels, pde=pde or big,
                   pde_multi=(big, small), pde_size_recip_exp=_field(size_exp) if size_exp else None,
                   pte=pte, impls=dict(chosen), tag=tag)


def _field(d: dict) -> Field:
    kind = d.get("kind")
    if ("parts" in d and kind != "DISCONTIG") or (kind == "DISCONTIG" and not d.get("parts")):
        raise ValueError(f"field {d.get('define') or d.get('field')!r} (kind {kind!r}): `parts` belongs to a "
                         "DISCONTIG field, and only there")    # never read just because it is present
    if d.get("parts"):
        parts = tuple(_part(x, d) for x in d["parts"])
        return Field(hi=max(x.hi for x in parts), lo=min(x.lo for x in parts), shift=int(d.get("shift") or 0),
                     define=d.get("define", ""), parts=parts)
    return Field(hi=int(d["hi"]), lo=int(d["lo"]), shift=int(d.get("shift") or 0), define=d.get("define", ""))


def _part(p, whole: dict) -> Field:
    """One part of a DISCONTIG field: exactly PART_KEYS, read as its hi:lo (never as a
    record of its own: a part holding `parts` would be decoded from those)."""
    if not isinstance(p, dict) or set(p) != PART_KEYS:
        raise ValueError(f"field {whole.get('define') or whole.get('field')!r}: part {p!r}: a part is exactly "
                         f"{', '.join(sorted(PART_KEYS))}, one hi:lo range")
    return Field(hi=int(p["hi"]), lo=int(p["lo"]), define=p["define"])


def _last_by_target(fields: Iterable[dict], target: str) -> dict[str, dict]:
    """field name -> record; when an initialiser assigns a field twice (an if/else on bUnifiedAperture), the
    later assignment is the `else` branch, i.e. the discrete-GPU (non-Tegra) layout, which is what we want."""
    out: dict[str, dict] = {}
    for f in fields:
        if f.get("target") == target and not f.get("unresolved"):
            out[f["field"]] = f
    return out


def _version_of(pte_fields: dict[str, dict]) -> int:
    d = pte_fields["fldValid"]["define"]
    return 3 if d.startswith("NV_MMU_VER3_") else 2 if d.startswith("NV_MMU_VER2_") else 1


def load_tables(tag: str) -> dict:
    """Load the active profile's GMMU formats. A matching driver profile is required for the public package."""
    from ..profile import active
    p = active(tag)
    return p.table("gmmu_formats") if p is not None else _load_package(tag)


@lru_cache(maxsize=None)
def _load_package(tag: str) -> dict:
    p = FORMATS_DIR / f"{tag}.json"
    if not p.exists():
        from ..rm.tables import TagUnsupported
        raise TagUnsupported(f"TAG_UNSUPPORTED: no generated GMMU tables for tag {tag} ({p}). Build a profile of that "
                             f"version from its source (tools/profile/build_profile.py build {tag} ...) and give it "
                             "with --profile-dirs DIR")
    return json.loads(p.read_text())


class SysWidthUnknown(ValueError):
    """No generated system physical address width for the chip at the tag (SYS_WIDTH_UNKNOWN)."""
    code = "SYS_WIDTH_UNKNOWN"


def _sys_width_table(tag: str) -> tuple[dict, str]:
    """Return the system physical address widths and their source.

    A supplementary table can supply a missing width only if the driver
    commit and all recorded input hashes match the selected profile.
    """
    t = load_tables(tag)
    if isinstance(t.get("sys_phys_addr_width"), dict):
        return t["sys_phys_addr_width"], "formats"
    try:
        pkg = _load_package(tag)
    except Exception:
        pkg = {}
    same = (pkg.get("commit") and pkg.get("commit") == t.get("commit") and t.get("inputs_sha256")
            and all(pkg.get("inputs_sha256", {}).get(k) == v for k, v in t["inputs_sha256"].items()))
    if same and isinstance(pkg.get("sys_phys_addr_width"), dict):
        return pkg["sys_phys_addr_width"], "package formats of the same commit and inputs"
    raise SysWidthUnknown(f"SYS_WIDTH_UNKNOWN: the GMMU formats of tag {tag} carry no system physical address width "
                          "(sys_phys_addr_width; older generated formats lack it) and the package's are not of the same "
                          "source: rebuild the profile (tools/profile/build_profile.py)")


def sys_phys_addr_bits(chip: str, tag: str) -> int:
    """Return the system physical address width in bits for this chip and tag.

    The generated HAL dispatch follows gpuarchGetSystemPhysAddrWidth.
    A SYS-aperture PDB address must be below 2**bits.
    """
    w, _src = _sys_width_table(tag)
    if chip not in Format.known_chips(tag):
        raise SysWidthUnknown(f"SYS_WIDTH_UNKNOWN: chip {chip!r} is not one the driver names at tag {tag}")
    rows = w.get("dispatch") or []
    impl = next((r["impl"] for r in rows if chip in r["chips"]), None) or \
        next((r["impl"] for r in rows if r["chips"] == ["*"]), None)
    bits = (w.get("impls") or {}).get(impl, {}).get("bits") if impl else None
    if not isinstance(bits, int) or not 0 < bits < 64:
        raise SysWidthUnknown(f"SYS_WIDTH_UNKNOWN: chip {chip} at tag {tag}: {w.get('slot')} dispatches to {impl!r}, "
                              f"width {bits!r}")
    return bits


def ramin_fields(version: int, tag: str) -> dict[str, tuple[int, int] | int]:
    """Instance-block (RAMIN) fields for the page-directory base, as absolute bit positions in the block."""
    t = load_tables(tag)["ramin"][f"VER{1 if version == 1 else 2}"]
    return {k: (tuple(v) if isinstance(v, list) else v) for k, v in t.items()}
