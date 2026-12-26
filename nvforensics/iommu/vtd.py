"""Intel VT-d (DMAR) second-level translation of one PCI device: IOVA -> physical runs.

The legacy VT-d map Volatility plugin's logic. The DMAR units (dmar_drhd_units -> intel_iommu) are read by the
linux.nvidia plugins with Volatility's kernel objects and handed in as `Unit`s; this module decodes the tables from
the physical layer. Legacy (non-scalable) mode only:

  dmar_drhd_units -> dmar_drhd_unit.iommu -> intel_iommu.root_entry   root table, 256 x 16 B indexed by bus
  root entry  lo: P 0, CTP 63:12                                        -> context table, 256 x 16 B by devfn
  context     lo: P 0, TT 3:2, SLPTPTR 63:12;  hi: AW 2:0 (1 = 39-bit/3 levels, 2 = 48/4, 3 = 57/5), DID 23:8
  second level: an entry counts when R or W (bits 1:0) is set; a leaf at level 1, or SP (bit 7) at levels 2-3
                (2 MiB / 1 GiB); address 51:12.

ECAP.SMTS (bit 43) set means the root table may be in scalable mode, which this decode does not handle (reported).
TT 0 and 1 translate through the second-level tables (1 also serves device-TLB requests); TT 2 is pass-through
(IOVA == physical) when ECAP.PT permits it; TT 1 requires ECAP.DT. TT 3 and reserved AW encodings (0, 4-7)
are refused. Present root/context entries must be fully read and their unconditional reserved bits must be zero.
CAP.SAGAW, host address width and domain-width conditions are not supplied by this API. bus and devfn index 256-entry
tables, so a value outside 0..255 is refused before any read. Runs are merged where both IOVA and
physical are contiguous.
"""
from __future__ import annotations

import csv
import io
import struct
from dataclasses import dataclass, field

from .pageruns import PageRuns

ADDR = 0x000FFFFFFFFFF000
CONTROL_ADDRESS_HIGH = 0xFFF0000000000000  # bits discarded by this decoder's 52-bit pointer mask
MASK48 = (1 << 48) - 1
PCI_MAX = 0xFF                  # an 8-bit bus; devfn = (device << 3) | function, 5 + 3 bits
TT_PASS_THROUGH, TT_RESERVED = 2, 3
AW_LEVELS = {1: 3, 2: 4, 3: 5}  # AW 001b 39-bit, 010b 48-bit, 011b 57-bit; 000b and 100b-111b reserved


def check_pci(name: str, v) -> int:
    """v as an int, or ValueError when it is not a PCI `name` ('bus' or 'devfn'): 0..255. The root table (by bus)
    and each context table (by devfn) hold 256 entries; a larger index reads past them into whatever page follows."""
    if isinstance(v, bool) or not isinstance(v, int) or not 0 <= v <= PCI_MAX:
        raise ValueError(f"PCI {name} {v!r} is outside 0..{PCI_MAX} ({name} indexes a 256-entry VT-d table)")
    return v


def check_device(bus, devfn) -> tuple[int, int]:
    return check_pci("bus", bus), check_pci("devfn", devfn)


@dataclass
class Unit:
    name: str
    reg_base: int
    ecap: int
    root_va: int                    # validated kernel address, zero for a NULL root
    root_pa: int | None
    error: str | None = None        # the unit did not read from the image: kept, named, never decoded

    segment: int | None = 0

    @property
    def smts(self) -> int:
        return (self.ecap >> 43) & 1


@dataclass
class DeviceContext:
    unit: Unit
    bus: int
    devfn: int
    ctx_pa: int
    tt: int
    slpt: int
    aw: int
    did: int
    entry_error: str | None = None  # a defect established while reading captured control words/capabilities

    @property
    def levels(self) -> int:
        return self.aw + 2

    @property
    def refusal(self) -> str | None:
        """Known defects, including captured control-word/capability checks in device_map.

        A legacy context summary lacks those control words and full ECAP. Its route is descriptive;
        VtdResult.walked prevents that summary from authorizing fresh identity reads or coverage.
        """
        if self.entry_error:
            return self.entry_error
        if self.tt == TT_RESERVED:
            return "TT=3 is reserved"
        if self.aw not in AW_LEVELS:
            return f"AW={self.aw} is reserved"
        return None


@dataclass
class _InvalidEntries:
    count: int = 0
    examples: list[tuple[int, int, int]] = field(default_factory=list)  # entry PA, level, raw value

    def record(self, address: int, level: int, value: int) -> None:
        self.count += 1
        if len(self.examples) < 20:
            self.examples.append((address, level, value))

    def detail(self) -> str:
        examples = "; ".join(f"entry {pa:#x} level {level} value {value:#x}"
                             for pa, level, value in self.examples)
        omitted = self.count - len(self.examples)
        if omitted:
            examples += f"; +{omitted} more"
        return (f"{self.count} entry occurrence(s) set reserved bits; "
                f"their ranges supply no VT-d translation: {examples}")


@dataclass
class _InvalidControls:
    count: int = 0
    examples: list[tuple[str, str, int, int, int, str]] = field(default_factory=list)

    def record(self, unit: str, stage: str, address: int, low: int, high: int, reason: str) -> None:
        self.count += 1
        if len(self.examples) < 20:
            self.examples.append((unit, stage, address, low, high, reason))

    def detail(self) -> str:
        examples = "; ".join(f"{unit} {stage} entry {pa:#x} low {lo:#x} high {hi:#x}: {why}"
                             for unit, stage, pa, lo, hi, why in self.examples)
        omitted = self.count - len(self.examples)
        if omitted:
            examples += f"; +{omitted} more"
        return f"{self.count} present root/context entry occurrence(s) refused: {examples}"


@dataclass
class VtdResult:
    units: list[Unit] = field(default_factory=list)
    contexts: list[DeviceContext] = field(default_factory=list)
    runs: list[tuple[str, int, int, int, int]] = field(default_factory=list)   # (unit, did, iova, phys, length)
    messages: list[str] = field(default_factory=list)
    missing_tables: list[tuple[int, int]] = field(default_factory=list)       # (table pa, level)
    loops: list[tuple[int, int]] = field(default_factory=list)                # (table pa, level) repeats an ancestor
    undecided: list[str] = field(default_factory=list)  # units whose context for the device was not read;
    # a NULL root_entry is not one of them (a unit Linux runs untranslated)
    mode_refused: dict[str, str] = field(default_factory=dict)  # per-unit coded layout refusal
    truncated: bool = False                                                   # the page budget stopped a walk
    walked: bool = True         # False when the result was imported from a legacy VT-d map CSV, which records none of the
    # three above: the map then says null for them, not 0
    route: str = "none"         # "translated" (second-level tables) | "pass-through" (every context TT=2: IOVA ==
    # physical) | "none" (no context for the device: no unit, root/context entry absent, or scalable mode)
    # | "reserved" (no translating context, and at least one context has reserved TT or AW: refused by name)

    segment_issue: str | None = None
    conflicting_pages: int = 0
    invalid_entries: _InvalidEntries = field(default_factory=_InvalidEntries)
    invalid_controls: _InvalidControls = field(default_factory=_InvalidControls)

    @property
    def unreadable(self) -> list[Unit]:
        """DMAR units that could not be read from the image (Unit.error)."""
        return [u for u in self.units if u.error]

    @property
    def complete(self) -> bool:
        """Whether observed translating contexts support absence comparisons.

        Imported rows do not establish coverage. Missing or refused evidence,
        interrupted traversal, and non-translating routes cannot prove absence.
        """
        return bool(self.walked and self.route == "translated" and self.contexts and
                    not (self.unreadable or self.undecided or self.mode_refused or self.segment_issue or
                         self.missing_tables or self.loops or self.truncated or self.invalid_entries.count or
                         self.invalid_controls.count) and
                    all(c.refusal is None and c.tt != TT_PASS_THROUGH and
                        (c.tt != 1 or c.unit is not None and bool(c.unit.ecap & (1 << 2)))
                        for c in self.contexts))

    @property
    def sys_is_physical(self) -> bool:
        """Whether SYS addresses are read as host physical: the route is pass-through and every DMAR unit's context
        for the device was read (`undecided` empty: no unit that did not read, no root table unmapped or outside the
        image). The DRHD device scopes are not read, so the GPU's own unit may be one of those, and another unit's
        pass-through context is no evidence. A unit whose root_entry is
        NULL is decided, not undecided: Linux leaves the root table NULL only where the unit runs untranslated — a
        DRHD it ignores (init_dmars skips it before iommu_alloc_root_entry: v6.8 drivers/iommu/intel/iommu.c 2634-2672),
        DMA remapping off (intel_iommu_init returns before init_dmars: 3683-3704), a failed init (free_context_table
        sets it NULL: 641-659), a hot-added unit before intel_iommu_add allocates it (3165-3172) — so a device behind
        it is untranslated. Damage that zeroes the pointer reads the same: LIMITS."""
        return bool(self.walked and self.route == "pass-through" and self.contexts and
                    not (self.undecided or self.unreadable or self.mode_refused or self.segment_issue or
                         self.invalid_controls.count) and
                    all(c.tt == TT_PASS_THROUGH and c.refusal is None and c.unit is not None and
                        bool(c.unit.ecap & (1 << 6)) for c in self.contexts))

    def anomalies(self) -> list:
        """VTD_UNIT_UNREADABLE, one per unit that did not read."""
        from ..anomalies import coded
        why = ("the VT-d map rests on the units that read" +
               ("; their pass-through is not taken" if self.route == "pass-through" else ""))
        out = [coded("VTD_UNIT_UNREADABLE", f"{u.name}: {u.error}; {why}") for u in self.unreadable]
        if self.segment_issue:
            out.append(coded("VTD_SEGMENT_UNVERIFIED", self.segment_issue))
        if self.conflicting_pages:
            out.append(coded("VTD_MAPPING_CONFLICT", f"{self.conflicting_pages} IOVA pages have incompatible "
                             "hardware translations and cannot be read"))
        if self.invalid_controls.count:
            out.append(coded("VTD_CONTROL_INVALID", self.invalid_controls.detail()))
        if self.invalid_entries.count:
            out.append(coded("VTD_ENTRY_INVALID", self.invalid_entries.detail()))
        for name, code in self.mode_refused.items():
            detail = f"{name}: scalable-mode context decoding is unavailable; {why}"
            if code == "VTD_MODE_UNVERIFIED":
                out.append(coded("VTD_MODE_UNVERIFIED", detail))
            elif code == "VTD_MODE_UNSUPPORTED":
                out.append(coded("VTD_MODE_UNSUPPORTED", detail))
            else:
                raise ValueError(f"unknown VT-d mode diagnostic: {code}")
        return out


PAGE_BUDGET = 1 << 26          # 64 M leaves (256 GiB of 4 KiB pages): far above any real device map
TABLE_BUDGET = 1 << 18         # Count visits, including aliases with no present leaves.


class _Budget:
    __slots__ = ("left", "tables_left", "exhausted")

    def __init__(self, n: int, table_limit: int | None = None):
        self.left, self.exhausted = n, False
        self.tables_left = TABLE_BUDGET if table_limit is None else table_limit


def walk_second_level(phys, table_pa: int, level: int, base: int = 0, missing: list | None = None,
                      seen: set | None = None, loops: list | None = None, budget: _Budget | None = None,
                      permissions: int = 3, invalid: _InvalidEntries | None = None):
    """Yield present leaves in IOVA order, preserving aliases at different bases.

    Repeated ancestors are refused as cycles. Distinct branches may reuse a
    physical table; each visit and leaf consumes the shared work budget.
    R/W permission is intersected across every controlling entry.
    """
    shift = 12 + 9 * (level - 1)
    seen = set() if seen is None else seen
    if table_pa in seen:
        if loops is not None:
            loops.append((table_pa, level))
        return
    seen = seen | {table_pa}
    budget = _Budget(PAGE_BUDGET) if budget is None else budget
    if budget.tables_left <= 0:
        budget.exhausted = True
        return
    budget.tables_left -= 1
    data = phys.read(table_pa, 4096)
    if data is None:
        if missing is not None:
            missing.append((table_pa, level))
        return
    for i in range(512):
        (e,) = struct.unpack_from("<Q", data, i * 8)
        effective = permissions & e & 3
        if not effective:
            continue
        iova = base | (i << shift)
        leaf = level == 1 or (level in (2, 3) and (e >> 7) & 1)
        # Intel VT-d Rev. 4.0, tables 37-43: bit 62 is always reserved;
        # non-leaves reserve bit 11, and levels 4/5 also reserve bit 7.
        # HAW and capability-dependent leaf fields need hardware information
        # not supplied to this walker; do not invent those capability values.
        reserved = (1 << 62) | (0 if leaf else 1 << 11) | (1 << 7 if level >= 4 else 0)
        if leaf:
            if budget is not None:
                if budget.left <= 0:
                    budget.exhausted = True
                    return
                budget.left -= 1
            # Intel VT-d Rev. 4.0, section 3.7: large-page address bits below
            # the page size (20:12 or 29:12) are reserved, not rounded away.
            reserved |= ADDR & ((1 << shift) - 1)
        if e & reserved:
            if invalid is not None:
                invalid.record(table_pa + i * 8, level, e)
            continue
        if leaf:
            yield iova, e & ADDR, 1 << shift
        else:
            yield from walk_second_level(phys, e & ADDR, level - 1, iova, missing, seen, loops, budget,
                                         permissions=effective, invalid=invalid)
            if budget is not None and budget.exhausted:
                return


def merge_runs(pages):
    run = None
    for iova, pa, size in pages:
        if run and iova == run[0] + run[2] and pa == run[1] + run[2]:
            run[2] += size
            continue
        if run:
            yield tuple(run)
        run = [iova, pa, size]
    if run:
        yield tuple(run)


def route_of(contexts: list) -> str:
    """'pass-through' only when every present context is usable and TT=2 (IOVA == physical), 'translated' when any
    usable context translates, 'none' when the device has no context, 'reserved' when it has contexts and
    none translates and a context is refused (reserved TT or AW: DeviceContext.refusal)."""
    if not contexts:
        return "none"
    usable = [c for c in contexts if c.refusal is None]
    if not usable:
        return "reserved"
    if any(c.tt != TT_PASS_THROUGH for c in usable):
        return "translated"
    return "pass-through" if len(usable) == len(contexts) else "reserved"


def device_map(units: list[Unit], phys, bus: int, devfn: int,
               scalable_mode: bool | None = None, *, segment: int | None = 0) -> VtdResult:
    """The VT-d map for one device: every DMAR unit's context for bus:devfn, and its merged second-level runs.
    phys: the physical layer (MemoryAccess). scalable_mode: the kernel's `intel_iommu_sm` when known — in scalable
    mode the context entry holds a PASID-directory pointer, not a second-level table, so the legacy decode is
    refused; None (unknown) also refuses on a scalable-capable unit (ECAP.SMTS). Other units cannot establish
    pass-through for an undecided unit. Linux v6.8 iommu.h sm_supported and iommu.c domain_context_mapping_one
    select different context layouts using intel_iommu_sm && ecap_smts; capability alone is not the mode."""
    bus, devfn = check_device(bus, devfn)
    if segment is not None and (type(segment) is not int or not 0 <= segment <= 0xffff):
        raise ValueError("PCI segment must be a 16-bit unsigned integer")
    res = VtdResult()
    say = res.messages.append

    def r8(pa: int) -> int:
        b = phys.read(pa, 8)
        if b is None:
            raise ValueError(f"physical {pa:#x} not in image")
        if len(b) != 8:
            raise ValueError(f"physical {pa:#x}+8 not fully in image")
        return struct.unpack("<Q", b)[0]

    inventory = list(units)
    if segment is None:
        res.segment_issue = "GPU PCI segment is unknown. No Intel context selected"
        say(res.segment_issue)
        return res
    us = []
    for u in inventory:
        if u.error or u.segment is None:
            us.append(u)
        elif u.segment == segment:
            us.append(u)
        else:
            say(f"{u.name}: skipping PCI segment {u.segment:#06x}, requested {segment:#06x}")
    if inventory and not any(u.segment == segment and not u.error for u in us) and len(us) < len(inventory):
        res.segment_issue = f"no readable Intel unit for PCI segment {segment:#06x}"
        say(res.segment_issue)
    res.units = us
    if not inventory:
        say("dmar_drhd_units is empty")
    for u in us:
        if u.error:
            say(f"{u.name}: {u.error}")
            res.undecided.append(u.name)
            continue
        if u.segment is None:
            res.segment_issue = f"{u.name}: unreadable PCI segment, skipping context"
            say(res.segment_issue)
            res.undecided.append(u.name)
            continue
        if u.root_va == 0 and u.root_pa is None:    # decided: the unit translates nothing
            say(f"{u.name}: no root table (root_entry NULL): Linux leaves it NULL only where the unit runs "
                "untranslated (a DRHD it ignores, DMA remapping off, a failed init); no device translates through it")
            continue
        if u.root_pa is None:
            say(f"{u.name}: root_entry {u.root_va:#x} not mapped")
            res.undecided.append(u.name)
            continue
        say(f"{u.name}: reg_base {u.reg_base:#x} ecap {u.ecap:#x} (SMTS={u.smts}) root table VA {u.root_va:#x} "
            f"PA {u.root_pa:#x}")
        if u.smts and scalable_mode is not False:
            code = "VTD_MODE_UNVERIFIED" if scalable_mode is None else "VTD_MODE_UNSUPPORTED"
            state = "unknown" if scalable_mode is None else "scalable"
            say(f"{u.name}: {code}: kernel IOMMU mode is {state}; scalable context entries use a PASID "
                "directory rather than the legacy translation type/root; no legacy decode")
            res.mode_refused[u.name] = code
            res.undecided.append(u.name)
            continue
        try:
            root_entry_pa = u.root_pa + bus * 16
            rlo = r8(root_entry_pa)
            if not rlo & 1:
                say(f"{u.name}: root entry for bus {bus} not present")
                continue
            # Legacy RTADDR.TTM=00b, P=1: root bits 11:1 and 127:64 are reserved.
            # P=0 above ignores every other field; otherwise read both words before following CTP.
            rhi = r8(root_entry_pa + 8)
            reason = None
            if rlo & 0xFFE or rhi:
                reason = "root reserved bits 11:1 or 127:64 are set"
            elif rlo & CONTROL_ADDRESS_HIGH:
                # Exact HAW is unavailable; never discard high bits of a wider pointer.
                reason = "root CTP exceeds supported 52-bit decoder width"
            if reason is not None:
                res.invalid_controls.record(u.name, "root", root_entry_pa, rlo, rhi, reason)
                say(f"{u.name}: {reason}; no context read")
                continue
            ctx_pa = rlo & ADDR
            context_entry_pa = ctx_pa + devfn * 16
            clo = r8(context_entry_pa)
            if not clo & 1:
                say(f"{u.name}: context entry {bus:02x}:{devfn >> 3:02x}.{devfn & 7} not present")
                continue
            # P=0 ignores all other fields except FPD, which only controls fault reporting.
            chi = r8(context_entry_pa + 8)
        except ValueError as e:                     # root or context table page outside the image: this unit only
            say(f"{u.name}: {e}")
            res.undecided.append(u.name)
            continue
        entry_error = ("context reserved bits 11:4, 71 or 127:88 are set"
                       if clo & 0xFF0 or chi & 0xFFFFFFFFFF000080 else None)
        tt = (clo >> 2) & 3
        if entry_error is None and tt in (0, 1) and clo & CONTROL_ADDRESS_HIGH:
            # TT=2 ignores SSPTPTR, including its high bits.
            entry_error = "context SSPTPTR exceeds supported 52-bit decoder width"
        if entry_error is None and tt == 1 and not u.ecap & (1 << 2):
            entry_error = "TT=1 requires ECAP.DT=1"
        if entry_error is None and tt == TT_PASS_THROUGH and not u.ecap & (1 << 6):
            entry_error = "TT=2 requires ECAP.PT=1"
        c = DeviceContext(unit=u, bus=bus, devfn=devfn, ctx_pa=ctx_pa, tt=(clo >> 2) & 3, slpt=clo & ADDR, aw=chi & 7,
                          did=(chi >> 8) & 0xFFFF, entry_error=entry_error)
        res.contexts.append(c)
        say(f"{u.name}: context {ctx_pa:#x}: TT={c.tt} SLPTPTR={c.slpt:#x} AW={c.aw} ({c.levels} levels) DID={c.did}")
        if c.refusal is not None:
            res.invalid_controls.record(u.name, "context", context_entry_pa, clo, chi, c.refusal)
            say(f"{u.name}: context {c.refusal}; no runs")
            continue
        if c.tt == TT_PASS_THROUGH:
            say("pass-through context: IOVA == physical")
            continue
        budget = _Budget(PAGE_BUDGET)
        for iova, pa, n in merge_runs(walk_second_level(phys, c.slpt, c.levels, 0, res.missing_tables, set(),
                                                        res.loops, budget, invalid=res.invalid_entries)):
            res.runs.append((u.name, c.did, iova, pa, n))
        if budget.exhausted:
            res.truncated = True
            say(f"{u.name}: second-level walk stopped at the work budget "
                f"({PAGE_BUDGET:,} leaves, {TABLE_BUDGET:,} table visits): runs are incomplete")
    if len(res.contexts) > 1:
        # The first context must not depend on discovery order. Preserve all
        # unit/domain rows for comparison, including conflicting evidence.
        res.contexts.sort(key=lambda c: (c.unit.name, c.did, c.slpt, c.ctx_pa))
        res.runs.sort()
        resolved = PageRuns((io, pa, n) for _, _, io, pa, n in res.runs)
        res.conflicting_pages = resolved.conflict_pages
        if res.conflicting_pages:
            say(f"{res.conflicting_pages} IOVA pages have conflicting VT-d translations")
    res.route = route_of(res.contexts)
    if res.invalid_controls.count and res.route != "translated":
        res.route = "reserved"
    if res.route == "pass-through" and res.undecided:
        say(f"pass-through not taken: the context of {len(res.undecided)} DMAR unit(s) was not read "
            f"({', '.join(res.undecided)}), and any of them may be the GPU's own; SYS addresses are not read as host "
            "physical")
    if res.route == "translated" and any(c.tt == TT_PASS_THROUGH and c.refusal is None for c in res.contexts):
        raise ValueError("VTD_MAPPING_CONFLICT: pass-through and translated contexts claim the same PCI device")
    if res.route == "reserved":
        say("invalid root/context controls prevent translation or pass-through (route 'reserved')")
    for pa, lvl in res.missing_tables:
        say(f"table {pa:#x} (level {lvl}) not in image")
    for pa, lvl in res.loops:
        say(f"table {pa:#x} (level {lvl}) reached twice: not walked again")
    return res


def to_csv(res: VtdResult, volatility_trailer: bool = True) -> str:
    """The legacy VT-d map CSV (Volatility CSV renderer: TreeDepth first; trailing blank line)."""
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\n", escapechar="\\")
    w.writerow(["TreeDepth", "IOMMU", "DID", "IOVA", "Phys", "Length"])
    for name, did, iova, pa, n in res.runs:
        w.writerow(["0", name, str(did), f"0x{iova:x}", f"0x{pa:x}", str(n)])
    if volatility_trailer:
        buf.write("\n")
    return buf.getvalue()
