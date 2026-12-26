"""Load the Resource Manager tables for the selected driver tag.

The profile builder runs tools/rm_tables/gen_rm_tables.py to produce
rm_tables.json. Callers must specify the tag used by the image.
"""
from __future__ import annotations

import json
from functools import lru_cache
from pathlib import Path

TABLES_DIR = Path(__file__).resolve().parent / "tables"

# Required keys in the shared profile format. The profile loader rejects
# incomplete documents with PROFILE_INCOMPLETE before decoding any values.
REQUIRED_TABLES = ("memdesc_flags_bit", "address_space", "nvos32_type", "nvos32_attr", "nvos32_attr2", "pte_kind",
                   "rm_default_pte_kind", "pma", "chip_hal", "pmc_boot_42", "pci_config",
                   "busdevice", "gpu_invalid_id", "pci_names", "memdesc_size_max", "pte_array_bound",
                   "rs_unique_handle", "dupcount_rules", "fb_view_classes", "commit", "rm_page_size",
                   "nvoc_class_ids", "gsp_wpr_meta")


def missing_tables(t: dict) -> list[str]:
    """The REQUIRED_TABLES a generated table document lacks, in REQUIRED_TABLES order (empty: complete)."""
    return [k for k in REQUIRED_TABLES if k not in t]


def available_tags() -> list[str]:
    return sorted(p.stem for p in TABLES_DIR.glob("*.json"))


class TagUnsupported(FileNotFoundError):
    """A driver tag with no generated tables: the core does not read it (TAG_UNSUPPORTED). No other tag's tables are
    substituted."""
    code = "TAG_UNSUPPORTED"


def load(tag: str) -> dict:
    """Load RM tables for this driver tag. Activate its matching profile before analysis."""
    from ..profile import active
    p = active(tag)
    return p.table("rm_tables") if p is not None else _load_package(tag)


@lru_cache(maxsize=None)
def _load_package(tag: str) -> dict:
    p = TABLES_DIR / f"{tag}.json"
    if not p.exists():
        raise TagUnsupported(f"TAG_UNSUPPORTED: no RM tables for tag {tag} ({p}; generated tags: "
                             f"{', '.join(available_tags())}). Build a profile of that version from its source "
                             f"(tools/profile/build_profile.py build {tag} --out DIR --dwarf2json PATH --jobs N) and "
                             "give it with --profile-dirs DIR")
    return json.loads(p.read_text())


def kind_family(chip: str | None) -> str:
    """The PTE-kind table a chip decodes with: Hopper and Blackwell (gh100/dev_mmu.h) or Turing to Ada
    (tu102/dev_mmu.h). Unknown or no chip: Turing+."""
    return "hopper+" if chip and chip.upper()[:2] in ("GH", "GB") else "turing+"


def bits(v: int, field) -> int:
    """v[hi:lo] for a generated [hi, lo] field."""
    hi, lo = field
    return (v >> lo) & ((1 << (hi - lo + 1)) - 1)


def load_path(path, tag: str) -> dict:
    """A table generated for `tag` from another place (a profile: nvforensics.profile), refused when it is another
    tag's."""
    t = json.loads(Path(path).read_text())
    if t.get("tag") != tag:
        raise ValueError(f"{path} holds the RM tables of tag {t.get('tag')!r}, not {tag}")
    return t


class RmTables:
    def __init__(self, tag: str, chip: str | None = None, path=None):
        """Read the selected profile's rm_tables.json or an explicit table path for this tag."""
        t = load(tag) if path is None else load_path(path, tag)
        self.tag = tag
        # PTE kind names: the chip's family; with no chip given, Turing+ (every generated tag has it). A chip whose
        # family the tag does not ship (Hopper at 515.105.01) is refused, not named with another family's kinds
        self.kind_family = kind_family(chip)
        if self.kind_family not in t["pte_kind"]:
            raise ValueError(f"tag {tag} ships no {self.kind_family} PTE kinds ({(t.get('absent') or {}).get(f'pte_kind.{self.kind_family}', 'not in its table')}): "
                             f"chip {chip} is not one this driver supports")
        self.aspace = {int(k): v for k, v in t["address_space"].items()}
        self.flag_bit = t["memdesc_flags_bit"]
        self.types = {int(k): v for k, v in t["nvos32_type"].items()}
        self.attr = t["nvos32_attr"]
        self.attr2 = t["nvos32_attr2"]
        self.kinds = {int(k): v for k, v in t["pte_kind"][self.kind_family].items()}
        # every family's kinds (a value an allocation names before its chip is known)
        self.kinds_by_family = {f: {int(k): v for k, v in ks.items()} for f, ks in t["pte_kind"].items()}
        self.default_kind = t["rm_default_pte_kind"]
        self.pma = t.get("pma", {})          # PMA frame map: granularity, MAP_IDX_* (map_defines.h)
        # GPU identity: RM's chip table, register and id layouts, the PCI name tables
        self.chip_hal = t.get("chip_hal", [])
        self.pmc_boot_42 = t.get("pmc_boot_42", {})
        self.pci_config = t.get("pci_config", {})
        self.busdevice = t.get("busdevice", {})
        self.gpu_invalid_id = t.get("gpu_invalid_id")
        self.pci_names = t.get("pci_names", {})
        # Descriptor bounds and resource identifiers vary by driver release.
        self.memdesc_size_max = (t.get("memdesc_size_max") or {}).get("value")
        self.pte_array_bound = t.get("pte_array_bound")    # {"field": "pageArraySize"} or {"rule": "PageCount", ...}
        self.rs_unique_handle = t.get("rs_unique_handle")
        self.dupcount_rules = t.get("dupcount_rules")
        # A framebuffer view can describe existing memory without owning an allocation.
        self.fb_view_classes = t.get("fb_view_classes")
        self.commit = t.get("commit")
        self.rm_page_size = t.get("rm_page_size")          # RM_PAGE_SIZE (rm_page_size.h)
        self.nvoc_class_ids = t.get("nvoc_class_ids")      # {class: __nvoc_class_id_<class>}
        # {GSP_FW_WPR_META_MAGIC, GSP_FW_WPR_META_REVISION, header} (gsp_fw_wpr_meta.h); None in a
        # table generated before them, and a WPR metadata page is then recorded unchecked
        self.gsp_wpr_meta = t.get("gsp_wpr_meta")

    def addr(self, name: str) -> int:
        """NV_ADDRESS_SPACE value of ADDR_<name> in this tag (g_mem_desc_nvoc.h). A tag without that aperture is
        refused by name, never answered with another tag's value."""
        for v, n in self.aspace.items():
            if n == name:
                return v
        raise KeyError(f"ADDR_{name} is not an address space of tag {self.tag} ({sorted(self.aspace.values())})")

    def constant(self, name: str) -> int | None:
        """A named source constant at this tag, as the code takes it: a MEMDESC_FLAGS_* mask (1 << its bit), RM_PAGE_SIZE,
        an ADDR_* address space, a PMA / MAP_IDX_* value, GSP_FW_WPR_META_MAGIC / _REVISION. None when the table has
        no such name (contract `constants:`)."""
        if name in self.flag_bit:
            return 1 << self.flag_bit[name]
        if name == "RM_PAGE_SIZE":
            return self.rm_page_size
        if name.startswith("GSP_FW_WPR_META_"):
            v = (self.gsp_wpr_meta or {}).get(name)
            return v if isinstance(v, int) else None
        if name.startswith("ADDR_"):
            try:
                return self.addr(name[len("ADDR_"):])
            except KeyError:
                return None
        v = self.pma.get(name)
        return v if isinstance(v, int) else None

    def need(self, what: str):
        """A value of this table that the caller cannot do without: refused by name when the table predates it
        (regenerate the tag's table with tools/rm_tables/gen_rm_tables.py)."""
        v = getattr(self, what)
        if v is None:
            raise ValueError(f"the RM tables of tag {self.tag} have no {what}: regenerate them "
                             "(tools/rm_tables/gen_rm_tables.py)")
        return v

    def rm_handle(self, h: int) -> bool:
        """A handle RM generated itself (RS_UNIQUE_HANDLE_BASE .. + RANGE, g_rs_client_nvoc.h), not one a client
        chose."""
        u = self.need("rs_unique_handle")
        return u["base"] <= h < u["base"] + u["range"]

    @property
    def contiguous_mask(self) -> int:
        """1 << MEMDESC_FLAGS_PHYSICALLY_CONTIGUOUS's bit. A table without it is refused by name (instead of a
        bare KeyError deep in the walk)."""
        bit = self.flag_bit.get("MEMDESC_FLAGS_PHYSICALLY_CONTIGUOUS")
        if bit is None:
            raise ValueError(f"tag {self.tag}'s tables have no MEMDESC_FLAGS_PHYSICALLY_CONTIGUOUS (memdesc_flags_bit: "
                             f"{len(self.flag_bit)} flags): the walk cannot tell a contiguous descriptor from a paged "
                             "one; regenerate the tables (tools/rm_tables/gen_rm_tables.py)")
        return 1 << bit

    def aspace_name(self, v: int) -> str:
        return self.aspace.get(v, f"{v:#x}")

    def type_name(self, v: int) -> str:
        return self.types.get(v, f"{v:#x}")

    def kind_name(self, v: int) -> str:
        if v == self.default_kind:
            return "DEFAULT"
        return self.kinds.get(v, f"{v:#x}")

    @staticmethod
    def _field(fields: dict, name: str, v: int) -> tuple[int, str | None]:
        f = fields[name]
        x = (v >> f["lo"]) & ((1 << (f["hi"] - f["lo"] + 1)) - 1)
        names = [k for k, val in f["values"].items() if val == x]
        return x, (names[0] if names else None)

    def attr_field(self, attr: int, name: str) -> tuple[int, str | None]:
        return self._field(self.attr, name, attr)

    def attr2_field(self, attr2: int, name: str) -> tuple[int, str | None]:
        return self._field(self.attr2, name, attr2)

    def bpp(self, attr: int) -> int:
        _, n = self.attr_field(attr, "DEPTH")
        return int(n) if n and n.isdigit() else 0

    def decode_attr(self, attr: int, which: str = "attr") -> dict[str, str | int]:
        fields = self.attr if which == "attr" else self.attr2
        out = {}
        for name in fields:
            x, n = self._field(fields, name, attr)
            if x:
                out[name] = n if n is not None else x
        return out

    # ------------------------------------------------------------------ GPU identity
    def decode_boot42(self, raw: int) -> dict[str, int]:
        """NV_PMC_BOOT_42 (OBJGPU.chipId1, gpu.c:626) by nv_ref.h's fields: architecture, implementation, revisions."""
        return {k.lower(): bits(raw, f) for k, f in self.pmc_boot_42.items()}

    def chip_by_arch_impl(self, arch: int, impl: int) -> str | None:
        """RM's chip table (__nvoc_init_halspec_ChipHal): the chip a PMC_BOOT_42 architecture/implementation names."""
        return next((c["name"] for c in self.chip_hal if (c["arch"], c["impl"]) == (arch, impl)), None)

    def chip_by_hal_var_idx(self, idx: int) -> str | None:
        """The chip whose ChipHal.__nvoc_HalVarIdx is idx (the index __nvoc_init_halspec_ChipHal assigns)."""
        return next((c["name"] for c in self.chip_hal if c["hal_var_idx"] == idx), None)

    def decode_busdevice(self, raw: int) -> dict[str, int]:
        """GPUBUSINFO.nvDomainBusDeviceFunc / PROBEDGPU.gpuDomainBusDevice by NVGPU_BUSDEVICE_* (g_gpu_nvoc.h); the PCI
        function is not encoded (osinit.c nv_encode_pci_info passes pci_info->slot as the device)."""
        return {k.lower(): bits(raw, f) for k, f in self.busdevice.items()}

    def decode_pci_ids(self, id_dword: int | None, subsystem_dword: int | None) -> dict[str, int | None]:
        """OBJGPU.idInfo.PCIDeviceID / PCISubDeviceID hold PCI config dwords 0 and 11 (kern_gpu_gm107.c gpuGetIdInfo
        reads NV_XVE_ID and NV_XVE_SUBSYSTEM; kern_bus_ctrl.c takes the device id with NV_CONFIG_PCI_NV_0_DEVICE_ID)."""
        c = self.pci_config
        return {"vendor": None if id_dword is None else bits(id_dword, c["VENDOR_ID"]),
                "device": None if id_dword is None else bits(id_dword, c["DEVICE_ID"]),
                "subsystem_vendor": None if subsystem_dword is None else bits(subsystem_dword,
                                                                              c["SUBSYSTEM_VENDOR_ID"]),
                "subsystem": None if subsystem_dword is None else bits(subsystem_dword, c["SUBSYSTEM_ID"])}

    def product_name(self, device: int, subsystem_vendor: int | None, subsystem: int | None) -> str | None:
        """rm_get_device_name (osapi.c:3352) over sChipsReleased: a row with zero subsystem ids names the device and the
        scan goes on; a row with the device's subsystem ids wins and ends it. None where RM would say "Unknown" or the
        device id is outside the generated scope (the README's Compatible GPUs ids)."""
        name = None
        for dev, sv, sd, n in self.pci_names.get("rm", []):
            if dev != device:
                continue
            if sv == 0 and sd == 0:
                name = n
                continue
            if (sv, sd) == (subsystem_vendor, subsystem):
                return n
        return name

    def readme_name(self, device: int, subsystem_vendor: int | None, subsystem: int | None) -> str | None:
        """The README's Compatible GPUs row for the device: the one with its subsystem ids if listed, else the one
        with the device id alone, else None (the device is not in the table, or only other subsystems are)."""
        generic = None
        for dev, sv, sd, n in self.pci_names.get("readme", []):
            if dev != device:
                continue
            if sv is None:
                generic = n
            elif (sv, sd) == (subsystem_vendor, subsystem):
                return n
        return generic

    def readme_lists(self, device: int) -> bool:
        return any(r[0] == device for r in self.pci_names.get("readme", []))
