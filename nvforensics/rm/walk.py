"""Store Resource Manager clients, resource references and memory descriptors.

nvforensics.vol.rmwalk reads the image through Volatility and uses
nvforensics.vol.nvoc to identify each object's class. The selected
driver profile supplies aperture values, flag bits and descriptor bounds.

These records retain the raw values and their physical and IOMMU ranges.
The render module supplies display names and supports v17 CSV compatibility.
"""
from __future__ import annotations

import collections
from dataclasses import asdict, dataclass, field


from .. import anomalies
from ..addr import canon

MASK48 = (1 << 48) - 1
# These classes have page arrays (osmemdesc.c and gpu_user_shared_data.c).
# Retain their placement in the walk and mark rows for the v17 CSV view.
NO_PTEARRAY = frozenset({"OsDescMemory", "GpuUserSharedData"})


def vptr(raw: int) -> int:
    """A pointer member as v17 saw it: Volatility masks Pointer values to 48 bits; v17 re-canonicalised them."""
    return canon(raw & MASK48)


class Unreadable(Exception):
    pass


class PastArray(Exception):
    """The walk would read entries the array does not have: refused, not read (not unreadable either).

    pteArray: RM bounds every access by the descriptor's own pageArraySize (mem_desc.c:3096-3100 memdescGetPte: "Since
    Pagecount is not accurate in some cases, verify that we are not performing accesses past the allocated page array
    size"); memdescCreate sets it to 1 (contiguous) or PageCount + 1, and allocates no descriptor over the tag's size
    limit (mem_desc.c:329-333), so a larger pageArraySize is not a live descriptor's. iovaArray: sized by the
    descriptor's PageCount when the mapping is made (io_vaspace.c _iovaspaceCreateMappingDataFromMemDesc: one entry,
    or PageCount when not contiguous)."""

    def __init__(self, why: str):
        super().__init__(why)
        self.why = why


@dataclass
class MemInfo:
    """v17's per-row memory dict, with raw values in place of names.

    aspace: "" not a Memory object (or cast unresolved) | "NULL" pMemDesc NULL | "?" Memory/memdesc unreadable |
            int raw NV_ADDRESS_SPACE.
    pte: "" not attempted | "?" pteArray walk failed (memory unreadable) | "past_array" the walk needs entries past
         the descriptor's pageArraySize, or the pageArraySize is over what memdescCreate allocates (refused, not read:
         PastArray; pte_note says which) | "ok" runs valid | "-" a v17 row with no placement (only from an imported
         v17 CSV). The walker marks rows omitted by v17 with v17_skip. The v17
         renderer prints "?" above legacy_v17.V17_MAX_PTES entries.
    type/attr_dec are set together (v17 decoded Type, Bpp, Layout, Compr before reading Pitch and storing Attr).
    """
    aspace: int | str = ""
    size: int = 0
    type: int | None = None
    attr_dec: int | None = None
    pitch: int = 0
    attr: int = 0
    attr2: int = 0
    kind: int | None = None
    pte: str = ""
    pages: int = 0
    runs: list = field(default_factory=list)
    iova: list | None = None          # SYSMEM only (when pte == "ok"): IOMMU runs
    pte_note: str = ""                # what the pteArray walk met, "; "-joined: "stopped at a zero entry (page i of
                                      # n)", "pageArrayGranularity 0 (freed or garbage): RM_PAGE_SIZE (4 KiB) taken",
                                      # "reads n entries, RM's PageCount is m"
    iova_state: str = ""              # "" | "none" (no IOMMU mapping) | "ok" | "?" (unreadable) | "past_array" (the
                                      # walk needs entries past the descriptor's PageCount, which sized iovaArray:
                                      # refused, not read); a descriptor the pte walk refused has no IOVA walk
    iova_note: str = ""               # "" | "stopped at a zero entry (page i of n)": the IOVA walk ended early
    page_count: int | None = None     # MEMORY_DESCRIPTOR.PageCount as RM keeps it (reported; see WalkStats)
    page_array_size: int | None = None  # MEMORY_DESCRIPTOR.pageArraySize: the pteArray's entries (the walk's bound)
    pte_entries: int | None = None    # the pteArray entries the walk needs (1 when contiguous); set when it got that
                                      # far, read or refused
    memdesc: int = 0                  # MEMORY_DESCRIPTOR VA (0: none / not read). A dup'd Memory object shares its
                                      # source's memdesc (mem.c memCopyConstruct: memdescAddRef, DupCount++)
    memdesc_root: int = 0             # top of the _pParentDescriptor chain (a sub-memdesc describes its parent's
                                      # pages): the allocation's identity; == memdesc for a memdesc with no parent
    memdesc_root_verified: bool | None = None  # None: legacy input; False: chain stopped before a null parent
    dup_count: int | None = None      # MEMORY_DESCRIPTOR.DupCount
    memory_obj: int = 0               # the Memory object's VA (the base dupListItem links point at)
    memdesc_owner: bool | None = None  # Memory.isMemDescOwner: TRUE for the object that constructed on the memdesc
                                      # (memConstructCommon), FALSE for a dup (memCopyConstruct); passes to the next
                                      # in the ring when the owner is destroyed (mem.c memDestructCommon)
    dup_next: int | None = None       # Memory.dupListItem.pNext / pPrev: the circular list of the Memory objects
    dup_prev: int | None = None       # dup'd from one construction (0 = never linked: memConstructCommon left early)
    v17_skip: bool = False            # a class v17 read no pteArray for (NO_PTEARRAY): read here, rendered as v17 did

    gpu: dict | None = None          # descriptor residency and Memory reference GPU; raw image pointers, not ordinals
    gpu_iova: dict | None = None     # selected I/O address-space route, with list coverage/refusal evidence

    resource_link_verified: bool | None = None  # None for imported records without reciprocal links

    @property
    def attributable(self) -> bool:
        """A failed observed link or ancestry never licenses process attribution."""
        return self.resource_link_verified is not False and self.memdesc_root_verified is not False

    @property
    def phys(self) -> int:
        return self.runs[0][0] if self.pte == "ok" and self.runs else 0


@dataclass
class RefRow:
    base: int                 # MapNode VA
    h_resource: int
    parent: int               # pParentRef->hResource, 0 if none/unreadable
    class_id: int
    p_resource: int
    mem: MemInfo
    class_name: str = ""      # from the object's RTTI (filled for every row of a class once any object resolves)
    src: str = "tree"


@dataclass
class ClientRec:
    rm: int                   # RmClient VA (list node + 0x18)
    rs: int                   # RsClient base VA (RmClient + __nvoc_base_RsClient)
    proc: str
    thread: str
    pid: int
    h_client: int
    rows: list[RefRow] = field(default_factory=list)


@dataclass
class WalkStats:
    clients: int = 0
    refs: int = 0
    nodes_unmapped: int = 0
    nodes_unreadable: int = 0
    cycles: int = 0
    pruned: int = 0
    root_parent_nonnull: int = 0
    key_mismatch: int = 0
    pte_short: int = 0                # pteArray walks that stopped at a zero entry before the last page
    pte_past_array: int = 0           # pteArray walks refused: entries past pageArraySize, or a pageArraySize over
                                      # what memdescCreate allocates (pte "past_array")
    pte_unreadable: int = 0           # pteArray walks that met an unreadable page (pte "?")
    iova_short: int = 0               # IOVA walks that stopped at a zero entry before the last page
    gran_zero: int = 0                # memdescs with pageArrayGranularity 0 (a live one has one): RM_PAGE_SIZE taken
    pagecount_exceeded: int = 0       # paged memdescs whose walk reads more entries than RM's PageCount
    iova_unreadable: int = 0
    iova_past_array: int = 0          # IOVA walks refused: entries past the PageCount that sized iovaArray
    parent_unreadable: int = 0        # pParentRef set but its hResource unreadable (Parent printed as 0x0, as v17)
    node_map_mismatch: int = 0        # MapNode.pMap is not the client's resource map
    node_offset_mismatch: int = 0     # a client's resource map nodeOffset is not -sizeof(MapNode) (not non-intrusive)
    memdesc_parent_loop: int = 0      # a _pParentDescriptor chain that comes back on itself
    memdesc_parent_chain_cut: int = 0
    memdesc_parent_unreadable: int = 0
    client_duplicate: int = 0         # client-list nodes carrying an RmClient already walked: not re-walked
    list_node_offset_mismatch: int = 0  # the client list's nodeOffset is not -sizeof(ListNode) (list.c:44)
    list_count_mismatch: int = 0      # the client list's count is not the nodes the walk followed (it did not stop)
    map_count_mismatch: int = 0       # clients whose resource map count is not the refs the walk found
    rtti_mismatch: int = 0            # objects whose own RTTI is not their class's (freed and reused?): not cast
    nvoc_relatives_cut: int = 0       # classes with more NVOC relatives than the cast reads
    anomalies: list = field(default_factory=list)     # coded: what the layout does not let the walk read
    stopped: str = ""
    warnings: list = field(default_factory=list)      # the first 200
    warnings_more: int = 0                            # warnings past the first 200

    INTEGRITY = ("nodes_unmapped", "nodes_unreadable", "cycles", "pruned", "root_parent_nonnull", "key_mismatch",
                 "pte_short", "pte_past_array", "pte_unreadable", "iova_short", "gran_zero", "pagecount_exceeded",
                 "iova_unreadable", "iova_past_array", "parent_unreadable", "node_map_mismatch", "node_offset_mismatch",
                 "memdesc_parent_loop", "memdesc_parent_chain_cut", "memdesc_parent_unreadable",
                 "client_duplicate", "list_node_offset_mismatch", "list_count_mismatch",
                 "map_count_mismatch", "rtti_mismatch", "nvoc_relatives_cut")

    def flags(self) -> dict:
        """The nonzero integrity counters: what a reader of the walk should know did not go as the layout says."""
        return {k: getattr(self, k) for k in self.INTEGRITY if getattr(self, k)}


# ---------------------------------------------------------------------- serialisation
SCHEMA = "nvforensics-rm-walk/1"


def to_json(clients: list[ClientRec], stats: WalkStats, nvoc, meta: dict) -> dict:
    """nvoc: the walker's nvforensics.vol.nvoc.Nvoc (its classes, cast failures, disagreements)."""
    return {
        "schema": SCHEMA,
        **meta,
        "stats": {**asdict(stats), "anomalies": anomalies.as_json(stats.anomalies)},
        "classes": {f"{cid:#x}": {"name": ci.name, "size": ci.size, "rs_off": ci.rs_off, "how": ci.how}
                    for cid, ci in sorted(nvoc.classes.items())},
        "cast_failures": [{"class_id": f"{cid:#x}", "base": b, "objects": n}
                          for (cid, b), n in sorted(nvoc.failures.items())],
        "nvoc_disagree": [{"name": nm, "base": base, "image_off": a, "isf_off": b, "n": n}
                          for (nm, base, a, b), n in sorted(nvoc.disagree.items(), key=lambda kv: repr(kv[0]))],
        "rtti_mismatch": [{"class_id": f"{cid:#x}", "base": b, "objects": n}
                          for (cid, b), n in sorted(nvoc.rtti_mismatch.items())],
        "relatives_cut": {f"{cid:#x}": n for cid, n in sorted(nvoc.relatives_cut.items())},
        "clients": [asdict(c) for c in clients],
    }


def from_json(d: dict) -> list[ClientRec]:
    if d.get("schema") != SCHEMA:
        raise ValueError(f"not an {SCHEMA} document")
    out = []
    for c in d["clients"]:
        rows = []
        for r in c["rows"]:
            m = dict(r["mem"])
            m["runs"] = [tuple(x) for x in m["runs"]]
            if m["iova"] is not None:
                m["iova"] = [tuple(x) for x in m["iova"]]
            rows.append(RefRow(**{**r, "mem": MemInfo(**m)}))
        out.append(ClientRec(**{**c, "rows": rows}))
    return out


def run_counts(clients: list[ClientRec]) -> dict:
    """Small summary for logs: rows by aperture."""
    by = collections.Counter()
    for c in clients:
        for r in c.rows:
            by[str(r.mem.aspace)] += 1
    return dict(sorted(by.items()))
