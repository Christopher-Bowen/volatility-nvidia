"""Anomaly codes and explanations shared by the readers and map formats.

    from nvforensics.anomalies import coded
    acq.anomalies.append(coded("ACQ_HOLES_NOT_SCANNED", f"{name}: holes not scanned"))

Each anomaly has a code from CODES and a detail string. as_json writes
both fields to structured output. text formats them for logs. Reading
a legacy detail without an associated code yields UNCODED. See
docs/GPU_MEMORY_MAP.md for the meanings of the codes.
"""
from __future__ import annotations

from typing import Iterable, Mapping

CODES: dict[str, str] = {
    "FB_OWNER_OVERLAP": "distinct kept allocation identities overlap in raw FBMEM descriptor-claim addresses, "
                        "not clipped to framebuffer bounds; ownership follows documented precedence and remains contested",
    "ID_BASE_TRUSTED": "the supplied RM client-list base contradicts the readable image anchor; explicitly trusted",
    "ID_ISF_BUILD_TRUSTED": "the selected ISF's compatible build is unknown or disagrees with the image; explicitly trusted",
    "ID_GMMU_FORMAT_UNVERIFIED": "the image's GMMU format could not be compared with the selected generated decoder",
    "IMAGE_CHECK_UNVERIFIED": "the RAM/kernel/paging checks could not run; no successful comparison is implied",
    # acquisition (nvforensics.acq)
    "ACQ_FILE_NOT_OPENED": "an image file was not opened; its copied range was taken from the manifest, size and "
                           "holes unverified; the file is copied-unverified",
    "ACQ_FILE_MISSING": "an image file the manifest lists is not in the capture directory: its range is absent",
    "ACQ_FILE_SIZE_MISMATCH": "an image file's size differs from its manifest range",
    "ACQ_HOLES_NOT_SCANNED": "the filesystem cannot report an image file's holes; the file is copied-unverified",
    "ACQ_BOUND_MISMATCH": "the last image file does not end at the acquisition bound",
    "ACQ_FILES_DISCONTIGUOUS": "two consecutive image files do not meet",
    "ACQ_GATE_HOLES_DISAGREE": "the manifest's no-holes gate and the hole scan disagree",
    # the RAM image and the kernel ISF (nvforensics.identity)
    "RAM_IMAGE_TRUNCATED": "the RAM image ends inside a segment its own header declares (LiME, or an ELF core's "
                           "program header): what lies past the end reads as unreadable, not as memory",
    "KERNEL_ISF_MISMATCH": "the kernel ISF names another kernel release than the image's uname (or uname does not read "
                           "through it): task names, VMAs and every kernel structure may be read at the wrong layout",
    "KERNEL_PAGING_MISMATCH": "the configured kernel translation layer disagrees with corroborated VMCOREINFO "
                              "paging evidence from the image: kernel/GPU plugin reads are refused",
    # the IOMMU (nvforensics.iommu.vtd)
    "VTD_SEGMENT_UNVERIFIED": "the GPU and DMAR unit cannot be matched to the same PCI segment",
    "VTD_MAPPING_CONFLICT": "competing VT-d translations leave disputed IOVA pages unreadable",
    "VTD_CONTROL_INVALID": "present VT-d root/context controls are invalid or unsupported by the decoder and supply no decoded translation",
    "VTD_ENTRY_INVALID": "large-page VT-d entries set reserved address bits and supply no hardware translation",
    "RM_IOVA_CONFLICT": "competing RM translations cannot establish an IOVA page's physical target",
    "VTD_MODE_UNVERIFIED": "the IOMMU supports scalable mode but its selected mode is unknown; no legacy context "
                           "decode and no pass-through inference through this unit",
    "VTD_MODE_UNSUPPORTED": "the IOMMU uses scalable contexts, which this decoder does not support; no legacy "
                            "decode and no pass-through inference through this unit",
    "VTD_UNIT_UNREADABLE": "a DMAR unit (dmar_drhd_unit / intel_iommu) does not read from the image or its iommu "
                           "pointer is NULL, or the dmar_drhd_units list does not return to its head (the units past "
                           "the break are lost): "
                           "nothing is decoded for it, the VT-d map rests on the units that read, and a pass-through "
                           "route is not taken",
    # the UVA route (plugins/linux/nvidia/adapters.uva_pages)
    "UVA_OUTSIDE_USER": "a GPU virtual address could not be verified as a user address of the selected process",
    "UVA_PAGE_BUDGET": "the UVA route stopped at its page budget (nvforensics.host.uva.UVA_PAGE_BUDGET): the GPU's page "
                       "tables claim more SYS pages than it translates; the pages past it are not listed",
    "UVA_VMA_LIST_CUT": "the process's VMA list does not read past a VMA (Volatility's walk raised): the VMAs before it "
                        "are used, host[].vmas counts them, and a page none of them holds is vma-list-error",
    # RM's physical allocator (nvforensics.vol.pma)
    "PMA_ISF_BITMAP_COUNT": "the ISF's PMA_REGMAP.map holds a different number of bitmaps than the source says",
    "PMA_BITS_UNREAD": "PMA_BITS_PER_PAGE is above 8: the bitmaps beyond the eight the reader holds per frame are not "
                       "read (none of them is a MAP_IDX_* state; one that is refuses the read: PMA_BITS_UNSUPPORTED)",
    "PMA_HEAP_NOT_HEAP": "a pHeap candidate is not a Heap object by its NVOC RTTI",
    "PMA_OTHER_HEAPS": "FBMEM allocations reference more than one Heap; only one is mapped",
    "PMA_NO_HEAP": "no Heap is reachable from an FBMEM memory descriptor",
    "PMA_POINTER_INVALID": "the Heap's pPmaObject (580+) is unreadable, NULL or not a kernel pointer: no PMA is read",
    "PMA_REGSIZE_INVALID": "the PMA's region count is unreadable or out of range",
    "PMA_REGION_REFUSED": "a PMA region was refused (descriptor missing or unreadable, span inconsistent with its "
                          "frames, or frame count out of range); its span, if known, is unknown state",
    "PMA_BITMAP_UNREADABLE": "a region's state bitmap could not be read",
    "PMA_PROTECTED_UNREADABLE": "a region's bProtected byte could not be read",
    "PMA_REGIONS_OVERLAP": "two PMA regions overlap",
    "PMA_FREE_COUNT_MISMATCH": "the saved PMA free-frame counter differs from fully readable, nonoverlapping allocation bitmaps",
    # the RM walk (nvforensics.vol.rmwalk)
    "RM_CAST_FAILED": "one or more objects could not be resolved as a requested NVOC base; resource details and "
                      "ownership may be incomplete (one anomaly per class/base, with the object count in detail)",
    "RM_RESOURCE_LINK_UNVERIFIED": "memory references with contradictory or missing resource/client links "
                                     "are excluded from process attribution",
    "RM_OWNER_UNRESOLVED": "an allocation has only explicitly non-owner references; no holder is promoted to owner "
                           "and its bytes remain unattributed",
    "RM_NO_IOMMU_MAPPINGS": "the ISF has no MEMORY_DESCRIPTOR._pIommuMappings: no SYSMEM descriptor's IOVA runs are "
                            "read (iova_state '' — not known, which is not 'no DMA mapping')",
    "RM_NO_DUP_RING": "the ISF has no Memory.isMemDescOwner or no Memory.dupListItem: RM's owner flag and dup ring "
                      "are not read, so the dup-ring check cannot run",
    "RM_NO_MAP_CHECK": "the ISF has no MapNode.pMap (a release build from 575): no resource node's map back-pointer is "
                       "compared with its client's map (node_map_mismatch: not checked)",
    "RM_PTE_BOUND_FROM_PAGECOUNT": "the tag keeps no MEMORY_DESCRIPTOR.pageArraySize (before 570.133.07): each pteArray "
                                   "walk is bounded by the descriptor's current PageCount (entry 0 when contiguous), "
                                   "the bound memdescCreate allocated, derived from the tag's source",
    # FB views (nvforensics.gpumap.fb_views)
    "FB_VIEW_HOLDER_LIVE": "an FB view (a class the tables list in fb_view_classes) is held by a process the image does "
                           "not show exited: RM's own alias on a boot that process initialised, a process's dup of it "
                           "or its own window on the FB, or a pid reused since; it is counted as a view (owns "
                           "nothing), so read its holders",
    # GPU identity (nvforensics.rm.gpuid)
    "ID_OVERRIDE_TRUSTED": "an override that differs from the image (or the image's disagreeing routes) was used "
                           "under --trust-override",
    "ID_MULTI_GPU_TRUSTED": "several GPUs in the image mapped as one under --trust-override",
    "ID_GMMU_FORMAT_TRUSTED": "the GPU's page-table formats are not the generated format of the chip and tag; "
                              "decoded with it under --trust-override",
    "ID_PROFILE_BY_VERSION_TRUSTED": "the image's NVRM_ID names no build; the named profile (--nvidia-profile) was "
                                     "taken for its version alone under --trust-override",
    # GPU page tables (nvforensics.gmmu)
    "VAS_TABLE_BUDGET": "the page-table walk stopped at its table budget",
    "VAS_DIRECTORY_BIT0": "a directory entry has bit 0 set (a PTE bit) at a directory level",
    "VAS_PTE_NO_ADDRESS": "a PTE's aperture has no address field in this format",
    "VAS_BIG_PAGE_DISAGREE": "the instance blocks of one page directory disagree on the big-page size",
    "VAS_VA_OVERLAP": "the retained candidate contains overlapping VA mappings; ambiguous addresses are refused",
    "VAS_VID_OUTSIDE_FB": "the retained candidate maps VID bytes outside the reported framebuffer",
    "VAS_ROOT_TABLE_CONFLICT": "the candidate root is also a lower-level table in another noncontradictory candidate walk",
    "VAS_MAPPING_BUDGET": "the page-table walk stopped at its mapping budget (fan-out through re-referenced tables)",
    "VAS_TOTAL_BUDGET": "the mapping budget for the whole image was reached; later candidates were not walked",
    "VAS_SYS_DETAIL_BUDGET": "a SYS page-detail budget (one mapping's or the whole image's) was reached; fragmented "
                             "SYS mappings past it are kept without their host pages and counted untranslated",
    "VAS_NO_INSTANCE_BLOCKS": "no instance-block candidate was found (format flag or VA bound filtered: see "
                              "instance_block_filtered)",
    # the object scan (nvforensics.vol.objscan, linux.nvidia.scan; its own JSON, not the map)
    "SCAN_CLASS_LEFT_OUT": "an NVOC class the nvidia module names is not looked for: its class def or castinfo is "
                           "unreadable, its relatives exceed the reader's cap, its castinfo holds no own RTTI, or "
                           "another class has the same anchor (linux.nvidia.scan)",
    "SCAN_ISF_SIZE_DIFFERS": "a class's size in the ISF is not its NVOC_CLASS_INFO.size in the image: its pbase "
                             "layout is not used and its objects are checked by their RTTIs alone "
                             "(linux.nvidia.scan)",
    "SCAN_RTTI_SYMBOL_DIFFERS": "a __nvoc_rtti_<Class>_<Relative> symbol in the nvidia module's table is not the "
                                "address its class's castinfo holds (linux.nvidia.scan)",
    "SCAN_LISTED_NOT_FOUND": "an object the RM walk lists was not found by the object scan (linux.nvidia.scan)",
    "SCAN_DIRECT_MAP_UNKNOWN": "the kernel's direct-map base (page_offset_base) could not be read: an object the walk "
                               "does not list whose pbase pointers all lie past its first page stays anchor-only, and "
                               "a copy is checked on its first page only (linux.nvidia.scan)",
    # inputs from before codes
    "UNCODED": "read from an input written before anomaly codes; the detail is all there is",
}


class Anomaly(str):
    """The detail as a string (so existing readers and log lines keep working), plus its code."""

    code: str

    def __new__(cls, code: str, detail: str):
        if code not in CODES:
            raise ValueError(f"unknown anomaly code {code!r} (register it in nvforensics.anomalies.CODES)")
        s = super().__new__(cls, detail)
        s.code = code
        return s

    def __reduce__(self):
        return (Anomaly, (self.code, str(self)))

    def __copy__(self):
        return self

    def __deepcopy__(self, memo):
        return self


def coded(code: str, detail: str) -> Anomaly:
    return Anomaly(code, detail)


def code_of(a) -> str:
    if isinstance(a, Anomaly):
        return a.code
    if isinstance(a, Mapping):
        return a.get("code", "UNCODED")
    return "UNCODED"


def detail_of(a) -> str:
    return a.get("detail", "") if isinstance(a, Mapping) else str(a)


def text(a) -> str:
    """"CODE: detail" for a log line."""
    return f"{code_of(a)}: {detail_of(a)}"


def as_json(items: Iterable | Mapping | None) -> list[dict]:
    """[{"code", "detail"}] for a list; [{"code", "detail", "count"}] for a {anomaly: count} mapping."""
    if not items:
        return []
    if isinstance(items, Mapping):
        return [{"code": code_of(k), "detail": detail_of(k), "count": v} for k, v in items.items()]
    return [{"code": code_of(a), "detail": detail_of(a)} for a in items]


def from_json(items: Iterable | None) -> list[Anomaly]:
    """Back from as_json (or from a list of plain strings written before codes: UNCODED)."""
    out = []
    for a in items or ():
        if isinstance(a, Mapping):
            code = a.get("code")
            if code in CODES:
                out.append(Anomaly(code, a.get("detail", "")))
            else:                                   # the unknown code stays in the text
                out.append(Anomaly("UNCODED", f"unregistered code {code!r}: {a.get('detail', '')}"))
        else:
            out.append(Anomaly("UNCODED", str(a)))
    return out


def counts(items: Iterable | Mapping | None) -> dict[str, int]:
    """{code: n} (a mapping's counts are summed)."""
    out: dict[str, int] = {}
    if isinstance(items, Mapping):
        for k, v in items.items():
            out[code_of(k)] = out.get(code_of(k), 0) + v
    else:
        for a in items or ():
            out[code_of(a)] = out.get(code_of(a), 0) + 1
    return dict(sorted(out.items()))


def page_size_conflict(space: dict) -> bool:
    """Recognize a disputed root in a live walk, a GPU map or a legacy JSON export.

    Legacy VA-space JSON serialized the text of an anomaly as a dict key, losing its code.
    Those records may include the page size chosen from the first block and speculative mappings.
    """
    return any(code_of(a) == "VAS_BIG_PAGE_DISAGREE" or
               detail_of(a) in ("VAS_BIG_PAGE_DISAGREE", "instance blocks disagree on the big-page size")
               for a in space.get("anomalies") or ())
