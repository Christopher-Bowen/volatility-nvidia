# GpuMemoryMap v1

The `Map` plugin writes one JSON document per selected GPU. It records the addresses, allocations,
client associations and diagnostics the plugins can recover from the images. The
[schema](../nvforensics/schema/gpu_memory_map.v1.json) uses JSON Schema 2020-12.
`nvforensics.schema` provides validation, normalisation and comparison.

The schema identifier is `urn:uuid:ae7919a9-2492-44fc-92f7-9d97e35ad9fb`. It is independent
of the download location. If a validator caches schemas by URI, register the bundled JSON
under this identifier. The map's `schema` and `version` fields remain `"nvforensics/gpu-memory-map"`
and `1.0.0`. The Python package has a separate version number.

Prepare the [case workspace](INSTALL.md#case-workspace) outside the source checkout.
Set `PROFILE` to the [generated profile directory](INSTALL.md#prepare-a-driver-profile)
and `BASE` to the RM list address reported by [Info](plugins/info.md).
For one GPU and a flat VRAM image starting at framebuffer offset zero, run the following.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" linux.nvidia.map.Map \
    --nvidia-profile "$PROFILE" --base "$BASE" --vram "$VRAM@0"
nvf-map-check validate "$OUT/nvidia_map.json.gz"
```

To compare with an earlier map of the same images, use
`nvf-map-check compare "$CASE_DIR/previous/nvidia_map.json.gz" "$OUT/nvidia_map.json.gz"`.
Treat comparisons and maps as sensitive case data. Even a normalised map can identify processes
and physical addresses.

The plugin and its options: [plugins/map.md](plugins/map.md). The commands: [CLI.md](CLI.md).

## Conventions

- Addresses, handles, class ids and attribute words are lower-case hex strings (`"0x10000000"`): 64-bit kernel
  addresses do not survive JSON readers that use doubles. Sizes and counts are integers.
- Raw values and names travel together: `aperture` / `aperture_raw`, `type` / `type_raw`, `pte_kind` /
  `pte_kind_raw`. Names come from the profile's `rm_tables.json`. Class names come from each object's NVOC RTTI.
- Nothing is filled in. A field the walk could not read is `null` or carries the walk's status (`pte_walk`: `ok`,
  `-` a row the legacy format gave no placement (maps made from legacy input only; the walk reads every class),
  `?` walk failed, `past_array` refused because the walk would read past the descriptor's own pteArray,
  `""` not attempted; `aperture` `NULL` / `?`). Unattributed VID
  bytes are reported as `UNATTRIBUTED`, never assigned to a client.
- `.json.gz` is written with `mtime=0`, so the same map gives the same bytes.

## Sections

| section | what | from |
|---|---|---|
| `capture` | id, RAM image path/size, VRAM path and acquired regions, driver tag, GPU chip and FB size, kernel DTB/KASLR | inputs; tag, chip and FB size from the image, or an override |
| `producer` | tool, version, git commit with `dirty` and `diff_sha256` (the tree it ran from), ISF hashes, options, seconds; `identity`: where the tag, chip, FB size, bus and devfn came from (image / override / trusted override), anomalies, the GPU's identity by route | run (dropped by `normalise`) |
| `clients` | per RM client: handle, pid (ProcID = tgid), process (leader comm or `(exited)`), thread (creating thread's comm), RmClient/RsClient VAs, ref count | RM walk |
| `resources` | every RsResourceRef, in tree order: handles, parent, class id + name, MapNode and pResource VAs, `tree` / `tree-freed`; `memory` for Memory objects (aperture, size, NVOS32 type/attr/attr2 + decode, pitch, PTE kind, physical runs, IOMMU runs, and what the walk met: `pte_walk`/`pte_note`, `iova_state`/`iova_note`, RM's `page_count` and `page_array_size`) | RM walk |
| `attribution` | the FB-owner rule and how many FBMEM references it kept (one owner per allocation) and dropped (folded dup references, UVM `0xcaf…` mirrors among them); `fb_views` (only when there is one): FB allocations held only by objects of a class whose constructor describes FB without allocating it (the tag's `fb_view_classes`, generated from the source: PhysicalMemory at every supported tag). A view is not an owner: no FB owner, overlap, per-client sum or PMA check counts it | RM walk + tables |
| `va_spaces` | per PDB: instance blocks, owner, bytes per owner, level/PTE counters, `missing` reads, kinds, VID/SYS totals, SYS translated, VA range, every mapping (VA, size, aperture, PA, kind, flags, host `phys` for SYS, FB `owner` for VID); `view`: the FB view whose runs the space's VID mappings cover exactly, each byte once, and then `owner` is the view's client | VRAM page tables + IOVA map |
| `instance_block_candidates`, `rejected_candidates` | the instance-block sweep's totals and why candidates were rejected | VRAM |
| `iommu.vtd` | the GPU's VT-d context (unit, DID, levels, SLPTPTR, TT, SMTS) and every IOVA→physical run | RAM |
| `iommu.rm_map` | RM's own IOVA map: SYSMEM objects with `_pIommuMappings`, pages | RM walk |
| `host` | per `--uva-pid`: that process's VA space, every SYS page through its page tables or file page cache (route per page), route counts, VMA count | RAM |
| `checks` | the three-way comparison (hardware IOMMU vs RM map vs CPU route: report lines plus numbers), per-space SYS coverage, total `missing`; `rm_walk`: the RM walk's integrity counters | derived |

## Structural process association

`va_spaces[].process_association` is the process interface for newly analysed
maps. Its schema is `nvforensics-process-association/0.2`. The old `owner` label
remains a heuristic based on mapped allocation bytes (or an FB view); per-mapping
allocation owners and `owners_bytes` keep their existing meaning. A structural
process link does not establish exclusive allocation ownership, the initiating
actor, command execution or historical order.

The map adapter reuses the current RM walker, client records and framebuffer.
It requires the supported hardware/ISF layout, reciprocal resource/reference/client
back-pointers, matching handles/class/map key, and channel/client PID agreement,
a pVAS identity and a readable referenced VID instance descriptor. Base and
selected-subcontext PDBs must be readable and have ATS **explicitly false**;
missing, null, numeric zero or enabled ATS cannot verify a link. Selected
subcontexts additionally need a valid format/index. PDB address and aperture
identify the matching space. This path reads bounded channel/instance metadata,
without RAMFC/pushbuffer decoding or joining saved files from other analyses.

Each association contains `status`, `pid`, `process`, `pids`, `source`, `reason`,
`heuristic`, `inventory_complete`, `route` and deterministic deduplicated
`witnesses`. Each witness also retains the local `resource_link` checks and
reference/resource/client addresses. An available `MapNode.pMap` must match;
its absence in a supported driver layout is explicit. Witnesses preserve the
channel/client/resource, ChID, pVAS, FIFO/instance descriptor, slot, base versus
selected-subcontext role, selected index, PDB/aperture and disabled ATS.

- `resolved`: exactly one observed verified PID in a complete supported inventory.
- `partial`: exactly one observed verified PID, but enumeration is incomplete.
  Top-level `pid` and `process` remain null; `inventory_complete` is false.
  The explicit `route` has basis `verified_observed_link` and may supply a CPU
  comparison target. This does not establish exhaustive uniqueness or ownership.
- `ambiguous`: multiple observed verified PIDs; `pid`, `process` and `route`
  are null, regardless of inventory completeness. All verified witnesses remain.
- `unresolved`: no verified local link or unsupported layout/hardware; no route.

`rm_walk_incomplete` still records stopped/pruned walks and integrity failures
in node/client/map/parent/RTTI linkage. All existing RM diagnostics remain.
An unrelated damaged resource does not invalidate reciprocal channel links;
a damaged channel resource/client link is refused. No process is inferred from
allocation labels to fill a missing link.

`heuristic` preserves the old label and compares it with the structural result:
`agree`, `disagree`, `heuristic_unknown`, `multiple_structural_pids` or `unresolved`.
`attribution.process_association` records driver/chip, inventory status/cut,
channel and per-space counts, comparisons and refusal counts. A process name
can be unknown or exited even when a PID link is resolved.

Automatic UVA selection and CLI process targets use verified live routes from
resolved or partial associations. CLI space labels mark partial inventories.
An explicit unresolved/ambiguous association does not fall back to `owner`.
Selecting a PDB for a PID also requires a unique space and refuses aperture
collisions. These rules apply to explicit `--uva-pid` map requests as well as
automatic selection. Old inputs without any association field retain their
legacy selection behavior; mixed inputs cannot revive a legacy-only UVA target.

A map assembled from legacy-format artifacts instead of the images carries
unresolved `legacy_import_unverified` associations: CSV/JSON artifacts cannot
revalidate the same-analysis channel provenance. Partial links must not be
mistaken for a complete unique-process inventory.

## Normalisation

`schema.normalise` drops `producer` and the input paths, and orders `clients`, `resources`, `va_spaces` (and their
`mappings`) and `host` pages by key. `nvf-map-check compare` compares the remaining fields in normalised maps.
A match cannot verify the contents of omitted or ignored fields.
**Keep normalised maps private.** Free text such as anomaly details may still contain
case identifiers, filenames and process names. Use invented data in public bug reports.

## Records

SYS `pages` and `translated` use 4 KiB units, including the translated
pages of a partially translated mapping. `mappings` and `translated_mappings`
count mappings. Recomputing counts from a saved report does not independently
verify its translations.

VID mappings crossing owner boundaries carry `owner_ranges`, a physical-byte
partition with null owners for gaps. A single `owner` is emitted only when the
whole mapping belongs to it. `owners_bytes` counts intersections, with overlapping
ranges using the existing last-sorted-range precedence; `FB_OWNER_OVERLAP` flags
distinct-root contested bytes in the map and aggregate checks. Additional overlap
checks remain separate. `vid_owner_straddles` counts mappings with more than one
attributed part. The `gmmu` plugin retains one row per PTE and labels a mapping
`MIXED` when it spans allocations or owned/unowned gaps.

An explicit false `Memory.isMemDescOwner` flag is never treated as missing metadata. If only non-owner references
survive, the allocation contributes no owner range (`RM_OWNER_UNRESOLVED`, with the allocation count in its detail), while
its readable resource records remain present. An unresolved NVOC cast emits `RM_CAST_FAILED` in
`checks.rm_walk.anomalies` and `checks.anomalies`, including with `--no-legacy`. Rule-based attribution remains
available only for references whose owner flag was not read; it is an inference, not an observed RM owner.

References with the same verified root allocation retain the union of their observed physical ranges.
Selecting an owner reference does not discard a sibling descriptor's readable placement. Existing owner
selection and ambiguity counters still apply; explicit non-owner references are never promoted to owners.

Memory references need a reciprocal resource and client link for process attribution.
A failed link leaves the observed memory row and the raw driver owner flag in the map,
with `resource_link_verified` set to false. Client byte totals and framebuffer owners
exclude these references and failed descriptor chains. The CSV cannot express these
checks, so it marks placement unknown. An unverified parent chain also blocks instance
framebuffer reads. A separately verified channel keeps its own process link.

`checks.three_way.vtd.complete` records the hardware coverage used by the comparison. When it is false or null, omitted pages count as `unverified` and `absent` is zero. Agreements and disagreements still describe observed mappings. Old reports without completeness metadata cannot establish absence.

`checks.three_way.uva_by_pid` holds a comparison for each host PID. `uva` and
`uva_by_route` sum process-page observations, so a page shared by two processes is
compared twice and a disagreement cannot be overwritten by another PID's result.
`cpu_route.compared_pids` names the attempted routes, including empty ones; inspect
each PID's `in_vtd` for the number actually compared. The singular `compared_pid`
is null unless there is exactly one route. `memdesc_root_verified: false` marks a
parent chain that did not reach a null parent; the original descriptor is retained,
not a purported root at the last readable link, and the allocation's identity is
then uncertain.

`nvf-map-check record` runs a record file: expected numbers stated as checks over one or more maps (YAML, or a JSON
twin of the same content where PyYAML is not installed). A comparison tests the fields a record states; it is not a
verification of fields it leaves out or that `--ignore` drops.

A page directory is identified by both its numeric base and its aperture. For example, to check VID
mappings reached through a coherent system-memory root, set `pdb` to the base, `pdb_aperture` to
`SYS_COH` and `ap` to `VID` in the `mappings` measure. All root-specific measures accept
`pdb_aperture`. A bare PDB must identify a unique root and the aperture must agree across compared
states. When two roots have the same numeric base, `va_spaces` and `sys_coverage` use qualified keys
such as `0x10000@VID` and `0x10000@SYS_COH`. The total includes both roots. Repeated copies of the
same root are an error.

If instance blocks for a single root disagree on the big-page size, the map retains their addresses and
reports `VAS_BIG_PAGE_DISAGREE`, a null page size and `complete: false`. The walker produces no mappings
for this root. Treat the counts as unavailable. An empty mapping list here cannot establish that no
pages were mapped. Layer replay and checks that require a walk refuse this root, including older maps
that recorded a chosen size alongside the conflict.

## Versioning

`version` follows semantic versioning. The public 1.0.0 contract covers the fields
documented here. Adding an optional field requires a minor version change.
Removing or retyping a field or changing a documented convention requires a new
major version and schema file. Use `gpu_memory_map.v1.json` for the 1.x series.

## Refusals

A run that cannot read what it was asked to read refuses: it writes no map or view and the error names the reason.
The refusals below carry a code at the start of the message:

- **PROFILE_MISMATCH / PROFILE_BY_VERSION / PROFILE_NOT_FOUND / PROFILE_AMBIGUOUS** (refused as `PROFILE_REFUSED`) —
  use `--nvidia-profile DIR` for one build or `--profile-dirs DIR` to search child directories for a single
  matching profile. Missing, damaged, conflicting and ambiguous profiles can all prevent analysis.
  [Generate a matching profile](../tools/profile/README.md) from the exact open-driver release.
  A named profile and `--nvidia-isf` cannot be combined. If the image has no readable build key,
  a version-only selection requires explicit trust and records `ID_PROFILE_BY_VERSION_TRUSTED`.
  The `Info` plugin reports the reason for refusal. Other RM plugins raise
  `nvforensics.rm.gpuid.ProfileRefused`, an IdentityError.

- **DRIVER_NOT_SUPPORTED** — the image runs NVIDIA's closed kernel module: its `NVRM_ID` says "NVIDIA UNIX <arch>
  Kernel Module", where the open modules say "NVIDIA UNIX Open Kernel Module for <arch>". The core reads the open
  modules only (their source gives the ISF and the tables), so nothing is read and no option settles, overrides
  included. `linux.nvidia.info` shows the build (`driver.build`) and refuses nothing.
  `nvforensics.rm.gpuid.DriverUnsupported`, an IdentityError. See [LIMITS.md](LIMITS.md).

- **TAG_UNSUPPORTED** — the required tables for the driver tag are unavailable. Supply a complete
  matching profile, including `rm_tables.json` and `gmmu_formats.json`. The reader cannot substitute
  tables from another release. `nvforensics.rm.tables.TagUnsupported`, a FileNotFoundError.

- **LAYOUT_UNSUPPORTED** — the tag's layout, in the ISF the run reads, breaks an item a reader uses: a contract item
  that is changed or a required one that is missing in the reader's sections (`nvforensics/layout.py`: the RM walk,
  the PMA, the OBJGPU identity reads). The message names every such item.
  Use the [compatibility guide](../compat/compat.md) to inspect the affected reader.
  An identity-layout failure still permits views that do not need GPU identity, such as
  `clients` and the diagnostic `info` view. Maps and explicit GPU selections require a complete driver inventory;
  missing identity reads refuse with `GPU_INVENTORY_UNVERIFIED`, even with overrides. `linux.nvidia.facts` reads
  OBJGPU, the FB region table and the Heap itself, so it takes the identity and PMA gates first and refuses.
  `nvforensics.layout.LayoutUnsupported`, a ValueError.

- **ISF_MISMATCH** — a contract item's observed layout differs from the profile's reference in
  `layout.json`. The message names the differing items (eight per section, the rest counted).
  `nvforensics.layout.IsfMismatch`, a ValueError. `linux.nvidia.info` shows the comparison
  (`isf.tag_layout`) and which readers would run (`isf.reads.*`) without refusing.

- **PMA_BITS_UNSUPPORTED / PMA_ROUTE_UNKNOWN** (the PMA reader, `nvforensics/vol/pma.py`) — the tag keeps more than
  eight PMA state bits per frame and names a state beyond the eight the reader holds (more bits that name nothing it
  needs are read past with the anomaly `PMA_BITS_UNREAD`); or the Heap has neither PMA route the reader knows (the
  embedded `pmaObject` to 575, `pPmaObject` from 580), which only a run past the layout gate can reach (the gate
  refuses it first). A ValueError: the run that reads the PMA ends with it.

## Anomaly codes

Every anomaly the core reports carries one of these codes (registry `nvforensics.anomalies.CODES`; a code not in the
registry is refused when the anomaly is made). The detail is worded for a reader and is not part of the contract;
the code is.

| code | meaning |
|---|---|
| `FB_OWNER_OVERLAP` | distinct kept allocation identities overlap in raw FBMEM descriptor-claim addresses for the selected GPU; the unique address-byte count is not clipped to framebuffer bounds, so malformed out-of-bounds claims are included; bounded FB accounting is separately reported by `fbmap.checks.owner_overlap_bytes`; same-root duplicate references count once and existing range precedence remains |
| `ID_BASE_TRUSTED` | the supplied RM base contradicts the readable module anchor and was explicitly trusted; both values are retained |
| `ID_ISF_BUILD_TRUSTED` | standalone ISF build compatibility is unknown or contradicts the image; explicitly trusted |
| `ID_GMMU_FORMAT_UNVERIFIED` | the image GMMU-format comparison could not be performed; the selected format is not corroborated by this check |
| `IMAGE_CHECK_UNVERIFIED` | the image-check reader failed; the exception is recorded and those checks are not compared |
| `ACQ_FILE_NOT_OPENED` | an image file was not opened; its copied range was taken from the manifest, size and holes unverified; the file is copied-unverified |
| `ACQ_FILE_MISSING` | an image file the manifest lists is not in the capture directory: its range is absent |
| `ACQ_FILE_SIZE_MISMATCH` | an image file's size differs from its manifest range |
| `ACQ_HOLES_NOT_SCANNED` | the filesystem cannot report an image file's holes; the file is copied-unverified |
| `ACQ_BOUND_MISMATCH` | the last image file does not end at the acquisition bound |
| `ACQ_FILES_DISCONTIGUOUS` | two consecutive image files do not meet |
| `ACQ_GATE_HOLES_DISAGREE` | the manifest's no-holes gate and the hole scan disagree |
| `RAM_IMAGE_TRUNCATED` | the RAM image ends inside a segment its own header declares (LiME, or an ELF core's program header): what lies past the end reads as unreadable, not as memory |
| `KERNEL_ISF_MISMATCH` | the kernel ISF names another kernel release than the image's uname (or uname does not read through it): task names, VMAs and every kernel structure may be read at the wrong layout |
| `KERNEL_PAGING_MISMATCH` | the configured kernel translation layer disagrees with corroborated VMCOREINFO paging evidence from the image: kernel/GPU plugin reads are refused |
| `VTD_SEGMENT_UNVERIFIED` | The device and DMAR unit cannot be matched to the same PCI segment. The unmatched unit contributes no translation. |
| `VTD_MAPPING_CONFLICT` | Multiple hardware mappings disagree. No source can translate the disputed pages. |
| `VTD_CONTROL_INVALID` | A present legacy VT-d root/context has reserved bits, a reserved TT/AW encoding, a translation type unsupported by its captured ECAP, or a controlling pointer wider than this decoder supports. It supplies no decoded translation or identity SYS authority. The pointer-width refusal does not assert an unmeasured HAW-dependent hardware fault. Valid independent translating contexts remain usable, but coverage is incomplete. The diagnostic counts occurrences and retains at most 20 examples. Missing control bytes are reported as unreadable evidence instead. |
| `VTD_ENTRY_INVALID` | A 2 MiB or 1 GiB VT-d leaf sets reserved address bits. Its range supplies no hardware translation; valid neighboring leaves remain usable and RM fallback is unchanged. The diagnostic gives the occurrence count and up to 20 entry addresses, levels and raw values. |
| `RM_IOVA_CONFLICT` | Multiple RM mappings disagree. Only a unique hardware translation can resolve these pages. |
| `VTD_MODE_UNVERIFIED` | a scalable-capable unit has unknown active mode; no legacy context or physical pass-through is inferred from it |
| `VTD_MODE_UNSUPPORTED` | a unit uses unsupported scalable mode; it remains undecided and cannot authorize physical pass-through |
| `VTD_UNIT_UNREADABLE` | a DMAR unit (dmar_drhd_unit / intel_iommu) does not read from the image or its iommu pointer is NULL, or the dmar_drhd_units list does not return to its head: nothing is decoded for it, the VT-d map rests on the units that read, and a pass-through route is not taken (top-level `anomalies`, facts' `vtd.units_unreadable`) |
| `UVA_OUTSIDE_USER` | A GPU address falls outside the process user range or its paging width is unknown. The route is `outside-user-range` and supplies no physical address for comparison. |
| `UVA_PAGE_BUDGET` | the UVA route stopped at its page budget (`nvforensics.host.uva.UVA_PAGE_BUDGET`, 262,144 pages for the whole map): the GPU's page tables claim more SYS pages than it translates; the pages past it are not listed in `host[].pages` (top-level `anomalies`) |
| `UVA_VMA_LIST_CUT` | the process's VMA list does not read past a VMA (Volatility's walk raised): the VMAs before it are used, `host[].vmas` counts them, and a page none of them holds is `vma-list-error:` (top-level `anomalies`) |
| `PMA_ISF_BITMAP_COUNT` | the ISF's PMA_REGMAP.map holds a different number of bitmaps than the source says |
| `PMA_BITS_UNREAD` | `PMA_BITS_PER_PAGE` is above 8: the bitmaps beyond the eight the reader holds per frame are not read (none names a `MAP_IDX_*` state; one that does refuses the read by name, `PMA_BITS_UNSUPPORTED`) |
| `PMA_HEAP_NOT_HEAP` | a pHeap candidate is not a Heap object by its NVOC RTTI |
| `PMA_OTHER_HEAPS` | FBMEM allocations reference more than one Heap; only one is mapped |
| `PMA_NO_HEAP` | no Heap is reachable from an FBMEM memory descriptor |
| `PMA_POINTER_INVALID` | the Heap's pPmaObject (580+) is unreadable, NULL or not a kernel pointer: no PMA is read |
| `PMA_REGSIZE_INVALID` | the PMA's region count is unreadable or out of range |
| `PMA_REGION_REFUSED` | a PMA region was refused (descriptor missing or unreadable, span inconsistent with its frames, or frame count out of range); its span, if known, is unknown state |
| `PMA_BITMAP_UNREADABLE` | a region's state bitmap could not be read |
| `PMA_PROTECTED_UNREADABLE` | a region's bProtected byte could not be read |
| `PMA_REGIONS_OVERLAP` | two PMA regions overlap |
| `PMA_FREE_COUNT_MISMATCH` | the saved PMA free-frame counter differs from fully readable, nonoverlapping allocation bitmaps |
| `RM_CAST_FAILED` | one or more objects could not be resolved as a requested NVOC base; resource details and ownership may be incomplete (one anomaly per class/base, with the object count in detail) |
| `RM_RESOURCE_LINK_UNVERIFIED` | a memory reference failed a reciprocal resource or client check. Its raw fields remain visible with `resource_link_verified` false. It cannot establish allocation ownership. |
| `RM_OWNER_UNRESOLVED` | an allocation has only explicitly non-owner references; no holder is promoted to owner and its bytes remain unattributed |
| `RM_NO_IOMMU_MAPPINGS` | the ISF has no MEMORY_DESCRIPTOR._pIommuMappings: no SYSMEM descriptor's IOVA runs are read (iova_state '' — not known, which is not 'no DMA mapping') |
| `RM_NO_DUP_RING` | the ISF has no Memory.isMemDescOwner or no Memory.dupListItem: RM's owner flag and dup ring are not read, so the dup-ring check cannot run |
| `RM_NO_MAP_CHECK` | the ISF has no MapNode.pMap (a release build from 575): no resource node's map back-pointer is compared with its client's map (`node_map_mismatch`: not checked) |
| `RM_PTE_BOUND_FROM_PAGECOUNT` | the tag keeps no MEMORY_DESCRIPTOR.pageArraySize (before 570.133.07): each pteArray walk is bounded by the descriptor's current PageCount (entry 0 when contiguous), the bound memdescCreate allocated, derived from the tag's source |
| `FB_VIEW_HOLDER_LIVE` | an FB view (a class the tables list in fb_view_classes) is held by a process the image does not show exited: RM's own alias on a boot that process initialised, a process's dup of it or its own window on the FB, or a pid reused since; it is counted as a view (owns nothing), so read its holders (`attribution.fb_views[].anomalies`) |
| `ID_OVERRIDE_TRUSTED` | an override that differs from the image (or the image's disagreeing routes) was used under --trust-override |
| `ID_MULTI_GPU_TRUSTED` | several GPUs in the image mapped as one under --trust-override |
| `ID_GMMU_FORMAT_TRUSTED` | the GPU's page-table formats are not the generated format of the chip and tag; decoded with it under --trust-override |
| `ID_PROFILE_BY_VERSION_TRUSTED` | the image's NVRM_ID names no build; the named profile (--nvidia-profile) was taken for its version alone under --trust-override |
| `VAS_TABLE_BUDGET` | the page-table walk stopped at its table budget |
| `VAS_DIRECTORY_BIT0` | a directory entry has bit 0 set (a PTE bit) at a directory level |
| `VAS_PTE_NO_ADDRESS` | a PTE's aperture has no address field in this format |
| `VAS_BIG_PAGE_DISAGREE` | the instance blocks of one page directory disagree on the big-page size |
| `VAS_VA_OVERLAP` | the retained candidate contains overlapping VA mappings; ambiguous addresses are refused |
| `VAS_VID_OUTSIDE_FB` | the retained candidate maps VID bytes outside the reported framebuffer |
| `VAS_ROOT_TABLE_CONFLICT` | the candidate root is also a lower-level table in another noncontradictory candidate walk |
| `VAS_MAPPING_BUDGET` | the page-table walk stopped at its mapping budget (fan-out through re-referenced tables) |
| `VAS_TOTAL_BUDGET` | the mapping budget for the whole image was reached; later candidates were not walked |
| `VAS_SYS_DETAIL_BUDGET` | a SYS page-detail budget (one mapping's or the whole image's) was reached; fragmented SYS mappings past it are kept without their host pages and counted untranslated |
| `VAS_NO_INSTANCE_BLOCKS` | no instance-block candidate was found (format flag or VA bound filtered: see instance_block_filtered) |
| `SCAN_CLASS_LEFT_OUT` | an NVOC class the nvidia module names is not looked for: its class def or castinfo is unreadable, its relatives exceed the reader's cap, its castinfo holds no own RTTI, or another class has the same anchor (linux.nvidia.scan) |
| `SCAN_ISF_SIZE_DIFFERS` | a class's size in the ISF is not its NVOC_CLASS_INFO.size in the image: its pbase layout is not used and its objects are checked by their RTTIs alone (linux.nvidia.scan) |
| `SCAN_RTTI_SYMBOL_DIFFERS` | a __nvoc_rtti_<Class>_<Relative> symbol in the nvidia module's table is not the address its class's castinfo holds (linux.nvidia.scan) |
| `SCAN_LISTED_NOT_FOUND` | an object the RM walk lists was not found by the object scan (linux.nvidia.scan) |
| `SCAN_DIRECT_MAP_UNKNOWN` | the kernel's direct-map base (page_offset_base) could not be read: an object the walk does not list whose pbase pointers all lie past its first page stays anchor-only, and a copy is checked on its first page only (linux.nvidia.scan) |
| `UNCODED` | read from an input written before anomaly codes; the detail is all there is |

RM integrity diagnostics derived from NVOC are refreshed after channel inventory, before process associations
and map output are assembled. Each unresolved class/base pair retains one `RM_CAST_FAILED` anomaly with the final
count; `rtti_mismatch` and `nvoc_relatives_cut` also reflect the final consumer state. New or changed refusal and
limit details reach the log without repeating unchanged warnings, including in `--no-legacy` mode. Process-association
completeness uses these final counters. A channel cast that cannot resolve its class or base metadata also
marks the channel inventory incomplete, using the structured failure state from that enumeration. A known
non-channel or a failure from an earlier enumeration does not cut the current inventory. A surviving verified
process route stays `partial`, with null top-level PID/process and `inventory_complete=false`; allocation
ownership remains separate.

## Field reference

Every field of `nvforensics/schema/gpu_memory_map.v1.json`, by path (`[]` an array's items), with its JSON type and
basis: **observed** (read from the image as the driver or kernel stored it), **inferred** (worked out by the tool:
names from the tag's tables, owners, counts, verdicts), **input** (from the command line or a file given on it),
**run** (about the run, not the capture: dropped by `normalise` where under `producer`). Fields a map carries
that the schema does not list as properties (it allows extra keys; all under `producer`) are listed too and say so
("not in the schema"); `producer.volatility3` is typed as a string in 1.0. A field the walk could not read is `null`
or carries the walk's status (Conventions); nothing is filled in.

| field | type | basis | meaning |
|---|---|---|---|
| `schema` | const | run | the schema id, `GpuMemoryMap` |
| `version` | string | run | the map schema version, independent of the package version |
| `capture` | object | input | what was analysed |
| `capture.id` | string | input | `--capture-id`, or the RAM image's directory/name |
| `capture.ram` | object | input | the RAM image |
| `capture.ram.path` | string | input | its path (or the physical layer's name) |
| `capture.ram.size` | integer/null | input | its size in bytes; null when not a file |
| `capture.vram` | object | input | the VRAM acquisition |
| `capture.vram.path` | string | input | the selected registry, direct manifest or `FILE@BASE` specifications |
| `capture.vram.regions` | array | inferred | the copied FB ranges, `[start, end)` |
| `capture.vram.acquisition` | object | inferred | bytes per acquisition status, the copied-unverified ranges, the acquisition's anomalies |
| `capture.vram.acquisition.totals` | object | inferred | bytes per status: copied, copied-unverified, hole, zero-filled, absent |
| `capture.vram.acquisition.unverified` | array | inferred | the copied-unverified ranges (readable; a zero page there reads zero, it is not known to contain zero) |
| `capture.vram.acquisition.anomalies` | array | inferred | the acquisition's anomalies (`ACQ_*`) |
| `capture.vram.acquisition.anomalies.[].code` | string | inferred | the anomaly code (`nvforensics.anomalies.CODES`) |
| `capture.vram.acquisition.anomalies.[].detail` | string | inferred | the anomaly in words |
| `capture.vram.acquisition.anomalies.[].count` | integer | inferred | how many times it occurred |
| `capture.driver` | object | observed | the driver |
| `capture.driver.tag` | string | observed | the driver tag in use (from the image's NVRM_ID; an override only where it agrees or is trusted) |
| `capture.driver.nvrm_id` | string/null | observed | the raw NVRM_ID read from the nvidia module; null when unavailable, never filled from a profile |
| `capture.gpu` | object | observed | the GPU |
| `capture.gpu.chip` | string | inferred | the chip as the driver names it: the image's PMC_BOOT_42 and HAL ids looked up in the tag's RM chip table, every route agreeing |
| `capture.gpu.pci` | string | observed | optional canonical PCI address of the selected GPU |
| `capture.gpu.objgpu` | hex | observed | optional selected OBJGPU pointer, scoped to this RAM image |
| `capture.gpu.fb_size` | hex | observed | the framebuffer size (from the image's FB size records; an override only where it agrees or is trusted) |
| `capture.kernel` | object | observed | the kernel's translation |
| `capture.kernel.dtb` | hex | observed | the kernel page-table root |
| `capture.kernel.kaslr` | hex | observed | the KASLR shift Volatility found |
| `capture.kernel.levels` | enum/null | observed | the configured paging depth, `4` or `5`, or null when the layer does not establish the depth |
| `producer` | object | run | the run (dropped by `normalise`) |
| `producer.tool` | string | run | `linux.nvidia.map` (or a tool that assembles a map from legacy input) |
| `producer.version` | string | run | the package version |
| `producer.inputs` | object | input | ISF and VRAM digests, registry identity and `--base`. For a manifest, `manifest_pci` records the optional PCI label and `manifest_pci_verified` says whether it matched the selected GPU. A missing address leaves this check false. Raw files have no manifest check. The replay report's `manifest_verified` checks only the manifest digest. |
| `producer.options` | object | input | the options the map was built with (UVA pids, bus, devfn, sweep) |
| `producer.seconds` | number | run | the run's wall time |
| `producer.commit` | string/null | run | the git commit of the tree the tool ran from; null outside a git tree |
| `producer.dirty` | boolean/null | run | whether that tree had uncommitted changes |
| `producer.diff_sha256` | string/null | run | sha256 of the uncommitted difference |
| `producer.identity` | object | inferred | where the tag, chip, FB size, bus and devfn came from (image / override / trusted), with the GPU's identity by route |
| `producer.identity.anomalies` | array | inferred | identity anomalies (an override that differs, routes that disagree), and the RAM image's and kernel ISF's own (`RAM_IMAGE_TRUNCATED`, `KERNEL_ISF_MISMATCH`) |
| `producer.identity.anomalies.[].code` | string | inferred | the anomaly code (`nvforensics.anomalies.CODES`) |
| `producer.identity.anomalies.[].detail` | string | inferred | the anomaly in words |
| `producer.identity.anomalies.[].count` | integer | inferred | how many times it occurred |
| `producer.identity.options` | object | inferred | per option (tag, chip, fb_size, bus, devfn): the value used, the image's value, whether the routes agree, how many checked, any override, and its source (not in the schema) |
| `producer.identity.notes` | array | inferred | notes on how the identity was settled (not in the schema) |
| `producer.identity.gpu` | integer | inferred | the index of the GPU mapped among those the image's RM lists name (not in the schema) |
| `producer.identity.selected` | string | inferred | why that GPU was selected (not in the schema) |
| `producer.identity.gmmu` | object | inferred | the chip's generated GMMU format against the page-table formats RM built, per big-page size, and whether they agree (not in the schema) |
| `producer.identity.summary` | object | inferred | the GPU's identity by route (`nvforensics.rm.gpuid`: OBJGPU, the routes that found it, chip, PCI address and ids, product, FB size; not in the schema) |
| `producer.tables` | object | run | origin of the tables, GMMU formats and ISF. Current profiles record the name, key, method, commit and file hashes |
| `producer.tables.source` | enum | run | `profile` or, for historical package data, `package` |
| `producer.tables.profile` | string/null | run | the profile's name, or null for historical package tables |
| `producer.tables.key` | object | run | the profile's driver identity: `flavor`, `arch`, `version` and `build` (with a profile; not in the schema) |
| `producer.tables.how` | string | run | how the profile was made (with a profile; not in the schema) |
| `producer.tables.commit` | string | run | the profile's source commit (with a profile; not in the schema) |
| `producer.tables.profile_json_sha256` | string | run | sha256 of the profile's `profile.json` (with a profile; not in the schema) |
| `producer.tables.isf_sha256` | string | run | sha256 of the profile's ISF (with a profile; not in the schema) |
| `producer.tables.rm_tables_sha256` | string/null | run | sha256 of the RM tables used; null when the package has no file for the tag (not in the schema) |
| `producer.tables.gmmu_formats_sha256` | string/null | run | sha256 of the GMMU formats used; null when the package has no file for the tag (not in the schema) |
| `producer.volatility3` | string | run | the Volatility 3 version the map was made with (typed in schema 1.0) |
| `clients` | array | observed | one entry per RM client the walk reached |
| `clients.[].h_client` | hex | observed | the client handle |
| `clients.[].pid` | integer | observed | `RmClient.ProcID` (the tgid) |
| `clients.[].process` | string | inferred | the thread-group leader's comm via ProcID; `(exited)` if the task is gone; `?` when the task list did not read |
| `clients.[].thread` | string | observed | `RmClient.name`: the creating thread's comm |
| `clients.[].rm_client` | hex | observed | the RmClient object's address |
| `clients.[].rs_client` | hex | observed | the RsClient object's address |
| `clients.[].refs` | integer | inferred | resource references the walk found under it |
| `resources` | array | observed | every RsResourceRef in every client's map, in tree (pre-order) order per client |
| `resources.[].h_client` | hex | observed | its client's handle |
| `resources.[].h_resource` | hex | observed | the resource handle |
| `resources.[].parent` | hex | observed | the parent resource's handle |
| `resources.[].class_id` | hex | observed | the class id |
| `resources.[].class` | string | inferred | the class name from the object's own NVOC RTTI; `Unknown` when it does not read |
| `resources.[].node` | hex | observed | the MapNode address |
| `resources.[].p_resource` | hex | observed | the resource object's address |
| `resources.[].src` | enum | inferred | `tree`, or `tree-freed` |
| `resources.[].memory` | null/memory | observed | for a Memory object: its descriptor as the walk read it; null otherwise |
| `resources.[].memory.gpu` | gpu_tag | observed | optional descriptor residency and referencing GPU pointers, meaningful within this RAM image |
| `resources.[].memory.gpu.objgpu` | null/hex | observed | MEMORY_DESCRIPTOR.pGpu; null unreadable, 0x0 unbound |
| `resources.[].memory.gpu.reference_objgpu` | null/hex | observed | Memory.pGpu; may reference another GPU's resident allocation |
| `resources.[].memory.gpu.heap` | null/hex | observed | descriptor pHeap |
| `resources.[].memory.gpu.status` | enum | inferred | `descriptor`, `unreadable`, `unbound` |
| `resources.[].memory.gpu_iova` | object | inferred | optional selected-GPU IOVA-list decision |
| `resources.[].memory.gpu_iova.iovaspace_id` | null/hex | observed | selected GPU I/O address-space ID; null when unverified |
| `resources.[].memory.gpu_iova.complete` | boolean | inferred | the entire root list (or single subdescriptor mapping) was checked |
| `resources.[].memory.gpu_iova.mappings_examined` | integer | run | number of mapping headers examined |
| `resources.[].memory.aperture` | string | inferred | the NV_ADDRESS_SPACE name at the tag; `NULL` (no memdesc) or `?` (unreadable) |
| `resources.[].memory.aperture_raw` | integer/null | observed | the raw address-space value |
| `resources.[].memory.size` | integer | observed | the allocation size |
| `resources.[].memory.type` | string/null | inferred | the NVOS32 type name at the tag |
| `resources.[].memory.type_raw` | integer/null | observed | the raw type |
| `resources.[].memory.attr` | hex | observed | NVOS32 attr |
| `resources.[].memory.attr2` | hex | observed | NVOS32 attr2 |
| `resources.[].memory.pitch` | integer | observed | the pitch |
| `resources.[].memory.attr_decoded` | object/null | inferred | attr's fields by name at the tag |
| `resources.[].memory.pte_kind` | string/null | inferred | the PTE kind name at the tag |
| `resources.[].memory.pte_kind_raw` | integer/null | observed | the raw PTE kind |
| `resources.[].memory.pte_walk` | enum | inferred | `ok` runs valid; `-` no pteArray (rows from legacy input); `?` walk failed; `past_array` refused (past the descriptor's own pteArray); empty: not attempted |
| `resources.[].memory.pte_note` | string | inferred | what the pteArray walk met ('; '-joined; '' when nothing) |
| `resources.[].memory.page_count` | integer/null | observed | `MEMORY_DESCRIPTOR.PageCount` as RM keeps it |
| `resources.[].memory.page_array_size` | integer/null | observed | `MEMORY_DESCRIPTOR.pageArraySize`: the pteArray's allocated entries, the walk's bound |
| `resources.[].memory.iova_state` | enum | inferred | SYSMEM only: empty (not tried), `none`, `ok`, `?`, `past_array` |
| `resources.[].memory.iova_note` | string | inferred | a zero entry that ended the IOVA walk early ('' when nothing) |
| `resources.[].memory.pages` | integer | inferred | pages the pteArray walk read (0 unless `ok`) |
| `resources.[].memory.runs` | array | inferred | the physical runs, `[address, bytes]` |
| `resources.[].memory.iova_runs` | null/array | inferred | the IOMMU runs (SYSMEM); null for other apertures and when the walk did not read them |
| `resources.[].memory.memdesc` | hex | observed | the MEMORY_DESCRIPTOR address; dup'd Memory objects share it |
| `resources.[].memory.memdesc_root` | hex | inferred | the top of the `_pParentDescriptor` chain: the allocation's identity |
| `resources.[].memory.resource_link_verified` | boolean | inferred | reciprocal resource and client pointers agree with the observed map entry. A false value excludes the reference from process attribution. Older maps omit this check. |
| `resources.[].memory.memdesc_root_verified` | boolean | inferred | false when the parent chain could not reach a null parent (then `memdesc_root` is the original descriptor, not a verified root) |
| `resources.[].memory.dup_count` | integer/null | observed | `MEMORY_DESCRIPTOR.DupCount` |
| `resources.[].memory.memory_obj` | hex | observed | the Memory object's address (what dup-list links point at) |
| `resources.[].memory.memdesc_owner` | boolean/null | observed | `Memory.isMemDescOwner` |
| `resources.[].memory.dup_next` | null/hex | observed | `Memory.dupListItem.pNext` (0x0: never linked) |
| `resources.[].memory.dup_prev` | null/hex | observed | `Memory.dupListItem.pPrev` |
| `attribution` | object | inferred | how FB bytes were given owners |
| `attribution.process_association` | process_summary | inferred | the structural process association's summary over the run |
| `attribution.process_association.schema` | const | run | `nvforensics-process-association/0.2` |
| `attribution.process_association.source` | enum | inferred | `same_analysis_rm_channels`, or `unavailable` (unsupported chip/tag) |
| `attribution.process_association.driver` | string/null | observed | the driver tag the channels were read at |
| `attribution.process_association.chip` | string/null | observed | the chip |
| `attribution.process_association.inventory_status` | string | inferred | `read`, or why the channel inventory is incomplete |
| `attribution.process_association.channels` | integer | inferred | channels in the inventory |
| `attribution.process_association.cut` | boolean | inferred | true when the inventory or the RM walk is incomplete |
| `attribution.process_association.unresolved_channels` | integer | inferred | channels with no verified link |
| `attribution.process_association.resolved_spaces` | integer | inferred | spaces `resolved` |
| `attribution.process_association.partial_spaces` | integer | inferred | spaces `partial` |
| `attribution.process_association.ambiguous_spaces` | integer | inferred | spaces `ambiguous` |
| `attribution.process_association.unresolved_spaces` | integer | inferred | spaces `unresolved` |
| `attribution.process_association.comparisons` | object | inferred | spaces by heuristic comparison (`agree`, `disagree`, …) |
| `attribution.process_association.refusals` | object | inferred | refused links by reason |
| `attribution.gpu_partition` | object | inferred | optional counts of selected, foreign, unresolved or refused Memory records; not deduplicated allocation totals |
| `attribution.gpu_partition.selected_allocations` | integer | inferred | selected Memory records |
| `attribution.gpu_partition.other_gpu` | integer | inferred | records resident on another verified GPU and without a selected shared-host mapping |
| `attribution.gpu_partition.unresolved` | integer | inferred | excluded records without a usable selected residency |
| `attribution.gpu_partition.iova_refused` | integer | inferred | selected-GPU IOVA routes refused; may overlap selected or excluded records |
| `attribution.gpu_partition.parent_gpu_mismatch` | integer | inferred | framebuffer records excluded because the verified root names a different GPU |
| `attribution.gpu_partition.parent_unverified` | integer | inferred | framebuffer records excluded because the root descriptor could not be verified |
| `attribution.rule` | string | run | the owner rule, in words |
| `attribution.fb_owners_kept` | integer | inferred | owners kept: one per allocation, plus legacy rows without an allocation |
| `attribution.fb_owners_dropped` | integer | inferred | FBMEM references not kept as owners: every reference folded into its allocation's owner (dups, UVM `0xcaf…` mirrors), plus legacy rows dropped by the legacy rule |
| `attribution.owner_from_rm` | integer | inferred | allocations whose owner is the Memory object RM marks `isMemDescOwner` |
| `attribution.owner_by_rule` | integer | inferred | allocations with no marked RM owner, inferred from a reference whose owner flag was not read |
| `attribution.owner_ambiguous` | integer | inferred | allocations with more than one reference marked owner |
| `attribution.walk2gmmu` | object | inferred | the legacy `0xcaf` rule alone over the same rows, for comparison with legacy output |
| `attribution.walk2gmmu.kept` | integer | inferred | rows it keeps |
| `attribution.walk2gmmu.dropped` | integer | inferred | rows it drops |
| `attribution.legacy_ranges_dropped_half_fb` | integer | inferred | owner ranges with no known allocation dropped by the legacy half-FB rule (in every map with owners; nonzero only from legacy input) |
| `attribution.legacy_bytes_dropped_half_fb` | integer | inferred | their bytes |
| `attribution.fb_views` | array | inferred | FB views: allocations every Memory object of which is of a class in the tag's `fb_view_classes`; a view owns nothing (present only when there is one) |
| `attribution.fb_views.[].h_client` | string | observed | the view's client |
| `attribution.fb_views.[].h_resource` | string | observed | its handle |
| `attribution.fb_views.[].class` | string | inferred | its class name |
| `attribution.fb_views.[].process` | string | inferred | its client's process |
| `attribution.fb_views.[].pid` | integer | observed | its client's pid |
| `attribution.fb_views.[].allocation` | string/null | inferred | the allocation (root descriptor) it describes |
| `attribution.fb_views.[].references` | integer | inferred | Memory objects referencing it |
| `attribution.fb_views.[].size` | integer | observed | its size |
| `attribution.fb_views.[].pte_walk` | string | inferred | its pteArray walk status |
| `attribution.fb_views.[].runs` | array | inferred | its physical runs |
| `attribution.fb_views.[].pte_kind` | string/null | inferred | its PTE kind |
| `attribution.fb_views.[].rule` | string | run | the source rule that makes its class a view (the tag's table) |
| `attribution.fb_views.[].anomalies` | array | inferred | `FB_VIEW_HOLDER_LIVE` when a holder is a process the image does not show exited |
| `attribution.fb_views.[].anomalies.[].code` | string | inferred | the anomaly code (`nvforensics.anomalies.CODES`) |
| `attribution.fb_views.[].anomalies.[].detail` | string | inferred | the anomaly in words |
| `attribution.fb_views.[].anomalies.[].count` | integer | inferred | how many times it occurred |
| `va_spaces` | array | inferred | one entry per GPU VA space found |
| `va_spaces.[].pdb` | hex | observed | the page directory base |
| `va_spaces.[].pdb_aperture` | string | observed | its aperture |
| `va_spaces.[].inst_blocks` | array | observed | instance blocks naming it (`@SYS` suffix for one in RAM) |
| `va_spaces.[].big_page_kib` | enum/null | observed | `64` or `128` from agreeing instance blocks, null if unknown or disputed |
| `va_spaces.[].adr_limit` | hex | observed | Address limit from the instance block. Omitted when the instance layout defines no limit field. |
| `va_spaces.[].process_association` | process_association | inferred | the structural process association (see Structural process association above) |
| `va_spaces.[].process_association.schema` | const | run | `nvforensics-process-association/0.2` |
| `va_spaces.[].process_association.inventory_complete` | boolean | inferred | the channel inventory and the RM walk are complete |
| `va_spaces.[].process_association.route` | null/process_route | inferred | the CPU comparison route (one verified observed pid), or null |
| `va_spaces.[].process_association.route.pid` | integer | inferred | the pid |
| `va_spaces.[].process_association.route.process` | string/null | inferred | its comm |
| `va_spaces.[].process_association.route.basis` | const | inferred | `verified_observed_link` |
| `va_spaces.[].process_association.status` | enum | inferred | `resolved`, `partial`, `ambiguous` or `unresolved` |
| `va_spaces.[].process_association.pid` | integer/null | inferred | the pid when `resolved`; null otherwise |
| `va_spaces.[].process_association.process` | string/null | inferred | its comm when `resolved` |
| `va_spaces.[].process_association.pids` | array | inferred | every verified observed pid |
| `va_spaces.[].process_association.source` | const | inferred | `rm_channel` |
| `va_spaces.[].process_association.reason` | string/null | inferred | why not resolved (e.g. `no_verified_link`) |
| `va_spaces.[].process_association.heuristic` | object | inferred | the legacy `owner` label set against the structural result |
| `va_spaces.[].process_association.heuristic.label` | string/null | inferred | the label |
| `va_spaces.[].process_association.heuristic.pid` | integer/null | inferred | the label's pid |
| `va_spaces.[].process_association.heuristic.comparison` | enum | inferred | `agree`, `disagree`, `heuristic_unknown`, `multiple_structural_pids`, `unresolved` |
| `va_spaces.[].process_association.witnesses` | array | observed | the verified links, deduplicated and ordered |
| `va_spaces.[].process_association.witnesses.[].pid` | integer | observed | the channel's client pid |
| `va_spaces.[].process_association.witnesses.[].process` | string/null | inferred | its comm |
| `va_spaces.[].process_association.witnesses.[].channel` | string | observed | the channel object |
| `va_spaces.[].process_association.witnesses.[].client` | string/null | observed | its client |
| `va_spaces.[].process_association.witnesses.[].resource` | string/null | observed | its resource |
| `va_spaces.[].process_association.witnesses.[].channel_id` | integer/null | observed | the ChID |
| `va_spaces.[].process_association.witnesses.[].vaspace` | string | observed | the channel's pVAS |
| `va_spaces.[].process_association.witnesses.[].fifo_instance_block` | string/null | observed | the FIFO instance block |
| `va_spaces.[].process_association.witnesses.[].instance_memdesc` | string/null | observed | the instance descriptor |
| `va_spaces.[].process_association.witnesses.[].slot` | integer/null | observed | the index in `KernelChannel.pFifoHalData` of the instance block the link was read from |
| `va_spaces.[].process_association.witnesses.[].role` | enum | inferred | `base` or `selected_subcontext` |
| `va_spaces.[].process_association.witnesses.[].subcontext_index` | integer/null | observed | the selected subcontext's index |
| `va_spaces.[].process_association.witnesses.[].pdb` | string | observed | the PDB the instance names |
| `va_spaces.[].process_association.witnesses.[].pdb_aperture` | enum | observed | its aperture: `VID`, `SYS_COH` or `SYS_NONCOH` |
| `va_spaces.[].process_association.witnesses.[].ats` | const | observed | the ATS bit (explicitly false to verify) |
| `va_spaces.[].process_association.witnesses.[].resource_link` | resource_link | inferred | the reciprocal resource/reference/client checks |
| `va_spaces.[].process_association.witnesses.[].resource_link.verified` | const | inferred | every check below holds |
| `va_spaces.[].process_association.witnesses.[].resource_link.resource_ref` | hex | observed | the RsResourceRef |
| `va_spaces.[].process_association.witnesses.[].resource_link.resource_address` | hex | observed | the resource object |
| `va_spaces.[].process_association.witnesses.[].resource_link.client_rm` | hex | observed | the RmClient |
| `va_spaces.[].process_association.witnesses.[].resource_link.client_rs` | hex | observed | the RsClient |
| `va_spaces.[].process_association.witnesses.[].resource_link.checks` | object | inferred | each check's result |
| `va_spaces.[].process_association.witnesses.[].resource_link.checks.resource_backref` | const | inferred | the resource points back at its ref |
| `va_spaces.[].process_association.witnesses.[].resource_link.checks.ref_resource` | const | inferred | the ref names the resource |
| `va_spaces.[].process_association.witnesses.[].resource_link.checks.ref_client` | const | inferred | the ref names the client |
| `va_spaces.[].process_association.witnesses.[].resource_link.checks.ref_handle` | const | inferred | the handles agree |
| `va_spaces.[].process_association.witnesses.[].resource_link.checks.ref_class` | const | inferred | the classes agree |
| `va_spaces.[].process_association.witnesses.[].resource_link.checks.node_key` | const | inferred | the map node's key is the handle |
| `va_spaces.[].process_association.witnesses.[].resource_link.checks.client_base` | const | inferred | the client's base agrees |
| `va_spaces.[].process_association.witnesses.[].resource_link.checks.client_handle` | const | inferred | the client handle agrees |
| `va_spaces.[].process_association.witnesses.[].resource_link.checks.client_pid` | const | inferred | `RmClient.ProcID`, read again, is the pid the walk recorded for the client (the channel's own ProcessID against the client is checked before a link is made, not recorded here) |
| `va_spaces.[].process_association.witnesses.[].resource_link.node_map_available` | boolean | inferred | the layout has `MapNode.pMap` |
| `va_spaces.[].process_association.witnesses.[].resource_link.node_map` | boolean/null | inferred | `MapNode.pMap` is the client's map; null when not available |
| `va_spaces.[].owner` | string | inferred | legacy heuristic label (allocation majority or FB-view creator), not the structural process |
| `va_spaces.[].owners_bytes` | object | inferred | VID bytes by `process/pid` (`UNATTRIBUTED` for none) |
| `va_spaces.[].vid_owner_straddles` | integer | inferred | VID mappings partitioned into more than one owner range or gap |
| `va_spaces.[].levels` | object | inferred | tables read per level (and the 2 MiB PTE count, as the legacy format) |
| `va_spaces.[].ptes` | object | inferred | PTEs by page size |
| `va_spaces.[].missing` | object | inferred | tables the walk could not read, by kind (extents in the plugins' logs and `nvidia_vaspaces.json`) |
| `va_spaces.[].anomalies` | array | inferred | the walk's anomalies `{code, detail, count}` |
| `va_spaces.[].anomalies.[].code` | string | inferred | the anomaly code (`nvforensics.anomalies.CODES`) |
| `va_spaces.[].anomalies.[].detail` | string | inferred | the anomaly in words |
| `va_spaces.[].anomalies.[].count` | integer | inferred | how many times it occurred |
| `va_spaces.[].kinds` | object | inferred | mappings by PTE kind |
| `va_spaces.[].peer_pages` | integer | inferred | PEER PTE entry count, independent of each entry's page size; not a 4 KiB count |
| `va_spaces.[].complete` | boolean | inferred | false when a budget stopped the walk or conflicting page sizes prevented it |
| `va_spaces.[].aliased_tables` | integer/null | inferred | reads of a table already read at the same level (one table referenced from several entries) |
| `va_spaces.[].sys_translation` | null/enum | inferred | `iova` (through the IOMMU map) or `identity` (pass-through / no IOMMU) |
| `va_spaces.[].vid` | object | inferred | VID mappings and bytes |
| `va_spaces.[].vid.pages` | integer | inferred | VID PTE entry count, not a 4 KiB count (known child of the free-form object) |
| `va_spaces.[].vid.bytes` | integer | inferred | mapped VID bytes, summing each PTE's page size (known child of the free-form object) |
| `va_spaces.[].sys` | object | inferred | SYS mappings, 4 KiB pages, bytes and how many translate |
| `va_spaces.[].sys.pages` | integer | inferred | SYS 4 KiB pages (incl. partially translated mappings' pages) |
| `va_spaces.[].sys.bytes` | integer | inferred | SYS bytes |
| `va_spaces.[].sys.translated` | integer | inferred | of those pages, translated |
| `va_spaces.[].sys.mappings` | integer | inferred | SYS mappings (PTEs) |
| `va_spaces.[].sys.translated_mappings` | integer | inferred | mappings every page of which translates |
| `va_spaces.[].sys.pages_4k` | integer/null | inferred | alias of `pages` |
| `va_spaces.[].sys.translated_4k` | integer/null | inferred | alias of `translated` |
| `va_spaces.[].sys.noncontiguous` | integer/null | inferred | translated mappings whose host pages are not one run |
| `va_spaces.[].sys.partially_translated` | integer/null | inferred | mappings with some pages translated |
| `va_spaces.[].va_range` | null/range | inferred | the lowest and the highest mapping's start VA (not its end); null when nothing maps |
| `va_spaces.[].format` | object | run | the GMMU format walked: chip, version, tag, level tree |
| `va_spaces.[].view` | object | inferred | the FB view whose runs this space's VID mappings cover exactly, each byte once; then `owner` is the view's client |
| `va_spaces.[].view.h_client` | string | observed | the view's client |
| `va_spaces.[].view.h_resource` | string | observed | its handle |
| `va_spaces.[].view.class` | string | inferred | its class |
| `va_spaces.[].view.allocation` | string/null | inferred | its allocation |
| `va_spaces.[].view.also` | array | inferred | other views covering the same runs |
| `va_spaces.[].view.also.[].h_client` | string | observed | that view's client |
| `va_spaces.[].view.also.[].h_resource` | string | observed | its handle |
| `va_spaces.[].view.also.[].class` | string | inferred | its class |
| `va_spaces.[].view.also.[].allocation` | string/null | inferred | its allocation |
| `va_spaces.[].mappings` | array | observed | every mapping (PTE) of the space |
| `va_spaces.[].mappings.[].va` | hex | observed | the GPU VA |
| `va_spaces.[].mappings.[].size` | integer | observed | the page size |
| `va_spaces.[].mappings.[].ap` | string | observed | the aperture: VID, SYS_COH, SYS_NONCOH, PEER |
| `va_spaces.[].mappings.[].pa` | hex | observed | the PTE's address: FB offset, IOVA or peer address |
| `va_spaces.[].mappings.[].kind` | hex | observed | the PTE kind |
| `va_spaces.[].mappings.[].volatile` | integer/null | observed | the volatile bit; null when the format has none |
| `va_spaces.[].mappings.[].read_only` | integer/null | observed | the read-only bit; null when none |
| `va_spaces.[].mappings.[].comptag` | integer/null | observed | the comptag field; null when none |
| `va_spaces.[].mappings.[].phys` | hex | inferred | a SYS mapping's host physical address when its pages are one translated run |
| `va_spaces.[].mappings.[].phys_pages` | array | inferred | one host page per 4 KiB page when not one run or not all translated (null: no route) |
| `va_spaces.[].mappings.[].phys_note` | string | inferred | why `phys_pages` is given |
| `va_spaces.[].mappings.[].owner_ranges` | array | inferred | partition of a VID mapping spanning owners or uncovered bytes |
| `va_spaces.[].mappings.[].owner_ranges.[].pa` | hex | inferred | the part's FB offset |
| `va_spaces.[].mappings.[].owner_ranges.[].size` | integer | inferred | its bytes |
| `va_spaces.[].mappings.[].owner_ranges.[].owner` | null/object | inferred | its owner; null when uncovered |
| `va_spaces.[].mappings.[].owner_ranges.[].owner.h_resource` | hex | inferred | the owning allocation's handle |
| `va_spaces.[].mappings.[].owner_ranges.[].owner.pid` | integer | inferred | its pid |
| `va_spaces.[].mappings.[].owner_ranges.[].owner.process` | string | inferred | its process |
| `va_spaces.[].mappings.[].owner` | object | inferred | a VID mapping's single owner (absent: uncovered, or see `owner_ranges`) |
| `va_spaces.[].mappings.[].owner.h_resource` | hex | inferred | the owning allocation's handle |
| `va_spaces.[].mappings.[].owner.pid` | integer | inferred | its pid |
| `va_spaces.[].mappings.[].owner.process` | string | inferred | its process |
| `instance_block_candidates` | integer | inferred | instance-block candidates the sweep considered |
| `rejected_candidates` | object | inferred | rejected candidates by reason |
| `instance_block_filtered` | object | inferred | pages that passed every instance-block test but the format flag or the format's VA bound |
| `anomalies` | array | inferred | anomalies of the VA-space search as a whole (no instance block; the mapping budget reached), of the VT-d map: a DMAR unit that did not read (`VTD_UNIT_UNREADABLE`), and of the UVA route: its page budget reached (`UVA_PAGE_BUDGET`), a VMA list cut (`UVA_VMA_LIST_CUT`) |
| `anomalies.[].code` | string | inferred | the anomaly code (`nvforensics.anomalies.CODES`) |
| `anomalies.[].detail` | string | inferred | the anomaly in words |
| `anomalies.[].count` | integer | inferred | how many times it occurred |
| `rejected_missing` | object | inferred | tables the rejected candidates could not read, by level, summed |
| `iommu` | object | observed | the GPU's IOMMU |
| `iommu.vtd` | null/object | observed | the GPU's VT-d context; null when there is none |
| `iommu.vtd.pci` | string | observed | Full PCI address used for a live walk of the image, including the DMAR segment. Absent from legacy imports. |
| `iommu.vtd.run_claims` | array | observed | When multiple contexts are present, all raw claims as `[unit, did, iova, phys, bytes]`. |
| `iommu.vtd.conflicts` | array | inferred | Disputed ranges as `[iova, bytes]` excluded from hardware and RM translation. |
| `iommu.vtd.unit` | string | observed | the DMAR unit |
| `iommu.vtd.did` | integer | observed | the domain id |
| `iommu.vtd.levels` | null/integer | observed | the second-level depth; null for a context refused for a reserved TT or AW |
| `iommu.vtd.slptptr` | hex | observed | the second-level page-table pointer |
| `iommu.vtd.tt` | integer | observed | the translation type |
| `iommu.vtd.smts` | integer | observed | the unit's scalable-mode bit |
| `iommu.vtd.pages` | integer | inferred | 4 KiB pages the runs map |
| `iommu.vtd.contexts` | integer | observed | contexts, when more than one (the header fields are the first's) |
| `iommu.vtd.missing_tables` | null/integer | inferred | second-level tables the walk could not read; null in a map made from legacy input |
| `iommu.vtd.invalid_entries` | null/integer | inferred | large-page leaf occurrences rejected for reserved address bits; null for legacy imports, absent in older maps |
| `iommu.vtd.loops` | null/integer | inferred | tables that repeat an ancestor on the same path; distinct IOVA paths may share a table |
| `iommu.vtd.truncated` | null/boolean | inferred | the leaf or table-visit budget stopped the walk |
| `iommu.vtd.complete` | null/boolean | inferred | whether the captured translating walk supports absence comparisons; null for legacy imports and absent in older maps |
| `iommu.vtd.runs` | array | observed | each unambiguous IOVA → physical run, `[iova, phys, bytes]` |
| `iommu.rm_map` | object | observed | RM's own IOVA map: SYSMEM objects with `_pIommuMappings` |
| `iommu.rm_map.objects` | integer | inferred | objects with mappings |
| `iommu.rm_map.pages` | integer | inferred | pages mapped |
| `iommu.route` | null/enum | inferred | how the IOMMU treats the GPU: `translated` (usable second-level tables), `pass-through` (TT=2), `none` (no context; with a VTD_UNIT_UNREADABLE anomaly, possibly because the GPU's own DMAR unit did not read), `reserved` (invalid or unsupported root/context controls prevent a usable route); null when there is no VT-d result. Each space's sys_translation records the permitted replay mechanism: a descriptive pass-through route does not authorize identity reads when controlling evidence is unreadable, invalid or available only as a legacy summary. |
| `host` | array | inferred | per UVA process: its SYS pages through its page tables or the file page cache |
| `host.[].pid` | integer | input | the process: a `--uva-pid`, or one `--uva-auto` found (then inferred) |
| `host.[].pdb` | hex | inferred | its VA space |
| `host.[].vmas` | integer/null | observed | its VMA count; null when not read |
| `host.[].routes` | object | inferred | pages by route (`nvforensics.host.uva`: `pt`, `pagecache`, `pagecache-miss`, `anon-not-present`, `outside-user-range`, `no-vma`, `pagecache-error:…`, `vma-list-error:…` when the process's VMA list does not read past a VMA) |
| `host.[].pages` | array | inferred | `[gpu_va, iova, phys, route]` per page (`phys` null where no route) |
| `checks` | object | inferred | derived checks |
| `checks.three_way` | object | inferred | VT-d vs RM's map vs the CPU route: the report lines, the numbers, the compared pids |
| `checks.missing_total` | integer | inferred | tables missing over every space |
| `checks.rm_walk` | object | inferred | the RM walk's integrity counters, zeros included (`WalkStats.INTEGRITY`) |
| `checks.rm_walk.nodes_unmapped` | integer | inferred | map nodes at an address the kernel layer does not map |
| `checks.rm_walk.nodes_unreadable` | integer | inferred | map nodes that did not read |
| `checks.rm_walk.cycles` | integer | inferred | nodes reached a second time (skipped) |
| `checks.rm_walk.pruned` | integer | inferred | children whose `pParent` does not point back (not descended) |
| `checks.rm_walk.root_parent_nonnull` | integer | inferred | a root with a non-null `pParent` (parent verification then off for that client) |
| `checks.rm_walk.key_mismatch` | integer | inferred | nodes whose key is not their handle |
| `checks.rm_walk.pte_short` | integer | inferred | pteArray walks that stopped at a zero entry before the last page |
| `checks.rm_walk.pte_past_array` | integer | inferred | pteArray walks refused past `pageArraySize` |
| `checks.rm_walk.pte_unreadable` | integer | inferred | pteArray walks that met an unreadable page |
| `checks.rm_walk.iova_short` | integer | inferred | IOVA walks that stopped at a zero entry early |
| `checks.rm_walk.gran_zero` | integer | inferred | descriptors with `pageArrayGranularity` 0 (RM_PAGE_SIZE taken) |
| `checks.rm_walk.pagecount_exceeded` | integer | inferred | walks reading more entries than RM's PageCount |
| `checks.rm_walk.iova_unreadable` | integer | inferred | IOVA walks that met an unreadable page |
| `checks.rm_walk.iova_past_array` | integer | inferred | IOVA walks refused past the PageCount |
| `checks.rm_walk.parent_unreadable` | integer | inferred | `pParentRef` set but its handle unreadable |
| `checks.rm_walk.node_map_mismatch` | integer | inferred | `MapNode.pMap` is not the client's resource map |
| `checks.rm_walk.node_offset_mismatch` | integer | inferred | a resource map's nodeOffset is not `-sizeof(MapNode)` |
| `checks.rm_walk.memdesc_parent_loop` | integer | inferred | a `_pParentDescriptor` chain that comes back on itself |
| `checks.rm_walk.memdesc_parent_chain_cut` | integer | inferred | a parent chain longer than the walk follows |
| `checks.rm_walk.memdesc_parent_unreadable` | integer | inferred | a parent link that did not read |
| `checks.rm_walk.client_duplicate` | integer | inferred | client-list nodes carrying an RmClient already walked |
| `checks.rm_walk.list_node_offset_mismatch` | integer | inferred | the client list's nodeOffset is not `-sizeof(ListNode)` |
| `checks.rm_walk.list_count_mismatch` | integer | inferred | the client list's count is not the nodes followed |
| `checks.rm_walk.map_count_mismatch` | integer | inferred | clients whose resource-map count is not the refs found |
| `checks.rm_walk.rtti_mismatch` | integer | inferred | objects whose own RTTI is not their class's (not cast) |
| `checks.rm_walk.nvoc_relatives_cut` | integer | inferred | classes with more NVOC relatives than the cast reads |
| `checks.rm_walk.stopped` | null/string | inferred | why the walk stopped early; null when it did not |
| `checks.rm_walk.anomalies` | array | inferred | what the layout did not let the walk read |
| `checks.rm_walk.anomalies.[].code` | string | inferred | the anomaly code (`nvforensics.anomalies.CODES`) |
| `checks.rm_walk.anomalies.[].detail` | string | inferred | the anomaly in words |
| `checks.rm_walk.anomalies.[].count` | integer | inferred | how many times it occurred |
| `checks.anomalies` | object | inferred | every anomaly the map carries, counted by code |

## Per-GPU routing

Optional `memory.gpu` records distinguish descriptor residency (`objgpu`) from the referencing Memory GPU
(`reference_objgpu`), with heap and status. `memory.gpu_iova` records the selected I/O address-space ID, whether
the mapping list was completely checked and how many entries were examined. Multi-GPU maps select one GPU:
`capture.gpu.pci`/`objgpu` and `attribution.gpu_partition` record that scope. Owner, IOVA and VA-space calculations
use its inputs before indexing addresses. See [GPU_ROUTING.md](GPU_ROUTING.md) for inputs, refusals and limits.
The `ID_MULTI_GPU_TRUSTED` code remains readable for older unpartitioned maps; the current plugins do not use it to
combine multiple GPUs.

## Reading a saved map

[`examples/map_memory.py`](../examples/map_memory.py) reads only the documented JSON fields with the Python standard
library. It lists Memory references with selected and resident GPU identities, retains unknown residency, and
refuses other major versions. It does not deduplicate allocations or infer completeness.

## Reading the diagnostics

The candidate-conflict codes above (`VAS_VA_OVERLAP`, `VAS_VID_OUTSIDE_FB`, `VAS_ROOT_TABLE_CONFLICT`) retain the raw
mappings and their warnings. They do not certify lifetime, clear missing-table warnings, or change the meaning of
`complete` (walk completed within budget). Framebuffer mapped, RM-owned and PMA-free bytes remain separate measures.
`PMA_FREE_COUNT_MISMATCH` compares the saved free-frame counter with the bitmap only when every region and its
allocation bits were read and the regions do not overlap; partial decoding is not a counter disagreement. Neither
value is corrected, and this observation alone does not prove the cause or time of a capture inconsistency.

Give the layer checker (`tools/check_layers.py`) the same profile used for the map via
`--nvidia-profile "$PROFILE"`. It independently derives overlapping VA intervals from the serialized map
and requires the GPU layer to refuse those probes specifically for ambiguity. It records `expected_refusals`
separately within `translate` (a subset of `ok`) and `reads` (separate from `equal` and `both_refuse`). Raw
VA/size/aperture/PA multisets must still agree (`walk_mappings_match`); changed mappings cannot pass just because
their VAs overlap. Checker agreement is not candidate validation or a claim that a live capture was atomic.

### Label and check provenance

`clients[].process` uses the current task-list leader comm looked up by RM's TGID;
`clients[].thread` is the RM client's recorded creation name. Neither joins the
resource to a process start time. A name mismatch alone proves neither PID reuse
nor corrupt ownership. Structural client/resource/GPU links and display names
are separate observations; a successful association is not lifetime identity.

Producer identity notes state separately whether RAM extent, kernel-release and
paging comparisons were possible. `info` says `partially compared` when only some
ran, `not compared` when none ran, and names failures separately. These notes and
coded exceptions are also in the map log; the aggregate counts actual anomalies.
Ordinary unavailable inputs remain notes, not silent passes or fabricated damage.

The hardware side of the three-way check uses Intel VT-d. Without a hardware context,
RM and CPU agreement alone cannot establish three-way agreement; see
[LIMITS.md](LIMITS.md#host-iommu).

### Legacy VT-d control validation

For the supported legacy context layout, each present root/context entry must be read in full before its child is followed. Root bits 11:1 and 127:64 and context bits 11:4, 71 and 127:88 must be zero. A root CTP or translated TT=0/1 SSPTPTR with nonzero bits 63:52 is refused before applying the decoder's 52-bit address mask, so high bits cannot be discarded. This is a decoder-width limit, not a claim that the unknown platform HAW makes every such bit reserved. Context bits 70:67 and pass-through SSPTPTR are ignored. Absent entries do not validate ignored fields. Captured TT=1 requires ECAP.DT (bit 2), and TT=2 requires ECAP.PT (bit 6); AW encodings 0 and 4–7 are reserved for all translation types. These checks follow Intel VT-d Architecture Specification Revision 5.0, sections 9.1, 9.3 and 11.4.3.

The API does not supply CAP.SAGAW, platform HAW, domain-width/caching-mode capabilities or a separately captured RTADDR mode. The checks therefore do not establish supported/largest address width, every capability-dependent reserved field or every hardware address limit. Existing Linux mode-selection and device-scope limits still apply. A valid AW encoding alone is not proof that a particular unit supports that width.

Newly serialized spaces explicitly use `sys_translation: iova` when the result cannot authorize identity SYS reads, including legacy imports. This preserves refusal through saved-map replay without changing the schema or rewriting historical mapping observations. Older maps without an explicit per-space mode retain their existing route fallback; that compatibility behavior does not newly validate their control evidence.
