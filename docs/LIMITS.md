# Limits

## What a result means

The plugins attribute readable VRAM to RM clients through driver records. The strength of this
association depends on which records and page tables the images contain.

A [driver layout check](../compat/compat.md) tests the assumptions the readers make about a
specific build. It cannot show whether every page is present or whether the driver records and
memory images describe the same instant.

### Interpretation limits

- Passing checks do not establish that every allocation was recovered or the capture was consistent.
- Closed drivers are refused (`DRIVER_NOT_SUPPORTED`).
- End-to-end GPU virtual-address translation remains unvalidated for version 3 page tables
  on Hopper and Blackwell.
- Process names and IDs come from the task list and RM records. A mismatch alone cannot establish
  PID reuse. No process-start-time join is performed. A client labelled `(exited)` is absent from the
  task list.

## Hardware coverage

These combinations describe available decoders. Support for one operation does not
imply support for all operations on the same GPU.

| Operation | Scope | Interpretation |
|---|---|---|
| Driver structure reads | Linux x86-64 with a matching NVIDIA open kernel module profile | Inspect the profile's layout assessment for each reader. |
| Channel hardware layouts | TU106 and GA106 on 550.163.01, 570.133.07 or 580.178.04. AD103 on 570.133.07 only. | These exact chip and release pairs have [hardware definitions](../tools/channels/REBUILD.md). The map reads a channel's instance block through them to associate an address space with a process. Command rings are not decoded. |
| Host IOMMU translation | Intel VT-d in legacy mode | Other host IOMMU backends are unsupported. See [host IOMMU limits](#host-iommu). |

For a host with several GPUs, see [GPU routing](GPU_ROUTING.md). Each map covers one selected GPU.
Evaluate coverage independently for each GPU. Do not extrapolate support to a related chip or release.

## Platform

| Requirement | Details |
|---|---|
| Python and Volatility | Python 3.10 or later and Volatility 3 version 2.26 or later. See [installation requirements](INSTALL.md#requirements). |
| Driver | Generate a [matching profile](../tools/profile/README.md) from the exact NVIDIA open kernel module release. The readers refuse proprietary kernel modules. |
| Standalone NVIDIA ISFs | An ISF alone lacks RM tables and GMMU formats. Supply a complete driver profile. |
| Five-level paging (LA57) | Use an explicitly saved five-level Volatility configuration for five-level kernels. A paging check needs readable, corroborated VMCOREINFO. Missing, malformed or conflicting evidence leaves the check unverified. A known mismatch stops the read (`KERNEL_PAGING_MISMATCH`). |
| Module symbol budget | A kernel module declaring more than 1,048,576 symbols is refused (`MODULE_SYMBOL_BUDGET`) before traversal. This bound limits processing work. |

## RAM image checks

| limit | detail |
|---|---|
| Truncation | Only a LiME image or an ELF core has a length to compare. A cut exactly between two segments is not seen. No truncation of a raw image is seen. |
| Damaged containers | A cut inside a segment header, a cut AVML image, or a cut compressed stream fails inside Volatility before any plugin runs ("Unable to validate the plugin requirements"), or does not return. The tooling does not name these cases. |
| Kernel `max_pfn` | Not used as a reference: device-private memory raises it on some kernels, and AVML drops all-zero chunks. |
| Wrong kernel ISF | `KERNEL_ISF_MISMATCH` compares release strings only. An ISF of the right release with a wrong layout is not detected. An ISF without `init_uts_ns` is not compared. |
| Unknown inputs | A check whose input is missing is reported as not compared. `linux.nvidia.info.Info` distinguishes a partial comparison from one where every check had its inputs. |

## Host IOMMU

| limit | detail |
|---|---|
| Intel VT-d: unreadable unit | When a DMAR unit does not read, or the unit list does not close, the device scopes are not read and the unit that owns the GPU is not known (`VTD_UNIT_UNREADABLE`). The map then rests on the units that did read. A pass-through context is not acted on while any unit's context for the GPU is unread. |
| Intel VT-d: unit budget | At most 4,096 entries of the DMAR unit list are followed. A longer list stops there with `VTD_UNIT_UNREADABLE` and the units already read are kept. A list whose next pointer is not a kernel address stops the same way; the units before the one holding that pointer are kept and that unit is not used. |
| RM IOVA map: page budget | RM's own IOVA map is read for at most 1,048,576 pages (4 GiB) over all of its system-memory objects together, counting repeated and partial claims. Past that the map build stops with `RM page budget exceeded` and writes no map. This bound limits processing work; a capture with more IOMMU-mapped host memory is refused. |
| Intel VT-d: reserved entry fields | Entries with bit 62 set are refused, as are non-leaves with bit 11 set and levels 4/5 with bit 7 set. A 2 MiB leaf with address bits 20:12 set, or a 1 GiB leaf with bits 29:12 set, is also refused (`VTD_ENTRY_INVALID`). Valid neighboring entries remain usable. Rejected leaves count toward the traversal budget. RM fallback remains available, but comparisons cannot infer absence from this incomplete hardware walk. Address-width and capability-dependent leaf restrictions cannot be fully checked without the corresponding hardware information. |
| Intel VT-d: NULL root | A unit whose root table pointer is NULL is treated as running untranslated, as Linux leaves it. Damage that zeroes that pointer reads the same and is not distinguished. |
| Intel VT-d: scalable mode | Scalable or unknown active mode on a capable unit is undecided and never authorises physical pass-through. A missing required DMAR layout is refused by name. |
| Intel VT-d: PCI segments | Only Intel units on the selected PCI segment contribute translations. Multi-GPU analysis with any nonzero PCI domain is refused. |
| Disputed host pages | Different targets for the same IOVA leave that page unreadable. A unique hardware translation may resolve conflicting RM claims. CPU and RM cross-checks keep the conflicting observations even if one target matches. Mixed pass-through and translating contexts for one device stop analysis. |
| No supported context | The hardware route is unavailable: `iommu.vtd` is null and `iommu.route` is `none`. System-memory pages can still translate through RM IOVA records. A missing hardware route never enables treating system addresses as physical. |
| Cross-check without hardware | Agreement between RM and CPU routes is a two-route check. It does not establish hardware agreement. |
| Incomplete hardware comparison | Missing, refused, invalid or budget-limited VT-d evidence leaves omitted pages `unverified`, not absent. Imported CSV rows do not establish completeness. The comparison records `complete`; older reports without it do not establish absence. |
| VT-d table aliases | Distinct IOVA paths may share physical tables. Ancestor cycles are refused; leaf and table-visit budgets bound traversal, including aliases with no leaves. |
| `linux.nvidia.facts.Facts` | Reports Intel-only placement diagnostics. Empty Intel facts do not establish the state of another host IOMMU. |
| Live state | Table state in RAM is evidence of configuration. Live MMIO activation, IOTLB cache state and an atomic snapshot are not established. |

## GPU identity and multi-GPU

| limit | detail |
|---|---|
| One GPU per analysis | Each output describes one selected GPU. There is no combined all-GPU map. |
| Inventory must verify | An incomplete GPU manager or device list is refused (`GPU_INVENTORY_UNVERIFIED`), also under `--trust-override`. One readable GPU is not proof of one installed GPU. |
| Labelled inputs | Multi-GPU analysis requires PCI-labelled VRAM inputs (`--gpu-data`). Unlabelled VRAM is refused. |
| Not supported | PEER translation, broadcast/SLI descriptor expansion. |
| Runtime format evidence | Unreadable GMMU format fields leave the comparison unverified. A readable contradiction still reports disagreement. Missing fields never become a matching zero or false value. |
| Unknown residency | An allocation whose resident GPU cannot be read is excluded and counted, never assigned to the selected GPU. |

## RM walk, ownership and attribution

| limit | detail |
|---|---|
| Not exhaustive | The walk follows the driver's client and resource lists. What those lists do not reach is not found by the walk. `linux.nvidia.scan.Scan` searches RAM for driver objects and compares them with the walk, but agreement covers only the scan-eligible objects and is not proof that the walk enumerated everything. |
| Object identity | A cast requires the current object's readable own RTTI, even if its class layout was already cached. Unreadable identity is counted as a cast failure; a readable contradiction is counted separately. |
| Object scan bounds | Each scanned class must declare a size from 8 bytes through 16 MiB and keep its relative and base pointers within that object. Other classes are excluded with `SCAN_CLASS_LEFT_OUT`. This is a processing budget, not an NVIDIA ABI size limit. |
| Integrity counters | Check for pruned nodes, map-pointer mismatches and discrepancies between declared and observed entry counts. These affect how much of the walk can be trusted. |
| Snapshot consistency | A RAM image taken during a driver update can contain inconsistent reference counts or duplicate-list links. Treat affected allocations as uncertain. |
| Allocated but unowned framebuffer | The allocator can mark bytes allocated even when no reachable record identifies an owner. Keep those bytes unattributed. |
| Owned but allocator-free | A resource can reference bytes the allocator marks free. The report preserves this contradiction. |
| `likely_owner` | Where no structural route to an owner exists, `likely_owner` is a majority-vote label, not a finding. |
| Ownership scope | Framebuffer ownership uses RM-visible client records and verified root descriptors. Imported or fabric memory and child-descriptor ownership are not validated. Whole-framebuffer views own nothing. Unverified references are never merged into an owner. |
| Byte totals | `Clients` byte columns sum resource references, including duplicates, suballocations and views. They are not unique physical capacity. For video-memory mappings, `pages` and `peer_pages` count page-table entries; system-memory pages count 4 KiB units. |
| Shared system memory | One host allocation can be mapped by several GPUs. Residency is not exclusive access. |
| Task list | When a requested process is absent from the task list, a bounded lookup through the initial PID namespace can recover an exact process leader (`TASK_PID_INDEX_RECOVERY`). Nested namespaces, unsupported layouts and ambiguous links are refused. This does not make the task list complete. |

## GPU page tables and VA spaces

| limit | detail |
|---|---|
| Missing tables | An unavailable page table leaves a gap. The tool reports the VA space and extent it could not walk. |
| Untranslated system-memory mappings | A mapping without a verified host translation remains untranslated. A missing translation does not establish that the underlying page is absent. |
| View mappings outside the acquisition | Mappings through a framebuffer view can point outside the acquired range. They are reported separately from ordinary mappings. |
| Version 3 page tables | Aperture values are checked as the generator computes them from the driver source, not as the driver binds them at run time. End-to-end translation is not validated on hardware. |
| Overlaps | A GPU virtual address covered by several saved mappings is ambiguous. The reader refuses to choose between them. |
| SYS page lists: budget | A system-memory mapping whose host pages are not one contiguous run is listed page by page. One mapping may list at most 1,048,576 pages (4 GiB), and all VA spaces of an image together at most 4,194,304. A mapping that needs more than what is left is kept without its page list and counted untranslated; its space has `complete` false and `VAS_SYS_DETAIL_BUDGET`, and the layer check differs on those mappings. The other spaces are unaffected. |

## CUDA unified memory (UVA route)

| limit | detail |
|---|---|
| Page budget | The route lists at most 262,144 pages (1 GiB of system memory) per map or per `uva` run, and stops with `UVA_PAGE_BUDGET`. A process with more than 1 GiB of such buffers is listed only up to the budget. |
| File page cache | A fallback page must point back to the inode's address space. Conflicting physical pages for one file index, unreadable backlinks and foreign pages are refused as `pagecache-error`; traversal order cannot choose a winner. Observed conflicts or foreign pages also prevent inferring absence for unseen indices. Identical repeated references remain usable. |
| Damaged VMA list | A VMA list that stops reading keeps the VMAs before the break (`UVA_VMA_LIST_CUT`). Volatility's maple-tree walk can drop an unreadable VMA without raising, so on a damaged address space a page shown as outside every VMA is not proven to be. |

## Acquisition and coverage

| limit | detail |
|---|---|
| Not atomic | RAM and VRAM are read at different times on a running machine. |
| Unacquired ranges | Framebuffer that was not acquired supports no claim, including no claim of absence. It is never read as zeros. |
| Upper framebuffer regions | The image may omit reserved regions near the top of the framebuffer. Check its recorded bounds before drawing conclusions about coverage. |
| VRAM files are mapped whole | See [INSTALL.md](INSTALL.md#memory-use). |

## Channels

| limit | detail |
|---|---|
| Supported pairs | See [hardware coverage](#hardware-coverage) for the exact channel and driver combinations. |
| Command rings | This release does not decode command rings, pushbuffers or a channel's saved state. Channel records serve process association only. |
| Multi-GPU | Sweeping all of RAM for unassociated instance blocks is refused in multi-GPU mode. |

## Profiles and generated tables

| limit | detail |
|---|---|
| Driver symbols | The builder generates an ISF from the driver core object (`nv-kernel.o`). It omits the Linux integration type `nv_linux_state_t` and symbol `nv_linux_devices`, so the corresponding GPU identity check is unavailable. No prebuilt ISFs ship with the package. |
| Incomplete profile | A profile generated before a required table existed is refused by name (`PROFILE_INCOMPLETE`). Rebuild it. |
| Generator rules | The table and format generators parse the driver source. Changes such as a mid-file redefinition can prevent correct decoding. New source tags can also introduce layout changes that individual readers cannot handle. |
| Profile by version | When the image names no driver build, a profile is taken by version alone only with `--trust-override`, recorded as an anomaly. |
