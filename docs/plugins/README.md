# The `linux.nvidia` plugins

One page per plugin: what it reads, every option, every output column and file, and which column is read from the
image and which the tool works out.

| plugin | page | reads | one line |
|---|---|---|---|
| `linux.nvidia.info.Info` | [info](info.md) | RAM (+ VRAM manifest, optional) | what a capture is: kernel, boot, NVIDIA modules, ISF check, GPU identity, acquisition |
| `linux.nvidia.facts.Facts` | [facts](facts.md) | RAM | RM's own records of the GPU, raw (OBJGPU, MemoryManager, Heap, GMMU formats, WPR) |
| `linux.nvidia.clients.Clients` | [clients](clients.md) | RAM | one row per RM client: process, thread, bytes per aperture, dup'd references |
| `linux.nvidia.resources.Resources` | [resources](resources.md) | RAM | every RM resource reference with its Memory object's placement |
| `linux.nvidia.iova.Iova` | [iova](iova.md) | RAM | one PCI device's hardware-IOMMU map, IOVA → physical runs |
| `linux.nvidia.uva.Uva` | [uva](uva.md) | RAM + a VA-space JSON | a VA space's SYS pages through the owning process (CUDA UVA) |
| `linux.nvidia.vaspaces.VaSpaces` | [vaspaces](vaspaces.md) | RAM + VRAM | every GPU VA space, one row each |
| `linux.nvidia.gmmu.Gmmu` | [gmmu](gmmu.md) | RAM + VRAM | every GPU mapping, one row per PTE |
| `linux.nvidia.fbmap.FbMap` | [fbmap](fbmap.md) | RAM + VRAM | every framebuffer byte: owner, PMA state, structures, acquisition, content |
| `linux.nvidia.translate.Translate` | [translate](translate.md) | RAM + VRAM | a GPU VA or FB offset → where it is and whose it is |
| `linux.nvidia.dump.Dump` | [dump](dump.md) | RAM + VRAM | a GPU VA range or FB range out of the images into a file |
| `linux.nvidia.map.Map` | [map](map.md) | RAM + VRAM | the GpuMemoryMap of a capture ([GPU_MEMORY_MAP.md](../GPU_MEMORY_MAP.md)) |
| `linux.nvidia.scan.Scan` | [scan](scan.md) | RAM | NVOC objects found in physical memory, compared with the RM walk |

`layers.py` (the `NvidiaFBLayer` and `NvidiaGMMULayer` translation layers), `adapters.py` and `base.py` are shared
code. See [CLI.md](../CLI.md) for the `nvf-*` commands and [LIMITS.md](../LIMITS.md) for coverage limits.

## Running the examples

1. Set up a [case workspace](../INSTALL.md#case-workspace) outside the checkout.
   The examples use `CASE_DIR` for symbols and cache, `OUT` for a new results directory,
   `RAM` for a saved RAM image and `VRAM` for a flat VRAM file starting at offset zero.
   Use [PCI-labelled inputs](../GPU_ROUTING.md) if the host has several GPUs.
2. Use [Info](info.md) to identify the open driver release. [Build a matching profile](../../tools/profile/README.md)
   separately and set `PROFILE` to the directory containing `profile.json`.
3. Run `Info` with the profile. Set `BASE` to the reported `g_clientListBehindGpusLock`
   address for commands that walk RM. Substitute values from your image for any sample
   PID, page directory or address.

Keep outputs with the case. The `-o` option directs plugin files to the results directory.
The shell handles CSV redirection separately. A map, configuration file or report can
include evidence paths, memory addresses, process names or device identifiers.

For a collection of profiles, substitute `--profile-dirs "$PROFILES"` for `--nvidia-profile "$PROFILE"`.
The parent directory must contain exactly one profile matching the driver's flavor, architecture,
version and build type. Use this selection for the RM plugins and GPU detection in [Iova](iova.md).
[Uva](uva.md) works from the Linux image and a previously generated VA-space JSON file.

## Basis of a field

Each column on a page carries one basis:

- **observed** — read from the image as the driver or kernel stored it (a handle, a PTE's address, a module's
  version), rendered without judgement;
- **inferred** — worked out by the tool from what it read (an owner, a PMA state name, a verdict, a classification,
  a count); the page says from what;
- **input** — from the command line or a file given on it.

**Unknown** is never filled in: a cell the tool could not read or decide shows Volatility's `N/A`, or the plugin's
own word for it (`?`, `None`, `Unknown`, `UNATTRIBUTED`, `unknown`, `RM-internal / unknown`, `(exited)`), and each
page says which.

## Shared options

Every plugin's options are its own (on its page) plus one or more of these groups (`plugins/linux/nvidia/base.py`).
Volatility's CLI spells `nvidia_profile` as `--nvidia-profile`. A `-c` config file can supply the settings.

**host** (`host_requirements`): the Volatility components, not options.

| requirement | what |
|---|---|
| `kernel` | the Linux kernel module (symbols and layer) |
| `pslist` | Volatility's `PsList` 4.x, the task list |
| `linux_modules` | Volatility's `Modules` 3.x, the module list |

**rm** (`rm_requirements`; includes **host**): the RM walk and the GPU's identity. The tag, chip, FB size and PCI
address come from the image; an option equal to the image is noted, a different one refused unless
`--trust-override`, and required only where the image gives nothing. There are no built-in defaults.

| option | what |
|---|---|
| `--base` | runtime address of `g_clientListBehindGpusLock` (see the `driver` rows in [Info](info.md)); required, on the command line or in the config, by every plugin that walks RM (all but `info`, `iova` and `uva`) |
| `--tag` | driver version, normally taken from the image. A version alone supplies no driver symbols or tables |
| `--nvidia-isf` | standalone NVIDIA ISF input. Incompatible with profile options and insufficient for RM analysis without matching generated tables |
| `--nvidia-profile` | one matching driver profile directory containing `profile.json` |
| `--profile-dirs` | directories to search for a single profile matching the image's driver build |
| `--no-verify-parent` | also descend into a child whose `pParent` does not point back (turns the parent check off) |
| `--trust-override` | record a conflicting override, profile selected by version alone or contradictory RM base as an anomaly. This cannot supply missing tables |
| `--fb-size` | GPU framebuffer size (from the image; this overrides) |
| `--chip` | GPU chip as the driver names it (from the image; this overrides) |
| `--bus` | GPU PCI bus; an explicit selector must uniquely match the verified inventory |
| `--devfn` | GPU PCI devfn, `(device << 3) \| function`; combined with bus when given, must uniquely match |

**vram** (`vram_requirements`): one of `--gpu-data`, `--vram-manifest` or `--vram` is required by every plugin that
reads VRAM.

| option | what |
|---|---|
| `--gpu-data` | PCI-labelled VRAM input registry; required for multi-GPU analysis; selects only the matched GPU files or manifest ([GPU_ROUTING.md](../GPU_ROUTING.md)) |
| `--vram-manifest` | Capture manifest with file ranges and a bound. A conflicting `gpu.pci` stops analysis before the image files are read. A missing label is reported as unverified. Mixing VRAM sources across saved configuration and command line is refused. |
| `--vram` | VRAM image files as `FILE@FB_BASE` when there is no manifest |
| `--sweep-ram` | also search RAM for instance blocks |

Unacquired framebuffer ranges are never read as zeros (`nvforensics.acq`); a refusal names what is missing.

## Refusals every RM plugin shares

A plugin that walks RM (`base.make_walker`) first checks the ISF's layout for the walk, and `fbmap`, `translate`,
`facts` and `scan` also for their own reads (`base.require_layout`, `nvforensics.layout.READERS`): a
layout that breaks is refused by name (`LAYOUT_UNSUPPORTED`, `ISF_MISMATCH`). The GPU identity refuses a closed
(proprietary) kernel module (`DRIVER_NOT_SUPPORTED`) and an identity the image cannot settle (`gpuid.IdentityError`);
a profile missing a required table is refused (`PROFILE_INCOMPLETE`), as is a profile that cannot read the image's
build (`gpuid.ProfileRefused`: `PROFILE_MISMATCH`, `PROFILE_NOT_FOUND`, `PROFILE_AMBIGUOUS`). `Info` reports these
profile problems as rows. The shared image check can stop any plugin that reads the kernel,
including `Info`, with `KERNEL_PAGING_MISMATCH` when the layer conflicts with the image's paging mode.

Every plugin that reads the kernel first checks the image itself (`base.image_checks`) and warns, by code, when a
LiME image or an ELF core ends inside a segment its own header declares (`RAM_IMAGE_TRUNCATED`), or the kernel ISF's
kernel sources name another release than the image's uname, or uname does not read from the image through it
(`KERNEL_ISF_MISMATCH`); `info`'s `image.checks` row says what was compared (`not compared` when nothing was); a
check that cannot run is never fatal; a map counts them in `checks.anomalies`. A VRAM file the manifest lists but
the capture lacks is absent (`ACQ_FILE_MISSING`), one shorter than its range absent past its end
(`ACQ_FILE_SIZE_MISMATCH`). Anomaly codes and their meanings: [GPU_MEMORY_MAP.md](../GPU_MEMORY_MAP.md) and
`nvforensics/anomalies.py`.

Module symbol traversal refuses with `nvforensics.identity.ModuleSymbolBudgetExceeded` and `MODULE_SYMBOL_BUDGET`
when the image declares more than 1,048,576 symbols in a module. This is a work budget, not a hardware limit. The
whole table is refused before iteration; a partial name map is never used, and accepted tables retain symbols beyond
Volatility's default 4,096 cap.

Profiles include the ISF, matching generated tables and a layout assessment. File hashes detect
missing or changed components. A matching build key and intact hashes cannot authenticate the
installed driver binary. For profile errors, check the release and regenerate the full directory
using the [profile guide](../../tools/profile/README.md).

`RM_BASE_MISMATCH` refuses a known contradictory `--base`; canonical-equivalent addresses agree. An absent module
anchor is explicitly not compared. The existing trust option retains both contradictory values as `ID_BASE_TRUSTED`.
Missing or unreadable required kernel DMAR symbols/types cause `VTD_LAYOUT_UNSUPPORTED`; they never become an empty,
physical-identity route. Scalable-capable units with unknown mode are undecided (`VTD_MODE_UNVERIFIED`); known
scalable mode is unsupported (`VTD_MODE_UNSUPPORTED`).
