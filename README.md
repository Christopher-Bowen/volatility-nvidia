# volatility-nvidia

Offline NVIDIA GPU memory analysis for Volatility 3 on Linux x86-64.

Source repository: [Christopher-Bowen/volatility-nvidia](https://github.com/Christopher-Bowen/volatility-nvidia).

The 13 core plugins use the NVIDIA driver's Resource Manager (RM) structures in a saved RAM image to identify
GPU clients and resources. With a corresponding video memory (VRAM) image, they also reconstruct GPU
address spaces and map readable allocations to the processes recorded by the driver.

This software is based on research described in **Correlating RAM and VRAM for Structured NVIDIA
GPU Memory Forensics**, by Christopher J. Bowen, Andrew Case, James Ghawaly, and Golden G. Richard III
(DFRWS EU, forthcoming).

![RAM and VRAM forensics: saved images and matching symbols feed offline analysis, producing memory maps, process associations, coverage reports and readable byte extraction.](docs/images/ram-vram-forensics.svg)

## Scope and limitations

- The plugins support NVIDIA's **open kernel modules**. Analysis of closed drivers is refused
  (`DRIVER_NOT_SUPPORTED`).
- You supply saved images. The package includes no capture software or memory images. Several
  [plugins](docs/plugins/README.md), including `Info` and `Clients`, can work from RAM alone.
- The map covers reachable, readable allocations. Missing pages, conflicting records and differences
  in capture timing can limit attribution. A process label alone cannot establish who used an allocation
  or when. The core reports memory layout and coverage. Optional application packages add the bounded interpretations described below.
- Coverage varies by GPU and driver version. Read the [support limits](docs/LIMITS.md#hardware-coverage)
  before relying on the results.

## Requirements

- Python 3.10 or later
- Volatility 3, version 2.26 or later
- `numpy` and `pyyaml` (installed as dependencies)
- For analysis, a Linux x86-64 RAM image and the Volatility symbol file (ISF) for that exact kernel build.
  To build a GPU memory map, also supply VRAM files from the same capture.
- A matching NVIDIA driver profile for GPU analysis. **No prebuilt NVIDIA driver profiles are included.**
  The [profile builder](tools/profile/README.md) generates the driver symbols, tables and layout
  checks from NVIDIA's open source. Linux kernel symbols are a separate input.

## Quick start

From a source checkout or unpacked source archive, install into a virtual environment and check the
example map. This step needs neither a GPU nor a profile.

```sh
python3 -m venv "$HOME/nvf-env" && . "$HOME/nvf-env/bin/activate"
python -m pip install .
vol --offline -p "$(nvf-paths plugins)" -h | grep nvidia
nvf-map-check validate examples/synthetic/valid.json
```

The [synthetic example](examples/synthetic/README.md) should report `valid`. It checks the map
schema without a capture. It cannot verify image parsing or process attribution.

### Generate a driver profile

Use the release tag of the open NVIDIA module in the RAM image.
[Identify the driver version](docs/INSTALL.md#prepare-a-driver-profile) with `Info` if needed.
You can try any numeric release listed by `tags`. First, [install `dwarf2json`](tools/profile/README.md)
and make sure `gcc`, `make`, `git`, `gzip` and `readelf` are on your `PATH`. Run the following
commands from the source root on Linux x86-64.

```sh
python3 tools/profile/build_profile.py tags
TAG=570.133.07  # replace with the exact driver release in the image
PROFILES="$HOME/nvf-profiles"
D2J="$PROFILES/bin/dwarf2json"  # or the absolute path to your dwarf2json executable
python3 tools/profile/build_profile.py check --out "$PROFILES" --dwarf2json "$D2J" &&
python3 tools/profile/build_profile.py build "$TAG" --out "$PROFILES" --dwarf2json "$D2J" --jobs 4
```

Use a dedicated output directory. The builder downloads the selected release and compiles
the driver core without installing a driver. Inspect the `reads` results for the operations you
need. A successful build alone cannot establish support for a chip or a new driver layout.

```sh
PROFILE="$PROFILES/nvidia-$TAG-open-x86_64"
nvf-contract "$(nvf-paths contract)" "$PROFILE/nvidia.json.gz" --nvidia-profile "$PROFILE"
```

Keep all files in `$PROFILE` together. Reuse the directory for matching builds. To select from
several profiles, replace `--nvidia-profile "$PROFILE"` in the Volatility commands below with
`--profile-dirs "$PROFILES"`. The plugins look for one match to the captured driver's build.

### Analyse saved images

Use a restricted case directory **outside the checkout and separate from the images**.
Each run can record file paths, addresses and process names. Keep these outputs and the
Volatility cache with the case. Never attach them to public reports.

For a single GPU, set the absolute paths below to your [inputs](docs/INSTALL.md#what-you-must-supply).
This example uses a LiME RAM image and a flat VRAM file starting at framebuffer offset zero.
Place the matching kernel ISF under `$CASE_DIR/symbols/linux/`, then inspect the image.
Run the commands in the same shell from the source root.

```sh
umask 077
CASE_DIR=/path/to/case-workspace
RAM=/path/to/ram.lime
VRAM=/path/to/vram.raw
mkdir -p "$CASE_DIR/cache" "$CASE_DIR/symbols/linux"
OUT=$(mktemp -d "$CASE_DIR/results.XXXXXX")
```

Confirm that `OUT` is the new directory and that the kernel ISF is in place.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv \
    linux.nvidia.info.Info --nvidia-profile "$PROFILE" --vram "$VRAM@0"
```

Check `Info` for the kernel, NVIDIA modules, GPU identity and driver profile diagnostics. If it finds
`g_clientListBehindGpusLock` in the module's symbol table, use the address from that `driver` row as
`--base` in the next commands.

List the RM clients, then build the map.

```sh
BASE=0x...          # the g_clientListBehindGpusLock value from Info
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv \
    linux.nvidia.clients.Clients --nvidia-profile "$PROFILE" --base "$BASE"

vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" \
    linux.nvidia.map.Map --nvidia-profile "$PROFILE" --base "$BASE" --vram "$VRAM@0"
```

After a successful run, `$OUT/nvidia_map.json.gz` records clients, resources, VA spaces, mappings, host IOMMU translations,
cross-checks and anomalies. [docs/GPU_MEMORY_MAP.md](docs/GPU_MEMORY_MAP.md) describes
each field. To add the CUDA unified-memory route for a particular process, append `--uva-pid PID`
using an actual process ID from the image.

Read the map with Python’s standard library or check it against the images again. The layer checker
reopens the RAM image named in the map and expects it in LiME format.

```sh
python examples/map_memory.py "$OUT/nvidia_map.json.gz"
python "$(nvf-paths check_layers)" --nvidia-profile "$PROFILE" --map "$OUT/nvidia_map.json.gz" --vram "$VRAM@0"
```

For a host with more than one NVIDIA GPU, use a GPU selector and
[PCI-labelled VRAM inputs](docs/GPU_ROUTING.md).

## Optional application packages

The current source adds three separately installed packages. From the source root, install the core
and extensions together; the application packages require core 1.0.2 or later. The published v1.0.1
archives remain the earlier core-only release.

```sh
python -m pip install . ./extensions/ai ./extensions/desktop ./extensions/browser
vol --offline -p "$(nvf-ai-paths);$(nvf-desktop-paths);$(nvf-browser-paths)" -h
```

- [AI](extensions/ai/README.md): allocation inventory, exact GGUF matching, build-pinned GGML
  tensor recognition and restricted layer-zero KV token-candidate recovery.
- [Desktop](extensions/desktop/README.md): texture-descriptor inventory and decoding of supported
  uncompressed surfaces. No window, application or on-screen visibility attribution is provided.
- [Browser](extensions/browser/README.md): captured Chromium process identity, allocation ownership
  evidence and byte extraction. Typed SharedImage recovery and tab/URL attribution are unsupported.

Each package documents its supported layouts, required evidence and refusal conditions. These
features do not expand the core's GPU/driver support or establish an atomic capture.

## Documentation

| page | what |
|---|---|
| [docs/INSTALL.md](docs/INSTALL.md) | installation, kernel symbols and image inputs |
| [docs/plugins/](docs/plugins/README.md) | one page per plugin: options, columns, files |
| [docs/CLI.md](docs/CLI.md) | the `nvf-*` commands |
| [docs/GPU_MEMORY_MAP.md](docs/GPU_MEMORY_MAP.md) | the map document, field by field |
| [docs/LIMITS.md](docs/LIMITS.md) | hardware coverage and interpretation limits |
| [docs/GPU_ROUTING.md](docs/GPU_ROUTING.md) | analysing one GPU of a multi-GPU host |
| [tools/channels](tools/channels/REBUILD.md) | rebuild and verify the three channel hardware tables |
| [tools/profile](tools/profile/README.md) | generate and verify profiles from open-driver release tags |
| [contract/README.md](contract/README.md) | the driver contract and layout checks |

## Layout

```
nvforensics/            the library for RM records, GMMU formats and walks, IOMMU decoding, image
                        coverage and the GpuMemoryMap. Only nvforensics/vol/ imports Volatility.
plugins/linux/nvidia/   the Volatility plugins: info, facts, resources, clients, iova, uva, vaspaces, gmmu,
                        fbmap, translate, dump, map, scan; and the two translation layers
contract/               nvidia_core.yaml (the driver symbols and fields the core checks)
compat/                 driver compatibility guide
tools/channels/         rebuilds the channel hardware fields
tools/profile/          builds profiles from NVIDIA open-module source
tools/rm_tables/        generator for the RM constant tables (used by the profile builder)
tools/gmmu_fmt/         generator for the GMMU page-table formats (used by the profile builder)
tools/isf_build/        repair_isf.py, a fix-up for dwarf2json output (used by the profile builder)
tools/check_layers.py   re-checks a map against the images through the translation layers
extensions/             separately installed AI, desktop surface and browser packages
examples/               a standard-library map reader and synthetic schema examples
docs/                   the pages listed above
```

## How the plugins work

Volatility provides the Linux kernel symbols, tasks and process layers. The plugins use the
`nvforensics` library to interpret driver objects, GPU page tables and host IOMMU translations.
The RM walker reads field offsets from the driver ISF at runtime. The
[driver contract](contract/README.md) records assumptions that need to be checked when layouts change.

## Reporting problems

Use a minimal synthetic example when reporting a bug. Keep captures, actual maps, memory contents and
identifying details out of issues. See [SECURITY.md](SECURITY.md) for confidential reporting.

## License

The project's original work is licensed under the [Volatility Software License 1.0](LICENSE).
[NOTICE](NOTICE) lists the terms for NVIDIA and Nouveau material and credits the other projects used here.

Keep both files with redistributions. If you share covered additions, publish the corresponding
source and editable data as described in the license. The source archive includes the
[table generator and rebuild instructions](tools/channels/REBUILD.md).
