# Installation

## Requirements

| what | version |
|---|---|
| Python | 3.10 or later |
| Volatility 3 | 2.26 or later |
| `numpy` and `pyyaml` | Installed automatically with the package |
| Build tools | `setuptools` 77.0.3 or later and `wheel` for a source build |

For reproducible work, pin the dependency versions and record the versions actually installed.
The [analysis limits](LIMITS.md) describe separate constraints on GPU models, driver versions
and image contents.

## Install from a checkout

```sh
git clone https://github.com/Christopher-Bowen/volatility-nvidia.git
cd volatility-nvidia
python3 -m venv /path/to/nvf-env
. /path/to/nvf-env/bin/activate
python -m pip install .
```

For example, to pin Volatility to 2.28.2 during installation, run the following command.

```sh
python -m pip install "volatility3==2.28.2" .
```

To build archives before installation, use an isolated build environment and a separate output directory.

```sh
python -m pip install build
python -m build --outdir /path/to/build-output
/path/to/nvf-env/bin/python -m pip install /path/to/build-output/volatility_nvidia-1.0.2-py3-none-any.whl
```

For an offline target, prepare a wheelhouse containing the project and its dependencies. Install with
`--no-index --find-links /path/to/wheelhouse`. [Generate the driver profile](#prepare-a-driver-profile)
on a connected build host and transfer the entire generated directory alongside the wheelhouse. Keep
memory images on the analysis host.

### Optional application packages

From the current source checkout or unpacked 1.0.2 source archive:

```sh
python -m pip install . ./extensions/ai ./extensions/desktop ./extensions/browser
vol --offline -p "$(nvf-ai-paths);$(nvf-desktop-paths);$(nvf-browser-paths)" -h
```

The application packages require core 1.0.2 or later. Install them with the local core in one
transaction; they are not contained in the published v1.0.1 downloads. Browser also requires the
desktop package. The core wheel alone does not install any optional package.

To build their separate wheels, run `python -m build extensions/ai --outdir /path/to/build-output`
and repeat for `extensions/desktop` and `extensions/browser`. Install all four wheels together.
An offline wheelhouse must also include their declared dependencies.

See the [AI](../extensions/ai/README.md), [desktop](../extensions/desktop/README.md) and
[browser](../extensions/browser/README.md) instructions for analysis inputs and limits.

### What is installed

The wheel holds the `nvforensics` library, plugins, driver contract, driver compatibility guide
and layer checker. They are stored inside the `nvforensics` package
(`nvforensics._plugins`, `nvforensics._contract`, `nvforensics._compat`, `nvforensics._tools`). These
directories are storage, not an import API. No top-level `nvidia` or `plugins` package is installed.

Use `nvf-paths` to locate the installed assets.

```sh
nvf-paths plugins        # the directory to give to vol -p
nvf-paths contract       # nvidia_core.yaml
nvf-paths compat         # directory containing the driver compatibility guide
nvf-paths check_layers   # check_layers.py
```

Volatility loads the plugins from that path:

```sh
vol --offline -p "$(nvf-paths plugins)" -h
```

Use `vol` and `nvf-paths` from the same environment. No checkout and no `PYTHONPATH` are needed after
installation. `nvf-paths` uses installed assets first and refuses a missing asset by name; it never borrows
one from a nearby checkout.

The wheel and sources contain **no prebuilt NVIDIA profiles**. Use the [profile builder](../tools/profile/README.md)
from the same version of the source checkout or unpacked source archive to prepare them separately.

### Working from the checkout

With an editable install (`pip install -e .`), `nvf-paths plugins` prints the checkout's `plugins`
directory and the commands above work unchanged.

The console scripts are `nvf-paths`, `nvf-contract`, `nvf-isfdiff`, `nvf-vaspaces-diff`, `nvf-iommu-check`,
`nvf-map-check`, `nvf-fbmap-ranges`, `nvf-fbmap-summary` and `nvf-targets`. [CLI.md](CLI.md) describes them.

### Check the map validator without images

From the source checkout, run `nvf-map-check validate examples/synthetic/valid.json`.
The [synthetic examples](../examples/synthetic/README.md) include a second file that the validator
should reject. Neither check needs a GPU, a memory image or kernel symbols.

## Tools that run from a checkout

Run these tools from the source checkout or unpacked source archive. Use the same Python environment
as the installed package.

| tool | purpose |
|---|---|
| [tools/channels](../tools/channels/REBUILD.md) | optionally regenerate the three channel hardware tables with Git, Python and a C11 compiler |
| [tools/profile](../tools/profile/README.md) | build an external profile (ISF, tables and layout) from the open driver tag |
| `tools/rm_tables/gen_rm_tables.py`, [tools/gmmu_fmt](../tools/gmmu_fmt/README.md) | the table generators the profile builder calls |
| `tools/isf_build/repair_isf.py` | fixes a known dwarf2json output problem; called by the profile builder |

The profile builder needs `gcc`, `make`, `git`, `gzip`, `readelf`, a `dwarf2json` binary and network access
to NVIDIA's public source repository.

## What you must supply

The package analyses saved images. It includes no captures, kernel symbols or capture tools.
Check the [plugin list](plugins/README.md) for each command's inputs.

1. **A RAM image** of the Linux host.
2. **The kernel ISF for that exact kernel build.** Volatility needs it to find tasks, modules and page
   tables. Build it with `dwarf2json` from the kernel's debug symbols (`vmlinux` with DWARF, plus
   `System.map`), as the Volatility 3 documentation describes, and place it under a `linux/` directory
   inside a symbols directory that you pass with `vol -s`. An ISF of another build of the same release is
   not detected as wrong when its release string matches, so match the build exactly.
3. **For plugins that read VRAM**, the GPU memory files from the same capture and the framebuffer
   offset of the first byte in each file.
4. **For NVIDIA driver analysis**, a complete external profile for the captured driver's build.
   Keep the NVIDIA profile separate from Volatility's Linux kernel symbol directory.

## Case workspace

Keep source code, original evidence and analysis results in separate locations. Choose a
restricted workspace outside the checkout. Use absolute paths and run the following in
the shell where you activated the installed package. Replace the example paths first.

```sh
umask 077
CASE_DIR=/path/to/case-workspace
RAM=/path/to/ram.lime
VRAM=/path/to/vram.raw
mkdir -p "$CASE_DIR/cache" "$CASE_DIR/symbols/linux"
OUT=$(mktemp -d "$CASE_DIR/results.XXXXXX")
```

Place the matching kernel ISF in `$CASE_DIR/symbols/linux/`. Check that `OUT` names the
new directory before running any analysis. Create a new results directory for each run.
Keep the paths and permissions appropriate to the sensitivity of the case.

The examples use `--offline` for Volatility, a separate cache and `-o "$OUT"` for plugin files.
Shell redirection is independent of `-o`. Redirect any saved console output to the same
protected location. Maps, logs, settings and CSV files can expose device identifiers,
addresses, paths and process names.

## Prepare a driver profile

If you do not know the driver release, run `Info` with the Linux kernel symbols first. Read
`nvidia.version` and, where available, the driver's `NVRM_ID` and `build` rows. Without the NVIDIA
profile you can inspect the module version, but GPU identity checks will be incomplete.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv linux.nvidia.info.Info
```

From the source root on the connected build host, list tags and set `TAG` to the exact open-driver version.
Use a dedicated output directory and an executable `dwarf2json`. The
[profile guide](../tools/profile/README.md) explains the dependencies, build logs and batch workflow.

```sh
python3 tools/profile/build_profile.py tags
TAG=570.133.07  # example only
PROFILES="$HOME/nvf-profiles"
D2J="$PROFILES/bin/dwarf2json"  # or the absolute path to your dwarf2json executable
python3 tools/profile/build_profile.py check --out "$PROFILES" --dwarf2json "$D2J" &&
python3 tools/profile/build_profile.py build "$TAG" --out "$PROFILES" --dwarf2json "$D2J" --jobs 4
```

Inspect the `reads` lines for the readers you plan to use. The output includes the generated ISF,
RM constants, GMMU formats, layout assessment, provenance and a manifest with file hashes.
Keep that directory intact. To check the generated profile, run the following on the analysis
host, adjusting `PROFILES` if you transferred it.

```sh
PROFILE="$PROFILES/nvidia-$TAG-open-x86_64"
nvf-contract "$(nvf-paths contract)" "$PROFILE/nvidia.json.gz" --nvidia-profile "$PROFILE"
```

Kernel-specific checks are skipped unless you also pass `--kernel-isf` with the Linux kernel ISF.
The contract checks driver layouts. A tag appearing on the source server does not guarantee a
successful build, a compatible layout or support for every GPU.

## Using saved images

### RAM

Use `linux.nvidia.info.Info` to inspect the driver and locate `g_clientListBehindGpusLock` in the
module's symbol table. Set `BASE` to the address it reports for the commands that walk RM.
The plugins compare an independently supplied `--base` with the symbol when available.

Only a LiME image or an ELF core carries a length the tooling can compare against. Truncation of a raw
image goes undetected. See [RAM image checks](LIMITS.md#ram-image-checks).

### VRAM

For one GPU, supply flat files as `FILE@FB_BASE`. File offset `i` corresponds to framebuffer byte
`FB_BASE + i`. For example, if `vram.raw` begins at framebuffer offset zero, use the following command.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv \
    linux.nvidia.fbmap.FbMap --nvidia-profile "$PROFILE" --base "$BASE" --vram "$VRAM@0"
```

For a split image, pass each file with its actual offset, for example `--vram "$PART_A@0" "$PART_B@$OFFSET"`. Ranges that no file covers are
reported as not acquired. They are never read as zeros.

On hosts with several GPUs, use a [PCI-labelled input registry](GPU_ROUTING.md).

### Capture timing

RAM and VRAM saved at different times can disagree even when they came from the same machine.
Compare the recorded capture times and check the allocation consistency and reference counts in
the report. The plugins can flag some inconsistencies, but cannot reconstruct a single instant
from images taken at different times.

## Running

For a single profile, name the directory containing `profile.json`.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv \
    linux.nvidia.info.Info --nvidia-profile "$PROFILE" --vram "$VRAM@0"
```

For several profiles, supply their parent directory instead. The captured driver's build must
match exactly one profile. Check the reported driver and profile before continuing.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv \
    linux.nvidia.info.Info --profile-dirs "$PROFILES" --vram "$VRAM@0"
```

Use one selection method per run. Do not combine it with `--nvidia-isf`. A standalone driver
ISF lacks the generated tables. If a profile is missing, incompatible or incomplete, rebuild it
from the correct open release.

Volatility can save resolved settings with `--save-config "$OUT/vol.json"` before the plugin name.
Review those settings before using `-c "$OUT/vol.json"` again for the same case.

Keep the following constraints in mind.

- Use an empty output directory for each run. Volatility adds a suffix to a file name that already exists.
- Never write outputs or caches next to evidence.
- A kernel that uses five-level paging (LA57) needs an explicitly saved five-level configuration;
  Volatility 2.28.2 stacks four-level layers automatically. A known mismatch is refused
  (`KERNEL_PAGING_MISMATCH`).

## Memory use

The plugins map every VRAM file whole and keep the files mapped for the run. Under an address-space limit
(`ulimit -v`, `RLIMIT_AS`) the sum of the file sizes counts against the limit, so an acquisition larger than
the limit is refused before a byte is read. A memory cgroup limit charges only what is actually read and is
the better way to bound a run. No general RAM requirement is stated; it depends on the image sizes and the
number of mappings.
