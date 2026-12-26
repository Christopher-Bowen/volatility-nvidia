# Generate an NVIDIA driver profile

Build one local profile for each NVIDIA **open kernel module** release you need to analyze.
The public package ships no prebuilt driver profiles. Use the exact version, architecture and
build type from the captured system. The example uses the x86-64 Linux Release build of
`570.133.07`. Substitute any matching numeric tag from NVIDIA's
[open kernel modules](https://github.com/NVIDIA/open-gpu-kernel-modules).

A tag means that NVIDIA published the source. The build, layout checks and hardware support
still need to succeed for your case. See [analysis limits](../../docs/LIMITS.md).
The plugins refuse proprietary kernel modules even when an open release has the same number.

The three [channel hardware tables](../channels/REBUILD.md) ship separately from driver profiles.
Generating a driver profile does not regenerate or extend those hardware tables.

## Prerequisites

Use an x86-64 Linux build machine with Python 3.10 or newer, Git, GCC, GNU Make, GNU Binutils
(including `readelf`), gzip and network access to GitHub. The profile build needs no GPU,
kernel headers, root access or driver installation. It leaves the running driver alone.

Run the commands below in the same Bash session from the root of a **source checkout or
unpacked source distribution**. The builder and table generators live there. If you installed
only the wheel, get the matching source distribution for this step. You can build on a separate
machine and transfer the finished directory for offline analysis.

### Prepare the environment

If you already [installed the project](../../docs/INSTALL.md), activate that environment.
Otherwise, create one and install the project and its dependencies, including PyYAML.

```sh
python3 -m venv "$HOME/nvf-env"
. "$HOME/nvf-env/bin/activate"
python -m pip install .
```

Choose a dedicated, writable directory outside the checkout and evidence directories.
Each profile is written into a new child directory. An existing profile directory,
partial output or symlink is refused; use a fresh output location when rebuilding.
The builder replaces its temporary checkout at `$PROFILES/src/$TAG` on each build,
even if you previously kept the source with `--keep-src`.
Keep your own files elsewhere.

```sh
PROFILES="$HOME/nvf-profiles"
mkdir -p "$PROFILES"
```

Use an existing [dwarf2json](https://github.com/volatilityfoundation/dwarf2json) executable
by setting `D2J` to its absolute path, or build the following pinned version with Go 1.18 or
newer and access to the Go module dependencies.

```sh
GOBIN="$PROFILES/bin" go install github.com/volatilityfoundation/dwarf2json@v0.9.0
D2J="$PROFILES/bin/dwarf2json"
"$D2J" --version
```

## Choose the release and build

Check the toolchain, disk space and GitHub connection. Continue after `CHECK OK`.
The connectivity check probes the 570.133.07 tag regardless of the version you plan to build.
The second command lists available numeric release tags in version order.

```sh
python tools/profile/build_profile.py check --out "$PROFILES" --dwarf2json "$D2J"
python tools/profile/build_profile.py tags
```

Use the version recorded in the acquisition notes or the captured module's `NVRM_ID`.
Copy the **entire** matching tag, including any leading zeros in the final component.
For example, `570` alone identifies a branch and is insufficient. If the exact tag is
absent, do not substitute a nearby version.

```sh
TAG=570.133.07
JOBS=4
python tools/profile/build_profile.py build "$TAG" \
    --out "$PROFILES" --dwarf2json "$D2J" --jobs "$JOBS"
```

The builder checks the release tag against `version.mk`, builds the driver core
(`nv-kernel.o`) with production flags and debug information, and converts it with
`dwarf2json`. It generates the Resource Manager (RM) and GPU memory management unit
(GMMU) tables from the same source tree. Add `--keep-src` to retain that checkout.
A normal profile build omits the Linux integration types of a full `nvidia.ko`, so
the GPU identity check that traverses `nv_linux_devices` is unavailable.

## Verify the profile

Use the directory printed on the `profile` line. For a standard x86-64 Release build,
the path follows the pattern below. Check the printed `key` against the captured build.
A successful exit means the builder wrote a profile. Check each `reads` line to see
whether the [driver contract](../../contract/README.md) supports the readers you need.
Inspect `layout.json` if a reader reports a problem.

```sh
PROFILE="$PROFILES/nvidia-$TAG-open-x86_64"
nvf-contract "$(nvf-paths contract)" "$PROFILE/nvidia.json.gz" --nvidia-profile "$PROFILE"
```

This command verifies the profile components against the manifest and checks the NVIDIA
ISF with its matching RM tables. Sections requiring Linux symbols are skipped unless you
also pass `--kernel-isf` with the matching Linux ISF. See the
[driver layout check](../../contract/README.md#check-a-driver-layout) for details.
Repeat this step after transferring the profile and keep a trusted copy of its manifest.
Matching hashes alone cannot authenticate the build or demonstrate correct results on a capture.

| File | Contents |
|---|---|
| `profile.json` | Driver key, source commit, file hashes and assessment summary |
| `nvidia.json.gz` | Volatility Intermediate Symbol File (ISF) for the driver core |
| `rm_tables.json` | RM constants and lookup tables |
| `gmmu_formats.json` | [GPU page-table formats](../gmmu_fmt/README.md) |
| `layout.json` | Observed layouts, checks and unsupported sections |
| `provenance.txt` | Source revision, build settings and tool details |

## Using a profile

Copy the complete six-file directory if you analyze offline. Reset `PROFILES` and `PROFILE`
to the paths on that machine. Supply the captured system's matching **Linux kernel ISF**
separately under `symbols/linux/`. Replace `ram.lime` and `symbols` with your own paths.
Set `CASE_DIR` to a private working directory dedicated to this case. Create the
cache once and reuse it only for this case.

```sh
mkdir -p -m 700 "${CASE_DIR:?Set CASE_DIR first}/cache"
```

To select a specific profile directory, pass the directory containing `profile.json`.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f ram.lime -s symbols \
    -p "$(nvf-paths plugins)" -r csv \
    linux.nvidia.info.Info --nvidia-profile "$PROFILE"
```

Alternatively, pass the **parent** directory containing the generated profiles.
The driver build in the image must match exactly one profile there.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f ram.lime -s symbols \
    -p "$(nvf-paths plugins)" -r csv \
    linux.nvidia.info.Info --profile-dirs "$PROFILES"
```

Inspect the driver, profile and GPU rows in [Info](../../docs/plugins/info.md) before
reusing the same selection option on each subsequent plugin command that needs it.
Use only one of the two selection options. The profile already includes the NVIDIA ISF.

## Many releases

For a batch, save one exact tag per line. Start with the tags you need. To request every
published numeric tag, replace the first command below with
`python tools/profile/build_profile.py tags > "$PROFILES/versions.txt"`. This can require
substantial download time and disk space. Each driver version builds separately.

```sh
printf '%s\n' 550.163.01 570.133.07 > "$PROFILES/versions.txt"
bash tools/profile/build_all.sh --tags "$PROFILES/versions.txt" --out "$PROFILES" \
    --dwarf2json "$D2J" --jobs "$JOBS" --python "$(command -v python)"
```

The batch script skips existing profile manifests and attempts all requested versions.
It exits with status 1 if a build fails or produces no profile manifest.
The summary covers this run. The status file also retains earlier runs.
Inspect `$PROFILES/status.tsv` and `$PROFILES/logs/build-$TAG.log` for each result. To rebuild
an existing version, use a fresh output directory. Review the profile assessment for each
version before use.

## Troubleshooting

| Result | What to check |
|---|---|
| Build failed | Inspect the per-version log. Confirm the tag, tools and disk space. Reduce `JOBS` on memory-constrained hosts. |
| `PROFILE_NOT_FOUND` | Check the parent directory and the driver build recorded in the image. |
| `PROFILE_MISMATCH` | Compare flavor, architecture, version and build type. Generate the correct profile. |
| `PROFILE_AMBIGUOUS` | Select a single verified directory with `--nvidia-profile`. |
| `PROFILE_BY_VERSION` | The image lacks a usable build identity. Investigate the acquisition records before relying on a version alone. |
| `PROFILE_INCOMPLETE` or a hash error | Transfer the whole directory again or rebuild from one tag with the current generators. |
| `LAYOUT_UNSUPPORTED` | The affected reader cannot use this layout. Review the assessment and [limits](../../docs/LIMITS.md). |

Keep the profile, build log and source commit with your analysis records. Review logs and
provenance before sharing any excerpts because they can contain hostnames, user names and paths.
