# Rebuild the three channel hardware tables

The analysis package already contains these tables. Use this guide to inspect or
reproduce them from upstream source. For routine analysis, build the separate
[driver profile](../profile/README.md) for the captured system.

| Generator | Output | Releases and chips |
|---|---|---|
| [gen_hardware.py](gen_hardware.py) | Three channel hardware files with instance and saved-state fields | TU106 and GA106 on 550.163.01, 570.133.07 and 580.178.04, plus AD103 on 570.133.07 |

Building a table for a new version by itself does not establish support for
that chip or driver.

## Set up a workspace

Run the blocks in order in a fresh Bash session at the root of the source
checkout or unpacked source distribution. Wheel users need the matching
source archive. Use Linux, Python 3.10 or newer, Git, `cmp` and a C11 compiler
available as `cc`. Keep Python assertions enabled. No GPU, kernel headers,
driver installation, symbol files or memory images are needed.

For a single table, set `TAGS` to its release. The generator needs the tagged
driver tree, the manuals and the Linux references.

The commands use a new temporary directory for sources, regenerated JSON and
compiler output. They leave the package and installed driver untouched.
Keep this workspace outside evidence and source directories. Use trusted
inputs because the compilers read definitions from them.

```bash
set -euo pipefail
unset PYTHONOPTIMIZE
WORK=$(mktemp -d)
DRIVERS="$WORK/drivers"
REFS="$WORK/references"
OUT="$WORK/output"
CHECKS="$WORK/checks"
TAGS=(550.163.01 570.133.07 580.178.04)
printf 'Workspace %s\n' "$WORK"
```

## Get the inputs

For a full rebuild, fetch three tagged checkouts of
[NVIDIA's open kernel modules](https://github.com/NVIDIA/open-gpu-kernel-modules).
The generator checks the Git tag against HEAD and rejects changed input
files. A source ZIP lacks the Git metadata it needs.

```bash
mkdir -p "$DRIVERS"
for TAG in "${TAGS[@]}"; do
    git clone --depth 1 --branch "$TAG" \
        https://github.com/NVIDIA/open-gpu-kernel-modules.git "$DRIVERS/$TAG"
done
python3 tools/channels/prepare_references.py "$REFS" --download
```

The
[helper](prepare_references.py) fetches four NVIDIA register manuals and five
Linux Nouveau source files at the revisions in
[hardware_references.json](hardware_references.json). It checks SHA-256 hashes
before saving downloads and writes `manifest.json` after all nine files pass.
Existing files are checked and never replaced.

**Offline use.** Skip the download block if you already have the inputs. Set
`DRIVERS` to the directory containing the three checkouts named by tag and
`REFS` to the prepared reference directory. To assemble it manually, put each
file at `$REFS/<repository>/<path>` using the exact values in the reference list.
Retain line endings and Git metadata when transferring checkouts.
The following verification works in both cases and makes no network requests.

```bash
python3 tools/channels/prepare_references.py "$REFS"
```

## Rebuild channel hardware fields

To work on just one channel release, set `TAGS=(570.133.07)` before the loop.
The generator creates the parent directory of its output file.
Every `cmp` should exit successfully without printing a difference.

This step extracts fields from the NVIDIA manuals, cross-checks the tagged
driver and Nouveau sources, then compiles C11 assertions for each supported chip.

```bash
for TAG in "${TAGS[@]}"; do
    python3 tools/channels/gen_hardware.py "$DRIVERS/$TAG" "$REFS" --tag "$TAG" \
        --check-dir "$CHECKS/hardware/$TAG" --out "$OUT/channels/hardware/$TAG.json"
    cmp "$OUT/channels/hardware/$TAG.json" "nvforensics/channels/hardware/$TAG.json"
done
```

Inspect `$CHECKS/hardware/<tag>/<chip>/result.json` for each compiler result.

A full run produces three matching JSON files under `$OUT`. Keep compiler
scratch files under `$CHECKS` local. They can include source excerpts and
absolute paths. If a hash, assertion or comparison fails, check the exact
release, the reference files and the compiler diagnostics before using the output.
The tools do not install generated files or change which tables a plugin loads.
