# tools/gmmu_fmt — GMMU page-table formats from the driver source

The GPU's page-table entry layouts (field bit ranges, aperture encodings, page sizes, level structure) are
not in the driver's debug information. They are C macros and initialiser functions in the driver source,
and they differ by GPU family and by driver release.

`gen_gmmu_fmt.py` reads them from a checkout of NVIDIA's open-gpu-kernel-modules and writes one JSON file.
The runtime (`nvforensics/gmmu/fmt.py`) reads that JSON from the selected driver profile.

The [profile builder](../profile/README.md) runs this generator automatically and saves
`gmmu_formats.json` beside the symbols and RM tables for the same driver build.

## Running it directly

```sh
TAG=570.133.07
OUT="$HOME/nvf-gmmu-$TAG"
git clone --depth 1 --branch "$TAG" https://github.com/NVIDIA/open-gpu-kernel-modules "$OUT/source"
python3 tools/gmmu_fmt/gen_gmmu_fmt.py "$OUT/source" -o "$OUT/gmmu_formats.json"
```

| argument | meaning |
|---|---|
| `tree` | an open-gpu-kernel-modules checkout at a release tag |
| `-o`, `--out` | the JSON file to write (required) |
| `--commit` | the tag's commit, for a tree that is not a git checkout |

The tree must carry `NVIDIA_VERSION` in `version.mk`. Use a clean Git checkout or supply its commit
with `--commit`. The output records the release, the commit and SHA-256 hashes for the individual
format and address-width inputs. Chip discovery also scans generated sources. The recorded commit
identifies that set of files collectively.

## What it reads

- `dev_mmu.h` and `dev_ram.h`: field bit ranges, aperture encodings, the instance block's page-directory
  fields.
- Every `INIT_FIELD_*` call and every `kgmmuFmtInitLevels_*` body in `kern_gmmu_fmt_*.c`, evaluated for
  big-page shifts 16 and 17.
- The HAL dispatch in `g_kern_gmmu_nvoc.c`: which chip uses which initialiser.

## Differences between releases

- A GPU family whose initialiser file a release does not ship is listed under `families_absent`. It is
  never filled in from another release. Version 3 apertures exist only in releases that ship the Hopper
  initialiser.
- When a slot has a single implementation for every chip, the driver does not dispatch it at run time;
  the call is written directly into a generated header. The generator takes such slots for every chip.
- Every initialiser the dispatch names must have been parsed, and the slots the runtime composes a format
  from (levels, PTE, multi-PDE) must be dispatched. Otherwise the generator stops rather than write a
  partial file.

## Limits

The generator parses C source with its own rules, not with a compiler. A few source shapes are known not
to be handled (for example apertures taken from a dispatched initialiser, or a mid-file redefinition).
Review the generated file and the profile's assessment before relying on its formats.
