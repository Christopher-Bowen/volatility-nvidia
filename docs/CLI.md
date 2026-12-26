# The `nvf-*` commands

The nine commands below locate package assets, inspect driver symbols and check or compare saved
results. To analyse a memory image, use the [Volatility plugins](plugins/README.md).
Positional arguments are required. Each table marks required options.

## nvf-paths

Locate assets in a checkout or installation. No NVIDIA ISF directory ships with this release.
`nvf-paths isf` reports that limitation. Use an [external profile](INSTALL.md#prepare-a-driver-profile)
for the image's driver build.

| argument | what |
|---|---|
| `<asset>` | `plugins`, `contract`, `compat` (driver compatibility guide) or `check_layers` |

## nvf-contract

Evaluate `contract/nvidia_core.yaml` against an ISF (`nvforensics.contract`).

| argument | what |
|---|---|
| `<contract>` | the contract YAML |
| `<isf>` | driver ISF JSON (`.json` or `.json.gz`); several allowed |
| `--kernel-isf` | Linux kernel ISF for sections with `target: kernel` |
| `--nvidia-profile` | directory of a matching profile. Supply its `nvidia.json.gz` as the only driver ISF to check constants and class IDs with the profile's RM tables |
| `--tag` | optional driver version, which must match the specified profile. On its own it requires installed driver tables, absent in this distribution. Omitting both options skips table checks |
| `--strict` | treat `warn` (layout drift) and `route` (alternate field) as failures |
| `--compat` | Write a file for one ISF or use a directory for several. If two input names would produce the same report, use separate invocations with distinct output paths. |
| `-v/--verbose` | list ok items too |

## nvf-isfdiff

Diff two ISFs: sizes, field offsets and field types of user types; presence of enums and symbols
(`nvforensics.isfdiff`).

| argument | what |
|---|---|
| `<a>` | the first ISF |
| `<b>` | the second ISF |
| `--contract` | restrict to the types and symbols this contract names |
| `--limit` | differences shown per kind (default 40) |

## nvf-vaspaces-diff

Compare two VA-space reports: `linux.nvidia.map`'s or `linux.nvidia.vaspaces`' `nvidia_vaspaces.json` against a
report in the legacy format, or two runs. The comparison counts repeated mappings
and checks process associations when the reference supplies them.

| argument | what |
|---|---|
| `<new>` | the report under test |
| `<ref>` | the reference report |
| `--limit` | differences shown (default 10) |

## nvf-iommu-check

Compare Intel VT-d runs with RM's IOVA map and, optionally, the CPU route.
To build the RM map from `nvidia_rm.json`, pass the same external driver profile
used by `Map`. The alternate `--manifest` input already holds the mapping data.

The CSV must have unique column names including `IOVA`, `Phys` and `Length`.
A header with no data rows describes zero mappings. A missing header or malformed
row stops the check with exit status 2.

For the default files from a single Intel `Map` run, set `OUT` to the external results
directory and `PROFILE` to the matching profile directory.

```sh
nvf-iommu-check --vtd "$OUT/nvidia_vtd.csv" \
    --rm-json "$OUT/nvidia_rm.json" --nvidia-profile "$PROFILE" \
    --vaspaces "$OUT/nvidia_vaspaces.json"
```

| argument | what |
|---|---|
| `--vtd` | **required**: `linux.nvidia.iova` CSV (or a CSV in the legacy format) |
| `--rm-json` | **one of --rm-json / --manifest, required**. Supply the `nvidia_rm.json` walk from `Map` with `--nvidia-profile`. |
| `--nvidia-profile` | Matching external driver profile directory, required with `--rm-json`. Omit it with `--manifest`. |
| `--manifest` | **one of --rm-json / --manifest, required**. Supply a legacy mapping manifest in JSON. |
| `--uva` | `linux.nvidia.uva` CSV (or a CSV in the legacy format): the CPU route |
| `--vaspaces` | VA-space JSON, e.g. `linux.nvidia.vaspaces`' `nvidia_vaspaces.json` (per-space coverage) |
| `-o/--out` | write the text report here |
| `--json` | write the numbers here |
| `--compare` | Compare with a saved current-format report. Identical report text passes; any difference returns exit status 1. Counts are never adjusted. |

The IOMMU CSV records translations without a completeness receipt. `nvf-iommu-check` therefore
reports omitted RM/CPU pages as `unverified`, with `absent` zero. Observed agreements and
disagreements still count. A map produced by the image walker records whether its hardware walk
was complete; only a complete translating walk supports an absence comparison.

The text and JSON output paths must differ from each other and from every input, including
the comparison baseline and driver-profile files. Aliases through relative paths, symbolic
links or hard links are refused before either output is written.

## nvf-map-check

Validate GpuMemoryMaps ([GPU_MEMORY_MAP.md](GPU_MEMORY_MAP.md)), check them against a record, compare two maps.

### record

Checks distinguish JSON booleans from numbers, including nested values. Numeric `1` cannot satisfy
an expected `true`. Hexadecimal strings remain case-insensitive and equivalent numeric values compare equally.

| argument | what |
|---|---|
| `<record>` | the record YAML: the numbers a record claims, as checks over maps |
| `<maps>` | `STATE=map.json[.gz]`, one per state |
| `-v/--verbose` | print passing checks too |
| `--report` | write every check result as JSON here; must not alias a record or map input |

### compare

| argument | what |
|---|---|
| `<a>` | the first map |
| `<b>` | the second map |
| `--ignore` | sections or keys to leave out |
| `--show` | differences shown (default 30) |

### validate

| argument | what |
|---|---|
| `<maps>` | maps to validate against the schema |

## nvf-fbmap-ranges

Check a list of FB ranges known from elsewhere against an fbmap. Empty input
or a header alone can succeed with zero ranges. For automated checks, pass
`--expect-ranges N` with the expected positive count.

| argument | what |
|---|---|
| `<fbmap>` | `nvidia_fbmap.json.gz` |
| `<ranges>` | the ranges file (columns as below) |
| `--start-col` | the start's column (default 2) |
| `--size-col` | the size's column (default 3) |
| `--hex` | numbers are hex without a `0x` prefix |
| `--report` | write the result as JSON here; must not alias either input |
| `--expect-ranges` | the number of ranges expected |
| `--expect-class` | every byte in this fbmap class (e.g. `owned`) |
| `--one-owner` | every range held entirely by one owner |
| `--acquired` | every byte in copied FB |

Framebuffer runs must be ordered, non-overlapping and within the declared framebuffer size.
Invalid runs stop the check with exit status 2 before a report is written. Gaps remain uncovered;
overlapping bytes cannot compensate for them.

## nvf-fbmap-summary

The totals, checks and PMA facts of one or more fbmap JSON files (`linux.nvidia.fbmap --json`).

| argument | what |
|---|---|
| `<maps>` | `NAME=path` or `path` |
| `--json` | write the summary as JSON here; must not alias any map input |

Exit 0 requires complete framebuffer coverage, explicit `pma.allocation_state_complete: true`, and zero
must-be-zero checks. Known violations or incomplete framebuffer coverage produce `CHECK FAILED`, including
when PMA is absent. Otherwise, absent PMA or incomplete/unknown allocation state produces a nonzero `SKIPPED`
result. An unknown total prints as `unknown`, with any readable-region subtotal labelled separately. Older fbmap
JSON without the completeness field also skips: regenerate it with the current `linux.nvidia.fbmap --json` before
using it for this check.

## nvf-targets

What to point `translate`, `dump` and `uva` at, chosen from a capture's own outputs.

| argument | what |
|---|---|
| `<vaspaces>` | `nvidia_vaspaces.json` (`linux.nvidia.vaspaces --json`) |
| `--fbmap` | `nvidia_fbmap.json.gz` (`linux.nvidia.fbmap --json`) |
