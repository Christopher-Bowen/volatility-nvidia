# NVIDIA driver layout contract

[`nvidia_core.yaml`](nvidia_core.yaml) describes the symbols, types, fields, constants and
class IDs the readers need. Its reference layout comes from driver 570.133.07. NVIDIA can
move a field between releases, so a reader looks up the offset in the profile for the
driver in the image. The contract also checks assumptions fixed in the code, such as
array strides and the widths of values read from memory.

## External profiles

The package ships no prebuilt driver profiles. Follow the [profile builder guide](../tools/profile/README.md)
to generate a profile from the exact NVIDIA open driver tag for your Linux x86-64 image.
Use the [compatibility guide](../compat/compat.md) to interpret the assessment for your
driver tag. The builder supports open kernel modules only.

A profile keeps the following files together in one directory.

| File | Purpose |
|---|---|
| `profile.json` | Driver build identity, source information and file checksums |
| `nvidia.json.gz` | Volatility Intermediate Symbol File (ISF) with types and symbols from the driver core object (`nv-kernel.o`) |
| `rm_tables.json` | Resource Manager constants and class IDs generated from the same source |
| `gmmu_formats.json` | GPU page-table formats generated from that source |
| `layout.json` | Observed layout, check results and any incompatible sections |
| `provenance.txt` | Build record |

The driver ISF alone lacks constants defined in source headers. Keep the generated tables with
the ISF. No acquisition software is needed. A Volatility analysis also requires separate Linux
symbols for the captured kernel.

Use `--nvidia-profile` with the profile directory or `--profile-dirs` with its parent to select a
matching profile. The plugins check the driver version, module flavor, architecture and build
type against the image's driver build string. Do not combine a profile with `--nvidia-isf`.

## Check a driver layout

The builder evaluates the contract and saves its findings in `layout.json`. Inspect `counts`
and `breaks` before analyzing a capture. To repeat the checks after installation, set
`PROFILE` to the directory containing the generated `profile.json` and run the following.

```sh
PROFILE="$HOME/nvf-profiles/nvidia-570.133.07-open-x86_64"
nvf-contract "$(nvf-paths contract)" "$PROFILE/nvidia.json.gz" --nvidia-profile "$PROFILE"
```

Use the actual directory for your release. The profile supplies the generated RM tables
for the constant and class ID checks. With `--nvidia-profile`, give only that profile's ISF.
The version comes from the profile. If you also pass `--tag`, it must agree.

To check the kernel sections and save the results separately, supply the matching Linux
kernel ISF and a new output path in a restricted directory outside the checkout.
Leave the generated profile files intact.

```sh
KERNEL_ISF=/path/to/kernel.json
OUT=/path/to/case-results
nvf-contract "$(nvf-paths contract)" "$PROFILE/nvidia.json.gz" \
    --nvidia-profile "$PROFILE" --kernel-isf "$KERNEL_ISF" --compat "$OUT/observed.json"
```

| Status | Interpretation |
|---|---|
| `ok` | Present and consistent with the reference where one exists. |
| `missing` | A required name could not be resolved. The check fails. |
| `fail` | A fixed assumption differs, such as pointer size, endianness or a field width. The check fails. |
| `warn` | A layout or table value differs from the reference. |
| `route` | The reader uses a known alternative member for this release. |
| `note` | An item expected to be absent is present. |
| `info` | An optional item is absent. |
| `skipped` | The required input was omitted, such as a Linux kernel ISF or the tables for constants and class IDs. |

Use `--strict` to check the reference release for drift. It also treats `warn` and `route` as
failures, even when the code can read the new layout. For another release, start with the
default checks. Use `-v` to include successful items.

A `missing` or `fail` result can prevent a reader that relies on the affected section from running.
Confirm that the profile matches the driver build and review the reported items. Passing the
contract checks does not establish that an image contains all the pages needed for analysis.

## Compare two ISFs

`nvf-isfdiff` reports changes in type sizes, field offsets and types, and the presence of enums
and symbols. Set `OTHER` to another generated profile directory.

```sh
OTHER="$HOME/nvf-profiles/nvidia-570.211.01-open-x86_64"
nvf-isfdiff "$PROFILE/nvidia.json.gz" "$OTHER/nvidia.json.gz"
nvf-isfdiff "$PROFILE/nvidia.json.gz" "$OTHER/nvidia.json.gz" --contract "$(nvf-paths contract)"
```

The second command focuses on the contract's types, field paths and symbols. The command
returns status 1 when the compared layouts differ. This can be expected across driver releases.

A full module ISF from `nvidia.ko` also contains Linux interface types and symbols absent
from a core profile. In particular, the absence of `nv_linux_devices` and `nv_linux_state_t` in a core build disables
one GPU identification method. The contract treats these items as optional.

See the [command reference](../docs/CLI.md) for all options.
