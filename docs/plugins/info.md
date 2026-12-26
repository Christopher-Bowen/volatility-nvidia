# linux.nvidia.info — what a capture is

The kernel and boot a RAM image came from, the NVIDIA modules loaded, whether the nvidia ISF describes the driver
build in the image, the GPU(s) as the image records them, the options a map would be built with and where each came
from, and (given VRAM) what the acquisition holds. Info reports driver and profile problems in the
`Check` column. If the selected kernel layer conflicts with the paging mode recorded in RAM,
the shared image check stops analysis with `KERNEL_PAGING_MISMATCH`. Select the matching
kernel layer before continuing. Missing paging evidence leaves the mode unverified.

Run `Info` without a driver profile first if you need the module version. Then
[generate the matching profile](../INSTALL.md#prepare-a-driver-profile) and set `PROFILE` to its
directory to enable the GPU and driver layout checks. The VRAM input is optional.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv linux.nvidia.info.Info
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv linux.nvidia.info.Info \
    --nvidia-profile "$PROFILE" --vram "$VRAM@0"
```

Reads: RAM through Volatility's own objects (uname, boot time from `tk_core`, the boot id, the module list, each
`nvidia*` module's version, srcversion, taints, memory regions, section bases and own symbol table); the GPU identity
by every route the image gives (`nvforensics.rm.gpuid`); VRAM only for the acquisition summary.

Shared options: host, rm, vram.

## Options

| option | what |
|---|---|
| `tainting` | component: Volatility's `Tainting` 1.x, to decode a module's taint flags (not an option) |

## Columns

| column | basis | meaning |
|---|---|---|
| `Section` | inferred | `kernel`, `module`, `driver`, `gpu`, `options` or `acquisition` |
| `Item` | inferred | the field, e.g. `boot_id`, `nvidia.version`, `isf.layout`, `gpu.chip`, `options.tag`; `image.checks` (ok) or one `image.anomaly` row per damage the image shows (`RAM_IMAGE_TRUNCATED`, `KERNEL_ISF_MISMATCH`) |
| `Value` | observed | the value as the image (or input) holds it; `N/A` when absent |
| `Source` | inferred | where the value came from: `image` (RAM), `input` (config or command line), `isf`, `package`, `image+isf`, `isf+tables`, `image+input`, `acquisition`; empty for the acquisition's FB size when the options were refused |
| `Check` | inferred | the verdict for the row, or empty: `ok`, `ok (override agrees)`, `MISMATCH`, `UNKNOWN`, `ABSENT`, `1 route`, `REFUSED`, `NOT SUPPORTED`, `TAG_UNSUPPORTED`, `OVERRIDE`, `TRUSTED`, `TRUSTED (read at --tag's layout)`, `symbol offsets differ` (with how many differ and the prelinked-object/other-build qualification), `symbol offset differs`, `ANOMALY`, `WARN`, `never generated`, `not given`, `not settled`, `not checked (no shared symbols)`, `<n> past their section`, `not compared` (the image checks compared nothing) |

Checks, as the module docstring defines them: `driver.version` (module version vs `--tag`); `gpu.*` (ok when every
route the image gives agrees, two or more; `1 route`; `MISMATCH`; `UNKNOWN` when no route reads); `options.*`
(`ok`, `ok (override agrees)`, `OVERRIDE`, `TRUSTED`, `REFUSED`); `driver.base` (`g_clientListBehindGpusLock` in the
module's symbol table vs `--base`); `isf.layout` (every symbol the ISF and the module share at the ISF's section
offset: disagreement forbids using those offsets as runtime addresses; a prelinked object can differ after linking
without a type-layout change). `isf.layout.meaning` states that this comparison does not establish type-layout
agreement or disagreement. Type/field checks remain separate; a matching version alone does not clear them.

Unknown: `Value` is `N/A` wherever the image gives no value, with the row's Check saying why where there is a check
(`UNKNOWN`, `ABSENT`) and empty where there is none (e.g. `boot_time`, `taints`, `NVRM_ID`); an `ABSENT` row may
carry text instead ("not in the modules list", "not in both"); `boot_id` "never generated" when the kernel never
made one.

## Files

None.
