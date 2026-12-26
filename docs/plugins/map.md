# linux.nvidia.map — the GpuMemoryMap of a capture

The RM walk, host IOMMU, discovered GPU VA spaces, UVA routes and cross-checks form one GpuMemoryMap v1 document
(**[GPU_MEMORY_MAP.md](../GPU_MEMORY_MAP.md)**: every field, its basis and meaning). The driver tag, chip, FB size and
PCI address come from the image; options override them only where they agree, or with `--trust-override`, and the
producer block's `identity` records where each value came from. No map is written when they cannot be settled, when
the RM walk finds no clients (unless `--allow-empty`), or when the document does not validate against the schema.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" linux.nvidia.map.Map \
    --nvidia-profile "$PROFILE" --base "$BASE" --vram "$VRAM@0"
```

Reads: RAM through Volatility (kernel layer, symbol tables, tasks, process layers, page cache); VRAM through the
acquisition (unacquired ranges are never read as zeros). `--base` is required (command line or config).

Shared options: host, rm, vram.

## Options

| option | what |
|---|---|
| `--uva-pid` | select process IDs for CUDA UVA translation. Each attempted process route feeds the cross-check. A PID without a unique associated space is skipped. A missing task or unreadable process layer can prevent translation |
| `--uva-auto` | also every live structurally associated process found in the image (most SYS pages first; after any `--uva-pid`) |
| `--capture-id` | optional case label. By default it is derived from the RAM path |
| `--no-legacy` | do not write the record-format part files |
| `--allow-empty` | write a map even when the RM walk found no clients |

## Columns

| column | basis | meaning |
|---|---|---|
| `Log` | inferred | the run log, one line per row (also `nvidia_map.log`): warnings, the three-way report, what was written |

Unknown: what a map does not know is `null` or carries the walk's status, never filled in (GPU_MEMORY_MAP.md,
Conventions); the log names each refusal.

## Files

| file | when | what |
|---|---|---|
| `nvidia_map.json.gz` | always | the GpuMemoryMap v1 (validated; `mtime=0`) |
| `nvidia_map.log` | always | the run log |
| `nvidia_rm.json` | unless `--no-legacy` | the RM walk (`nvforensics-rm-walk/1`) |
| `nvidia_walk.csv` | unless `--no-legacy` | the walk as the legacy CSV (`resources --names v17`) |
| `nvidia_vtd.csv` | Intel, unless `--no-legacy` | the VT-d runs, in the legacy columns (those of `iova`) |
| `nvidia_vtd.log` | Intel, unless `--no-legacy` | the VT-d unit and context lines |
| `nvidia_vaspaces.json` | unless `--no-legacy` | the VA spaces, in the legacy VA-space form |
| `nvidia_three_way.txt` | unless `--no-legacy` | three-way comparison of the host IOMMU, RM and CPU routes |
| `nvidia_uva_<pid>.csv` | unless `--no-legacy`, per UVA pid | the process's SYS pages, in the legacy columns (those of `uva`) |

Volatility suffixes a name that already exists in the output directory: use an empty one.

If no supported VT-d context is available, the map has `iommu.vtd: null` and the
three-way check has no hardware side; see [LIMITS.md](../LIMITS.md#host-iommu).
