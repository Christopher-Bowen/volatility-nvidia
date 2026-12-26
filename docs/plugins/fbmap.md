# linux.nvidia.fbmap — every framebuffer byte, accounted for

Runs tiling `[0, fb_size)`. Each run has one class (`nvforensics.fbmap`): `owned` (a client FB allocation, labelled
with RM's owner of it), `rm-structure` (an instance block or page-table page the GMMU walk found), `rm-allocated`
(RM's PMA has the frame allocated but no client owns it), `outside-pma` (no PMA region covers it), `free` (PMA free),
`unattributed` (PMA state unknown). Free, outside-PMA and unattributed runs are split where the acquired content
changes between zero and nonzero 4 KiB pages. When content scanning is enabled, every class reports
acquired bytes at a partial page boundary separately as `partial`. Inspect those bytes directly with
`Dump` when their content matters. A full page scan cannot tell which part of a page holds nonzero data.
An FB view (a class that describes FB without allocating it, PhysicalMemory) owns nothing and classifies no run.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv linux.nvidia.fbmap.FbMap \
    --nvidia-profile "$PROFILE" --base "$BASE" --vram "$VRAM@0" --summary --json --no-content
```

Reads: RAM (the RM walk; the PMA from the Heap an FBMEM descriptor points at, verified by its NVOC class, with every
region's descriptor and per-frame bitmaps, `nvforensics.rm.pma`) and VRAM (the GMMU walk; zero/nonzero content).
Refused before the walk when the ISF's PMA layout breaks (`require_layout(..., "pma")`). The checks
`owner_overlap_bytes`, `owned_but_pma_free_bytes` and `structure_in_pma_free_bytes` must be zero; each nonzero one is
warned.

Shared options: host, rm, vram.

## Options

| option | what |
|---|---|
| `--summary` | bytes per class and content instead of the runs |
| `--json` | also write `nvidia_fbmap.json.gz` |
| `--no-content` | do not read VRAM for zero/nonzero pages |

## Columns

| column | basis | meaning |
|---|---|---|
| `Start` | inferred | the run's first FB offset |
| `End` | inferred | its end (exclusive) |
| `Size` | inferred | bytes |
| `Category` | inferred | the class above (summary: the class, and a `total` row) |
| `Content` | inferred | per 4 KiB page of acquired bytes: `zero` (`reads-zero` where the acquisition is copied-unverified), `nonzero`, `mixed`, `partial`, `zero-filled`, `not acquired`, `not scanned` or `unreadable` (summary: per content); nothing interprets content |
| `NonzeroBytes` | inferred | bytes in nonzero 4 KiB pages; `N/A` where no page was counted (not acquired, zero-filled, partial, unreadable, not scanned or `--no-content`) |
| `Acquisition` | inferred | the acquisition's status for the run (`copied`, `copied-unverified`, `hole`, `zero-filled`, `absent`) |
| `PMA` | inferred | RM's allocator state name for the run's frames (from the tag's tables), `outside` or `unknown` |
| `Owner` | inferred | `process/pid/hResource` of the first holder (owned runs; empty otherwise) |
| `Owners` | inferred | distinct allocations holding it, by root MEMORY_DESCRIPTOR (more than one is an overlap) |
| `Refs` | inferred | Memory objects referencing it (dup'd objects share one allocation: `Refs` ≥ `Owners`) |
| `Structure` | inferred | GPU structures found in it by the GMMU walk: instance blocks, page-directory and page-table pages |
| `Spaces` | inferred | PDBs of the VA spaces mapping it, space-separated; non-VID roots are qualified with `@SYS_COH` / `@SYS_NONCOH` |

## Columns (--summary)

| column | basis | meaning |
|---|---|---|
| `Bytes` | inferred | bytes of that class and content |
| `MiB` | inferred | the same in MiB, one decimal |
| `Percent` | inferred | of the FB size |

(`Category` and `Content` as above.)

Unknown: `unattributed` class and `unknown` PMA state where the PMA state is not known; `outside` only when every
region RM lists was read and none holds the frame; `N/A` NonzeroBytes without content.

## Files

| file | when | what |
|---|---|---|
| `nvidia_fbmap.json.gz` | `--json` | runs, totals, checks and PMA regions (`mtime=0`) |

PMA JSON keeps `regions[].state_known` separate from unreadable attribute bitmaps. A region's `free_frames`
is `null` when its allocation state is unknown or any part of it overlaps another accepted region.
`allocation_state_complete` is true only when every listed region
is accepted, its allocation bits are readable, and accepted regions do not overlap. This describes the selected
PMA, not an exhaustive inventory of all GPU allocations. `coverage_known` only says whether refused spans can be
located; it does not establish allocation-state completeness.

`bitmap_free_frames` is a complete total only when `allocation_state_complete` is true; otherwise it is `null`.
`known_region_free_frames` counts only undisputed, readable free frames. If accepted PMA regions overlap, both
FbMap and Translate return `unknown` in the intersection. The JSON field `pma.overlaps` records each disputed
interval with an exclusive end and per-region counts by claimed state. Frames outside the intersection retain
their own evidence.
RM's saved `stats_free_frames` is preserved independently. Missing non-allocation attributes do not invalidate
known allocation bits.

Page-table inventories use `(pdb_aperture, pdb)` within the selected GPU's analysis. Equal numeric VID/SYS roots
retain separate table lists and labels; their distinct structure evidence is not overwritten.
