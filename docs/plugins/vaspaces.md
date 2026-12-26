# linux.nvidia.vaspaces — every GPU VA space

Each row describes a GPU virtual address space, its page directory, instance blocks, likely owner
and mappings. The plugin searches VRAM for instance blocks and optionally searches RAM with
`--sweep-ram`. It walks each page directory using the GMMU format generated for the chip.

The RM walk supplies framebuffer allocation records for VID pages. SYS translation uses the
IOVA map built from RM's `_pIommuMappings` and the supported Intel VT-d route. For each unreadable table the plugin reports the affected VA space and extent once and
includes them in the JSON output.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv linux.nvidia.vaspaces.VaSpaces \
    --nvidia-profile "$PROFILE" --base "$BASE" --vram "$VRAM@0" --json
```

Shared options: host, rm, vram.

## Options

| option | what |
|---|---|
| `--json` | also write `nvidia_vaspaces.json` |

## Columns

| column | basis | meaning |
|---|---|---|
| `PDB` | observed | the page directory base, from the instance block |
| `Aperture` | observed | the PDB's aperture (VID, SYS_COH, SYS_NONCOH) |
| `LikelyOwner` | inferred | the client whose allocations hold the most VID bytes of the space (the `likely_owner` field of the JSON), or the creator of the FB view it maps exactly; a label, not a fact about who created the space |
| `InstBlocks` | observed | instance blocks naming this PDB |
| `BigPageKiB` | observed | 64 or 128 from the instance block; `N/A` when the block does not say (never assumed) |
| `VidPages` | inferred | VID mappings (PTEs) |
| `VidMiB` | inferred | their bytes, MiB |
| `SysPages` | inferred | SYS 4 KiB pages mapped |
| `SysTranslated` | inferred | of those, pages the IOVA map translates |
| `Missing` | inferred | tables the walk could not read, counted by kind (JSON) |
| `VaLow` | observed | the lowest mapped VA |
| `VaHigh` | observed | the highest mapped VA |

Unknown: `RM-internal / unknown` when no client allocation holds any of the space's VID bytes; `N/A` for a VA range or
big-page size not read. Rejected instance-block candidates are counted by reason in the log.

## Files

| file | when | what |
|---|---|---|
| `nvidia_vaspaces.json` | `--json` | every space in the legacy VA-space form plus each space's `missing_tables` (every table not read, why, and the VA extent not walked) |

Retained candidates can carry `VAS_VA_OVERLAP`, `VAS_VID_OUTSIDE_FB` or `VAS_ROOT_TABLE_CONFLICT` in their
anomalies. These qualify contradictory mapping/root interpretations without deleting their raw mappings or claiming
a precise lifetime. A lower-level-table witness is taken only from an otherwise noncontradictory, untruncated walk.
The walk sets `complete` to false when it hits a budget or cannot choose a big-page size. Missing
acquisition bytes have separate diagnostics. A completed walk alone cannot establish that a candidate is
a current valid address space. If blocks for the same PDB and aperture disagree about the page size,
`VAS_BIG_PAGE_DISAGREE` marks that root. It retains its instance-block addresses without any mappings.
The GMMU layer refuses ambiguous VAs.
