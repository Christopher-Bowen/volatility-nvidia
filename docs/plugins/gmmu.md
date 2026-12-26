# linux.nvidia.gmmu — every GPU mapping

One row per PTE of each VA space (or of `--pdb`): the VA, the aperture and address the PTE holds, page size, kind and
flags, the host physical address of a SYS page, and the owner of a VID page. A big-page entry governs its range:
small-page entries below it produce no row, because the GPU reads them only below an all-zero big-page entry.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv linux.nvidia.gmmu.Gmmu \
    --nvidia-profile "$PROFILE" --base "$BASE" --vram "$VRAM@0" --pdb 0x1234000
```

Shared options: host, rm, vram.

## Options

| option | what |
|---|---|
| `--pdb` | Select a VA space by its hexadecimal page directory base. The command fails unless exactly one space matches. If multiple spaces share the base, omit this option and filter by both `PDB` and `PDBAperture` in the output. |

## Columns

| column | basis | meaning |
|---|---|---|
| `PDB` | observed | the space's page directory base |
| `VA` | observed | the mapping's GPU virtual address |
| `Size` | observed | the page size the PTE maps |
| `Aperture` | observed | VID, SYS_COH, SYS_NONCOH or PEER |
| `PA` | observed | what the PTE holds: an FB offset (VID), an IOVA (SYS behind an IOMMU) or a peer address |
| `Kind` | observed | the PTE kind |
| `Phys` | inferred | a SYS mapping's host physical address (first 4 KiB): through the IOVA map when its host pages are one translated run, or `PA` itself under VT-d pass-through or no IOMMU; `N/A` for VID and PEER rows, and when the IOVA does not translate, the host pages are not one run, or only some translate (the map's `phys_pages` lists them) |
| `Owner` | inferred | `process/pid/hResource` only when one FB allocation owns the whole VID mapping; `UNATTRIBUTED` when the whole range is unowned; `MIXED` when it crosses allocation boundaries or owned/unowned gaps. The map's `owner_ranges` gives the byte partitions |
| `Flags` | observed | `vol=`, `ro=`, `comptag=` where the format has the field |
| `PDBAperture` | observed | The aperture containing the page directory. The `Aperture` column describes the mapped page. |

Unknown: `N/A` (Phys), `UNATTRIBUTED` (Owner), a flag the format lacks is left out. `MIXED` is an explicit
ownership-boundary marker: do not charge the row's `Size` to any one process or allocation. One row per PTE is retained.

## Files

None.
