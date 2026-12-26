# linux.nvidia.translate — where an address is, and whose it is

Each `--va` is translated through the VA space's page tables (the `NvidiaGMMULayer` the plugins build: VID pages to
the framebuffer, SYS pages through the IOMMU map to host physical memory) and each `--fb` looked up directly. A row
gives the mapping covering the address, the resolved address and the layer it is in, the client allocation holding
that FB byte (RM's owner of the allocation), RM's allocator state for its frame, and whether the acquisition holds
it. An address that does not translate gets its reason in `Status` and nothing else, never a guess.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv linux.nvidia.translate.Translate \
    --nvidia-profile "$PROFILE" --base "$BASE" --vram "$VRAM@0" \
    --pdb 0x1234000 --va 0x200000000 0x200200000
```

Refused before the walk when the ISF's PMA layout breaks; refused with nothing to translate, or `--va` without
`--pdb`. A requested VA space is refused when no VA space has that PDB (including when damaged
RM records hide it), or when its record does not give its big-page size. These refusals come from the
shared layer builder before any address is translated; neither case permits guessing a space or page size.

Shared options: host, rm, vram.

## Options

| option | what |
|---|---|
| `--pdb` | the VA space (its PDB, hex); needed for `--va` |
| `--va` | GPU virtual addresses (hex) to translate in `--pdb` |
| `--fb` | framebuffer offsets (hex) to look up |

## Columns

| column | basis | meaning |
|---|---|---|
| `Kind` | input | `VA` or `FB` |
| `Address` | input | the address asked about |
| `PDB` | input | the VA space (`N/A` for FB) |
| `MapVA` | observed | the covering mapping's page VA |
| `MapSize` | observed | its page size |
| `Aperture` | observed | its aperture |
| `PTEKind` | observed | its PTE kind |
| `Target` | inferred | `FB` or `RAM`: the layer the address resolves into |
| `Physical` | inferred | the FB offset or host physical address |
| `Owner` | inferred | `process/pid/hResource` of the FB allocation holding the byte; `UNATTRIBUTED` when none |
| `PMA` | inferred | the allocator state name for the frame, `outside` (every region RM lists read, none holds it) or `unknown` |
| `Acquisition` | inferred | the acquisition's status at the byte, with its reason when not `copied`; `host memory` for RAM |
| `Status` | inferred | `ok`, or why the address does not translate |
| `GPU` | inferred | selected GPU's PCI address, or N/A when identity is unavailable |

Unknown: `N/A` in every column the translation did not reach; `UNATTRIBUTED`; PMA `unknown`.

## Files

None.
