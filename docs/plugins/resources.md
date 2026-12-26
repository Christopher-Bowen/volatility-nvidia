# linux.nvidia.resources — every RM resource reference

Every RM client and resource reference, with each Memory object's aperture, size, NVOS32 type and attributes, PTE kind
and its physical and IOMMU runs, from the driver's own structures in RAM. The columns follow the compatible
`v17` format: per client a summary row (TreeDepth 0) and then its references (TreeDepth 1).

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv linux.nvidia.resources.Resources \
    --nvidia-profile "$PROFILE" --base "$BASE" --names v17 --ranges-max 1000000 > "$OUT/walk.csv"
```

Reads: RAM (the RM walk; class names from each object's NVOC RTTI). `--names v17` uses fixed compatibility tables
and displays placement as `-` for OsDescMemory and GpuUserSharedData. The default uses tables generated from
the driver source and displays the placement the walk read for every class.

Shared options: host, rm.

## Options

| option | what |
|---|---|
| `--ranges-max` | physical runs listed per allocation (default 8, applied in code; a `-c` config value is honoured) |
| `--names` | `generated` (default: the tag's tables) or `v17` (fixed compatibility tables) |

## Columns

| column | basis | meaning |
|---|---|---|
| `Base` | observed | the reference's MapNode address (client row: the RmClient) |
| `Process` | inferred | the client's process (leader comm), as `clients` |
| `Thread` | observed | the creating thread's comm |
| `PID` | observed | `RmClient.ProcID` |
| `hResource` | observed | the resource handle (client row: hClient) |
| `Parent` | observed | the parent's handle (`0x0` when unreadable, as the legacy format) |
| `classID` | observed | the resource's class id |
| `Class Name` | inferred | from the object's own NVOC RTTI (client row: `RmClient`); `Unknown` when it does not read |
| `pResource` | observed | the resource object's kernel address (client row: the RsClient) |
| `AddrSpace` | inferred | the address-space name at the tag (client row: bytes per address space and `refs=`) |
| `Size` | observed | the Memory object's size (client row: FBMEM bytes) |
| `Type` | inferred | NVOS32 type name at the tag |
| `Bpp` | inferred | decoded from attr |
| `Layout` | inferred | decoded from attr |
| `Compr` | inferred | decoded from attr |
| `Pitch` | observed | the descriptor's pitch |
| `Attr` | observed | NVOS32 attr word |
| `Attr2` | observed | NVOS32 attr2 word |
| `Kind` | inferred | PTE kind name at the tag |
| `PhysAddr` | observed | the first physical address |
| `Pages` | inferred | pages the pteArray walk read |
| `Runs` | inferred | contiguous physical runs |
| `PhysRanges` | inferred | the first `--ranges-max` runs; in `v17` mode, `?` for a failed walk or one exceeding the format's PTE limit; otherwise the walk's status |
| `IovaRanges` | inferred | the IOMMU runs (SYSMEM) |
| `Src` | inferred | `tree` (or `tree-freed`): where the walk met the reference |
| `File` | inferred | empty compatibility column |
| `MemDescGPU` | observed | descriptor residency OBJGPU pointer; generated output only, N/A if unknown |
| `MemoryGPU` | observed | referencing Memory object's OBJGPU pointer; can differ from residency; generated output only |

Unknown: `?` in `PhysRanges` (walk failed), `0x0` Parent when unreadable, `Unknown` class name, empty names where the
walk read no value.

## Files

None.
