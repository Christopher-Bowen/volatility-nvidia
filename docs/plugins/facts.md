# linux.nvidia.facts — RM's own records of the GPU, raw

What RM holds about the GPU in RAM, read without interpretation: OBJGPU (verified against RM's complete driver-root
lists: halImpl, chipInfo, busInfo and its decode, gpuId, the UUID, fbLength — the BAR1 aperture, never the FB size),
its MemoryManager and Heap, its KernelGmmu (big-page size, the page-table formats RM built), the memsys static
config, KernelGsp's WPR metadata (`gsp.wpr_meta`, with `valid` against the tag's tables), the descriptors of
OsDescMemory and GpuUserSharedData with one ordinary SYSMEM descriptor for comparison,
every SYSMEM descriptor's IOVA mapping list, the GPU identity by route, and the kernel identity. Nothing here feeds
the map.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv linux.nvidia.facts.Facts \
    --nvidia-profile "$PROFILE" --base "$BASE" --json > "$OUT/facts.csv"
```

Reads: RAM only. Refused by name (`LAYOUT_UNSUPPORTED`, `ISF_MISMATCH`) before the OBJGPU, MemoryManager and Heap
reads when the ISF's layout breaks for `identity` or `pma`; incomplete or conflicting driver lists refuse facts
(`GPU_INVENTORY_UNVERIFIED`). A DMAR unit that does not read from the image (or whose `iommu` pointer is NULL) is
not counted in `vtd.units`: it is listed in `vtd.units_unreadable` and warned as `VTD_UNIT_UNREADABLE`.

Shared options: host, rm.

## Options

| option | what |
|---|---|
| `--json` | also write `nvidia_facts.json` (the whole record, hex strings for addresses) |

## Columns

| column | basis | meaning |
|---|---|---|
| `Section` | inferred | the record's top-level key (e.g. `kernel`, `gpu_inventory`, `identity`, `memdesc_heaps`, `no_ptearray_descriptors`, `control_sysmem_descriptor`, `iommu_lists`, `vtd`, and the per-GPU blocks of `nvforensics.vol.gpu.facts`) |
| `Field` | inferred | the dotted path under it |
| `Value` | observed | the value as RM holds it (`None` where it does not read); except in the sections the tool computes — `vtd` (the VT-d map built for the image's PCI address), `identity`, `gpu_inventory`, `iommu_lists` and the counts (`clients`, `objgpu_count`) — which are inferred; so are the `memdesc_heaps` and `gpu_refs` counts, the `references` counts and `placement` (where a descriptor's first page is, by every route, with its sha256 and nonzero count); the top-level `schema`, `tag` and `isf` are input or run |

Unknown: `None`; `gsp.wpr_meta.valid` is `None` with `why` when the pointer or page does not read or the tag's table
predates the fields. Walk-only GPU references are kept as unverified diagnostics (`unverified_walk_refs`), never
counted as GPUs.

## Files

| file | when | what |
|---|---|---|
| `nvidia_facts.json` | `--json` | the record the rows flatten |
