# linux.nvidia.uva — a VA space's SYS pages through the owning process

CUDA unified addressing: a pinned host buffer has the same virtual address on the GPU and in the process, so each
4 KiB page of a SYS mapping is translated through the process's layer, else through the page cache of the file-backed
VMA holding it (a `MAP_SHARED` `/dev/zero` buffer is shmem), else the reason neither applies.

`Uva` uses the saved VA-space JSON and Linux kernel symbols directly. It needs no NVIDIA profile.
Set `VASPACES` to the absolute path of `nvidia_vaspaces.json` from the same case.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv linux.nvidia.uva.Uva \
    --pid 1234 --vaspaces "$VASPACES" --pdb 0x1234000 --all-sys > "$OUT/uva.csv"
```

Reads: RAM, and a VA-space JSON from a `vaspaces --json` or `map` run.
Refused when the image has no task with that pid, or its page tables do not read (`pid N not found`,
`pid N: no process layer`). At most `UVA_PAGE_BUDGET` pages (262,144), warned past it; a VMA list that does not read
past a VMA gives `vma-list-error:` for the pages no earlier VMA holds.

Shared options: host.

## Options

| option | what |
|---|---|
| `--pid` | the owning process (required) |
| `--vaspaces` | the VA-space JSON (the legacy VA-space form, e.g. the map plugin's `nvidia_vaspaces.json`; required) |
| `--pdb` | the VA space to process, its `pdb` field (hex; required) |
| `--all-sys` | every SYS mapping, not only those without an IOMMU translation |

## Columns

| column | basis | meaning |
|---|---|---|
| `GpuVA` | input | the page's GPU virtual address, from the `--vaspaces` file |
| `IOVA` | input | the PTE's address (an IOVA behind the IOMMU), from the `--vaspaces` file |
| `Phys` | inferred | the host physical address through the process |
| `Layer` | inferred | the physical layer's name when the process's page tables translate the page; otherwise the route that did (the file page cache) or why none applies (`plugins/linux/nvidia/adapters.py` `uva_pages`) |
| `IovaMapPhys` | input | the mapping's own `phys` from the `--vaspaces` file (its first host page, where the IOVA map translated it as one run), the same on every page of the mapping; empty when the file has none, so always empty without `--all-sys` (the default selects only mappings without one) |

Unknown: `N/A` in `Phys` with the reason in `Layer`; `IovaMapPhys` empty.

## Files

None.
