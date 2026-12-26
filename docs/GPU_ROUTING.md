# Analysing one GPU of a multi-GPU host

One analysis and one output describe one selected GPU. There is no combined all-GPU map.

In a RAM image of a host with several NVIDIA GPUs:

- select the GPU with `--bus` and `--devfn` (PCI bus, and `(device << 3) | function`);
- supply the VRAM inputs through a PCI-labelled registry, `--gpu-data`.

The driver's verified GPU inventory chooses the GPU object. No CUDA ordinal, device minor or vote among
descriptor references chooses it.

## The input registry

```json
{
  "schema": "nvforensics/gpu-data/1",
  "gpus": [
    {"pci": "0000:01:00.0", "files": [{"path": "gpu-a.raw", "fb_start": "0x0"}]},
    {"pci": "0000:02:00.0", "files": [{"path": "gpu-b.raw", "fb_start": "0x0"}]}
  ]
}
```

- Paths are relative to the registry file, or absolute.
- An entry may give `"manifest": "capture/manifest.json"` instead of `files`, for an acquisition manifest.
- Only the selected GPU's entry is opened.
- The registry is your explicit statement of which file came from which GPU. It is not inferred from the
  file contents. Its SHA-256 and the selected PCI address are recorded in the map's producer inputs.
- Pair each GPU's VRAM with the RAM image of the same capture. No image is modified.

Refused: duplicate PCI keys; no inputs for the selected GPU; the registry combined with `--vram` or
`--vram-manifest`; a manifest that names a different GPU PCI address (refused before any framebuffer input
is opened).

## Running

Use the [external case workspace](INSTALL.md#case-workspace) and place the registry at
`$CASE_DIR/gpu-data.json`. Keep it with the case because it can identify the devices and evidence paths.
Set `PROFILE` to the [generated profile directory](INSTALL.md#prepare-a-driver-profile) matching
the captured driver and `BASE` to the RM list address from `Info`.

```sh
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv \
    linux.nvidia.map.Map --nvidia-profile "$PROFILE" --base "$BASE" --bus 2 --devfn 0 --gpu-data "$CASE_DIR/gpu-data.json"
```

The same selector and input options apply to `fbmap`, `translate`, `vaspaces`, `gmmu` and `dump`.

To re-check the map, give the layer checker the same profile and registry. It checks the registry
hash and selected PCI address and refuses unlabelled VRAM for such a map.

```sh
python3 "$(nvf-paths check_layers)" --nvidia-profile "$PROFILE" \
    --map "$OUT/nvidia_map.json.gz" --gpu-data "$CASE_DIR/gpu-data.json"
```

## Selection rules

- Multi-GPU analysis with unlabelled VRAM is refused, also under `--trust-override`.
- A single-GPU run may keep using `--vram` or `--vram-manifest`, but only after the driver inventory proves
  that exactly one GPU is present.
- An incomplete GPU manager or device list is refused with `GPU_INVENTORY_UNVERIFIED`, also under
  `--trust-override`. One readable GPU is not proof of one installed GPU.
- An explicit `--bus`/`--devfn` must match exactly one GPU, including for `resources` and other partial
  views. An absent or ambiguous match is refused with `GPU_SELECTION_UNVERIFIED`.
- `resources` without a selector keeps its tagged inventory of all GPUs.
- The multi-GPU selector lacks a segment option, so multi-GPU analysis with any nonzero PCI domain
  is refused by name. Intel units must match the selected GPU's PCI segment.

## How allocations are assigned to a GPU

Allocation records distinguish two GPU pointers:

- `MEMORY_DESCRIPTOR.pGpu`, the GPU the memory physically resides on;
- `Memory.pGpu`, the GPU of the resource that references it.

They can legitimately differ for a cross-device reference. JSON memory records carry both pointers, the
descriptor's heap and the read status. The `resources` output adds `MemDescGPU` and `MemoryGPU` columns;
`--names v17` keeps its historical columns. A GPU object pointer is meaningful only inside one RAM image:
join it to the verified inventory or the selected identity, never across boots.

Before physical offsets are indexed, multi-GPU analysis keeps only the framebuffer descriptors resident on
the selected GPU:

- Unreadable, NULL or unrecognised residency is excluded and counted, never assigned to the selected GPU.
- A subdescriptor whose verified root names a different GPU is excluded.
- The selected GPU's own MemoryManager supplies the allocator heap. A heap of another GPU cannot win by
  being referenced more often.
- Each output has its own owner index, framebuffer, VA spaces and accounting, so equal numeric offsets on
  different GPUs stay separate.

## System memory shared between GPUs

Residency of a system-memory allocation is not exclusive access: one host allocation may be mapped by
several GPUs.

- The selected GPU's IOVA-space identifier (`busInfo.iovaspaceId`) chooses the IOVA mapping entry, which is
  checked against its back-link to the physical descriptor.
- Root lists are checked completely for duplicates, cycles, unreadable tails and a 4,096-entry traversal
  budget before any matching route is accepted.
- A subdescriptor has one mapping. Its `pNext` links sibling submappings and is not walked as another
  mapping of the same allocation.
- A missing mapping stays absent. A malformed or unverified route stays unknown. The selected view never
  falls back to another GPU's entry.

## Channels

Instance-block descriptor reads apply the same residency scope and verified-root check before
reading the selected GPU's VRAM. A root on another GPU returns `parent_gpu_mismatch` without reading its
framebuffer offset. Sweeping all of RAM for unassociated instance blocks is refused in multi-GPU mode,
because it cannot establish which GPU owns a candidate.

## The object scan

`linux.nvidia.scan.Scan` remains a whole-image scan. With a verified multi-GPU selection, its optional
`selected_gpu` record uses the same allocation and IOVA partition as the map and compares object and
reference matches independently. The global walk, totals, unlisted objects, anomalies and CSV rows keep
their whole-image scope. Single-GPU records are unchanged.

## What the outputs record

- The RM traversal and its counters are still the full walk over all GPUs.
- `attribution.gpu_partition` separately reports selected, other-GPU, unresolved and refused-IOVA rows.
- The map carries optional `resources[].memory.gpu` and `gpu_iova`, the selected PCI address and GPU object
  in `capture.gpu`, and the partition metadata. A partitioned map must name its selected GPU in
  `capture.gpu`. A single-GPU map may record the PCI address only in its producer inputs.
- Counts are reachable, readable RM coverage, not an exhaustive inventory. The capture's acquisition and
  RM-walk limits still apply.

## Not supported

- PEER translation and broadcast/SLI descriptor expansion.
- A combined map of all GPUs.
- Nonzero PCI domains in multi-GPU mode.

Use this route for independently addressed GPUs. [Coverage limits](LIMITS.md) apply to each GPU,
and a successful read of one device does not establish complete multi-GPU coverage.

## Hardware translation limits

The hardware comparison uses Intel VT-d only. When no supported context can be read,
RM and CPU translations can still be compared, but this does not establish hardware
agreement or enable physical pass-through. See [host IOMMU limits](LIMITS.md#host-iommu).
