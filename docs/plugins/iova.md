# linux.nvidia.iova — one PCI device's hardware-IOMMU map

IOVA → physical runs of one PCI device's Intel VT-d (DMAR) context, from RAM: by default the GPU at the PCI address
the image records (every route agreeing; refused otherwise: the GPU's PCI address is not settled by the image), with `--bus`/`--devfn` any other device.

```
# Infer the GPU's PCI address with a matching driver profile.
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv linux.nvidia.iova.Iova --nvidia-profile "$PROFILE" > "$OUT/iova.csv"
# An explicit PCI address needs no NVIDIA profile.
vol --offline --cache-path "$CASE_DIR/cache" -f "$RAM" -s "$CASE_DIR/symbols" \
    -p "$(nvf-paths plugins)" -o "$OUT" -r csv linux.nvidia.iova.Iova --bus 3 --devfn 0x8
```

Reads: RAM (DMAR units from the kernel's `dmar_drhd_units`; root → context → second-level tables decoded by
`nvforensics.iommu.vtd`). Legacy (non-scalable) translation; the unit and context lines are logged as warnings.

Shared options: host.

## Options

| option | what |
|---|---|
| `--nvidia-profile` | profile directory for automatic GPU detection |
| `--profile-dirs` | search these parent directories for a single matching driver profile instead |
| `--bus` | PCI bus of the device (default: the GPU's, from the image); with `--devfn` |
| `--devfn` | PCI devfn, `(dev << 3) \| fn` (default: the GPU's); with `--bus` |
| `--segment` | PCI segment: inferred from the GPU, or 0 with explicit bus/devfn; Intel units must match the selected 16-bit PCI segment |
| `--allow-missing` | exit 0 with no rows when the device has no context entry |

## Columns

| column | basis | meaning |
|---|---|---|
| `IOMMU` | observed | the selected Intel unit's name |
| `DID` | observed | the context's domain id |
| `IOVA` | observed | the run's first IOVA |
| `Phys` | observed | the host physical address it maps to |
| `Length` | inferred | the run's length in bytes (consecutive pages merged) |

Unknown: no row is guessed; a device with no context entry is refused unless `--allow-missing`.

## Files

None.

If no VT-d context is available, the plugin refuses; `--allow-missing` emits no hardware runs.
