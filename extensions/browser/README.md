# NVIDIA browser allocation analysis

Optional offline Chromium process/allocation inventory and evidence-preserving extraction.
The package uses captured ELF identity and command-line evidence, then correlates those processes
with the references in a core GPU memory map. Process names alone do not establish ownership.

## Install

From the repository root in a Python 3.10+ virtual environment:

```sh
python -m pip install . ./extensions/desktop ./extensions/browser
vol --offline -p "$(nvf-browser-paths)" -h
```

Core 1.0.2+ and desktop 0.3.1+ are required. The desktop dependency supplies generic captured-memory
readers and optional surface decoding. No window-attribution feature is included.
Adapters are `linux.nvidia_browser.allocations.Inventory`, `.Extract` and `.Objects`.

## Analyse

Supply the core map, original LiME RAM, exact kernel ISF and the VRAM manifest recorded by the map.
Use `--gpu-data gpu-data.json` instead of `--manifest manifest.json` for a PCI-labelled registry.
Outputs must be new directories outside the checkout; keep all results restricted to the case.

```sh
nvf-browser-inventory map.json.gz --ram ram.lime --kernel-isf kernel.json \
    --manifest manifest.json --output browser-inventory
nvf-browser-extract browser-inventory/browser-inventory.json map.json.gz \
    --ram ram.lime --kernel-isf kernel.json --manifest manifest.json --output browser-extract
```

Extraction rechecks the saved inventory against current input evidence, preserves original readable
allocation spans and records gaps, provenance and hashes. `--pid` explicitly selects a captured
resource holder. This selection does not promote an unknown executable into a verified browser.
Use `--surfaces surfaces.json --nvidia-profile /path/to/exact-driver-profile` to request decoding
from a same-map [desktop inventory](../desktop/README.md). This associates decoded surfaces with
resource references, not tabs or visible browser windows.

The `nvf-browser-objects` command has the same inputs as inventory. It reports process/backend
diagnostics and an unsupported-profile result: **no typed Chromium SharedImage profile is shipped**.
It does not recover URLs, tabs, video frames or typed browser objects. The library's video helper
converts already supplied plane metadata; it does not discover or attribute video objects.

## Limits

Only the executable identities in the shipped registry are recognized; unknown or unreadable builds
remain unresolved. Captured task/command-line evidence is bounded and may be incomplete. Four-level
host paging is supported; five-level paging requires corroborating captured VMCOREINFO.
Allocation references can be shared, stale or incomplete and do not establish page-level semantic
ownership. Saved GPU maps are consumed rather than newly walked by this extension. All core capture,
GPU-selection and timing limitations still apply. `--help` lists read, output and traversal budgets.

Reports, extracted bytes and surface images may contain case data. The package's [LICENSE](LICENSE)
and [NOTICE](NOTICE) accompany source and wheel distributions.
