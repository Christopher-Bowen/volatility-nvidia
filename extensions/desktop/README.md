# NVIDIA desktop surface analysis

Optional surface inventory and decoding for saved NVIDIA GPU memory maps. The package does not
attribute windows, recover titles or determine what was displayed on screen.

## Install

From the repository root in a Python 3.10+ virtual environment:

```sh
python -m pip install . ./extensions/desktop
vol --offline -p "$(nvf-desktop-paths)" -h
```

Core 1.0.2 or later and its dependencies are required. `nvf-desktop-paths` locates installed adapters.
Volatility names are `linux.nvidia_desktop.surfaces.Inventory` and
`linux.nvidia_desktop.surfaces.Decode`. Each accepts `-h` for its input options.

## Analyse

Use a core map and its original RAM/VRAM inputs, with a new restricted output directory outside
the checkout. Replace all paths below with your case inputs. `manifest.json` must be the acquisition
manifest recorded by the map; for PCI-labelled inputs, use `--gpu-data gpu-data.json` instead.

```sh
nvf-desktop-inventory map.json.gz --manifest manifest.json --ram ram.lime --output surfaces.json
nvf-desktop-decode surfaces.json map.json.gz --manifest manifest.json --ram ram.lime \
    --nvidia-profile /path/to/exact-driver-profile --output-dir decoded-surfaces
```

`--ram` enables system-memory descriptor pools. Without it, the report records the missing host
coverage. The decoder requires the exact RM table hash recorded in the map; generate the external
driver profile using the [core profile builder](../../tools/profile/README.md). Descriptor profiles
included here are hardware field definitions, not substitutes for a driver profile.

Inventory scans bounded allocation streams for structurally valid texture descriptors, checks
mapping and copied coverage, preserves unresolved/conflicting routes and groups equivalent targets.
Decoding revalidates the inventory, source headers, translation routes and table identity before
writing original bytes, PNGs and `surface-decode.json`. Existing output destinations are refused.

## Limits

Decoding supports GA106/TU106 descriptor layouts, supported uncompressed R8/G8R8/A8B8G8R8 component
formats and pitch/block-linear addressing. Compressed, ambiguous, oversized or unsupported formats
are skipped with reasons. The shipped public NVIDIA field profiles identify their source hashes
and carry their source notices. They do not establish support for every GPU using those classes.

A valid descriptor and readable image do not prove current display use, application ownership,
window identity, lifetime or acquisition atomicity. Shared references remain shared. CPU mappings,
stale structures, missing pages and acquisition timing retain the core's limitations. Read the JSON
coverage and skip diagnostics before interpreting the PNGs. Use `--help` to inspect resource limits;
raise them deliberately for a known case rather than treating a bounded refusal as absence.

Reports and decoded images contain case data. Keep them outside the source tree. The package's
[LICENSE](LICENSE) and [NOTICE](NOTICE) accompany both source and wheel distributions.
