# Changelog

## 1.0.2 (unreleased)

- Add separately installed AI, desktop surface and browser analysis packages.
- Ship the shared allocation/capture helpers required by those packages.
- Include extension license notices and sources in the source archive; each optional wheel
  carries its own license files and build-specific application profiles.
- Allow desktop and browser surface decoding with an explicitly supplied, hash-checked NVIDIA
  driver profile. NVIDIA driver profiles remain separate inputs.
- Keep the GpuMemoryMap schema at 1.0.0. The v1.0.1 release and downloads are unchanged.

## 1.0.1

- The `nvforensics` library and 13 Volatility 3 plugins under `linux.nvidia.*`: info, facts, resources,
  clients, iova, uva, vaspaces, gmmu, fbmap, translate, dump, map and scan.
- The GpuMemoryMap document (schema 1.0.0) written by `linux.nvidia.map.Map`, with the `nvf-*` command-line
  helpers for checking and summarising it.
- External driver profiles. The [builder](tools/profile/README.md) in the source distribution generates
  the symbol file, RM tables, GMMU formats and layout checks for an NVIDIA open-driver release.
  No prebuilt profiles ship with the project.
- The [hardware table generator](tools/channels/REBUILD.md) and pinned reference lists for rebuilding
  the three channel hardware tables from the source distribution.
- The driver contract and [guidance for checking driver compatibility](compat/compat.md).
- Host IOMMU decoding for Intel VT-d.
- Synthetic maps for testing schema validation without memory images.

### Corrections

- Keep process associations partial when required instance evidence is unreadable.
- Refuse report output paths that alias input files in map and framebuffer reporting commands.
- Preserve observed framebuffer ranges when allocation references share one owner.
- Bound pending GPU-format traversal work before allocating child entries.
- Preserve VT-d table aliases while detecting ancestor cycles and limiting total work.
- Mark unmatched comparisons as unverified when VT-d coverage is incomplete or unknown.
  New maps include optional coverage metadata; earlier maps remain readable.
- Preserve saved optional Volatility settings unless explicitly overridden on the command line.
- Distinguish JSON booleans from numbers in record checks and unavailable boot identity from a readable zero value.
- Validate profile filename components and refuse preexisting output destinations.
