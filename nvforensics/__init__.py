"""nvforensics — pure-Python library for NVIDIA GPU memory forensics.

The core reads memory through ``nvforensics.mem.MemoryAccess`` and driver layouts
through ``nvforensics.isf``. The ``nvforensics.vol`` adapters connect the library
to the Volatility 3 plugins under ``plugins/linux/nvidia/``.

Package map:
    isf          ISF (dwarf2json) reader: types, fields, sizes, symbols, NVOC base offsets
    isfdiff      layout differences between two ISFs (nvf-isfdiff)
    contract     symbol/field contract evaluator (contract/nvidia_core.yaml; nvf-contract)
    layout       which readers a driver tag's layout lets the core run
    profile      per-driver-build profiles: write, load, check, select
    srcparse     parsing helpers for the driver's C headers and sources (used by the table generators)
    identity     the boot, the driver build loaded, and whether an ISF describes that build
    mem          MemoryAccess interface; RawFile, Sparse (VRAM) and ReadView
    addr         canonical kernel pointers (LA48 and LA57)
    pci          canonical PCI addresses
    acq          availability of framebuffer ranges in a saved VRAM image
    acq_gpu      selection of a PCI-labelled VRAM input set
    rm           RM client tree, resources, memdesc, pteArray, IOVA; PMA; GPU identity
    scan         RM objects found in memory by their own type information
    gmmu         GMMU fmt v1/v2/v3 tables and walker; VA-space model
    iommu        VT-d table walk; IOVA maps
    host         UVA route records and CSV
    channels     channel records for process association
    fbmap        physical FB ownership index, residue classes
    schema       GpuMemoryMap v1 (JSON Schema) + validator + normalisation
    gpumap       builds a GpuMemoryMap from the images (or from legacy outputs)
    allocation   allocation identity and shared framebuffer references
    attribution  which process a VA space belongs to
    untranslated identifies SYS mappings without complete physical translation
    anomalies    the registry of anomaly codes
    mapcheck     checks map measurements against expected values
    lists        report text: cut lists, escaped image text
    provenance   local Git revision and working tree status
    resources    paths to bundled assets (nvf-paths)
    vol          the Volatility adapters: everything read from a memory image
    cli          offline tools: nvf-map-check, nvf-iommu-check, nvf-fbmap-summary, ... (pyproject)

RAM is read only through Volatility (the linux.nvidia plugins hand the library their layers and objects).
"""

__version__ = "1.0.2"
