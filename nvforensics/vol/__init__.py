"""Volatility readers for Linux images and NVIDIA driver structures.

The readers use a matching driver profile generated separately from the
analysis package. See tools/profile/README.md for the build instructions.

    symbols   load the driver's ISF as a Volatility symbol table
    reader    read fields through a layer using layouts from the symbol table
    gpu       discover GPUs and read identity and firmware data
    rmwalk    enumerate Resource Manager clients and resources
    nvoc      identify objects and their base classes from RTTI
    pma       read physical allocator state
"""
