# Check driver compatibility

Use the NVIDIA open kernel module release from the RAM image. A matching release
number is the starting point. Two builds with the same number can have different
layouts, and support for a particular GPU also depends on the hardware definitions.

1. Run [Info](../docs/plugins/info.md) with the matching Linux kernel symbols.
   Check the module version, open module flavor, architecture and build type.
2. [Generate a profile](../tools/profile/README.md) from the exact driver tag.
   Keep the generated symbol file, tables and assessment together. The package
   ships no prebuilt driver profiles.
3. Review `layout.json` and the [contract checks](../contract/README.md#check-a-driver-layout)
   for the readers you plan to use. A moved field can often be read at its new
   offset. A missing required field or an incompatible fixed width can prevent
   the affected reader from running.
4. Rerun `Info` with the profile and check the build and layout diagnostics.
   If a check could not run, report that gap with your results.

Consult the [hardware coverage](../docs/LIMITS.md#hardware-coverage) before
using chip-specific readers. A successful profile build or layout check alone
cannot establish complete capture coverage or accurate process attribution.
