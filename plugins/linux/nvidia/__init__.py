"""Volatility 3 plugins for offline NVIDIA memory analysis.

Use vol -p "$(nvf-paths plugins)" -h to list the available linux.nvidia plugins.
The 13 plugins are clients, dump, facts, fbmap, gmmu, info, iova, map,
resources, scan, translate, uva and vaspaces. See docs/plugins/README.md.

Plugins that use VRAM build their layers from the supplied image files, manifest
or GPU registry. Volatility does not automatically stack these layers.
"""
