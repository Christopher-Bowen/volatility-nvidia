"""volatility3.plugins.linux when Volatility runs with `-p plugins`.

Volatility puts plugin directories ahead of its own on volatility3.plugins.__path__, so this file, not Volatility's,
becomes the `linux` package. It must then search every `linux` directory on the plugin path, as Volatility's own
linux/__init__.py does; with an empty file Volatility's own linux.* plugins (pslist, ...) would not import.
"""
import os
import sys

if "." in __name__:
    _parent, _leaf = __name__.rsplit(".", 1)
    __path__ = [os.path.join(p, _leaf) for p in sys.modules[_parent].__path__]
