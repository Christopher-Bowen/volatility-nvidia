"""Keep built-in Linux and other extension plugins visible on Volatility's path."""
import os
import sys

if "." in __name__:
    _parent, _leaf = __name__.rsplit(".", 1)
    __path__ = [os.path.join(p, _leaf) for p in sys.modules[_parent].__path__]
