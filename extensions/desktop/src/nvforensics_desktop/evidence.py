"""Shared strict evidence interfaces for application extensions.

These adapters preserve the existing desktop implementations and their refusal
semantics. They do not establish application ownership by themselves.
"""
from .window_host import Host, Process
from .window_reader import Reader
from .window_elf import elf_identity
from .inventory import Ram, Routes, host_streams
from .decode import decode, prepare, OPTIONS as DECODE_LIMITS
from .pixels import png

__all__ = ["Host", "Process", "Reader", "elf_identity", "Ram", "Routes",
           "host_streams", "decode", "prepare", "DECODE_LIMITS", "png"]
