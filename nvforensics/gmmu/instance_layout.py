"""Exact-chip instance semantics for layouts that differ from legacy RAMIN.

This release qualifies no chip and driver pair, so every pair takes the legacy
decode and its guards. A qualified pair needs a layout document whose
definitions and dispatch proofs are generated from the pinned driver.
"""
from functools import lru_cache
import json
from pathlib import Path

from .ramin import Ramin, dword_field

SUPPORTED = {}


@lru_cache(maxsize=1)
def _document(tag):
    return json.loads((Path(__file__).with_name("instance_layouts") / (tag + ".json")).read_text())


class InstanceLayout:
    def __init__(self, chip, tag):
        if (chip, tag) not in SUPPORTED:
            raise ValueError(f"instance layout not verified for {chip}/{tag}")
        doc = _document(tag)
        if (doc.get("schema") != 1 or doc.get("tag") != tag or doc.get("chip") != chip
                or doc.get("version") != SUPPORTED[chip, tag] or doc.get("address_limit") != "not_applicable"
                or doc.get("capabilities") != ["base_pdb", "base_ats", "firmware_magic"]):
            raise ValueError("instance profile/source mismatch")
        self.doc = doc
        self.ramin = Ramin(doc["fields"])
        self.magic = dword_field(doc["fields"], "ENGINE_CTXSW_FW_MAGIC_VALUE")
        self.ats = dword_field(doc["fields"], "ENABLE_ATS")
        self.magic_value = doc["fields"]["ENGINE_CTXSW_FW_MAGIC_VALUE_V"]
        if (self.magic[2] != 32 or self.ats[2] != 1 or type(self.magic_value) is not int
                or not 0 < self.magic_value < 1 << 32):
            raise ValueError("invalid instance magic/ATS definitions")

    def magic_matches(self, words):
        return self.ramin.get(words, self.magic) == self.magic_value

    def ats_enabled(self, words):
        return self.ramin.get(words, self.ats) != 0


def for_chip(chip, tag):
    """None for unqualified pairs; a broken qualified document must refuse."""
    return InstanceLayout(chip, tag) if (chip, tag) in SUPPORTED else None
