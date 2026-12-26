"""Profile-gated facade over shared decoders and generated hardware fields."""
from functools import lru_cache
import json
from pathlib import Path

from .fields import extract
from .profiles import for_chip


@lru_cache(maxsize=4)
def load(tag: str) -> dict:
    if not tag or any(c not in "0123456789." for c in tag):
        raise ValueError("explicit driver tag required")
    path = Path(__file__).with_name("hardware") / (tag + ".json")
    if not path.is_file():
        raise ValueError(f"no channel hardware definitions for {tag}")
    return json.loads(path.read_text())


class Hardware:
    def __init__(self, tag: str, chip: str):
        self.profile = for_chip(chip, tag)
        document = load(tag)
        if (document.get("schema") != 2 or document.get("tag") != tag
                or chip not in document.get("layouts", {})):
            raise ValueError(f"channel hardware layout not verified for {chip}")
        self.doc = {k: v for k, v in document.items() if k != "layouts"}
        self.doc.update(document["layouts"][chip])
        try:
            self.profile.validate(self.doc)
        except (KeyError, TypeError) as error:
            raise ValueError(f"incomplete channel profile definitions for {chip}") from error
        self.fields = self.doc["fields"]

    @property
    def channel_class(self) -> int:
        return self.profile.channel_class

    def extract(self, data: bytes, name: str, index: int | None = None) -> int:
        """Extract a named field from bytes already read, selecting an array entry when indexed."""
        definition = self.fields[name] if index is None else self.doc["indexed"][name][index]
        return extract(data, definition)

    def subcontext(self, data: bytes, index: int | None) -> dict:
        return self.profile.subcontext_decoder(data, self, index)
