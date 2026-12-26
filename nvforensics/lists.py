"""Report text: a list cut for a report says that it was cut; the image's text
in a log line cannot break the line."""
from __future__ import annotations

import unicodedata


def first(items: list, n: int) -> list:
    """The first n items, then "+N more" if there were more."""
    return list(items[:n]) + ([f"+{len(items) - n} more"] if len(items) > n else [])


def printable(text: str) -> str:
    """Report text with every character that could end a line or drive a terminal written as an escape (`\\x0a`,
    `\\x1b`, `\\x85`, `\\u2028`): Unicode's control characters (Cc: C0, DEL, C1) and line and paragraph separators
    (Zl, Zp) — everything `str.splitlines()` breaks at — but the tab. A process or client name is the image's text and
    goes into the map's log, its rows and the three-way report as such, so one holding a line break could start a line
    of its own — a forged `WARNING …` — or move the terminal. The JSON and CSV
    outputs keep the name as it is: their formats quote it."""
    out = []
    for c in text:
        if c == "\t" or unicodedata.category(c) not in ("Cc", "Zl", "Zp"):
            out.append(c)
        else:
            out.append(f"\\x{ord(c):02x}" if ord(c) < 0x100 else f"\\u{ord(c):04x}")
    return "".join(out)
