"""Associate GPU virtual address spaces with processes using evidence in the map."""
from __future__ import annotations

from .anomalies import page_size_conflict
from .channels.ownership import SCHEMA, verified_resource_link


def live_owner(owner: str) -> tuple[str, int] | None:
    """Parse an owner label such as 'mock-client/42' into ('mock-client', 42).

    Return None for missing PIDs, exited processes and internal owner labels.
    """
    proc, _, pid = (owner or "").rpartition("/")
    if not proc or proc.startswith("(") or not pid.strip().isdigit():
        return None
    return proc, int(pid)


def process_link(space: dict) -> dict | None:
    """A verified observed comparison target, not a claim of exclusive ownership."""
    if page_size_conflict(space):
        return None
    a = space.get("process_association")
    if not isinstance(a, dict):
        return None
    if a.get("schema") == SCHEMA:
        route = a.get("route")
        if a.get("status") not in ("resolved", "partial") or not isinstance(route, dict):
            return None
        pid = route.get("pid")
        if (route.get("basis") != "verified_observed_link" or a.get("pids") != [pid] or
                not a.get("witnesses") or any(w.get("pid") != pid or
                not verified_resource_link(w.get("resource_link")) for w in a["witnesses"])):
            return None
    elif a.get("schema") == "nvforensics-process-association/0.1" and a.get("status") == "resolved":
        route = a  # read compatibility for completed inventories from 0.16.0
    else:
        return None
    pid = route.get("pid")
    return route if isinstance(pid, int) and not isinstance(pid, bool) and pid > 0 else None


def process_owner(space: dict) -> tuple[str, int] | None:
    """Live observed process; only legacy inputs without an association use the vote."""
    if "process_association" in space:
        a = process_link(space)
        if a is None:
            return None
        pid, proc = a.get("pid"), a.get("process")
        if not isinstance(pid, int) or isinstance(pid, bool) or pid <= 0 or not isinstance(proc, str):
            return None
        return live_owner(f"{proc}/{pid}")
    if page_size_conflict(space):
        return None
    return live_owner(space.get("likely_owner", space.get("owner", "")))


def uva_spaces(spaces: list[dict]) -> list[tuple[int, str | None]]:
    """(pid, pdb) of every VA space a live process is linked to, the most SYS pages first: its structural process
    (process_owner; legacy-only inputs, with no association anywhere, use the vote). A space that maps an FB view
    (`view`, GpuMemoryMap 0.14.0) is RM's own channel, labelled with the view's client: no process's page tables map
    it, so it is none, whoever holds the view (nvf-targets must not offer it when the holder is
    live). With any association in the input, a space without one is none: an unresolved space never falls back to
    the vote. The one route for uva_candidates and nvf-targets (one rule for both, so the two cannot
    diverge on a view with a resolved association)."""
    out: list[tuple[int, str | None]] = []
    structural = any("process_association" in s for s in spaces)
    for s in sorted(spaces, key=lambda s: -s.get("sys_pages", 0)):
        if s.get("view") or (structural and "process_association" not in s):
            continue
        lo = process_owner(s)
        if lo:
            out.append((lo[1], s.get("pdb")))
    return out


def uva_candidates(spaces: list[dict]) -> list[int]:
    """Every live linked process of a VA space (uva_spaces), the one whose space has the most SYS pages first (that pid
    feeds the map's three-way check), each pid once. Chosen from the image, never configured."""
    out: list[int] = []
    for pid, _pdb in uva_spaces(spaces):
        if pid not in out:
            out.append(pid)
    return out
