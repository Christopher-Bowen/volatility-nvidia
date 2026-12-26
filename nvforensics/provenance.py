"""Record local Git revision and working tree status for analysis output.

git_state reports the commit, whether the tree changed and whether a
local remote-tracking branch contains that commit. A changed tree includes
a digest of the tracked diff and non-ignored untracked files. Running
outside a source checkout returns None for these fields. This module
uses local Git commands only.
"""
from __future__ import annotations

import hashlib
import os
import stat
import subprocess
from contextlib import ExitStack
from pathlib import Path

LISTED = 20


def _git(repo: Path, *args: str) -> bytes | None:
    try:
        r = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, check=True)
    except (OSError, subprocess.CalledProcessError):
        return None
    return r.stdout


def _untracked(repo: Path, name: bytes) -> tuple[bytes, bytes]:
    """Hash a regular file or the link text itself. Never follow a link in the path."""
    parts = name.split(b"/")
    if any(part in (b"", b".", b"..") for part in parts):
        raise OSError("invalid untracked path")
    with ExitStack() as stack:
        parent = os.open(repo, os.O_RDONLY | os.O_DIRECTORY)
        stack.callback(os.close, parent)
        for part in parts[:-1]:
            parent = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=parent)
            stack.callback(os.close, parent)
        leaf = parts[-1]
        entry = os.stat(leaf, dir_fd=parent, follow_symlinks=False)
        if stat.S_ISLNK(entry.st_mode):
            return b"symlink", hashlib.sha256(os.readlink(leaf, dir_fd=parent)).digest()
        if not stat.S_ISREG(entry.st_mode):
            raise OSError("unsupported untracked file type")
        fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        stack.callback(os.close, fd)
        if not os.path.samestat(entry, os.fstat(fd)):
            raise OSError("untracked file changed during inspection")
        digest = hashlib.sha256()
        while block := os.read(fd, 1024 * 1024):
            digest.update(block)
        return b"untracked", digest.digest()


def git_state(repo: Path) -> dict:
    # Installed code must not inherit the identity of an enclosing checkout.
    top = _git(repo, "rev-parse", "--show-toplevel")
    head = (_git(repo, "rev-parse", "HEAD") if top and
            Path(top.decode().strip()).resolve() == Path(repo).resolve() else None)
    if not head:
        return {"commit": None, "dirty": None, "diff_sha256": None, "dirty_paths": None, "pushed": None}
    raw_status = _git(repo, "status", "--porcelain")
    status = raw_status.decode(errors="replace").splitlines() if raw_status is not None else None
    dirty = bool(status) if status is not None else None
    diff_sha = None
    if dirty:
        diff = _git(repo, "diff", "HEAD", "--binary")
        untracked = _git(repo, "ls-files", "--others", "--exclude-standard", "-z")
        if diff is not None and untracked is not None:
            h = hashlib.sha256(diff)
            try:
                for name in sorted(n for n in untracked.split(b"\0") if n):
                    kind, digest = _untracked(repo, name)
                    h.update(b"\0" + kind + b"\0" + name + b"\0")
                    h.update(digest)
            except OSError:
                pass  # A partial digest cannot identify the source that ran.
            else:
                diff_sha = h.hexdigest()
    paths = [ln[3:] for ln in status] if status is not None else None
    if paths is not None and len(paths) > LISTED:
        paths = paths[:LISTED] + [f"+{len(paths) - LISTED} more"]
    remote = _git(repo, "branch", "-r", "--contains", "HEAD")
    pushed = bool(remote.strip()) if remote is not None else None
    return {"commit": head.decode().strip(), "dirty": dirty, "diff_sha256": diff_sha, "dirty_paths": paths,
            "pushed": pushed}


def bless_refusal(state: dict) -> list[str]:
    """List reasons the revision cannot serve as a clean, reproducible reference."""
    why = []
    if state.get("commit") is None:
        why.append("not a git work tree: no commit to name")
        return why
    if state.get("dirty") is None:
        why.append("git status failed: the tree's cleanliness is unknown")
    elif state.get("dirty"):
        why.append(f"the tree is dirty (diff sha256 {str(state.get('diff_sha256'))[:16]}…): "
                   + ", ".join(state.get("dirty_paths") or []))
    if not state.get("pushed"):
        why.append(f"commit {state['commit'][:12]} is absent from local remote-tracking branches")
    return why
