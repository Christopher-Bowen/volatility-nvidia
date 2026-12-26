"""Prepare the pinned NVIDIA manuals and Linux files for gen_hardware.py.

Run without --download to verify an existing offline copy. Existing inputs
must match the bundled pins and are never replaced.
"""
from __future__ import annotations

import argparse
import hashlib
from http.client import HTTPException
import json
from pathlib import Path
from urllib.request import urlopen

PINS = Path(__file__).with_name("hardware_references.json")


def prepare(root: Path, download: bool = False) -> int:
    root = root.resolve()
    records = json.loads(PINS.read_text(encoding="utf-8"))
    manifest = root / "manifest.json"
    if manifest.exists() and json.loads(manifest.read_text(encoding="utf-8")) != records:
        raise ValueError(f"{manifest} differs from {PINS.name}. Use a fresh directory.")

    for record in records:
        repo, path, commit = record["repository"], record["path"], record["commit"]
        dest = (root / repo / path).resolve()
        url = f"https://raw.githubusercontent.com/{repo}/{commit}/{path}"
        if repo not in {"NVIDIA/open-gpu-doc", "torvalds/linux"} or url != record["url"] or not dest.is_relative_to(root):
            raise ValueError(f"invalid reference in {PINS.name}: {repo}/{path}")
        missing = not dest.exists()
        if missing:
            if not download:
                raise ValueError(f"missing {dest}. Supply the file or use --download.")
            with urlopen(url, timeout=60) as response:
                data = response.read()
        else:
            data = dest.read_bytes()
        if hashlib.sha256(data).hexdigest() != record["sha256"]:
            raise ValueError(f"SHA-256 mismatch for {repo}/{path}. Check the revision and line endings.")
        if missing:
            dest.parent.mkdir(parents=True, exist_ok=True)
            with dest.open("xb") as out:
                out.write(data)

    if not manifest.exists():
        with manifest.open("xb") as out:
            out.write(PINS.read_bytes())
    return len(records)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("references", type=Path, help="directory for the reference files and manifest.json")
    parser.add_argument("--download", action="store_true", help="fetch missing files from pinned GitHub revisions")
    args = parser.parse_args()
    try:
        count = prepare(args.references, args.download)
    except (OSError, HTTPException, ValueError) as exc:
        parser.error(str(exc))
    print(f"Verified {count} references in {args.references}")


if __name__ == "__main__":
    main()
