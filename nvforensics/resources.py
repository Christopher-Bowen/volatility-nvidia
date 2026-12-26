"""Paths to the same assets in a source checkout or an unpacked wheel installation.

Installed assets take precedence. Missing wheel files never fall back to a nearby
checkout. These private package directories are storage, not a plugin import API;
Volatility loads linux.nvidia.* through the path printed by nvf-paths plugins.
"""
from __future__ import annotations

import argparse
from pathlib import Path

PACKAGE = Path(__file__).resolve().parent


def source_root() -> Path | None:
    # A partial wheel is still an installed bundle: never borrow checkout assets.
    if any((PACKAGE / name).exists() for name in ("_plugins", "_contract", "_compat", "_tools")):
        return None
    root = PACKAGE.parent
    if (root / "pyproject.toml").is_file() and (root / "plugins/linux/nvidia").is_dir():
        return root
    return None


def asset(name: str) -> Path:
    """Return a required asset, refusing an incomplete installation by name."""
    parts = {"plugins": ("plugins", ""), "contract": ("contract", "nvidia_core.yaml"),
             "isf": ("contract", "isf"), "compat": ("compat", ""),
             "check_layers": ("tools", "check_layers.py")}
    group, child = parts[name]
    root = source_root()
    base = root / group if root is not None else PACKAGE / ("_" + group)
    path = base / child if child else base
    if name == "isf" and not path.is_dir():
        raise FileNotFoundError("No bundled NVIDIA profiles. See tools/profile/README.md in the source "
                                "distribution. Use --nvidia-profile DIR or --profile-dirs ROOT.")
    if not path.exists():
        raise FileNotFoundError(f"missing nvforensics {name} asset: {path}; reinstall the complete package")
    return path


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="Locate installed plugins, contract, NVIDIA ISFs or compatibility references.")
    parser.add_argument("asset", choices=("plugins", "contract", "isf", "compat", "check_layers"))
    args = parser.parse_args(argv)
    try:
        print(asset(args.asset))
    except FileNotFoundError as exc:
        parser.exit(2, f"{exc}\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
