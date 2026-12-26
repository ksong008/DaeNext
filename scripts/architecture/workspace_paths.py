"""Resolve workspace packages once per gate, independent of directory depth."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path


def package_dirs(root: Path, metadata: dict | None = None) -> dict[str, Path]:
    """Return repository-relative roots for workspace members, keyed by Cargo name."""
    if metadata is None:
        if not (root / "Cargo.toml").exists():
            # Standalone layout checks also accept source-only test fixtures.
            return {p.name: p.relative_to(root) for p in (root / "crates").glob("*") if p.is_dir()}
        metadata = json.loads(
            subprocess.check_output(
                ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"], cwd=root
            )
        )
    members = set(metadata["workspace_members"])
    paths = {}
    for package in metadata["packages"]:
        if package["id"] not in members:
            continue
        name = package["name"]
        path = Path(package["manifest_path"]).parent.relative_to(root)
        if not path.is_relative_to("crates") or path.name != name:
            raise ValueError(f"unexpected workspace path for {name}: {path}")
        if name in paths:
            raise ValueError(f"duplicate workspace package: {name}")
        paths[name] = path
    if not paths or len(paths) != len(members):
        raise ValueError("incomplete workspace package list")
    return paths
