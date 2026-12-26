"""Resolve workspace packages once per gate, independent of directory depth."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path


# A short leaf normally equals the Cargo name. These packages keep their
# established package identities for application and native build consumers.
PACKAGED_PATHS = {
    "dae-bench": "app/bench",
    "dae-cli": "app/cli",
    "dae-daemon": "app/daemon",
    "dae-product-identity": "product/identity",
    "dae-ebpf-abi": "ebpf/abi",
    "dae-build-support": "ebpf/build",
    "dae-ebpf-loader": "ebpf/loader",
    "dae-ebpf-program": "ebpf/program",
    "dae-ebpf-support": "ebpf/support",
}
PRODUCT_PACKAGES = (
    "service-base",
    "control-api",
    "web-server",
    "dae-product-identity",
    "storage",
    "config-apply",
    "subscription",
    "geo-update",
)
RESIDENT_PACKAGES = frozenset({
    "lifecycle", "dataplane", "resolver", "proxy-model", "adapters",
    "executor", "tcp", "transport", "udp",
})


def resident_dirs(root: Path, metadata: dict | None = None) -> dict[str, Path]:
    packages = package_dirs(root, metadata)
    if metadata is None and not (root / "Cargo.toml").exists():
        return {k: v for k, v in packages.items() if k in RESIDENT_PACKAGES}
    paths = {k: v for k, v in packages.items() if v.parent == Path("crates/resident")}
    if paths.keys() != RESIDENT_PACKAGES:
        raise ValueError(f"resident package mismatch: {sorted(paths.keys() ^ RESIDENT_PACKAGES)}")
    return paths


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
    seen = set()
    for package in metadata["packages"]:
        if package["id"] not in members:
            continue
        name = package["name"]
        manifest = Path(package["manifest_path"])
        path = manifest.resolve().parent.relative_to(root.resolve())
        if (
            manifest.name != "Cargo.toml" or ".." in manifest.parts
            or len(path.parts) != 3 or path.parts[0] != "crates"
            or (name in PACKAGED_PATHS and path != Path("crates") / PACKAGED_PATHS[name])
            or (name not in PACKAGED_PATHS and path.name != name)
        ):
            raise ValueError(f"unexpected workspace path for {name}: {path}")
        if name in paths or path in paths.values() or package["id"] in seen:
            raise ValueError(f"duplicate workspace package: {name}")
        seen.add(package["id"])
        paths[name] = path
    if not paths or seen != members:
        raise ValueError("incomplete workspace package list")
    return paths
