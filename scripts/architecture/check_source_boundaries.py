"""Enforce Rust module layout and report first-party source size for review."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any

from workspace_paths import package_dirs


def is_test_path(path: Path) -> bool:
    return (
        "tests" in path.parts
        or path.name == "tests.rs"
        or path.name.endswith("_test.rs")
        or path.name.endswith("_tests.rs")
        or any(part.endswith("_tests") for part in path.parts)
    )


def validate(root: Path, policy: dict[str, Any], packages: dict[str, Path] | None = None) -> list[str]:
    if packages is None:
        packages = package_dirs(root)
    errors: list[str] = []
    for legacy in sorted((root / "crates").rglob("mod.rs")):
        parent = legacy.parent
        modern = parent.with_name(parent.name + ".rs")
        detail = "conflicts with" if modern.exists() else "move this module to"
        errors.append(f"{legacy.relative_to(root)}: {detail} {modern.relative_to(root)}")

    for key in ("required_packages", "subtrees"):
        entries = policy.get(key)
        if not isinstance(entries, list) or not all(isinstance(e, str) for e in entries):
            errors.append(f"{key} must be a list of strings")
            continue
        for entry in entries:
            path = Path(entry)
            if key == "required_packages":
                if not entry or path.name != entry or entry == "..":
                    errors.append(f"invalid package name: {entry!r}")
                    continue
                if entry not in packages:
                    errors.append(f"{entry}: package is missing")
                    continue
                path = packages[entry] / "src"
            elif ".." in path.parts or not entry.startswith("crates/"):
                errors.append(f"{entry}: subtree must be a repository-relative crates path")
                continue
            if not (root / path).is_dir():
                errors.append(f"{path}: source directory is missing")
    return errors


def file_notice(path: Path, lines: int) -> str | None:
    if is_test_path(path):
        if lines > 1000:
            return f"WARN {path} ({lines} lines) consider grouping tests by scenario"
    elif lines > 1200:
        return f"REVIEW {path} ({lines} lines) split by responsibility or explain in review"
    elif lines > 800:
        return f"WARN {path} ({lines} lines) check module responsibilities"
    return None


def changes(root: Path, base: str, sizes: dict[Path, int]) -> dict[Path, int] | None:
    """Use net changes per path so moves across crates and test boundaries count."""
    if not (root / ".git").exists():
        return None

    def git(*args: str) -> str:
        return subprocess.check_output(["git", *args], cwd=root, stderr=subprocess.PIPE, text=True)

    try:
        commit = git("rev-parse", "--verify", "--end-of-options", f"{base}^{{commit}}").strip()
        diff = git(
            "diff",
            "--no-ext-diff",
            "--no-textconv",
            "--no-renames",
            "--numstat",
            "-z",
            commit,
            "--",
            "crates/*.rs",
        )
        untracked = git("ls-files", "--others", "--exclude-standard", "-z", "--", "crates/*.rs")
    except (OSError, subprocess.CalledProcessError):
        return None
    delta = {}
    for record in diff.split("\0"):
        if record:
            added, removed, name = record.split("\t", 2)
            if added == "-":  # No line counts for binary files.
                return None
            delta[Path(name)] = int(added) - int(removed)
    for name in untracked.split("\0"):
        if name:
            path = Path(name)
            delta[path] = sizes.get(path, 0)
    return delta


# Old Git bases can contain flat or grouped full package names. Ordinary
# renames only drop a prefix. Keep the non-mechanical translations explicit.
RENAMED_PACKAGES = {
    "dae-build-support": "build",
    "dae-product-core": "service-base",
    "dae-product-control": "control-api",
    "dae-product-http": "web-server",
    "dae-product-geodata": "geo-update",
    "dae-product-persistence": "storage",
    "dae-product-runtime": "config-apply",
    "dae-resident-core": "lifecycle",
    "dae-resident-dns": "resolver",
    "dae-resident-model": "proxy-model",
    "dae-resident-plan": "adapters",
    "dae-resident-runtime": "executor",
    "dae-outbound": "protocols",
    "dae-outbound-core": "dialer",
}


def historical_root(path: Path, packages: dict[str, Path]) -> tuple[Path, Path]:
    parts = path.parts
    depth = 3 if len(parts) > 3 and parts[2].startswith("dae-") else 2
    previous = Path(*parts[:depth])
    name = previous.name
    if name not in packages:
        for prefix in ("dae-resident-", "dae-product-", "dae-outbound-", "dae-ebpf-", "dae-"):
            if name.startswith(prefix):
                name = RENAMED_PACKAGES.get(name, name.removeprefix(prefix))
                break
    return previous, packages.get(name, previous)


def summarize(
    sizes: dict[Path, int], subtrees: set[Path], packages: dict[str, Path]
) -> dict[Path, Counter[str]]:
    totals: dict[Path, Counter[str]] = defaultdict(Counter)
    roots = set(packages.values())
    for path, lines in sizes.items():
        # Match package roots, never a module with a package-like name.
        package = next((parent for parent in path.parents if parent in roots), None)
        if package is None:
            previous, package = historical_root(path, packages)
            path = package / path.relative_to(previous)
        kind = "tests" if is_test_path(path) else "production"
        totals[package][kind] += lines
        for subtree in subtrees:
            if path.is_relative_to(subtree):
                totals[subtree][kind] += lines
    return totals


def report(root: Path, subtrees: set[Path], base: str, packages: dict[str, Path]) -> None:
    sizes = {
        path.relative_to(root): len(path.read_text(encoding="utf-8").splitlines())
        for path in sorted((root / "crates").rglob("*.rs"))
    }
    totals = summarize(sizes, subtrees, packages)
    delta = changes(root, base, sizes)
    growth = summarize(delta or {}, subtrees, packages)
    if delta is None:
        print(f"Source growth unavailable for {base}. Reporting current sizes only.")
    else:
        print(f"Source growth against {base} includes working tree changes.")
    print(f"{'Rust lines':<49} {'non-test':>9} {'tests':>9}   change (non-test / tests)")
    by_root = {path: name for name, path in packages.items()}
    for path in sorted(totals.keys() | growth.keys() | subtrees):
        values = totals.get(path, Counter())
        label = f"  {path}" if path in subtrees else by_root.get(path, str(path))
        row = f"{label:<49} {values['production']:>9} {values['tests']:>9}"
        if delta is not None:
            change = growth.get(path, Counter())
            prod = change["production"]
            row += f"   {prod:+d} / {change['tests']:+d}"
            if prod > 0:
                row += "   WARN non-test growth"
        print(row)
    for path, lines in sizes.items():
        notice = file_notice(path, lines)
        if notice:
            print(notice)
    print(f"Scanned {len(sizes)} Rust files. Subtree rows overlap package totals.")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path, default=Path(__file__).parents[2])
    parser.add_argument(
        "--policy", type=Path, default=Path(__file__).with_name("source_boundary_policy.json")
    )
    parser.add_argument(
        "--base", default="HEAD^", help="Git revision for growth reporting (default: HEAD^)"
    )
    args = parser.parse_args()
    root = args.root.resolve()
    policy = json.loads(args.policy.read_text(encoding="utf-8"))
    packages = package_dirs(root)
    errors = validate(root, policy, packages)
    if errors:
        print("source boundary gate: FAILED", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    report(root, set(map(Path, policy["subtrees"])), args.base, packages)
    print("source boundary gate: PASS (layout enforced, size advisory)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
