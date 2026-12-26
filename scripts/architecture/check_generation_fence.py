#!/usr/bin/env python3
"""Require resident generation write coordination to use the lifecycle contract."""

from __future__ import annotations

import argparse
import pathlib
import re
import sys

from workspace_paths import resident_dirs


DECLARATION = re.compile(
    r"\b(?:struct|enum|type)\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
IMPLEMENTATION = re.compile(
    r"\bimpl(?:\s*<[^>{}]*>)?\s+(?:[A-Za-z_][A-Za-z0-9_]*\s+for\s+)?"
    r"([A-Za-z_][A-Za-z0-9_]*)\b"
)
COORDINATION_FIELD = re.compile(
    r"(?m)^\s*(?:pub(?:\s*\([^)]*\))?\s+)?"
    r"(active_generation|active_slot|active_epoch|current_generation|current_epoch|"
    r"generation|generation_epoch|generation_gate|generation_fence|generation_guard|"
    r"publication|publication_signal|publication_sender|publication_receiver|"
    r"publication_epoch|published_generation|published_epoch|generation_slot|"
    r"generation_state)\s*:\s*([^,;\n]+)"
)
LOCAL_COORDINATION_STORAGE = re.compile(
    r"\b(?:Mutex|RwLock|Atomic(?:Bool|U8|U16|U32|U64|Usize)|"
    r"(?:watch|broadcast|mpsc)::(?:Sender|Receiver))\b"
)
CORE_COORDINATION_TYPES = re.compile(
    r"\b(?:ActiveGenerationSlot|GenerationGate|GenerationFence|PublicationEpoch)\b"
)


def is_guard_name(name: str) -> bool:
    lowered = name.lower()
    return any(
        marker in lowered
        for marker in (
            "generationfence",
            "generationgate",
            "generationguard",
            "generationlock",
            "generationbarrier",
            "epochfence",
            "epochgate",
            "epochguard",
            "epochlock",
            "epochbarrier",
            "publicationfence",
            "publicationgate",
            "publicationguard",
            "publicationlock",
            "publicationbarrier",
            "fencegeneration",
            "gategeneration",
            "guardgeneration",
        )
    )


def is_test_path(path: pathlib.Path) -> bool:
    return (
        "tests" in path.parts
        or path.name == "tests.rs"
        or path.name.endswith("_test.rs")
        or path.name.endswith("_tests.rs")
        or any(part.endswith("_tests") for part in path.parts)
    )


def validate(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    crates_root = root / "crates"
    if not crates_root.is_dir():
        return ["resident generation gate: crates directory is missing"]
    packages = resident_dirs(root)
    if not packages:
        return ["resident generation gate: resident source directories are missing"]
    if "lifecycle" not in packages:
        errors.append("resident generation gate: lifecycle source directory is missing")
    for package, directory in sorted(packages.items()):
        crate_root = root / directory / "src"
        if not crate_root.is_dir():
            errors.append(f"resident source directory is missing: {crate_root}")
            continue
        if package == "lifecycle":
            continue
        for path in sorted(crate_root.rglob("*.rs")):
            if is_test_path(path):
                continue
            source = path.read_text(encoding="utf-8")
            names = [
                *DECLARATION.findall(source),
                *IMPLEMENTATION.findall(source),
            ]
            for name in sorted(set(names)):
                if is_guard_name(name):
                    relative = path.relative_to(root)
                    errors.append(
                        f"resident generation guard is declared outside lifecycle: "
                        f"{relative} ({name})"
                    )
            for match in COORDINATION_FIELD.finditer(source):
                field_name, field_type = match.groups()
                if not LOCAL_COORDINATION_STORAGE.search(field_type):
                    continue
                if CORE_COORDINATION_TYPES.search(field_type):
                    continue
                relative = path.relative_to(root)
                errors.append(
                    "resident generation coordination storage is not owned by lifecycle: "
                    f"{relative} ({field_name}: {field_type.strip()}); "
                    "use lifecycle generation contracts"
                )
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).parents[2])
    args = parser.parse_args()
    errors = validate(args.root.resolve())
    if errors:
        print("generation fence gate: FAILED", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    print("generation fence gate: PASS (resident guard declarations are owned by lifecycle)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
