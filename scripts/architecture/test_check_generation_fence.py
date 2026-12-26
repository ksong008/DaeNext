#!/usr/bin/env python3

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from check_generation_fence import validate
from workspace_paths import RESIDENT_PACKAGES, package_dirs, resident_dirs


class GenerationFenceChecksTest(unittest.TestCase):
    def test_metadata_resolves_nested_resident_sources(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "Cargo.toml").touch()
            members = sorted(RESIDENT_PACKAGES)
            packages = []
            for name in members:
                folder = root / "crates" / "resident" / name
                (folder / "src").mkdir(parents=True)
                packages.append(dict(id=name, name=name, manifest_path=str(folder / "Cargo.toml")))
            metadata = dict(packages=packages, workspace_members=members)
            self.assertEqual(len(resident_dirs(root, metadata)), 9)
            with self.assertRaisesRegex(ValueError, "resident package mismatch"):
                resident_dirs(root, dict(packages=packages[:-1], workspace_members=members[:-1]))
            with patch("workspace_paths.subprocess.check_output", return_value=json.dumps(metadata)):
                self.assertEqual(validate(root), [])
                folder = root / "crates/resident/resolver"
                (folder / "src/lib.rs").write_text("pub struct GenerationFence<T>(T);\n")
                self.assertTrue(any("outside lifecycle" in e for e in validate(root)))
                (folder / "src").rename(folder / "moved")
                self.assertTrue(any("missing" in e for e in validate(root)))

    def test_short_directory_for_stable_cargo_name(self) -> None:
        root = Path("/project")
        folder = Path("crates/app/daemon")
        record = dict(id="a", name="dae-daemon", manifest_path=str(root / folder / "Cargo.toml"))
        info = dict(packages=[record], workspace_members=["a"])
        self.assertEqual(package_dirs(root, info), {"dae-daemon": folder})
        for path in ("crates/app/other", "crates/app/../app/daemon", "elsewhere/app/daemon"):
            record["manifest_path"] = str(root / path / "Cargo.toml")
            with self.assertRaises(ValueError):
                package_dirs(root, info)

    def test_incomplete_or_duplicate_metadata_fails(self) -> None:
        root = Path("/project")
        package = dict(id="a", name="a", manifest_path="/project/crates/group/a/Cargo.toml")
        for entries in ([], [package, package]):
            with self.assertRaises(ValueError):
                package_dirs(root, dict(packages=entries, workspace_members=["a"]))

    @staticmethod
    def add_core(root: Path) -> None:
        core = root / "crates" / "lifecycle" / "src"
        core.mkdir(parents=True)

    def test_core_owned_guard_is_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.add_core(root)
            core = root / "crates" / "lifecycle" / "src"
            (core / "generation_fence.rs").write_text(
                "pub struct GenerationGate;\npub struct GenerationFence<T>(T);\n",
                encoding="utf-8",
            )
            other = root / "crates" / "resolver" / "src"
            other.mkdir(parents=True)
            (other / "lib.rs").write_text(
                "use lifecycle::GenerationFence;\n",
                encoding="utf-8",
            )

            self.assertEqual(validate(root), [])

    def test_domain_guard_declaration_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.add_core(root)
            source = root / "crates" / "udp" / "src"
            source.mkdir(parents=True)
            (source / "lib.rs").write_text(
                "struct LocalGenerationGuard;\n",
                encoding="utf-8",
            )

            errors = validate(root)

            self.assertEqual(len(errors), 1)
            self.assertIn("LocalGenerationGuard", errors[0])

    def test_test_only_fixture_is_ignored(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.add_core(root)
            source = root / "crates" / "udp" / "src" / "tests"
            source.mkdir(parents=True)
            (source / "generation.rs").write_text(
                "struct FixtureGenerationFence;\n",
                encoding="utf-8",
            )

            self.assertEqual(validate(root), [])

    def test_local_active_generation_storage_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.add_core(root)
            source = root / "crates" / "tcp" / "src"
            source.mkdir(parents=True)
            (source / "lib.rs").write_text(
                "struct LocalOwner {\n"
                "    active_generation: std::sync::RwLock<Option<u64>>,\n"
                "}\n",
                encoding="utf-8",
            )

            errors = validate(root)

            self.assertEqual(len(errors), 1)
            self.assertIn("active_generation", errors[0])
            self.assertIn("not owned by lifecycle", errors[0])

    def test_core_generation_storage_is_allowed(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.add_core(root)
            source = root / "crates" / "udp" / "src"
            source.mkdir(parents=True)
            (source / "lib.rs").write_text(
                "use lifecycle::ActiveGenerationSlot;\n"
                "struct LocalOwner<T> {\n"
                "    active_generation: ActiveGenerationSlot<T>,\n"
                "}\n",
                encoding="utf-8",
            )

            self.assertEqual(validate(root), [])

    def test_epoch_fence_declaration_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.add_core(root)
            source = root / "crates" / "tcp" / "src"
            source.mkdir(parents=True)
            (source / "lib.rs").write_text(
                "struct LocalEpochFence;\n", encoding="utf-8"
            )

            errors = validate(root)

            self.assertEqual(len(errors), 1)
            self.assertIn("LocalEpochFence", errors[0])

    def test_generation_epoch_storage_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            self.add_core(root)
            source = root / "crates" / "udp" / "src"
            source.mkdir(parents=True)
            (source / "lib.rs").write_text(
                "struct LocalOwner {\n"
                "    current_epoch: std::sync::Arc<std::sync::atomic::AtomicU64>,\n"
                "}\n",
                encoding="utf-8",
            )

            errors = validate(root)

            self.assertEqual(len(errors), 1)
            self.assertIn("current_epoch", errors[0])


if __name__ == "__main__":
    unittest.main()
