#!/usr/bin/env python3
# SPDX-License-Identifier: AGPL-3.0-only
"""Check PGO input isolation and build flags without a compiler or training data."""

import os
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

import build_daed_pgo as pgo


class PgoBuildTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.work = self.root / "work"
        self.ui = self.root / "ui"
        self.ui.mkdir()
        (self.ui / "Makefile").write_text("daed-rust-native:")
        for name in ("Cargo.toml", "Cargo.lock", ".cargo/config.toml", "crates/tls/lib.rs"):
            path = self.root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text("craftls")
        self.cpu = "x86-64-v3"
        self.profile = "Binary IDs: \naabbcc\n"
        self.rust = "host: x86_64-unknown-linux-gnu\nLLVM version: 23.1.5\n"
        self.start_patch(patch.object(pgo, "ROOT", self.root))
        self.start_patch(patch.dict(os.environ, {"LLVM_PROFDATA": "profile-tool"}, clear=True))

    def start_patch(self, mock):
        self.addCleanup(mock.stop)
        return mock.start()

    def test_compiler_and_tool_versions(self):
        with patch.object(pgo.subprocess, "check_output", return_value="LLVM version 23.1.4"):
            self.assertEqual(pgo.profile_tool(self.rust), "profile-tool")
        with patch.object(pgo.subprocess, "check_output", return_value="LLVM version 22.0.0"):
            with self.assertRaisesRegex(ValueError, "LLVM_PROFDATA"):
                pgo.profile_tool(self.rust)

    def test_training_identity(self):
        with patch.object(pgo.subprocess, "check_output", return_value=self.rust) as compiler, \
                patch.object(pgo, "build_id", return_value="aabbcc"), patch.object(pgo, "build") as build:
            pgo.run("instrument", self.work, self.cpu, self.ui)
            self.assertIn("-Cprofile-generate=", build.call_args.args[-1])
            with self.assertRaisesRegex(ValueError, "fresh"):
                pgo.run("instrument", self.work, self.cpu, self.ui)
            with self.assertRaisesRegex(ValueError, "cpu"):
                pgo.run("optimize", self.work, "x86-64-v2", self.ui)
            with self.assertRaisesRegex(ValueError, "ui_makefile"):
                pgo.run("optimize", self.work, self.cpu, None)
            compiler.return_value = self.rust + "new compiler"
            with self.assertRaisesRegex(ValueError, "rustc"):
                pgo.run("optimize", self.work, self.cpu, self.ui)
            compiler.return_value = self.rust
            (self.root / "crates/tls/lib.rs").write_text("boringssl")
            with self.assertRaisesRegex(ValueError, "source"):
                pgo.run("optimize", self.work, self.cpu, self.ui)
            build.assert_called_once()

    def test_empty_or_unused_profiles(self):
        raw = self.work / "profiles"
        raw.mkdir(parents=True)
        with self.assertRaisesRegex(ValueError, "nonempty"):
            pgo.merge_profiles(self.work, "profile-tool", "aabbcc")
        (raw / "test.profraw").touch()
        with self.assertRaisesRegex(ValueError, "nonempty"):
            pgo.merge_profiles(self.work, "profile-tool", "aabbcc")
        (raw / "test.profraw").write_bytes(b"unused")
        with patch.object(pgo.subprocess, "run"), patch.object(
                pgo.subprocess, "check_output", return_value=self.profile + "Maximum function count: 0"):
            with self.assertRaisesRegex(ValueError, "execution counts"):
                pgo.merge_profiles(self.work, "profile-tool", "aabbcc")

    def test_reject_missing_or_foreign_binary_ids(self):
        raw = self.work / "profiles"
        raw.mkdir(parents=True)
        (raw / "train.profraw").write_bytes(b"training")
        with patch.object(pgo.subprocess, "run"), patch.object(pgo.subprocess, "check_output") as show:
            show.return_value = "    Build ID: aabbcc\n"
            self.assertEqual(pgo.build_id("daed"), "aabbcc")
            for ids in ("", "123456\n", "aabbcc\n123456\n"):
                show.return_value = "Maximum function count: 1\nBinary IDs: \n" + ids
                with self.assertRaisesRegex(ValueError, "binary IDs"):
                    pgo.merge_profiles(self.work, "profile-tool", "aabbcc")
            self.assertEqual(list(self.work.glob("*.profdata")), [])

    def test_changed_profile_gets_new_cargo_flag(self):
        def merge(command, check):
            self.assertTrue(check)
            self.assertEqual(command[:3], ["profile-tool", "merge", "-o"])
            command[3].write_bytes(command[4].read_bytes())

        with patch.object(pgo, "build") as build, patch.object(pgo.subprocess, "run", merge), \
                patch.object(pgo.subprocess, "check_output", side_effect=[
                    self.rust, "Build ID: aabbcc", self.rust, "LLVM version 23.1",
                    self.profile + "Maximum function count: 1",
                    self.rust, "LLVM version 23.1", self.profile + "Maximum function count: 2"]):
            pgo.run("instrument", self.work, self.cpu, None)
            flags = []
            for data in (b"first", b"second"):
                (self.work / "profiles/run.profraw").write_bytes(data)
                pgo.run("optimize", self.work, self.cpu, None)
                flags.append(build.call_args.args[-1])
            self.assertNotEqual(*flags)
            for value in flags:
                self.assertIn("-Cprofile-use=", value)
                self.assertIn("-enable-split-machine-functions", value)

    def test_same_profile_preserves_timestamp(self):
        raw = self.work / "profiles"
        raw.mkdir(parents=True)
        (raw / "test.profraw").write_bytes(b"training")

        def merge(command, check):
            command[3].write_bytes(b"same")

        with patch.object(pgo.subprocess, "run", merge), patch.object(
                pgo.subprocess, "check_output", return_value=self.profile + "Maximum function count: 1"):
            path = pgo.merge_profiles(self.work, "profile-tool", "aabbcc")
            os.utime(path, (100, 100))
            self.assertEqual(pgo.merge_profiles(self.work, "profile-tool", "aabbcc"), path)
            self.assertEqual(path.stat().st_mtime, 100)
            path.write_bytes(b"damaged")
            pgo.merge_profiles(self.work, "profile-tool", "aabbcc")
            self.assertEqual(path.read_bytes(), b"same")

    def test_conflicting_flags_and_paths(self):
        for name in ("CARGO_ENCODED_RUSTFLAGS", "RUSTFLAGS"):
            with patch.dict(os.environ, {name: "-Copt-level=0"}):
                with self.assertRaisesRegex(ValueError, "unset"):
                    pgo.run("instrument", self.work, self.cpu, None)
        with self.assertRaisesRegex(ValueError, "work path"):
            pgo.run("instrument", self.work / "has spaces", self.cpu, None)

    def test_release_entry_points(self):
        with patch.object(pgo.subprocess, "check_output", return_value="/tmp/daed\n") as core, \
                patch.object(pgo.subprocess, "run") as make:
            flags = "-Cprofile-generate=/tmp/raw"
            self.assertEqual(pgo.build(self.work, self.cpu, None, "instrument", flags), Path("/tmp/daed"))
            self.assertEqual(core.call_args.args[0], ["bash", "scripts/build_release.sh", "daed"])
            pgo.build(self.work, self.cpu, self.ui, "instrument", flags)
            self.assertIn("daed-rust-native", make.call_args.args[0])
            self.assertIn("CPU_LEVEL=v3", make.call_args.args[0])
            for call in (core.call_args, make.call_args):
                env = call.kwargs["env"]
                self.assertEqual(env["RUSTFLAGS"], f"-C target-cpu={self.cpu} {flags}")
                self.assertEqual(env["RUST_TARGET"], pgo.TARGET)
                self.assertEqual(env["CARGO_PROFILE_RELEASE_LTO"], "fat")
                self.assertEqual(env["CARGO_PROFILE_RELEASE_CODEGEN_UNITS"], "1")
            self.assertNotIn("RUSTFLAGS", os.environ)


if __name__ == "__main__":
    unittest.main()
