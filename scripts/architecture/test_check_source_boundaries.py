from __future__ import annotations

import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

MODULE_PATH = Path(__file__).with_name("check_source_boundaries.py")
SPEC = importlib.util.spec_from_file_location("check_source_boundaries", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class SourceBoundaryGateTests(unittest.TestCase):
    def setUp(self) -> None:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        # A parent named tests must not affect classification inside the checkout.
        self.root = Path(temporary.name) / "tests" / "repo"
        self.src = self.root / "crates/fixture/src"
        (self.src / "tests").mkdir(parents=True)
        self.lib = self.src / "lib.rs"
        self.lib.write_text("mod tests;\n", encoding="utf-8")
        self.case = self.src / "tests/case.rs"
        self.case.write_text("// case\n", encoding="utf-8")
        self.git_env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_")}
        self.policy = {"required_packages": ["fixture"], "subtrees": []}

    def run_gate(self, *args: str) -> subprocess.CompletedProcess[str]:
        policy = self.root / "policy.json"
        policy.write_text(json.dumps(self.policy), encoding="utf-8")
        return subprocess.run(
            env=self.git_env,
            args=[
                sys.executable,
                str(MODULE_PATH),
                "--root",
                str(self.root),
                "--policy",
                str(policy),
                *args,
            ],
            text=True,
            check=False,
            capture_output=True,
        )

    def git(self, *args: str) -> None:
        subprocess.run(
            [
                "git",
                "-c",
                "user.name=Fixture",
                "-c",
                "user.email=fixture@example.invalid",
                "-c",
                "commit.gpgsign=false",
                *args,
            ],
            cwd=self.root,
            env=self.git_env,
            check=True,
            capture_output=True,
        )

    def test_file_module_with_children_is_valid(self) -> None:
        (self.src / "tests.rs").write_text("mod case;", encoding="utf-8")
        self.assertEqual(MODULE.validate(self.root, self.policy), [])

    def test_legacy_and_conflicting_paths_outside_required_packages(self) -> None:
        self.policy["required_packages"] = []
        (self.src / "tests/mod.rs").touch()
        self.assertEqual(
            MODULE.validate(self.root, self.policy),
            ["crates/fixture/src/tests/mod.rs: move this module to crates/fixture/src/tests.rs"],
        )
        (self.src / "tests.rs").touch()
        result = self.run_gate()
        self.assertEqual(result.returncode, 1)
        self.assertIn("tests/mod.rs: conflicts with crates/fixture/src/tests.rs", result.stderr)

    def test_missing_directories_and_invalid_paths_still_fail(self) -> None:
        self.policy["subtrees"] = ["crates/fixture/src/owner"]
        self.assertIn("missing", MODULE.validate(self.root, self.policy)[0])
        (self.src / "owner").mkdir()
        self.assertEqual(MODULE.validate(self.root, self.policy), [])
        self.policy["required_packages"] = ["absent"]
        self.assertIn("missing", MODULE.validate(self.root, self.policy)[0])
        self.policy["required_packages"] = ["../outside"]
        self.policy["subtrees"] = ["crates/../outside"]
        self.assertEqual(len(MODULE.validate(self.root, self.policy)), 2)

    def test_file_thresholds_are_strict_and_review_replaces_warning(self) -> None:
        notice = MODULE.file_notice
        self.assertIsNone(notice(Path("src/lib.rs"), 800))
        for lines in (801, 1200):
            self.assertTrue(notice(Path("src/lib.rs"), lines).startswith("WARN "))
        self.assertTrue(notice(Path("src/lib.rs"), 1201).startswith("REVIEW "))
        for path in (
            "tests/demo.rs",
            "src/tests.rs",
            "src/x_test.rs",
            "src/x_tests.rs",
            "src/domain_tests/case.rs",
        ):
            self.assertIsNone(notice(Path(path), 1000))
            self.assertTrue(notice(Path(path), 1001).startswith("WARN "))
            self.assertIn("scenario", notice(Path(path), 1201))

    def test_large_sources_and_tests_pass_without_git_history(self) -> None:
        self.lib.write_text("// production\n" * 1201, encoding="utf-8")
        self.case.write_text("// test\n" * 1001, encoding="utf-8")
        integration = self.root / "crates/extra/tests/public.rs"
        integration.parent.mkdir(parents=True)
        integration.write_text("// API\n" * 1001, encoding="utf-8")
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("growth unavailable", result.stdout)
        self.assertIn("REVIEW crates/fixture/src/lib.rs", result.stdout)
        self.assertIn("WARN crates/fixture/src/tests/case.rs", result.stdout)
        self.assertIn("WARN crates/extra/tests/public.rs", result.stdout)
        self.assertRegex(result.stdout, r"fixture\s+1201\s+1001\b")

    def test_inline_tests_count_with_their_file(self) -> None:
        self.lib.write_text("#[cfg(test)]\nmod inline {}\n", encoding="utf-8")
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, r"fixture\s+2\s+1\b")

    def test_overlapping_subtrees_count_once_in_package(self) -> None:
        source = Path("crates/fixture/src")
        paths = {
            source / "lib.rs": 2,
            source / "owner.rs": 10,
            source / "owner/pool.rs": 5,
            source / "owner/tests.rs": 7,
        }
        counts = MODULE.summarize(paths, {source / "owner"}, {"fixture": source.parent})
        self.assertEqual(counts[source.parent], {"production": 17, "tests": 7})
        self.assertEqual(counts[source / "owner"], {"production": 5, "tests": 7})

    def test_directory_move_keeps_package_and_subtree_deltas(self) -> None:
        folder = Path("crates/group/fixture")
        subtree = folder / "src/owner"
        counts = MODULE.summarize(
            {Path("crates/fixture/src/owner/a.rs"): -9, subtree / "a.rs": 10},
            {subtree}, {"fixture": folder},
        )
        self.assertEqual(counts, {folder: {"production": 1}, subtree: {"production": 1}})

    def test_grouped_history_preserves_renamed_package_owners(self) -> None:
        packages = {
            "resolver": Path("crates/resident/resolver"),
            "dns": Path("crates/platform/dns"),
            "daemon": Path("crates/app/daemon"),
            "build": Path("crates/ebpf/build"),
            "loader": Path("crates/ebpf/loader"),
        }
        for old, name in (("resident/dae-resident-dns", "resolver"),
                          ("platform/dae-dns", "dns"), ("app/dae-daemon", "daemon"),
                          ("ebpf/dae-build-support", "build"), ("ebpf/dae-ebpf-loader", "loader")):
            root = packages[name]
            sizes = {Path("crates") / old / "src/lib.rs": -7, root / "src/lib.rs": 7}
            self.assertEqual(MODULE.summarize(sizes, set(), packages), {root: {"production": 0}})

    def test_growth_includes_new_files_and_respects_moves_across_categories(self) -> None:
        self.git("init", "-q")
        self.git("add", "crates")
        self.git("commit", "-qm", "initial")
        self.git("mv", "crates/fixture/src/lib.rs", "crates/fixture/src/tests/moved.rs")
        self.git("commit", "-qm", "move")
        result = self.run_gate()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, r"fixture\s+0\s+2\s+-1 / \+1")
        self.assertNotIn("WARN", result.stdout)
        self.lib.write_text("// new\n" * 2, encoding="utf-8")
        self.case.write_text("// extra\n" * 5, encoding="utf-8")
        result = self.run_gate("--base", "HEAD")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertRegex(result.stdout, r"fixture\s+2\s+6\s+\+2 / \+4\s+WARN non-test growth")


if __name__ == "__main__":
    unittest.main()
