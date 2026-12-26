from __future__ import annotations

import importlib.util
import pathlib
import tempfile
import unittest

MODULE_PATH = pathlib.Path(__file__).with_name("check_dependencies.py")
SPEC = importlib.util.spec_from_file_location("check_dependencies", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
CHECKER = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(CHECKER)


def metadata(*packages: tuple[str, list[tuple[str, str | None]]]) -> dict:
    records = []
    members = []
    for name, dependencies in packages:
        package_id = f"path+file:///fixture/{name}#0.1.0"
        members.append(package_id)
        records.append(
            {
                "id": package_id,
                "name": name,
                "manifest_path": f"/fixture/{name}/Cargo.toml",
                "dependencies": [
                    {"name": target, "kind": kind} for target, kind in dependencies
                ],
            }
        )
    return {"workspace_members": members, "packages": records}


def policy(*packages: tuple[str, list[str], list[str], list[str]]) -> dict:
    return {
        "version": 1,
        "default_deny": True,
        "layers": ["test"],
        "layer_dependencies": {"test": ["test"]},
        "forbidden_same_layer": [],
        "packages": {
            name: {"layer": "test", "normal": normal, "build": build, "dev": dev}
            for name, normal, build, dev in packages
        },
    }


class ArchitectureDependencyCheckerTests(unittest.TestCase):
    def test_core_types_excludes_external_and_optional_normal_dependencies(self) -> None:
        packages = CHECKER.workspace_packages(metadata(("core-types", [("serde_json", "dev")])))
        self.assertEqual(CHECKER.foundation_contracts(packages), [])
        packages["core-types"]["dependencies"].append(
            {"name": "external", "kind": None, "optional": True, "target": "cfg(unix)"}
        )
        self.assertIn("external", CHECKER.foundation_contracts(packages)[0])

    def test_rust_version_cannot_disappear_from_a_member(self) -> None:
        package = {"rust_version": "1.101"}
        self.assertEqual(CHECKER.validate_rust_versions({"sample": package}, "1.101"), [])
        self.assertTrue(CHECKER.validate_rust_versions({"sample": {}}, "1.101"))

    def test_undeclared_edge_is_rejected(self) -> None:
        errors = CHECKER.validate(
            metadata(("a", [("b", None)]), ("b", [])),
            policy(("a", [], [], []), ("b", [], [], [])),
            scan_sources=False,
        )
        self.assertTrue(any("undeclared architecture dependency" in error for error in errors))

    def test_test_only_default_feature_is_rejected(self) -> None:
        graph = metadata(("a", []), ("b", []))
        graph["packages"][0]["features"] = {"default": ["test-support"]}
        errors = CHECKER.validate(
            graph,
            policy(("a", [], [], []), ("b", [], [], [])),
            scan_sources=False,
        )
        self.assertTrue(any("must not be enabled by default" in error for error in errors))

    def test_dev_dependency_has_separate_policy_slot(self) -> None:
        graph = metadata(("a", [("b", "dev")]), ("b", []))
        allowed = CHECKER.validate(
            graph,
            policy(("a", [], [], ["b"]), ("b", [], [], [])),
            scan_sources=False,
        )
        denied = CHECKER.validate(
            graph,
            policy(("a", ["b"], [], []), ("b", [], [], [])),
            scan_sources=False,
        )
        self.assertEqual(allowed, [])
        self.assertTrue(any("undeclared architecture dependency" in error for error in denied))

    def test_cycle_is_reported_even_when_edges_are_allowed(self) -> None:
        errors = CHECKER.validate(
            metadata(("a", [("b", None)]), ("b", [("a", None)])),
            policy(("a", ["b"], [], []), ("b", ["a"], [], [])),
            scan_sources=False,
        )
        self.assertTrue(any("dependency cycle" in error for error in errors))

    def test_forbidden_edge_is_rejected_even_when_declared(self) -> None:
        graph = metadata(("a", [("b", None)]), ("b", []))
        fixture_policy = policy(("a", ["b"], [], []), ("b", [], [], []))
        fixture_policy["forbidden"] = {"a": ["b"]}

        errors = CHECKER.validate(graph, fixture_policy, scan_sources=False)

        self.assertTrue(any("forbidden architecture dependency" in error for error in errors))

    def test_forbidden_same_layer_boundary_is_generic(self) -> None:
        graph = metadata(("a", [("b", None)]), ("b", []))
        fixture_policy = policy(("a", ["b"], [], []), ("b", [], [], []))
        fixture_policy["forbidden_same_layer"] = ["test"]
        fixture_policy["layer_dependencies"] = {"test": ["test"]}

        errors = CHECKER.validate(graph, fixture_policy, scan_sources=False)

        self.assertTrue(any("forbidden same-layer boundary" in error for error in errors))

    def test_layer_direction_rejects_upward_dependency(self) -> None:
        graph = metadata(("a", [("b", None)]), ("b", []))
        fixture_policy = policy(("a", ["b"], [], []), ("b", [], [], []))
        fixture_policy["packages"]["a"]["layer"] = "upper"
        fixture_policy["packages"]["b"]["layer"] = "lower"
        fixture_policy["layers"] = ["upper", "lower"]
        fixture_policy["layer_dependencies"] = {"upper": [], "lower": ["upper", "lower"]}

        errors = CHECKER.validate(graph, fixture_policy, scan_sources=False)

        self.assertTrue(any("violates layer direction" in error for error in errors))

    def test_short_names_only_match_external_roots(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            for name in ("a", "tcp"):
                (root / name / "src").mkdir(parents=True)
            (root / "a/src/lib.rs").write_text(
                'use crate::tcp::Local;\nuse super::{tcp::Local, udp};\n'
                'use dep::{tcp, outer::{tcp::Thing}};\n'
                'const NAME: &str = "tcp::text";\n'
                'use {other::Item, ::tcp::Remote};\n'
                'fn build() { fixture.tcp::<Args>(); }\n'
                'fn connect() { ::tcp::open(); }\n',
                encoding="utf-8",
            )
            graph = metadata(("a", []), ("tcp", []))
            for entry in graph["packages"]:
                entry["manifest_path"] = str(root / entry["name"] / "Cargo.toml")
            errors = CHECKER.validate(graph, policy(("a", [], [], []), ("tcp", [], [], [])))
        self.assertEqual(len(errors), 2, errors)
        self.assertTrue(all("imports tcp" in error for error in errors))

    def test_source_import_must_have_declared_edge(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            source_root = root / "a" / "src"
            source_root.mkdir(parents=True)
            (source_root / "lib.rs").write_text(
                "use b;\nextern crate b;\n", encoding="utf-8"
            )
            graph = metadata(("a", []), ("b", []))
            graph["packages"][0]["manifest_path"] = str(root / "a" / "Cargo.toml")
            errors = CHECKER.validate(
                graph,
                policy(("a", [], [], []), ("b", [], [], [])),
                scan_sources=True,
            )
        source_errors = [error for error in errors if "source import crosses" in error]
        self.assertEqual(len(source_errors), 2)

    def test_source_import_scans_visibility_and_grouped_forms(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            source_root = root / "a" / "src"
            source_root.mkdir(parents=True)
            (source_root / "lib.rs").write_text(
                "pub(crate) use b::Item;\n"
                "use {b::First, b::Second};\n"
                "extern crate b;\n",
                encoding="utf-8",
            )
            graph = metadata(("a", []), ("b", []))
            graph["packages"][0]["manifest_path"] = str(root / "a" / "Cargo.toml")
            errors = CHECKER.validate(
                graph,
                policy(("a", [], [], []), ("b", [], [], [])),
                scan_sources=True,
            )
        source_errors = [error for error in errors if "source import crosses" in error]
        self.assertEqual(len(source_errors), 3)

    def test_source_import_scans_absolute_and_bare_reexports(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            source_root = root / "a" / "src"
            source_root.mkdir(parents=True)
            (source_root / "lib.rs").write_text(
                "use ::b;\n"
                "pub use ::b::Item;\n"
                "pub use b;\n",
                encoding="utf-8",
            )
            graph = metadata(("a", []), ("b", []))
            graph["packages"][0]["manifest_path"] = str(root / "a" / "Cargo.toml")
            errors = CHECKER.validate(
                graph,
                policy(("a", [], [], []), ("b", [], [], [])),
                scan_sources=True,
            )
        source_errors = [error for error in errors if "source import crosses" in error]
        self.assertEqual(len(source_errors), 3)

    def test_missing_source_directory_is_rejected_when_manifest_root_exists(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            (root / "a").mkdir()
            graph = metadata(("a", []), ("b", []))
            graph["packages"][0]["manifest_path"] = str(root / "a" / "Cargo.toml")
            errors = CHECKER.validate(
                graph,
                policy(("a", [], [], []), ("b", [], [], [])),
                scan_sources=True,
            )
        self.assertTrue(any("source directory is missing" in error for error in errors))

    def test_dev_source_imports_are_scanned_outside_src(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            source_root = root / "a" / "src"
            source_root.mkdir(parents=True)
            tests_root = root / "a" / "tests"
            tests_root.mkdir()
            (source_root / "lib.rs").write_text("pub fn entry() {}\n", encoding="utf-8")
            (tests_root / "contract.rs").write_text("use b;\n", encoding="utf-8")
            graph = metadata(("a", []), ("b", []))
            graph["packages"][0]["manifest_path"] = str(root / "a" / "Cargo.toml")
            errors = CHECKER.validate(
                graph,
                policy(("a", [], [], []), ("b", [], [], [])),
                scan_sources=True,
            )
        source_errors = [error for error in errors if "source import crosses" in error]
        self.assertEqual(len(source_errors), 1)
        self.assertIn("tests/contract.rs", source_errors[0])

    def test_forbidden_source_import_is_rejected_when_edge_is_declared(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            source_root = root / "a" / "src"
            source_root.mkdir(parents=True)
            (source_root / "lib.rs").write_text("use b::item;\n", encoding="utf-8")
            graph = metadata(("a", [("b", None)]), ("b", []))
            graph["packages"][0]["manifest_path"] = str(root / "a" / "Cargo.toml")
            fixture_policy = policy(("a", ["b"], [], []), ("b", [], [], []))
            fixture_policy["forbidden"] = {"a": ["b"]}
            errors = CHECKER.validate(graph, fixture_policy, scan_sources=True)

        self.assertTrue(
            any("source import crosses forbidden architecture edge" in error for error in errors)
        )

    def test_unit_modules_require_test_cfg_and_support_has_a_separate_gate(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory).resolve()
            package = {"name": "a", "manifest_path": str(root / "Cargo.toml")}
            source = root / "src/lib.rs"

            def validate(cfg: str, folder: str) -> list[str]:
                code = f'{cfg}\n#[path = "../tests/{folder}/fixture.rs"]\nmod fixture;'
                return CHECKER.validate_source_path_attributes(package, source, code)

            for folder in ("unit", "support"):
                self.assertTrue(validate("", folder))
                self.assertTrue(validate("#[cfg(not(test))]", folder))
                self.assertTrue(validate("#[cfg(any(test, unix))]", folder))
                self.assertFalse(validate("#[cfg(test)]", folder))
                self.assertFalse(validate("#[cfg(all(test, unix))]", folder))
            cfg = '#[cfg(any(test, feature = "test-support"))]'
            self.assertTrue(validate(cfg, "unit"))
            self.assertFalse(validate(cfg, "support"))
            multiline = '#[cfg(all(\n    any(test, feature = "test-support"),\n    unix\n))]'
            self.assertFalse(validate(multiline, "support"))

            reversed_order = '#[path = "../tests/unit/fixture.rs"]\n#[cfg(test)]\nmod fixture;'
            check = CHECKER.validate_source_path_attributes
            self.assertFalse(check(package, source, reversed_order))
            self.assertTrue(validate("#[cfg(test)]\nmod unrelated;", "unit"))

    def test_unit_files_and_test_cases_are_outside_src(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory).resolve()
            package = {"name": "a", "manifest_path": str(root / "Cargo.toml")}
            check = CHECKER.validate_source_path_attributes
            self.assertTrue(check(package, root / "src/pool/tests.rs", ""))
            for attr in ("#[test]", "#[tokio::test(flavor = \"current_thread\")]"):
                self.assertTrue(check(package, root / "src/lib.rs", attr))
                self.assertFalse(check(package, root / "tests/unit/worker.rs", attr))

    def test_unit_paths_use_module_names_and_reserve_helper_directories(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory).resolve()
            package = {"name": "a", "manifest_path": str(root / "Cargo.toml")}
            check = CHECKER.validate_source_path_attributes
            for path in (
                "unit/test/worker.rs",
                "unit/worker/tests/queue.rs",
                "unit/worker/tests.rs",
                "unit/main.rs",
                "support/main.rs",
            ):
                self.assertTrue(check(package, root / "tests" / path, ""), path)
            for path in ("unit/worker.rs", "unit/worker/queue.rs", "protocol/main.rs"):
                self.assertFalse(check(package, root / "tests" / path, ""), path)

    def test_external_path_embedding_requires_test_only_cfg(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            source_root = root / "a" / "src"
            source_root.mkdir(parents=True)
            (root / "b" / "src").mkdir(parents=True)
            (source_root / "lib.rs").write_text(
                '#[path = "../../b/src/lib.rs"]\nmod b;\n', encoding="utf-8"
            )
            graph = metadata(("a", []), ("b", []))
            graph["packages"][0]["manifest_path"] = str(root / "a" / "Cargo.toml")
            errors = CHECKER.validate(
                graph,
                policy(("a", [], [], []), ("b", [], [], [])),
                scan_sources=True,
            )
        self.assertTrue(any("external crate with #[path]" in error for error in errors))

    def test_external_path_embedding_is_allowed_only_for_test_cfg(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = pathlib.Path(temporary)
            source_root = root / "a" / "src"
            source_root.mkdir(parents=True)
            (root / "b" / "src").mkdir(parents=True)
            (source_root / "lib.rs").write_text(
                '#[cfg(all(test, feature = "fixture"))]\n'
                '#[path = "../../b/src/lib.rs"]\nmod b;\n',
                encoding="utf-8",
            )
            graph = metadata(("a", []), ("b", []))
            graph["packages"][0]["manifest_path"] = str(root / "a" / "Cargo.toml")
            errors = CHECKER.validate(
                graph,
                policy(("a", [], [], []), ("b", [], [], [])),
                scan_sources=True,
            )
        self.assertFalse(any("external crate with #[path]" in error for error in errors))


if __name__ == "__main__":
    unittest.main()
