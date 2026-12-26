from __future__ import annotations

import importlib.util
import pathlib
import tempfile
import unittest

MODULE_PATH = pathlib.Path(__file__).with_name("check_product_adapters.py")
SPEC = importlib.util.spec_from_file_location("check_product_adapters", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


class ProductAdapterGateTests(unittest.TestCase):
    def fixture(self) -> tuple[pathlib.Path, dict[str, object]]:
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        root = pathlib.Path(temporary.name)
        adapter = root / "crates" / "daemon" / "src" / "daed_product"
        adapter.mkdir(parents=True)
        policy = {
            "root": "src/daed_product",
            "allowed_top_level": ["api_routes", "api_routes.rs", "tests"],
            "adapter_roles": {
                "control-adapter": ["api_routes", "api_routes.rs"],
                "tests": ["tests"],
            },
            "role_product_imports": {
                "control-adapter": ["control_api"],
                "tests": ["control_api"],
            },
        }
        return root, policy

    def test_adapter_rejects_direct_sql_but_keeps_http_execute(self) -> None:
        for source in ('client.execute(action)', 'let msg = "db.query_row(sql)";',
                       '// db.execute_batch(sql);', 'let mode = "SELECT rules";'):
            self.assertFalse(MODULE.direct_sql(source), source)
        for source in ('use rusqlite::Connection;', 'conn.query_row(sql, [], read);',
                       'tx.execute(r#"INSERT INTO logs VALUES (?)"#, args);',
                       'conn.prepare( /* note */ "select key from metadata")'):
            self.assertTrue(MODULE.direct_sql(source), source)

    def test_external_and_local_paths_are_distinct(self) -> None:
        source = (
            "use ::config_apply::State;\n"
            "use control_api::subscription::Service;\n"
            "use crate::storage::Local;\n"
            "extern crate web_server as web;\n"
            "use geo_update as geo;\n"
            "use {service_base as api, other::{storage, subscription}};"
        )
        self.assertEqual(
            MODULE.product_crate_imports(source),
            {"config_apply", "control_api", "web_server", "geo_update", "service_base"},
        )

    def test_accepts_allowlisted_adapter(self) -> None:
        root, policy = self.fixture()
        (root / "crates/daemon/src/daed_product/api_routes").mkdir()
        (root / "crates/daemon/src/daed_product/api_routes/router.rs").write_text(
            "one\ntwo\n", encoding="utf-8"
        )
        self.assertEqual(MODULE.validate(root, policy), [])

    def test_rejects_new_top_level_surface(self) -> None:
        root, policy = self.fixture()
        (root / "crates/daemon/src/daed_product/new_domain.rs").write_text(
            "pub struct Returned;\n", encoding="utf-8"
        )
        errors = MODULE.validate(root, policy)
        self.assertTrue(any("unapproved" in error for error in errors))

    def test_size_does_not_affect_role_enforcement(self) -> None:
        root, policy = self.fixture()
        adapter = root / "crates/daemon/src/daed_product/api_routes.rs"
        adapter.write_text("// adapter\n" * 21000, encoding="utf-8")
        self.assertEqual(MODULE.validate(root, policy), [])
        with adapter.open("a", encoding="utf-8") as source:
            source.write("use config_apply::ProductRuntimeState;\n")
        errors = MODULE.validate(root, policy)
        self.assertTrue(any("not allowed for role" in error for error in errors))

    def test_parent_directory_cannot_make_adapter_imports_test_only(self) -> None:
        root, policy = self.fixture()
        nested = root / "tests"
        nested.mkdir()
        (root / "crates").rename(nested / "crates")
        (nested / "crates/daemon/src/daed_product/api_routes.rs").write_text(
            "use config_apply::ProductRuntimeState;\n", encoding="utf-8"
        )
        errors = MODULE.validate(nested, policy)
        self.assertTrue(any("not allowed for role" in error for error in errors))

    def test_rejects_unowned_allowlisted_path(self) -> None:
        root, policy = self.fixture()
        policy["adapter_roles"] = {"control-adapter": ["api_routes"]}
        errors = MODULE.validate(root, policy)
        self.assertTrue(any("missing an ownership role" in error for error in errors))

    def test_rejects_role_path_outside_allowlist(self) -> None:
        root, policy = self.fixture()
        policy["adapter_roles"]["control-adapter"].append("not-allowed")
        errors = MODULE.validate(root, policy)
        self.assertTrue(any("unapproved path" in error for error in errors))

    def test_rejects_product_import_outside_role_allowlist(self) -> None:
        root, policy = self.fixture()
        (root / "crates/daemon/src/daed_product/api_routes.rs").write_text(
            "use config_apply::ProductRuntimeState;\n", encoding="utf-8"
        )
        errors = MODULE.validate(root, policy)
        self.assertTrue(any("not allowed for role" in error for error in errors))

    def test_accepts_absolute_and_extern_imports_in_role_allowlist(self) -> None:
        root, policy = self.fixture()
        (root / "crates/daemon/src/daed_product/api_routes.rs").write_text(
            "pub use control_api::State;\n", encoding="utf-8"
        )
        (root / "crates/daemon/src/daed_product/api_routes").mkdir()
        (root / "crates/daemon/src/daed_product/api_routes/router.rs").write_text(
            "extern crate control_api;\n", encoding="utf-8"
        )
        self.assertEqual(MODULE.validate(root, policy), [])


if __name__ == "__main__":
    unittest.main()
