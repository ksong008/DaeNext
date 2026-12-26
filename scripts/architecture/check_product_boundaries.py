#!/usr/bin/env python3
"""Enforce physical ownership of extracted product domains."""

from __future__ import annotations

import pathlib
import re
import sys

from workspace_paths import PRODUCT_PACKAGES, package_dirs
from check_product_adapters import PRODUCT_MODULES, product_crate_imports


ROOT = pathlib.Path(__file__).parents[2]
REQUIRED_CRATES = PRODUCT_PACKAGES
REQUIRED_OWNERSHIP_FILES = (
    "control-api/src/local_control_client.rs",
    "control-api/src/routes.rs",
    "control-api/src/durable_recovery.rs",
    "control-api/src/auth_crypto.rs",
    "control-api/src/bundle/export.rs",
    "control-api/src/bundle/import.rs",
    "web-server/src/job_queue.rs",
    "web-server/src/listener_readiness.rs",
    "config-apply/src/active_resources.rs",
    "config-apply/src/domain.rs",
    "config-apply/src/global_config.rs",
    "config-apply/src/benchmark.rs",
    "web-server/src/route_audit.rs",
    "service-base/src/package.rs",
    "dae-product-identity/src/auth.rs",
    "storage/src/json_storage.rs",
    "storage/src/state.rs",
    "subscription/src/group_store.rs",
    "subscription/src/latency_storage.rs",
    "subscription/src/group_summary.rs",
    "subscription/src/group_summary_batch.rs",
    "subscription/src/node_view.rs",
    "subscription/src/scheduler.rs",
    "subscription/src/subscription_view.rs",
    "control-api/src/groups.rs",
    "control-api/src/groups.rs",
    "control-api/src/group_filter_preview.rs",
    "control-api/src/file_import.rs",
    "config-apply/src/materialization.rs",
    "subscription/src/refresh_node_sync.rs",
    "subscription/src/refresh_transaction.rs",
    "control-api/src/section_parsers.rs",
    "control-api/src/sections.rs",
    "control-api/src/selection.rs",
)
FORBIDDEN_DAEMON_PATHS = (
    "control_runtime",
    "auth_runtime",
    "durable_commit",
    "durable_recovery.rs",
    "http_connections.rs",
    "http_request.rs",
    "http_request",
    "http_server/job_queue.rs",
    "http_server/listener_readiness.rs",
    "product_shutdown.rs",
    "state_connection.rs",
    "state_integrity.rs",
    "state_migration.rs",
    "state_schema.rs",
    "runtime_transition.rs",
    "benchmark.rs",
    "resources.rs",
    "resources/global_merge.rs",
    "resources/global_parse_helpers.rs",
    "resources/global_render.rs",
    "resources/global_config.rs",
    "runtime_apply/coordinator.rs",
    "runtime_materialization/materialize.rs",
    "runtime_materialization/queries.rs",
    "runtime_materialization/render.rs",
    "nodes_subscriptions_groups/subscription_refresh/node_sync.rs",
    "nodes_subscriptions_groups/subscription_refresh/transaction.rs",
    "runtime_materialization/metadata.rs",
    "runtime_materialization/active_resources.rs",
    "dae_file_import.rs",
    "dae_file_import",
    "geodata/file.rs",
    "geodata/source.rs",
    "geodata/status_cache.rs",
    "geodata/time.rs",
    "geodata/transaction/journal.rs",
    "geodata/transaction/recovery.rs",
    "geodata/types.rs",
    "nodes_subscriptions_groups/node_identity.rs",
    "nodes_subscriptions_groups/group_summary.rs",
    "nodes_subscriptions_groups/group_summary_batch.rs",
    "nodes_subscriptions_groups/groups.rs",
    "nodes_subscriptions_groups/subscription_delete.rs",
    "nodes_subscriptions_groups/subscription_filter_preview.rs",
    "nodes_subscriptions_groups/groups.rs",
    "nodes_subscriptions_groups/scheduler/invalid_cron.rs",
    "nodes_subscriptions_groups/subscription_import_result.rs",
    "nodes_subscriptions_groups/subscription_refresh/content.rs",
    "nodes_subscriptions_groups/subscription_refresh/fetch_error.rs",
    "nodes_subscriptions_groups/subscription_refresh/outcome.rs",
    "nodes_subscriptions_groups/subscription_refresh/persistence.rs",
    "nodes_subscriptions_groups/subscription_refresh/helper/process.rs",
    "nodes_subscriptions_groups/subscription_refresh/helper/protocol.rs",
    "runtime_overview/cgroup_memory",
    "runtime_overview/interfaces.rs",
    "latency/job_state.rs",
    "latency/nodes.rs",
    "latency/persistence.rs",
    "latency/storage.rs",
)
FORBIDDEN_DAEMON_DEFINITIONS = (
    "classify_product_api_route",
    "compile_subscription_name_filter",
    "count_nodes_for_subscription",
    "due_scheduled_subscriptions",
    "get_group_value_with_conn",
    "list_group_summaries_batched",
    "list_nodes_by_scope_with_connection",
    "list_subscriptions_value",
    "load_active_runtime_resources",
    "run_local_control_reload_command",
    "run_local_control_wait_ready_command",
    "subscription_node_row_value",
)
DAEMON_CRATE_REFERENCE = re.compile(
    r"\b(?:dae_daemon\s*::|(?:pub\s+)?use\s+dae_daemon\b|extern\s+crate\s+dae_daemon\b)"
)
# Anchor at crate roots. Nested names such as crate::lifecycle are local modules.
DAEMON_RESIDENT_INTERNAL_REFERENCE = re.compile(
    r"(?<![\w:-])(?:::)?(?:lifecycle|resolver|adapters|tcp|udp|transport)\s*::|"
    r"\b(?:use|extern\s+crate)\s+(?:::)?(?:lifecycle|resolver|adapters|tcp|udp|transport|dataplane)\s*(?:;|as\b)|"
    r"(?<![\w:-])(?:::)?dataplane\s*::(?!\s*facade\s*::)"
)
PRODUCT_NAME = "(?:" + "|".join(sorted(PRODUCT_MODULES)) + ")"
PRODUCT_EXTERN = re.compile(rf"\bextern\s+crate\s+{PRODUCT_NAME}\b")
PRODUCT_MODULE = re.compile(rf"\bpub\s+mod\s+{PRODUCT_NAME}\b")

# The coordinator may publish curated symbols, but cannot grant whole domains.
UNBOUNDED_DOMAIN_EXPORT = re.compile(
    rf"\bpub\s+use\s+(?:::)?{PRODUCT_NAME}\s*"
    r"(?:as\s+\w+\s*;|;|::\s*\*\s*;|::\s*\{[^;]*\*)"
)


def rust_sources(root: pathlib.Path) -> list[pathlib.Path]:
    return sorted(root.rglob("*.rs"))


def validate(root: pathlib.Path) -> list[str]:
    errors: list[str] = []
    packages = package_dirs(root)
    if "dae-daemon" not in packages:
        return ["daemon source directory is missing"]
    daemon_root = root / packages["dae-daemon"] / "src"
    product_roots: list[tuple[str, pathlib.Path]] = []
    for crate in REQUIRED_CRATES:
        if crate not in packages:
            errors.append(f"required product source directory is missing: {crate}")
            continue
        source = root / packages[crate] / "src"
        if not source.is_dir():
            errors.append(f"required product source directory is missing: {source.relative_to(root)}")
        else:
            product_roots.append((crate, source))

    for relative in REQUIRED_OWNERSHIP_FILES:
        crate, local = relative.split("/", 1)
        if crate not in packages:
            errors.append(f"required product package is missing: {crate}")
            continue
        path = root / packages[crate] / local
        if not path.is_file():
            errors.append(f"required product owner file is missing: {relative}")

    daemon_product = daemon_root / "daed_product"
    if not daemon_product.is_dir():
        errors.append(
            f"daemon product adapter directory is missing: {daemon_product.relative_to(root)}"
        )
    else:
        for relative in FORBIDDEN_DAEMON_PATHS:
            path = daemon_product / relative
            contains_source = path.is_file() or (path.is_dir() and any(path.rglob("*.rs")))
            if contains_source:
                errors.append(
                    f"extracted product implementation returned to daemon: {path.relative_to(root)}"
                )

    for crate, source_root in product_roots:
        for path in rust_sources(source_root):
            text = path.read_text(encoding="utf-8")
            if crate == "control-api" and UNBOUNDED_DOMAIN_EXPORT.search(text):
                errors.append(f"unbounded product domain export: {path.relative_to(root)}")
            if DAEMON_CRATE_REFERENCE.search(text):
                errors.append(
                    f"product crate references daemon implementation: {path.relative_to(root)}"
                )

    if daemon_root.is_dir():
        for path in rust_sources(daemon_root):
            text = path.read_text(encoding="utf-8")
            if DAEMON_RESIDENT_INTERNAL_REFERENCE.search(text):
                errors.append(
                    f"daemon bypasses resident facade: {path.relative_to(root)}"
                )
            for name in FORBIDDEN_DAEMON_DEFINITIONS:
                if re.search(rf"\bfn\s+{re.escape(name)}\b", text):
                    errors.append(
                        f"extracted product function returned to daemon: "
                        f"{path.relative_to(root)} ({name})"
                    )
            for imported in sorted(product_crate_imports(text)):
                if imported != "control_api":
                    errors.append(
                        f"daemon bypasses product coordinator with {imported}: "
                        f"{path.relative_to(root)}"
                    )
            if path.parent == daemon_product and path.name == "daed_product.rs":
                continue
            if PRODUCT_EXTERN.search(text):
                errors.append(
                    f"daemon bypasses product facade with extern crate: {path.relative_to(root)}"
                )
            for line_number, line in enumerate(text.splitlines(), start=1):
                if PRODUCT_MODULE.search(line):
                    errors.append(
                        f"daemon shadows a product crate module: {path.relative_to(root)}:{line_number}"
                    )
    return errors


def main() -> int:
    errors = validate(ROOT)
    if errors:
        print("product boundary gate: FAILED", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    print(
        "product boundary gate: PASS "
        f"({len(REQUIRED_CRATES)} product crates, extracted ownership paths checked)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
