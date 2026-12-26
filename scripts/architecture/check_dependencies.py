"""Enforce the workspace's declared architecture dependency policy."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import subprocess
import sys
from collections import defaultdict
from typing import Any

DEPENDENCY_KINDS = ("normal", "build", "dev")
FORBIDDEN_DEFAULT_FEATURES = frozenset(
    {"test-support", "benchmark-support", "dns-runtime-tests"}
)
WORKSPACE_CRATE_PATH = re.compile(r"(?<![\w:.])(?:::)?([A-Za-z_][A-Za-z0-9_]*)\s*::")
USE_STATEMENT = re.compile(
    r"(?m)^[ \t]*(?:(?:pub(?:\s*\([^)]*\))?)\s+)?use\s+(.*?);",
    re.DOTALL,
)
USE_PATH_HEAD = re.compile(r"(?:^|[,{])\s*(?:::)?([A-Za-z_][A-Za-z0-9_]*)\b")
EXTERN_CRATE_IMPORT = re.compile(
    r"(?m)^[ \t]*extern\s+crate\s+([A-Za-z_][A-Za-z0-9_]*)\b"
)
PATH_ATTRIBUTE = re.compile(r"#\[\s*path\s*=\s*\"([^\"]+)\"\s*\]")
CFG_ATTRIBUTE = re.compile(r"#\[\s*cfg\s*\(([^\n]*)\)\]")
BLOCK_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
LINE_COMMENT = re.compile(r"//[^\n]*")


def load_metadata(root: pathlib.Path) -> dict[str, Any]:
    result = subprocess.run(
        ["cargo", "metadata", "--locked", "--no-deps", "--format-version", "1"],
        cwd=root,
        check=True,
        capture_output=True,
        text=True,
    )
    return json.loads(result.stdout)


def load_policy(path: pathlib.Path) -> dict[str, Any]:
    with path.open(encoding="utf-8") as source:
        return json.load(source)


def workspace_packages(metadata: dict[str, Any]) -> dict[str, dict[str, Any]]:
    workspace_ids = set(metadata["workspace_members"])
    return {
        package["name"]: package
        for package in metadata["packages"]
        if package["id"] in workspace_ids
    }


def foundation_contracts(packages: dict[str, dict[str, Any]]) -> list[str]:
    # The workspace graph omits third-party edges. Include optional and
    # target-specific normal dependencies in this independent check.
    return [
        f"core-types must have no normal dependencies, found {dep['name']}"
        for dep in packages.get("core-types", {}).get("dependencies", [])
        if dep.get("kind") in (None, "normal")
    ]


def validate_rust_versions(packages: dict[str, dict[str, Any]], expected: str | None) -> list[str]:
    return [
        f"{name} should inherit the workspace rust-version (got {package.get('rust_version')})"
        for name, package in sorted(packages.items())
        if not expected or package.get("rust_version") != expected
    ]


def validate_default_features(packages: dict[str, dict[str, Any]]) -> list[str]:
    errors: list[str] = []
    for package_name, package in sorted(packages.items()):
        features = package.get("features", {})
        default_features = features.get("default", []) if isinstance(features, dict) else []
        for feature in sorted(set(default_features) & FORBIDDEN_DEFAULT_FEATURES):
            errors.append(
                f"{package_name}: test-only feature {feature!r} must not be enabled by default"
            )
    return errors


def dependency_kind(dependency: dict[str, Any]) -> str:
    kind = dependency.get("kind")
    return "normal" if kind is None else kind


def workspace_edges(
    packages: dict[str, dict[str, Any]]
) -> dict[str, dict[str, set[str]]]:
    edges = {
        package_name: {kind: set() for kind in DEPENDENCY_KINDS}
        for package_name in packages
    }
    for package_name, package in packages.items():
        for dependency in package["dependencies"]:
            target = dependency["name"]
            kind = dependency_kind(dependency)
            if target in packages and kind in DEPENDENCY_KINDS:
                edges[package_name][kind].add(target)
    return edges


def validate_policy_shape(
    policy: dict[str, Any], packages: dict[str, dict[str, Any]]
) -> list[str]:
    errors: list[str] = []
    if policy.get("version") != 1:
        errors.append("architecture policy must declare version 1")
    if policy.get("default_deny") is not True:
        errors.append("architecture policy must enable default_deny")

    layers = policy.get("layers")
    if not isinstance(layers, list) or not all(isinstance(layer, str) for layer in layers):
        errors.append("architecture policy layers must be a list of names")
        known_layers: set[str] = set()
    else:
        known_layers = set(layers)
        if len(known_layers) != len(layers):
            errors.append("architecture policy contains duplicate layer names")

    package_policy = policy.get("packages")
    if not isinstance(package_policy, dict):
        return errors + ["architecture policy packages must be an object"]

    missing = sorted(set(packages) - set(package_policy))
    unknown = sorted(set(package_policy) - set(packages))
    errors.extend(f"workspace package is missing from policy: {name}" for name in missing)
    errors.extend(f"policy names non-workspace package: {name}" for name in unknown)

    for package_name, entry in sorted(package_policy.items()):
        if package_name not in packages or not isinstance(entry, dict):
            continue
        layer = entry.get("layer")
        if layer not in known_layers:
            errors.append(f"{package_name}: unknown architecture layer {layer!r}")
        for kind in DEPENDENCY_KINDS:
            targets = entry.get(kind)
            if not isinstance(targets, list) or not all(
                isinstance(target, str) for target in targets
            ):
                errors.append(f"{package_name}: {kind} policy must be a list of names")
                continue
            if len(set(targets)) != len(targets):
                errors.append(f"{package_name}: duplicate {kind} policy dependency")
            for target in targets:
                if target not in packages:
                    errors.append(
                        f"{package_name}: policy names non-workspace dependency {target}"
                    )
    forbidden = policy.get("forbidden", {})
    if not isinstance(forbidden, dict):
        errors.append("architecture policy forbidden must be an object")
    else:
        for source, targets in sorted(forbidden.items()):
            if source not in packages:
                errors.append(f"forbidden policy names non-workspace package: {source}")
                continue
            if not isinstance(targets, list) or not all(
                isinstance(target, str) for target in targets
            ):
                errors.append(f"{source}: forbidden policy must be a list of names")
                continue
            if len(set(targets)) != len(targets):
                errors.append(f"{source}: duplicate forbidden dependency")
            for target in targets:
                if target not in packages:
                    errors.append(
                        f"{source}: forbidden policy names non-workspace dependency {target}"
                    )
    layer_dependencies = policy.get("layer_dependencies")
    if not isinstance(layer_dependencies, dict):
        errors.append("architecture policy layer_dependencies must be an object")
    else:
        for layer in sorted(known_layers):
            allowed = layer_dependencies.get(layer)
            if not isinstance(allowed, list) or not all(
                isinstance(target, str) and target in known_layers for target in allowed
            ):
                errors.append(
                    f"architecture policy layer {layer!r} has invalid dependency rule"
                )
    forbidden_same_layer = policy.get("forbidden_same_layer", [])
    if not isinstance(forbidden_same_layer, list) or not all(
        isinstance(layer, str) and layer in known_layers for layer in forbidden_same_layer
    ):
        errors.append(
            "architecture policy forbidden_same_layer must name known layers"
        )
    return errors


def format_edge(
    source: str,
    target: str,
    kind: str,
    package_policy: dict[str, Any],
) -> str:
    source_layer = package_policy.get(source, {}).get("layer", "<unknown>")
    target_layer = package_policy.get(target, {}).get("layer", "<unknown>")
    return f"{source}[{source_layer}] --{kind}--> {target}[{target_layer}]"


def validate_declared_edges(
    edges: dict[str, dict[str, set[str]]], policy: dict[str, Any]
) -> list[str]:
    errors: list[str] = []
    package_policy = policy.get("packages", {})
    for source in sorted(edges):
        entry = package_policy.get(source, {})
        for kind in DEPENDENCY_KINDS:
            actual = edges[source][kind]
            allowed = set(entry.get(kind, []))
            for target in sorted(actual - allowed):
                errors.append(
                    "undeclared architecture dependency: "
                    + format_edge(source, target, kind, package_policy)
                )
            for target in sorted(allowed - actual):
                errors.append(
                    "policy dependency is not declared by Cargo: "
                    + format_edge(source, target, kind, package_policy)
                )
    return errors


def validate_forbidden_edges(
    edges: dict[str, dict[str, set[str]]], policy: dict[str, Any]
) -> list[str]:
    errors: list[str] = []
    forbidden = policy.get("forbidden", {})
    for source, targets in sorted(forbidden.items()):
        actual = set().union(*(edges[source][kind] for kind in DEPENDENCY_KINDS))
        for target in sorted(actual & set(targets)):
            errors.append(
                "forbidden architecture dependency: "
                + format_edge(source, target, "any", policy.get("packages", {}))
            )
    return errors


def validate_layer_edges(
    edges: dict[str, dict[str, set[str]]], policy: dict[str, Any]
) -> list[str]:
    errors: list[str] = []
    package_policy = policy.get("packages", {})
    layer_dependencies = policy.get("layer_dependencies", {})
    if not isinstance(layer_dependencies, dict):
        return ["architecture policy layer_dependencies must be an object"]
    if not layer_dependencies:
        return []
    for source in sorted(edges):
        source_layer = package_policy.get(source, {}).get("layer")
        allowed_layers = layer_dependencies.get(source_layer)
        if not isinstance(allowed_layers, list) or not all(
            isinstance(layer, str) for layer in allowed_layers
        ):
            errors.append(
                f"{source}: layer {source_layer!r} has no valid dependency rule"
            )
            continue
        for kind in DEPENDENCY_KINDS:
            for target in sorted(edges[source][kind]):
                target_layer = package_policy.get(target, {}).get("layer")
                if target_layer not in allowed_layers:
                    errors.append(
                        "architecture dependency violates layer direction: "
                        + format_edge(source, target, kind, package_policy)
                    )
    forbidden_same_layer = policy.get("forbidden_same_layer", [])
    if not isinstance(forbidden_same_layer, list) or not all(
        isinstance(layer, str) for layer in forbidden_same_layer
    ):
        return errors + ["architecture policy forbidden_same_layer must be a list of layers"]
    for source in sorted(edges):
        source_layer = package_policy.get(source, {}).get("layer")
        if source_layer not in forbidden_same_layer:
            continue
        for kind in DEPENDENCY_KINDS:
            for target in sorted(edges[source][kind]):
                target_layer = package_policy.get(target, {}).get("layer")
                if target_layer == source_layer:
                    errors.append(
                        "architecture dependency crosses a forbidden same-layer boundary: "
                        + format_edge(source, target, kind, package_policy)
                    )
    return errors


def dependency_cycles(edges: dict[str, dict[str, set[str]]]) -> list[str]:
    graph = {
        source: set(edges[source]["normal"]) | set(edges[source]["build"])
        for source in edges
    }
    state: dict[str, int] = defaultdict(int)
    stack: list[str] = []
    cycles: list[str] = []

    def visit(node: str) -> None:
        state[node] = 1
        stack.append(node)
        for target in sorted(graph[node]):
            if state[target] == 0:
                visit(target)
            elif state[target] == 1:
                start = stack.index(target)
                cycle = stack[start:] + [target]
                rendered = " -> ".join(cycle)
                if rendered not in cycles:
                    cycles.append(rendered)
        stack.pop()
        state[node] = 2

    for node in sorted(graph):
        if state[node] == 0:
            visit(node)
    return cycles


def source_files(package: dict[str, Any]) -> list[tuple[pathlib.Path, str]]:
    manifest = pathlib.Path(package["manifest_path"])
    root = manifest.parent
    files: list[tuple[pathlib.Path, str]] = []
    for directory in ("src", "tests", "examples", "benches"):
        for path in sorted((root / directory).rglob("*.rs")):
            relative = path.relative_to(root)
            # Shared support is also compiled into libraries with test-support enabled.
            library = directory == "src" or relative.parts[:2] == ("tests", "support")
            benchmark = path.name == "benchmarks.rs" or path.name.endswith("_benchmarks.rs")
            files.append((path, "normal" if library and not benchmark else "dev"))
    build_script = root / "build.rs"
    if build_script.is_file():
        files.append((build_script, "build"))
    return files


def remove_comments(source: str) -> str:
    return LINE_COMMENT.sub("", BLOCK_COMMENT.sub("", source))


def path_attribute_is_test_only(attributes: list[str]) -> bool:
    if not attributes:
        return False
    cfg = " ".join(attributes)
    return bool(re.search(r"\btest\b", cfg)) and not bool(
        re.search(r"\bnot\s*\(\s*test\s*\)", cfg)
    ) and not bool(re.search(r"\bany\s*\([^\n]*\btest\b", cfg))


def permits_test_module(attributes: list[str], support: bool) -> bool:
    # Accept a required test condition, optionally combined with other conditions.
    conditions = {"test"}
    if support:
        conditions.update({'feature="test-support"', 'any(test,feature="test-support")'})
    for attribute in attributes:
        cfg = "".join(attribute.split())
        if cfg in conditions or any(cfg.startswith(f"all({c},") for c in conditions):
            return True
    return False


def validate_source_path_attributes(
    package: dict[str, Any], path: pathlib.Path, source: str
) -> list[str]:
    package_root = pathlib.Path(package["manifest_path"]).parent.resolve()
    errors: list[str] = []
    relative = path.relative_to(package_root)
    in_src = relative.parts[0] == "src"
    if in_src and (
        path.name in {"tests.rs", "test.rs"}
        or path.name.endswith(("_test.rs", "_tests.rs"))
        or any(part == "tests" or part.endswith("_tests") for part in relative.parts)
    ):
        errors.append(f"{relative}: place test modules under the crate's tests/unit/ directory")
    if relative.parts[:2] == ("tests", "unit") and (
        path.stem in {"test", "tests"} or {"test", "tests"}.intersection(relative.parts[2:-1])
    ):
        errors.append(f"{relative}: name unit files and directories after the module or behavior")
    if relative.as_posix() in {"tests/unit/main.rs", "tests/support/main.rs"}:
        errors.append(f"{relative}: reserved helper directory would become a Cargo test target")
    # Rust accepts cfg and path in either order. Read the whole attribute group.
    conditions: list[str] = []
    paths: list[tuple[int, str]] = []
    multiline_cfg = ""
    for line_number, line in enumerate(source.splitlines() + [";"], start=1):
        stripped = line.strip()
        if not stripped:
            continue
        if in_src and re.match(r"#\[\s*(?:tokio::)?test\s*(?:\(|\])", stripped):
            errors.append(f"{relative}:{line_number}: move test cases to tests/unit/ or tests/")
        if multiline_cfg or stripped.startswith("#[cfg("):
            stripped = multiline_cfg + stripped
            multiline_cfg = ""
            if "]" not in stripped:
                multiline_cfg = stripped
                continue
        if stripped.startswith("#["):
            if cfg := CFG_ATTRIBUTE.fullmatch(stripped):
                conditions.append(cfg.group(1))
            if module := PATH_ATTRIBUTE.fullmatch(stripped):
                paths.append((line_number, module.group(1)))
            continue
        for number, name in paths:
            target = (path.parent / name).resolve()
            if in_src and target.is_relative_to(package_root / "tests"):
                support = target.is_relative_to(package_root / "tests/support")
                if not permits_test_module(conditions, support):
                    errors.append(
                        f"{package['name']} {relative}:{number}: {name} requires a test cfg"
                        + (" or the test-support feature" if support else "")
                    )
            if not target.is_relative_to(package_root) and not path_attribute_is_test_only(conditions):
                errors.append(
                    "production source embeds an external crate with #[path]: "
                    f"{package['name']} {relative}:{number} "
                    f"uses {name!r}; external paths require a test-only cfg"
                )
        conditions.clear()
        paths.clear()
    return errors


def use_roots(tree: str) -> set[str]:
    """Read only crate roots, including grouped imports like use {a, b::{c, d}}."""
    tree = tree.strip()
    if not tree.startswith("{"):
        head = USE_PATH_HEAD.match(tree)
        return {head[1]} if head else set()
    roots = set()
    start = 1
    depth = 0
    for index, token in enumerate(tree[1:-1], 1):
        if token == "{":
            depth += 1
        elif token == "}":
            depth -= 1
        elif token == "," and depth == 0:
            roots.update(use_roots(tree[start:index]))
            start = index + 1
    return roots | use_roots(tree[start:-1])


def source_imports(source: str) -> dict[int, set[str]]:
    """Find import and path roots in comment-free Rust source, keyed by line."""
    imports_by_line: dict[int, set[str]] = defaultdict(set)
    # Skip string values such as CLI contract examples. Preserve newlines
    # for accurate diagnostics and keep #[path] checks on original text.
    code = re.sub(r'"(?:[^"\\\n]|\\.)*"', '""', source)
    for match in USE_STATEMENT.finditer(code):
        imports_by_line[code.count("\n", 0, match.start()) + 1].update(
            use_roots(match.group(1))
        )
    # In use foo::{stream::Item}, stream is a child of foo, not a crate.
    paths = USE_STATEMENT.sub(lambda m: "\n" * m[0].count("\n"), code)
    for line_number, line in enumerate(paths.splitlines(), start=1):
        imports_by_line[line_number].update(WORKSPACE_CRATE_PATH.findall(line))
    for match in EXTERN_CRATE_IMPORT.finditer(source):
        imports_by_line[source.count("\n", 0, match.start()) + 1].add(
            match.group(1)
        )
    return imports_by_line


def validate_source_imports(
    packages: dict[str, dict[str, Any]],
    policy: dict[str, Any],
) -> list[str]:
    module_to_package = {
        package_name.replace("-", "_"): package_name for package_name in packages
    }
    errors: list[str] = []
    package_policy = policy.get("packages", {})
    forbidden = policy.get("forbidden", {})
    for package_name, package in sorted(packages.items()):
        entry = package_policy.get(package_name, {})
        source_root = pathlib.Path(package["manifest_path"]).parent / "src"
        if not source_root.is_dir():
            errors.append(
                f"{package_name}: source directory is missing during source import scan"
            )
        for path, source_kind in source_files(package):
            source = remove_comments(path.read_text(encoding="utf-8"))
            errors.extend(validate_source_path_attributes(package, path, source))
            imports_by_line = source_imports(source)
            for line_number, module_names in sorted(imports_by_line.items()):
                for module_name in module_names:
                    target = module_to_package.get(module_name)
                    if target is None or target == package_name:
                        continue
                    if target in forbidden.get(package_name, []):
                        errors.append(
                            "source import crosses forbidden architecture edge: "
                            f"{package_name}[{entry.get('layer', '<unknown>')}] "
                            f"{path.relative_to(pathlib.Path(package['manifest_path']).parent)}:{line_number} "
                            f"imports {target}[{package_policy.get(target, {}).get('layer', '<unknown>')}]"
                        )
                    allowed = {
                        target
                        for kind in DEPENDENCY_KINDS
                        for target in entry.get(kind, [])
                    }
                    if target not in allowed:
                        errors.append(
                            "source import crosses undeclared architecture edge: "
                            f"{package_name}[{entry.get('layer', '<unknown>')}] "
                            f"{path.relative_to(pathlib.Path(package['manifest_path']).parent)}:{line_number} "
                            f"imports {target}[{package_policy.get(target, {}).get('layer', '<unknown>')}] "
                            f"but it is not an allowed {source_kind} dependency"
                        )
    return errors


def validate(
    metadata: dict[str, Any], policy: dict[str, Any], scan_sources: bool = True
) -> list[str]:
    packages = workspace_packages(metadata)
    errors = validate_policy_shape(policy, packages)
    errors.extend(foundation_contracts(packages))
    errors.extend(validate_default_features(packages))
    edges = workspace_edges(packages)
    errors.extend(validate_declared_edges(edges, policy))
    errors.extend(validate_forbidden_edges(edges, policy))
    errors.extend(validate_layer_edges(edges, policy))
    for cycle in dependency_cycles(edges):
        errors.append(f"workspace architecture dependency cycle: {cycle}")
    if scan_sources:
        errors.extend(validate_source_imports(packages, policy))
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).parents[2])
    parser.add_argument(
        "--policy",
        type=pathlib.Path,
        default=pathlib.Path(__file__).with_name("dependency_policy.json"),
    )
    parser.add_argument("--no-source-scan", action="store_true")
    args = parser.parse_args()
    root = args.root.resolve()
    policy = load_policy(args.policy.resolve())
    metadata = load_metadata(root)
    errors = validate(metadata, policy, scan_sources=not args.no_source_scan)
    packages = workspace_packages(metadata)
    # daemon inherits workspace.package.rust-version. Avoid a second version pin.
    errors.extend(validate_rust_versions(packages, packages.get("daemon", {}).get("rust_version")))
    if errors:
        print("architecture dependency gate: FAILED", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    print(
        "architecture dependency gate: PASS "
        f"({len(packages)} workspace packages, declared edges and source imports checked)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
