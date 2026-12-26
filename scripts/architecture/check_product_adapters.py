"""Keep the daemon product surface limited to explicit host adapters."""

from __future__ import annotations

import argparse
import json
import pathlib
import re
import sys
from typing import Any

from check_dependencies import remove_comments, source_imports
from workspace_paths import PRODUCT_PACKAGES, package_dirs


def is_test_path(path: pathlib.Path) -> bool:
    return (
        "tests" in path.parts
        or path.name == "tests.rs"
        or path.name.endswith("_test.rs")
        or path.name.endswith("_tests.rs")
        or any(part.endswith("_tests") for part in path.parts)
    )


PRODUCT_MODULES = frozenset(name.replace("-", "_") for name in PRODUCT_PACKAGES)


def product_crate_imports(source: str) -> set[str]:
    imports = source_imports(remove_comments(source))
    return {name for roots in imports.values() for name in roots if name in PRODUCT_MODULES}


# Skip comments and literal contents. Generic execute() methods are common
# in the HTTP and authentication adapters, so require a SQL argument there.
_RUST_TOKENS = re.compile(
    r'//[^\n]*|/\*.*?\*/|(?P<raw>r(?P<hash>\#*)".*?"(?P=hash))|"(?:\\.|[^"\\])*"',
    re.DOTALL,
)
_SQL_START = re.compile(r"\s*(SELECT|INSERT|UPDATE|DELETE|REPLACE|PRAGMA|WITH|CREATE|ALTER|DROP|BEGIN|COMMIT|ROLLBACK)\b", re.I)
_SQL_CALL = re.compile(
    r"\brusqlite\s*::|\buse\s+rusqlite\b|"
    r"\.\s*(?:query_row|execute_batch|prepare_cached|query_row_and_then)\s*\(|"
    r"\.\s*(?:execute|prepare|query)\s*\(\s*&?\s*(?:format!\s*\(\s*)?@SQL@"
)


def direct_sql(source: str) -> bool:
    def token(match: re.Match[str]) -> str:
        text = match.group()
        if text.startswith("/"):
            return " "
        return "@SQL@" if _SQL_START.match(text.split('"', 1)[1]) else "@STR@"

    return bool(_SQL_CALL.search(_RUST_TOKENS.sub(token, source)))


def validate(root: pathlib.Path, policy: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    relative_root = pathlib.Path(policy.get("root", ""))
    daemon = package_dirs(root).get("daemon")
    if daemon is None or not relative_root.is_relative_to("src") or ".." in relative_root.parts:
        return ["invalid or missing daemon adapter root"]
    adapter_root = root / daemon / relative_root
    if not adapter_root.is_dir():
        return [f"daemon product adapter directory is missing: {relative_root}"]

    allowed = policy.get("allowed_top_level")
    if not isinstance(allowed, list) or not all(isinstance(item, str) for item in allowed):
        return ["product adapter policy allowed_top_level must be a string array"]
    allowed_set = set(allowed)
    roles = policy.get("adapter_roles")
    if not isinstance(roles, dict) or not roles:
        return ["product adapter policy adapter_roles must be a non-empty object"]
    role_paths: dict[str, str] = {}
    for role, paths in roles.items():
        if not isinstance(role, str) or not isinstance(paths, list) or not all(
            isinstance(path, str) for path in paths
        ):
            errors.append("product adapter policy adapter_roles must map names to string arrays")
            continue
        for path in paths:
            if path in role_paths:
                errors.append(
                    f"product adapter path {path!r} is assigned to multiple roles: "
                    f"{role_paths[path]} and {role}"
                )
            role_paths[path] = role
            if path not in allowed_set:
                errors.append(
                    f"product adapter role {role!r} names an unapproved path: {path}"
                )
    missing_roles = sorted(allowed_set - set(role_paths))
    errors.extend(
        f"product adapter path is missing an ownership role: {path}"
        for path in missing_roles
    )
    role_imports = policy.get("role_product_imports", {})
    if not isinstance(role_imports, dict):
        errors.append("product adapter policy role_product_imports must be an object")
        role_imports = {}
    for role, allowed_imports in role_imports.items():
        if not isinstance(role, str) or not isinstance(allowed_imports, list) or not all(
            isinstance(item, str) for item in allowed_imports
        ):
            errors.append(
                "product adapter policy role_product_imports must map names to string arrays"
            )
    for entry in sorted(adapter_root.iterdir()):
        if entry.is_dir() and not any(entry.rglob("*.rs")):
            continue
        if entry.name not in allowed_set:
            errors.append(
                f"unapproved daemon product adapter surface: "
                f"{entry.relative_to(root)}"
            )
        elif entry.name not in role_paths:
            errors.append(
                f"product adapter path has no ownership role: "
                f"{entry.relative_to(root)}"
            )

    for path in sorted(adapter_root.rglob("*.rs")):
        relative = path.relative_to(adapter_root)
        bucket = relative.parts[0]
        if bucket not in allowed_set:
            errors.append(
                f"source is outside the daemon product adapter allowlist: "
                f"{path.relative_to(root)}"
            )
            continue
        if not is_test_path(relative):
            role = role_paths.get(bucket)
            allowed_imports = set(role_imports.get(role, []))
            source = path.read_text(encoding="utf-8")
            if direct_sql(source):
                errors.append(f"direct SQL belongs in product storage: {path.relative_to(root)}")
            for imported in sorted(product_crate_imports(source)):
                if imported not in allowed_imports:
                    errors.append(
                        f"product adapter {path.relative_to(root)} imports {imported}, "
                        f"which is not allowed for role {role!r}"
                    )
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=pathlib.Path, default=pathlib.Path(__file__).parents[2])
    parser.add_argument(
        "--policy",
        type=pathlib.Path,
        default=pathlib.Path(__file__).with_name("product_adapter_policy.json"),
    )
    args = parser.parse_args()
    root = args.root.resolve()
    with args.policy.resolve().open(encoding="utf-8") as source:
        policy = json.load(source)
    errors = validate(root, policy)
    if errors:
        print("product adapter boundary gate: FAILED", file=sys.stderr)
        for error in errors:
            print(f"- {error}", file=sys.stderr)
        return 1
    print("product adapter boundary gate: PASS")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
