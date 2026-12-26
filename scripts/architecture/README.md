# Architecture dependency gate

The [crate groups](../../crates/README.md) organize the source tree. Cargo
package names identify policy entries. A shared folder does not grant an
import. Resolve workspace paths with `workspace_paths.package_dirs` from
Cargo metadata. Update the resident package set in `workspace_paths.py`
when adding or moving a resident member. The generation and production
panic checks verify this set against the actual workspace. Product checks
use the explicit product package list in the same file.

The source report maps historical flat and grouped paths to the current
package when calculating line deltas across the directory move.

`dependency_policy.json` is the allowlist for direct workspace-to-workspace
dependencies. Every workspace package has a layer identity and separate
`normal`, `build`, and `dev` dependency sets. The policy is default-deny:
adding a direct workspace edge requires an intentional policy change.

The checker validates:

- workspace membership and package/layer coverage;
- exact Cargo metadata edges for all three dependency kinds;
- cycles in normal/build dependency edges;
- layer direction and generic same-layer resident-domain boundaries;
- workspace crate imports in production, dev, and build sources;
- bare, visibility-qualified, grouped, and `extern crate` workspace imports;
- product domain crates cannot directly depend on another product domain crate;
- external `#[path]` source embedding, except for explicit test-only compatibility paths.
- daemon access to resident implementations is restricted to the resident façade.

The product adapter policy also assigns every remaining daemon product path to
an explicit role and restricts product crate imports by role.
These paths are host adapters only: product behavior belongs to the product
crates, while resident startup, allocator integration, HTTP socket handling,
and process-level observation remain in the daemon.

Run it locally with:

```text
python3 scripts/architecture/check_dependencies.py
```

When a physical boundary changes, update the policy and the relevant boundary
tests in the same change. The checker and its synthetic regression tests run
from `scripts/release_gate.sh`.

The `control-api` adapter exposes selected symbols in `domain_api.rs` rather
than entire product crates. The product boundary checker rejects whole-domain
re-exports; adding a public domain symbol does not automatically expose it to
the daemon. `OwnerGeneration` belongs to `core-types`; runtime-control
retains a compatibility re-export of that same type.

## Rust module layout and size

The release gate runs `check_source_boundaries.py`. Missing source directories
listed in `source_boundary_policy.json`, legacy `mod.rs` files and conflicting
module paths fail the check. Size messages are advisory. Adding code or
tests does not require updating a line budget.

| File | Physical lines | Review guidance |
|---|---:|---|
| Non-test | 801–1,200 | Check whether the module has distinct responsibilities. |
| Non-test | 1,201 or more | Split cohesive pieces or explain the decision to keep them together during review. |
| Test | 1,001 or more | Consider grouping scenarios into separate test modules. |

The report scans all Rust files under `crates/`, including examples, build
scripts and integration tests. It counts comments and blank lines. Paths
under `tests/` or a directory ending in `_tests`, and files named `tests.rs`,
`*_test.rs` or `*_tests.rs` count as tests. Inline tests count with their file.
These counts describe the source tree, independent of release features.
Subtree totals overlap their package rows.

Each positive non-test delta gets a warning. Test deltas are informational.
The default compares the working tree with `HEAD^`, including staged changes
and new, unignored files. Use `--base HEAD` for local edits or specify a
revision to review a series of commits. When Git history is unavailable,
the layout checks, current totals and per-file guidance still run.

```sh
python3 scripts/architecture/check_source_boundaries.py --base HEAD
```

Use file modules throughout `crates/`. For example, declare `mod pool;` in
`src/lib.rs`, put the module in `src/pool.rs`, and keep its children in
`src/pool/`. Keep implementation modules private. Re-export public items from their
original module with `pub use` and limit internal access to `pub(super)` or
`pub(crate)` as needed.

## Test layout

Each crate keeps test code beside `src/`. Put private unit tests in
`tests/unit/` and shared fixtures required by the `test-support` feature in
`tests/support/`. Use the owner's name once. Put unit tests for
`src/pool.rs` in `tests/unit/pool.rs`, with larger suites grouped by behavior
in files such as `tests/unit/pool/recovery.rs`. A crate-wide suite uses a
descriptive name such as `tests/unit/cli.rs`. Keep private access through
`super` by declaring the module in `src/pool.rs` as follows.

```rust
#[cfg(test)]
#[path = "../tests/unit/pool.rs"]
mod tests;
```

The dependency checker rejects test files and direct test cases under `src/`.
Paths from `src/` into `tests/unit/` require a test condition. Shared fixtures
can also use `#[cfg(any(test, feature = "test-support"))]` or a dedicated
`#[cfg(feature = "test-support")]` gate. Keep test-only methods in the unit
module or a gated helper module. Use the narrowest visibility needed by the
owner. The release feature check verifies the default product graph.

Cargo discovers integration targets at `tests/name.rs` and `tests/name/main.rs`.
They exercise public APIs and need no test guard at the entry point. Group
related scenarios under one target with ordinary child modules. Cargo builds
the library as a dependency of these targets without its unit-test cfg.
Reserve `unit/` and `support/` for child modules and avoid placing `main.rs`
at either directory root. Add each public target to `scripts/release_gate.sh`
with `--test <name>`. Run both kinds locally with `cargo test -p <crate> --tests`.

## Release features

`check_release_features.py` checks the default `daemon` normal/build graph
independently of workspace tests and benchmarks. It compares complete feature
tokens and package identities, rejects support features and forbidden providers,
and fails if Cargo or parsing fails. `check_production_deps.sh --all-features`
retains workspace analysis while still checking an independent default product
graph; it does not build mutually exclusive production features together.

Use `--target`, `--features`, and `--no-default-features` to check a supported
product variant. Cargo tree can union features of repeated host/target package
identities; the checker conservatively rejects forbidden features in that
union, so separate product compilation remains necessary. The release gate
therefore runs a default daemon check before its workspace checks.

Test support belongs in dev dependencies or explicitly enabled test features.
Product-control/runtime benchmark fixtures require `benchmark-support`, which
the existing daemon benchmark feature forwards and `bench` enables. The
legacy Boring selector names remain compatible without enabling QUIC fixtures.

## Runtime and dependency checks

All workspace members inherit the workspace Rust version. Keep `core-types`
free of normal dependencies, including conditional and external ones. Keep
database calls in product storage. The adapter check flags direct rusqlite
imports, SQL-specific methods and SQL literals passed to database calls.
It cannot resolve every alias or dynamically constructed query.

Keep the single-datagram UDP path direct. Build iovec and mmsghdr arrays
inside synchronous calls and carry only buffer offsets across awaits.
Use local reuse for small buffers. Measure contention and idle retention
before introducing a shared pool. The production-performance library tests
check DNS and UDP future sizes, waiting allocations, and warmed batch encoding.
