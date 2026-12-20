# Architecture dependency gate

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

The product-control adapter exposes selected symbols in `domain_api.rs` rather
than entire product crates. The product boundary checker rejects whole-domain
re-exports; adding a public domain symbol does not automatically expose it to
the daemon. `OwnerGeneration` belongs to `dae-core-types`; runtime-control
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

Keep tests of private state in a child module declared with `#[cfg(test)]`
and `mod tests;`. Rust resolves `src/foo/tests.rs` for `src/foo.rs` without a
`#[path]` attribute. Use `#[path]` when the module layout requires a different
location. Child modules can access private items through `super`.

Place public API scenarios in the crate's `tests/` directory. Cargo builds each
target as a separate crate, so the library's `cfg(test)` helpers are unavailable.
Group related scenarios under `tests/<target>/main.rs` to share a test binary.
Add the target to `scripts/release_gate.sh` with `--test <target>` so it runs
alongside the library suites. The dependency checker treats these files as dev
sources.

## Release features

`check_release_features.py` checks the default `dae-daemon` normal/build graph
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
the existing daemon benchmark feature forwards and `dae-bench` enables. The
legacy Boring selector names remain compatible without enabling QUIC fixtures.
