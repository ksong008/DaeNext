#!/usr/bin/env bash
set -euo pipefail

release_gate_profile="${DAENEXT_RELEASE_GATE_PROFILE:-production-performance}"
export CARGO_INCREMENTAL="${CARGO_INCREMENTAL:-0}"

cargo_profile_args=(--locked --profile "$release_gate_profile")

run_step() {
  local name="$1"
  shift
  if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
    echo "::group::${name}"
  else
    printf '==> %s\n' "${name}"
  fi
  "$@"
  if [[ "${GITHUB_ACTIONS:-}" == "true" ]]; then
    echo "::endgroup::"
  fi
}

run_step "format" cargo fmt --all -- --check
run_step "repository text policy" scripts/check_no_emoji.sh
run_step "architecture dependency policy" python3 scripts/architecture/check_dependencies.py
run_step "architecture dependency checker tests" python3 scripts/architecture/test_check_dependencies.py
run_step "generation fence ownership" python3 scripts/architecture/check_generation_fence.py
run_step "generation fence ownership tests" python3 scripts/architecture/test_check_generation_fence.py
run_step "recovery boundary" python3 scripts/architecture/check_recovery_boundaries.py
run_step "recovery boundary checker tests" python3 scripts/architecture/test_check_recovery_boundaries.py
run_step "Rust module layout and source size report" python3 scripts/architecture/check_source_boundaries.py
run_step "Rust module layout and size report tests" python3 scripts/architecture/test_check_source_boundaries.py
run_step "product physical boundaries" python3 scripts/architecture/check_product_boundaries.py
run_step "product boundary checker tests" python3 scripts/architecture/test_check_product_boundaries.py
run_step "product adapter boundary" python3 scripts/architecture/check_product_adapters.py
run_step "product adapter boundary checker tests" python3 scripts/architecture/test_check_product_adapters.py
run_step "production dependency surface" scripts/check_production_deps.sh --all-features
run_step "production feature checker tests" python3 scripts/architecture/test_check_release_features.py
run_step "optional daed PGO build tests" python3 scripts/test_build_daed_pgo.py
run_step "independent default product check" cargo check -p daemon --bin daed "${cargo_profile_args[@]}"
run_step "native BPF object contracts" scripts/check_native_bpf_objects.sh
run_step "workspace check" cargo check --workspace --all-targets "${cargo_profile_args[@]}"
# Give loopback tests their own network stack. Cargo and build scripts
# continue to run as the original user, with normal dependency access.
library_runner=()
if [[ "${DAENEXT_ISOLATE_NETWORK_TESTS:-0}" == 1 ]]; then
  library_runner=(env "CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER=$PWD/scripts/run_isolated_library_test.sh")
fi
run_step "workspace library tests" "${library_runner[@]}" cargo test --workspace --lib "${cargo_profile_args[@]}" -- --test-threads=1
run_step "isolated QUIC library tests" cargo test -p quic --lib "${cargo_profile_args[@]}" -- --test-threads=1
# The patched Quinn crate has its own lockfile and is outside the workspace.
run_step "Quinn packet feedback and recovery" cargo test --locked \
  --manifest-path vendor/quinn-proto/Cargo.toml --lib \
  --no-default-features --features rustls-aws-lc-rs,log,bloom -- --test-threads=1
# Cargo's --lib selection omits the public contracts in each crate's tests/ directory.
run_step "daemon identity integration test" cargo test -p identity --test daemon_identity "${cargo_profile_args[@]}"
run_step "QUIC protocol integration tests" cargo test -p quic --test quic_protocols "${cargo_profile_args[@]}"
run_step "DNS response integration tests" cargo test -p resolver --test dns_responses "${cargo_profile_args[@]}"
run_step "dataplane facade integration tests" cargo test -p dataplane --test dataplane_facade "${cargo_profile_args[@]}"
# test-support exposes fixtures; dns-runtime-tests selects the actual suites.
# Keep both graphs separate from the production feature check above.
dns_test_args=(-p dataplane -p resolver --lib --features dataplane/dns-runtime-tests,resolver/dns-runtime-tests)
run_step "DNS runtime test inventory" python3 scripts/check_dns_test_inventory.py --profile "$release_gate_profile"
run_step "DNS runtime tests" "${library_runner[@]}" cargo test "${dns_test_args[@]}" "${cargo_profile_args[@]}" -- --test-threads=1
run_step "resident dataplane architecture tests" cargo test -p dataplane --test architecture_boundaries "${cargo_profile_args[@]}"
run_step "resident transport architecture tests" cargo test -p transport --test architecture_boundaries "${cargo_profile_args[@]}"
run_step "service contract tests" cargo test -p daemon --test service_contract "${cargo_profile_args[@]}"
run_step "workspace clippy" cargo clippy --workspace --all-targets "${cargo_profile_args[@]}" -- -D warnings
run_step "DNS runtime clippy" cargo clippy "${dns_test_args[@]}" "${cargo_profile_args[@]}" --tests -- -D warnings
run_step "resident production panic surface" scripts/check_resident_production_panics.sh

if [[ "${DAENEXT_RELEASE_GATE_AUDIT:-0}" == "1" ]]; then
  if ! command -v cargo-audit >/dev/null 2>&1; then
    echo "cargo-audit is required when DAENEXT_RELEASE_GATE_AUDIT=1" >&2
    exit 1
  fi
  run_step "cargo audit" cargo audit
fi
