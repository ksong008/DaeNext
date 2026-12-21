#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
# Exercise the reconstructed crate on the wire before testing the vendored copy.
bash experiments/craftls-port/run.sh -- --test-threads=1
cargo test --locked --manifest-path vendor/rustls/Cargo.toml --lib \
  --features aws_lc_rs,std,craftls-tls12-compat
cargo test --locked --manifest-path vendor/craftls-aws-lc-record/Cargo.toml --lib
