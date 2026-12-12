#!/usr/bin/env bash
set -euo pipefail

cd "$(dirname "${BASH_SOURCE[0]}")/.."
bash experiments/craftls-port/run.sh --check-patch
cargo test --locked --manifest-path vendor/rustls/Cargo.toml --lib \
  --features aws_lc_rs,std,craftls-tls12-compat
cargo test --locked --manifest-path vendor/craftls-aws-lc-record/Cargo.toml --lib
