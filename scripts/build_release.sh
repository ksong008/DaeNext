#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Print only the validated executable path on stdout for workflow consumers.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

case "${1:-dae}" in
  dae) package=dae-cli; binary=dae ;;
  daed) package=dae-daemon; binary=daed ;;
  *) echo 'Usage: build_release.sh [dae|daed] [Cargo feature options]' >&2; exit 2 ;;
esac
if (( $# )); then shift; fi

target="${RUST_TARGET:-${CARGO_BUILD_TARGET:-$(rustc --print host-tuple)}}"
args=(build --locked --release --target "$target" -p "$package" --bin "$binary")
if [[ -n "${RUST_BUILD_STD:-}" ]]; then
  export RUSTC_BOOTSTRAP=1
  args+=(-Z "build-std=$RUST_BUILD_STD")
fi

# --target keeps these flags off host tools and procedural macros.
export RUSTFLAGS="${RUSTFLAGS:-} -C target-feature=+crt-static -C relocation-model=pic"
builder=(cargo)
if [[ "$target" == i686-unknown-linux-gnu ]]; then
  builder=(python3 scripts/build_i686.py)
fi
"${builder[@]}" "${args[@]}" "$@" >&2
path="${CARGO_TARGET_DIR:-target}/$target/release/$binary"
test -x "$path"
bash scripts/check_static_pie.sh "$path"
printf '%s\n' "$path"
