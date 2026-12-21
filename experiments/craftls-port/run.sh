#!/bin/bash
set -euo pipefail

cd -- "$(dirname -- "${BASH_SOURCE[0]}")"
mkdir -p .work
exec 9>.work/lock
flock 9
version=0.23.49
digest=4f50569e424c72a5b49c9f321ca3ecde65f8eb362d4e4c97d651575eb6bec11f
crate=".work/rustls-$version.crate"
if [[ ! -f "$crate" ]]; then
    curl -fLsS --retry 2 --max-time 60 \
        "https://static.crates.io/crates/rustls/rustls-$version.crate" -o "$crate.tmp"
    mv -- "$crate.tmp" "$crate"
fi
printf '%s  %s\n' "$digest" "$crate" | sha256sum --strict -c -
temp=$(mktemp -d .work/rustls.XXXXXX)
trap 'find "$temp" -xdev -depth -delete 2>/dev/null || true' EXIT
tar -xzf "$crate" --strip-components=1 -C "$temp"
patch --batch --forward --fuzz=0 -d "$temp" -p1 < "../../vendor/craftls/rustls-$version.patch"
diff -qr --exclude=testdata "$temp/src" ../../vendor/rustls/src
cmp "$temp/Cargo.toml" ../../vendor/rustls/Cargo.toml
if [[ "${1:-}" == --check-patch ]]; then
    exit 0
fi

ln -sfn "$(realpath ../../vendor/craftls-aws-lc-record)" .work/craftls-aws-lc-record
if [[ -d .work/rustls ]]; then
    find .work/rustls -xdev -depth -delete
fi
mv -- "$temp" .work/rustls
trap - EXIT

export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/.work/target}"
cargo test --locked --manifest-path harness/Cargo.toml "$@"
