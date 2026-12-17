#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Emit a GitHub Actions environment file for one static PIE cross build.
set -euo pipefail
target="${1:?expected a Rust target}"
case "$target" in
  mips-unknown-linux-musl|mipsel-unknown-linux-musl) arch="${target%%-*}"; triple="$arch-linux-gnu" ;;
  mips64*-unknown-linux-muslabi64) arch="${target%%-*}"; triple="$arch-linux-gnuabi64" ;;
  riscv64gc-unknown-linux-musl) arch=riscv64; triple=riscv64-linux-gnu ;;
  *) echo "Unsupported musl target: $target" >&2; exit 2 ;;
esac

work="$(mktemp -d "${RUNNER_TEMP:-/tmp}/dae-musl.XXXXXXXX")"
root="$work/root"
cd "$(dirname "${BASH_SOURCE[0]}")/.."
rust="$(rustc --print sysroot)/lib/rustlib"
host="$(rustc --print host-tuple)"
unwind="$rust/src/rust/src/llvm-project/libunwind"
test -f "$unwind/src/libunwind.cpp" || { echo 'Install rust-src first' >&2; exit 1; }
cc="$triple-gcc"
ar="$triple-ar"
cd "$work"

# The distro GNU cross sysroots lack rcrt1.o on these architectures.
curl -fsSL --retry 3 https://deb.debian.org/debian/pool/main/m/musl/musl_1.2.5.orig.tar.gz -o musl.tar.gz
echo 'a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4  musl.tar.gz' | sha256sum -c - >&2
tar -xzf musl.tar.gz
./musl-1.2.5/configure --prefix="$root" --target="$arch-linux-musl" \
  --disable-shared --enable-wrapper=gcc CFLAGS='-O2 -fPIC' \
  CC="$cc" CROSS_COMPILE="$triple-" >&2
make -s -j"$(nproc)" install >&2

# The stock musl wrapper uses Scrt1.o and the Rust targets request -no-pie.
# Rust passes -nodefaultlibs, but jemalloc still needs GCC builtins on MIPS.
sed -i -e 's|/Scrt1\.o|/rcrt1.o|g' \
  -e '/^\*endfile:$/ { n; s/^/libgcc.a%s /; }' \
  -e '/^\*link:$/ { n; s/.*/-nostdlib -static -pie --no-dynamic-linker -z text/; }' \
  "$root/lib/musl-gcc.specs"

# Rust's musl std needs libunwind.a. The GNU libgcc unwinder depends on glibc.
for src in UnwindLevel1.c UnwindLevel1-gcc-ext.c UnwindRegistersRestore.S UnwindRegistersSave.S libunwind.cpp; do
  extra=()
  if [[ "$src" == *.cpp ]]; then
    extra=(-fno-exceptions -fno-rtti -std=c++17 -nostdinc++)
  fi
  clang --target="$arch-linux-musl" --sysroot="$root" -fPIC -O2 -fno-stack-protector \
    -fvisibility=hidden -D_LIBUNWIND_IS_NATIVE_ONLY -DNDEBUG -I"$unwind/include" \
    -I"$unwind/src" "${extra[@]}" -c "$unwind/src/$src" -o "$src.o"
done
"$ar" crs "$root/lib/libunwind.a" ./*.o

flags="${RUSTFLAGS:-} -C link-self-contained=no"
if [[ "$arch" == riscv64 ]]; then
  # GNU ld leaves TLS relocations unresolved at startup with static musl.
  lld="$rust/$host/bin/gcc-ld"
  test -x "$lld/ld.lld"
  # -B redirects the wrapper's library search to the Rust linker directory.
  cp "$("$cc" -print-file-name=libatomic.a)" "$root/lib/"
  flags+=" -C link-arg=-fuse-ld=lld -C link-arg=-B$lld"
fi
var="${target//-/_}"
cat <<EOF
RUST_TARGET=$target
RUST_BUILD_STD=std,panic_abort
CARGO_TARGET_${var^^}_LINKER=$root/bin/musl-gcc
CC_$var=$root/bin/musl-gcc
CXX_$var=$triple-g++
AR_$var=$ar
CFLAGS_$var=-fPIC
BINDGEN_EXTRA_CLANG_ARGS=--sysroot=$root
RUSTFLAGS=$flags
EOF
