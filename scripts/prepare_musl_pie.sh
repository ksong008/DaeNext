#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Emit a GitHub Actions environment file for one static PIE cross build.
set -euo pipefail
target="${1:?expected a Rust target}"
case "$target" in
  mips-unknown-linux-musl) arch=mips; digest=038c4587cad2302dd74be78e0e4295923be2f6b7ac24369f6043327aea3520d1 ;;
  mipsel-unknown-linux-musl) arch=mipsel; digest=55e2e2ffbe9fefb81c0cf3b03acf937f2ad000efb3ceaf70041e6052c89ca31b ;;
  mips64-unknown-linux-muslabi64) arch=mips64; digest=8c4d3713a81084c4ccc9796f8c267eff0339c7f8fca4d7d59b6bef94ac67adbf ;;
  mips64el-unknown-linux-muslabi64) arch=mips64el; digest=eb38f01e8db9d7b4ae0efcb19633e2fafdb34c809be80f1d8ecdde47fe5e08b5 ;;
  riscv64gc-unknown-linux-musl) arch=riscv64; digest=054acc4b5baa886363ce5acaa6a015fd90d2f715b2e4324813fd4d49d717362f ;;
  *) echo "Unsupported musl target: $target" >&2; exit 2 ;;
esac

work="$(mktemp -d "${RUNNER_TEMP:-/tmp}/dae-musl.XXXXXXXX")"
root="$work/root"
cd "$(dirname "${BASH_SOURCE[0]}")/.."
rust="$(rustc --print sysroot)/lib/rustlib"
host="$(rustc --print host-tuple)"
unwind="$rust/src/rust/src/llvm-project/libunwind"
test -f "$unwind/src/libunwind.cpp" || { echo 'Install rust-src first' >&2; exit 1; }
cd "$work"

# BoringSSL requires a C++ compiler and libstdc++ built for musl.
toolchain="$arch-unknown-linux-musl"
archive="$toolchain.tar.xz"
curl -fsSL --retry 3 "https://github.com/cross-tools/musl-cross/releases/download/20261001/$archive" -o "$archive"
echo "$digest  $archive" | sha256sum -c - >&2
tar -xJf "$archive"
triple="$work/$toolchain/bin/$toolchain"
cc="$triple-gcc"
ar="$triple-ar"

# Rebuild libc with PIC for the static PIE. Keep the C++ runtime from the same target.
curl -fsSL --retry 3 https://deb.debian.org/debian/pool/main/m/musl/musl_1.2.5.orig.tar.gz -o musl.tar.gz
echo 'a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4  musl.tar.gz' | sha256sum -c - >&2
tar -xzf musl.tar.gz
./musl-1.2.5/configure --prefix="$root" --target="$arch-linux-musl" \
  --disable-shared --enable-wrapper=gcc CFLAGS='-O2 -fPIC' \
  CC="$cc" CROSS_COMPILE="$triple-" >&2
make -s -j"$(nproc)" install >&2
cp "$("$triple-g++" -print-file-name=libstdc++.a)" "$root/lib/"

# The stock musl wrapper uses Scrt1.o and the Rust targets request -no-pie.
# Rust passes -nodefaultlibs, but jemalloc still needs GCC builtins on MIPS.
# GCC's MIPS driver supplies the byte order to the linker. The n64 targets
# also require an explicit ELF emulation when replacing the GCC link spec.
case "$arch" in
  mips64*) emulation='%{EB:-EB -m elf64btsmip} %{EL:-EL -m elf64ltsmip}' ;;
  mips*) emulation='%{EB} %{EL}' ;;
  *) emulation='' ;;
esac
sed -i -e 's|/Scrt1\.o|/rcrt1.o|g' \
  -e '/^\*endfile:$/ { n; s/^/libgcc.a%s /; }' \
  -e '/^\*link:$/ { n; s/.*/'"$emulation"' -nostdlib -static -pie --no-dynamic-linker -z text/; }' \
  "$root/lib/musl-gcc.specs"

# Rust's musl std needs libunwind.a. Use the LLVM sources from the selected Rust toolchain.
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
CC_$var=$cc
CXX_$var=$triple-g++
AR_$var=$ar
CFLAGS_$var=-fPIC
CXXFLAGS_$var=-fPIC
BINDGEN_EXTRA_CLANG_ARGS=--sysroot=$root
RUSTFLAGS=$flags
EOF
