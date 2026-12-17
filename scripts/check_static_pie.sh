#!/usr/bin/env bash
# Inspect cross-built executables without running them.
set -euo pipefail

binary="${1:?expected a Linux executable}"
elf="$(LC_ALL=C readelf --wide --file-header --program-headers --dynamic -- "$binary")"
if ! grep -Eq '^[[:space:]]*Type:[[:space:]]+DYN[[:space:]]' <<<"$elf" ||
   ! grep -Eq '\(FLAGS_1\).*\<PIE\>' <<<"$elf" ||
   grep -Eq '^[[:space:]]*INTERP[[:space:]]|\(NEEDED\)' <<<"$elf"; then
  printf 'Expected a static PIE without PT_INTERP or DT_NEEDED: %s\n' "$binary" >&2
  exit 1
fi
