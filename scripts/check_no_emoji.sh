#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PATTERN='[\x{1F300}-\x{1FAFF}\x{2600}-\x{27BF}]'

cd "$ROOT"

if rg -nUP "$PATTERN" \
  --glob 'Makefile' \
  --glob '*.c' \
  --glob '*.h' \
  --glob '*.sh' \
  --glob '*.yml' \
  --glob '*.yaml' \
  --glob '*.json' \
  --glob '!**/.git/**' \
  .; then
  echo "emoji characters are not allowed in code/config files"
  exit 1
else
  status=$?
  # Only a completed search with no matches satisfies this check.
  if (( status != 1 )); then
    echo "repository text scan failed (ripgrep status $status)" >&2
    exit "$status"
  fi
fi
