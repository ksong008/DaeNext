#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail

case "${1##*/}" in
  daemon-*|dataplane-*|resolver-*) ;;
  *) exec "$@" ;;
esac

# Subscription DNS and proxy fixtures exercise real SO_MARK calls. Map the
# invoking user only inside a private user namespace owning a loopback-only
# network namespace. Never grant capabilities on the host or skip a test.
exec unshare --user --map-root-user --net -- bash --noprofile --norc -eu -c '
  ip link set lo up
  exec "$@"
' isolated-library-test "$@"
