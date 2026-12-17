#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Run the native gate with private interfaces, locks, BPF pins and cgroup hooks.
set -euo pipefail
cd "$(dirname "${BASH_SOURCE[0]}")/.."

if (( EUID != 0 )); then
  echo "isolated native eBPF gate requires root" >&2
  exit 2
fi

# Creating the child happens before the private cgroup mount exists.
if [[ ! -f /sys/fs/cgroup/cgroup.controllers ]]; then
  echo "isolated native eBPF gate requires cgroup v2 mounted at /sys/fs/cgroup" >&2
  exit 2
fi
if [[ ! -w /sys/fs/cgroup ]]; then
  echo "isolated native eBPF gate requires a writable /sys/fs/cgroup to create a temporary cgroup" >&2
  exit 2
fi
case "$#:${1-}" in
  0:) ;;
  1:--preflight)
    echo "host cgroup v2 root is writable"
    exit 0
    ;;
  *)
    echo "usage: $0 [--preflight]" >&2
    exit 2
    ;;
esac

# The parent stays outside the test cgroup so it can remove it after unshare.
group=$(mktemp -d /sys/fs/cgroup/dae-native-gate-XXXXXXXX)
trap 'rmdir "$group" || exit 1' EXIT
inode=$(stat -c %i "$group")
(
  echo "$BASHPID" > "$group/cgroup.procs"
  exec unshare --mount --propagation private --net --cgroup --fork --kill-child -- bash -seuo pipefail -- "$inode" <<'PRIVATE_GATE'
    mount -t tmpfs tmpfs /run
    mkdir -p /run/lock /run/netns
    mount -t sysfs sysfs /sys
    mount -t bpf bpf /sys/fs/bpf
    mount -t cgroup2 cgroup2 /sys/fs/cgroup
    # Only the private cgroup may receive the runtime hooks.
    test "$(stat -c %i /sys/fs/cgroup)" = "$1"
    test "$(cat /proc/self/cgroup)" = "0::/"
    ip link set lo up
    exec scripts/run_native_ebpf_runtime_gate.sh
PRIVATE_GATE
)
