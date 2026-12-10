#!/bin/bash
# Host-side affinity test runner: build iotgt, then boot the vmtest VM
# — multi-NUMA per iotgt-nvme/testing/common/vmtest.sh (VMTEST_NUMA_NODES, 4) — where
# the guest runs the target (pinning default-on) and verifies the userspace
# spread_cpus placement against its /sys topology.
# Usage: iotgt-nvme/testing/run_affinity.sh
set -eu

TESTING="$(cd "$(dirname "$0")" && pwd)"   # this package's testing dir
TOP="$(cd "$TESTING/../.." && pwd)"         # workspace root: Cargo.toml, target/
. "$TESTING/common/vmtest.sh"     # RUN_VM + VMTEST_DATA_DIR + VM config

cargo build --release --manifest-path "$TOP/Cargo.toml" -p iotgt-nvme

# Tell the guest which checkout (and thus which binary) to use; env
# does not cross into the VM, the 9p marker directory does. Honour a
# VMTEST_DATA_DIR override (lets this run beside another vmtest VM,
# which holds locks on the default data dir's disk images).
MARKER_DIR="$VMTEST_DATA_DIR/tmp"
mkdir -p "$MARKER_DIR"
# The target runs inside the guest, so there is no host-side process to
# reap — only the marker, dropped on exit so a later manual vmtest run
# cannot pick up a stale checkout path.
trap 'rm -f "$MARKER_DIR/iotgt_top"' EXIT
trap 'exit 129' INT TERM
echo "$TOP" > "$MARKER_DIR/iotgt_top"

"$RUN_VM" "$TESTING/vmtest/iotgt_affinity.sh"
