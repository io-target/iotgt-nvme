#!/bin/bash
# Host-side affinity test runner: build iotgt, then boot the vmtest VM
# — larger than the default of testing/common/vmtest.sh, with 4 NUMA nodes — where
# the guest runs the target (pinning default-on) and verifies the userspace
# spread_cpus placement against its /sys topology.
# Usage: testing/run_affinity.sh
set -eu

. "$(dirname "$0")/common/root.sh"
TESTING="$(iotgt_testing)"
TOP="$(iotgt_top)"   # repository root: Cargo.toml, target/
# Exported: runner.sh sources vmtest.sh again.
export VMTEST_CPUS="${VMTEST_CPUS:-16}" VMTEST_MEM="${VMTEST_MEM:-8G}" VMTEST_NUMA_NODES="${VMTEST_NUMA_NODES:-4}"
. "$TESTING/common/vmtest.sh"     # RUN_VM + VMTEST_DATA_DIR + VM config

cargo build --release --manifest-path "$TOP/Cargo.toml" -p iotgt-nvme 7>&-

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
