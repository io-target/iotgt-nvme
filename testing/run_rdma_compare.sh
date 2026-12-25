#!/bin/bash
# Build the iotgt-nvme (rdma) target (release) on the host, then run the
# NVMe/RDMA A/B comparison inside the vmtest guest: iotgt-nvme (rdma) vs the
# in-kernel nvmet-rdma target, both driven through testing/local_tgt.sh with
# TRANSPORT=rdma over soft-RoCE, gated by a crc32c fio --verify on each.
#
# The guest sees the repo read-only over 9p and runs the entrypoint by path
# (it calls local_tgt.sh from its own testing dir), so — unlike
# run_rdma_connect.sh — there is
# nothing to copy into the vmtest tests dir; we just point vmtest at the script.
set -euo pipefail

. "$(dirname "$0")/common/root.sh"
TESTING="$(iotgt_testing)"
TOP="$(iotgt_top)"   # repository root: Cargo.toml, target/
cd "$TOP"
. "$TESTING/common/vmtest.sh"     # RUN_VM + VMTEST_DATA_DIR + VM config

cargo build --release -p iotgt-nvme 7>&-
[ -x "$TOP/target/release/iotgt-nvme" ] || { echo "FAIL: iotgt-nvme (rdma) release binary not built"; exit 1; }

exec "$RUN_VM" "$TESTING/vmtest/iotgt_rdma_compare.sh"
