#!/bin/bash
# Host-side preparation for testing/vmtest/iotgt_rdma_compare.sh: build
# the release RDMA target it launches. The guest finds it by path
# (target/release/iotgt-nvme), so nothing needs publishing.
set -eu
. "$(dirname "$0")/root.sh"
TOP="$(iotgt_top)"   # repository root: Cargo.toml, target/
cd "$TOP"
cargo build --release -p iotgt-nvme 7>&- 9>&-
[ -x "$TOP/target/release/iotgt-nvme" ] || {
    echo "FAIL: release iotgt-nvme not built" >&2
    exit 1
}
echo "built target/release/iotgt-nvme"
