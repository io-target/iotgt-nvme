#!/bin/bash
# Host-side preparation for iotgt-nvme/testing/vmtest/iotgt_rdma_compare.sh: build
# the release RDMA target it launches. The guest finds it by path
# (target/release/iotgt-nvme), so nothing needs publishing.
set -eu
TOP="$(cd "$(dirname "$0")/../../.." && pwd)"   # workspace root: Cargo.toml, target/
cd "$TOP"
cargo build --release -p iotgt-nvme
[ -x "$TOP/target/release/iotgt-nvme" ] || {
    echo "FAIL: release iotgt-nvme not built" >&2
    exit 1
}
echo "built target/release/iotgt-nvme"
