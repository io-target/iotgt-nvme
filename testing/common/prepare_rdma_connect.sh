#!/bin/bash
# Host-side preparation for iotgt-nvme/testing/vmtest/iotgt_rdma_connect.sh: build
# the target binary the guest launches. The guest finds it by path
# (target/debug/iotgt-nvme, relative to the tree the test locates),
# so nothing needs publishing -- it just has to exist.
set -eu
TOP="$(cd "$(dirname "$0")/../../.." && pwd)"   # workspace root: Cargo.toml, target/
cd "$TOP"
cargo build -p iotgt-nvme
[ -x "$TOP/target/debug/iotgt-nvme" ] || {
    echo "FAIL: iotgt-nvme binary not built" >&2
    exit 1
}
echo "built target/debug/iotgt-nvme"
