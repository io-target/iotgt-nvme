#!/bin/bash
# Host-side preparation for testing/vmtest/iotgt_rdma_loopback.sh.
#
# Picks the lib test harness holding the rxe_ tests of the NVMe/RDMA
# transport (`iotgt-nvme`'s) and publishes its path through the marker
# dir, one per line. The neutral verbs/CM layer's own rxe_ tests
# (iotgt::rdma) run from the iotgt repository: cargo tests only the
# packages of the repository it runs in. The guest cannot do this itself:
# cargo drops several <crate>-<hash> executables into target/debug/deps
# and they all answer --list, so only cargo's metadata tells them apart.
#
# IOTGT_RDMA_TEST_BIN pins specific harnesses (whitespace-separated; a
# bisect, a build from elsewhere) and skips the cargo query.
set -eu
. "$(dirname "$0")/root.sh"
TESTING="$(iotgt_testing)"
TOP="$(iotgt_top)"   # repository root: Cargo.toml, target/
cd "$TOP"
. "$TESTING/common/vmtest.sh"     # VMTEST_DATA_DIR

BINS="${IOTGT_RDMA_TEST_BIN:-}"
if [ -z "$BINS" ]; then
    BINS=$(cargo test -p iotgt-nvme --no-run --message-format=json 7>&- 9>&- |
        jq -r 'select(.executable != null and .target.kind == ["lib"]) | .executable' | tail -1)
    [ -n "$BINS" ] || {
        echo "FAIL: no iotgt-nvme lib test binary built" >&2
        exit 1
    }
fi
for BIN in $BINS; do
    [ -x "$BIN" ] || {
        echo "FAIL: rdma test harness $BIN is not executable" >&2
        exit 1
    }
done
mkdir -p "$VMTEST_DATA_DIR/tmp"
printf '%s\n' $BINS > "$VMTEST_DATA_DIR/tmp/iotgt_rdma_test_bin"
echo "published rdma test harnesses:" $BINS
