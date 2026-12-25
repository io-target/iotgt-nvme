#!/bin/bash
# Build the iotgt-nvme release binary and the test binary of tests/tls.rs on
# the host, then run the TLS 1.3 PSK acceptance comparison inside the vmtest
# guest: kernel nvmet and iotgt-nvme, given the same PSKs, driven by the
# stock Linux host (nvme-cli, the guest kernel's nvme-tcp and a tlshd started
# in the guest). Ends with `[tls] RESULT: PASS`; the record is
# testing/vmtest/data/tls_result.txt. See testing/vmtest/iotgt_tls.sh for the
# cases.
#
#   testing/run_tls.sh                    # every case and stage
#   testing/run_tls.sh sha256 wrong-key   # only the cases named
#   testing/run_tls.sh discover wire      # only those stages
#
# The guest needs nvme-cli, ktls-utils (tlshd), keyutils and fio; they come
# from the host's root filesystem. The load of this machine decides how long
# a handshake takes: the host gives up on one after 10 s, so under a heavy
# load cases fail that have nothing to do with the target. The record says
# what the load was.
set -euo pipefail

. "$(dirname "$0")/common/root.sh"
TESTING="$(iotgt_testing)"
TOP="$(iotgt_top)"   # repository root: Cargo.toml, target/
cd "$TOP"
. "$TESTING/common/vmtest.sh"     # RUN_VM + VMTEST_DATA_DIR + VM config

cargo build --release 7>&-
[ -x "$TOP/target/release/iotgt-nvme" ] || { echo "FAIL: iotgt-nvme release binary not built"; exit 1; }

# The kTLS tests of tests/tls.rs skip where the `tls` module is not loaded,
# which a host without root cannot change: the guest runs the test binary
# built here. Its path is the one cargo reports.
TEST_BIN=$(cargo test --test tls --no-run --message-format=json 7>&- | python3 -c '
import json, sys
for line in sys.stdin:
    try:
        m = json.loads(line)
    except ValueError:
        continue
    t = m.get("target", {})
    if m.get("reason") == "compiler-artifact" and t.get("name") == "tls" \
            and "test" in t.get("kind", []) and m.get("executable"):
        print(m["executable"])')
[ -x "$TEST_BIN" ] || { echo "FAIL: cargo reported no test binary for tests/tls.rs"; exit 1; }

# Host -> guest, through the marker directory: the test binary, the user
# the non-root target runs as (the one running this script; 1000 for root),
# and the load before the run.
MARK="$VMTEST_DATA_DIR/tmp"
mkdir -p "$MARK"
echo "$TEST_BIN" > "$MARK/tls_test_bin"
uid=$(id -u); [ "$uid" != 0 ] || uid=1000
echo "$uid" > "$MARK/tls_uid"
cut -d' ' -f1-3 /proc/loadavg > "$MARK/tls_host_load"
awk '$1 > 15 { print "[tls] WARNING: 1-minute load average " $1 ": TLS handshakes may time out on the host side" }' /proc/loadavg

rc=0
"$RUN_VM" "$TESTING/vmtest/iotgt_tls.sh" "$@" || rc=$?
RECORD="$VMTEST_DATA_DIR/tls_result.txt"
result=$(grep '^\[tls\] RESULT:' "$RECORD" 2>/dev/null | tail -1 || true)
echo "[tls] load average of the machine running the VM, after the run: $(cut -d' ' -f1-3 /proc/loadavg)" | tee -a "$RECORD"
echo "${result:-[tls] RESULT: FAIL (the guest wrote no result line)}"
[ -n "$result" ] || [ "$rc" != 0 ] || rc=1
exit $rc
