#!/bin/bash
# Build the iotgt-nvme release binary on the host, then run the DH-HMAC-CHAP
# acceptance comparison inside the vmtest guest: kernel nvmet and iotgt-nvme,
# configured with the same host keys, driven by the stock Linux host and
# nvme-cli over TCP and over soft-RoCE. Ends with `[dhchap] RESULT: PASS`.
#
#   testing/run_dhchap.sh                 # every case
#   testing/run_dhchap.sh bidi nvme045    # only the cases named
set -euo pipefail

. "$(dirname "$0")/common/root.sh"
TESTING="$(iotgt_testing)"
TOP="$(iotgt_top)"   # repository root: Cargo.toml, target/
cd "$TOP"
. "$TESTING/common/vmtest.sh"     # RUN_VM + VMTEST_DATA_DIR + VM config

cargo build --release 7>&-
[ -x "$TOP/target/release/iotgt-nvme" ] || { echo "FAIL: iotgt-nvme release binary not built"; exit 1; }

exec "$RUN_VM" "$TESTING/vmtest/iotgt_dhchap.sh" "$@"
