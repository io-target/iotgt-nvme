#!/bin/bash
# Run the ANA (Asymmetric Namespace Access) cases of docs/design/ana.md,
# section 9, inside the vmtest guest: kernel nvmet with one subsystem on two
# ports, driven by the stock Linux host and nvme-cli over TCP and over
# soft-RoCE. Ends with `[ana] RESULT: PASS`.
#
#   testing/run_ana.sh           # every case but those that run only when named
#   testing/run_ana.sh r1 r2     # only the cases named
#   testing/run_ana.sh r6        # change for 2 x ANATT; only when named
#   testing/run_ana.sh s4        # nvme_core.multipath=N; only when named
set -euo pipefail

. "$(dirname "$0")/common/root.sh"
TESTING="$(iotgt_testing)"
. "$TESTING/common/vmtest.sh"     # RUN_VM + VMTEST_DATA_DIR + VM config

exec "$RUN_VM" "$TESTING/vmtest/iotgt_ana.sh" "$@"
