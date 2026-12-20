#!/bin/bash
# Capture kernel nvmet DH-HMAC-CHAP exchanges for the known-answer test
# (tests/dhchap_kat.rs). Boots the vmtest guest, which runs kernel nvmet-tcp
# and the kernel nvme-tcp host over loopback for four keys and two key pairs and writes
# tests/fixtures/dhchap/*.txt. Needs KVM and virtme-ng, like every VM test:
#
#   testing/capture-dhchap-fixtures.sh
#
# The fixtures hold only the four test keys of src/dhchap.rs, which are not
# secrets.
set -euo pipefail

. "$(dirname "$0")/common/root.sh"
TESTING="$(iotgt_testing)"
TOP="$(iotgt_top)"
cd "$TOP"

# The guest writes here, through a read-write 9p share at the same path.
mkdir -p "$TOP/tests/fixtures/dhchap"
export VMTEST_RWDIR="$TOP/tests/fixtures/dhchap"

. "$TESTING/common/vmtest.sh"     # RUN_VM + VM config

exec "$RUN_VM" "$TESTING/vmtest/capture_dhchap_fixtures.sh"
