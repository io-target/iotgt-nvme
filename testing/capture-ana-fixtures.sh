#!/bin/bash
# Capture ANA logs (LID 0Ch) of kernel nvmet for the unit tests of the ANA log
# builder. Boots the vmtest guest and runs the case `fixture` of
# testing/vmtest/iotgt_ana.sh, which writes tests/fixtures/ana/*.txt and says
# what is in them. Needs KVM and virtme-ng, like every VM test:
#
#   testing/capture-ana-fixtures.sh
set -euo pipefail

. "$(dirname "$0")/common/root.sh"
TESTING="$(iotgt_testing)"
TOP="$(iotgt_top)"

# The guest writes here, through a read-write 9p share at the same path.
mkdir -p "$TOP/tests/fixtures/ana"
export VMTEST_RWDIR="$TOP/tests/fixtures/ana"

. "$TESTING/common/vmtest.sh"     # RUN_VM + VM config

exec "$RUN_VM" "$TESTING/vmtest/iotgt_ana.sh" fixture
