#!/bin/bash
# TLS spike (issue #5): run the stock Linux host over NVMe/TCP TLS 1.3 PSK
# inside the vmtest guest, with tlshd started by the guest script, and record
# what the host sees for each case. Ends with `[tls-spike] RESULT: PASS`; the
# record is testing/vmtest/data/tls_spike_result.txt.
#
#   testing/run_tls_spike.sh                    # every case, kernel nvmet
#   testing/run_tls_spike.sh sha256 plaintext   # only the cases named
#   TLS_SPIKE_TARGETS=nvmet,iotgt testing/run_tls_spike.sh
#   TLS_SPIKE_KEEP_PCAP=1 testing/run_tls_spike.sh   # keep the captures too
#
# Only kernel nvmet (the reference) is wired up so far, so nothing is built
# here. A second target goes into TLS_SPIKE_TARGETS; see the guest script.
set -euo pipefail

. "$(dirname "$0")/common/root.sh"
TESTING="$(iotgt_testing)"
cd "$(iotgt_top)"
. "$TESTING/common/vmtest.sh"     # RUN_VM + VMTEST_DATA_DIR + VM config

export VMTEST_GUEST_ENV="${VMTEST_GUEST_ENV:+$VMTEST_GUEST_ENV }TLS_SPIKE_TARGETS=${TLS_SPIKE_TARGETS:-nvmet}"
[ -z "${TLS_SPIKE_KEEP_PCAP:-}" ] || VMTEST_GUEST_ENV="$VMTEST_GUEST_ENV TLS_SPIKE_KEEP_PCAP=1"

exec "$RUN_VM" "$TESTING/vmtest/tls_spike.sh" "$@"
