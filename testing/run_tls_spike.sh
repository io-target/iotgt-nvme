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
# With an iotgt target in TLS_SPIKE_TARGETS the release binary is built
# first (the `tls` feature, s2n-tls, is on by default). Since issue #18 an
# iotgt target switches to kTLS after the handshake and serves the
# connection. The iotgt targets (see the guest script):
#   iotgt        PSK selection callback; classic receive and the direct tail
#   iotgt_ring   the same with --recv-buf-mb 4: multishot receive from the
#                buffer ring, on the admin queue too
#   iotgt_late   waits 200 ms before the kTLS switch
#   iotgt_chello, iotgt_append, iotgt_safe, iotgt_hrr, iotgt_hrr_chello,
#   iotgt_nolink: the PSK-selection experiments of issue #17
#
#   TLS_SPIKE_TARGETS=nvmet,iotgt,iotgt_ring,iotgt_late testing/run_tls_spike.sh
set -euo pipefail

. "$(dirname "$0")/common/root.sh"
TESTING="$(iotgt_testing)"
cd "$(iotgt_top)"
. "$TESTING/common/vmtest.sh"     # RUN_VM + VMTEST_DATA_DIR + VM config

export VMTEST_GUEST_ENV="${VMTEST_GUEST_ENV:+$VMTEST_GUEST_ENV }TLS_SPIKE_TARGETS=${TLS_SPIKE_TARGETS:-nvmet}"
[ -z "${TLS_SPIKE_KEEP_PCAP:-}" ] || VMTEST_GUEST_ENV="$VMTEST_GUEST_ENV TLS_SPIKE_KEEP_PCAP=1"

case ",${TLS_SPIKE_TARGETS:-nvmet}," in
*iotgt*)
	cargo build --release
	[ -x "$(iotgt_top)/target/release/iotgt-nvme" ] || { echo "FAIL: iotgt-nvme release binary not built"; exit 1; }
	;;
esac

exec "$RUN_VM" "$TESTING/vmtest/tls_spike.sh" "$@"
