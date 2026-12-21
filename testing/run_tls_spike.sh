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
#
# Issue #19 (failure cases, plaintext detection by the first 8 bytes):
#   iotgt_opt, nvmet_opt   a TLS-or-plaintext port
#   iotgt_fin, iotgt_hold  refuse with FIN; hold the socket after a failure
#   TLS_SPIKE_REPEAT=N     every refused case N more times, with a tally
#   TLS_SPIKE_PEEK=1       the crafted-client peek cases even with case names
#   TLS_SPIKE_STOP_TLSHD=1 the host's tlshd is stopped during each TLS connect
#
#   TLS_SPIKE_TARGETS=nvmet,iotgt,nvmet_opt,iotgt_opt testing/run_tls_spike.sh
#   TLS_SPIKE_REPEAT=10 TLS_SPIKE_TARGETS=nvmet,iotgt \
#       testing/run_tls_spike.sh unknown-id wrong-key plaintext
#   TLS_SPIKE_TARGETS=nvmet,iotgt_fin,iotgt_hold testing/run_tls_spike.sh wrong-key plaintext
#   TLS_SPIKE_STOP_TLSHD=1 TLS_SPIKE_REPEAT=2 TLS_SPIKE_TARGETS=nvmet,iotgt \
#       testing/run_tls_spike.sh wrong-key
#
# Issue #20 (zero-copy on kTLS; a non-root keyring), no performance numbers:
#   iotgt_zc          --send-zc on the TLS-only port
#   iotgt_zc_opt      --send-zc on a TLS-or-plaintext port
#   iotgt_zc_tlsoff   the same, with zero-copy send off for TLS connections
#   iotgt_ring_opt    the receive ring on a TLS-or-plaintext port
#   iotgt_ring_nopad, iotgt_nopad   TLS_RX_EXPECT_NO_PAD, ring and classic
#   iotgt_user        the target as an ordinary user (TLS_SPIKE_UID, default
#                     1000), PSKs in a keyring of that user's own
#   iotgt_user_nolink the same without the link that gives possession
#   iotgt_user_ml     iotgt_user with RLIMIT_MEMLOCK lifted (fixed buffers)
#
#   TLS_SPIKE_TARGETS=nvmet,iotgt,iotgt_zc,iotgt_zc_opt,iotgt_zc_tlsoff testing/run_tls_spike.sh
#   TLS_SPIKE_TARGETS=nvmet,iotgt_ring,iotgt_ring_opt,iotgt_ring_nopad,iotgt_nopad testing/run_tls_spike.sh
#   TLS_SPIKE_TARGETS=nvmet,iotgt,iotgt_user,iotgt_user_ml,iotgt_user_nolink testing/run_tls_spike.sh
set -euo pipefail

. "$(dirname "$0")/common/root.sh"
TESTING="$(iotgt_testing)"
cd "$(iotgt_top)"
. "$TESTING/common/vmtest.sh"     # RUN_VM + VMTEST_DATA_DIR + VM config

export VMTEST_GUEST_ENV="${VMTEST_GUEST_ENV:+$VMTEST_GUEST_ENV }TLS_SPIKE_TARGETS=${TLS_SPIKE_TARGETS:-nvmet}"
[ -z "${TLS_SPIKE_KEEP_PCAP:-}" ] || VMTEST_GUEST_ENV="$VMTEST_GUEST_ENV TLS_SPIKE_KEEP_PCAP=1"
[ -z "${TLS_SPIKE_REPEAT:-}" ] || VMTEST_GUEST_ENV="$VMTEST_GUEST_ENV TLS_SPIKE_REPEAT=$TLS_SPIKE_REPEAT"
[ -z "${TLS_SPIKE_PEEK:-}" ] || VMTEST_GUEST_ENV="$VMTEST_GUEST_ENV TLS_SPIKE_PEEK=1"
[ -z "${TLS_SPIKE_UID:-}" ] || VMTEST_GUEST_ENV="$VMTEST_GUEST_ENV TLS_SPIKE_UID=$TLS_SPIKE_UID"
[ -z "${TLS_SPIKE_STOP_TLSHD:-}" ] || VMTEST_GUEST_ENV="$VMTEST_GUEST_ENV TLS_SPIKE_STOP_TLSHD=1"
# The load of this machine decides how long a handshake takes; the record
# says what it was.
VMTEST_GUEST_ENV="$VMTEST_GUEST_ENV TLS_SPIKE_HOST_LOAD=$(cut -d' ' -f1-3 /proc/loadavg | tr ' ' '/')"

case ",${TLS_SPIKE_TARGETS:-nvmet}," in
*iotgt*)
	cargo build --release
	[ -x "$(iotgt_top)/target/release/iotgt-nvme" ] || { echo "FAIL: iotgt-nvme release binary not built"; exit 1; }
	;;
esac

rc=0
"$RUN_VM" "$TESTING/vmtest/tls_spike.sh" "$@" || rc=$?
echo "[tls-spike] load average of the machine running the VM, after the run: $(cut -d' ' -f1-3 /proc/loadavg | tr ' ' '/')" |
	tee -a "$VMTEST_DATA_DIR/tls_spike_result.txt"
exit $rc
