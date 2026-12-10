#!/bin/bash
# vmtest-desc: local_tgt.sh fio_perf sweep against iotgt (all in guest)
# vmtest-requires: root nvme-cli fio
#
# Ad-hoc vmtest driver: runs the whole local_tgt.sh flow (start -> connect ->
# fio_perf -> stop) against the iotgt target inside the guest over loopback,
# then checks the fio_perf sweep produced real numbers. Run with:
#   iotgt-nvme/testing/common/runner.sh iotgt-nvme/testing/vmtest/local_fio_perf.sh
# The iotgt release binary must be built on the host first (the guest sees
# the repo read-only, so it cannot build).
#
# Scoped to the iotgt target: kernel nvmet's file backend does not work on
# the guest's tmpfs (host reports "invalid LBA data size 0"), which is a
# backend quirk unrelated to the fio_perf command under test.
set -euo pipefail

REPO="${IOTGT_REPO:-$(cd "$(dirname "$0")/../../.." && pwd)}"
cd "$REPO"
[ -x ./target/release/iotgt-nvme ] || { echo "FAIL: ./target/release/iotgt-nvme missing (build on host: cargo build --release -p iotgt-nvme)"; exit 1; }

# Small + short so the sweep (4 combos) fits the VM and runs fast.
export FIO_JOBS="${FIO_JOBS:-1}" FIO_QD="${FIO_QD:-64}" FIO_SECS="${FIO_SECS:-3}" BACKEND_GB="${BACKEND_GB:-1}"

# Mirror results to the rw-shared vmtest data dir so the host can read them
# without parsing the interleaved guest console.
RESULT="${VMTEST_DATA_DIR:-/tmp}/fio_perf_result.txt"
: > "$RESULT"
log() { printf '%s\n' "$*" | tee -a "$RESULT"; }

cleanup() {
    ./iotgt-nvme/testing/local_tgt.sh disconnect iotgt >/dev/null 2>&1 || true
    ./iotgt-nvme/testing/local_tgt.sh stop iotgt >/dev/null 2>&1 || true
}
trap cleanup EXIT

log "== local_tgt: start iotgt =="; ./iotgt-nvme/testing/local_tgt.sh start iotgt
log "== local_tgt: connect iotgt =="; ./iotgt-nvme/testing/local_tgt.sh connect iotgt
log "== local_tgt: fio_perf iotgt =="
out="$(./iotgt-nvme/testing/local_tgt.sh fio_perf iotgt)"
log "$out"

# 4 combo lines (randread/randwrite x 4k/64k), each must report non-zero IOPS.
nz="$(printf '%s\n' "$out" | grep -cE 'iops=[[:space:]]*[1-9]' || true)"
log "non-zero-iops combos: $nz / 4"
[ "$nz" -ge 4 ] || { log "FAIL: fio_perf produced < 4 non-zero-iops combos"; exit 1; }
log "PASS: local_tgt fio_perf"
