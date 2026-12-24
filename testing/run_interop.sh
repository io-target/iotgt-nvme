#!/bin/bash
# shellcheck disable=SC2034  # the TARGET_* variables are read by common/target.sh
# Host-side interop runner: build iotgt, start it on 127.0.0.1:4420,
# run the vmtest VM test against it (guest reaches us at 10.0.2.2:4420),
# tear down. Usage: testing/run_interop.sh [test-name]
set -eu

. "$(dirname "$0")/common/root.sh"
TESTING="$(iotgt_testing)"
TOP="$(iotgt_top)"   # repository root: Cargo.toml, target/
. "$TESTING/common/vmtest.sh"     # RUN_VM + VMTEST_DATA_DIR + VM config
# t/io_uring throughput probe for the iotgt_bench guest test; published to
# the guest via the 9p marker dir below (env does not cross into the VM).
# Other tests ignore it; override for a different fio build.
T_IO_URING="${T_IO_URING:-$HOME/git/fio/t/io_uring}"
# The guest test to run. A bare name resolves against vmtest/ beside this
# script, so the short forms stay -- `testing/run_interop.sh
# iotgt_fio`. A path is
# taken as given, for a test living elsewhere. Resolved here rather than
# handed to the harness as a registered name: the tests are ours and live
# in this checkout, so a fresh clone runs the acceptance matrix with no
# second repo in the right state.
TEST_NAME="${1:-iotgt_nvme_tcp}"
if [ -f "$TEST_NAME" ]; then
    TEST_SCRIPT="$TEST_NAME"
else
    TEST_SCRIPT="$TESTING/vmtest/$TEST_NAME.sh"
    [ -f "$TEST_SCRIPT" ] || {
        echo "no such test: $TEST_NAME" >&2
        echo "available:" >&2
        for f in "$TESTING"/vmtest/*.sh; do
            grep -q '^# vmtest-desc:' "$f" && echo "  $(basename "${f%.sh}")" >&2
        done
        exit 2
    }
fi
# Dedicated port: 4420 is the canonical NVMe port and may be owned by
# other targets on a dev box (kernel nvmet, etc.).
. "$TESTING/common/target.sh"     # the server's life cycle
TARGET_BIN="$TOP/target/release/iotgt-nvme"
TARGET_PORT="${IOTGT_PORT:-14420}"
TARGET_LOG="$TOP/target/iotgt-interop.log"
TARGET_BACKING="$TOP/target/iotgt-backing.img"
target_args || exit 1

iotgt_need_memlock || exit 1
cargo build --release --manifest-path "$TOP/Cargo.toml" -p iotgt-nvme

TARGET_SOCK="$TOP/target/iotgt-interop.sock"
TARGET_MARKERS="$VMTEST_DATA_DIR/tmp"
TARGET_PID_FILE="$TOP/target/iotgt-interop.pid"
MARKER_DIR="$TARGET_MARKERS"

# Only one run at a time: two sharing $TOP/target would overwrite each
# other's pid file and fight over the port, and the loser's cleanup would
# then kill the winner's pid -- or kill nothing and leave a target squatting
# the port for every run after.
exec 9>"$TOP/target/iotgt-hosttarget.lock"
flock -n 9 || {
    echo "another run_interop.sh or run_vmtest.sh is in progress (lock: target/iotgt-hosttarget.lock)" >&2
    exit 2
}

# Kill the target (and watcher) however the script exits: a surviving
# target squats the port and poisons the next harness or bench run.
# Installed before anything starts so an early failure cannot leak. The
# stale pid file of a run that was killed is dropped first, so that cleanup
# cannot kill an unrelated process that got its pid.
rm -f "$TARGET_PID_FILE"
cleanup() {
    target_stop
    # Drop the checkout marker so a later manual vmtest run cannot pick
    # up a stale path (run_affinity.sh does the same).
    rm -f "$MARKER_DIR/iotgt_top" "$MARKER_DIR/iotgt_tiou"
}
trap cleanup EXIT
# Fatal signals bypass the EXIT trap unless turned into an exit.
trap 'exit 129' INT TERM

mkdir -p "$MARKER_DIR"
rm -f "$MARKER_DIR/iotgt_want_ns2" "$MARKER_DIR/iotgt_want_kill" \
    "$MARKER_DIR/iotgt_kill_enabled" "$MARKER_DIR/iotgt_soak_only"
# Tell the guest which port we serve on (env does not cross into the VM).
echo "$TARGET_PORT" > "$MARKER_DIR/iotgt_port"
# Publish this checkout to the guest test wrappers (same 9p marker
# mechanism as run_affinity.sh) so they never need a hardcoded path.
echo "$TOP" > "$MARKER_DIR/iotgt_top"
# Publish the t/io_uring probe path the same way (only iotgt_bench reads it).
echo "$T_IO_URING" > "$MARKER_DIR/iotgt_tiou"
# IOTGT_SOAK_ONLY=N: reconnect-leak mode — the guest only runs N
# connect/disconnect cycles, and we assert the target RSS stays flat.
[ -n "${IOTGT_SOAK_ONLY:-}" ] && echo "$IOTGT_SOAK_ONLY" > "$MARKER_DIR/iotgt_soak_only"

# Opt-in for the guest's kill/recovery test.
[ "${IOTGT_ENABLE_KILL:-0}" = "1" ] && : > "$MARKER_DIR/iotgt_kill_enabled"

target_up || exit 1
echo "iotgt up (pid $TARGET_PID); starting VM test $TEST_NAME"

set +e
"$RUN_VM" "$TEST_SCRIPT"
RC=$?
set -e

target_rss_check || RC=1
target_stat
echo "--- target log ---"
tail -50 "$TARGET_LOG"
exit $RC
