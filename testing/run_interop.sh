#!/bin/bash
# shellcheck disable=SC2034  # the TARGET_* variables are read by common/target.sh
# Interop runner: build iotgt on the host, boot the vmtest VM, and run a
# guest test against the server. Usage: testing/run_interop.sh [test-name]
#
# The server runs in the guest, beside the NVMe host, which reaches it over
# loopback: it is root there, so the locked-memory limit of the user who
# runs this does not matter, and the host only builds. IOTGT_TARGET=host
# keeps the server on the host instead (the guest reaches it at 10.0.2.2):
# the traffic then crosses the VM's network card, and a user who is not
# root needs `ulimit -l` raised.
set -eu

. "$(dirname "$0")/common/target.sh"   # the server's life cycle
MODE="$(target_mode)" || exit 2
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
# Not 4420, the canonical NVMe port. With the server on the host and no
# IOTGT_PORT, a free port is picked below: other runs may be there too.
TARGET_BIN="$TOP/target/release/iotgt-nvme"
TARGET_PORT="${IOTGT_PORT:-14420}"
if [ "$MODE" = host ]; then
    TARGET_LOG="$TOP/target/iotgt-interop.log"
    TARGET_BACKING="$TOP/target/iotgt-backing.img"
    TARGET_SOCK="$TOP/target/iotgt-interop.sock"
    TARGET_PID_FILE="$TOP/target/iotgt-interop.pid"
    iotgt_need_memlock || exit 1
else
    # The server's files are the guest's: with_target.sh names them, and
    # chooses this path for the log.
    TARGET_LOG="$VMTEST_DATA_DIR/iotgt-interop.log"
    GUEST_ENV="$(target_guest_env interop IOTGT_SOAK_ONLY)" || exit 1
fi
target_args || exit 1
cargo build --release --manifest-path "$TOP/Cargo.toml" -p iotgt-nvme

TARGET_MARKERS="$VMTEST_DATA_DIR/tmp"
MARKER_DIR="$TARGET_MARKERS"

# Only one run at a time: two sharing $TOP/target would overwrite each
# other's pid file and fight over the port, and the loser's cleanup would
# then kill the winner's pid -- or kill nothing and leave a target squatting
# the port for every run after. With the server in the guest, two runs
# would still share the marker directory.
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
[ "$MODE" != host ] || rm -f "$TARGET_PID_FILE"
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
[ "$MODE" != host ] || [ -n "${IOTGT_PORT:-}" ] || TARGET_PORT="$(target_free_port)"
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

if [ "$MODE" = guest ]; then
    RC=0
    if target_wanted "$TEST_SCRIPT"; then
        # with_target.sh starts the server in the guest, runs the test and
        # prints the same figures; its status is the run's. The path is
        # made absolute: the test runs in a directory of its own.
        echo "starting VM test $TEST_NAME, server in the guest"
        VMTEST_GUEST_ENV="${VMTEST_GUEST_ENV:+$VMTEST_GUEST_ENV }$GUEST_ENV" \
            "$RUN_VM" "$TESTING/common/with_target.sh" \
            "$(cd "$(dirname "$TEST_SCRIPT")" && pwd)/$(basename "$TEST_SCRIPT")" || RC=$?
        echo "target log: $TARGET_LOG"
    else
        # No `# vmtest-target: runner` header: the test brings its own
        # server, or needs none.
        echo "starting VM test $TEST_NAME (it does not use the runner's server)"
        "$RUN_VM" "$TEST_SCRIPT" || RC=$?
    fi
    exit $RC
fi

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
