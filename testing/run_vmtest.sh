#!/bin/bash
# shellcheck disable=SC2034  # the TARGET_* variables are read by common/target.sh
# Generic runner for the guest tests in testing/vmtest/.
#
#   testing/run_vmtest.sh testing/vmtest/iotgt_tbkas.sh
#   testing/run_vmtest.sh testing/vmtest/iotgt_fio.sh
#   testing/run_vmtest.sh testing/vmtest/  # every test
#
# Takes a script's path, and anything after it is passed to that test; or
# a directory, in which case every runnable script under it is run in
# turn and a per-test OK/FAIL summary is printed. Extra arguments make no
# sense for a directory, so they are refused rather than silently applied
# to every test.
#
# "Runnable" means the file carries a `# vmtest-desc:` header: the
# libraries under testing/common/ are sourced by an entry
# script, and a directory sweep must not try to execute one.
#
# Like run_interop.sh, this gives a test an iotgt server if its header asks
# for one (`# vmtest-target: runner`): in the test's own VM, reached over
# loopback. Tests that run their own target inside the guest (affinity,
# rdma_*, spdk) have no such header and get none. With IOTGT_TARGET=host
# there is one server on the host for the whole run, reached at
# 10.0.2.2:$IOTGT_PORT; a user who is not root then needs `ulimit -l`
# raised, and the tests with their own target simply ignore it.
#
# run_interop.sh is deliberately untouched: it drives the M4-M8 interop
# matrix with its own soak mode and RSS gate. This one is the general
# launcher, and where integration tests will hang off.
#
# Knobs: IOTGT_BACKEND=memory|null|file, IOTGT_FILE_MB, IOTGT_PORT,
#   IOTGT_IO_THREADS, IOTGT_SEND_ZC=1, IOTGT_IO_QUEUE_SIZE,
#   IOTGT_RECV_BUF_MB, IOTGT_ENABLE_KILL=1, IOTGT_TARGET=guest|host; VM config in
#   testing/common/vmtest.sh (VMTEST_KERNEL, VMTEST_RWDIR,
#   VMTEST_NUMA_NODES).
set -eu

. "$(dirname "$0")/common/target.sh"   # the server's life cycle
MODE="$(target_mode)" || exit 2
. "$(dirname "$0")/common/root.sh"
TESTING="$(iotgt_testing)"
TOP="$(iotgt_top)"   # repository root: Cargo.toml, target/
. "$TESTING/common/vmtest.sh"     # RUN_VM + VMTEST_DATA_DIR + VM config

# A file carries the vmtest-desc header iff it is meant to be executed
# rather than sourced.
runnable() { grep -q '^# vmtest-desc:' "$1" 2>/dev/null; }

[ $# -ge 1 ] || {
    echo "usage: $0 testing/vmtest/<test>.sh [args...]" >&2
    echo "       $0 testing/vmtest/            # run them all" >&2
    echo "runnable tests:" >&2
    for f in "$TESTING"/vmtest/*.sh; do
        runnable "$f" && echo "  testing/vmtest/$(basename "$f")" >&2
    done
    exit 2
}
TARGET_ARG="${1%/}"; shift   # trailing slash would give vmtest//foo.sh

TESTS=()
if [ -d "$TARGET_ARG" ]; then
    [ $# -eq 0 ] || {
        echo "arguments cannot be passed to a directory of tests: $*" >&2
        exit 2
    }
    for f in "$TARGET_ARG"/*.sh; do
        [ -f "$f" ] && [ -x "$f" ] && runnable "$f" && TESTS+=("$f")
    done
    [ ${#TESTS[@]} -gt 0 ] || { echo "no runnable tests in $TARGET_ARG" >&2; exit 2; }
else
    [ -f "$TARGET_ARG" ] || { echo "no such script or directory: $TARGET_ARG" >&2; exit 2; }
    [ -x "$TARGET_ARG" ] || { echo "not executable: $TARGET_ARG" >&2; exit 2; }
    # Refuse a library here rather than boot a VM to watch it die on the
    # first vt_* call: sourced files define helpers and invoke nothing.
    runnable "$TARGET_ARG" || {
        echo "not a runnable test (no '# vmtest-desc:' header): $TARGET_ARG" >&2
        echo "sourced libraries are run through an entry script in" \
            "testing/vmtest/" >&2
        exit 2
    }
    TESTS=("$TARGET_ARG")
fi

TARGET_BIN="$TOP/target/release/iotgt-nvme"
TARGET_PORT="${IOTGT_PORT:-14420}"
TARGET_MARKERS="$VMTEST_DATA_DIR/tmp"
MARKER_DIR="$TARGET_MARKERS"
if [ "$MODE" = host ]; then
    TARGET_LOG="$TOP/target/iotgt-vmtest.log"
    TARGET_SOCK="$TOP/target/iotgt-vmtest.sock"
    TARGET_PID_FILE="$TOP/target/iotgt-vmtest.pid"
    TARGET_BACKING="$TOP/target/iotgt-vmtest-backing.img"
    iotgt_need_memlock || exit 1
else
    # The server's files are the guest's: with_target.sh names them, and
    # chooses this path for the log.
    TARGET_LOG="$VMTEST_DATA_DIR/iotgt-vmtest.log"
    GUEST_ENV="$(target_guest_env vmtest)" || exit 1
fi
target_args || exit 1
cargo build --release --manifest-path "$TOP/Cargo.toml" -p iotgt-nvme

# Only one run at a time: two sharing $TOP/target would overwrite each
# other's pid file and fight over the port, and the loser's cleanup would
# then kill the winner's pid -- or, worse, kill nothing and leave a target
# squatting the port for every run after. Fail with a plain message instead
# of an "Address already in use" thirty seconds later. With the server in
# the guest, two runs would still share the marker directory.
exec 9>"$TOP/target/iotgt-hosttarget.lock"
flock -n 9 || {
    echo "another run_interop.sh or run_vmtest.sh is in progress (lock: target/iotgt-hosttarget.lock)" >&2
    exit 2
}

# Kill the target (and watcher) however we exit: a survivor squats the
# port and poisons the next run. Installed before anything starts. The
# stale pid file of a run that was killed is dropped first, so that cleanup
# cannot kill an unrelated process that got its pid.
[ "$MODE" != host ] || rm -f "$TARGET_PID_FILE"
cleanup() {
    target_stop
    # iotgt_rdma_test_bin is published by a vmtest-prepare step; leaving
    # it behind would let a later direct run silently use a stale harness.
    rm -f "$MARKER_DIR/iotgt_top" "$MARKER_DIR/iotgt_rdma_test_bin"
}
trap cleanup EXIT
trap 'exit 129' INT TERM

mkdir -p "$MARKER_DIR"
rm -f "$MARKER_DIR/iotgt_want_ns2" "$MARKER_DIR/iotgt_want_kill" \
    "$MARKER_DIR/iotgt_kill_enabled"
# On the host other runs may have a server too: any free port.
[ "$MODE" != host ] || [ -n "${IOTGT_PORT:-}" ] || TARGET_PORT="$(target_free_port)"
echo "$TARGET_PORT" > "$MARKER_DIR/iotgt_port"
echo "$TOP" > "$MARKER_DIR/iotgt_top"
[ "${IOTGT_ENABLE_KILL:-0}" = "1" ] && : > "$MARKER_DIR/iotgt_kill_enabled"

if [ "$MODE" = host ]; then
    target_up || exit 1
    echo "iotgt up (pid $TARGET_PID); ${#TESTS[@]} test(s) to run"
else
    echo "${#TESTS[@]} test(s) to run; a test that asks for the runner's server gets it in its guest"
fi

# run_test TEST [args...]: boot the VM for one test. In the guest, a test
# that asks for the runner's server is run by with_target.sh, which starts
# it; the server's knobs go only to such a test. The path is made absolute:
# the test runs in a directory of its own there.
run_test() {
    local t="$1"; shift
    # No log of an earlier test is taken for this one's.
    [ "$MODE" != guest ] || rm -f "$TARGET_LOG"
    if [ "$MODE" = guest ] && target_wanted "$t"; then
        VMTEST_GUEST_ENV="${VMTEST_GUEST_ENV:+$VMTEST_GUEST_ENV }$GUEST_ENV" \
            "$RUN_VM" "$TESTING/common/with_target.sh" \
            "$(cd "$(dirname "$t")" && pwd)/$(basename "$t")" "$@"
    else
        "$RUN_VM" "$t" "$@"
    fi
}

# Sweeping a directory, each test's output goes to its own file rather
# than the console. Not just for tidiness: vmtest's VM writes its console
# output starting at offset 0 of whatever it is redirected to, so with
# every test sharing one stream the next boot overwrites the previous
# test's output *and* the RUN/OK/FAIL lines around it. Per-test files
# keep the console stream to the markers alone, which nothing clobbers.
LOG_DIR=""
if [ ${#TESTS[@]} -gt 1 ]; then
    LOG_DIR="$TOP/target/vmtest-logs"
    rm -rf "$LOG_DIR"
    mkdir -p "$LOG_DIR"
fi

FAILED=()
SKIPPED=()
RC=0
for t in "${TESTS[@]}"; do
    name="$(basename "${t%.sh}")"
    echo
    echo "=== RUN  ${t#$TOP/} $*"
    # A test may name a host-side setup step it cannot do from inside the
    # guest -- building a binary, or publishing a path through the marker
    # dir. Run it here rather than teaching this script about any
    # particular test. The header names it relative to this testing dir
    # (`# vmtest-prepare: common/prepare_<x>.sh`); it runs from the
    # repository root.
    prep="$(sed -n 's/^# vmtest-prepare:[[:space:]]*//p' "$t" | head -1)"
    if [ -n "$prep" ]; then
        set +e
        ( cd "$TOP" && "$TESTING/$prep" )
        prc=$?
        set -e
        if [ $prc -ne 0 ]; then
            echo "=== FAIL ${t#$TOP/} (prepare failed: $prep)"
            FAILED+=("${t#$TOP/}")
            RC=1
            continue
        fi
    fi
    # Pipe through cat rather than redirecting straight to the file. The
    # VM's console output is not written sequentially: given a regular
    # file it seeks back to the start, so a plain > loses the boot
    # messages under later output (and >> does not help -- the writer
    # reopens the file instead of using our O_APPEND handle). A pipe
    # cannot be seeked at all, so everything arrives in order and cat
    # appends it. PIPESTATUS keeps the test's own exit code.
    set +e
    if [ -n "$LOG_DIR" ]; then
        run_test "$t" "$@" 2>&1 | cat >> "$LOG_DIR/$name.log"
    else
        run_test "$t" "$@" 2>&1 | cat
    fi
    trc=${PIPESTATUS[0]}
    set -e
    # In a sweep the next test's server starts the same log afresh: keep
    # this one's beside the test's output.
    if [ -n "$LOG_DIR" ] && [ "$MODE" = guest ] && [ -f "$TARGET_LOG" ]; then
        cp "$TARGET_LOG" "$LOG_DIR/$name.target.log"
    fi
    if [ $trc -eq 0 ]; then
        echo "=== OK   ${t#$TOP/}"
    elif [ $trc -eq 4 ]; then
        # vmtest's documented skip status: a prerequisite the guest does
        # not have (vt_require_cmd, vt_skip). Not a failure -- counting it
        # as one turns a green sweep red on any box missing an optional
        # dependency, or on a documented override like NUMA_NODES=1.
        echo "=== SKIP ${t#$TOP/}"
        SKIPPED+=("${t#$TOP/}")
    else
        echo "=== FAIL ${t#$TOP/} (exit $trc)${LOG_DIR:+ -- log: ${LOG_DIR#$TOP/}/$name.log}"
        FAILED+=("${t#$TOP/}")
        RC=1
    fi
done

if [ ${#TESTS[@]} -gt 1 ]; then
    echo
    echo "=== summary: $(( ${#TESTS[@]} - ${#FAILED[@]} - ${#SKIPPED[@]} ))/${#TESTS[@]} passed, ${#SKIPPED[@]} skipped, ${#FAILED[@]} failed"
    for f in ${SKIPPED+"${SKIPPED[@]}"}; do echo "  SKIP $f"; done
    for f in ${FAILED+"${FAILED[@]}"}; do echo "  FAIL $f"; done
fi

if [ -n "$LOG_DIR" ]; then
    echo "per-test logs: ${LOG_DIR#$TOP/}/"
elif [ "$MODE" = host ]; then
    echo "--- target log ---"
    tail -30 "$TARGET_LOG"
elif [ -f "$TARGET_LOG" ]; then
    echo "target log: $TARGET_LOG"
fi
exit $RC
