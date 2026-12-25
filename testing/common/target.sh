# shellcheck shell=bash
# target.sh — the life cycle of the iotgt server that run_interop.sh and
# run_vmtest.sh start for the guest tests: its arguments from the IOTGT_*
# knobs, start, the watcher that serves the guest's hot-add and kill
# requests, stop, and the figures printed after a run.
#
# The TARGET_* variables a caller sets are read here, not there: the
# callers disable shellcheck's SC2034 for that reason.
#
# A sourced library. It runs wherever the server does: in the launcher on
# the host, or in the guest. The caller sets:
#
#   TARGET_BIN       the iotgt-nvme binary
#   TARGET_PORT      the port to listen on
#   TARGET_LOG       the server's log; target_up truncates it
#   TARGET_SOCK      its control socket
#   TARGET_PID_FILE  where the live server's pid is kept
#   TARGET_BACKING   the backing file of IOTGT_BACKEND=file
#   TARGET_MARKERS   the marker directory the guest tests write requests to
#
#   target_args       TARGET_ARGS from the knobs; status 1 on a bad one
#   target_up         start the server and the watcher, wait for the listener
#   target_stop       kill both; safe to call more than once, and before
#                     target_up. It kills the pid TARGET_PID_FILE names:
#                     drop a stale file before installing it as a trap
#   target_rss_check  print the server's RSS; status 1 when IOTGT_SOAK_ONLY
#                     is set and the RSS is over 32 MB
#   target_stat       print the per-queue counters
#
# Knobs: IOTGT_BACKEND=memory|null|file, IOTGT_FILE_MB, IOTGT_IO_THREADS,
# IOTGT_SEND_ZC=1, IOTGT_IO_QUEUE_SIZE, IOTGT_RECV_BUF_MB.

TARGET_ARGS=()
TARGET_PID=""
TARGET_WATCHER_PID=""

target_args() {
    TARGET_ARGS=()
    # IOTGT_BACKEND=memory (default) | null | file
    case "${IOTGT_BACKEND:-memory}" in
    memory) TARGET_ARGS+=(--backend memory) ;;
    null) TARGET_ARGS+=(--backend null) ;;
    file) TARGET_ARGS+=(--backend "${TARGET_BACKING:-}") ;;
    *) echo "unknown IOTGT_BACKEND: ${IOTGT_BACKEND}" >&2; return 1 ;;
    esac
    # IOTGT_SEND_ZC=1: start the target with --send-zc (exercises
    # notification-gated tag reuse).
    [ "${IOTGT_SEND_ZC:-0}" = "1" ] && TARGET_ARGS+=(--send-zc)
    # IOTGT_IO_QUEUE_SIZE=N: advertise N as the IO MAXCMD ceiling
    # (--io-queue-size). Unset → the binary default (128). Set below the
    # host's requested depth (e.g. 64) to see the guest kernel clamp to N.
    [ -n "${IOTGT_IO_QUEUE_SIZE:-}" ] && TARGET_ARGS+=(--io-queue-size "$IOTGT_IO_QUEUE_SIZE")
    [ -n "${IOTGT_RECV_BUF_MB:-}" ] && TARGET_ARGS+=(--recv-buf-mb "$IOTGT_RECV_BUF_MB")
    return 0
}

# Start one server process and record its pid in the file: the watcher's
# restart path replaces the process, and the file is the only place the new
# pid is recorded. Neither it nor the watcher keeps the locks of vmtest.sh
# (descriptor 7) and of the launcher (9): what is left of them for a moment
# after target_stop would refuse the next run.
_target_start() {
    "$TARGET_BIN" --listen "0.0.0.0:$TARGET_PORT" --io-threads "${IOTGT_IO_THREADS:-2}" \
        --control-socket "$TARGET_SOCK" "${TARGET_ARGS[@]}" >>"$TARGET_LOG" 2>&1 7>&- 9>&- &
    echo $! >"$TARGET_PID_FILE"
}

target_up() {
    # A stale pid file from a previous run is dropped first, so that
    # target_stop can never kill an unrelated reused pid.
    # Each step is checked: called as `target_up || ...`, this function
    # runs without errexit.
    rm -f "$TARGET_PID_FILE" || return 1
    [ "${IOTGT_BACKEND:-memory}" != file ] ||
        truncate -s "${IOTGT_FILE_MB:-256}M" "$TARGET_BACKING" || return 1
    # Fresh log: the startup gate below greps it for the listener line.
    : > "$TARGET_LOG" || return 1
    _target_start || return 1
    TARGET_PID=$(cat "$TARGET_PID_FILE")

    # Watcher: serves guest-driven events — M7 hot-add and M8 kill/restart.
    #
    # It tracks the target in a variable rather than re-reading the pid file
    # each pass: deriving liveness from the file meant a vanished file read
    # as "target gone", so the watcher exited and silently stopped serving
    # the hot-add — the guest then failed M7 with no indication why.
    (
        cur=$TARGET_PID
        while :; do
            sleep 0.5
            if [ -f "$TARGET_MARKERS/iotgt_want_ns2" ]; then
                rm -f "$TARGET_MARKERS/iotgt_want_ns2"
                "$TARGET_BIN" ctl --socket "$TARGET_SOCK" \
                    '{"op":"ADD_NAMESPACE","nsid":2,"backend":{"type":"memory","size_mb":32}}' ||
                    echo "ctl hot-add failed" >>"$TARGET_LOG"
            fi
            if [ -f "$TARGET_MARKERS/iotgt_want_kill" ]; then
                rm -f "$TARGET_MARKERS/iotgt_want_kill"
                echo "watcher: kill -9 target" >>"$TARGET_LOG"
                kill -9 "$cur" 2>/dev/null || true
                sleep 2
                _target_start
                cur=$(cat "$TARGET_PID_FILE" 2>/dev/null || true)
                echo "watcher: target restarted (pid $cur)" >>"$TARGET_LOG"
            fi
            kill -0 "$cur" 2>/dev/null || exit 0
        done
    ) 7>&- 9>&- &
    TARGET_WATCHER_PID=$!

    # Wait for the listener.
    local _
    for _ in $(seq 50); do
        grep -q "listening" "$TARGET_LOG" 2>/dev/null && break
        kill -0 "$TARGET_PID" 2>/dev/null || { cat "$TARGET_LOG"; echo "target died"; return 1; }
        sleep 0.1
    done
    return 0
}

# Kill the target and the watcher: a surviving target squats the port and
# poisons the next run.
target_stop() {
    # Kill by the pid we remember AND by whatever the file says. Neither
    # alone is enough: the file can vanish (and then the kill is silently
    # skipped, leaking the target), while the watcher's kill/restart path
    # replaces the process and records the new pid only in the file.
    # Killing the same pid twice is harmless; missing one is not.
    local filed p
    filed=$(cat "${TARGET_PID_FILE:-/nonexistent}" 2>/dev/null || true)
    for p in "$TARGET_PID" "$filed"; do
        [ -n "$p" ] && kill "$p" 2>/dev/null || true
    done
    [ -n "$TARGET_WATCHER_PID" ] && kill "$TARGET_WATCHER_PID" 2>/dev/null || true
    rm -f "${TARGET_PID_FILE:-/nonexistent}"
}

target_rss_check() {
    # The file first (the watcher's restart path records the live pid only
    # there), falling back to the one we started -- otherwise a missing file
    # turns the IOTGT_SOAK_ONLY gate into a silent no-op.
    local pid rss_kb
    pid=$(cat "$TARGET_PID_FILE" 2>/dev/null || true)
    [ -n "$pid" ] || pid=$TARGET_PID
    [ -n "$pid" ] && [ -r "/proc/$pid/status" ] || return 0
    rss_kb=$(awk '/VmRSS/{print $2}' "/proc/$pid/status")
    echo "--- target RSS after run: $rss_kb kB ---"
    if [ -n "${IOTGT_SOAK_ONLY:-}" ] && [ "$rss_kb" -gt 32768 ]; then
        echo "FAIL: RSS not flat after reconnect soak ($rss_kb kB > 32 MB)"
        return 1
    fi
    return 0
}

# Per-queue counters, informational: the fio stage's --fsync pass shows up
# as Flush commands when the pool is still alive (idle teardown drops the
# counters after 30 s without connections; the kill stage restarts the
# process). FUA writes flush inside the write path and are not counted.
# The hard VWC gate is the guest-side write_cache/fua sysfs check.
target_stat() {
    echo "--- target stats after run ---"
    "$TARGET_BIN" stat --socket "$TARGET_SOCK" 2>&1 || true
}

# Where the server runs, from IOTGT_TARGET: `guest` (default), in the VM
# beside the NVMe host, or `host`, on the machine that boots the VM. Prints
# the mode; status 2 for any other value.
target_mode() {
    case "${IOTGT_TARGET:-guest}" in
    guest | host) echo "${IOTGT_TARGET:-guest}" ;;
    *)
        echo "IOTGT_TARGET must be guest or host (got '${IOTGT_TARGET}')" >&2
        return 2
        ;;
    esac
}

# target_free_port: print a TCP port that nothing on this machine uses, for a
# server on the host, where other runs may have theirs. It is not reserved:
# if another process takes it before the server binds it, or while the
# watcher restarts the server, the server ends with "Address already in use".
target_free_port() {
    python3 -c 'import socket; s = socket.socket(); s.bind(("", 0)); print(s.getsockname()[1])'
}

# target_wanted TEST: the guest test uses the launcher's server. It says so
# with a header line, `# vmtest-target: runner`. A test without it starts
# its own server, or needs none: in the guest it gets no server from the
# launcher (theirs would take the port, 14420, that several of them use)
# and none of its knobs.
target_wanted() {
    grep -q '^# vmtest-target:[[:space:]]*runner[[:space:]]*$' "$1" 2>/dev/null
}

# target_guest_env NAME [KNOB...]: what with_target.sh needs in the guest,
# as the NAME=VALUE pairs of VMTEST_GUEST_ENV; the knobs of target_args,
# and any KNOB named. Environment does not cross into the VM by itself.
# Status 1 for a knob with whitespace in its value, which that list cannot
# carry.
target_guest_env() {
    local v out="IOTGT_ADDR=127.0.0.1 IOTGT_TARGET_NAME=$1 IOTGT_PORT=$TARGET_PORT"
    shift
    for v in IOTGT_BACKEND IOTGT_FILE_MB IOTGT_IO_THREADS IOTGT_SEND_ZC \
        IOTGT_IO_QUEUE_SIZE IOTGT_RECV_BUF_MB "$@"; do
        [ -n "${!v:-}" ] || continue
        case "${!v}" in
        *[[:space:]]*) echo "$v must not contain whitespace" >&2; return 1 ;;
        esac
        out="$out $v=${!v}"
    done
    echo "$out"
}
