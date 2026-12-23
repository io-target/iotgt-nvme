# iotgt.sh — the iotgt userspace target: knobs, start/stop,
# io-thread CPU sampling. Sourced by common.sh (not a standalone
# script); shares its knobs and helpers.

IOTGT_BIN="${IOTGT_BIN:-./target/release/iotgt-nvme}"
IOTGT_SENDZC="${IOTGT_SENDZC:-0}"  # 1 = iotgt --send-zc (zero-copy send)
# Extra iotgt flags appended verbatim, e.g.
#   IOTGT_EXTRA="--queue-buf-mb 1"
IOTGT_EXTRA="${IOTGT_EXTRA:-}"

# ---- iotgt target (userspace) ---------------------------------------
# iotgt_start NQN PORT IP BACKEND — launch the iotgt target as a background
# process and record its pid. The caller supplies IOTGT_NETNS, an array launch
# prefix (`(ip netns exec NS_T)` for realwire; `()` for local_tgt); iotgt is
# pure userspace (no configfs), so plain `ip netns exec` suffices. IOTGT_BIN,
# IOTGT_SENDZC, IOTGT_DGST, IOTGT_SOCK/_LOG/_PIDFILE come from the env/common.
iotgt_start() {
    local nqn="$1" port="$2" ip="$3" backend="$4"
    [ -x "$IOTGT_BIN" ] || { echo "build the $TRANSPORT target first (cargo build --release; or set IOTGT_BIN=$IOTGT_BIN)"; exit 1; }
    BACKEND="$backend" ensure_backing || exit 1
    local zc=() zclabel=
    if [ "$IOTGT_SENDZC" != 0 ] && [ "$TRANSPORT" = tcp ]; then
        zc=(--send-zc); zclabel=", send-zc"
        # --send-zc pins payload pages against RLIMIT_MEMLOCK; raise it so ZC
        # engages instead of silently falling back to a copying send.
        ulimit -l unlimited 2>/dev/null || true
    elif [ "$IOTGT_SENDZC" != 0 ]; then
        echo "   note: TRANSPORT=rdma has no --send-zc; ignoring IOTGT_SENDZC" >&2
    fi
    local extra=()
    [ -n "$IOTGT_EXTRA" ] && read -ra extra <<<"$IOTGT_EXTRA"
    echo ">> starting iotgt on $ip:$port (backend $backend, ${NR_QUEUES}q x $QUEUE_SIZE$zclabel${IOTGT_EXTRA:+, $IOTGT_EXTRA})"
    local what=(--listen "$ip:$port" --backend "$backend" --subsys-nqn "$nqn")
    [ "$TLS" != 1 ] || what=(--config "$(tls_iotgt_config "$nqn" "$port" "$ip" "$backend")")
    "${IOTGT_NETNS[@]}" "$IOTGT_BIN" \
        --transport "$TRANSPORT" \
        "${what[@]}" \
        --io-threads "$NR_QUEUES" \
        --io-queue-size "$QUEUE_SIZE" \
        "${zc[@]}" \
        "${extra[@]}" \
        "${IOTGT_DGST[@]}" \
        --control-socket "$IOTGT_SOCK" \
        >"$IOTGT_LOG" 2>&1 &
    echo $! > "$IOTGT_PIDFILE"
    sleep 1
    if kill -0 "$(cat "$IOTGT_PIDFILE")" 2>/dev/null; then
        echo "   pid $(cat "$IOTGT_PIDFILE"), log $IOTGT_LOG"
    else
        echo "   iotgt exited immediately; log follows:"; cat "$IOTGT_LOG"; exit 1
    fi
}

# iotgt_stop — kill the iotgt target by its recorded pid (best-effort).
iotgt_stop() {
    [ -f "$IOTGT_PIDFILE" ] && kill "$(cat "$IOTGT_PIDFILE")" 2>/dev/null || true
    rm -f "$IOTGT_PIDFILE"
    echo ">> iotgt stopped"
}

# "tid utime stime comm" for each iotgt queue (io) thread, in clock ticks from
# /proc. Two cheap snapshots bracket an fio run (no polling *during* the run),
# so the active queue thread's user/system CPU can be sampled without
# perturbing it.
_iotgt_io_ticks() {
    local pid="$1" tid comm stat rest
    [ -n "$pid" ] && [ -d "/proc/$pid/task" ] || return 0
    for tid in "/proc/$pid/task"/*; do
        tid="${tid##*/}"
        read -r comm < "/proc/$pid/task/$tid/comm" 2>/dev/null || continue
        case "$comm" in iotgt-io*) ;; *) continue ;; esac
        read -r stat < "/proc/$pid/task/$tid/stat" 2>/dev/null || continue
        rest="${stat#*) }"          # drop "pid (comm) "; now state=$1 ...
        # shellcheck disable=SC2086  # deliberate split of the stat fields
        set -- $rest                # utime=field14=$12, stime=field15=$13
        printf '%s %s %s %s\n' "$tid" "${12}" "${13}" "$comm"
    done
}

