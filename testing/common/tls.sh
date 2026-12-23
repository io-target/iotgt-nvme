# tls.sh — TLS 1.3 PSK for the realwire TCP driver (TLS=1): one PSK per
# target and one for discovery in the kernel's .nvme keyring, and a tlshd in
# each network namespace. Sourced by common.sh (not a standalone script).
#
# Who does the handshake: the kernel host always asks a tlshd in ITS
# namespace, and nvmet one in the target's. iotgt does its own and needs
# none. tlshd serves only the namespace it was started in, hence two.
# After the handshake both targets use kernel TLS for the records.

TLS="${TLS:-0}"               # 1 = TLS-only port, host connects with --tls
TLS_HMAC="${TLS_HMAC:-1}"     # 1 = SHA-256 / AES-128-GCM, 2 = SHA-384 / AES-256-GCM
# Pidfiles, logs, key serials of this wire. Not in /tmp: root writes and reads
# them, and there another user could create the directory first. Not a knob:
# tls_teardown deletes the whole directory.
TLS_STATE="/run/iotgt-realwire-tls-${NS_T:-}-${NS_I:-}"

CONNECT_TLS=()
if [ "$TLS" = 1 ] && [ "$TRANSPORT" != tcp ]; then
    echo "   note: TRANSPORT=$TRANSPORT has no TLS; ignoring TLS=1" >&2
    TLS=0
fi
# shellcheck disable=SC2034  # used by connect_one and discover_one in common.sh
[ "$TLS" = 1 ] && CONNECT_TLS=(--tls)

# tls_tlshd NS — start a tlshd in namespace NS unless one runs there. Ready
# means it has joined its netlink group; before that a connect fails with
# -ESRCH. "Kernel capabilities:" is the first line it logs after joining
# (ktls-utils 1.4.0 and newer).
tls_tlshd() {
    local ns="$1" pidf="$TLS_STATE/tlshd-$1.pid" log="$TLS_STATE/tlshd-$1.log"
    [ -f "$pidf" ] && kill -0 "$(cat "$pidf")" 2>/dev/null && return 0
    command -v tlshd >/dev/null || fail "TLS=1 needs tlshd (ktls-utils 1.4.0 or newer)"
    printf '[debug]\nloglevel=1\ntls=0\nnl=0\n[authenticate]\n' > "$TLS_STATE/tlshd.conf"
    # A session keyring of its own: the login's is revoked when the login
    # ends, and tlshd can then link no keyring and finds no key. Every
    # wrapper execs, so $! is tlshd itself.
    nsenter --net="$NSDIR/$ns" setsid keyctl session "tlshd-$ns" tlshd -s -c "$TLS_STATE/tlshd.conf" \
        >"$log" 2>&1 </dev/null &
    echo $! > "$pidf"
    for _ in $(seq 50); do
        grep -q 'Kernel capabilities:' "$log" && return 0
        sleep 0.1
    done
    cat "$log" >&2; fail "tlshd in $ns not ready after 5 s (ktls-utils older than 1.4.0?)"
}

# tls_unlink FILE — drop the key whose serial FILE holds, and FILE.
tls_unlink() {
    [ -e "$1" ] || return 0
    keyctl unlink "0x$(cat "$1")" %:.nvme 2>/dev/null || true
    rm -f "$1"
}

# tls_key NQN — a fresh PSK for (HOSTNQN, NQN) in .nvme, once per 'up'.
# Host and target share the keyring, so one insert serves both. The key is
# never printed. A PSK of the other TLS_HMAC goes first: the host picks the
# SHA-384 one whenever both are there.
tls_key() {
    local nqn="$1" f="$TLS_STATE/key-$1-$TLS_HMAC" out
    tls_unlink "$TLS_STATE/key-$nqn-$((3 - TLS_HMAC))"
    [ -f "$f" ] && return 0
    out="$(keyctl session - nvme gen-tls-key --keyring=.nvme --hostnqn="$HOSTNQN" \
        --subsysnqn="$nqn" --hmac="$TLS_HMAC" --identity=1 --insert 2>&1)" ||
        fail "gen-tls-key failed: $(grep -v 'NVMeTLSkey-1:' <<<"$out")"
    sed -n 's/^Inserted TLS key //p' <<<"$out" > "$f"
    [ -s "$f" ] || { rm -f "$f"; fail "gen-tls-key inserted no key"; }
}

# tls_prepare NQN — what a TLS target and its host need; no-op without TLS=1.
tls_prepare() {
    [ "$TLS" = 1 ] || return 0
    [ "${TLS_DRIVER:-}" = 1 ] || fail "TLS=1 is for two_nic/realwire_tcp.sh"
    modprobe tls; modprobe nvme-keyring
    mkdir -p -m 700 "$TLS_STATE"
    tls_tlshd "$NS_T"; tls_tlshd "$NS_I"
    tls_key "$1"
}

# tls_iotgt_config NQN PORT IP BACKEND — print the path of the nvmetcli
# JSON of a TLS-only port; flags alone always start a plaintext target.
tls_iotgt_config() {
    cat > "$TLS_STATE/iotgt.json" <<JSON
{ "hosts": [],
  "ports": [ { "addr": { "adrfam": "ipv4", "traddr": "$3", "trsvcid": "$2",
                         "trtype": "tcp", "tsas": "tls1.3" },
               "portid": 1, "subsystems": [ "$1" ] } ],
  "subsystems": [ { "nqn": "$1", "attr": { "allow_any_host": "1" }, "allowed_hosts": [],
                    "namespaces": [ { "nsid": 1, "enable": 1, "device": { "path": "$4" } } ] } ] }
JSON
    echo "$TLS_STATE/iotgt.json"
}

# tls_report PORT — prove what the IO connections negotiated: a run that
# silently fell back, or compared different ciphers, is worthless.
tls_report() {
    [ "$TLS" = 1 ] || return 0
    local got want=aes-gcm-128
    [ "$TLS_HMAC" != 2 ] || want=aes-gcm-256
    got="$(ini_exec ss -tniH state established "( dport = :$1 )" 2>/dev/null |
        grep -o 'tcp-ulp-tls.*' | grep -oE '(version|cipher|rxconf|txconf): *[^ ]+' |
        paste -sd' \n' - | sort | uniq -c | tr -s ' ')" || true
    [[ $got == *cipher* ]] || fail "TLS=1, but no connection to port $1 uses kernel TLS"
    echo "   kTLS (connections, parameters):$got"
    [ "$(grep -oE 'cipher: *[^ ]+' <<<"$got" | tr -d ' ' | sort -u)" = "cipher:$want" ] ||
        fail "TLS_HMAC=$TLS_HMAC should give $want on every connection to port $1"
}

# tls_teardown — stop the tlshds and drop the keys of this session.
tls_teardown() {
    [ -d "$TLS_STATE" ] || return 0
    local f
    for f in "$TLS_STATE"/tlshd-*.pid; do
        [ -e "$f" ] && [ "$(cat "/proc/$(cat "$f")/comm" 2>/dev/null)" = tlshd ] &&
            kill "$(cat "$f")" 2>/dev/null
    done
    for f in "$TLS_STATE"/key-*; do tls_unlink "$f"; done
    rm -rf "$TLS_STATE"
}
