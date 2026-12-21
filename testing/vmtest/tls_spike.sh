#!/bin/bash
# vmtest-desc: TLS spike (issue #5) — the stock Linux host over NVMe/TCP
#              TLS 1.3 PSK against kernel nvmet, with tlshd started here
# vmtest-requires: root nvme-cli ktls-utils keyutils fio tcpdump tshark
#
# The reference run of the TLS spike: what the stock host sees from kernel
# nvmet, and then from the spike build of iotgt (TLS_SPIKE_TARGETS, see
# "Targets" below). Since issue #18 the iotgt spike switches the socket to
# kTLS after the handshake and serves the connection, so a success case
# means the same for it as for nvmet: connected, namespace visible,
# fio --verify passes. After the cases an iotgt target also gets the
# "record" cases: a crafted TLS client (openssl s_client) sends a non-data
# record, and the target's log says what its receive returned.
#
# Layout. Host and target must not share TLS state, or the failure cases
# cannot be built on one machine:
#   - the target lives in a network namespace of its own, reached over a veth
#     pair. The handshake netlink family is per namespace, so each side gets
#     its own tlshd;
#   - the target's tlshd runs in a session keyring of its own. The server
#     side of tlshd finds the PSK by searching its session keyring for the
#     identity the client offered, and a tlshd that could see the host's keys
#     would find them there too;
#   - the target's keys are in the kernel's `.nvme` keyring (nvmet has no
#     other choice), the host's keys in a keyring of its own. The host names
#     its key with `nvme connect --tls --tls-key=<serial>`: nvme-cli 2.16
#     does not pass `--keyring` on to the kernel.
#
# Cases (argument list = only those cases):
#   sha256       SHA-256 PSK, both sides       -> connects, fio --verify passes
#   sha384       SHA-384 PSK, both sides       -> connects, fio --verify passes
#   sha256-auto  plain `--tls`: the kernel finds the key in `.nvme` itself,
#                as blktests nvme/062 does     -> connects, fio --verify passes
#   unknown-id   PSK only the host has         -> refused
#   wrong-key    same identity, different key  -> refused
#   plaintext    no --tls, port is TLS-only    -> refused
#
# Issue #19 adds, for the failure cases and the 8-byte plaintext check:
#   - targets nvmet_opt and iotgt_opt: a TLS-or-plaintext port (nvmet with
#     treq "not required", the spike with IOTGT_TLS_SPIKE_MODE=optional),
#     where the plaintext case must connect;
#   - the "peek" cases, run after the host cases against nvmet, nvmet_opt,
#     iotgt and iotgt_opt: a crafted client sends nothing, a short first
#     segment, a slow ICReq, a whole and a slow ClientHello, or garbage;
#   - TLS_SPIKE_REPEAT=N: every refused case N more times per target, with a
#     tally of what the host saw and how long the connect took;
#   - iotgt_fin (refuses a plaintext host with FIN, not RST) and iotgt_hold
#     (keeps the socket 12 s after a failed handshake), two experiments;
#   - TLS_SPIKE_STOP_TLSHD=1: the host's tlshd is stopped during each TLS
#     connect, so the host's own handshake timeout decides.
#
# Issue #20 adds two probes:
#   - zero-copy on kTLS. iotgt_zc (--send-zc), iotgt_zc_opt (the same on a
#     TLS-or-plaintext port, so the plaintext host shows SENDMSG_ZC working on
#     plain TCP) and iotgt_zc_tlsoff (--send-zc, turned off for the TLS
#     connections only); iotgt_ring_opt (the receive ring on a
#     TLS-or-plaintext port: retention of write payloads on kTLS next to
#     plain TCP), iotgt_ring_nopad and iotgt_nopad (TLS_RX_EXPECT_NO_PAD).
#     Where --send-zc meets a kTLS socket the success cases run a small read
#     probe (zc_probe) and not fio, because the large reads never complete;
#   - a non-root keyring. iotgt_user runs the target as an ordinary user
#     (TLS_SPIKE_UID, default 1000) with its PSKs in a keyring of that
#     user's own, filled by that user with nvme-cli; iotgt_user_nolink is
#     the same without the link that gives the target possession, and
#     iotgt_user_ml the same as iotgt_user with RLIMIT_MEMLOCK lifted.
#
# For each case the record holds nvme connect's exit status and message,
# whether the controller and the namespace appeared, the host's and the
# target's kernel log lines, both tlshd logs, and the handshake as seen on
# the wire (cipher suites, groups, key shares, alerts). Keys are named by
# their identity only; the last step greps every recorded file for the key
# material and fails the run if any of it is found.
#
# The namespace is a loop device over a tmpfs file: the guest root has no
# O_DIRECT.
set -euo pipefail

. "$(dirname "$0")/../common/vt.sh"
. "$(dirname "$0")/../common/root.sh"
BIN="$(iotgt_top)/target/release/iotgt-nvme"
vt_require_root
vt_require_cmd nvme tlshd keyctl fio tcpdump tshark nsenter ip openssl python3 xxd setpriv

OUTDIR="${VMTEST_DATA_DIR:-/tmp}"
NQN="nqn.2026-12.io.iotgt:tls-spike"
hostid()  { printf '0a0a0a0a-1111-2222-3333-55555555555%d' "$1"; }
hostnqn() { printf 'nqn.2014-08.org.nvmexpress:uuid:%s' "$(hostid "$1")"; }

# ---- the ordinary user of issue #20 ----------------------------------------
# No capability, no supplementary group. Its keyring is linked into its user
# keyring (@u), which outlives the processes that fill it.
USER_UID="${TLS_SPIKE_UID:-1000}"
USER_RING=tls-spike-user
as_user() { setpriv --reuid "$USER_UID" --regid "$USER_UID" --clear-groups --inh-caps=-all --bounding-set=-all "$@"; }
# ukeys CMD...: CMD as that user in a new session keyring that has @u linked,
# which is what makes the keyrings under @u "possessed" (and so writable and
# readable) for CMD. A login session is set up like this by pam_keyinit.
ukeys() { as_user keyctl session - sh -c 'keyctl link @u @s && exec "$@"' sh "$@" 2>&1 | sed '/^Joined session keyring/d'; }
user_targets() { case ",${TLS_SPIKE_TARGETS:-}," in *iotgt_user*) return 0 ;; esac; return 1; }
ULP_PY='import os, socket
ls = socket.socket(); ls.bind(("127.0.0.1", 0)); ls.listen(1)
c = socket.create_connection(ls.getsockname()); a, _ = ls.accept()
try:
    a.setsockopt(socket.IPPROTO_TCP, 31, b"tls")
    print("ok")
except OSError as e:
    print(e)'
# What that user can do before anything is set up for it, in the state the
# guest's --exec shell is in: no session keyring, no nvme or tls module
# loaded. Runs before the script re-executes itself in a session keyring.
nosession_probe() {
	local ring="$USER_RING-nosession" o
	echo "modules loaded at boot: nvme_keyring $(lsmod | grep -c '^nvme_keyring ' || true), tls $(lsmod | grep -c '^tls ' || true) (0 = not loaded)"
	o=$(head -c 32 /dev/urandom | as_user keyctl padd psk tls-spike-probe @u 2>&1 >/dev/null) || true
	echo "uid $USER_UID, add a 'psk' key before nvme-keyring is loaded: ${o:-ok}"
	echo "uid $USER_UID, setsockopt(TCP_ULP, \"tls\") before the tls module is loaded: $(as_user python3 -c "$ULP_PY" 2>&1)"
	modprobe nvme-keyring
	echo "uid 0, the same setsockopt: $(python3 -c "$ULP_PY" 2>&1); tls module loaded now: $(lsmod | grep -c '^tls ' || true)"
	echo "uid $USER_UID, the same setsockopt with the module loaded: $(as_user python3 -c "$ULP_PY" 2>&1)"
	o=$(head -c 32 /dev/urandom | as_user keyctl padd psk tls-spike-probe @u 2>&1 >/dev/null) || true
	echo "uid $USER_UID, add a 'psk' key with nvme-keyring loaded: ${o:-ok}"
	as_user keyctl purge psk tls-spike-probe >/dev/null 2>&1 || true
	echo "uid $USER_UID, .nvme: $(as_user keyctl describe %:.nvme 2>&1 || true) (root sees: $(grep ' \.nvme' /proc/keys | awk '{ print "perm " $5 " uid " $6 }'))"
	echo "uid $USER_UID, no session keyring of its own; keyctl show @s gives: $(as_user keyctl show @s 2>&1 | awk 'NR == 2 { print $NF }')"
	o=$(as_user keyctl newring "$ring" @u 2>&1) && o="ok" || true
	echo "uid $USER_UID, keyctl newring $ring @u: $o"
	o=$(as_user nvme gen-tls-key --keyring="$ring" --hostnqn="$(hostnqn 0)" --subsysnqn="$NQN" --hmac=1 --identity=1 --insert 2>&1 | grep -v 'NVMeTLSkey-1:' | tr '\n' ' ') || true
	echo "uid $USER_UID, nvme gen-tls-key --keyring=$ring --insert: $o"
	as_user keyctl unlink "%:$ring" @u >/dev/null 2>&1 || true
}

# The guest's --exec shell has no session keyring of its own (it falls back
# to root's user-session keyring), and in that state a new keyring can be
# created but not written to: nvme-cli's key insert fails with EACCES. So
# the whole script runs in a fresh session keyring.
if [ -z "${TLS_SPIKE_SESSION:-}" ]; then
	! user_targets || nosession_probe > "$OUTDIR/tls_spike_nosession.txt" 2>&1
	export TLS_SPIKE_SESSION=1
	exec keyctl session tls-spike "$0" "$@"
fi

RESULT="$OUTDIR/tls_spike_result.txt"
: > "$RESULT"
log()  { printf '%s\n' "$*" | tee -a "$RESULT"; }
fail() { log "[tls-spike] RESULT: FAIL ($*)"; exit 1; }

CFG=/sys/kernel/config/nvmet
NS=tls-spike-tgt
HOST_IP=10.99.0.1
TGT_IP=10.99.0.2
PORT=4420
HOST_RING=tls-spike-host
WORK=$(mktemp -d /tmp/tls-spike.XXXX)
IFS=', ' read -r -a TARGETS <<<"${TLS_SPIKE_TARGETS:-nvmet}"
ONLY=("$@")

tgt()     { nsenter --net="/run/netns/$NS" "$@"; }

# name | host index | mode | what must happen
#   tls: --tls --tls-key=<the host's key>; auto: --tls alone; plain: no TLS
CASES=(
	"sha256|0|tls|connected"
	"sha384|1|tls|connected"
	"sha256-auto|0|auto|connected"
	"unknown-id|2|tls|refused"
	"wrong-key|3|tls|refused"
	"plaintext|0|plain|refused"
)

TLSHD_HOST_PID="" TLSHD_TGT_PID="" LOOP="" NVMET_PORTDIR="" TCPDUMP_PID="" IOTGT_PID="" IOTGT_NAME=""
AS=()		# prefix for the key commands: empty (root) or (ukeys)
ZC_PENDING=()	# reads of zc_probe that had no answer; they end at disconnect
SECRETS=()	# key material, only ever used by leak_check
HOSTKEY=()	# HOSTKEY[i]: serial of host i's key in $HOST_RING

# ---- cleanup -----------------------------------------------------------
nvmet_down() {
	set +e
	[ -n "$NVMET_PORTDIR" ] && { rm -f "$NVMET_PORTDIR/subsystems/$NQN"; rmdir "$NVMET_PORTDIR" 2>/dev/null; }
	NVMET_PORTDIR=""
	if [ -d "$CFG/subsystems/$NQN" ]; then
		echo 0 > "$CFG/subsystems/$NQN/namespaces/1/enable" 2>/dev/null
		rmdir "$CFG/subsystems/$NQN/namespaces/1" 2>/dev/null
		rmdir "$CFG/subsystems/$NQN" 2>/dev/null
	fi
	[ -n "$TLSHD_TGT_PID" ] && { kill "$TLSHD_TGT_PID" 2>/dev/null; wait "$TLSHD_TGT_PID" 2>/dev/null; }
	TLSHD_TGT_PID=""
	set -e
}
cleanup() {
	set +e
	nvme disconnect -n "$NQN" >/dev/null 2>&1
	[ -n "$TCPDUMP_PID" ] && kill "$TCPDUMP_PID" 2>/dev/null
	nvmet_down
	iotgt_down
	[ -n "$TLSHD_HOST_PID" ] && kill "$TLSHD_HOST_PID" 2>/dev/null
	[ -n "$LOOP" ] && losetup -d "$LOOP" 2>/dev/null
	ip link del tls-h 2>/dev/null
	ip netns del "$NS" 2>/dev/null
	keyctl clear %:.nvme 2>/dev/null
	as_user keyctl unlink "%:$USER_RING" @u >/dev/null 2>&1 || true
	rm -rf "$WORK"
}
trap cleanup EXIT

# ---- tlshd -------------------------------------------------------------
# /proc/net/netlink: Eth 16 is NETLINK_GENERIC, column 4 the Groups mask.
# The Pid column is the netlink port id, which libnl does not set to the
# process id, so the sockets are only counted.
NL_GROUPS='$2 == 16 && $4 != "00000000" { n++ } END { print n + 0 }'
# tlshd_start NAME LOGFILE [PREFIX...]: start tlshd, then wait until it is
# ready. With PREFIX (`tgt`) it runs in the target's namespace and in a new
# session keyring; without, in this script's session keyring, where it can
# read the host's keys. Sets TLSHD_PID.
#
# Ready means: it has joined the "tlshd" multicast group of the handshake
# netlink family. Before that the kernel's upcall finds no listener and the
# connect fails with -ESRCH. tlshd has no readiness notification, but with
# `-s` it writes to stderr, and the first line it logs after joining the
# group is "Kernel capabilities: ..." (tlshd_genl_dispatch: add_membership,
# then tlshd_detect_kernel_caps). That line is the signal waited for here;
# the group membership is then confirmed in /proc/net/netlink, where the
# count of generic netlink sockets with a non-zero Groups mask goes up by one.
tlshd_start() {
	local name="$1" logf="$2" i before after ses=()
	shift 2
	[ $# = 0 ] || ses=(keyctl session "tlshd-$name")
	before=$("$@" awk "$NL_GROUPS" /proc/net/netlink)
	cat > "$WORK/tlshd.conf" <<-'CONF'
	[debug]
	loglevel=1
	tls=0
	nl=0

	[authenticate]
	CONF
	: > "$logf"
	"$@" "${ses[@]}" "$(command -v tlshd)" -s -c "$WORK/tlshd.conf" >"$logf" 2>&1 &
	TLSHD_PID=$!
	for i in $(seq 1 100); do
		kill -0 "$TLSHD_PID" 2>/dev/null || { cat "$logf"; fail "tlshd ($name) exited at startup"; }
		grep -q 'Kernel capabilities:' "$logf" && break
		sleep 0.1
	done
	grep -q 'Kernel capabilities:' "$logf" || { cat "$logf"; fail "tlshd ($name) not ready after 10 s"; }
	after=$("$@" awk "$NL_GROUPS" /proc/net/netlink)
	log "[tls-spike] tlshd ($name) ready after ~$((i * 100)) ms: pid $TLSHD_PID; generic netlink sockets with a group membership in its namespace: $before before, $after after"
	log "[tls-spike] tlshd ($name): $(grep 'Kernel capabilities:' "$logf" | sed 's/^.*Kernel capabilities:/Kernel capabilities:/')"
}

# ---- keys --------------------------------------------------------------
# No key is ever printed: nvme-cli's output is captured, and only the
# "Inserted TLS key" line and the identity (the key's description) are shown.
#
# gen_key RING HOSTIDX HMAC IDVER: a new random PSK for (host, subsystem),
# inserted into RING. Leaves the interchange key in GENKEY.
gen_key() {
	local ring="$1" hi="$2" hmac="$3" ver="$4" out
	[ ${#AS[@]} = 0 ] || log "[tls-spike] as uid $USER_UID:"
	log "[tls-spike] + nvme gen-tls-key --keyring=$ring --hostnqn=<host$hi> --subsysnqn=$NQN --hmac=$hmac --identity=$ver --insert"
	out=$("${AS[@]}" nvme gen-tls-key --keyring="$ring" --hostnqn="$(hostnqn "$hi")" --subsysnqn="$NQN" \
		--hmac="$hmac" --identity="$ver" --insert 2>&1) ||
		fail "gen-tls-key failed for host$hi in $ring: $(grep -v 'NVMeTLSkey-1:' <<<"$out" | tr '\n' ' ')"
	GENKEY=$(grep -o 'NVMeTLSkey-1:[^[:space:]]*' <<<"$out" | head -1)
	[ -n "$GENKEY" ] || fail "gen-tls-key printed no interchange key"
	SECRETS+=("$GENKEY")
	log "[tls-spike]   $(grep -i 'inserted' <<<"$out" || echo 'no "Inserted" line')"
	GENSERIAL=$((16#$(sed -n 's/^Inserted TLS key //p' <<<"$out")))
}
# put_key RING HOSTIDX IDVER KEY: insert an existing interchange key.
put_key() {
	local ring="$1" hi="$2" ver="$3" key="$4" out
	[ ${#AS[@]} = 0 ] || log "[tls-spike] as uid $USER_UID:"
	log "[tls-spike] + nvme check-tls-key --keyring=$ring --hostnqn=<host$hi> --subsysnqn=$NQN --identity=$ver --keydata=<the key above> --insert"
	out=$("${AS[@]}" nvme check-tls-key --keyring="$ring" --hostnqn="$(hostnqn "$hi")" --subsysnqn="$NQN" \
		--identity="$ver" --keydata="$key" --insert 2>&1) ||
		fail "check-tls-key failed for host$hi in $ring: $(grep -v 'NVMeTLSkey-1:' <<<"$out" | tr '\n' ' ')"
	log "[tls-spike]   $(grep -i 'inserted' <<<"$out" || echo 'no "Inserted" line')"
	PUTSERIAL=$((16#$(sed -n 's/^Inserted TLS key //p' <<<"$out")))
}
# ring_list RING-SPEC LABEL: the identities in a keyring, and remember each
# key's bytes (hex and base64) for leak_check.
ring_list() {
	local id desc
	log "[tls-spike] keyring $2 holds:"
	for id in $("${AS[@]}" keyctl rlist "$1"); do
		desc=$("${AS[@]}" keyctl rdescribe "$id")
		log "    $(printf '%08x' "$id")  ${desc%%;*}  perm $(cut -d';' -f4 <<<"$desc") uid $(cut -d';' -f2 <<<"$desc")  ${desc##*;}"
		SECRETS+=("$("${AS[@]}" keyctl pipe "$id" | xxd -p -c 256)" "$("${AS[@]}" keyctl pipe "$id" | base64 -w0)")
	done
}
leak_check() {
	local s f n=0
	for f in "$RESULT" "$WORK"/*.log "$WORK"/*.out "$WORK"/*.txt "$WORK"/*.kmsg "$WORK"/*.err; do
		[ -f "$f" ] || continue
		n=$((n + 1))
		for s in "${SECRETS[@]}"; do
			[ ${#s} -ge 32 ] || continue
			! grep -qF -- "$s" "$f" || fail "key material found in $(basename "$f")"
		done
	done
	dmesg > "$WORK/dmesg.all"
	for s in "${SECRETS[@]}"; do
		[ ${#s} -ge 32 ] || continue
		! grep -qF -- "$s" "$WORK/dmesg.all" || fail "key material found in the kernel log"
	done
	log "[tls-spike] leak check: ${#SECRETS[@]} key strings (interchange, raw hex, raw base64) searched in $n recorded files and the kernel log: none found"
}

# ---- host-side observation ----------------------------------------------
nvme_ctrl() {	# controller name (nvmeN) for $NQN, if any
	local d
	for d in /sys/class/nvme/nvme*; do
		[ -e "$d/subsysnqn" ] && [ "$(cat "$d/subsysnqn")" = "$NQN" ] && { basename "$d"; return 0; }
	done
	return 1
}
# kmsg_section TAG MARKER: the kernel log after the line "TAG MARKER", up to
# the next line that starts with "TAG ".
kmsg_section() {
	dmesg -t | awk -v start="$1 $2" -v pfx="$1 " '
		on && index($0, pfx) == 1 { on = 0; seen = 1 }
		!seen && $0 == start { on = 1; next }
		on'
}
# Normalized so two targets can be compared: controller number and key
# serials differ from run to run.
norm() { sed -E 's/cntlid=[0-9]+/cntlid=N/; s/nvme[0-9]+(n[0-9]+)?/nvmeX\1/g; s/key(id)? [0-9a-f]{6,8}/key <serial>/g; s/PSK [0-9a-f]{6,8}/PSK <serial>/g'; }

capture_start() {
	rm -f "$WORK/case.pcap"
	# -c: the first packets hold every handshake; fio's data is not needed.
	tcpdump -Z root -i tls-h -U -c 400 -w "$WORK/case.pcap" "tcp port $PORT" >"$WORK/tcpdump.err" 2>&1 &
	TCPDUMP_PID=$!
	for _ in $(seq 1 50); do grep -q 'listening on' "$WORK/tcpdump.err" && break; sleep 0.1; done
}
capture_stop() {
	sleep 0.5
	kill "$TCPDUMP_PID" 2>/dev/null || true
	wait "$TCPDUMP_PID" 2>/dev/null || true
	TCPDUMP_PID=""
	# TLS_SPIKE_KEEP_PCAP=1 keeps the capture (handshakes and encrypted
	# records; no key log is ever written) beside the result file.
	[ -z "${TLS_SPIKE_KEEP_PCAP:-}" ] || cp "$WORK/case.pcap" "$OUTDIR/tls_spike_$1.pcap" 2>/dev/null || true
}
# wire_summary: the first ClientHello and its answer, and every cleartext
# alert. Only public handshake fields; a TLS 1.3 alert sent after the
# ServerHello is encrypted and shows up as application data.
wire_summary() {
	local ts=(tshark -r "$WORK/case.pcap" -d "tcp.port==$PORT,tls" -o tcp.desegment_tcp_streams:TRUE)
	[ -s "$WORK/case.pcap" ] || { echo "  (no capture)"; return 0; }
	echo "  TLS ClientHellos: $("${ts[@]}" -Y 'tls.handshake.type == 1' 2>/dev/null | wc -l), ServerHellos: $("${ts[@]}" -Y 'tls.handshake.type == 2' 2>/dev/null | wc -l)"
	# GnuTLS shuffles the extension order, so the types are sorted; the
	# groups are printed in hex, in the order offered.
	"${ts[@]}" -Y 'tls.handshake.type == 1' -T fields -E separator='|' -E aggregator=' ' \
		-e tls.handshake.ciphersuite -e tls.handshake.extensions_supported_group \
		-e tls.handshake.extensions_key_share_group -e tls.extension.psk_ke_mode \
		-e tls.handshake.extensions.supported_version -e tls.handshake.extension.type \
		-e tls.handshake.extensions.psk.identities.length 2>/dev/null |
		awk -F'|' '{
			n = split($3, g, " "); ks = ""
			for (i = 1; i <= n; i++) ks = ks sprintf("%s0x%04x", i > 1 ? " " : "", g[i])
			n = split($6, e, " "); ex = ""
			for (i = 1; i <= n; i++) for (j = i + 1; j <= n; j++) if (e[j] + 0 < e[i] + 0) { x = e[i]; e[i] = e[j]; e[j] = x }
			for (i = 1; i <= n; i++) ex = ex (i > 1 ? " " : "") e[i]
			print "  ClientHello cipher suites: " $1; print "  ClientHello supported_groups: " $2
			print "  ClientHello key_share groups: " ks; print "  ClientHello psk_key_exchange_modes: " $4
			print "  ClientHello supported_versions: " $5; print "  ClientHello extension types (sorted): " ex
			print "  ClientHello pre_shared_key identities length: " $7 " bytes"
		}' | sort | uniq -c | sed -E 's/^ *([0-9]+) (.*)$/\2  (x\1)/'
	"${ts[@]}" -Y 'tls.handshake.type == 2' -T fields -E separator='|' -E aggregator=' ' \
		-e tls.handshake.ciphersuite -e tls.handshake.extensions_key_share_group \
		-e tls.handshake.extensions_key_share_selected_group \
		-e tls.handshake.extensions.psk.identity.selected -e _ws.col.Info 2>/dev/null |
		awk -F'|' '{ printf "  ServerHello: cipher suite %s, key_share group %s, HelloRetryRequest selected group %s, selected PSK index %s  [%s]\n",
			$1, ($2 == "" ? "-" : sprintf("0x%04x", $2)), ($3 == "" ? "-" : sprintf("0x%04x", $3)), ($4 == "" ? "-" : $4), $5 }' |
		sort | uniq -c | sed -E 's/^ *([0-9]+) (.*)$/\2  (x\1)/'
	"${ts[@]}" -Y 'tls.alert_message' -T fields -E separator='|' \
		-e ip.src -e tls.alert_message.level -e tls.alert_message.desc 2>/dev/null | sort | uniq -c |
		awk '{ split($2, f, "|"); print "  cleartext alert x" $1 ": from " f[1] " level " f[2] " description " f[3] }'
	# The first frames that carry data or end the connection, as tshark names
	# them (qid 0's connection is the first in the capture).
	echo "  first frames of the first connection:"
	"${ts[@]}" -Y 'tcp.stream == 0 && (tcp.len > 0 || tcp.flags.fin == 1 || tcp.flags.reset == 1)' \
		-T fields -E separator='|' -e ip.src -e tcp.len -e _ws.col.Protocol -e _ws.col.Info 2>/dev/null | head -8 |
		awk -F'|' -v h="$HOST_IP" '{ sub(/ Seq=.*/, "", $4); printf "    %s len %s: %s %s\n", ($1 == h ? "host  " : "target"), $2, $3, $4 }'
	echo "  TCP: $("${ts[@]}" -Y 'tcp.flags.reset == 1' 2>/dev/null | wc -l) RST, $("${ts[@]}" -Y 'tcp.flags.fin == 1' 2>/dev/null | wc -l) FIN segments in the capture"
}

fio_verify() {
	fio --name=verify --filename="$1" --rw=write --bsrange=4k-128k --iodepth=16 --numjobs=2 \
		--ioengine=io_uring --direct=1 --size=16m --offset_increment=16m \
		--verify=crc32c --verify_fatal=1 --verify_backlog=64 --group_reporting \
		>"$WORK/fio.out" 2>&1
}

# Issue #20. Where --send-zc meets a kTLS socket fio cannot be used: a read
# whose response is sent with SENDMSG_ZC never completes (the target's send
# fails, the connection drops, the host reconnects and retries, for ever),
# and a direct read that is waiting cannot be killed. So: eight 128k direct
# reads, well above the sender's zero-copy threshold (12288 bytes of payload
# per PDU on average), given 8 s. A read with no answer is left running; it
# ends when the controller is disconnected. (Reads below the threshold
# cannot be probed apart: the host's own reads of a new namespace, the
# partition scan and udev, already include large ones, and after the first
# of those the host waits 10 s before it reconnects.)
zc_tls() { case "$1" in iotgt_zc|iotgt_zc_opt) [ "$2" != plain ] ;; *) return 1 ;; esac; }
zc_read() {	# DEV BS COUNT HALF-SECONDS -> ZC_RES
	local pid i
	dd if="$1" of=/dev/null bs="$2" count="$3" iflag=direct >/dev/null 2>"$WORK/dd.err" &
	pid=$!
	for i in $(seq 1 "$4"); do kill -0 "$pid" 2>/dev/null || break; sleep 0.5; done
	if kill -0 "$pid" 2>/dev/null; then
		ZC_PENDING+=("$pid")
		ZC_RES="no answer in $(($4 / 2)) s"
	elif wait "$pid"; then ZC_RES=ok
	else ZC_RES="error ($(tail -1 "$WORK/dd.err"))"
	fi
}
zc_probe() {	# DEV -> ZC_RES
	zc_read "$1" 128k 8 16
	ZC_RES="zc-probe: 8 x 128k direct reads: $ZC_RES"
}

# run_case TARGET NAME HOSTIDX MODE: one connect. Writes the full record to
# $WORK/<target>.<name>.txt and the comparable part to .cmp.
run_case() {
	local t="$1" name="$2" hi="$3" mode="$4"
	local out="$WORK/$t.$name.txt" tag="tls-spike-$t-$name" rc ctrl=no ns=no fio=- cname="" dev="" sysfs="-"
	local args=() hoff toff t0 t1 pending=0 p
	[ "$mode" = tls ] && args+=(--tls --tls-key="${HOSTKEY[$hi]}")
	[ "$mode" = auto ] && args+=(--tls)
	hoff=$(stat -c %s "$WORK/tlshd-host.log")
	toff=0; [ -f "$WORK/tlshd-$t.log" ] && toff=$(stat -c %s "$WORK/tlshd-$t.log")
	local ioff=0; [ -f "$WORK/$t.log" ] && ioff=$(stat -c %s "$WORK/$t.log")
	capture_start
	echo "$tag begin" > /dev/kmsg
	# TLS_SPIKE_STOP_TLSHD=1: the host's tlshd is stopped during the connect,
	# so nothing answers the kernel's upcall and the host's own
	# tls_handshake_timeout ends the handshake, whatever the target does.
	[ -z "${TLS_SPIKE_STOP_TLSHD:-}" ] || [ "$mode" = plain ] || kill -STOP "$TLSHD_HOST_PID"
	t0=$(date +%s.%N)
	set +e
	timeout 90 nvme connect -vvv -t tcp -a "$TGT_IP" -s "$PORT" -n "$NQN" -i 4 \
		--hostnqn="$(hostnqn "$hi")" --hostid="$(hostid "$hi")" "${args[@]}" \
		>"$WORK/connect.out" 2>&1
	rc=$?
	set -e
	t1=$(date +%s.%N)
	[ -z "${TLS_SPIKE_STOP_TLSHD:-}" ] || kill -CONT "$TLSHD_HOST_PID"
	sleep 1
	if cname=$(nvme_ctrl); then
		ctrl=yes
		sysfs="tls_mode=$(cat "/sys/class/nvme/$cname/tls_mode" 2>/dev/null || echo absent)"
		sysfs+=", tls_key $([ -n "$(cat "/sys/class/nvme/$cname/tls_key" 2>/dev/null)" ] && echo set || echo absent)"
		sysfs+=", state=$(cat "/sys/class/nvme/$cname/state" 2>/dev/null)"
		for _ in $(seq 1 20); do
			dev=$(ls "/sys/class/nvme/$cname" 2>/dev/null | grep -E "^nvme[0-9]+(c[0-9]+)?n[0-9]+$" | head -1 || true)
			[ -n "$dev" ] && break
			sleep 0.5
		done
		# nvme0c0n1 (multipath path node) -> the nvme0n1 block device
		dev=$(sed -E 's/c[0-9]+n/n/' <<<"$dev")
		if [ -n "$dev" ] && [ -b "/dev/$dev" ]; then
			ns=yes
			if zc_tls "$t" "$mode"; then zc_probe "/dev/$dev"; fio=$ZC_RES
			elif fio_verify "/dev/$dev"; then fio=pass; else fio=FAIL; fi
		fi
	fi
	nvme disconnect -n "$NQN" >/dev/null 2>&1 || true
	for _ in $(seq 1 40); do nvme_ctrl >/dev/null || break; sleep 0.25; done
	nvme_ctrl >/dev/null && fail "$t $name: controller did not go away"
	for _ in $(seq 1 40); do
		pending=0
		for p in "${ZC_PENDING[@]}"; do ! kill -0 "$p" 2>/dev/null || pending=1; done
		[ "$pending" = 1 ] || break
		sleep 0.25
	done
	[ "$pending" = 0 ] || fail "$t $name: a read of zc_probe did not end at disconnect"
	ZC_PENDING=()
	echo "$tag end" > /dev/kmsg
	capture_stop "$t-$name"
	kmsg_section "$tag" begin > "$WORK/$t.$name.kmsg"
	{
		echo "connect exit status: $rc"
		# -vvv adds the option string given to the kernel and the errno text.
		echo "connect options: $(sed -n "s/^connect ctrl, '\\(.*\\)'\$/\\1/p" "$WORK/connect.out" | sed -E 's/tls_key=0x[0-9a-f]+/tls_key=<serial>/')"
		echo "connect message: $(grep -vE "^(kernel supports|connect ctrl, ')" "$WORK/connect.out" | tr '\n' ' ' | norm)"
		echo "controller appeared: $ctrl"
		echo "controller sysfs: $sysfs"
		echo "namespace appeared: $ns"
		echo "fio --verify: $fio"
		echo "host kernel log:"
		grep -E '^(nvme nvme[0-9]+|nvme_tcp|nvme|nvme_fabrics|nvme_keyring): ' "$WORK/$t.$name.kmsg" | norm | sed 's/^/  /' || true
	} > "$out.cmp"
	{
		cat "$out.cmp"
		echo "connect took: $(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.2f s", b - a }')"
		# From the kernel log's timestamps: "start TLS" to "handshake done".
		echo "queue 0 handshake took: $(dmesg | awk -v start="$tag begin" '
			index($0, start) { on = 1 }
			on && /queue 0: start TLS/ && !a { a = $0; sub(/^\[ */, "", a); sub(/\].*/, "", a) }
			on && a && /nvme nvme[0-9]+: queue 0: TLS handshake done/ && !b { b = $0; sub(/^\[ */, "", b); sub(/\].*/, "", b) }
			END { if (a && b) printf "%.0f ms", (b - a) * 1000; else print "-" }')"
		echo "target kernel log:"
		grep -E '^nvmet' "$WORK/$t.$name.kmsg" | norm | sort | uniq -c | sed 's/^ */  x/' || true
		echo "other kernel log lines:"
		grep -vE '^(nvmet|(nvme nvme[0-9]+|nvme_tcp|nvme|nvme_fabrics|nvme_keyring): )' "$WORK/$t.$name.kmsg" | norm | sort | uniq -c | sed 's/^ */  x/' || true
		echo "host tlshd log:"
		tail -c "+$((hoff + 1))" "$WORK/tlshd-host.log" | sed -E 's/^tlshd\[[0-9]+\]: //' | sort | uniq -c | sed 's/^ */  x/'
		if [ -f "$WORK/tlshd-$t.log" ]; then
			echo "target tlshd log:"
			tail -c "+$((toff + 1))" "$WORK/tlshd-$t.log" | sed -E 's/^tlshd\[[0-9]+\]: //' | sort | uniq -c | sed 's/^ */  x/'
		fi
		if [ -f "$WORK/$t.log" ]; then
			# The spike's own lines: mechanism, identity, cipher suite,
			# group, HelloRetryRequest, time from accept to done.
			echo "target s2n log:"
			tail -c "+$((ioff + 1))" "$WORK/$t.log" | sed -E 's/\x1b\[[0-9;]*m//g' | grep -E 'tls-spike|connection setup failed|ERROR|panicked' |
				sed -E 's/^[0-9TZ:.-]+ +//; s/^/  /' || true
		fi
		echo "on the wire:"
		wire_summary
	} > "$out"
}

# ---- Targets -------------------------------------------------------------
# A target is a pair of functions, <name>_up and <name>_down. <name>_up must
# leave a TLS-only NVMe/TCP listener for $NQN on $TGT_IP:$PORT inside the
# namespace $NS (run it with `tgt ...`), backed by $LOOP, with its PSKs taken
# from the `.nvme` keyring. A target that needs a tlshd of its own starts it
# with `tlshd_start <name> "$WORK/tlshd-<name>.log" tgt`.

# Kernel nvmet: tsas tls1.3 turns treq into "required", so the port is
# TLS-only. The listener socket is created in the namespace of the process
# that writes the subsystem symlink.
nvmet_up() { nvmet_start nvmet; }
# nvmet_opt: treq "not required" with tsas tls1.3, a TLS-or-plaintext port:
# nvmet peeks at the first 8 bytes and serves an ICReq in plaintext.
nvmet_opt_up()   { nvmet_start nvmet_opt "not required"; }
nvmet_opt_down() { nvmet_down; }
nvmet_start() {
	local sub="$CFG/subsystems/$NQN" id name="$1" treq="${2:-}"
	tlshd_start "$name" "$WORK/tlshd-$name.log" tgt
	TLSHD_TGT_PID=$TLSHD_PID
	mkdir "$sub"
	echo 1 > "$sub/attr_allow_any_host"
	mkdir "$sub/namespaces/1"
	echo -n "$LOOP" > "$sub/namespaces/1/device_path"
	echo 1 > "$sub/namespaces/1/enable"
	for id in $(seq 1 99); do [ -e "$CFG/ports/$id" ] || { NVMET_PORTDIR="$CFG/ports/$id"; break; }; done
	mkdir "$NVMET_PORTDIR"
	echo tcp > "$NVMET_PORTDIR/addr_trtype"		# first: it clears tsas
	echo ipv4 > "$NVMET_PORTDIR/addr_adrfam"
	echo "$TGT_IP" > "$NVMET_PORTDIR/addr_traddr"
	echo "$PORT" > "$NVMET_PORTDIR/addr_trsvcid"
	echo tls1.3 > "$NVMET_PORTDIR/addr_tsas"
	[ -z "$treq" ] || echo "$treq" > "$NVMET_PORTDIR/addr_treq"
	tgt ln -s "$sub" "$NVMET_PORTDIR/subsystems/$NQN"
	log "[tls-spike] $name port: tsas=$(cat "$NVMET_PORTDIR/addr_tsas") treq=$(cat "$NVMET_PORTDIR/addr_treq")"
}

# The spike build of iotgt (issue #17): TLS-only when IOTGT_TLS_SPIKE names
# how the PSK is selected by the offered identity. It needs no tlshd: s2n
# does the handshake in the target, with the PSK read from `.nvme`. One
# target name per mechanism, so they can be run side by side:
#   iotgt         pskcb: s2n's PSK selection callback
#   iotgt_chello  s2n's client-hello callback appends the offered identity's PSK
#   iotgt_append  every PSK of .nvme appended before the handshake
#   iotgt_safe    as chello, through the safe s2n-tls crate only
#   iotgt_hrr     pskcb with a policy that has only secp384r1 and only
#                 AES-256-GCM: forces a HelloRetryRequest (SHA-384 PSK only)
#   iotgt_hrr_chello  the same policy with the client-hello callback
#   iotgt_nolink  pskcb without linking .nvme into the process keyring: the
#                 key is found but cannot be read, so every case is refused
iotgt_start() {
	local name="$1" mech="$2" policy="${3:-}" env extra=() pre=()
	env=(IOTGT_TLS_SPIKE="$mech" NO_COLOR=1)
	case "$name" in
	# the receive ring (multishot RECV from a provided-buffer ring) on
	# every queue, the admin queue included
	iotgt_ring) extra=(--recv-buf-mb 4); env+=(IOTGT_TLS_SPIKE_ADMIN_RING=1) ;;
	# wait before the kTLS switch, so the host's ICReq record is already
	# in the socket when TLS_RX is set
	iotgt_late) env+=(IOTGT_TLS_SPIKE_PRE_KTLS_MS=200) ;;
	# issue #19: a TLS-or-plaintext port; an ICReq goes on in plaintext
	iotgt_opt)  env+=(IOTGT_TLS_SPIKE_MODE=optional) ;;
	# refuse a plaintext host with a FIN (the ICReq read first), not an RST
	iotgt_fin)  env+=(IOTGT_TLS_SPIKE_REFUSE=fin) ;;
	# keep the socket open 12 s after a failed handshake: longer than the
	# host's tls_handshake_timeout
	iotgt_hold) env+=(IOTGT_TLS_SPIKE_FAIL_HOLD_MS=12000) ;;
	# issue #20, zero-copy send (SENDMSG_ZC): on a TLS-only port; on a
	# TLS-or-plaintext port; and there with zero-copy off for TLS only
	iotgt_zc)        extra=(--send-zc) ;;
	iotgt_zc_opt)    extra=(--send-zc); env+=(IOTGT_TLS_SPIKE_MODE=optional) ;;
	iotgt_zc_tlsoff) extra=(--send-zc); env+=(IOTGT_TLS_SPIKE_MODE=optional IOTGT_TLS_SPIKE_ZC=tls-off) ;;
	# issue #20, the receive ring: kTLS and plain TCP on one port; and
	# with TLS_RX_EXPECT_NO_PAD (ring and classic)
	iotgt_ring_opt)   extra=(--recv-buf-mb 4); env+=(IOTGT_TLS_SPIKE_ADMIN_RING=1 IOTGT_TLS_SPIKE_MODE=optional) ;;
	iotgt_ring_nopad) extra=(--recv-buf-mb 4); env+=(IOTGT_TLS_SPIKE_ADMIN_RING=1 IOTGT_TLS_SPIKE_RX_NO_PAD=1) ;;
	iotgt_nopad)      env+=(IOTGT_TLS_SPIKE_RX_NO_PAD=1) ;;
	# issue #20, the non-root keyring: the target as the ordinary user,
	# its PSKs in that user's keyring. The loop device is given to the
	# user; the port (4420) is not a privileged one.
	iotgt_user*)
		env+=(IOTGT_TLS_SPIKE_KEYRING="$USER_RING")
		[ "$name" != iotgt_user_nolink ] || env+=(IOTGT_TLS_SPIKE_NO_LINK=1)
		chown "$USER_UID" "$LOOP"
		# The control socket defaults to $XDG_RUNTIME_DIR, which is root's
		# here; the user needs a path of its own.
		extra=(--control-socket "/tmp/tls-spike-$name.sock")
		pre=(setpriv --reuid "$USER_UID" --regid "$USER_UID" --clear-groups --inh-caps=-all --bounding-set=-all)
		# iotgt_user_ml: the same with no RLIMIT_MEMLOCK. io_uring charges
		# registered buffers to it for a user without CAP_IPC_LOCK.
		[ "$name" != iotgt_user_ml ] || pre=(prlimit --memlock=unlimited:unlimited "${pre[@]}")
		log "[tls-spike] $name: runs as uid $(as_user id -u) gid $(as_user id -g) groups $(as_user id -G), capabilities: $(as_user grep -E '^Cap(Eff|Bnd)' /proc/self/status | tr -s '\t\n' ' '), memlock limit $([ "$name" = iotgt_user_ml ] && echo unlimited || as_user sh -c 'ulimit -l') (KiB), $LOOP now owned by uid $(stat -c %u "$LOOP")"
		;;
	esac
	[ "$name" != iotgt_nolink ] || env+=(IOTGT_TLS_SPIKE_NO_LINK=1)
	[ -x "$BIN" ] || fail "$BIN missing (build on host: cargo build --release)"
	[ -z "$policy" ] || env+=(IOTGT_TLS_SPIKE_POLICY="$policy")
	# nsenter is run directly, not through tgt(): a function put in the
	# background runs in a subshell, and $! would be that subshell.
	# `keyctl session`: a session keyring of its own, as for nvmet's tlshd,
	# so the target cannot reach the host's keys (or `.nvme`) through this
	# script's session keyring.
	nsenter --net="/run/netns/$NS" "${pre[@]}" keyctl session "tgt-$name" env "${env[@]}" "$BIN" --transport tcp --listen "$TGT_IP:$PORT" --subsys-nqn "$NQN" \
		--backend "$LOOP" --io-threads 4 "${extra[@]}" >"$WORK/$name.log" 2>&1 &
	IOTGT_PID=$!
	for _ in $(seq 1 60); do grep -q "listening on" "$WORK/$name.log" 2>/dev/null && break; sleep 0.25; done
	grep -q "listening on" "$WORK/$name.log" || { cat "$WORK/$name.log"; fail "$name never listened"; }
	log "[tls-spike] $name: iotgt-nvme pid $IOTGT_PID, IOTGT_TLS_SPIKE=$mech${policy:+, policy $policy}${extra:+, ${extra[*]}}"
	IOTGT_NAME=$name
	uring_hist_start
	tgt cat /proc/net/tls_stat > "$WORK/tls_stat.before" 2>/dev/null || true
}
iotgt_ring_up()   { iotgt_start iotgt_ring pskcb; }
iotgt_ring_down() { iotgt_down; }
iotgt_late_up()   { iotgt_start iotgt_late pskcb; }
iotgt_late_down() { iotgt_down; }
iotgt_opt_up()    { iotgt_start iotgt_opt pskcb; }
iotgt_opt_down()  { iotgt_down; }
iotgt_fin_up()    { iotgt_start iotgt_fin pskcb; }
iotgt_fin_down()  { iotgt_down; }
iotgt_hold_up()   { iotgt_start iotgt_hold pskcb; }
iotgt_hold_down() { iotgt_down; }
iotgt_zc_up()            { iotgt_start iotgt_zc pskcb; }
iotgt_zc_down()          { iotgt_down; }
iotgt_zc_opt_up()        { iotgt_start iotgt_zc_opt pskcb; }
iotgt_zc_opt_down()      { iotgt_down; }
iotgt_zc_tlsoff_up()     { iotgt_start iotgt_zc_tlsoff pskcb; }
iotgt_zc_tlsoff_down()   { iotgt_down; }
iotgt_ring_opt_up()      { iotgt_start iotgt_ring_opt pskcb; }
iotgt_ring_opt_down()    { iotgt_down; }
iotgt_ring_nopad_up()    { iotgt_start iotgt_ring_nopad pskcb; }
iotgt_ring_nopad_down()  { iotgt_down; }
iotgt_nopad_up()         { iotgt_start iotgt_nopad pskcb; }
iotgt_nopad_down()       { iotgt_down; }
iotgt_user_up()          { iotgt_start iotgt_user pskcb; }
iotgt_user_down()        { iotgt_down; chown 0 "$LOOP"; }
iotgt_user_ml_up()       { iotgt_start iotgt_user_ml pskcb; }
iotgt_user_ml_down()     { iotgt_down; chown 0 "$LOOP"; }
iotgt_user_nolink_up()   { iotgt_start iotgt_user_nolink pskcb; }
iotgt_user_nolink_down() { iotgt_down; chown 0 "$LOOP"; }

# Which io_uring ops were submitted while the target ran: a tracefs
# histogram of io_uring_submit_req by opcode. fio in the guest uses io_uring
# too, but only READ/WRITE ops; the socket ops are the target's.
TRACE=/sys/kernel/tracing
HIST='hist:keys=opcode'
uring_hist_start() {
	[ -e "$TRACE/events" ] || mount -t tracefs none "$TRACE" 2>/dev/null || true
	local trig="$TRACE/events/io_uring/io_uring_submit_req/trigger"
	[ -w "$trig" ] || return 0
	echo "!$HIST" > "$trig" 2>/dev/null || true
	echo "$HIST" > "$trig" 2>/dev/null || true
	# Issue #20: who allocates clear-text skbs. kTLS receive without
	# zero-copy decrypt gets one per record from alloc_skb_with_frags()
	# (tls_alloc_clrtxt_skb, inlined) in the context of the receiver.
	[ -e "$TRACE/events/kprobes/tls_spike_clr" ] ||
		echo 'p:tls_spike_clr alloc_skb_with_frags' >> "$TRACE/kprobe_events" 2>/dev/null || true
	trig="$TRACE/events/kprobes/tls_spike_clr/trigger"
	[ -w "$trig" ] || return 0
	echo "!$CLR_HIST" > "$trig" 2>/dev/null || true
	echo "$CLR_HIST" > "$trig" 2>/dev/null || true
}
CLR_HIST='hist:keys=common_pid.execname'
clr_hist_show() {
	local h="$TRACE/events/kprobes/tls_spike_clr/hist"
	[ -r "$h" ] || { log "    (no kprobe histogram)"; return 0; }
	sed -n 's/^{ common_pid: *\(.*[^ ]\) *\[ *[0-9]*\] } hitcount: *\([0-9]*\).*/\2 \1/p' "$h" |
		sed -E 's/ kworker.*/ kworker/' |
		awk '{ n = $1; $1 = ""; s[$0] += n } END { for (c in s) printf "%d%s\n", s[c], c }' | sort -rn | head -8 |
		while read -r n comm; do log "    $(printf '%-24s %s' "$comm" "$n")"; done
}
uring_hist_show() {
	local h="$TRACE/events/io_uring/io_uring_submit_req/hist"
	[ -r "$h" ] || { log "    (no io_uring tracepoint histogram)"; return 0; }
	sed -n 's/^{ opcode: *\([0-9]*\) } hitcount: *\([0-9]*\).*/\1 \2/p' "$h" | sort -n | while read -r op n; do
		case "$op" in
		9) op="SENDMSG" ;; 10) op="RECVMSG" ;; 26) op="SEND" ;; 27) op="RECV" ;;
		47) op="SEND_ZC" ;; 48) op="SENDMSG_ZC" ;; 22) op="READ (fio or backend)" ;;
		23) op="WRITE (fio or backend)" ;; 1) op="READV" ;; 2) op="WRITEV" ;;
		4) op="READ_FIXED" ;; 5) op="WRITE_FIXED" ;; 11) op="TIMEOUT" ;; 6) op="POLL_ADD" ;;
		14) op="ASYNC_CANCEL" ;; 3) op="FSYNC" ;; 60) op="READV_FIXED (backend)" ;; 61) op="WRITEV_FIXED (backend)" ;;
		*) op="opcode $op" ;;
		esac
		log "    $(printf '%-24s %s' "$op" "$n")"
	done
}
# iotgt_report: after the cases of an iotgt target, what the queue threads
# did on the kTLS sockets.
iotgt_report() {
	local t="$IOTGT_NAME" f="$WORK/$IOTGT_NAME.log"
	# only refused cases were run: no connection reached a queue thread
	grep -q 'receive path ended' "$f" || return 0
	log ""
	log "---- $t: the queue threads on kTLS sockets (whole target run)"
	log "  io_uring ops submitted (io_uring_submit_req, by opcode):"
	uring_hist_show
	log "  kernel TLS counters in the target's namespace (/proc/net/tls_stat, change over the run):"
	tgt cat /proc/net/tls_stat > "$WORK/tls_stat.after" 2>/dev/null || true
	paste "$WORK/tls_stat.before" "$WORK/tls_stat.after" 2>/dev/null |
		awk '$2 != $4 { printf "    %-28s %s -> %s\n", $1, $2, $4 }' | tee -a "$RESULT"
	log "  clear-text skb allocations (alloc_skb_with_frags), by the task that made them:"
	clr_hist_show
	log "  target log, WARN and ERROR lines other than failed handshakes:"
	sed -E 's/\x1b\[[0-9;]*m//g' "$f" | grep -E ' (WARN|ERROR) ' | grep -vE 'tls-spike: (handshake FAILED|pskcb: keyring lookup failed)' |
		sed -E 's/^[0-9TZ:.-]+ +//; s/(qid|cntlid|tag|cid)=[0-9]+/\1=N/g' | cut -c1-220 | sort | uniq -c | sed 's/^ */    x/' | tee -a "$RESULT" || true
	sed -E 's/\x1b\[[0-9;]*m//g' "$f" | grep 'tls-spike: PSK keyring' | sed -E 's/^[0-9TZ:.-]+ +[A-Z]+ +//; s/^/  /' | tee -a "$RESULT" || true
	# One line per kind of socket (ktls=true: a kTLS socket; false: plain
	# TCP, on a TLS-or-plaintext port). payloads_retained: write payloads
	# kept in place in the receive ring; payloads_copied: those copied or
	# received into a leased slot buffer.
	log "  receive paths, summed over the connections that have ended ($(grep -c 'receive path ended' "$f" || true) connections):"
	sed -E 's/\x1b\[[0-9;]*m//g' "$f" | grep 'receive path ended' | awk '
		{ k = "?"; for (i = 1; i <= NF; i++) if ($i ~ /^ktls=/) k = substr($i, 6); seen[k] = 1; c[k]++
		  for (i = 1; i <= NF; i++) if (split($i, kv, "=") == 2 && kv[2] ~ /^[0-9]+$/ && kv[1] != "qid") s[k, kv[1]] += kv[2] }
		END { for (k in seen) printf "    ktls=%s (%d connections): classic_recvs=%d ring_chunks=%d window_bytes=%d direct_tails=%d direct_bytes=%d payloads_retained=%d retained_bytes=%d payloads_copied=%d copied_bytes=%d\n", k, c[k],
			s[k, "classic_recvs"], s[k, "ring_chunks"], s[k, "window_bytes"], s[k, "direct_tails"], s[k, "direct_bytes"],
			s[k, "payloads_retained"], s[k, "retained_bytes"], s[k, "payloads_copied"], s[k, "copied_bytes"] }' | sort | tee -a "$RESULT"
	log "  how the receive paths ended:"
	sed -E 's/\x1b\[[0-9;]*m//g' "$f" | sed -n 's/^.*receive path ended: \([^ ]*.*\)$/\1/p' | sed -E 's/ qid=.*//' | sort | uniq -c | sed 's/^ */    x/' | tee -a "$RESULT"
	# zc_batches: batches sent with SENDMSG_ZC; zc_copied: notification
	# CQEs that carried IORING_NOTIF_USAGE_ZC_COPIED.
	log "  send paths, summed:"
	sed -E 's/\x1b\[[0-9;]*m//g' "$f" | grep 'send path ended' | awk '
		{ k = "?"; z = "?"; for (i = 1; i <= NF; i++) { if ($i ~ /^ktls=/) k = substr($i, 6); if ($i ~ /^send_zc=/) z = substr($i, 9) }
		  k = "ktls=" k " send_zc=" z; seen[k] = 1; c[k]++
		  for (i = 1; i <= NF; i++) if (split($i, kv, "=") == 2) {
			if (kv[1] == "max_pdus_in_one_gather") { if (kv[2] + 0 > m[k]) m[k] = kv[2] + 0 }
			else if (kv[2] ~ /^[0-9]+$/ && kv[1] != "qid") s[k, kv[1]] += kv[2] } }
		END { for (k in seen) printf "    %s (%d connections): pdus_staged=%d gathers=%d max_pdus_in_one_gather=%d zc_batches=%d zc_copied=%d zc_fallbacks=%d\n", k, c[k],
			s[k, "pdus_staged"], s[k, "gathers"], m[k], s[k, "zc_batches"], s[k, "zc_copied"], s[k, "zc_fallbacks"] }' | sort | tee -a "$RESULT"
	log "  how the send paths ended:"
	sed -E 's/\x1b\[[0-9;]*m//g' "$f" | grep 'send path ended' |
		sed -E 's/^.*send path ended: (.*) qid=.* (ktls=[a-z]+).*$/\2: \1/' | sort | uniq -c | sed 's/^ */    x/' | tee -a "$RESULT"
	log "  kTLS switch (one line per connection; distinct values):"
	sed -E 's/\x1b\[[0-9;]*m//g' "$f" | grep 'kTLS on for send and receive' | sed -E 's/^.*(s2n_buffered_plaintext=)/\1/' | sort | uniq -c | sed 's/^ */    x/' | tee -a "$RESULT" || true
}

# ---- record cases: a non-data TLS record -----------------------------------
# The stock host never sends one (its kernel sends no close_notify on
# disconnect), so a crafted client does: openssl s_client with host0's
# SHA-256 PSK. It sends an ICReq and a Connect for the admin queue, reads the
# ICResp and the Connect response (152 bytes), and then:
#   alert         closes its end: s_client sends a close_notify alert
#   keyupdate     sends a KeyUpdate handshake record (s_client command "k")
#   alert-early   close_notify right after the handshake, before the ICReq:
#                 the control thread's plain read gets the record
# The PSK goes to s_client on its command line and nowhere else; of its
# output only the byte count of the decrypted data and a few fixed status
# lines are recorded.
make_pdus() {
	python3 - "$NQN" "$(hostnqn 0)" > "$WORK/pdus.bin" <<-'PY'
	import struct, sys
	subnqn, hostnqn = sys.argv[1].encode(), sys.argv[2].encode()
	icreq = struct.pack('<BBBBIHBBI', 0, 0, 128, 0, 128, 0, 0, 0, 0).ljust(128, b'\0')
	sqe = bytearray(64)
	sqe[0], sqe[1], sqe[4] = 0x7f, 0x40, 0x01          # fabrics, SGL, Connect
	struct.pack_into('<H', sqe, 2, 1)                   # cid
	struct.pack_into('<QI', sqe, 24, 0, 1024); sqe[39] = 0x01   # in-capsule data
	struct.pack_into('<HHH', sqe, 40, 0, 0, 31)         # recfmt, qid 0, sqsize
	data = bytearray(1024)
	data[0:16] = bytes(range(16))
	struct.pack_into('<H', data, 16, 0xffff)
	data[256:256 + len(subnqn)] = subnqn
	data[512:512 + len(hostnqn)] = hostnqn
	hdr = struct.pack('<BBBBI', 4, 0, 72, 72, 72 + 1024)
	sys.stdout.buffer.write(icreq + hdr + bytes(sqe) + bytes(data))
	PY
}
record_case() {
	local t="$1" kind="$2" out ident hex ioff rc got
	out="$WORK/$t.record-$kind.txt"
	ident=$(keyctl rdescribe "${HOSTKEY[0]}"); ident=${ident##*;}
	hex=$(keyctl pipe "${HOSTKEY[0]}" | xxd -p -c 256)
	ioff=$(stat -c %s "$WORK/$t.log")
	[ -s "$WORK/pdus.bin" ] || make_pdus
	capture_start
	set +e
	case "$kind" in
	alert)       { cat "$WORK/pdus.bin"; sleep 2; } ;;
	keyupdate)   { cat "$WORK/pdus.bin"; sleep 2; printf 'k\n'; sleep 3; } ;;
	alert-early) sleep 1 ;;
	esac | timeout 20 openssl s_client -connect "$TGT_IP:$PORT" -tls1_3 -psk_identity "$ident" -psk "$hex" \
		-ciphersuites TLS_AES_128_GCM_SHA256 -brief 2>"$WORK/sclient.err" | wc -c > "$WORK/sclient.n"
	rc=${PIPESTATUS[1]}
	set -e
	unset hex
	got=$(cat "$WORK/sclient.n")
	sleep 0.5
	capture_stop "$t-record-$kind"
	{
		echo "s_client exit status: $rc; decrypted bytes it received: $got (ICResp 128 + Connect response 24 = 152)"
		echo "s_client status lines:"
		grep -aE '^(CONNECTION ESTABLISHED|Protocol version|Ciphersuite|KEYUPDATE|DONE|closed|read:errno|write:errno|[0-9A-F]+:error:)' "$WORK/sclient.err" |
			sed -E 's/^[0-9A-F]+:error:/error:/; s/^/  /' || true
		echo "target log:"
		tail -c "+$((ioff + 1))" "$WORK/$t.log" | sed -E 's/\x1b\[[0-9;]*m//g' |
			grep -E 'tls-spike: (kTLS|receive path|send path|after EIO)|connection setup failed|WARN|ERROR|panicked' |
			sed -E 's/^[0-9TZ:.-]+ +//; s/^/  /' || true
		echo "target process: $(kill -0 "$IOTGT_PID" 2>/dev/null && echo alive || echo GONE)"
		echo "on the wire, from the target after the host's last record:"
		tshark -r "$WORK/case.pcap" -Y "ip.src == $TGT_IP && (tcp.flags.fin == 1 || tcp.flags.reset == 1)" \
			-T fields -e tcp.flags.str -e tcp.len 2>/dev/null | sort | uniq -c | sed 's/^ */  x/' || true
		echo "  records from the host (TLS record lengths, in order): $(tshark -r "$WORK/case.pcap" -d "tcp.port==$PORT,tls" \
			-Y "ip.src == $HOST_IP && tls.record.length" -T fields -E aggregator=' ' -e tls.record.length 2>/dev/null | tr '\n' ' ')"
	} > "$out"
	log ""
	log "---- $t / record: $kind"
	sed 's/^/  /' "$out" | tee -a "$RESULT"
}

# ---- peek cases (issue #19): the first bytes of a connection -----------------
# A crafted client, to see what each target does before it knows whether the
# connection is TLS or plaintext:
#   idle         connects and sends nothing for 13 s; 2 s in, a second client
#                sends a whole ICReq (is the accept path still serving?)
#   short        the first 4 bytes of an ICReq, then nothing for 13 s; if the
#                connection is still open then, the other 124 bytes
#   slow-icreq   4 bytes of an ICReq, 1 s later the rest
#   garbage      16 bytes of 0xff
#   hello-whole  openssl s_client with host0's PSK (as in the record cases):
#                handshake, ICReq and Connect, 152 bytes back
#   hello-slow   the same through a relay that sends the first 4 bytes of the
#                ClientHello, waits 1 s, then sends the rest
make_peek_tools() {
	cat > "$WORK/peek.py" <<-'PY'
	import select, socket, struct, sys, threading, time
	ip, port, kind = sys.argv[1], int(sys.argv[2]), sys.argv[3]
	icreq = struct.pack('<BBBBIHBBI', 0, 0, 128, 0, 128, 0, 0, 0, 0).ljust(128, b'\0')
	def conn():
	    s = socket.create_connection((ip, port), timeout=5)
	    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
	    return s
	def wait(s, secs):
	    t = time.monotonic()
	    r, _, _ = select.select([s], [], [], secs)
	    dt = time.monotonic() - t
	    if not r:
	        return False, 'still open after %.0f s, nothing received' % secs
	    try:
	        d = s.recv(4096)
	    except ConnectionResetError:
	        return True, 'reset by the target (RST) after %.2f s' % dt
	    if not d:
	        return True, 'closed by the target (FIN) after %.2f s' % dt
	    return False, '%d bytes received after %.2f s, first byte (PDU type) %d' % (len(d), dt, d[0])
	def second():
	    time.sleep(2)
	    try:
	        s2 = conn(); s2.sendall(icreq)
	        print('second client, 2 s into the idle one, whole ICReq: ' + wait(s2, 5)[1], flush=True)
	    except OSError as e:
	        print('second client: %s' % e, flush=True)
	s = conn()
	if kind == 'idle':
	    th = threading.Thread(target=second); th.start()
	    print('nothing sent: ' + wait(s, 13)[1], flush=True)
	    th.join()
	elif kind == 'short':
	    s.sendall(icreq[:4])
	    closed, what = wait(s, 13)
	    print('4 bytes of an ICReq sent: ' + what)
	    if not closed:
	        try:
	            s.sendall(icreq[4:])
	            print('then the other 124 bytes: ' + wait(s, 5)[1])
	        except OSError as e:
	            print('then the other 124 bytes: send failed: %s' % e)
	elif kind == 'slow-icreq':
	    s.sendall(icreq[:4]); time.sleep(1); s.sendall(icreq[4:])
	    print('4 bytes of an ICReq, 1 s, the other 124: ' + wait(s, 12)[1])
	elif kind == 'garbage':
	    s.sendall(b'\xff' * 16)
	    print('16 bytes of 0xff sent: ' + wait(s, 13)[1])
	PY
	cat > "$WORK/relay.py" <<-'PY'
	import select, socket, sys, time
	lport, ip, port, delay = int(sys.argv[1]), sys.argv[2], int(sys.argv[3]), float(sys.argv[4])
	ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
	ls.bind(('127.0.0.1', lport)); ls.listen(1)
	print('ready', flush=True)
	c, _ = ls.accept()
	u = socket.create_connection((ip, port), timeout=5)
	u.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
	d = c.recv(65536)
	if delay > 0:
	    u.sendall(d[:4]); time.sleep(delay); u.sendall(d[4:])
	else:
	    u.sendall(d)
	print('first segment from the client: %d bytes, first 6: %s' % (len(d), d[:6].hex()), flush=True)
	end = time.monotonic() + 20
	while time.monotonic() < end:
	    r, _, _ = select.select([c, u], [], [], 1)
	    done = False
	    for a, b in ((c, u), (u, c)):
	        if a in r:
	            try:
	                x = a.recv(65536)
	            except OSError:
	                x = b''
	            if not x:
	                done = True
	                break
	            try:
	                b.sendall(x)
	            except OSError:
	                done = True
	    if done:
	        break
	PY
}
PEEK_PORT=14431
peek_case() {
	local t="$1" kind="$2" out ident hex ioff=0 delay rc got tag
	out="$WORK/$t.peek-$kind.txt" tag="tls-spike-$t-peek-$kind"
	[ -s "$WORK/peek.py" ] || make_peek_tools
	[ -f "$WORK/$t.log" ] && ioff=$(stat -c %s "$WORK/$t.log")
	echo "$tag begin" > /dev/kmsg
	case "$kind" in
	hello-*)
		ident=$(keyctl rdescribe "${HOSTKEY[0]}"); ident=${ident##*;}
		hex=$(keyctl pipe "${HOSTKEY[0]}" | xxd -p -c 256)
		[ -s "$WORK/pdus.bin" ] || make_pdus
		delay=0; [ "$kind" = hello-slow ] && delay=1
		PEEK_PORT=$((PEEK_PORT + 1))
		python3 "$WORK/relay.py" "$PEEK_PORT" "$TGT_IP" "$PORT" "$delay" > "$WORK/relay.out" 2>&1 &
		for _ in $(seq 1 50); do grep -q ready "$WORK/relay.out" && break; sleep 0.1; done
		set +e
		{ cat "$WORK/pdus.bin"; sleep 3; } | timeout 20 openssl s_client -connect "127.0.0.1:$PEEK_PORT" -tls1_3 -psk_identity "$ident" -psk "$hex" \
			-ciphersuites TLS_AES_128_GCM_SHA256 -brief 2>"$WORK/sclient.err" | wc -c > "$WORK/sclient.n"
		rc=${PIPESTATUS[1]}
		set -e
		unset hex
		sleep 0.5
		got=$(cat "$WORK/sclient.n")
		{
			grep -v '^ready' "$WORK/relay.out" || true
			echo "s_client exit status: $rc; decrypted bytes it received: $got (ICResp 128 + Connect response 24 = 152)"
			grep -aE '^(CONNECTION ESTABLISHED|Protocol version|Ciphersuite|closed|read:errno|write:errno|[0-9A-F]+:error:)' "$WORK/sclient.err" |
				sed -E 's/^[0-9A-F]+:error:/error:/; s/^/  /' || true
		} > "$out"
		;;
	*)
		timeout 40 python3 "$WORK/peek.py" "$TGT_IP" "$PORT" "$kind" > "$out" 2>&1 || echo "client failed or timed out" >> "$out"
		;;
	esac
	sleep 0.5
	echo "$tag end" > /dev/kmsg
	{
		echo "target:"
		if [ -f "$WORK/$t.log" ]; then
			tail -c "+$((ioff + 1))" "$WORK/$t.log" | sed -E 's/\x1b\[[0-9;]*m//g' |
				grep -E 'tls-spike: (first bytes|ICReq on|handshake|kTLS on)|connection setup failed|ERROR|panicked' |
				sed -E 's/^[0-9TZ:.-]+ +//; s/^/  /' | cut -c1-260 || true
			echo "  target process: $(kill -0 "$IOTGT_PID" 2>/dev/null && echo alive || echo GONE)"
		else
			kmsg_section "$tag" begin | grep -E '^nvmet' | norm | sort | uniq -c | sed 's/^ */  x/' || true
		fi
	} >> "$out"
	log ""
	log "---- $t / peek: $kind"
	sed 's/^/  /' "$out" | tee -a "$RESULT"
}

iotgt_up()        { iotgt_start iotgt pskcb; }
iotgt_chello_up() { iotgt_start iotgt_chello chello; }
iotgt_append_up() { iotgt_start iotgt_append append; }
iotgt_safe_up()   { iotgt_start iotgt_safe safe; }
iotgt_hrr_up()    { iotgt_start iotgt_hrr pskcb 20250211; }
iotgt_nolink_up()       { iotgt_start iotgt_nolink pskcb; }
iotgt_nolink_down()     { iotgt_down; }
iotgt_hrr_chello_up()   { iotgt_start iotgt_hrr_chello chello 20250211; }
iotgt_hrr_chello_down() { iotgt_down; }
iotgt_down() {
	[ -z "$IOTGT_PID" ] || { kill "$IOTGT_PID" 2>/dev/null; wait "$IOTGT_PID" 2>/dev/null; } || true
	IOTGT_PID=""
}
iotgt_chello_down() { iotgt_down; }
iotgt_append_down() { iotgt_down; }
iotgt_safe_down()   { iotgt_down; }
iotgt_hrr_down()    { iotgt_down; }

# want_for TARGET CASE WANT: what must happen for this target. The
# HelloRetryRequest target has no AES-128-GCM suite, so a SHA-256 PSK is
# refused there; the safe-crate target cannot switch to kTLS and stops
# after the handshake ("handshake").
want_for() {
	case "$1:$3" in
	iotgt_nolink:*|iotgt_user_nolink:*) echo refused ;;
	# a TLS-or-plaintext port serves the plaintext host
	*_opt:refused|iotgt_zc_tlsoff:refused) case "$2" in plaintext) echo connected ;; *) echo refused ;; esac ;;
	# issue #20: --send-zc on a kTLS socket; the connect works, small reads
	# a read whose response is sent with SENDMSG_ZC gets no answer
	iotgt_zc:connected|iotgt_zc_opt:connected) echo zcfail ;;
	iotgt_hrr*:connected) case "$2" in sha384) echo connected ;; *) echo refused ;; esac ;;
	# the safe crate has no connection pointer for the kTLS calls
	iotgt_safe:connected) echo handshake ;;
	*)                   echo "$3" ;;
	esac
}

# ---- setup ---------------------------------------------------------------
modprobe nvme-tcp; modprobe nvmet; modprobe nvmet-tcp
modprobe tls	# so /proc/net/tls_stat exists before the first handshake
modprobe loop 2>/dev/null || fail "no loop device support (CONFIG_BLK_DEV_LOOP)"
[ -e /sys/kernel/config/nvmet ] || mount -t configfs none /sys/kernel/config
keyctl describe %:.nvme >/dev/null 2>&1 || fail "no .nvme keyring (CONFIG_NVME_KEYRING)"
log "[tls-spike] guest kernel $(uname -r); $(nvme version | head -1); $(tlshd --version 2>&1 | head -1); $(rpm -q gnutls 2>/dev/null || echo 'gnutls ?')"
log "[tls-spike] pid 1 is $(cat /proc/1/comm); systemd state: $(systemctl is-system-running 2>&1 | head -1 || true); tlshd unit: $(systemctl is-active tlshd 2>&1 | head -1 || true)"
log "[tls-spike] nvme_tcp.tls_handshake_timeout=$(cat /sys/module/nvme_tcp/parameters/tls_handshake_timeout) s"

# The handshake status values are only at debug level in both drivers.
DD=/proc/dynamic_debug/control
if [ -w "$DD" ]; then
	for f in nvme_tcp_tls_done nvme_tcp_start_tls nvmet_tcp_tls_handshake_done nvmet_tcp_tls_handshake nvmet_tcp_tls_key_lookup nvmet_tcp_try_peek_pdu; do
		echo "func $f +p" > "$DD" 2>/dev/null || true
	done
else
	log "[tls-spike] note: no dynamic debug, the handshake status lines will be missing"
fi

ip netns add "$NS"
ip link add tls-h type veth peer name tls-t netns "$NS"
ip addr add "$HOST_IP/24" dev tls-h
ip link set tls-h up
tgt ip addr add "$TGT_IP/24" dev tls-t
tgt ip link set tls-t up
tgt ip link set lo up
for _ in $(seq 1 30); do ping -c1 -W1 "$TGT_IP" >/dev/null 2>&1 && break; sleep 0.2; done
ping -c1 -W1 "$TGT_IP" >/dev/null 2>&1 || fail "no route to the target namespace"

truncate -s 64M "$WORK/ns.img"
LOOP=$(losetup -f --show "$WORK/ns.img")

tlshd_start host "$WORK/tlshd-host.log"
TLSHD_HOST_PID=$TLSHD_PID
log "[tls-spike] tlshd priority strings (from its debug log):"
grep -i 'priority string' "$WORK/tlshd-host.log" | sed -E 's/^tlshd\[[0-9]+\]: //; s/^/    /' | tee -a "$RESULT"

# Keys. The host's keyring is created in this script's session keyring and
# named to nvme-cli by its name (a decimal serial is not accepted by
# gen-tls-key: "Failed to insert key, error 126").
#
# Issue #20, with an iotgt_user target: the ordinary user has a keyring of
# its own, $USER_RING, linked into its user keyring, and fills it with
# nvme-cli as the script fills `.nvme`. The SHA-256 key is generated by that
# user (gen-tls-key --insert) and then given to the host and to `.nvme`; the
# SHA-384 key is generated for the host and inserted by the user
# (check-tls-key --insert); the wrong key is one more gen-tls-key --insert.
keyctl clear %:.nvme
keyctl newring "$HOST_RING" @s >/dev/null
if user_targets; then
	log "[tls-spike] ---- non-root keyring (issue #20): uid $USER_UID, before any setup (no session keyring, no module loaded)"
	sed 's/^/[tls-spike]   /' "$OUTDIR/tls_spike_nosession.txt" | tee -a "$RESULT"
	log "[tls-spike] ---- non-root keyring: uid $USER_UID creates $USER_RING in its user keyring and fills it"
	log "[tls-spike] + keyctl newring $USER_RING @u   (as uid $USER_UID): $(as_user keyctl newring "$USER_RING" @u 2>&1 >/dev/null && echo ok)"
	# in a session keyring that does not hold @u the insert is refused
	log "[tls-spike] as uid $USER_UID, in a session keyring without @u (keyctl session -): nvme gen-tls-key --keyring=$USER_RING --insert: $(as_user keyctl session - \
		nvme gen-tls-key --keyring="$USER_RING" --hostnqn="$(hostnqn 2)" --subsysnqn="$NQN" --hmac=1 --identity=1 --insert 2>&1 |
		grep -vE 'NVMeTLSkey-1:|^Joined session' | tr '\n' ' ')"
	log "[tls-spike] from here on as uid $USER_UID means: keyctl session - sh -c 'keyctl link @u @s && exec nvme ...'"
	AS=(ukeys); gen_key "$USER_RING" 0 1 1; AS=()		# sha256: the user's own key
	put_key "$HOST_RING" 0 1 "$GENKEY"; HOSTKEY[0]=$PUTSERIAL
else
	gen_key "$HOST_RING" 0 1 1; HOSTKEY[0]=$GENSERIAL	# sha256: both sides
fi
put_key .nvme 0 1 "$GENKEY"
gen_key "$HOST_RING" 1 2 1; HOSTKEY[1]=$GENSERIAL		# sha384: both sides
put_key .nvme 1 1 "$GENKEY"
! user_targets || { AS=(ukeys); put_key "$USER_RING" 1 1 "$GENKEY"; AS=(); }
gen_key "$HOST_RING" 2 1 1; HOSTKEY[2]=$GENSERIAL		# unknown-id: host only
# wrong-key: identity version 0 carries no digest of the key, so two
# different keys get the same identity.
gen_key "$HOST_RING" 3 1 0; HOSTKEY[3]=$GENSERIAL
gen_key .nvme 3 1 0
! user_targets || { AS=(ukeys); gen_key "$USER_RING" 3 1 0; AS=(); }
unset GENKEY
ring_list "%:$HOST_RING" "$HOST_RING (host)"
ring_list %:.nvme ".nvme (target)"
if user_targets; then
	AS=(ukeys); ring_list "%:$USER_RING" "$USER_RING (uid $USER_UID; read as that user)"; AS=()
	# Who can see and read it. A key nvme-cli inserts has permissions
	# 3b010000: its possessor may view, read, search, link and setattr; its
	# owner, by uid alone, may only view.
	UR=$(as_user keyctl search @u keyring "$USER_RING")
	UK=$(ukeys keyctl rlist "$UR" | awk '{ print $1 }')
	log "[tls-spike] $USER_RING is $(printf '%08x' "$UR"): $(as_user keyctl rdescribe "$UR" | cut -d';' -f1-4)"
	log "[tls-spike]   uid 0: listed in /proc/keys: $(grep -c " $USER_RING: " /proc/keys || true) (0 = not visible); read of a key: $(keyctl pipe "$UK" 2>&1 >/dev/null | head -1)"
	log "[tls-spike]   uid $USER_UID, session keyring of its own without @u: list the keyring: $(as_user keyctl session - keyctl rlist "$UR" 2>&1 | grep -v '^Joined' | sed -E 's/^[0-9 ]+$/ok/' | head -1); read a key: $({ as_user keyctl session - keyctl pipe "$UK" 2>&1 >/dev/null || true; } | grep -v '^Joined' | head -1); link the keyring into the session: $({ as_user keyctl session - keyctl link "$UR" @s 2>&1 || true; } | grep -v '^Joined' | head -1)"
	log "[tls-spike]   uid $USER_UID, the same after 'keyctl link @u @s': a key reads as $(ukeys keyctl pipe "$UK" | wc -c) bytes"
fi

# tally_add TARGET CASE FILE: one line per refused connect, for the tally:
# what the host saw (exit status, controller, message, kernel log, RST/FIN
# count on the wire) and how long the connect took.
: > "$WORK/tally.tsv"
tally_add() {
	local f="$3"
	printf '%s\t%s\t%s\texit %s, controller %s; %s| host log: %s | %s\n' "$1" "$2" \
		"$(sed -n 's/^connect took: \([0-9.]*\) s$/\1/p' "$f")" \
		"$(sed -n 's/^connect exit status: //p' "$f")" "$(sed -n 's/^controller appeared: //p' "$f")" \
		"$(sed -n 's/^connect message: //p' "$f" | sed -E 's/could not add new controller: failed to write to nvme-fabrics device//')" \
		"$(awk '/^host kernel log:/ { on = 1; next } /^connect took:/ { on = 0 } on { sub(/^  /, ""); printf "%s%s", s, $0; s = "; " }' "$f")" \
		"$(sed -n 's/^  TCP: //p' "$f" | sed 's/ segments in the capture//')" >> "$WORK/tally.tsv"
}

# ---- run -------------------------------------------------------------------
[ -z "${TLS_SPIKE_HOST_LOAD:-}" ] || log "[tls-spike] load average of the machine running the VM, before the run: $TLS_SPIKE_HOST_LOAD"
FAILED=0
cases=()
for c in "${CASES[@]}"; do
	[ ${#ONLY[@]} = 0 ] || [[ " ${ONLY[*]} " == *" ${c%%|*} "* ]] && cases+=("$c")
done
[ ${#cases[@]} -gt 0 ] || fail "no case matches: ${ONLY[*]}"

for t in "${TARGETS[@]}"; do
	declare -F "${t}_up" >/dev/null || fail "unknown target: $t"
	log ""
	log "======== target: $t ========"
	"${t}_up"
	for c in "${cases[@]}"; do
		IFS='|' read -r name hi mode want <<<"$c"
		want=$(want_for "$t" "$name" "$want")
		run_case "$t" "$name" "$hi" "$mode"
		f="$WORK/$t.$name.txt" status=ok
		[ "$want" != refused ] || tally_add "$t" "$name" "$f"
		if [ "$want" = connected ]; then
			grep -q '^connect exit status: 0$' "$f" && grep -q '^namespace appeared: yes$' "$f" &&
				grep -q '^fio --verify: pass$' "$f" || status=UNEXPECTED
		elif [ "$want" = zcfail ]; then
			grep -q '^connect exit status: 0$' "$f" && grep -q '^namespace appeared: yes$' "$f" &&
				grep -qE '^fio --verify: zc-probe: 8 x 128k direct reads: (no answer|error)' "$f" || status=UNEXPECTED
		elif [ "$want" = handshake ]; then
			# Both ends must say so: the host's kernel without an error
			# for queue 0, and s2n in the target.
			grep -qE '^  nvme nvmeX: queue 0: TLS handshake complete$' "$f" &&
				grep -q 'tls-spike: handshake complete' "$f" || status=UNEXPECTED
		else
			! grep -q '^connect exit status: 0$' "$f" && grep -q '^controller appeared: no$' "$f" || status=UNEXPECTED
		fi
		[ "$status" = ok ] || FAILED=1
		log ""
		log "---- $t / $name (host$hi, $mode; expected: $want) -> $status"
		sed 's/^/  /' "$f" | tee -a "$RESULT"
		[ "$status" = ok ] || [ ! -s "$WORK/fio.out" ] || tail -20 "$WORK/fio.out" | tee -a "$RESULT"
	done
	# TLS_SPIKE_REPEAT=N: every refused case N more times, for the tally
	for i in $(seq 1 "${TLS_SPIKE_REPEAT:-0}"); do
		for c in "${cases[@]}"; do
			IFS='|' read -r name hi mode want <<<"$c"
			[ "$(want_for "$t" "$name" "$want")" = refused ] || continue
			run_case "$t" "$name.r$i" "$hi" "$mode"
			tally_add "$t" "$name" "$WORK/$t.$name.r$i.txt"
		done
	done
	case "$t" in
	nvmet|nvmet_opt|iotgt|iotgt_opt)
		if [ ${#ONLY[@]} = 0 ] || [ -n "${TLS_SPIKE_PEEK:-}" ]; then
			for k in idle short slow-icreq garbage hello-whole hello-slow; do peek_case "$t" "$k"; done
		fi
		;;
	esac
	case "$t" in
	iotgt_safe|iotgt_nolink|iotgt_hrr*|iotgt_opt|iotgt_fin|iotgt_hold) ;;
	# issue #20: no record cases, only what the queue threads did
	iotgt_zc*|iotgt_ring_opt|iotgt_ring_nopad|iotgt_nopad|iotgt_user*) iotgt_report ;;
	iotgt*)
		if [ ${#ONLY[@]} = 0 ]; then
			for k in alert keyupdate alert-early; do record_case "$t" "$k"; done
			# the target must still serve after the three
			# the first case again; its first record is kept
			IFS='|' read -r name hi mode want <<<"${CASES[0]}"
			f="$WORK/$t.$name.txt"
			mv "$f" "$f.first"; mv "$f.cmp" "$f.cmp.first"
			run_case "$t" "$name" "$hi" "$mode"
			if grep -q '^fio --verify: pass$' "$f"; then
				log ""; log "---- $t / $name again, after the record cases -> ok (connected, fio --verify pass)"
			else
				FAILED=1; log ""; log "---- $t / $name again, after the record cases -> UNEXPECTED"
				sed 's/^/  /' "$f" | tee -a "$RESULT"
			fi
			mv "$f.first" "$f"; mv "$f.cmp.first" "$f.cmp"
		fi
		iotgt_report
		;;
	esac
	"${t}_down"
done

# What the host saw, side by side: each iotgt target against its nvmet
# reference (nvmet_opt for a TLS-or-plaintext target), when that ran too. A
# difference is a finding to write down, not a failure of the run.
ref_of() { case "$1" in iotgt_opt|iotgt_*_opt|iotgt_zc_tlsoff) echo nvmet_opt ;; iotgt*) echo nvmet ;; esac; }
took() { sed -n 's/^connect took: //p' "$WORK/$1.$2.txt"; }
for t in "${TARGETS[@]}"; do
	r=$(ref_of "$t")
	[ -n "$r" ] && [[ " ${TARGETS[*]} " == *" $r "* ]] || continue
	log ""
	log "======== $r against $t ========"
	for c in "${cases[@]}"; do
		name=${c%%|*}
		a="$WORK/$r.$name.txt.cmp" b="$WORK/$t.$name.txt.cmp"
		if cmp -s "$a" "$b"; then
			log "[tls-spike] $name: the host saw the same (connect took $(took "$r" "$name") against $r, $(took "$t" "$name") against $t)"
		else
			log "[tls-spike] $name: DIFFERENCE (connect took $(took "$r" "$name") against $r, $(took "$t" "$name") against $t)"
			diff -u --label "$r" --label "$t" "$a" "$b" | sed 's/^/  /' | tee -a "$RESULT" || true
		fi
	done
done

# The refused cases, every run of each (the first plus TLS_SPIKE_REPEAT):
# how often the host saw what, and the connect time (min / median / max).
if [ -s "$WORK/tally.tsv" ]; then
	log ""
	log "======== refused cases: what the host saw, per target and case (runs, connect time min/median/max) ========"
	sort -t$'\t' -k1,1 -k2,2 -k4,4 -k3,3n "$WORK/tally.tsv" | awk -F'\t' '
		function flush() { if (n) printf "%-10s %-11s x%-3d %.2f/%.2f/%.2f s | %s\n", k1, k2, n, v[1], v[int((n + 1) / 2)], v[n], k4; n = 0 }
		$1 != k1 || $2 != k2 || $4 != k4 { flush(); k1 = $1; k2 = $2; k4 = $4 }
		{ v[++n] = $3 }
		END { flush() }' | tee -a "$RESULT"
fi

log ""
log "======== summary ========"
for t in "${TARGETS[@]}"; do
	for c in "${cases[@]}"; do
		name=${c%%|*} f="$WORK/$t.${c%%|*}.txt"
		log "$(printf '%-16s %-11s status=%-3s ctrl=%-3s ns=%-3s fio=%-4s tls=%-4s took=%-7s | %s' "$t" "$name" \
			"$(sed -n 's/^connect exit status: //p' "$f")" "$(sed -n 's/^controller appeared: //p' "$f")" \
			"$(sed -n 's/^namespace appeared: //p' "$f")" "$(sed -n 's/^fio --verify: //p' "$f")" \
			"$(grep -qE '^  nvme nvmeX: queue 0: TLS handshake complete$' "$f" && echo done || echo -)" \
			"$(sed -n 's/^connect took: //p' "$f" | tr -d ' ')" \
			"$(sed -n 's/^connect message: //p' "$f")")"
	done
done
leak_check

if [ "$FAILED" = 0 ]; then
	if [ ${#ONLY[@]} = 0 ]; then
		log "[tls-spike] RESULT: PASS"
	else
		log "[tls-spike] RESULT: PASS (only: ${ONLY[*]})"
	fi
else
	log "[tls-spike] RESULT: FAIL (a case did not end as expected, see above)"
	exit 1
fi
