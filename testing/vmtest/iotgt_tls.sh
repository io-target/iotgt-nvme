#!/bin/bash
# vmtest-desc: TLS 1.3 PSK acceptance — the stock Linux host over NVMe/TCP
#              TLS against kernel nvmet and against iotgt-nvme
# vmtest-requires: root nvme-cli ktls-utils keyutils fio
#
# Sets up the same model twice: kernel nvmet through configfs, and iotgt-nvme
# from an nvmetcli-format JSON file with `--tls-keyring`. Both serve one
# subsystem with allow_any_host off and eight allowed hosts, on one port whose
# mode changes from target to target (see "Targets"). For each case the
# stock host (the guest kernel's nvme-tcp, nvme-cli, and a tlshd started
# here) connects to nvmet and then to iotgt, and the script compares what the
# host saw: nvme connect's exit status, options and message, whether a
# controller and a namespace appeared, the controller's TLS sysfs attributes,
# fio --verify, and the host's kernel log lines (controller number and key
# serials normalised). A difference fails the run, except in the cases where
# iotgt differs from nvmet on purpose (docs/design/auth-tls.md 5.3): there
# each side's own outcome is asserted and the difference is printed as
# expected.
#
# A connect that kernel nvmet must refuse is made again, twice at most, when
# nvmet lost its Failure1 (common/nvmet_failure1.sh); the record says so.
#
# Layout. Host and target must not share TLS state, or the failure cases
# cannot be built on one machine:
#   - the target lives in a network namespace of its own, reached over a veth
#     pair. The handshake netlink family is per namespace, so nvmet gets a
#     tlshd of its own there; iotgt does its own handshake and needs none;
#   - nvmet's tlshd and every iotgt run in a session keyring of their own, so
#     neither reaches the host's keys through this script's session keyring;
#   - the target's keys are in the kernel's `.nvme` keyring (nvmet has no
#     other choice; iotgt as root reads the same keyring), the host's keys in
#     a keyring of its own. The host names its key with
#     `nvme connect --tls --tls-key=<serial>`: nvme-cli 2.16 does not pass
#     `--keyring` on to the kernel.
#
# Hosts (host <i> has host NQN ...55555555555<i>):
#   0  SHA-256 PSK (identity version 1) on both sides; one more for the
#      discovery subsystem, in `.nvme` only
#   1  SHA-384 PSK on both sides
#   2  a PSK only the host has
#   3  identity version 0, which carries no digest of the key: the same
#      identity on both sides, two different keys
#   4  SHA-256 PSK on both sides, and a DH-HMAC-CHAP key on the target
#   5  no PSK of its own: it connects with host 0's
#   6  no PSK: a DH-HMAC-CHAP key on the target with hmac(sha256) and
#      ffdhe2048, for secure concatenation
#   7  the same with hmac(sha384) and ffdhe3072
#
# Targets, in this order:
#   nvmet, iotgt              TLS-only port (tsas tls1.3)
#   nvmet_opt, iotgt_opt      TLS-or-plaintext port (treq "not required")
#   iotgt_short               as iotgt_opt, with iotgt's default time limit:
#                             for the case short
#   nvmet_plain, iotgt_plain  plain port, written as the other tests of this
#                             harness write one: discovery and concat-plain
#   iotgt_user                TLS-only port, iotgt run by an ordinary user
#                             with --tls-keyring naming a keyring of that
#                             user's own, filled by that user with nvme-cli
# The kernel's host and nvmet, and iotgt, each give up on a TLS handshake
# after 10 s by default. On a busy machine it can take longer, so all three
# limits are $HANDSHAKE_LIMIT s here, except for iotgt_short. iotgt also limits the
# time to a queue's Connect, and the host sends the first one of an IO queue
# after the handshakes of all: $CONNECT_LIMIT s, as for `nvme connect`.
#
# iotgt runs as root with `--tls-keyring .nvme`, and iotgt_opt with no
# --tls-keyring at all (the default); both must find `.nvme` by name in
# /proc/keys, and iotgt_user its keyring under the user keyring. The
# target's log says which, and the script checks it.
#
# Cases on the TLS-only port (nvmet against iotgt, must be the same):
#   sha256, sha384  --tls --tls-key=<serial>          connects, fio --verify
#   sha256-auto     plain --tls: the kernel finds the key in `.nvme` itself,
#                   as blktests nvme/062 does         connects, fio --verify
#   unknown-id      host 2                            refused
#   wrong-key       host 3                            refused
#   plaintext       no --tls                          refused
#   dhchap-tls      host 4 over TLS, no DH-HMAC-CHAP secret given: served
#                   without authentication (nvmet's rule)
#   concat-tls-only host 6 with --concat: refused, since the first admin
#                   connection of secure concatenation is plaintext
#   slow-handshake  as sha256, but the host's tlshd stands still for the first
#                   12 s, as on a busy machine       connects, fio --verify
# and, different on purpose:
#   other-host-psk  host 5 with host 0's PSK: nvmet serves it, iotgt refuses
#                   the Connect with CONNECT_INVALID_HOST
# Cases on the TLS-or-plaintext port (must be the same):
#   opt-tls, opt-plaintext    both served
#   opt-dhchap-nosecret       host 4 in plaintext without its secret: refused.
#                             The control for dhchap-tls: the key is set
#   opt-dhchap                host 4 in plaintext with its secret: served
#   concat-sha256, concat-sha384
#                             secure concatenation, as blktests nvme/063 does:
#                             hosts 6 and 7 with --dhchap-secret --concat and
#                             no PSK anywhere. Served over TLS with the PSK
#                             the exchange generated (tls_mode concat), fio
#                             --verify; `nvme reset` negotiates a new key, and
#                             so does a write to tls_configured_key (an
#                             exchange on the TLS admin queue, then a reset)
#   concat-null-group         host 4 with --concat: its DH group on the target
#                             is null, which cannot generate a PSK: refused
# On the plain port (must be the same):
#   concat-plain              host 6 with --concat: the exchange succeeds and
#                             the TLS reconnect finds no TLS: refused
# and, different on purpose:
#   short           a crafted client sends the first 4 bytes of an ICReq and
#                   the rest 13 s later: nvmet waits and serves it in
#                   plaintext, iotgt closes at its 10 s limit for the ICReq
# Other stages:
#   discover        `nvme discover` against each port mode: the treq and
#                   sectype the host prints must be the same for both targets
#   user            sha256 and sha384 against iotgt_user: same as nvmet
#   held-open       nvmet twice with the sha256 key, a process keeping the
#                   namespace open for 3 s past the first disconnect, as udev
#                   may after fio: the host must show the same both times
#   startup         iotgt refuses to start on a TLS port when the keyring
#                   named by --tls-keyring does not exist, and as an ordinary
#                   user with the default keyring (`.nvme` is root's)
#   wire            the kTLS tests of tests/tls.rs, which skip where the `tls`
#                   module is not loaded: the test binary built on the host
#                   runs here with IOTGT_REQUIRE_KTLS=1, under which a test
#                   that would skip fails; a failed or skipped test fails
#                   the run
#
# Arguments, if any, are case and stage names: only those run (for iterating
# on one); the result line then names them.
#
# No key is ever printed: keys are named by their identity or serial only,
# and the last step searches every recorded file, every target log and the
# kernel log for the key material and fails the run if any of it is found.
#
# The namespace is a loop device over a tmpfs file: the guest root has no
# O_DIRECT. The iotgt release binary and the test binary of tests/tls.rs
# must be built on the host first (testing/run_tls.sh does both).
set -euo pipefail

. "$(dirname "$0")/../common/vt.sh"
. "$(dirname "$0")/../common/root.sh"
. "$(dirname "$0")/../common/nvmet_failure1.sh"
REPO="${IOTGT_REPO:-$(iotgt_top)}"
BIN="$REPO/target/release/iotgt-nvme"
vt_require_root
vt_require_cmd nvme tlshd keyctl fio nsenter ip python3 xxd setpriv prlimit
[ -x "$BIN" ] || { echo "FAIL: $BIN missing (build on host: cargo build --release)"; exit 1; }

# The guest's --exec shell has no session keyring of its own (it falls back
# to root's user-session keyring), and in that state a new keyring can be
# created but not written to: nvme-cli's key insert fails with EACCES. So
# the whole script runs in a fresh session keyring.
if [ -z "${IOTGT_TLS_SESSION:-}" ]; then
	export IOTGT_TLS_SESSION=1
	exec keyctl session iotgt-tls "$0" "$@"
fi

OUTDIR="${VMTEST_DATA_DIR:-/tmp}"
MARK="$OUTDIR/tmp"
RESULT="$OUTDIR/tls_result.txt"
: > "$RESULT"
log()  { printf '%s\n' "$*" | tee -a "$RESULT"; }
fail() { log "[tls] RESULT: FAIL ($*)"; exit 1; }

NQN="nqn.2026-12.io.iotgt:tls-accept"
hostid()  { printf '0a0a0a0a-1111-2222-3333-55555555555%d' "$1"; }
hostnqn() { printf 'nqn.2014-08.org.nvmexpress:uuid:%s' "$(hostid "$1")"; }
DISC_NQN="nqn.2014-08.org.nvmexpress.discovery"
HOSTS=(0 1 2 3 4 5 6 7)
DHCHAP_HOST=4
# dhchap_of HOSTIDX: the DH-HMAC-CHAP hash and DH group of a host that has
# $DHCHAP_KEY on the target, as "<hash> <dhgroup>"; nothing for the others.
dhchap_of() {
	case "$1" in
	"$DHCHAP_HOST") echo "hmac(sha256) null" ;;
	6) echo "hmac(sha256) ffdhe2048" ;;
	7) echo "hmac(sha384) ffdhe3072" ;;
	esac
}
# Test key XX00 of src/dhchap.rs (published, not a secret).
DHCHAP_KEY="DHHC-1:00:1WuZUdJlD4LK9Or8ax3HVbP0QE04UiJWTcovhEj7Wtibs87F:"

CFG=/sys/kernel/config/nvmet
NS=iotgt-tls-tgt
HOST_IP=10.99.0.1
TGT_IP=10.99.0.2
PORT=4420
HOST_RING=iotgt-tls-host
HANDSHAKE_LIMIT=60	# of one handshake; a connect with -i 4 makes 5
CONNECT_LIMIT=300	# of a whole connect
IOTGT_LIMITS=(--icreq-timeout-secs "$HANDSHAKE_LIMIT" --connect-timeout-secs "$CONNECT_LIMIT")
SLOW=12			# slow-handshake: more than the default limits of 10 s
WORK=$(mktemp -d /tmp/iotgt-tls.XXXX)
chmod 755 "$WORK"	# the ordinary user reads its config file here
ONLY=("$@")
sel() { [ ${#ONLY[@]} = 0 ] || [[ " ${ONLY[*]} " == *" $1 "* ]]; }

tgt() { nsenter --net="/run/netns/$NS" "$@"; }

# ---- the ordinary user -----------------------------------------------------
# No capability, no supplementary group. Its keyring is linked into its user
# keyring (@u), which outlives the processes that fill it.
USER_UID=$(cat "$MARK/tls_uid" 2>/dev/null || echo 1000)
USER_RING=iotgt-tls-user
USER_PRIV=(setpriv --reuid "$USER_UID" --regid "$USER_UID" --clear-groups --inh-caps=-all --bounding-set=-all)
as_user() { "${USER_PRIV[@]}" "$@"; }
# The binary that user runs: the checkout's, or a copy beside its config file
# when the checkout is out of its reach (one under /root, say).
USER_BIN="$BIN"
if ! as_user test -x "$BIN"; then
	USER_BIN="$WORK/iotgt-nvme"
	install -m 755 "$BIN" "$USER_BIN"	# not cp: the binary may be 0700
	as_user test -x "$USER_BIN" || fail "uid $USER_UID cannot execute $USER_BIN"
fi
# ukeys CMD...: CMD as that user in a new session keyring that has @u linked,
# which is what makes the keyrings under @u "possessed" (and so writable and
# readable) for CMD. A login session is set up like this by pam_keyinit.
ukeys() { as_user keyctl session - sh -c 'keyctl link @u @s && exec "$@"' sh "$@" 2>&1 | sed '/^Joined session keyring/d'; }

# name | host index | mode | key of host | DH-HMAC-CHAP secret | what must happen
#   mode tls: --tls --tls-key=<that host's key>; auto: --tls alone; plain: no TLS;
#   concat: --concat (secure concatenation), then a reset and a new key twice
#   connected / refused: for nvmet and iotgt alike, and the host must see the
#   same from both. concat: connected, with a new key after each of the two
#   renegotiations. differs: see check_differs.
CASES_TLS=(
	"sha256|0|tls|0||connected"
	"sha384|1|tls|1||connected"
	"sha256-auto|0|auto|||connected"
	"unknown-id|2|tls|2||refused"
	"wrong-key|3|tls|3||refused"
	"plaintext|0|plain|||refused"
	"dhchap-tls|$DHCHAP_HOST|tls|$DHCHAP_HOST||connected"
	"concat-tls-only|6|concat||$DHCHAP_KEY|refused"
	"slow-handshake|0|tls|0||slow"
	"other-host-psk|5|tls|0||differs"
)
CASES_OPT=(
	"opt-tls|0|tls|0||connected"
	"opt-plaintext|0|plain|||connected"
	"opt-dhchap-nosecret|$DHCHAP_HOST|plain|||refused"
	"opt-dhchap|$DHCHAP_HOST|plain||$DHCHAP_KEY|connected"
	"concat-sha256|6|concat||$DHCHAP_KEY|concat"
	"concat-sha384|7|concat||$DHCHAP_KEY|concat"
	"concat-null-group|$DHCHAP_HOST|concat||$DHCHAP_KEY|refused"
)
CASES_PLAIN=(
	"concat-plain|6|concat||$DHCHAP_KEY|refused"
)
CASES_USER=(
	"sha256|0|tls|0||connected"
	"sha384|1|tls|1||connected"
)

TLSHD_HOST_PID="" TLSHD_TGT_PID="" LOOP="" NVMET_PORTDIR="" IOTGT_PID=""
AS=()		# prefix for the key commands: empty (root) or (ukeys)
SECRETS=()	# key material, only ever used by leak_check
HOSTKEY=()	# HOSTKEY[i]: serial of host i's key in $HOST_RING
SUMMARY=()	# "case|nvmet|iotgt|verdict", for the table at the end
FAILED=0
HOLD_NS=""	# seconds a process keeps the namespace open past run_case's disconnect

# ---- cleanup ---------------------------------------------------------------
nvmet_down() {
	set +e
	local i
	[ -n "$NVMET_PORTDIR" ] && { rm -f "$NVMET_PORTDIR/subsystems/$NQN"; rmdir "$NVMET_PORTDIR" 2>/dev/null; }
	NVMET_PORTDIR=""
	for i in "${HOSTS[@]}"; do rm -f "$CFG/subsystems/$NQN/allowed_hosts/$(hostnqn "$i")"; done
	if [ -d "$CFG/subsystems/$NQN" ]; then
		echo 0 > "$CFG/subsystems/$NQN/namespaces/1/enable" 2>/dev/null
		rmdir "$CFG/subsystems/$NQN/namespaces/1" 2>/dev/null
		rmdir "$CFG/subsystems/$NQN" 2>/dev/null
	fi
	for i in "${HOSTS[@]}"; do rmdir "$CFG/hosts/$(hostnqn "$i")" 2>/dev/null; done
	[ -n "$TLSHD_TGT_PID" ] && { kill "$TLSHD_TGT_PID" 2>/dev/null; wait "$TLSHD_TGT_PID" 2>/dev/null; }
	TLSHD_TGT_PID=""
	set -e
}
iotgt_down() {
	[ -z "$IOTGT_PID" ] || { kill "$IOTGT_PID" 2>/dev/null; wait "$IOTGT_PID" 2>/dev/null; } || true
	IOTGT_PID=""
	[ -z "$LOOP" ] || chown 0 "$LOOP"
}
cleanup() {
	set +e
	nvme disconnect -n "$NQN" >/dev/null 2>&1
	nvmet_down
	iotgt_down
	[ -n "$TLSHD_HOST_PID" ] && kill "$TLSHD_HOST_PID" 2>/dev/null && kill -CONT "$TLSHD_HOST_PID"
	[ -n "$LOOP" ] && losetup -d "$LOOP" 2>/dev/null
	ip link del tls-h 2>/dev/null
	ip netns del "$NS" 2>/dev/null
	keyctl clear %:.nvme 2>/dev/null
	as_user keyctl unlink "%:$USER_RING" @u >/dev/null 2>&1
	rm -rf "$WORK"
}
trap cleanup EXIT

# ---- tlshd -----------------------------------------------------------------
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
# then tlshd_detect_kernel_caps). That line is the signal waited for here.
tlshd_start() {
	local name="$1" logf="$2" i ses=()
	shift 2
	[ $# = 0 ] || ses=(keyctl session "tlshd-$name")
	# The GnuTLS debug level (tls) stays 0: what GnuTLS prints at high
	# levels was never checked for key material.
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
	log "[tls] tlshd ($name) ready after ~$((i * 100)) ms"
}

# ---- keys ------------------------------------------------------------------
# No key is ever printed: nvme-cli's output is captured, and only the
# "Inserted TLS key" line and the identity (the key's description) are shown.
#
# gen_key RING HOSTIDX HMAC IDVER [SUBSYSNQN]: a new random PSK for (host,
# subsystem), inserted into RING. Leaves the interchange key in GENKEY.
gen_key() {
	local ring="$1" hi="$2" hmac="$3" ver="$4" sub="${5:-$NQN}" out
	log "[tls] + ${AS:+(uid $USER_UID) }nvme gen-tls-key --keyring=$ring --hostnqn=<host$hi> --subsysnqn=$sub --hmac=$hmac --identity=$ver --insert"
	out=$("${AS[@]}" nvme gen-tls-key --keyring="$ring" --hostnqn="$(hostnqn "$hi")" --subsysnqn="$sub" \
		--hmac="$hmac" --identity="$ver" --insert 2>&1) ||
		fail "gen-tls-key failed for host$hi in $ring: $(grep -v 'NVMeTLSkey-1:' <<<"$out" | tr '\n' ' ')"
	GENKEY=$(grep -o 'NVMeTLSkey-1:[^[:space:]]*' <<<"$out" | head -1)
	[ -n "$GENKEY" ] || fail "gen-tls-key printed no interchange key"
	SECRETS+=("$GENKEY")
	log "[tls]   $(grep -i 'inserted' <<<"$out" || echo 'no "Inserted" line')"
	GENSERIAL=$((16#$(sed -n 's/^Inserted TLS key //p' <<<"$out")))
}
# put_key RING HOSTIDX IDVER KEY: insert an existing interchange key.
put_key() {
	local ring="$1" hi="$2" ver="$3" key="$4" out
	log "[tls] + ${AS:+(uid $USER_UID) }nvme check-tls-key --keyring=$ring --hostnqn=<host$hi> --subsysnqn=$NQN --identity=$ver --keydata=<the key above> --insert"
	out=$("${AS[@]}" nvme check-tls-key --keyring="$ring" --hostnqn="$(hostnqn "$hi")" --subsysnqn="$NQN" \
		--identity="$ver" --keydata="$key" --insert 2>&1) ||
		fail "check-tls-key failed for host$hi in $ring: $(grep -v 'NVMeTLSkey-1:' <<<"$out" | tr '\n' ' ')"
	log "[tls]   $(grep -i 'inserted' <<<"$out" || echo 'no "Inserted" line')"
	PUTSERIAL=$((16#$(sed -n 's/^Inserted TLS key //p' <<<"$out")))
}
# ring_list RING-SPEC LABEL: the identities in a keyring, and remember each
# key's bytes (hex and base64) for leak_check.
ring_list() {
	local id desc
	log "[tls] keyring $2 holds:"
	for id in $("${AS[@]}" keyctl rlist "$1"); do
		desc=$("${AS[@]}" keyctl rdescribe "$id")
		log "    $(printf '%08x' "$id")  ${desc%%;*}  uid $(cut -d';' -f2 <<<"$desc")  ${desc##*;}"
		SECRETS+=("$("${AS[@]}" keyctl pipe "$id" | xxd -p -c 256)" "$("${AS[@]}" keyctl pipe "$id" | base64 -w0)")
	done
}
leak_check() {
	local s f n=0
	for f in "$RESULT" "$WORK"/*.log "$WORK"/*.out "$WORK"/*.txt "$WORK"/*.cmp "$WORK"/*.kmsg "$WORK"/*.json; do
		[ -f "$f" ] || continue
		n=$((n + 1))
		for s in "${SECRETS[@]}"; do
			[ ${#s} -ge 32 ] || fail "leak check: a key string is too short to search for"
			! grep -qF -- "$s" "$f" || fail "key material found in $(basename "$f")"
		done
	done
	dmesg > "$WORK/dmesg.all"
	for s in "${SECRETS[@]}"; do
		! grep -qF -- "$s" "$WORK/dmesg.all" || fail "key material found in the kernel log"
	done
	[ "$n" -gt 0 ] && [ ${#SECRETS[@]} -gt 0 ] || fail "leak check had nothing to search"
	log "[tls] leak check: ${#SECRETS[@]} key strings (interchange, raw hex, raw base64) searched in $n recorded files (the record, connect and fio output, kernel log sections, target and tlshd logs) and the whole kernel log: none found"
}

# ---- host-side observation -------------------------------------------------
nvme_ctrl() {	# controller name (nvmeN) for $NQN, if any
	local d
	for d in /sys/class/nvme/nvme*; do
		[ -e "$d/subsysnqn" ] && [ "$(cat "$d/subsysnqn")" = "$NQN" ] && { basename "$d"; return 0; }
	done
	return 1
}
# Is the host's subsystem for $NQN still in sysfs? It outlives its controller
# for as long as a process has the namespace or /dev/nvmeN open, and keeps
# controller instance 0 until then.
nvme_subsys() { grep -qxF "$NQN" /sys/class/nvme-subsystem/*/subsysnqn 2>/dev/null; }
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
norm() { sed -E 's/cntlid=[0-9]+/cntlid=N/; s/nvme[0-9]+(n[0-9]+)?/nvmeX\1/g; s/key(id)? 0*[1-9a-f][0-9a-f]*\b/key <serial>/g; s/PSK 0*[1-9a-f][0-9a-f]*\b/PSK <serial>/g'; }
# A key serial is random and mostly printed without leading zeros, so it can
# be short. Serial 0 means "no key" and must stay visible.
for s in 3 aeb7b 2f0aeb7b 000aeb7b; do
	[ "$(norm <<<"TLS key $s, PSK $s")" = "TLS key <serial>, PSK <serial>" ] || fail "norm does not mask key serial $s"
done
for s in "key 0, status -13" "PSK 00000000" "key crc mismatch"; do
	[ "$(norm <<<"$s")" = "$s" ] || fail "norm changes '$s'"
done
nvmet_lost_failure1_selftest "$WORK/selftest.kmsg" || fail "nvmet_lost_failure1 is wrong about a recorded kernel log"
# A target log without colors and timestamps.
plain_log() { sed -E 's/\x1b\[[0-9;]*m//g; s/^[0-9TZ:.-]+ +//'; }

fio_verify() {
	fio --name=verify --filename="$1" --rw=write --bsrange=4k-128k --iodepth=16 --numjobs=2 \
		--ioengine=io_uring --direct=1 --size=16m --offset_increment=16m \
		--verify=crc32c --verify_fatal=1 --verify_backlog=64 --group_reporting \
		>"$WORK/fio.out" 2>&1
}

# run_case TARGET NAME HOSTIDX MODE KEYIDX SECRET: one connect. Writes the
# comparable part to $WORK/<target>.<name>.cmp and the full record to .txt.
# With TRY set it is that connect made again: the kernel log section gets a
# marker of its own, the files are written anew.
run_case() {
	local t="$1" name="$2" hi="$3" mode="$4" ki="$5" secret="$6"
	local out="$WORK/$t.$name" tag="tls-$t-$name${TRY:+-try$TRY}" rc ctrl=no ns=no fio=- cname="" dev="" sysfs="-"
	local args=() t0 t1 ioff=0 renew=()
	[ "$mode" = tls ] && args+=(--tls --tls-key="${HOSTKEY[$ki]}")
	[ "$mode" = auto ] && args+=(--tls)
	[ "$mode" = concat ] && args+=(--concat)
	[ -n "$secret" ] && args+=(--dhchap-secret="$secret")
	[ -f "$WORK/$t.log" ] && ioff=$(stat -c %s "$WORK/$t.log")
	rm -f "$WORK/fio.out"
	echo "$tag begin" > /dev/kmsg
	t0=$(date +%s.%N)
	if [ "$name" = slow-handshake ]; then
		kill -STOP "$TLSHD_HOST_PID"
		{ sleep "$SLOW"; kill -CONT "$TLSHD_HOST_PID"; } &
	fi
	set +e
	timeout "$CONNECT_LIMIT" nvme connect -vvv -t tcp -a "$TGT_IP" -s "$PORT" -n "$NQN" -i 4 \
		--hostnqn="$(hostnqn "$hi")" --hostid="$(hostid "$hi")" "${args[@]}" \
		>"$WORK/connect.out" 2>&1
	rc=$?
	set -e
	t1=$(date +%s.%N)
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
			if fio_verify "/dev/$dev"; then fio=pass; else fio=FAIL; fi
		fi
		if [ "$mode" = concat ]; then
			# As blktests nvme/063: a reset repeats the exchange. Then a
			# write to tls_configured_key, which runs the exchange on the
			# TLS admin queue and resets too.
			renew+=("after nvme reset: $(renew_key "$cname" nvme reset "/dev/$cname")")
			renew+=("after a write to tls_configured_key: $(renew_key "$cname" sh -c "echo 0 > /sys/class/nvme/$cname/tls_configured_key")")
			if [ "$ns" = yes ] && fio_verify "/dev/$dev"; then renew+=("fio --verify after them: pass"); else renew+=("fio --verify after them: FAIL"); fi
		fi
	fi
	if [ -n "$HOLD_NS" ] && [ "$ns" = yes ]; then
		# Opened here, not by the background job, which could be too late.
		exec 7<"/dev/$dev"; sleep "$HOLD_NS" <&7 & exec 7<&-
	fi
	nvme disconnect -n "$NQN" >/dev/null 2>&1 || true
	[ -z "$HOLD_NS" ] || nvme_subsys || fail "$t $name: the subsystem was not held past the disconnect"
	# Also for the subsystem: a connect that finds it gets instance 1, and
	# nvme-cli says what it scanned.
	for _ in $(seq 1 40); do nvme_ctrl >/dev/null || nvme_subsys || break; sleep 0.25; done
	nvme_ctrl >/dev/null && fail "$t $name: controller did not go away"
	nvme_subsys && fail "$t $name: subsystem did not go away"
	echo "$tag end" > /dev/kmsg
	kmsg_section "$tag" begin > "$out.kmsg"
	{
		echo "connect exit status: $rc"
		# -vvv adds the option string given to the kernel and the errno text.
		echo "connect options: $(sed -n "s/^connect ctrl, '\\(.*\\)'\$/\\1/p" "$WORK/connect.out" | sed -E 's/tls_key=0x[0-9a-f]+/tls_key=<serial>/')"
		echo "connect message: $(grep -vE "^(kernel supports|connect ctrl, ')" "$WORK/connect.out" | tr '\n' ' ' | norm)"
		echo "controller appeared: $ctrl"
		echo "controller sysfs: $sysfs"
		echo "namespace appeared: $ns"
		echo "fio --verify: $fio"
		[ ${#renew[@]} = 0 ] || printf '%s\n' "${renew[@]}"
		echo "host kernel log:"
		grep -E '^(nvme nvme[0-9]+|nvme_tcp|nvme|nvme_fabrics|nvme_keyring): ' "$out.kmsg" | norm | sed 's/^/  /' || true
	} > "$out.cmp"
	{
		cat "$out.cmp"
		echo "connect took: $(awk -v a="$t0" -v b="$t1" 'BEGIN { printf "%.2f s", b - a }')"
		# Not compared: the target's own side of the case.
		if [ -f "$WORK/$t.log" ]; then
			echo "target log (WARN and ERROR lines):"
			tail -c "+$((ioff + 1))" "$WORK/$t.log" | plain_log | grep -E '^ *(WARN|ERROR) ' |
				sed -E 's/(qid|cntlid|tag|cid)=[0-9]+/\1=N/g; s/:[0-9]+ -> /:PORT -> /' | cut -c1-300 | sort | uniq -c | sed 's/^ */  x/' || true
		else
			echo "target kernel log:"
			grep -E '^nvmet' "$out.kmsg" | norm | sort | uniq -c | sed 's/^ */  x/' || true
		fi
	} > "$out.txt"
	[ ! -s "$WORK/fio.out" ] || cp "$WORK/fio.out" "$out.fio.out"
}
# renew_key CTRL COMMAND...: run COMMAND, which makes the host negotiate a
# new generated key, wait for the controller to be live again, and say what
# became of its TLS key.
renew_key() {
	local c="$1" before after rc=0 state=""
	shift
	before=$(cat "/sys/class/nvme/$c/tls_key" 2>/dev/null || true)
	"$@" >/dev/null 2>&1 || rc=$?
	for _ in $(seq 1 480); do
		state=$(cat "/sys/class/nvme/$c/state" 2>/dev/null || echo gone)
		[ "$state" = live ] || [ "$state" = gone ] && break
		sleep 0.25
	done
	after=$(cat "/sys/class/nvme/$c/tls_key" 2>/dev/null || true)
	if [ -z "$after" ]; then echo "exit status $rc, state=$state, no TLS key"
	elif [ "$after" = "$before" ]; then echo "exit status $rc, state=$state, the same TLS key"
	else echo "exit status $rc, state=$state, a new TLS key"; fi
}
connected() { grep -q '^connect exit status: 0$' "$1" && grep -q '^namespace appeared: yes$' "$1" && grep -q '^fio --verify: pass$' "$1"; }
# concat: connected over TLS with a generated key, and a new key after each
# of the two renegotiations.
concat()    { connected "$1" && grep -q '^controller sysfs: tls_mode=concat, tls_key set, state=live$' "$1" &&
	grep -q '^after nvme reset: exit status 0, state=live, a new TLS key$' "$1" &&
	grep -q '^after a write to tls_configured_key: exit status 0, state=live, a new TLS key$' "$1" &&
	grep -q '^fio --verify after them: pass$' "$1"; }
# slow: connected, and the handshake did wait for the host's tlshd.
slow()      { connected "$1" && awk -v min="$SLOW" '/^connect took: / { ok = $3 >= min } END { exit !ok }' "${1%.cmp}.txt"; }
refused()   { ! grep -q '^connect exit status: 0$' "$1" && grep -q '^controller appeared: no$' "$1"; }
# outcome FILE: the host's outcome in a few words, for the table.
outcome() {
	if concat "$1"; then
		echo "connected (tls_mode concat), fio --verify pass, 2 new keys"
	elif connected "$1"; then
		echo "connected, fio --verify pass"
	elif refused "$1"; then
		# the last host kernel log line says why
		echo "refused ($(awk '/^host kernel log:/ { on = 1; next } on { l = $0 } END { sub(/^  (nvme nvmeX|nvme_tcp|nvme_fabrics|nvme): /, "", l); print l }' "$1" | cut -c1-70))"
	else
		echo "exit $(sed -n 's/^connect exit status: //p' "$1"), controller $(sed -n 's/^controller appeared: //p' "$1"), fio $(sed -n 's/^fio --verify: //p' "$1")"
	fi
}

# ---- Targets ---------------------------------------------------------------
# <kind>_start NAME MODE: a listener for $NQN on $TGT_IP:$PORT inside the
# namespace $NS, backed by $LOOP, with the eight hosts allowed and the
# hosts of dhchap_of keyed. MODE is tls (TLS-only), opt (TLS or plaintext) or
# plain.

# Kernel nvmet. tsas tls1.3 turns treq into "required", so the port is
# TLS-only; "not required" written after it makes a TLS-or-plaintext port.
# A plain port is written as the other tests of this harness write one
# (iotgt_dhchap.sh, common/nvmet.sh): no treq, no tsas. The listener socket
# is created in the namespace of the process that writes the subsystem
# symlink.
nvmet_start() {
	local name="$1" mode="$2" sub="$CFG/subsystems/$NQN" id i h hash group
	if [ "$mode" != plain ]; then
		tlshd_start "$name" "$WORK/tlshd-$name.log" tgt
		TLSHD_TGT_PID=$TLSHD_PID
	fi
	mkdir "$sub"
	echo 0 > "$sub/attr_allow_any_host"
	mkdir "$sub/namespaces/1"
	echo -n "$LOOP" > "$sub/namespaces/1/device_path"
	echo 1 > "$sub/namespaces/1/enable"
	for i in "${HOSTS[@]}"; do
		h="$CFG/hosts/$(hostnqn "$i")"
		mkdir "$h"
		if [ -n "$(dhchap_of "$i")" ]; then
			read -r hash group <<<"$(dhchap_of "$i")"
			echo "$DHCHAP_KEY" > "$h/dhchap_key"
			echo "$hash" > "$h/dhchap_hash"
			[ "$group" = null ] || echo "$group" > "$h/dhchap_dhgroup"
		fi
		ln -s "$h" "$sub/allowed_hosts/$(hostnqn "$i")"
	done
	for id in $(seq 1 99); do [ -e "$CFG/ports/$id" ] || { NVMET_PORTDIR="$CFG/ports/$id"; break; }; done
	mkdir "$NVMET_PORTDIR"
	echo tcp > "$NVMET_PORTDIR/addr_trtype"		# first: it clears tsas
	echo ipv4 > "$NVMET_PORTDIR/addr_adrfam"
	echo "$TGT_IP" > "$NVMET_PORTDIR/addr_traddr"
	echo "$PORT" > "$NVMET_PORTDIR/addr_trsvcid"
	[ "$mode" = plain ] || echo tls1.3 > "$NVMET_PORTDIR/addr_tsas"
	[ "$mode" != opt ] || echo "not required" > "$NVMET_PORTDIR/addr_treq"
	tgt ln -s "$sub" "$NVMET_PORTDIR/subsystems/$NQN"
	log "[tls] $name: kernel nvmet, configfs port reads tsas=$(cat "$NVMET_PORTDIR/addr_tsas") treq=$(cat "$NVMET_PORTDIR/addr_treq")"
}

# iotgt-nvme, the release binary, from an nvmetcli-format file that says
# what the configfs writes above say. It needs no tlshd: s2n does the
# handshake in the target. EXTRA is the rest of its command line; with USER
# set it runs as the ordinary user, who is given the loop device (the port,
# 4420, is not a privileged one).
iotgt_config() {	# MODE FILE
	local mode="$1" i hosts="" allowed="" sec="" hash group
	for i in "${HOSTS[@]}"; do
		if [ -n "$(dhchap_of "$i")" ]; then
			read -r hash group <<<"$(dhchap_of "$i")"
			hosts+="{\"nqn\":\"$(hostnqn "$i")\",\"dhchap\":{\"key\":\"$DHCHAP_KEY\",\"hash\":\"$hash\",\"dhgroup\":\"$group\"}},"
		else
			hosts+="{\"nqn\":\"$(hostnqn "$i")\"},"
		fi
		allowed+="\"$(hostnqn "$i")\","
	done
	hosts="${hosts%,}"; allowed="${allowed%,}"
	[ "$mode" = plain ] || sec=", \"tsas\": \"tls1.3\""
	[ "$mode" != opt ] || sec+=", \"treq\": \"not required\""
	cat > "$2" <<JSON
{
  "hosts": [ $hosts ],
  "ports": [ { "addr": { "adrfam": "ipv4", "traddr": "$TGT_IP", "trsvcid": "$PORT", "trtype": "tcp"$sec },
               "portid": 1, "subsystems": [ "$NQN" ] } ],
  "subsystems": [ { "attr": { "allow_any_host": "0" }, "allowed_hosts": [ $allowed ],
                    "namespaces": [ { "nsid": 1, "enable": 1, "device": { "path": "$LOOP" } } ],
                    "nqn": "$NQN" } ]
}
JSON
}
iotgt_start() {	# NAME MODE USER(y|n) EXTRA...
	local name="$1" mode="$2" user="$3" pre=() bin="$BIN"
	shift 3
	iotgt_config "$mode" "$WORK/$name.json"
	if [ "$user" = y ]; then
		chown "$USER_UID" "$LOOP"
		# Without CAP_IPC_LOCK the IO buffers count against RLIMIT_MEMLOCK,
		# whose usual 8 MiB is too small for one IO queue.
		pre=(prlimit --memlock=unlimited:unlimited "${USER_PRIV[@]}")
		bin="$USER_BIN"
		log "[tls] $name: runs as uid $(as_user id -u) gid $(as_user id -g) groups $(as_user id -G), capabilities: $(as_user grep -E '^Cap(Eff|Bnd)' /proc/self/status | tr -s '\t\n' ' ')"
	fi
	# nsenter is run directly, not through tgt(): a function put in the
	# background runs in a subshell, and $! would be that subshell.
	# `keyctl session`: a session keyring of its own, without the user
	# keyring, which is what a systemd service gets by default.
	nsenter --net="/run/netns/$NS" "${pre[@]}" keyctl session "tgt-$name" "$bin" --transport tcp \
		--config "$WORK/$name.json" --io-threads 4 --control-socket "/tmp/iotgt-tls-$name.sock" "$@" \
		>"$WORK/$name.log" 2>&1 &
	IOTGT_PID=$!
	for _ in $(seq 1 60); do grep -q "listening on" "$WORK/$name.log" 2>/dev/null && break; sleep 0.25; done
	grep -q "listening on" "$WORK/$name.log" || { plain_log < "$WORK/$name.log"; fail "$name never listened"; }
	log "[tls] $name: iotgt-nvme --transport tcp --config <file> --io-threads 4${*:+ $*}; port tsas=$([ "$mode" = plain ] && echo '(absent)' || echo tls1.3) treq=$([ "$mode" = opt ] && echo 'not required' || echo '(absent)')"
}
# keyring_found NAME KEYRING HOW: the target's log must say that it found
# KEYRING the way HOW names (ProcKeys: by name in /proc/keys, the path of
# `.nvme`; UserKeyring: under the caller's user keyring).
keyring_found() {
	local line
	line=$(plain_log < "$WORK/$1.log" | grep 'TLS PSK keyring linked into the process keyring' | head -1 || true)
	if grep -q "keyring=\"\\?$2\"\\? " <<<"$line " && grep -q "found=$3" <<<"$line"; then
		log "[tls] $1: keyring '$2' found as $3 (target log: $(sed -E 's/^ *INFO +//; s/serial=[0-9a-f]+/serial=<serial>/' <<<"$line"))"
	else
		FAILED=1
		log "[tls] $1: UNEXPECTED: the target's log does not say that keyring '$2' was found as $3: ${line:-no such line}"
	fi
}

target_up() {
	case "$1" in
	nvmet)       nvmet_start nvmet tls ;;
	nvmet_opt)   nvmet_start nvmet_opt opt ;;
	nvmet_plain) nvmet_start nvmet_plain plain ;;
	# held-open: a name of its own, so that nvmet's tlshd log stays for leak_check
	nvmet_held)  nvmet_start nvmet_held tls ;;
	iotgt)       iotgt_start iotgt tls n --tls-keyring .nvme "${IOTGT_LIMITS[@]}"; keyring_found iotgt .nvme ProcKeys ;;
	# no --tls-keyring: the default
	iotgt_opt)   iotgt_start iotgt_opt opt n "${IOTGT_LIMITS[@]}"; keyring_found iotgt_opt .nvme ProcKeys ;;
	# the default limit, which the case short checks
	iotgt_short) iotgt_start iotgt_short opt n ;;
	iotgt_plain) iotgt_start iotgt_plain plain n ;;
	iotgt_user)  iotgt_start iotgt_user tls y --tls-keyring "$USER_RING" "${IOTGT_LIMITS[@]}"; keyring_found iotgt_user "$USER_RING" UserKeyring ;;
	esac
}
target_down() { case "$1" in nvmet*) nvmet_down ;; *) iotgt_down ;; esac; }

# ---- discovery -------------------------------------------------------------
# discover_case TARGET LABEL [nvme discover options...]: what the host prints
# for the entry of $NQN, to $WORK/<target>.discover-<label>.cmp.
discover_case() {
	local t="$1" label="$2" rc out="$WORK/$1.discover-$2"
	shift 2
	set +e
	timeout 120 nvme discover -t tcp -a "$TGT_IP" -s "$PORT" \
		--hostnqn="$(hostnqn 0)" --hostid="$(hostid 0)" "$@" >"$out.out" 2>&1
	rc=$?
	set -e
	{
		echo "discover exit status: $rc"
		awk -v nqn="$NQN" '
			function flush() { if (subnqn == nqn) { n++; printf "entry of the subsystem: treq: %s; sectype: %s\n", treq, sectype } }
			/^=====Discovery Log Entry/ { flush(); subnqn = treq = sectype = "" }
			/^treq:/    { treq = $0; sub(/^treq:[ \t]*/, "", treq) }
			/^subnqn:/  { subnqn = $2 }
			/^sectype:/ { sectype = $2 }
			END { flush(); if (!n) print "entry of the subsystem: none" }' "$out.out"
	} > "$out.cmp"
}
# The bytes behind what nvme-cli prints (libnvme's nvmf_treq_str,
# nvmf_sectype_str).
treq_byte() {
	case "$1" in
	*"treq: not specified, sq flow control disable supported;"*) echo 0x04 ;;
	*"treq: required, sq flow control disable supported;"*)      echo 0x05 ;;
	*"treq: not required, sq flow control disable supported;"*)  echo 0x06 ;;
	*"treq: not specified;"*) echo 0x00 ;;
	*"treq: required;"*)      echo 0x01 ;;
	*"treq: not required;"*)  echo 0x02 ;;
	*) echo "?" ;;
	esac
}
# discover_cmp NVMET IOTGT LABEL DESCRIPTION
discover_cmp() {
	local a="$WORK/$1.discover-$3.cmp" b="$WORK/$2.discover-$3.cmp" la lb verdict=same
	la=$(sed -n 's/^entry of the subsystem: //p' "$a"); lb=$(sed -n 's/^entry of the subsystem: //p' "$b")
	if ! cmp -s "$a" "$b" || ! grep -q '^discover exit status: 0$' "$a" || [ "$la" = none ] || [ -z "$la" ]; then
		verdict=DIFFERENT; FAILED=1
		log "[tls] discover, $4: UNEXPECTED"
		diff -u --label "$1" --label "$2" "$a" "$b" | sed 's/^/  /' | tee -a "$RESULT" || true
		sed 's/^/  nvmet: /' "$WORK/$1.discover-$3.out" | tee -a "$RESULT"
		sed 's/^/  iotgt: /' "$WORK/$2.discover-$3.out" | tee -a "$RESULT"
	fi
	log "[tls] discover, $4: nvmet lists $la (treq byte $(treq_byte "$la;")); iotgt lists $lb (treq byte $(treq_byte "$lb;")) -> $verdict"
	SUMMARY+=("discover, $4|$la|$lb|$verdict")
}

# ---- the short first segment -----------------------------------------------
# A crafted plaintext client on the TLS-or-plaintext port: the first 4 bytes
# of an ICReq, nothing for 13 s, then the other 124 if the connection is
# still open.
short_case() {
	local t="$1"
	cat > "$WORK/short.py" <<-'PY'
	import select, socket, struct, sys, time
	ip, port = sys.argv[1], int(sys.argv[2])
	icreq = struct.pack('<BBBBIHBBI', 0, 0, 128, 0, 128, 0, 0, 0, 0).ljust(128, b'\0')
	def wait(s, secs):
	    t = time.monotonic()
	    r, _, _ = select.select([s], [], [], secs)
	    dt = time.monotonic() - t
	    if not r:
	        return False, 'still open after %.0f s, nothing received' % secs
	    try:
	        d = s.recv(4096)
	    except ConnectionResetError:
	        return True, 'reset by the target (RST) after %.1f s' % dt
	    if not d:
	        return True, 'closed by the target (FIN) after %.1f s' % dt
	    return False, '%d bytes received, first byte (PDU type) %d' % (len(d), d[0])
	s = socket.create_connection((ip, port), timeout=5)
	s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
	s.sendall(icreq[:4])
	closed, what = wait(s, 13)
	print('4 bytes of an ICReq sent: ' + what)
	if not closed:
	    try:
	        s.sendall(icreq[4:])
	        print('then the other 124 bytes: ' + wait(s, 5)[1])
	    except OSError as e:
	        print('then the other 124 bytes: send failed: %s' % e)
	PY
	timeout 40 python3 "$WORK/short.py" "$TGT_IP" "$PORT" > "$WORK/$t.short.txt" 2>&1 ||
		echo "client failed or timed out" >> "$WORK/$t.short.txt"
}

# ---- comparing -------------------------------------------------------------
show() { sed 's/^/    /' "$1" | tee -a "$RESULT"; }
# check_same REF TARGET NAME WANT [LABEL]: both must have ended as WANT, and
# the host must have seen the same from both.
check_same() {
	local r="$1" t="$2" name="$3" want="$4" label="${5:-$3}" x a="$WORK/$1.$3" b="$WORK/$2.$3" verdict=same
	for x in "$a" "$b"; do
		"$want" "$x.cmp" || verdict="NOT AS EXPECTED ($want)"
	done
	[ "$verdict" != same ] || cmp -s "$a.cmp" "$b.cmp" || verdict=DIFFERENT
	SUMMARY+=("$label|$(outcome "$a.cmp")|$(outcome "$b.cmp")|$verdict")
	if [ "$verdict" = same ]; then
		log "[tls] $label (expected: $want): the host saw the same from $r and $t (connect took $(sed -n 's/^connect took: //p' "$a.txt") and $(sed -n 's/^connect took: //p' "$b.txt"))"
		show "$a.cmp"
		return 0
	fi
	FAILED=1
	log "[tls] $label (expected: $want): UNEXPECTED: $verdict"
	log "  $r:"; show "$a.txt"
	log "  $t:"; show "$b.txt"
	diff -u --label "$r" --label "$t" "$a.cmp" "$b.cmp" | sed 's/^/  /' | tee -a "$RESULT" || true
	for x in "$a" "$b"; do [ ! -f "$x.fio.out" ] || tail -20 "$x.fio.out" | tee -a "$RESULT"; done
}
# check_differs REF TARGET NAME: a case where iotgt differs from nvmet on
# purpose (docs/design/auth-tls.md 5.3). Each side's outcome is asserted.
check_differs() {
	local r="$1" t="$2" name="$3" a="$WORK/$1.$3" b="$WORK/$2.$3" verdict="expected difference" na nb
	case "$name" in
	other-host-psk)
		# nvmet does not compare the PSK identity with the Connect's host
		# NQN; iotgt refuses the Connect with CONNECT_INVALID_HOST, which
		# the host logs as "Connect for subsystem ... is not allowed".
		connected "$a.cmp" || verdict="NOT AS EXPECTED (nvmet must serve it)"
		{ refused "$b.cmp" && grep -qE "^  nvme nvmeX: Connect for subsystem $NQN is not allowed, hostnqn: $(hostnqn 5)\$" "$b.cmp" &&
			grep -q 'TLS handshake complete$' "$b.cmp"; } ||
			verdict="NOT AS EXPECTED (iotgt must refuse the Connect with CONNECT_INVALID_HOST, after a completed handshake)"
		na=$(outcome "$a.cmp"); nb=$(outcome "$b.cmp")
		;;
	short)
		a="$WORK/$r.short"; b="$WORK/$t.short"
		grep -q '^4 bytes of an ICReq sent: still open after 13 s' "$a.txt" &&
			grep -q '^then the other 124 bytes: 128 bytes received, first byte (PDU type) 1$' "$a.txt" ||
			verdict="NOT AS EXPECTED (nvmet must wait and then answer with an ICResp)"
		grep -qE '^4 bytes of an ICReq sent: (closed|reset) by the target \((FIN|RST)\) after (9\.[5-9]|1[01]\.[0-9]) s$' "$b.txt" ||
			verdict="NOT AS EXPECTED (iotgt must close at its 10 s deadline)"
		na=$(tr '\n' ';' < "$a.txt" | sed 's/;$//; s/;/; /g'); nb=$(tr '\n' ';' < "$b.txt" | sed 's/;$//; s/;/; /g')
		;;
	esac
	SUMMARY+=("$name|$na|$nb|$verdict")
	[ "$verdict" = "expected difference" ] || FAILED=1
	log "[tls] $name: $([ "$verdict" = "expected difference" ] && echo "EXPECTED DIFFERENCE (design 5.3), not a failure" || echo "UNEXPECTED: $verdict")"
	log "  $r:"; show "$a.txt"
	log "  $t:"; show "$b.txt"
}

# run_cases TARGET CASE...: every selected case against the target that is up.
run_cases() {
	local t="$1" c name hi mode ki secret want try
	shift
	for c in "$@"; do
		IFS='|' read -r name hi mode ki secret want <<<"$c"
		sel "$name" || continue
		run_case "$t" "$name" "$hi" "$mode" "$ki" "$secret"
		for try in 2 3; do
			[[ "$t" == nvmet* ]] && [ "$want" = refused ] || break	# never iotgt
			nvmet_lost_failure1 "$WORK/$t.$name.kmsg" || break
			log "[tls] $t $name: kernel nvmet closed the connection before it sent its Failure1, and the host waited for its admin timeout (connect took $(sed -n 's/^connect took: //p' "$WORK/$t.$name.txt"); issue #54): connect $try of 3"
			TRY=$try run_case "$t" "$name" "$hi" "$mode" "$ki" "$secret"
		done
	done
}
# cmp_cases REF TARGET LABEL-PREFIX CASE...
cmp_cases() {
	local r="$1" t="$2" pfx="$3" c name hi mode ki secret want
	shift 3
	for c in "$@"; do
		IFS='|' read -r name hi mode ki secret want <<<"$c"
		sel "$name" || continue
		log ""
		if [ "$want" = differs ]; then check_differs "$r" "$t" "$name"
		else check_same "$r" "$t" "$name" "$want" "$pfx$name"; fi
	done
}
any_sel() {	# CASE...: is one of them selected?
	local c
	for c in "$@"; do sel "${c%%|*}" && return 0; done
	return 1
}

# ---- setup -----------------------------------------------------------------
modprobe nvme-tcp; modprobe nvmet; modprobe nvmet-tcp
modprobe tls
modprobe loop 2>/dev/null || fail "no loop device support (CONFIG_BLK_DEV_LOOP)"
for m in nvme_tcp nvmet_tcp; do
	echo "$HANDSHAKE_LIMIT" > "/sys/module/$m/parameters/tls_handshake_timeout" || fail "cannot set the TLS handshake limit of $m"
done
[ -e /sys/kernel/config/nvmet ] || mount -t configfs none /sys/kernel/config
keyctl describe %:.nvme >/dev/null 2>&1 || fail "no .nvme keyring (CONFIG_NVME_KEYRING)"
log "[tls] guest kernel $(uname -r); $(nvme version | head -1); $(tlshd --version 2>&1 | head -1)"
[ ! -s "$MARK/tls_host_load" ] || log "[tls] load average of the machine running the VM, before the run: $(cat "$MARK/tls_host_load")"

# The handshake status values are only at debug level in the host driver.
DD=/proc/dynamic_debug/control
if [ -w "$DD" ]; then
	for f in nvme_tcp_tls_done nvme_tcp_start_tls nvmet_tcp_tls_handshake_done nvmet_tcp_tls_handshake nvmet_tcp_tls_key_lookup nvmet_tcp_try_peek_pdu; do
		echo "func $f +p" > "$DD" 2>/dev/null || true
	done
else
	log "[tls] note: no dynamic debug, the handshake status lines will be missing"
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

# Keys. The host's keyring is created in this script's session keyring and
# named to nvme-cli by its name (a decimal serial is not accepted by
# gen-tls-key). The ordinary user has a keyring of its own, $USER_RING,
# linked into its user keyring, and fills it with nvme-cli as the script
# fills `.nvme`: the SHA-256 key is generated by that user (gen-tls-key
# --insert) and then given to the host and to `.nvme`; the SHA-384 key is
# generated for the host and inserted by the user (check-tls-key --insert).
keyctl clear %:.nvme
keyctl newring "$HOST_RING" @s >/dev/null
as_user keyctl newring "$USER_RING" @u >/dev/null || fail "uid $USER_UID cannot make a keyring in its user keyring"
log "[tls] uid $USER_UID: keyctl newring $USER_RING @u; from here on (uid $USER_UID) means: keyctl session - sh -c 'keyctl link @u @s && exec nvme ...'"
AS=(ukeys); gen_key "$USER_RING" 0 1 1; AS=()		# host 0, SHA-256: the user's own key
put_key "$HOST_RING" 0 1 "$GENKEY"; HOSTKEY[0]=$PUTSERIAL
put_key .nvme 0 1 "$GENKEY"
gen_key "$HOST_RING" 1 2 1; HOSTKEY[1]=$GENSERIAL	# host 1, SHA-384
put_key .nvme 1 1 "$GENKEY"
AS=(ukeys); put_key "$USER_RING" 1 1 "$GENKEY"; AS=()
gen_key "$HOST_RING" 2 1 1; HOSTKEY[2]=$GENSERIAL	# host 2: the host only
# Host 3: identity version 0 carries no digest of the key, so two different
# keys get the same identity.
gen_key "$HOST_RING" 3 1 0; HOSTKEY[3]=$GENSERIAL
gen_key .nvme 3 1 0
gen_key "$HOST_RING" "$DHCHAP_HOST" 1 1; HOSTKEY[$DHCHAP_HOST]=$GENSERIAL
put_key .nvme "$DHCHAP_HOST" 1 "$GENKEY"
# Discovery over TLS: nvme-cli 2.16 does not hand --tls-key to a discovery
# controller, so the host's kernel looks for a PSK of (host 0, the discovery
# NQN) in `.nvme`, where the targets find it too.
gen_key .nvme 0 1 1 "$DISC_NQN"
unset GENKEY
ring_list "%:$HOST_RING" "$HOST_RING (host)"
ring_list %:.nvme ".nvme (nvmet, and iotgt as root)"
AS=(ukeys); ring_list "%:$USER_RING" "$USER_RING (uid $USER_UID; read as that user)"; AS=()

# ---- run -------------------------------------------------------------------
# The TLS-only port.
if any_sel "${CASES_TLS[@]}" || sel discover; then
	for t in nvmet iotgt; do
		log ""; log "======== target: $t (TLS-only port) ========"
		target_up "$t"
		run_cases "$t" "${CASES_TLS[@]}"
		! sel discover || discover_case "$t" tls --tls
		target_down "$t"
	done
	log ""; log "======== TLS-only port: nvmet against iotgt ========"
	cmp_cases nvmet iotgt "" "${CASES_TLS[@]}"
fi

# The TLS-or-plaintext port.
if any_sel "${CASES_OPT[@]}" || sel discover || sel short; then
	for t in nvmet_opt iotgt_opt; do
		log ""; log "======== target: $t (TLS-or-plaintext port) ========"
		target_up "$t"
		run_cases "$t" "${CASES_OPT[@]}"
		if sel discover; then
			discover_case "$t" opt-tls --tls
			discover_case "$t" opt-plaintext
		fi
		! sel short || [ "$t" != nvmet_opt ] || short_case "$t"
		target_down "$t"
	done
	if sel short; then target_up iotgt_short; short_case iotgt_short; target_down iotgt_short; fi
	log ""; log "======== TLS-or-plaintext port: nvmet against iotgt ========"
	cmp_cases nvmet_opt iotgt_opt "" "${CASES_OPT[@]}"
	if sel short; then log ""; check_differs nvmet_opt iotgt_short short; fi
fi

# The plain port.
if any_sel "${CASES_PLAIN[@]}" || sel discover; then
	for t in nvmet_plain iotgt_plain; do
		log ""; log "======== target: $t (plain port) ========"
		target_up "$t"
		run_cases "$t" "${CASES_PLAIN[@]}"
		! sel discover || discover_case "$t" plain
		target_down "$t"
	done
	if any_sel "${CASES_PLAIN[@]}"; then
		log ""; log "======== plain port: nvmet against iotgt ========"
		cmp_cases nvmet_plain iotgt_plain "" "${CASES_PLAIN[@]}"
	fi
fi

# Discovery: every mode side by side.
if sel discover; then
	log ""; log "======== discovery: the entry of the subsystem as the host prints it ========"
	discover_cmp nvmet_plain iotgt_plain plain "plain port (no treq, no tsas written)"
	discover_cmp nvmet iotgt tls "TLS-only port, over TLS"
	discover_cmp nvmet_opt iotgt_opt opt-tls "TLS-or-plaintext port, over TLS"
	discover_cmp nvmet_opt iotgt_opt opt-plaintext "TLS-or-plaintext port, in plaintext"
fi

# iotgt as an ordinary user, against what nvmet gave on its TLS-only port.
if sel user; then
	log ""; log "======== target: iotgt_user (TLS-only port, uid $USER_UID, --tls-keyring $USER_RING) ========"
	# Who can see the user's keyring: not root from outside.
	log "[tls] uid 0 sees $(grep -c " $USER_RING: " /proc/keys || true) keyring called $USER_RING in /proc/keys (0 = not visible)"
	if [ ! -f "$WORK/nvmet.sha256.cmp" ] || [ ! -f "$WORK/nvmet.sha384.cmp" ]; then
		target_up nvmet; run_case nvmet sha256 0 tls 0 ""; run_case nvmet sha384 1 tls 1 ""; target_down nvmet
	fi
	target_up iotgt_user
	for c in "${CASES_USER[@]}"; do
		IFS='|' read -r name hi mode ki secret want <<<"$c"
		run_case iotgt_user "$name" "$hi" "$mode" "$ki" "$secret"
	done
	target_down iotgt_user
	for c in "${CASES_USER[@]}"; do
		IFS='|' read -r name hi mode ki secret want <<<"$c"
		log ""; check_same nvmet iotgt_user "$name" "$want" "user: $name"
	done
fi

# The connect after a disconnect that left the namespace open (issue #42).
if sel held-open; then
	log ""; log "======== target: nvmet (TLS-only port), connected again after a disconnect with the namespace still open ========"
	target_up nvmet_held
	HOLD_NS=3 run_case nvmet_held held-open 0 tls 0 ""
	run_case nvmet_again held-open 0 tls 0 ""
	target_down nvmet_held
	log ""; check_same nvmet_held nvmet_again held-open connected "held-open (nvmet twice)"
fi

# Startup refusals of a TLS port.
# startup_case LABEL WANTED-MESSAGE COMMAND...: the command must exit with an
# error, by itself, and say WANTED-MESSAGE.
startup_case() {
	local label="$1" want="$2" rc verdict=refused
	shift 2
	set +e
	timeout 20 nsenter --net="/run/netns/$NS" "$@" > "$WORK/startup.log" 2>&1
	rc=$?
	set -e
	{ [ "$rc" != 0 ] && [ "$rc" != 124 ] && grep -qF -- "$want" "$WORK/startup.log"; } || { verdict="NOT REFUSED AS EXPECTED"; FAILED=1; }
	log "[tls] startup, $label: exit status $rc -> $verdict"
	plain_log < "$WORK/startup.log" | grep -E "^ *(ERROR|Error)|$want" | cut -c1-600 | sed 's/^/    /' | tee -a "$RESULT" || true
	SUMMARY+=("startup: $label|-|exit $rc, $([ "$verdict" = refused ] && echo 'says what to fix' || echo 'see above')|$verdict")
	cp "$WORK/startup.log" "$WORK/startup-$(tr -c 'a-z0-9\n' '-' <<<"$label").log"
}
if sel startup; then
	log ""; log "======== startup refusals (iotgt, TLS-only port) ========"
	iotgt_config tls "$WORK/startup.json"
	startup_case "--tls-keyring names a keyring that does not exist" \
		"the keyring 'iotgt-tls-no-such-keyring' that holds the PSKs cannot be found or searched" \
		keyctl session tgt-startup "$BIN" --transport tcp --config "$WORK/startup.json" \
		--control-socket /tmp/iotgt-tls-startup.sock --tls-keyring iotgt-tls-no-such-keyring
	chown "$USER_UID" "$LOOP"
	startup_case "an ordinary user with the default keyring" \
		"the keyring '.nvme' that holds the PSKs cannot be found or searched" \
		"${USER_PRIV[@]}" keyctl session tgt-startup "$USER_BIN" --transport tcp --config "$WORK/startup.json" \
		--control-socket /tmp/iotgt-tls-startup.sock
	chown 0 "$LOOP"
	log "[tls] startup: not run: a TLS port without kernel TLS (the tls module cannot be unloaded here once nvme-tcp holds it; tests/nvmet_config.rs covers the refusal with a failing probe)"
fi

# The kTLS wire tests of tests/tls.rs, with the tls module loaded.
if sel wire; then
	log ""; log "======== tests/tls.rs in the guest (tls module loaded) ========"
	TEST_BIN=$(cat "$MARK/tls_test_bin" 2>/dev/null || true)
	if [ -z "$TEST_BIN" ] || [ ! -x "$TEST_BIN" ]; then
		FAILED=1
		log "[tls] wire tests: UNEXPECTED: no test binary (testing/run_tls.sh names it in $MARK/tls_test_bin): '${TEST_BIN:-}'"
		SUMMARY+=("tests/tls.rs in the guest|-|no test binary|NOT RUN")
	else
		set +e
		# IOTGT_REQUIRE_KTLS=1: a test that cannot do kTLS here fails, where
		# it would skip and pass on a machine without the module.
		(cd "$REPO" && IOTGT_REQUIRE_KTLS=1 timeout 600 "$TEST_BIN") > "$WORK/wire.out" 2>&1
		rc=$?
		set -e
		res=$(grep '^test result:' "$WORK/wire.out" | tail -1 || true)
		skipped=$(grep -c 'SKIPPED' "$WORK/wire.out" || true)
		verdict=pass
		{ [ "$rc" = 0 ] && [ "$skipped" = 0 ] && grep -qE '^test result: ok\. [1-9][0-9]* passed; 0 failed; 0 ignored;' <<<"$res"; } || { verdict=FAIL; FAILED=1; }
		log "[tls] wire tests: $(basename "$TEST_BIN"): exit status $rc, $skipped skipped; ${res:-no result line} -> $verdict"
		[ "$verdict" = pass ] || tail -60 "$WORK/wire.out" | tee -a "$RESULT"
		SUMMARY+=("tests/tls.rs in the guest|-|$(sed -E 's/^test result: //; s/; [0-9]+ measured.*//' <<<"${res:-no result}"), $skipped skipped|$verdict")
	fi
fi

log ""
log "======== summary: case | nvmet | iotgt | verdict ========"
for s in "${SUMMARY[@]}"; do
	IFS='|' read -r name a b verdict <<<"$s"
	log "$(printf '%-22s | %s | %s | %s' "$name" "$a" "$b" "$verdict")"
done
leak_check

if [ "$FAILED" = 0 ]; then
	if [ ${#ONLY[@]} = 0 ]; then
		log "[tls] RESULT: PASS"
	else
		log "[tls] RESULT: PASS (only: ${ONLY[*]})"
	fi
else
	log "[tls] RESULT: FAIL (see UNEXPECTED above)"
	exit 1
fi
