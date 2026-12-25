#!/bin/bash
# vmtest-desc: DH-HMAC-CHAP acceptance — the stock Linux host against kernel
#              nvmet and against iotgt-nvme, over TCP and soft-RoCE
# vmtest-requires: root nvme-cli
#
# Sets up the same model twice: kernel nvmet through configfs, and iotgt-nvme
# from an nvmetcli-format JSON file. Both have one subsystem with
# allow_any_host off, and ten keyed hosts:
#   - hosts 0 to 3, one for each (key, hash) pair of the known-answer
#     fixtures, with the NULL DH group;
#   - hosts 4 to 8, key XX00 and SHA-256 with ffdhe2048 to ffdhe8192;
#   - host 9, key XX00, controller key XX01, SHA-384 and ffdhe2048.
# For each transport and each case it runs `nvme connect` against nvmet, then
# against iotgt, and compares:
#   - nvme connect's exit status,
#   - whether a controller for the NQN exists afterwards,
#   - the host's kernel log between /dev/kmsg markers, kept to the lines of
#     the form "nvme nvmeN: qid 0: ..." with the "nvme nvmeN: " prefix
#     removed (nvmet's own lines are left out: iotgt logs elsewhere).
# Connected cases also wait for the namespace device and dd 1 MiB from it.
#
# A case with re-authentication steps then changes settings on the running
# target (configfs on nvmet, `iotgt-nvme ctl` SET_HOST_DHCHAP on iotgt),
# writes a secret to the host's sysfs dhchap_secret or dhchap_ctrl_secret,
# which starts a re-authentication, waits for it to end and reads again.
# Each step's log lines are compared on their own.
#
# One normalization: on a failed authentication kernel nvmet-rdma ends the
# controller before the Failure1 completion reaches the host (the response is
# lost when the queue is destroyed), so the host's connect hangs until its
# admin timeout and ends with a timeout status instead of the error nvmet-tcp
# gives. iotgt completes the command and the host sees the same error as on
# nvmet-tcp. For the rdma wrong-secret case iotgt is therefore compared with
# nvmet-tcp's result; nvmet-rdma's own result must still be a refusal.
#
# nvmet-tcp loses that completion too, now and then: such a connect is made
# again, twice at most (common/nvmet_failure1.sh); the record says so.
#
# Arguments, if any, are case names: only those cases run (for iterating on
# one); the result line then names them.
#
# The namespaces are loop devices over tmpfs files: the guest root has no
# O_DIRECT. The iotgt release binary must be built on the host first.
set -euo pipefail

. "$(dirname "$0")/../common/root.sh"
TESTING="$(iotgt_testing)"
. "$TESTING/common/nvmet_failure1.sh"
REPO="${IOTGT_REPO:-$(iotgt_top)}"
cd "$REPO"
BIN="$REPO/target/release/iotgt-nvme"
[ -x "$BIN" ] || { echo "FAIL: $BIN missing (build on host: cargo build --release)"; exit 1; }

RESULT="${VMTEST_DATA_DIR:-/tmp}/dhchap_result.txt"
: > "$RESULT"
log()  { printf '%s\n' "$*" | tee -a "$RESULT"; }
fail() { log "[dhchap] RESULT: FAIL ($*)"; exit 1; }

NQN="nqn.2026-12.io.iotgt:dhchap-accept"
CFG=/sys/kernel/config/nvmet
NVMET_PORT=4420
IOTGT_PORT=14420
WORK=$(mktemp -d /tmp/dhchap-vm.XXXX)
IOTGT_LOG="$WORK/iotgt.log"
ONLY=("$@")
nvmet_lost_failure1_selftest "$WORK/selftest.kmsg" || fail "nvmet_lost_failure1 is wrong about a recorded kernel log"

# The four test keys of src/dhchap.rs (published, not secrets): XX00 to XX03.
K0="DHHC-1:00:1WuZUdJlD4LK9Or8ax3HVbP0QE04UiJWTcovhEj7Wtibs87F:"
K1="DHHC-1:01:S05+q3gyOxfn44Dz8WS6C6zjMqqlG49a6qHOB3tz8pA+IePm:"
K2="DHHC-1:02:P4byn1Df/qngQFGBY1gDgid8wVA1Q3BvLNWgTckorBExl2duhKxVzvORGK5XMVCnDNr60w==:"
K3="DHHC-1:03:13bSioicOGVROYDC/AXiFBL9Q1ByfILWzdISP+5e6khDNzAF7Kn+/HbxDxokMODgO2by3CnnvQFrkEvTjWvhpgZAQRY=:"
# blktests nvme/044's invalid controller key: well formed, wrong CRC.
KINVAL="DHHC-1:00:Jc/My1o0qtLCWRp+sHhAVafdfaS7YQOMYhk9zSmlatobqB8C:"
# Host <i> holds KEYS[i] / HASHES[i] / DHGROUPS[i], and CTRL_KEYS[i] when
# set. Host 0 is also the one the no-secret and wrong-secret cases connect as.
HOSTS=(0 1 2 3 4 5 6 7 8 9)
KEYS=("$K0" "$K1" "$K2" "$K3" "$K0" "$K0" "$K0" "$K0" "$K0" "$K0")
HASHES=("hmac(sha256)" "hmac(sha256)" "hmac(sha384)" "hmac(sha512)"
	"hmac(sha256)" "hmac(sha256)" "hmac(sha256)" "hmac(sha256)" "hmac(sha256)"
	"hmac(sha384)")
DHGROUPS=(null null null null ffdhe2048 ffdhe3072 ffdhe4096 ffdhe6144 ffdhe8192 ffdhe2048)
CTRL_KEYS=("" "" "" "" "" "" "" "" "" "$K1")
hostid() { printf '0a0a0a0a-1111-2222-3333-44444444444%d' "$1"; }
hostnqn() { printf 'nqn.2014-08.org.nvmexpress:uuid:%s' "$(hostid "$1")"; }

ADMIN_TIMEOUT_OLD=""
LOOP_NV="" LOOP_IO="" IOTGT_PID="" NVMET_PORTDIR=""

nvme_ctrl() {	# controller name (nvmeN) for $NQN, if any
	local d
	for d in /sys/class/nvme/nvme*; do
		[ -e "$d/subsysnqn" ] && [ "$(cat "$d/subsysnqn")" = "$NQN" ] && { basename "$d"; return 0; }
	done
	return 1
}
nvme_ns_list() {
	local d
	for d in /dev/nvme*n*; do
		if [ -b "$d" ]; then printf '%s\n' "$d"; fi
	done | sort
}

# kmsg_section TAG MARKER: the kernel log after the line "TAG MARKER", up to
# the next line that starts with "TAG ". Reads the whole log (no early exit,
# so pipefail never sees a SIGPIPE).
kmsg_section() {
	dmesg -t | awk -v start="$1 $2" -v pfx="$1 " '
		on && index($0, pfx) == 1 { on = 0; seen = 1 }
		!seen && $0 == start { on = 1; next }
		on'
}
# host_qid0: the host's own "qid 0:" lines of a log, prefix removed.
host_qid0() {
	grep -E '^nvme nvme[0-9]+: qid 0:' | sed -E 's/^nvme nvme[0-9]+: //' || true
}

nvmet_down() {
	set +e
	[ -n "$NVMET_PORTDIR" ] && { rm -f "$NVMET_PORTDIR/subsystems/$NQN"; rmdir "$NVMET_PORTDIR" 2>/dev/null; }
	NVMET_PORTDIR=""
	local i
	for i in "${HOSTS[@]}"; do rm -f "$CFG/subsystems/$NQN/allowed_hosts/$(hostnqn "$i")"; done
	if [ -d "$CFG/subsystems/$NQN" ]; then
		echo 0 > "$CFG/subsystems/$NQN/namespaces/1/enable" 2>/dev/null
		rmdir "$CFG/subsystems/$NQN/namespaces/1" 2>/dev/null
		rmdir "$CFG/subsystems/$NQN" 2>/dev/null
	fi
	for i in "${HOSTS[@]}"; do rmdir "$CFG/hosts/$(hostnqn "$i")" 2>/dev/null; done
	set -e
}
iotgt_down() {
	[ -n "$IOTGT_PID" ] && kill "$IOTGT_PID" 2>/dev/null || true
	[ -n "$IOTGT_PID" ] && wait "$IOTGT_PID" 2>/dev/null || true
	IOTGT_PID=""
}
cleanup() {
	set +e
	nvme disconnect -n "$NQN" >/dev/null 2>&1
	[ -n "$ADMIN_TIMEOUT_OLD" ] && echo "$ADMIN_TIMEOUT_OLD" > /sys/module/nvme_core/parameters/admin_timeout
	nvmet_down
	iotgt_down
	[ -n "$LOOP_NV" ] && losetup -d "$LOOP_NV" 2>/dev/null
	[ -n "$LOOP_IO" ] && losetup -d "$LOOP_IO" 2>/dev/null
	rm -rf "$WORK"
}
trap cleanup EXIT

modprobe nvme-tcp; modprobe nvmet; modprobe nvmet-tcp
modprobe nvme-rdma 2>/dev/null || true
modprobe nvmet-rdma 2>/dev/null || true
modprobe loop 2>/dev/null || fail "no loop device support (CONFIG_BLK_DEV_LOOP)"
. "$TESTING/common/rxe.sh"
rxe_setup || fail "rxe bring-up (no netdev/IP)"
log "[dhchap] guest kernel $(uname -r); rxe $RXE_DEV ip=$RXE_IP; $(nvme version | head -1)"

# The host's admin timeout (60 s) would make the nvmet-rdma wrong-secret case
# take minutes; the target answers in milliseconds, so 5 s costs nothing.
ADMIN_TIMEOUT_OLD=$(cat /sys/module/nvme_core/parameters/admin_timeout)
echo 5 > /sys/module/nvme_core/parameters/admin_timeout

truncate -s 64M "$WORK/nv.img" "$WORK/io.img"
LOOP_NV=$(losetup -f --show "$WORK/nv.img")
LOOP_IO=$(losetup -f --show "$WORK/io.img")

# nvmet_up TRANSPORT IP: the subsystem with the keyed hosts, one port.
nvmet_up() {
	local tr="$1" ip="$2" i sub="$CFG/subsystems/$NQN" id h
	mkdir "$sub"
	echo 0 > "$sub/attr_allow_any_host"
	mkdir "$sub/namespaces/1"
	echo -n "$LOOP_NV" > "$sub/namespaces/1/device_path"
	echo 1 > "$sub/namespaces/1/enable"
	for i in "${HOSTS[@]}"; do
		h="$CFG/hosts/$(hostnqn "$i")"
		mkdir "$h"
		echo "${HASHES[$i]}" > "$h/dhchap_hash"
		echo "${KEYS[$i]}" > "$h/dhchap_key"
		[ "${DHGROUPS[$i]}" = null ] || echo "${DHGROUPS[$i]}" > "$h/dhchap_dhgroup"
		[ -z "${CTRL_KEYS[$i]}" ] || echo "${CTRL_KEYS[$i]}" > "$h/dhchap_ctrl_key"
		ln -s "$h" "$sub/allowed_hosts/$(hostnqn "$i")"
	done
	for id in $(seq 1 99); do [ -e "$CFG/ports/$id" ] || { NVMET_PORTDIR="$CFG/ports/$id"; break; }; done
	mkdir "$NVMET_PORTDIR"
	echo "$tr" > "$NVMET_PORTDIR/addr_trtype"
	echo ipv4 > "$NVMET_PORTDIR/addr_adrfam"
	echo "$ip" > "$NVMET_PORTDIR/addr_traddr"
	echo "$NVMET_PORT" > "$NVMET_PORTDIR/addr_trsvcid"
	ln -s "$sub" "$NVMET_PORTDIR/subsystems/$NQN"
}

# iotgt_up TRANSPORT IP: the same model from an nvmetcli-format file.
iotgt_up() {
	local tr="$1" ip="$2" i hosts="" allowed="" ctrl
	for i in "${HOSTS[@]}"; do
		ctrl=""
		[ -z "${CTRL_KEYS[$i]}" ] || ctrl="\"ctrl_key\":\"${CTRL_KEYS[$i]}\","
		hosts+="{\"nqn\":\"$(hostnqn "$i")\",\"dhchap\":{\"key\":\"${KEYS[$i]}\",$ctrl\"hash\":\"${HASHES[$i]}\",\"dhgroup\":\"${DHGROUPS[$i]}\"}},"
		allowed+="\"$(hostnqn "$i")\","
	done
	hosts="${hosts%,}"; allowed="${allowed%,}"
	cat > "$WORK/iotgt.json" <<JSON
{
  "hosts": [ $hosts ],
  "ports": [ { "addr": { "adrfam": "ipv4", "traddr": "$ip", "trsvcid": "$IOTGT_PORT", "trtype": "$tr" },
               "portid": 1, "subsystems": [ "$NQN" ] } ],
  "subsystems": [ { "attr": { "allow_any_host": "0" }, "allowed_hosts": [ $allowed ],
                    "namespaces": [ { "nsid": 1, "enable": 1, "device": { "path": "$LOOP_IO" } } ],
                    "nqn": "$NQN" } ]
}
JSON
	# One port in the file: the process serves the control socket as given.
	"$BIN" --transport "$tr" --config "$WORK/iotgt.json" --io-threads 2 \
		--control-socket "$WORK/iotgt.sock" >"$IOTGT_LOG" 2>&1 &
	IOTGT_PID=$!
	for _ in $(seq 1 60); do grep -q "listening on" "$IOTGT_LOG" 2>/dev/null && break; sleep 0.5; done
	grep -q "listening on" "$IOTGT_LOG" || { cat "$IOTGT_LOG"; fail "iotgt ($tr) never listened"; }
}

# target_set TARGET HOSTIDX NAME=VALUE...: change a host's DH-HMAC-CHAP
# settings on the running target. NAME is key, ctrl_key, hash or dhgroup:
# configfs dhchap_<NAME> on nvmet, one SET_HOST_DHCHAP request on iotgt.
target_set() {
	local tgt="$1" hi="$2" kv json=""
	shift 2
	for kv in "$@"; do
		if [ "$tgt" = nvmet ]; then
			echo "${kv#*=}" > "$CFG/hosts/$(hostnqn "$hi")/dhchap_${kv%%=*}" ||
				fail "nvmet: dhchap_${kv%%=*} write failed"
		else
			json+=",\"${kv%%=*}\":\"${kv#*=}\""
		fi
	done
	[ "$tgt" = iotgt ] || return 0
	"$BIN" ctl --socket "$WORK/iotgt.sock" \
		"{\"op\":\"SET_HOST_DHCHAP\",\"hostnqn\":\"$(hostnqn "$hi")\"$json}" >"$WORK/ctl.out" 2>&1 ||
		{ cat "$WORK/ctl.out"; fail "iotgt: SET_HOST_DHCHAP refused"; }
	log "[dhchap] iotgt SET_HOST_DHCHAP reply: $(cat "$WORK/ctl.out")"
}

# reauth_step STEP ATTR SECRET [NAME=VALUE...]: one re-authentication of the
# connected controller of connect_case (its locals: tgt, tr, name, hi, tag,
# cname, dev, ctrl_secret, steps). Applies the settings to the target, writes
# SECRET to the host's sysfs ATTR, waits for the host to finish, reads again.
reauth_step() {
	local step="$1" attr="$2" value="$3" lines done_re auth=n readable=n warn
	shift 3
	echo "$tag step $step" > /dev/kmsg
	[ $# = 0 ] || target_set "$tgt" "$hi" "$@"
	echo "$value" > "/sys/class/nvme/$cname/$attr" || fail "$tgt $tr $name: $attr write failed"
	# The host's last line: "controller authenticated" when it asked for R2,
	# else "authenticated with ...", or "authentication failed" either way.
	if [ -n "$ctrl_secret" ]; then
		done_re='^qid 0: (controller authenticated|authentication failed)$'
	else
		done_re='^qid 0: (authenticated with .*|authentication failed)$'
	fi
	for _ in $(seq 1 60); do
		lines=$(kmsg_section "$tag" "step $step" | host_qid0)
		grep -qE "$done_re" <<<"$lines" && break
		sleep 0.25
	done
	sleep 1
	lines=$(kmsg_section "$tag" "step $step" | host_qid0)
	if grep -q '^qid 0: authenticated with ' <<<"$lines" && ! grep -q 'failed' <<<"$lines" &&
		{ [ -z "$ctrl_secret" ] || grep -qx 'qid 0: controller authenticated' <<<"$lines"; }; then
		auth=y
	fi
	if nvme_ctrl >/dev/null && dd if="$dev" of=/dev/null bs=1M count=1 iflag=direct 2>/dev/null; then
		readable=y
	fi
	warn=$(kmsg_section "$tag" "step $step" | grep -cE '^nvme nvme[0-9]+: qid [1-9][0-9]*: authentication failed' || true)
	steps+=("$step|re-authentication '$step': authenticated $auth, readable $readable, io queue warnings $warn")
}

# connect_case TARGET TRANSPORT IP PORT NAME HOSTIDX SECRET CTRL_SECRET [MODE]
# Writes the outcome to $WORK/<target>.<tr>.<name>: exit status, controller
# present, then the filtered qid 0 log lines of the connect and of each
# re-authentication step of MODE. Echoes nothing on success. With TRY set it
# is that connect made again: its kernel log section gets a marker of its own.
connect_case() {
	local tgt="$1" tr="$2" ip="$3" port="$4" name="$5" hi="$6" secret="$7" ctrl_secret="$8" mode="${9:-}"
	local out="$WORK/$tgt.$tr.$name" tag="dhchap-$tgt-$tr-$name${TRY:+-try$TRY}" rc ctrl before after dev="" dd_ok=n
	local cname="" s
	local secarg=() steps=()
	[ -n "$secret" ] && secarg+=(--dhchap-secret="$secret")
	[ -n "$ctrl_secret" ] && secarg+=(--dhchap-ctrl-secret="$ctrl_secret")
	before=$(nvme_ns_list)
	echo "$tag begin" > /dev/kmsg
	set +e
	timeout 60 nvme connect -t "$tr" -a "$ip" -s "$port" -n "$NQN" \
		--hostnqn="$(hostnqn "$hi")" --hostid="$(hostid "$hi")" "${secarg[@]}" \
		>"$WORK/connect.out" 2>&1
	rc=$?
	set -e
	sleep 1
	ctrl=no
	if cname=$(nvme_ctrl); then ctrl=yes; fi
	if [ "$ctrl" = yes ] && [ "$rc" = 0 ]; then
		udevadm settle 2>/dev/null || sleep 1
		for _ in $(seq 1 20); do
			after=$(nvme_ns_list)
			dev=$(comm -13 <(echo "$before") <(echo "$after") | head -1)
			[ -n "$dev" ] && break
			sleep 0.5
		done
		[ -n "$dev" ] || fail "$tgt $tr $name: connected but no namespace device"
		dd if="$dev" of=/dev/null bs=1M count=1 iflag=direct 2>/dev/null ||
			fail "$tgt $tr $name: dd read of $dev failed"
		dd_ok=y
		case "$mode" in
		# The SAME key: the host re-authenticates qid 0 (and, before Linux
		# 6.16, each IO queue).
		reauth) reauth_step same dhchap_secret "$secret" ;;
		# A new key on the target, then on the host.
		rotate) reauth_step newkey dhchap_secret "$K1" key="$K1" ;;
		# blktests nvme/045, one change per re-authentication.
		nvme045)
			reauth_step same dhchap_secret "$secret"
			reauth_step hashgroup dhchap_secret "$secret" hash="hmac(sha512)" dhgroup=ffdhe3072
			reauth_step newkey dhchap_secret "$K2" key="$K2"
			reauth_step newctrl dhchap_ctrl_secret "$K3" ctrl_key="$K3"
			;;
		esac
	fi
	nvme disconnect -n "$NQN" >/dev/null 2>&1 || true
	for _ in $(seq 1 40); do nvme_ctrl >/dev/null || break; sleep 0.25; done
	nvme_ctrl >/dev/null && fail "$tgt $tr $name: controller did not go away"
	echo "$tag end" > /dev/kmsg
	kmsg_section "$tag" begin > "$out.kmsg"
	{
		echo "connect exit status: $([ "$rc" = 0 ] && echo 0 || echo nonzero)"
		echo "controller present: $ctrl"
		echo "namespace readable: $dd_ok"
		host_qid0 < "$out.kmsg"
		for s in "${steps[@]}"; do
			echo "${s#*|}"
			kmsg_section "$tag" "step ${s%%|*}" | host_qid0
		done
	} > "$out"
}

FAILED=0
# Every case: name, host index, secret and controller secret ("" = none),
# what both must show, the re-authentication mode, and a line both logs must
# hold.
run_transport() {
	local tr="$1" ip="$2" case_ i name hi sec csec want mode expect
	local cases=() all=() a b f status try
	for i in 0 1 2 3; do all+=("ok$i|$i|${KEYS[$i]}||connected||"); done
	all+=("nosecret|0|||refused||" "wrongsecret|0|$K1||refused||" "reauth|0|$K0||connected|reauth|")
	for i in 4 5 6 7 8; do
		all+=("${DHGROUPS[$i]}|$i|$K0||connected||qid 0: authenticated with hash hmac(sha256) dhgroup ${DHGROUPS[$i]}")
	done
	# rotate and nvme045 must stay last in `all`: they change host 0's and
	# host 9's settings on both targets (rotate host 0's key; nvme045 host
	# 9's hash, group, key and controller key), and the cases before them
	# expect the settings the targets started with.
	all+=("bidi|9|$K0|$K1|connected||qid 0: controller authenticated"
		"hostonly|9|$K0||connected||qid 0: authenticated with hash hmac(sha384) dhgroup ffdhe2048"
		"wrongctrl|9|$K0|$K0|refused||qid 0: controller authentication failed"
		"invalidctrl|9|$K0|$KINVAL|refused||"
		"rotate|0|$K0||connected|rotate|"
		"nvme045|9|$K0|$K1|connected|nvme045|qid 0: authenticated with hash hmac(sha512) dhgroup ffdhe3072")
	for case_ in "${all[@]}"; do
		[ ${#ONLY[@]} = 0 ] || [[ " ${ONLY[*]} " == *" ${case_%%|*} "* ]] && cases+=("$case_")
	done
	[ ${#cases[@]} -gt 0 ] || fail "no case matches: ${ONLY[*]}"
	log "== $tr: kernel nvmet =="
	nvmet_up "$tr" "$ip"
	for case_ in "${cases[@]}"; do
		IFS='|' read -r name hi sec csec want mode expect <<<"$case_"
		connect_case nvmet "$tr" "$ip" "$NVMET_PORT" "$name" "$hi" "$sec" "$csec" "$mode"
		for try in 2 3; do
			[ "$want" = refused ] || break
			nvmet_lost_failure1 "$WORK/nvmet.$tr.$name.kmsg" || break
			log "[dhchap] nvmet $tr $name: kernel nvmet closed the connection before it sent its Failure1, and the host waited for its admin timeout (issue #54): connect $try of 3"
			TRY=$try connect_case nvmet "$tr" "$ip" "$NVMET_PORT" "$name" "$hi" "$sec" "$csec" "$mode"
		done
	done
	nvmet_down
	log "== $tr: iotgt-nvme =="
	iotgt_up "$tr" "$ip"
	for case_ in "${cases[@]}"; do
		IFS='|' read -r name hi sec csec want mode expect <<<"$case_"
		connect_case iotgt "$tr" "$ip" "$IOTGT_PORT" "$name" "$hi" "$sec" "$csec" "$mode"
	done
	iotgt_down
	for case_ in "${cases[@]}"; do
		IFS='|' read -r name hi sec csec want mode expect <<<"$case_"
		a="$WORK/nvmet.$tr.$name" b="$WORK/iotgt.$tr.$name" status=ok
		if [ "$tr" = rdma ] && [ "$name" = wrongsecret ]; then
			log "[dhchap] note: nvmet-rdma wrong-secret result, not compared:"
			sed 's/^/  | /' "$a" | tee -a "$RESULT"
			grep -q '^connect exit status: nonzero$' "$a" && grep -q '^controller present: no$' "$a" || status=bad
			a="$WORK/nvmet.tcp.$name"
		fi
		if [ "$name" = invalidctrl ]; then
			# Research open question 9: where the host refuses this key.
			for f in "$a" "$b"; do
				log "[dhchap] note: $tr invalidctrl, $(basename "$f" | cut -d. -f1): $(grep -c '^qid 0:' "$f") qid 0 lines; host log:"
				sed 's/^/  | /' "$f.kmsg" | tee -a "$RESULT"
			done
		fi
		# The expected outcome must hold on both sides, then they must agree.
		for f in "$a" "$b"; do
			if [ "$want" = connected ]; then
				grep -q '^connect exit status: 0$' "$f" && grep -q '^namespace readable: y$' "$f" || status=bad
			else
				grep -q '^connect exit status: nonzero$' "$f" && grep -q '^controller present: no$' "$f" || status=bad
			fi
			[ -z "$expect" ] || grep -qxF "$expect" "$f" || status=bad
			if [ -n "$mode" ]; then
				# Every step re-authenticated and read on both targets;
				# 7.3.x guests skip unauthenticated IO queues: no warnings.
				grep '^re-authentication ' "$f" > "$WORK/steps" || status=bad
				! grep -qv ': authenticated y, readable y, io queue warnings 0$' "$WORK/steps" ||
					status=bad
			fi
		done
		cmp -s "$a" "$b" || status=bad
		if [ "$status" = ok ]; then
			log "[dhchap] $tr $name ($want): nvmet == iotgt"
			sed 's/^/    /' "$a" | tee -a "$RESULT" >/dev/null
		else
			FAILED=1
			log "[dhchap] $tr $name ($want): DIFFERENCE"
			log "  --- kernel nvmet"; sed 's/^/  | /' "$a" | tee -a "$RESULT"
			log "  --- iotgt-nvme";  sed 's/^/  | /' "$b" | tee -a "$RESULT"
			if [ -s "$IOTGT_LOG" ]; then log "  --- iotgt log tail"; tail -20 "$IOTGT_LOG" | tee -a "$RESULT"; fi
		fi
	done
}

run_transport tcp 127.0.0.1
run_transport rdma "$RXE_IP"

if [ "$FAILED" = 0 ]; then
	if [ ${#ONLY[@]} = 0 ]; then
		log "[dhchap] RESULT: PASS"
	else
		log "[dhchap] RESULT: PASS (only: ${ONLY[*]})"
	fi
else
	log "[dhchap] RESULT: FAIL (nvmet and iotgt differ, see above)"
	exit 1
fi
