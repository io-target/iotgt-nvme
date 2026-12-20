#!/bin/bash
# vmtest-desc: DH-HMAC-CHAP acceptance — the stock Linux host against kernel
#              nvmet and against iotgt-nvme, over TCP and soft-RoCE
# vmtest-requires: root nvme-cli
#
# Sets up the same model twice: kernel nvmet through configfs, and iotgt-nvme
# from an nvmetcli-format JSON file. Both have one subsystem with
# allow_any_host off, and four hosts, one for each (key, hash) pair of the
# known-answer fixtures. The wrong-secret case connects as the first host
# with the second host's key. For each transport and each case it runs
# `nvme connect` against nvmet, then against iotgt, and compares:
#   - nvme connect's exit status,
#   - whether a controller for the NQN exists afterwards,
#   - the kernel log between two /dev/kmsg markers, kept to the lines that
#     contain "qid 0:" with the "nvme nvmeN: " prefix removed.
# Connected cases also wait for the namespace device and dd 1 MiB from it.
#
# One normalization: on a failed authentication kernel nvmet-rdma ends the
# controller before the Failure1 completion reaches the host (the response is
# lost when the queue is destroyed), so the host's connect hangs until its
# admin timeout and ends with a timeout status instead of the error nvmet-tcp
# gives. iotgt completes the command and the host sees the same error as on
# nvmet-tcp. For the rdma wrong-secret case iotgt is therefore compared with
# nvmet-tcp's result; nvmet-rdma's own result must still be a refusal.
#
# The namespaces are loop devices over tmpfs files: the guest root has no
# O_DIRECT. The iotgt release binary must be built on the host first.
set -euo pipefail

. "$(dirname "$0")/../common/root.sh"
TESTING="$(iotgt_testing)"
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

# The four test keys of src/dhchap.rs (published, not secrets).
K0="DHHC-1:00:1WuZUdJlD4LK9Or8ax3HVbP0QE04UiJWTcovhEj7Wtibs87F:"
K1="DHHC-1:01:S05+q3gyOxfn44Dz8WS6C6zjMqqlG49a6qHOB3tz8pA+IePm:"
K2="DHHC-1:02:P4byn1Df/qngQFGBY1gDgid8wVA1Q3BvLNWgTckorBExl2duhKxVzvORGK5XMVCnDNr60w==:"
K3="DHHC-1:03:13bSioicOGVROYDC/AXiFBL9Q1ByfILWzdISP+5e6khDNzAF7Kn+/HbxDxokMODgO2by3CnnvQFrkEvTjWvhpgZAQRY=:"
HASHES=("hmac(sha256)" "hmac(sha256)" "hmac(sha384)" "hmac(sha512)")
KEYS=("$K0" "$K1" "$K2" "$K3")
# Host <i> holds KEYS[i] / HASHES[i]. Host 0 is also the one the no-secret
# and wrong-secret cases connect as.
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

nvmet_down() {
	set +e
	[ -n "$NVMET_PORTDIR" ] && { rm -f "$NVMET_PORTDIR/subsystems/$NQN"; rmdir "$NVMET_PORTDIR" 2>/dev/null; }
	NVMET_PORTDIR=""
	local i
	for i in 0 1 2 3; do rm -f "$CFG/subsystems/$NQN/allowed_hosts/$(hostnqn $i)"; done
	if [ -d "$CFG/subsystems/$NQN" ]; then
		echo 0 > "$CFG/subsystems/$NQN/namespaces/1/enable" 2>/dev/null
		rmdir "$CFG/subsystems/$NQN/namespaces/1" 2>/dev/null
		rmdir "$CFG/subsystems/$NQN" 2>/dev/null
	fi
	for i in 0 1 2 3; do rmdir "$CFG/hosts/$(hostnqn $i)" 2>/dev/null; done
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

# nvmet_up TRANSPORT IP: the subsystem with four keyed hosts, one port.
nvmet_up() {
	local tr="$1" ip="$2" i sub="$CFG/subsystems/$NQN" id
	mkdir "$sub"
	echo 0 > "$sub/attr_allow_any_host"
	mkdir "$sub/namespaces/1"
	echo -n "$LOOP_NV" > "$sub/namespaces/1/device_path"
	echo 1 > "$sub/namespaces/1/enable"
	for i in 0 1 2 3; do
		mkdir "$CFG/hosts/$(hostnqn $i)"
		echo "${HASHES[$i]}" > "$CFG/hosts/$(hostnqn $i)/dhchap_hash"
		echo "${KEYS[$i]}" > "$CFG/hosts/$(hostnqn $i)/dhchap_key"
		ln -s "$CFG/hosts/$(hostnqn $i)" "$sub/allowed_hosts/$(hostnqn $i)"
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
	local tr="$1" ip="$2" i hosts="" allowed=""
	for i in 0 1 2 3; do
		hosts+="{\"nqn\":\"$(hostnqn $i)\",\"dhchap\":{\"key\":\"${KEYS[$i]}\",\"hash\":\"${HASHES[$i]}\",\"dhgroup\":\"null\"}},"
		allowed+="\"$(hostnqn $i)\","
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
	"$BIN" --transport "$tr" --config "$WORK/iotgt.json" --io-threads 2 \
		--control-socket "$WORK/iotgt.sock" >"$IOTGT_LOG" 2>&1 &
	IOTGT_PID=$!
	for _ in $(seq 1 60); do grep -q "listening on" "$IOTGT_LOG" 2>/dev/null && break; sleep 0.5; done
	grep -q "listening on" "$IOTGT_LOG" || { cat "$IOTGT_LOG"; fail "iotgt ($tr) never listened"; }
}

# connect_case TARGET TRANSPORT IP PORT NAME HOSTIDX SECRET [reauth]
# Writes the outcome to $WORK/<target>.<tr>.<name>: exit status, controller
# present, then the filtered qid 0 log lines. Echoes nothing on success.
connect_case() {
	local tgt="$1" tr="$2" ip="$3" port="$4" name="$5" hi="$6" secret="$7" mode="${8:-}"
	local reauth_ok=n ioq_warn=0 n0
	local out="$WORK/$tgt.$tr.$name" tag="dhchap-$tgt-$tr-$name" rc ctrl before after dev dd_ok=n
	local secarg=()
	[ -n "$secret" ] && secarg=(--dhchap-secret="$secret")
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
	if nvme_ctrl >/dev/null; then ctrl=yes; fi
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
		if [ "$mode" = reauth ]; then
			# Write the SAME key to the host's dhchap_secret: the host
			# re-authenticates qid 0 (and, before Linux 6.16, each IO queue).
			ctrl=$(nvme_ctrl)
			n0=$(dmesg -t | sed -n "/^$tag begin\$/,\$p" | grep -c 'qid 0: authenticated')
			echo "$secret" > "/sys/class/nvme/$ctrl/dhchap_secret" ||
				fail "$tgt $tr $name: dhchap_secret write failed"
			for _ in $(seq 1 40); do
				[ "$(dmesg -t | sed -n "/^$tag begin\$/,\$p" | grep -c 'qid 0: authenticated')" -gt "$n0" ] && break
				sleep 0.25
			done
			sleep 1
			if nvme_ctrl >/dev/null && dd if="$dev" of=/dev/null bs=1M count=1 iflag=direct 2>/dev/null; then
				reauth_ok=y
			fi
			ioq_warn=$(dmesg -t | sed -n "/^$tag begin\$/,\$p" | grep -cE 'qid [1-9][0-9]*: authentication failed' || true)
		fi
	fi
	nvme disconnect -n "$NQN" >/dev/null 2>&1 || true
	for _ in $(seq 1 40); do nvme_ctrl >/dev/null || break; sleep 0.25; done
	nvme_ctrl >/dev/null && fail "$tgt $tr $name: controller did not go away"
	echo "$tag end" > /dev/kmsg
	{
		echo "connect exit status: $([ "$rc" = 0 ] && echo 0 || echo nonzero)"
		echo "controller present: $ctrl"
		echo "namespace readable: $dd_ok"
		if [ "$mode" = reauth ]; then
			echo "readable after re-authentication: $reauth_ok"
			echo "io queue authentication warnings: $ioq_warn"
		fi
		dmesg -t | sed -n "/^$tag begin\$/,/^$tag end\$/p" | grep 'qid 0:' |
			sed -E 's/^nvme nvme[0-9]+: //' || true
	} > "$out"
}

FAILED=0
# Every case: name, host index, secret ("" = none), what both must show.
run_transport() {
	local tr="$1" ip="$2" case_ i name hi sec want mode
	local cases=()
	for i in 0 1 2 3; do cases+=("ok$i|$i|${KEYS[$i]}|connected"); done
	cases+=("nosecret|0||refused" "wrongsecret|0|$K1|refused" "reauth|0|$K0|connected|reauth")
	log "== $tr: kernel nvmet =="
	nvmet_up "$tr" "$ip"
	for case_ in "${cases[@]}"; do
		IFS='|' read -r name hi sec want mode <<<"$case_"
		connect_case nvmet "$tr" "$ip" "$NVMET_PORT" "$name" "$hi" "$sec" "${mode:-}"
	done
	nvmet_down
	log "== $tr: iotgt-nvme =="
	iotgt_up "$tr" "$ip"
	for case_ in "${cases[@]}"; do
		IFS='|' read -r name hi sec want mode <<<"$case_"
		connect_case iotgt "$tr" "$ip" "$IOTGT_PORT" "$name" "$hi" "$sec" "${mode:-}"
	done
	iotgt_down
	for case_ in "${cases[@]}"; do
		IFS='|' read -r name hi sec want mode <<<"$case_"
		local a="$WORK/nvmet.$tr.$name" b="$WORK/iotgt.$tr.$name" status=ok
		if [ "$tr" = rdma ] && [ "$name" = wrongsecret ]; then
			log "[dhchap] note: nvmet-rdma wrong-secret result, not compared:"
			sed 's/^/  | /' "$a" | tee -a "$RESULT"
			grep -q '^connect exit status: nonzero$' "$a" && grep -q '^controller present: no$' "$a" || status=bad
			a="$WORK/nvmet.tcp.$name"
		fi
		# The expected outcome must hold on both sides, then they must agree.
		if [ "$want" = connected ]; then
			grep -q '^connect exit status: 0$' "$a" && grep -q '^namespace readable: y$' "$a" || status=bad
		else
			grep -q '^connect exit status: nonzero$' "$a" && grep -q '^controller present: no$' "$a" || status=bad
		fi
		if [ "${mode:-}" = reauth ]; then
			# 7.3.x guests skip unauthenticated IO queues: no warnings, and the
			# controller must survive and read on both targets.
			for f in "$a" "$b"; do
				grep -q '^readable after re-authentication: y$' "$f" &&
					grep -q '^io queue authentication warnings: 0$' "$f" || status=bad
			done
		fi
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
	log "[dhchap] RESULT: PASS"
else
	log "[dhchap] RESULT: FAIL (nvmet and iotgt differ, see above)"
	exit 1
fi
