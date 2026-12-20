#!/bin/bash
# vmtest-desc: capture kernel nvmet-tcp DH-HMAC-CHAP exchanges (nvme-cli host)
#              as fixtures for tests/dhchap_kat.rs
# vmtest-requires: root nvme-cli tcpdump tshark
#
# For each of four test keys, and two with a controller key: configure the host entry of a kernel nvmet
# subsystem, run `nvme connect --dhchap-secret` over loopback under tcpdump,
# and write the admin queue's two byte streams (TCP stream 0) to
# tests/fixtures/dhchap/<case>.txt. The guest reaches that directory through
# the VMTEST_RWDIR share of testing/capture-dhchap-fixtures.sh.
set -euo pipefail

. "$(dirname "$0")/../common/root.sh"
TOP="$(iotgt_top)"
OUT="$TOP/tests/fixtures/dhchap"
[ -w "$OUT" ] || { echo "FAIL: $OUT is not writable (run testing/capture-dhchap-fixtures.sh)"; exit 1; }

NQN="nqn.2026-12.io.iotgt:dhchap-fixture"
HOSTID="0a0a0a0a-1111-2222-3333-444444444444"
HOSTNQN="nqn.2014-08.org.nvmexpress:uuid:$HOSTID"
CFG=/sys/kernel/config/nvmet
PORT=4420
WORK=$(mktemp -d /tmp/dhchap-cap.XXXX)
PORTDIR=""
LOOP=""
TCPDUMP_PID=""

# The four test keys of src/dhchap.rs (not secrets).
XX00="DHHC-1:00:1WuZUdJlD4LK9Or8ax3HVbP0QE04UiJWTcovhEj7Wtibs87F:"
XX01="DHHC-1:01:S05+q3gyOxfn44Dz8WS6C6zjMqqlG49a6qHOB3tz8pA+IePm:"
XX02="DHHC-1:02:P4byn1Df/qngQFGBY1gDgid8wVA1Q3BvLNWgTckorBExl2duhKxVzvORGK5XMVCnDNr60w==:"
XX03="DHHC-1:03:13bSioicOGVROYDC/AXiFBL9Q1ByfILWzdISP+5e6khDNzAF7Kn+/HbxDxokMODgO2by3CnnvQFrkEvTjWvhpgZAQRY=:"

fail() { echo "FAIL: $*" >&2; exit 1; }

cleanup() {
	set +e
	[ -n "$TCPDUMP_PID" ] && kill "$TCPDUMP_PID" 2>/dev/null
	nvme disconnect -n "$NQN" >/dev/null 2>&1
	[ -n "$PORTDIR" ] && rm -f "$PORTDIR/subsystems/$NQN"
	[ -n "$PORTDIR" ] && rmdir "$PORTDIR" 2>/dev/null
	rm -f "$CFG/subsystems/$NQN/allowed_hosts/$HOSTNQN"
	if [ -d "$CFG/subsystems/$NQN" ]; then
		echo 0 > "$CFG/subsystems/$NQN/namespaces/1/enable" 2>/dev/null
		rmdir "$CFG/subsystems/$NQN/namespaces/1" 2>/dev/null
		rmdir "$CFG/subsystems/$NQN" 2>/dev/null
	fi
	rmdir "$CFG/hosts/$HOSTNQN" 2>/dev/null
	[ -n "$LOOP" ] && losetup -d "$LOOP" 2>/dev/null
	rm -rf "$WORK"
}
trap cleanup EXIT

modprobe nvmet-tcp
modprobe nvme-tcp
modprobe loop 2>/dev/null || fail "no loop device support"

# Namespace: a loop device over a tmpfs file (the guest root has no O_DIRECT).
truncate -s 64M "$WORK/ns.img"
LOOP=$(losetup -f --show "$WORK/ns.img")

SUB="$CFG/subsystems/$NQN"
mkdir "$SUB"
echo 0 > "$SUB/attr_allow_any_host"
mkdir "$SUB/namespaces/1"
echo -n "$LOOP" > "$SUB/namespaces/1/device_path"
echo 1 > "$SUB/namespaces/1/enable"

mkdir "$CFG/hosts/$HOSTNQN"
ln -s "$CFG/hosts/$HOSTNQN" "$SUB/allowed_hosts/$HOSTNQN"

for id in $(seq 1 99); do
	if [ ! -e "$CFG/ports/$id" ]; then PORTDIR="$CFG/ports/$id"; break; fi
done
[ -n "$PORTDIR" ] || fail "no free nvmet port id"
mkdir "$PORTDIR"
echo tcp > "$PORTDIR/addr_trtype"
echo ipv4 > "$PORTDIR/addr_adrfam"
echo 127.0.0.1 > "$PORTDIR/addr_traddr"
echo "$PORT" > "$PORTDIR/addr_trsvcid"
ln -s "$SUB" "$PORTDIR/subsystems/$NQN"

# controller_present: a connected nvme controller for $NQN exists.
controller_present() {
	local d
	for d in /sys/class/nvme/nvme*; do
		[ -e "$d/subsysnqn" ] && [ "$(cat "$d/subsysnqn")" = "$NQN" ] && return 0
	done
	return 1
}

# capture CASE KEY HASH [CTRL_KEY]: with a CTRL_KEY the host also asks the
# controller to authenticate itself (R2, Success2).
capture() {
	local name="$1" key="$2" hash="$3" ctrl="${4:-}" pcap="$WORK/$1.pcap" i
	local -a ctrl_arg=()
	echo ">> $name ($hash${ctrl:+, controller key})"
	echo "$hash" > "$CFG/hosts/$HOSTNQN/dhchap_hash"
	echo "$key" > "$CFG/hosts/$HOSTNQN/dhchap_key"
	if [ -n "$ctrl" ]; then
		echo "$ctrl" > "$CFG/hosts/$HOSTNQN/dhchap_ctrl_key"
		ctrl_arg=(--dhchap-ctrl-secret="$ctrl")
	else
		echo > "$CFG/hosts/$HOSTNQN/dhchap_ctrl_key" 2>/dev/null || true
	fi
	tcpdump -i lo -U -w "$pcap" port "$PORT" >/dev/null 2>"$WORK/tcpdump.err" &
	TCPDUMP_PID=$!
	sleep 1
	nvme connect -t tcp -a 127.0.0.1 -s "$PORT" -n "$NQN" \
		--hostnqn="$HOSTNQN" --hostid="$HOSTID" --dhchap-secret="$key" "${ctrl_arg[@]}" ||
		fail "$name: nvme connect failed"
	for i in $(seq 1 50); do controller_present && break; sleep 0.1; done
	controller_present || fail "$name: no controller for $NQN"
	nvme disconnect -n "$NQN" >/dev/null
	sleep 1
	kill "$TCPDUMP_PID"; wait "$TCPDUMP_PID" 2>/dev/null || true
	TCPDUMP_PID=""

	# Stream 0 is the admin queue (it connects first). tshark prints the
	# host's bytes unindented and the target's behind a tab.
	tshark -r "$pcap" -q -z follow,tcp,raw,0 >"$WORK/$name.follow" 2>/dev/null
	local h2c c2h
	h2c=$(awk '/^=+$/ {next} /^(Follow|Filter|Node [01]):/ {next} /^\t/ {next} NF {printf "%s", $0}' "$WORK/$name.follow")
	c2h=$(awk '/^=+$/ {next} /^(Follow|Filter|Node [01]):/ {next} /^\t/ {sub(/^\t/, ""); printf "%s", $0}' "$WORK/$name.follow")
	[ -n "$h2c" ] && [ -n "$c2h" ] || fail "$name: empty stream extraction"
	{
		echo "# kernel nvmet DH-HMAC-CHAP exchange, captured by testing/capture-dhchap-fixtures.sh"
		echo "# kernel $(uname -r), $(nvme version | head -1)"
		echo "secret $key"
		[ -n "$ctrl" ] && echo "ctrl_secret $ctrl"
		echo "hash $hash"
		echo "hostnqn $HOSTNQN"
		echo "subsysnqn $NQN"
		echo "h2c $h2c"
		echo "c2h $c2h"
	} > "$OUT/$name.txt"
	echo "   wrote $OUT/$name.txt (h2c ${#h2c} hex, c2h ${#c2h} hex)"
}

capture sha256-xx00 "$XX00" "hmac(sha256)"
capture sha256-xx01 "$XX01" "hmac(sha256)"
capture sha384-xx02 "$XX02" "hmac(sha384)"
capture sha512-xx03 "$XX03" "hmac(sha512)"
capture sha256-xx00-ctrl-xx01 "$XX00" "hmac(sha256)" "$XX01"
capture sha512-xx03-ctrl-xx02 "$XX03" "hmac(sha512)" "$XX02"
echo "[capture] RESULT: PASS"
