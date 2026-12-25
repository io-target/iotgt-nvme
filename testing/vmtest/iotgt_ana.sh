#!/bin/bash
# vmtest-desc: ANA reference run: the stock Linux host against kernel nvmet,
#              one subsystem on two ports, over TCP and soft-RoCE
# vmtest-requires: root nvme-cli fio jq
#
# The cases are those of docs/design/ana.md, section 9. Each one sets up its
# own target: port A (trsvcid 4420) and port B (4421) serve one subsystem, and
# the ANA states are written before the subsystem is linked, so that the host
# sees the start states when it connects. The host connects to A first.
#
# "Port A is used" means that the counters of its path disk (nvmeXcYnZ) grew,
# "port B is idle" that those of its path disk did not move at all.
#
# Arguments, if any, are case names: only those cases run, on both transports;
# the result line then names them. Case s4 (reloads the NVMe modules)
# runs only when named.
#
# The namespaces are loop devices over tmpfs files: the guest root has no
# O_DIRECT.
set -euo pipefail

. "$(dirname "$0")/../common/root.sh"
TESTING="$(iotgt_testing)"

RESULT="${VMTEST_DATA_DIR:-/tmp}/ana_result.txt"
: > "$RESULT"
log() { printf '%s\n' "$*" | tee -a "$RESULT"; }

NQN="nqn.2026-12.io.iotgt:ana"
HOSTID="0a0a0a0a-1111-2222-3333-444444444444"
HOSTNQN="nqn.2014-08.org.nvmexpress:uuid:$HOSTID"
CFG=/sys/kernel/config/nvmet
SUB="$CFG/subsystems/$NQN"
declare -A PORTID=([A]=1 [B]=2) SVCID=([A]=4420 [B]=4421)
DEFAULT_CASES=(s1 s2 s3)
NAMED_CASES=(s4)
ONLY=("$@")
WORK=$(mktemp -d /tmp/ana-vm.XXXX)
FIO_OUT="$WORK/fio.out"
LOOPS=()
TR="" IP="" CASE=""

fail() {
	log "[ana] $TR $CASE: FAIL ($*)"
	log "  --- paths"; grep -H . /sys/block/nvme*c*n*/ana_state 2>/dev/null | tee -a "$RESULT" || true
	log "  --- fio"; tail -30 "$FIO_OUT" 2>/dev/null | tee -a "$RESULT" || true
	log "  --- kernel log"; { section begin || true; } | tail -60 | tee -a "$RESULT"
	log "[ana] RESULT: FAIL"
	exit 1
}

# ---- kernel log ---------------------------------------------------------
# mark NAME: put a marker of this case into the kernel log.
mark() { echo "ana-$TR-$CASE $1" > /dev/kmsg; }
# section NAME: the kernel log since that marker; fails if the marker is gone.
section() {
	dmesg -t | awk -v start="ana-$TR-$CASE $1" '
		$0 == start { on = 1; next } on; END { exit !on }'
}
# dmesg_clean: no error of the host and no lost path since the case began.
dmesg_clean() {
	local bad='no available path|no usable path|ANATT timeout|Failed to get ANA log|I/O error|\(sct 0x|resetting controller|[Rr]econnect' lines
	lines=$(section begin) || fail "the kernel log lost the case's marker"
	! grep -E "$bad" <<<"$lines" || fail "unexpected kernel log lines"
}

# ---- target -------------------------------------------------------------
# set_state PORT GROUP STATE
set_state() {
	local grp="$CFG/ports/${PORTID[$1]}/ana_groups/$2"
	mkdir -p "$grp"
	echo "$3" > "$grp/ana_state"
}
# nvmet_up GROUPS STATE...: GROUPS has the ANA group of namespace 1, 2, ...;
# a STATE is PORT:GROUP:STATE.
nvmet_up() {
	local nsid=0 grp p dir s
	mkdir "$SUB"
	echo 1 > "$SUB/attr_allow_any_host"
	for grp in $1; do
		nsid=$((nsid + 1))
		mkdir "$SUB/namespaces/$nsid"
		echo -n "${LOOPS[$nsid - 1]}" > "$SUB/namespaces/$nsid/device_path"
		echo "$grp" > "$SUB/namespaces/$nsid/ana_grpid"
		echo 1 > "$SUB/namespaces/$nsid/enable"
	done
	shift
	for p in A B; do
		dir="$CFG/ports/${PORTID[$p]}"
		mkdir "$dir"
		echo "$TR" > "$dir/addr_trtype"
		echo ipv4 > "$dir/addr_adrfam"
		echo "$IP" > "$dir/addr_traddr"
		echo "${SVCID[$p]}" > "$dir/addr_trsvcid"
	done
	for s in "$@"; do set_state ${s//:/ }; done
	for p in A B; do ln -s "$SUB" "$CFG/ports/${PORTID[$p]}/subsystems/$NQN"; done
}
nvmet_down() {
	local d
	for d in "$CFG"/ports/*; do
		[ -d "$d" ] || continue
		rm -f "$d/subsystems/$NQN"
		find "$d/ana_groups" -mindepth 1 -maxdepth 1 ! -name 1 -exec rmdir {} +
		rmdir "$d"
	done
	for d in "$SUB"/namespaces/*; do [ ! -d "$d" ] || rmdir "$d"; done
	[ ! -d "$SUB" ] || rmdir "$SUB"
}

# ---- host ---------------------------------------------------------------
# ctrl PORT: name (nvmeN) of the controller connected to that port.
ctrl() {
	local d
	for d in /sys/class/nvme/nvme*; do
		[ "$(cat "$d/subsysnqn" 2>/dev/null)" = "$NQN" ] || continue
		grep -q "trsvcid=${SVCID[$1]}" "$d/address" && { basename "$d"; return 0; }
	done
	return 1
}
# path PORT NSID: sysfs directory of the path disk (nvmeXcYnZ).
path() {
	local c d
	c=$(ctrl "$1") || return 1
	for d in "/sys/class/nvme/$c"/nvme*c*n*; do
		[ "$(cat "$d/nsid" 2>/dev/null)" = "$2" ] && { echo "$d"; return 0; }
	done
	return 1
}
# head_dev NSID: the multipath block device.
head_dev() {
	local p
	p=$(path A "$1") || return 1
	basename "$p" | sed -E 's|^(nvme[0-9]+)c[0-9]+(n[0-9]+)$|/dev/\1\2|'
}
# wait_ana PORT NSID STATE: until the host shows that state for the path.
wait_ana() {
	local p
	for _ in $(seq 1 150); do
		if p=$(path "$1" "$2") && [ "$(cat "$p/ana_state" 2>/dev/null)" = "$3" ]; then return 0; fi
		sleep 0.1
	done
	fail "the host never showed namespace $2 on port $1 as $3"
}
# wait_dev DEV: the host adds the disk some time after the connect, and after it
# shows the ANA state.
wait_dev() {
	for _ in $(seq 1 150); do [ ! -b "$1" ] || return 0; sleep 0.1; done
	fail "no block device $1"
}
connect_both() {
	local p
	for p in A B; do
		nvme connect -t "$TR" -a "$IP" -s "${SVCID[$p]}" -n "$NQN" \
			--hostnqn="$HOSTNQN" --hostid="$HOSTID" || fail "connect to port $p"
	done
}
disconnect_all() {
	nvme disconnect -n "$NQN" >/dev/null 2>&1 || true
	for _ in $(seq 1 40); do ctrl A >/dev/null || ctrl B >/dev/null || return 0; sleep 0.25; done
	fail "a controller did not go away"
}
# start GROUPS STATE...: the target as nvmet_up says, the host connected to
# both ports and showing these states.
start() {
	local nsid=0 grp s p g state
	nvmet_up "$@"
	connect_both
	for grp in $1; do
		nsid=$((nsid + 1))
		for s in "${@:2}"; do
			IFS=: read -r p g state <<<"$s"
			[ "$g" != "$grp" ] || wait_ana "$p" "$nsid" "$state"
		done
		wait_dev "$(head_dev "$nsid")"
	done
}

# ---- IO -----------------------------------------------------------------
FIO=(fio --name=ana --rw=randwrite --bs=4k --size=32M --direct=1 --ioengine=libaio
	--iodepth=16 --verify=crc32c --verify_fatal=1 --verify_backlog=64)
# sectors PORT NSID: sectors read and written on that path. Not IOs: the block
# layer may merge those.
sectors() { awk '{ print $3, $7 }' "$(path "$1" "$2")/stat"; }
# fio_on NSID USED IDLE: write and verify through the head device; all of the
# IO must go to port USED and none to port IDLE.
fio_on() {
	local nsid="$1" used="$2" idle="$3" r w r2 w2 before
	read -r r w <<<"$(sectors "$used" "$nsid")"
	before=$(sectors "$idle" "$nsid")
	"${FIO[@]}" --filename="$(head_dev "$nsid")" > "$FIO_OUT" 2>&1 || fail "fio on namespace $nsid"
	read -r r2 w2 <<<"$(sectors "$used" "$nsid")"
	r=$((r2 - r)) w=$((w2 - w))
	log "[ana] $TR $CASE: namespace $nsid on port $used: $w sectors written, $r read"
	# 32 MiB written, and as much read back by --verify.
	[ "$w" -ge 65536 ] && [ "$r" -ge 65536 ] || fail "namespace $nsid: IO is missing on port $used"
	[ "$(sectors "$idle" "$nsid")" = "$before" ] || fail "namespace $nsid: IO went to port $idle"
}

# ---- cases --------------------------------------------------------------
id_ctrl() { nvme id-ctrl "/dev/$(ctrl "$1")" -o json | jq -r ".$2"; }
id_ns() { nvme id-ns "/dev/$(ctrl "$1")" -n 1 -o json | jq -r ".$2"; }

case_s1() {
	local p f got json
	start "1" A:1:optimized B:1:non-optimized
	for p in A B; do
		json=$(nvme ana-log "/dev/$(ctrl "$p")" -o json)
		got=$(jq -r '.. | objects | select(.grpid? == 1) | .state' <<<"$json")
		[ "$got" = "$(cat "$(path "$p" 1)/ana_state")" ] || fail "nvme ana-log on port $p: $json"
	done
	# Section 3.2 of the plan.
	got=""
	for f in cmic oaes nn mnan anacap anatt anagrpmax nanagrpid; do got+="$f=$(id_ctrl A $f) "; done
	log "[ana] $TR $CASE: identify: $got"
	(($(id_ctrl A cmic) & 8)) && (($(id_ctrl A oaes) & 1 << 11)) &&
		[[ "$got" == *" nn=1024 mnan=1024 anacap=31 anatt=10 anagrpmax=128 nanagrpid=128 " ]] ||
		fail "Identify Controller"
	fio_on 1 A B
	dmesg_clean
}
case_s2() {
	start "1 2" A:1:optimized A:2:inaccessible B:1:inaccessible B:2:optimized
	fio_on 1 A B
	fio_on 2 B A
	dmesg_clean
}
case_s3() {
	start "1" A:1:inaccessible B:1:optimized
	fio_on 1 B A
	[ "$(id_ns A nuse)" = 0 ] && [ "$(id_ns B nuse)" = "$(id_ns B nsze)" ] ||
		fail "Identify Namespace: nuse is $(id_ns A nuse) on port A, $(id_ns B nuse) on port B"
	dmesg_clean
}
# load_modules MULTIPATH: (re)load host and target; nvme_core.multipath can
# only be set at load time, and nvmet depends on nvme_core.
load_modules() {
	modprobe -r nvmet_tcp nvmet_rdma nvmet nvme_tcp nvme_rdma nvme_fabrics nvme_core || return 1
	modprobe nvme_core multipath="$1"
	modprobe -a nvme-tcp nvme-rdma nvmet nvmet-tcp nvmet-rdma
}
case_s4() {
	local p dev
	load_modules N || fail "cannot reload nvme_core: it must be a module"
	nvmet_up "1" A:1:optimized B:1:non-optimized
	connect_both
	for p in A B; do
		dev="/dev/$(ctrl "$p")n1"
		wait_dev "$dev"
		dd if="$dev" of=/dev/null bs=1M count=1 iflag=direct status=none || fail "read on port $p"
	done
	! compgen -G '/sys/block/nvme*c*n*' || fail "the host uses multipath"
	! compgen -G '/sys/block/nvme*/ana_state' || fail "the host uses ANA"
	dmesg_clean
	disconnect_all
	nvmet_down
	load_modules Y || fail "cannot reload nvme_core"
}

# ---- main ---------------------------------------------------------------
cleanup() {
	set +e
	nvme disconnect -n "$NQN" >/dev/null 2>&1
	nvmet_down 2>/dev/null
	local l
	for l in "${LOOPS[@]}"; do losetup -d "$l"; done
	rm -rf "$WORK"
}
trap cleanup EXIT

CASES=()
for c in "${DEFAULT_CASES[@]}" "${NAMED_CASES[@]}"; do
	if [ ${#ONLY[@]} = 0 ]; then
		[[ " ${NAMED_CASES[*]} " == *" $c "* ]] || CASES+=("$c")
	else
		[[ " ${ONLY[*]} " != *" $c "* ]] || CASES+=("$c")
	fi
done
[ ${#ONLY[@]} = 0 ] || [ ${#CASES[@]} = ${#ONLY[@]} ] ||
	{ log "[ana] RESULT: FAIL (unknown case in: ${ONLY[*]})"; exit 1; }

modprobe -a nvme-tcp nvme-rdma nvmet nvmet-tcp nvmet-rdma loop
. "$TESTING/common/rxe.sh"
rxe_setup || fail "rxe bring-up (no netdev/IP)"
log "[ana] guest kernel $(uname -r); rxe $RXE_DEV ip=$RXE_IP; $(nvme version | head -1); $(fio --version)"
# With both paths usable, a case relies on the first connected one being used.
[ "$(cat /sys/module/nvme_core/parameters/multipath)" = Y ] &&
	[ "$(cat /sys/module/nvme_core/parameters/iopolicy)" = numa ] ||
	fail "needs nvme_core multipath=Y iopolicy=numa"
# udev probes the disk whenever a path changes. Its readahead is not failed over:
# the host logs an I/O error if it meets an ANA status, though nothing is lost.
udevadm control --stop-exec-queue || fail "cannot stop udev from probing the disks"
for n in 1 2 3; do
	truncate -s 64M "$WORK/ns$n.img"
	LOOPS+=("$(losetup -f --show "$WORK/ns$n.img")")
done

for TR in tcp rdma; do
	if [ "$TR" = tcp ]; then IP=127.0.0.1; else IP="$RXE_IP"; fi
	for CASE in "${CASES[@]}"; do
		mark begin
		: > "$FIO_OUT"
		"case_$CASE"
		disconnect_all
		nvmet_down
		log "[ana] $TR $CASE: PASS"
	done
done
log "[ana] RESULT: PASS${ONLY[*]:+ (only: ${ONLY[*]})}"
