#!/bin/bash
# vmtest-desc: ANA: the stock Linux host against kernel nvmet and iotgt-nvme,
#              one subsystem on two ports, over TCP and soft-RoCE
# vmtest-requires: root nvme-cli fio jq
#
# The cases are those of docs/design/ana.md, section 9. Each one sets up its
# own target: port A (trsvcid 4420) and port B (4421) serve one subsystem, and
# the ANA states are written before the subsystem is linked, so that the host
# sees the start states when it connects. The host connects to A first.
#
# The cases run against kernel nvmet and then against iotgt-nvme with an
# nvmetcli-format file of the same model. In the static cases, s1 to s4, what the
# host shows must be the same (see `shown`); the r cases change states at run
# time. Three cases run against iotgt alone: k1 kills an iotgt process, t1 has
# two separate targets, and t2 a TCP and an RDMA port in one file, where the
# transport of the round is that of port A.
#
# "Port A is used" means that the counters of its path disk (nvmeXcYnZ) grew,
# "port B is idle" that those of its path disk did not move at all.
#
# Arguments, if any, are case names: only those cases run, on both transports;
# the result line then names them. Cases r6 (slow) and s4 (reloads the NVMe
# modules) run only when named, and so does fixture, which
# testing/capture-ana-fixtures.sh starts.
#
# The namespaces are loop devices over tmpfs files: the guest root has no
# O_DIRECT. The iotgt release binary must be built on the host first.
set -euo pipefail

. "$(dirname "$0")/../common/root.sh"
TESTING="$(iotgt_testing)"
FIXTURES="$(iotgt_top)/tests/fixtures/ana"
BIN="$(iotgt_top)/target/release/iotgt-nvme"

RESULT="${VMTEST_DATA_DIR:-/tmp}/ana_result.txt"
: > "$RESULT"
log() { printf '%s\n' "$*" | tee -a "$RESULT"; }

NQN="nqn.2026-12.io.iotgt:ana"
HOSTID="0a0a0a0a-1111-2222-3333-444444444444"
HOSTNQN="nqn.2014-08.org.nvmexpress:uuid:$HOSTID"
CFG=/sys/kernel/config/nvmet
SUB="$CFG/subsystems/$NQN"
declare -A PORTID=([A]=1 [B]=2) SVCID=([A]=4420 [B]=4421)
# The transport of each port, and the address of each transport.
declare -A TRTYPE=() ADDR=([tcp]=127.0.0.1)
DEFAULT_CASES=(s1 s2 s3 r1 r2 r3 r4 r5 k1 t1 t2)
NAMED_CASES=(r6 fixture s4)
ONLY=("$@")
WORK=$(mktemp -d /tmp/ana-vm.XXXX)
FIO_OUT="$WORK/fio.out"
FIO_PID=""
IOTGT_LOG="$WORK/iotgt.log"
IOTGT_PIDS=()
LOOPS=()
TR="" CASE="" TGT=nvmet

fail() {
	log "[ana] $TGT $TR $CASE: FAIL ($*)"
	log "  --- paths"; grep -H . /sys/block/nvme*c*n*/ana_state 2>/dev/null | tee -a "$RESULT" || true
	log "  --- fio"; tail -30 "$FIO_OUT" 2>/dev/null | tee -a "$RESULT" || true
	[ "$TGT" = nvmet ] || { log "  --- iotgt"; tail -30 "$IOTGT_LOG" 2>/dev/null | tee -a "$RESULT" || true; }
	log "  --- kernel log"; { section begin || true; } | tail -60 | tee -a "$RESULT"
	log "[ana] RESULT: FAIL"
	exit 1
}

# ---- kernel log ---------------------------------------------------------
# mark NAME: put a marker of this case into the kernel log.
mark() { echo "ana-$TGT-$TR-$CASE $1" > /dev/kmsg; }
# section NAME: the kernel log since that marker; fails if the marker is gone.
section() {
	dmesg -t | awk -v start="ana-$TGT-$TR-$CASE $1" '
		$0 == start { on = 1; next } on; END { exit !on }'
}
# dmesg_clean [requeue]: no error of the host since the case began. With
# "requeue", IO may have waited for a path.
dmesg_clean() {
	local bad='no available path|ANATT timeout|Failed to get ANA log|I/O error|\(sct 0x|resetting controller|[Rr]econnect' lines
	[ "${1:-}" = requeue ] || bad+='|no usable path'
	lines=$(section begin) || fail "the kernel log lost the case's marker"
	! grep -E "$bad" <<<"$lines" || fail "unexpected kernel log lines"
}

# ---- target -------------------------------------------------------------
# set_state PORT GROUP STATE: on the running target.
set_state() { "${TGT}_set_state" "$@"; }
nvmet_set_state() {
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
		echo "${TRTYPE[$p]}" > "$dir/addr_trtype"
		echo ipv4 > "$dir/addr_adrfam"
		echo "${ADDR[${TRTYPE[$p]}]}" > "$dir/addr_traddr"
		echo "${SVCID[$p]}" > "$dir/addr_trsvcid"
	done
	for s in "$@"; do nvmet_set_state ${s//:/ }; done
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
# iotgt_file FILE PORTS ATTRS GROUPS STATE...: the model of nvmet_up as an
# nvmetcli-format file, with these PORTS only; ATTRS are more attributes of the
# subsystem.
iotgt_file() {
	local file="$1" with="$2" attrs="$3" nsid=0 grp p s g state ports="" groups namespaces=""
	for grp in $4; do
		nsid=$((nsid + 1))
		namespaces+="${namespaces:+, }{\"nsid\": $nsid, \"enable\": 1, \"ana_grpid\": $grp, \"device\": {\"path\": \"${LOOPS[$nsid - 1]}\"}}"
	done
	shift 4
	for p in $with; do
		groups=""
		for s in "$@"; do
			IFS=: read -r s g state <<<"$s"
			[ "$s" != "$p" ] || groups+="${groups:+, }{\"grpid\": $g, \"ana\": {\"state\": \"$state\"}}"
		done
		ports+="${ports:+, }{\"portid\": ${PORTID[$p]}, \"subsystems\": [\"$NQN\"], \"ana_groups\": [$groups],
			\"addr\": {\"trtype\": \"${TRTYPE[$p]}\", \"adrfam\": \"ipv4\", \"traddr\": \"${ADDR[${TRTYPE[$p]}]}\", \"trsvcid\": \"${SVCID[$p]}\"}}"
	done
	cat > "$file" <<-JSON
		{ "ports": [$ports],
		  "subsystems": [{"nqn": "$NQN", "attr": {"allow_any_host": "1"$attrs}, "namespaces": [$namespaces]}] }
	JSON
}
# iotgt_start TRANSPORT FILE SOCKET: serve the FILE's ports of that TRANSPORT.
iotgt_start() {
	[ -x "$BIN" ] || fail "$BIN is missing (build on the host: cargo build --release)"
	"$BIN" --transport "$1" --config "$2" --io-threads 2 \
		--control-socket "$3" >> "$IOTGT_LOG" 2>&1 &
	IOTGT_PIDS+=($!)
}
# iotgt_up GROUPS STATE...: the model of nvmet_up; one process for each port. The
# second is a child of the first, but in t1 and t2 a target started by itself.
# Its control socket has the same name in every case.
iotgt_up() {
	local file="$WORK/iotgt.json" sock="$WORK/iotgt.sock"
	: > "$IOTGT_LOG"
	case "$CASE" in
	t1)
		iotgt_file "$file" A ', "cntlid_min": "1", "cntlid_max": "100"' "$@"
		iotgt_file "$file.2" B ', "cntlid_min": "101", "cntlid_max": "200"' "$@"
		iotgt_start "$TR" "$file" "$sock"
		iotgt_start "$TR" "$file.2" "$sock.port2"
		;;
	t2)
		iotgt_file "$file" "A B" "" "$@"
		iotgt_start "${TRTYPE[A]}" "$file" "$sock"
		iotgt_start "${TRTYPE[B]}" "$file" "$sock.port2"
		;;
	*)
		iotgt_file "$file" "A B" "" "$@"
		iotgt_start "$TR" "$file" "$sock"
		;;
	esac
	for _ in $(seq 1 150); do
		[ "$(grep -c '^iotgt.* listening on ' "$IOTGT_LOG")" != 2 ] || return 0
		sleep 0.1
	done
	fail "iotgt does not listen on both ports"
}
# Port B's process has a control socket of its own.
iotgt_set_state() {
	local sock="$WORK/iotgt.sock"
	[ "$1" = A ] || sock+=".port${PORTID[$1]}"
	"$BIN" ctl --socket "$sock" "{\"op\":\"SET_ANA_STATE\",\"grpid\":$2,\"state\":\"$3\"}" ||
		fail "SET_ANA_STATE $*"
}
iotgt_down() {
	[ ${#IOTGT_PIDS[@]} != 0 ] || return 0
	kill "${IOTGT_PIDS[@]}" 2>/dev/null || true
	wait "${IOTGT_PIDS[@]}" 2>/dev/null || true
	IOTGT_PIDS=()
	# Port B's process ends after its parent, and nvmet needs its port next.
	for _ in $(seq 1 100); do pgrep -f "$WORK/iotgt.json" >/dev/null || return 0; sleep 0.1; done
	fail "iotgt's process of port B did not end"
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
# head_dev NSID [PORT]: the multipath block device, found by the path of that
# port, A by default.
head_dev() {
	local p
	p=$(path "${2:-A}" "$1") || return 1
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
		nvme connect -t "${TRTYPE[$p]}" -a "${ADDR[${TRTYPE[$p]}]}" -s "${SVCID[$p]}" -n "$NQN" \
			--hostnqn="$HOSTNQN" --hostid="$HOSTID" || fail "connect to port $p"
	done
}
disconnect_all() {
	nvme disconnect -n "$NQN" >/dev/null 2>&1 || true
	for _ in $(seq 1 40); do ctrl A >/dev/null || ctrl B >/dev/null || return 0; sleep 0.25; done
	fail "a controller did not go away"
}
# start GROUPS STATE...: the target $TGT as nvmet_up says, the host connected to
# both ports and showing these states.
start() {
	local nsid=0 grp s p g state
	"${TGT}_up" "$@"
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
	log "[ana] $TGT $TR $CASE: namespace $nsid on port $used: $w sectors written, $r read"
	# 32 MiB written, and as much read back by --verify.
	[ "$w" -ge 65536 ] && [ "$r" -ge 65536 ] || fail "namespace $nsid: IO is missing on port $used"
	[ "$(sectors "$idle" "$nsid")" = "$before" ] || fail "namespace $nsid: IO went to port $idle"
}

# ios PORT: reads and writes completed on namespace 1's path.
ios() { awk '{ print $1 + $5 }' "$(path "$1" 1)/stat"; }
# fio_bg SECS: the same IO in the background, for SECS seconds.
fio_bg() {
	"${FIO[@]}" --filename="$(head_dev 1)" --time_based --runtime="$1" > "$FIO_OUT" 2>&1 &
	FIO_PID=$!
}
# A fio that ended early would turn a failover case into a false pass.
fio_alive() { kill -0 "$FIO_PID" 2>/dev/null || fail "fio ended before the case's last step"; }
fio_ok() {
	fio_alive
	wait "$FIO_PID" || fail "fio exit status $?"
	FIO_PID=""
}
# window USED: for 2 s, IO goes to port USED and none to the other one. With
# USED "-", IO waits: none goes to either port.
window() {
	local a b
	fio_alive
	sleep 1		# commands that passed nvmet's check before still end
	a=$(ios A); b=$(ios B)
	sleep 2
	a=$(($(ios A) - a)); b=$(($(ios B) - b))
	fio_alive
	log "[ana] $TGT $TR $CASE: 2 s: $a IOs on port A, $b on port B"
	case "$1" in
	A) [ "$a" -gt 0 ] && [ "$b" = 0 ] ;;
	B) [ "$b" -gt 0 ] && [ "$a" = 0 ] ;;
	-) [ "$a" = 0 ] && [ "$b" = 0 ] ;;
	esac || fail "expected IO on this port only: $1"
}
# host_state PORT STATE: change group 1 and wait until the host shows it.
host_state() { set_state "$1" 1 "$2"; wait_ana "$1" 1 "$2"; }
# switch_to NEW OLD: the switch of decision 7 of the plan. Open the new path,
# wait until the host shows it as optimized, only then close the old one. The
# last switch must be over, or the wait could pass on an old state.
switch_to() {
	wait_ana "$1" 1 inaccessible
	wait_ana "$2" 1 optimized
	host_state "$1" optimized
	host_state "$2" inaccessible
}

# ---- cases --------------------------------------------------------------
id_ctrl() { nvme id-ctrl "/dev/$(ctrl "$1")" -o json | jq -r ".$2"; }
id_ns() { nvme id-ns "/dev/$(ctrl "$1")" -n 1 -o json | jq -r ".$2"; }
# shown: what the host shows of ANA on both ports, for the comparison of the two
# targets. The rest of the log and ANAGRPMAX differ: nvmet has 128 groups and
# iotgt 32, and nvmet's log also has the groups of other ports.
shown() {
	local p d
	for p in A B; do
		nvme id-ctrl "/dev/$(ctrl "$p")" -o json |
			jq -c --arg port "$p" '{$port, ana: (.cmic / 8 % 2 | floor), nn, mnan, anacap, anatt}'
		for d in "/sys/class/nvme/$(ctrl "$p")"/nvme*n*; do
			[ -e "$d/nsid" ] || continue
			echo "port $p nsid $(cat "$d/nsid")" \
				"$(cat "$d/ana_grpid" "$d/ana_state" 2>/dev/null | xargs)" \
				"$(nvme id-ns "/dev/$(ctrl "$p")" -n "$(cat "$d/nsid")" -o json |
					jq -c '{anagrpid, nsze, nuse}')"
		done
	done | sort	# the host may number the disks in another order
}

case_s1() {
	local p f got json groups=128
	[ "$TGT" = nvmet ] || groups=32
	start "1" A:1:optimized B:1:non-optimized
	for p in A B; do
		json=$(nvme ana-log "/dev/$(ctrl "$p")" -o json)
		got=$(jq -r '.. | objects | select(.grpid? == 1) | .state' <<<"$json")
		[ "$got" = "$(cat "$(path "$p" 1)/ana_state")" ] || fail "nvme ana-log on port $p: $json"
	done
	# Section 3.2 of the plan.
	got=""
	for f in cmic oaes nn mnan anacap anatt anagrpmax nanagrpid; do got+="$f=$(id_ctrl A $f) "; done
	log "[ana] $TGT $TR $CASE: identify: $got"
	(($(id_ctrl A cmic) & 8)) &&
		[[ "$got" == *" nn=1024 mnan=1024 anacap=31 anatt=10 anagrpmax=$groups nanagrpid=$groups " ]] ||
		fail "Identify Controller"
	(($(id_ctrl A oaes) & 1 << 11)) || fail "OAES"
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
# failover: from port A to port B under fio.
failover() {
	fio_bg 30
	window A
	switch_to B A
	window B
	fio_ok
	dmesg_clean
}
case_r1() {
	start "1" A:1:optimized B:1:inaccessible
	failover
}
case_r2() {
	start "1" A:1:optimized B:1:inaccessible
	fio_bg 45
	window A
	switch_to B A
	window B
	switch_to A B
	window A
	dmesg_clean
	# Never both open: IO waits while the old path is in change.
	host_state A change
	window -
	host_state B optimized
	host_state A inaccessible
	window B
	fio_ok
	dmesg_clean requeue
}
case_r3() {
	start "1" A:1:optimized B:1:optimized
	fio_bg 20
	window A
	host_state A non-optimized
	window B
	fio_ok
	dmesg_clean
}
case_r4() {
	start "1" A:1:optimized B:1:non-optimized
	fio_bg 60
	window A
	host_state A change
	window B
	sleep 2.5
	# Back in between: a path that is in change for 2 x ANATT is reset.
	host_state A optimized
	dmesg_clean
	mark both
	host_state B change
	host_state A change
	window -
	sleep 2.5
	host_state A optimized
	host_state B non-optimized
	window A
	fio_ok
	dmesg_clean requeue
	section both | grep 'no usable path - requeuing I/O' >/dev/null || fail "no sign that IO waited"
}
# no_path STATE: port B is closed already; put A into STATE under fio, so that
# no path is left. What the host does then depends on its kernel, and both are
# checked to the end. Linux 7.4 and later fail the IO at once; up to 7.3, where
# nvme_available_path() ignores the ANA state, IO waits until a path is back.
no_path() {
	local lines
	fio_bg 40
	window A
	mark "$1"
	host_state A "$1"
	for _ in $(seq 1 50); do kill -0 "$FIO_PID" 2>/dev/null || break; sleep 0.1; done
	if kill -0 "$FIO_PID" 2>/dev/null; then
		window -
		host_state A optimized
		window A
		fio_ok
		dmesg_clean requeue
		log "[ana] $TGT $TR $CASE: $1: IO waited until port A was back"
		lines='no usable path - requeuing I/O'
	else
		! wait "$FIO_PID" || fail "fio passed without a usable path"
		FIO_PID=""
		grep -q 'Input/output error' "$FIO_OUT" || fail "fio did not end with an IO error"
		host_state A optimized
		log "[ana] $TGT $TR $CASE: $1: IO failed at once"
		lines='no available path - failing I/O'
	fi
	section "$1" | grep "$lines" >/dev/null || fail "not in the kernel log: $lines"
	! section "$1" | grep 'ANATT timeout' || fail "ANATT timeout"
}
case_r5() {
	start "1" A:1:optimized B:1:inaccessible
	no_path inaccessible
	sleep 6		# the host logs at most 10 of these lines in 5 s
	host_state B persistent-loss
	no_path persistent-loss
}
case_r6() {
	local begin secs
	start "1" A:1:optimized B:1:optimized
	fio_bg 60
	window A
	begin=$SECONDS
	host_state A change
	for _ in $(seq 1 400); do
		! section begin | grep 'ANATT timeout, resetting controller' >/dev/null || break
		sleep 0.1
	done
	secs=$((SECONDS - begin))
	log "[ana] $TGT $TR $CASE: ANATT timeout after $secs s"
	[ "$secs" -ge 19 ] && [ "$secs" -lt 40 ] || fail "expected the reset after 2 x ANATT = 20 s"
	window B
	host_state A optimized
	fio_ok
}
# The process of port B is killed, without any ANA signal: IO goes on over A,
# though A is the worse path. Only B's can be killed alone; it is A's child.
case_k1() {
	local before lines
	start "1" A:1:non-optimized B:1:optimized
	fio_bg 30
	window B
	before=$(ios A)
	pkill -KILL -P "${IOTGT_PIDS[0]}" || fail "no process of port B"
	for _ in $(seq 1 300); do [ "$(ios A)" = "$before" ] || break; sleep 0.1; done
	window A
	fio_ok
	lines=$(section begin) || fail "the kernel log lost the case's marker"
	! grep -E 'no available path|I/O error' <<<"$lines" || fail "IO failed"
}
# one_device: the paths of both ports belong to one multipath device.
one_device() {
	local p c
	for p in A B; do
		c=$(ctrl "$p")
		log "[ana] $TGT $TR $CASE: port $p: $c, $(cat "/sys/class/nvme/$c/transport")," \
			"cntlid $(cat "/sys/class/nvme/$c/cntlid"), path of $(head_dev 1 "$p")"
	done
	[ "$(head_dev 1 A)" = "$(head_dev 1 B)" ] || fail "the paths are not of one device"
}
# Two targets that do not know of each other: a file, a cntlid range and a start
# for each.
case_t1() {
	local a b
	start "1" A:1:optimized B:1:inaccessible
	one_device
	a=$(cat "/sys/class/nvme/$(ctrl A)/cntlid") b=$(cat "/sys/class/nvme/$(ctrl B)/cntlid")
	[ "$a" -ge 1 ] && [ "$a" -le 100 ] && [ "$b" -ge 101 ] && [ "$b" -le 200 ] ||
		fail "a cntlid is not in the range of its target"
	failover
}
# One file with a TCP and an RDMA port, served by a start for each transport.
case_t2() {
	if [ "$TR" = tcp ]; then TRTYPE[B]=rdma; else TRTYPE[B]=tcp; fi
	start "1" A:1:optimized B:1:inaccessible
	one_device
	failover
}
# The fixtures of the ANA log builder's unit test, written by
# testing/capture-ana-fixtures.sh to tests/fixtures/ana/. `#` lines are
# comments, the others `key value`:
#   group <id> <state> <nsid>...   one per group, ascending: the input
#   log <hex>                      the whole log up to its last descriptor
#   log_rgo <hex>                  the same with RGO (LSP bit 0) set
# Change counts are as captured (header bytes 0-7, bytes 8-15 of every
# descriptor); a test has to ignore them.
#
# capture FILE GROUP...: read the log on port A, which must hold the GROUPs
# ("<id> <state> <nsid>...").
capture() {
	local out="$FIXTURES/$1" dev lsp key len want hex g
	shift
	dev="/dev/$(ctrl A)"
	# The length the Linux host uses: all groups and all namespaces.
	len=$((16 + $(id_ctrl A nanagrpid) * 32 + $(id_ctrl A mnan) * 4))
	{
		echo "# kernel nvmet ANA log page (LID 0Ch), captured by testing/capture-ana-fixtures.sh"
		echo "# kernel $(uname -r), $(nvme version | head -1)"
		printf 'group %s\n' "$@"
	} > "$WORK/fixture"
	for lsp in 0 1; do
		if [ "$lsp" = 0 ]; then key=log; else key=log_rgo; fi
		want=16
		for g in "$@"; do
			read -ra g <<<"$g"
			want=$((want + 32 + (1 - lsp) * 4 * (${#g[@]} - 2)))
		done
		# In one command: nvme-cli reads 4 KiB at a time by default, and
		# nvmet ignores the offset, so each piece would start at byte 0.
		hex=$(nvme get-log "$dev" --log-id=0x0c --log-len="$len" --xfer-len=12288 \
			--lsp="$lsp" --raw-binary |
			od -An -v -tx1 | tr -d ' \n')
		[ ${#hex} = $((len * 2)) ] || fail "$key: ${#hex} hex digits for $len bytes"
		[ $((16#${hex:16:2})) = $# ] || fail "$key: ngrps is not $#"
		echo "$key ${hex:0:want * 2}" >> "$WORK/fixture"
	done
	cp "$WORK/fixture" "$out"
	log "[ana] $TGT $TR $CASE: wrote $out"
}
case_fixture() {
	[ "$TR" = tcp ] || { log "[ana] $TGT $TR $CASE: the log does not depend on the transport"; return 0; }
	[ -w "$FIXTURES" ] || fail "$FIXTURES is not writable (run testing/capture-ana-fixtures.sh)"
	start "1" A:1:optimized
	capture one-group.txt "1 optimized 1"
	disconnect_all
	nvmet_down
	# The host adds the disk of a namespace once one of its paths is usable.
	start "1 2 2" A:1:non-optimized A:2:inaccessible B:2:optimized
	capture two-groups.txt "1 non-optimized 1" "2 inaccessible 2 3"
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
	"${TGT}_up" "1" A:1:optimized B:1:non-optimized
	connect_both
	for p in A B; do
		dev="/dev/$(ctrl "$p")n1"
		wait_dev "$dev"
		dd if="$dev" of=/dev/null bs=1M count=1 iflag=direct status=none || fail "read on port $p"
	done
	! compgen -G '/sys/block/nvme*c*n*' || fail "the host uses multipath"
	! compgen -G '/sys/block/nvme*/ana_state' || fail "the host uses ANA"
	dmesg_clean
	shown > "$WORK/shown.$TGT"
	disconnect_all
	"${TGT}_down"
	load_modules Y || fail "cannot reload nvme_core"
}

# ---- main ---------------------------------------------------------------
cleanup() {
	set +e
	[ -n "$FIO_PID" ] && kill "$FIO_PID" 2>/dev/null
	nvme disconnect -n "$NQN" >/dev/null 2>&1
	[ ${#IOTGT_PIDS[@]} = 0 ] || kill "${IOTGT_PIDS[@]}"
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
ADDR[rdma]="$RXE_IP"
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
	for CASE in "${CASES[@]}"; do
		TRTYPE=([A]=$TR [B]=$TR)	# t2 changes it
		for TGT in nvmet iotgt; do
			case "$TGT $CASE" in "nvmet k1" | "nvmet t1" | "nvmet t2" | "iotgt fixture") continue ;; esac
			mark begin
			: > "$FIO_OUT"
			"case_$CASE"
			# s4 has done this before it loaded the modules again.
			[[ " s1 s2 s3 " != *" $CASE "* ]] || shown > "$WORK/shown.$TGT"
			disconnect_all
			"${TGT}_down"
			if [ "$TGT" = iotgt ] && [[ $CASE = s* ]]; then
				diff -u "$WORK/shown.nvmet" "$WORK/shown.iotgt" | tee -a "$RESULT" ||
					fail "the host shows something else than with nvmet"
				tee -a "$RESULT" < "$WORK/shown.iotgt"
			fi
			log "[ana] $TGT $TR $CASE: PASS"
		done
	done
done
log "[ana] RESULT: PASS${ONLY[*]:+ (only: ${ONLY[*]})}"
