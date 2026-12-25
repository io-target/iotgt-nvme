# vmtest.sh — iotgt's VM config: what this project overrides in the
# generic runner (runner.sh, beside this file), which finds it here
# and supplies a default for everything not set here.
#
# Sourced by every testing/run_*.sh launcher before it writes a marker, and
# again by runner.sh, so it must stay idempotent -- hence the "${VAR:-...}"
# form throughout, which also lets one run differ without editing the file:
#
#   VMTEST_KERNEL=~/git/linux-next testing/run_interop.sh
#   VMTEST_NUMA_NODES=1 testing/run_vmtest.sh testing/vmtest/iotgt_fio.sh
#
# Resolved from this file's own location, never the caller's cwd: root.sh,
# beside it, finds the testing dir and the repository root (Cargo.toml,
# target/).
. "$(dirname "${BASH_SOURCE[0]}")/root.sh"

# The launcher, so a runner does not have to spell out the path.
RUN_VM="${RUN_VM:-$(iotgt_testing)/common/runner.sh}"
VMTEST_PROJECT_DIR="${VMTEST_PROJECT_DIR:-$(iotgt_top)}"

# The kernel is deliberately NOT set here. The runner's own default is the
# distribution kernel that is running -- no source tree, no build -- so a
# fresh clone runs the VM tests on any machine with vng installed. Testing
# a kernel under development is a shell-side choice, in any form vng --run
# accepts:
#
#   VMTEST_KERNEL=~/git/linux-next       a built kernel tree
#   VMTEST_KERNEL=/boot/vmlinuz-6.17     a kernel image by path
#   VMTEST_KERNEL=6.17.3-200.fc43.x86_64 an installed release
#   VMTEST_KERNEL=v6.6.17                an upstream tag, downloaded by vng
#
# The runner logs which kernel it booted either way.

# The 9p share the guest mounts read-write: the tmp/ marker directory used
# for host<->guest signalling, plus anything that must outlive the VM
# (fio JSON, target logs, xfstests results). Kept inside the repo so a
# checkout is self-contained; created on first use.
VMTEST_DATA_DIR="${VMTEST_DATA_DIR:-$(iotgt_testing)/vmtest/data}"

# One run at a time in a data dir: two would overwrite each other's markers
# and records. The launcher holds the lock, then the vng it becomes or runs,
# which inherits the descriptor; target.sh closes it for a server on the
# host, and every cargo command for what a build may leave running, such as
# the server of a compiler cache. VMTEST_LOCKED tells a child that sources
# this file again that the lock is held for it.
if [ "${VMTEST_LOCKED:-}" != "$VMTEST_DATA_DIR" ]; then
    mkdir -p "$VMTEST_DATA_DIR"
    exec 7>"$VMTEST_DATA_DIR/lock"
    flock -n 7 || {
        echo "another VM test is running in $VMTEST_DATA_DIR: wait for it, or give this run a VMTEST_DATA_DIR of its own" >&2
        exit 2
    }
    export VMTEST_LOCKED="$VMTEST_DATA_DIR"
fi

# Small enough that several runs fit on one machine. The TLS test uses 4 IO
# queues and 4 IO threads, so fewer CPUs would test less.
VMTEST_CPUS="${VMTEST_CPUS:-4}"
VMTEST_MEM="${VMTEST_MEM:-4G}"

# The launchers build on the host, beside other runs: with as many jobs as
# the guest has CPUs, not one per CPU of the host. This goes before
# `build.jobs` of a cargo config file.
export CARGO_BUILD_JOBS="${CARGO_BUILD_JOBS:-4}"

# A multi-NUMA guest by default: the affinity test needs more than one node
# to have anything to check (spread_cpus placement is per-node), and every
# other test is indifferent. Two, so that a node has 2 CPUs; run_affinity.sh
# asks for more of both. The guest kernel needs CONFIG_NUMA=y.
VMTEST_NUMA_NODES="${VMTEST_NUMA_NODES:-2}"

# A second user-mode NIC for the two-NIC tests; the first is on by default
# and is how an NVMe/TCP test reaches a target on the host, at 10.0.2.2
# (IOTGT_TARGET=host).
VMTEST_NET2="${VMTEST_NET2:-1}"

