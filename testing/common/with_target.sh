#!/bin/bash
# shellcheck disable=SC2034  # the TARGET_* variables are read by common/target.sh
# SPDX-License-Identifier: GPL-2.0
#
# with_target.sh TEST [args...] — guest side of run_interop.sh and
# run_vmtest.sh: start the iotgt server here in the guest, run TEST against
# it over loopback, stop the server. The launchers hand this script to
# runner.sh in place of the test, unless IOTGT_TARGET=host keeps the server
# on the host, and only for a test whose header asks for the runner's
# server (`# vmtest-target: runner`).
#
# In the guest the server is root, so the locked-memory limit of the user
# who started the run does not matter, and nothing of the code under test
# runs on the host.
#
# The launcher passes the knobs of testing/common/target.sh in the
# environment (VMTEST_GUEST_ENV), with:
#
#   IOTGT_TARGET_NAME  names the server's files: its log is
#                      $VMTEST_DATA_DIR/iotgt-<name>.log, which outlives the
#                      VM; socket and pid file are in the guest's /tmp
#   IOTGT_PORT         the port, as the guest tests read it
#   IOTGT_ADDR         127.0.0.1, for the guest tests
#   IOTGT_SOAK_ONLY    makes an RSS over 32 MB after the run a failure
#                      (run_interop.sh passes it)
#
# The exit status is the test's: 0 pass, 4 skip, anything else fail.
#
# Not a guest test itself: it has no `# vmtest-desc:` header, so a sweep of
# a directory does not pick it up.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/vt.sh"
vt_require_root
vt_install_trap
. "$HERE/root.sh"
. "$HERE/target.sh"

[ $# -ge 1 ] || vt_die "usage: $0 <guest-test> [args...]"
[ -n "${VMTEST_DATA_DIR:-}" ] || vt_die "VMTEST_DATA_DIR is not set (run through runner.sh)"

TOP="$(iotgt_top)"
name="${IOTGT_TARGET_NAME:-vmtest}"
TARGET_BIN="$TOP/target/release/iotgt-nvme"
[ -x "$TARGET_BIN" ] || vt_die "no iotgt binary at $TARGET_BIN (build on the host first)"
TARGET_PORT="${IOTGT_PORT:-14420}"
TARGET_LOG="$VMTEST_DATA_DIR/iotgt-$name.log"
TARGET_SOCK="/tmp/iotgt-$name.sock"
TARGET_PID_FILE="/tmp/iotgt-$name.pid"
TARGET_BACKING="$VMTEST_DATA_DIR/iotgt-$name-backing.img"
TARGET_MARKERS="$VMTEST_DATA_DIR/tmp"
target_args || vt_die "bad knob"

vt_atexit target_stop
target_up || vt_die "the server did not start"
vt_log "iotgt up in the guest (pid $TARGET_PID, port $TARGET_PORT, log $TARGET_LOG)"

# The test runs in a directory of its own: fio writes its verify state
# files (local-*-verify.state) to the working directory, and that must not
# be the checkout.
work="$(mktemp -d /tmp/iotgt-test.XXXXXX)"
cd "$work"
rc=0
"$@" || rc=$?

target_rss_check || rc=1
target_stat
echo "--- target log ---"
tail -50 "$TARGET_LOG"
exit "$rc"
