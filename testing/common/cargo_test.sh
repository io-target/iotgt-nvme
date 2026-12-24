#!/bin/bash
# SPDX-License-Identifier: GPL-2.0
#
# cargo_test.sh [cargo test arguments...] — guest side of
# testing/run_cargo_test.sh: `cargo test` as root, on what the host built.
#
# Not a guest test of a sweep: it has no `# vmtest-desc:` header.
set -eu

HERE="$(cd "$(dirname "$0")" && pwd)"
. "$HERE/vt.sh"
vt_require_root
. "$HERE/root.sh"

# The host's cargo first, wherever it is installed.
[ -z "${IOTGT_CARGO_BIN:-}" ] || PATH="$IOTGT_CARGO_BIN:$PATH"
command -v cargo >/dev/null || vt_die "no cargo in the guest's PATH ($PATH)"
# The kTLS tests of tests/tls.rs need the module. Where it cannot be
# loaded they fail, which is what IOTGT_REQUIRE_KTLS asks for.
modprobe tls 2>/dev/null || vt_log "cannot load the tls module: the kTLS tests will fail"

cd "$(iotgt_top)"
# --offline: everything was fetched and built on the host.
IOTGT_REQUIRE_KTLS=1 exec cargo test --offline "$@"
