#!/bin/bash
# Build the tests on the host, then run `cargo test` as root inside the
# vmtest guest. Arguments go to `cargo test`:
#
#   testing/run_cargo_test.sh                    # everything
#   testing/run_cargo_test.sh --test io_verify   # one integration test file
#   testing/run_cargo_test.sh --lib -- --nocapture sqhd
#
# Why in the guest: the IO-queue tests lock their buffers in memory, and a
# normal user's limit (often 8 MiB, `ulimit -l`) is too low for them. In the
# guest the tests are root. The `tls` module is loaded there too, and
# IOTGT_REQUIRE_KTLS=1 makes a kTLS test that would skip a failure.
#
# The guest sees the checkout and the toolchain at their host paths and
# finds everything built, so it compiles nothing. (It rebuilds what a
# variable changes that does not reach it, such as RUSTFLAGS: only the ones
# named below do.) The exit status is that of `cargo test`.
set -euo pipefail

. "$(dirname "$0")/common/root.sh"
TESTING="$(iotgt_testing)"
TOP="$(iotgt_top)"   # repository root: Cargo.toml, target/
cd "$TOP"
. "$TESTING/common/vmtest.sh"     # RUN_VM + VMTEST_DATA_DIR + VM config

cargo test --no-run "$@" 7>&-

# cargo takes a lock in the target directory and writes there even when
# nothing is rebuilt, so the guest needs it shared for writing. The rest of
# the checkout stays as the guest sees it: writes to it are dropped with the
# VM.
TARGET_DIR="$(cargo metadata --format-version 1 --no-deps 7>&- |
    python3 -c 'import json, sys; print(json.load(sys.stdin)["target_directory"])')"
[ -d "$TARGET_DIR" ] || { echo "FAIL: no target directory at $TARGET_DIR" >&2; exit 1; }

# HOME is how the guest's root finds this user's toolchain; a toolchain
# kept elsewhere is named by the variables below. The guest's PATH has only
# the cargo directories under /home: the one of this cargo is passed too.
GUEST_ENV="HOME=$HOME CARGO_TARGET_DIR=$TARGET_DIR IOTGT_CARGO_BIN=$(dirname "$(command -v cargo)")"
for v in CARGO_HOME RUSTUP_HOME RUSTUP_TOOLCHAIN; do
    [ -n "${!v:-}" ] && GUEST_ENV="$GUEST_ENV $v=${!v}"
done

VMTEST_RWDIR="${VMTEST_RWDIR:+$VMTEST_RWDIR }$TARGET_DIR" \
VMTEST_GUEST_ENV="${VMTEST_GUEST_ENV:+$VMTEST_GUEST_ENV }$GUEST_ENV" \
    exec "$RUN_VM" "$TESTING/common/cargo_test.sh" "$@"
