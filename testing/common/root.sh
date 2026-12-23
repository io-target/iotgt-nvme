# root.sh — where this checkout is, for host and guest scripts alike.
# Sourced, not executed:
#
#   iotgt_testing  -> the testing dir (the parent of this common/), absolute
#   iotgt_top      -> the repository root (Cargo.toml, target/): the first
#                     directory above the testing dir whose Cargo.toml has
#                     `[package] name = "iotgt-nvme"`, at most 3 levels up;
#                     an error on stderr and status 1 when there is none
#
#   iotgt_need_memlock -> status 1, with what to do on stderr, when a target
#                     started from this shell could not lock its IO buffers
#
# The first two resolve from this file's own location, never from the caller's cwd
# or from git, so they give the same answer inside the VM guest, which sees
# the checkout over 9p at its host path. Safe to source more than once.

# Captured now, while BASH_SOURCE still names this file the way it was
# sourced: a relative path would no longer resolve once the caller cd's.
_IOTGT_TESTING="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"

iotgt_testing() {
    echo "$_IOTGT_TESTING"
}

# _iotgt_is_root FILE: FILE is a Cargo.toml whose [package] name is
# iotgt-nvme. A plain-text scan, enough for our own manifest.
_iotgt_is_root() {
    [ -f "$1" ] || return 1
    awk '
        /^[[:space:]]*\[/ { pkg = ($0 ~ /^[[:space:]]*\[package\][[:space:]]*(#.*)?$/); next }
        pkg && /^[[:space:]]*name[[:space:]]*=/ {
            v = $0
            sub(/^[^=]*=[[:space:]]*/, "", v)
            sub(/[[:space:]]*(#.*)?$/, "", v)
            found = (v ~ /^["\047]iotgt-nvme["\047]$/)
            exit
        }
        END { exit !found }' "$1"
}

iotgt_top() {
    local dir="$_IOTGT_TESTING" _
    for _ in 1 2 3; do
        dir="$(dirname "$dir")"
        if _iotgt_is_root "$dir/Cargo.toml"; then
            echo "$dir"
            return 0
        fi
        [ "$dir" = / ] && break
    done
    echo "iotgt_top: no Cargo.toml of package iotgt-nvme within 3 levels above $_IOTGT_TESTING" >&2
    return 1
}

# A target without CAP_IPC_LOCK locks its IO buffers against RLIMIT_MEMLOCK
# and refuses a queue that does not fit: 8 MiB for each IO queue by default,
# and a guest opens one per CPU. 1 GiB is ample for either.
iotgt_need_memlock() {
    local kib
    kib="$(ulimit -l)"
    [ "$(id -u)" = 0 ] || [ "$kib" = unlimited ] || [ "$kib" -ge 1048576 ] && return 0
    echo "RLIMIT_MEMLOCK is $kib KiB: too low for a target that is not root (its IO" >&2
    echo "queues would be refused). Raise it in this shell, then run this again:" >&2
    echo "  sudo prlimit --pid \$\$ --memlock=unlimited:unlimited" >&2
    return 1
}
