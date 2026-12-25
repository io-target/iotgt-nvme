# VM testing

The VM tests need only [virtme-ng](https://github.com/arighi/virtme-ng)
(`vng`) on `PATH`; everything else ships with this checkout, so a fresh
clone runs the acceptance matrix with nothing else to install. No root
and no raised `ulimit -l` either: the host only builds, and the iotgt
server runs in the guest, as root.
The commands below run from the repository root; the scripts find it
(`Cargo.toml`, `target/`) themselves, from their own location, through
`common/root.sh`.

The idea: no disk image. The guest boots a kernel — by default the one
the host is running — and mounts the host filesystem over 9p, so the
repo, the binaries you just built, and the test script itself are all
reachable at their real paths. A test is just a root shell script running
against your working tree in a throwaway VM.

```
default            HOST: cargo build                     VM: iotgt server, nvme connect, fio
IOTGT_TARGET=host  HOST: iotgt server <-- 10.0.2.2 -->   VM: nvme connect, fio
```

`run_interop.sh` and `run_vmtest.sh` start the server in the guest, and
the NVMe/TCP tests reach it over loopback. With `IOTGT_TARGET=host` the
server stays on the host: the traffic then crosses the VM's network card,
which loopback does not, and a user who is not root needs `ulimit -l`
raised (the scripts say how).

A test that uses this server says so in its header, beside
`# vmtest-desc:`:

```sh
# vmtest-target: runner
```

The RDMA, affinity, DH-HMAC-CHAP, TLS and ANA tests have no such line: they
start their own server inside the guest, and get none from the launcher
there (it would take the port several of them use).

## Running

```sh
# the M4-M8 interop matrix (discover/connect, fio --verify, filesystem)
testing/run_interop.sh
testing/run_interop.sh iotgt_fio      # just one stage

# one guest test: build iotgt, boot the guest, start the server there, run
testing/run_vmtest.sh testing/vmtest/iotgt_tbkas.sh

# the same with the server on the host (needs `ulimit -l` raised, or root)
IOTGT_TARGET=host testing/run_interop.sh

# the whole `cargo test` as root in the guest: its IO-queue tests need more
# locked memory than a normal user has. Arguments go to `cargo test`
testing/run_cargo_test.sh
testing/run_cargo_test.sh --test io_verify

# every test in a directory, each in its own VM, with a pass/fail summary
testing/run_vmtest.sh testing/vmtest/

# multi-NUMA guest: spread_cpus IO-thread placement
testing/run_affinity.sh

# DH-HMAC-CHAP: the stock host against kernel nvmet and iotgt, compared
testing/run_dhchap.sh

# TLS 1.3 PSK: the same comparison over NVMe/TCP TLS, in every port mode,
# with `nvme connect --concat` (a TLS key from the DH-HMAC-CHAP exchange);
# also runs the kTLS tests of tests/tls.rs, which skip on a host without
# the tls module. In the guest they run with IOTGT_REQUIRE_KTLS=1, which
# makes such a skip a failure (set it for `cargo test --test tls` on any
# machine that is meant to run them). The guest needs ktls-utils (tlshd)
# and keyutils
testing/run_tls.sh
testing/run_tls.sh sha256 wrong-key   # only the cases named

# ANA: the stock host against kernel nvmet and iotgt, one subsystem on two
# ports, over TCP and soft-RoCE: the cases of docs/design/ana.md, section 9.
# s1 to s4 are static, r1 to r6 change states under `fio --verify`, k1
# kills the process of one iotgt port, t1 fails over between two separate
# iotgt targets and t2 between a TCP and an RDMA port of one file
testing/run_ana.sh
testing/run_ana.sh r1 r2              # only the cases named
testing/run_ana.sh r6                 # `change` until the host's ANATT timeout
testing/run_ana.sh s4                 # nvme_core.multipath=N; both only when named

# rewrite tests/fixtures/ana/ from the ANA logs of kernel nvmet; the format
# is described at the case `fixture` of testing/vmtest/iotgt_ana.sh
testing/capture-ana-fixtures.sh

# xfstests (./check -g quick) over both transports, iotgt or nvmet
testing/iotgt_xfstests.sh

# a root shell in the guest instead of a test, for post-mortem poking
testing/common/runner.sh --shell
```

A test exits **0** for pass, **4** for skip (a prerequisite the guest
lacks), and anything else for failure. A directory sweep reports the
three separately, so a box missing an optional dependency does not read
as broken.

## Layout

| Path | Role |
|------|------|
| `common/runner.sh` | host side: boots the VM under `vng` and runs one guest script in it |
| `common/vt.sh` | guest side: the library every test sources — logging, cleanup stack, requirement checks, the exit-code contract |
| `common/vmtest.sh` | this project's config — what iotgt overrides in the runner's defaults |
| `common/root.sh` | `iotgt_testing` / `iotgt_top`: the testing dir and the repository root, for host and guest scripts |
| `common/target.sh` | the server's life cycle for `run_interop.sh` and `run_vmtest.sh`: arguments from the knobs, start, the hot-add and kill watcher, stop, RSS and statistics |
| `common/with_target.sh` | guest side of those two: starts the server in the guest, runs one test against it |
| `common/cargo_test.sh` | guest side of `run_cargo_test.sh` |
| `common/nvmet_failure1.sh` | guest side of `run_tls.sh` and `run_dhchap.sh`: tells when kernel nvmet lost the Failure1 of a refused exchange, the one case where a connect to nvmet is made again |
| `vmtest/*.sh` | the guest tests |
| `run_*.sh` | host-side runners: build, publish markers, launch (and start the server, with `IOTGT_TARGET=host`) |

Host↔guest signalling goes through marker files under
`$VMTEST_DATA_DIR/tmp`, not the environment — env does not cross into a
VM. The one exception: the launchers pass the server's knobs with
`VMTEST_GUEST_ENV`, and only to a test that uses their server.

With the server in the guest its log is `$VMTEST_DATA_DIR/iotgt-interop.log`
(`iotgt-vmtest.log` for `run_vmtest.sh`; a sweep keeps each test's as
`target/vmtest-logs/<test>.target.log`), which outlives the VM; the
backing file of `IOTGT_BACKEND=file` is beside it. With
`IOTGT_TARGET=host` both are under `target/`. The guest test runs in a
directory of its own under the guest's `/tmp`, so nothing it writes there,
such as fio's verify state files, lands in the checkout.

## Knobs

Every setting has a default and can be overridden per run:

| Variable | Meaning |
|----------|---------|
| `VMTEST_KERNEL` | kernel to boot, in any form `vng --run` takes (default: the running kernel) |
| `VMTEST_NUMA_NODES` | guest NUMA nodes (2; `run_affinity.sh`: 4) |
| `VMTEST_RWDIR` | extra host directories to share read-write |
| `VMTEST_GUEST_ENV` | extra `NAME=VALUE` pairs to forward into the guest |
| `VMTEST_CPUS`, `VMTEST_MEM` | guest sizing (4, 4G; `run_affinity.sh`: 16, 8G) |
| `CARGO_BUILD_JOBS` | jobs of the build on the host before the VM starts (4) |
| `VMTEST_NET`, `VMTEST_NET2` | user-mode NICs (both on; NET2 serves the two-NIC tests) |
| `VMTEST_MASK=0` | stop hiding `$HOME/.ssh` from the guest |
| `IOTGT_TARGET` | `guest` (default) or `host`: where `run_interop.sh` and `run_vmtest.sh` run the server |
| `IOTGT_BACKEND`, `IOTGT_FILE_MB` | the server's backend: `memory` (default), `null`, or `file` of that many MiB (256) |
| `IOTGT_PORT`, `IOTGT_IO_THREADS` | its port (14420 in the guest, a free one on the host) and IO threads (2) |
| `IOTGT_SEND_ZC=1`, `IOTGT_IO_QUEUE_SIZE`, `IOTGT_RECV_BUF_MB` | `--send-zc`, `--io-queue-size`, `--recv-buf-mb` |
| `IOTGT_ENABLE_KILL=1` | add the kill/restart stage (M8) |
| `IOTGT_SOAK_ONLY=N` | `run_interop.sh`: only N reconnects, then fail if the server's RSS is over 32 MB |

`VMTEST_KERNEL` defaults to the distribution kernel the host is running,
which needs no source tree and no build. To test a kernel under
development, name it — a built tree, a kernel image, an installed
release, or an upstream tag `vng` downloads:

```sh
VMTEST_KERNEL=~/git/linux-next testing/run_interop.sh
VMTEST_KERNEL=v6.6.17 testing/run_vmtest.sh testing/vmtest/iotgt_fio.sh
```

The runner logs which kernel it booted and how it resolved it, so a run's
kernel never has to be guessed from its output.

`VMTEST_RWDIR` takes raw `vng --rwdir` specs (a bare path, or
`guestpath=hostpath`), which is how you keep backing images off 9p:

```sh
VMTEST_RWDIR=/mnt/nvme testing/iotgt_xfstests.sh
```

The guest rootfs is your host filesystem, so `$HOME/.ssh` is masked out
of it by default — an unprivileged user+mount namespace overmounts it
before qemu starts, which holds even against a remount inside the guest.

## Several runs at once

Runs from different checkouts do not disturb each other. In one checkout,
each run needs a `VMTEST_DATA_DIR` of its own: it holds the markers, the
records and a lock, and a second run in it ends at once with exit code 2.
An open `runner.sh --shell` counts as a run.
`run_interop.sh` and `run_vmtest.sh` also share files under `target/`, so
only one of these two runs in a checkout.

A run takes 4 CPUs and 4 GB. `run_affinity.sh` takes 16 CPUs and 8 GB; it
checks CPU placement, so run it alone.

The launchers build first, with 4 jobs. Under a time limit, build before:
`cargo build --release` (`run_rdma_connect.sh`: `cargo build`) and
`cargo test --no-run` leave them nothing to do.

## Reusing it elsewhere

`common/runner.sh` and `common/vt.sh` know nothing about iotgt — copy
the two files into another project, side by side, and they work as they
are. The only dependency is `vng` (`unshare` is optional and its absence
is survived; `python3` is vng's own runtime, so it is never an extra
install). The project supplies its own guest tests, which source `vt.sh`
relative to themselves, and
optionally a config file of `VAR="${VAR:-default}"` lines — `vmtest.sh`
beside the runner, or whatever `VMTEST_CONFIG` names. With no config at
all it boots the running kernel into a flat single-node guest.
`VMTEST_GUEST_ENV` is how a project passes its own paths inward without
patching the runner.
