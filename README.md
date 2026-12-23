# iotgt-nvme

A userspace NVMe target for Linux, written in Rust on io_uring. One
binary, `iotgt-nvme --transport tcp|rdma`, serves NVMe/TCP or NVMe/RDMA
to stock Linux hosts. It is built on the
[`iotgt`](https://github.com/io-target/iotgt) storage-target library
(queue engine, io_uring reactor, queue-thread harness, backends,
control plane, RDMA verbs/CM layer); this repository adds the sans-IO
NVMe codec, the target model (subsystems, namespaces, controller
registry), NVMe command execution, and the NVMe/TCP and NVMe/RDMA
transports. Protocol behavior mirrors the Linux kernel target (nvmet);
interop is validated against the kernel NVMe/TCP and NVMe/RDMA host
drivers. Hosts can be authenticated with DH-HMAC-CHAP, and NVMe/TCP
ports can serve TLS 1.3 with a pre-shared key, or with a key derived
from the DH-HMAC-CHAP exchange (`nvme connect --concat`)
([`docs/usage.md`](docs/usage.md#tls-on-nvmetcp)).

One process, one queue thread per NVMe IO queue, no locks in the data
path:

```text
   host (nvme-cli / fio)                    iotgt-nvme target
   ┌───────────────┐    NVMe/TCP or      ┌──────────────────────────┐
   │ kernel nvme   │    NVMe/RDMA        │ queue thread (pinned)    │
   │ host driver   │ ◄════ wire ═══════► │  transport ⇄ slot engine │
   └───────────────┘                     │  ⇄ backend (io_uring)    │
                                         └────────────┬─────────────┘
                                                      ▼
                                              NVMe SSD (O_DIRECT)
```

## Requirements

- Linux ≥ 6.15 (io_uring vectored fixed buffers)
- root (`CAP_IPC_LOCK`), or an `RLIMIT_MEMLOCK` (`ulimit -l`) above the
  data buffers of all connections: a queue whose buffers io_uring cannot
  register is refused. The usual 8 MiB is too small for one IO queue
  with the default `--queue-buf-mb 8`. `cargo test` needs it raised too;
  `testing/run_cargo_test.sh` runs it as root in a VM instead
- Rust ≥ 1.91 stable
- for the `rdma` feature (default-on; the NVMe/RDMA transport, which
  turns on `iotgt/rdma`): the rdma-core headers (`libibverbs-dev`,
  `librdmacm-dev`) and libclang (`libclang-dev`), since
  `rdma-mummy-sys` runs bindgen at build time.
- for the `tls` feature (default-on; TLS on NVMe/TCP ports, through
  s2n-tls): a C compiler, since s2n and AWS-LC are built from source.
- `--no-default-features` builds plain NVMe/TCP only and needs none of
  these.

## Quick start

```sh
cargo build --release                 # ./target/release/iotgt-nvme
# NVMe/TCP on 0.0.0.0:4420, one subsystem with a 1 GiB memory namespace
./target/release/iotgt-nvme --backend memory --mem-size-mb 1024
# from a Linux host
sudo modprobe nvme-tcp
sudo nvme connect -t tcp -a <target-ip> -s 4420 -n nqn.2026-06.io.iotgt:test
```

For NVMe/RDMA, start the target with `--transport rdma --listen
<rdma-ip>:4420` and connect with `modprobe nvme-rdma` and `nvme connect
-t rdma`.

## Building and installing

```sh
cargo build --release                          # ./target/release/iotgt-nvme
cargo build --release --no-default-features    # NVMe/TCP only, no rdma-core, no TLS
```

To install the binary without a checkout:

```sh
cargo install --git https://github.com/io-target/iotgt-nvme
```

(add `--no-default-features` for a TCP-only build without TLS). The package is not
published to crates.io. It depends on the `iotgt` library through a git
commit (see `Cargo.toml`).

## Running

```sh
# NVMe/TCP, one subsystem, one 1 GiB memory namespace
iotgt-nvme --listen 0.0.0.0:4420 --io-threads 4 --backend memory --mem-size-mb 1024
# NVMe/RDMA on an RDMA-capable NIC's address
iotgt-nvme --transport rdma --listen <rdma-ip>:4420 --backend /dev/nvme0n1
# the target model from a kernel-nvmet JSON save (nvmetcli)
iotgt-nvme --config /etc/nvmet/config.json --io-threads 4
# runtime control
iotgt-nvme list
iotgt-nvme stat -i 1
```

Every flag, the config file, the control API and host connection:
[`docs/usage.md`](docs/usage.md).

## Performance

**NVMe/RDMA** (mlx5 100 GbE HCA, RoCEv2, looped inside the HCA)

| phase | iotgt IOPS | iotgt BW | nvmet IOPS | nvmet BW | iotgt vs nvmet |
|-------|------------|-----------|------------|----------|-----------------|
| 4k randread | 254.2k | 993 MiB/s | 228.7k | 894 MiB/s | **+11.1%** |
| 4k randwrite | 259.6k | 1014 MiB/s | 261.0k | 1020 MiB/s | −0.5% |
| 64k randread | 128.7k | 8044 MiB/s | 63.3k | 3957 MiB/s | **+103.3%** |
| 64k randwrite | 127.1k | 7943 MiB/s | 61.4k | 3836 MiB/s | **+107.0%** |

**NVMe/TCP** (same NIC, over the cable)

| phase | iotgt IOPS | iotgt BW | nvmet IOPS | nvmet BW | iotgt vs nvmet |
|-------|------------|-----------|------------|----------|-----------------|
| 4k randread | 239.5k | 936 MiB/s | 111.0k | 434 MiB/s | **+115.8%** |
| 4k randwrite | 249.3k | 974 MiB/s | 116.0k | 453 MiB/s | **+114.9%** |
| 64k randread | 52.9k | 3308 MiB/s | 28.1k | 1754 MiB/s | **+88.3%** |
| 64k randwrite | 34.8k | 2176 MiB/s | 17.0k | 1062 MiB/s | **+104.7%** |

For scale: the backing SSD does 122k IOPS (7.6 GiB/s) at 64k random
locally, and raw RDMA reaches 98 Gb/s (`ibperf`) — the single-job
64k RDMA numbers are one queue thread saturating the drive's 64k
ceiling through one QP.

Both tables come from the in-repo realwire drivers,
`testing/two_nic/realwire_tcp.sh` and `testing/two_nic/realwire_rdma.sh`:
target and initiator run on one host, each NIC port in its own network
namespace, with the kernel host driver on the initiator side and the
in-kernel nvmet target measured back to back on the same path. TCP
crosses the physical cable. RDMA does not on this box: both ports belong
to one HCA, which loops RoCE internally, so those numbers exercise the
HCA but are not bounded by the 100 GbE link. fio ran
as a single job at qd 128, 15 s/phase, on real NVMe SSD backends, pinned
with `taskset`; post-connect the harness pins the RX/CQ IRQ placement, so
iotgt's single-job numbers are reproducible across reconnects instead
of an RSS/vector placement lottery. This tuning is not symmetric: for
nvmet only the RDMA initiator CQ IRQs are placed, and its TCP runs keep
default RSS. To reproduce:

```sh
export NIC_T=<port0> NIC_I=<port1>       # two cabled ports, NOT your mgmt NIC
export IOTGT_BACKEND=/dev/nvmeXn1 NVMET_BACKEND=/dev/nvmeYn1
export NR_QUEUES=16 QUEUE_SIZE=128 FIO_JOBS=1 FIO_QD=128 FIO_SECS=15
W=testing/two_nic/realwire_tcp.sh      # or realwire_rdma.sh
$W up
$W start && $W connect
taskset -c <cpu> $W fio_perf
$W disconnect && $W stop
$W down
```

## Testing

```sh
cargo test                                  # codec, fuzz, in-process integration suites
testing/run_cargo_test.sh                   # the same as root in a VM: no `ulimit -l` to raise
testing/run_interop.sh                      # VM: discover/connect, fio --verify, fs stage
testing/run_interop.sh iotgt_fio            # only the fio data-integrity stage
testing/run_vmtest.sh testing/vmtest/       # every guest test
testing/run_affinity.sh                     # multi-NUMA guest: spread_cpus placement
testing/run_rdma_loopback.sh                # rxe: CM + NVMe/RDMA loopback tests
testing/run_rdma_connect.sh                 # rxe: kernel nvme-rdma host bring-up
testing/run_dhchap.sh                       # DH-HMAC-CHAP: stock host vs nvmet and iotgt
testing/run_tls.sh                          # TLS 1.3 PSK and --concat: stock host vs nvmet and iotgt
testing/iotgt_xfstests.sh                   # xfstests -g quick over TCP and RDMA
```

The VM tests need only [virtme-ng](https://github.com/arighi/virtme-ng)
(`vng`) on `PATH`: the guest boots the running kernel and sees the
checkout over 9p. The harness binds port 14420, not 4420. Layout, knobs
and how to test a kernel under development:
[`testing/README.md`](testing/README.md). Real-wire A/B runs against
nvmet need two cabled NIC ports: `testing/run_fio_perf.sh` and
`testing/two_nic/` ([`docs/benchmark-plan.md`](docs/benchmark-plan.md)).

## Documentation

- [`docs/architecture.md`](docs/architecture.md) — as-built spec of the
  NVMe side. The engine underneath is specified in the library's
  [`docs/architecture.md`](https://github.com/io-target/iotgt/blob/main/docs/architecture.md).
- [`docs/usage.md`](docs/usage.md) — command line, config file, host
  authentication, TLS setup, control API, host connection, test
  harnesses.
- [`docs/nvme-tcp.md`](docs/nvme-tcp.md) — the NVMe/TCP transport: the
  TLS path, PDU phase machine, gather/zero-copy send, copy budget, recv
  ring.
- [`docs/nvme-rdma.md`](docs/nvme-rdma.md) — the NVMe/RDMA transport:
  wire protocol, CM, queue pipeline, poll mode.
- [`docs/nvmet-comparison.md`](docs/nvmet-comparison.md),
  [`docs/nvmet-gap-analysis.md`](docs/nvmet-gap-analysis.md) — against
  the Linux kernel NVMe target.
- [`docs/perf-notes.md`](docs/perf-notes.md),
  [`docs/benchmark-plan.md`](docs/benchmark-plan.md),
  [`docs/nic-tuning.md`](docs/nic-tuning.md) — measurements, method,
  NIC placement.
- [`docs/roadmap.md`](docs/roadmap.md) — what comes next for the target.

## Status

Early development. Milestones and progress are tracked in
[`docs/architecture.md`](docs/architecture.md); interoperability is
validated against the Linux kernel NVMe/TCP and NVMe/RDMA host drivers
(VM gates over loopback and soft-RoCE, plus data-integrity and
performance runs on 100 GbE RDMA hardware). The history before this
repository is in the archived
[`io-target/ioutgt`](https://github.com/io-target/ioutgt) repository.

## License

Licensed under either of [Apache License, Version 2.0](LICENSE-APACHE)
or [MIT license](LICENSE-MIT) at your option.
