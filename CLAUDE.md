# CLAUDE.md — iotgt-nvme (the NVMe target)

Guidance for Claude Code when working in `iotgt-nvme/`. Workspace-wide
notes (lints, early-stage policy) are in the root `CLAUDE.md`; the
library underneath has its own `iotgt/CLAUDE.md`, whose invariants
hold here too.

## Project

`iotgt-nvme` is the userspace NVMe target on the `iotgt` library: one
package with `src/lib.rs` and one binary, `iotgt-nvme --transport
tcp|rdma`. `docs/architecture.md` is the authoritative as-built spec for
this side — NVMe model, how the two transports fill in the library's
transport contract, milestone status; the engine, reactor, harness and
the contract itself are in `iotgt/docs/architecture.md`. Keep both
updated when behavior changes.

## Commands

Run from the workspace root.

```sh
cargo build --release -p iotgt-nvme                 # the target binary
cargo build -p iotgt-nvme --no-default-features     # NVMe/TCP only, no rdma-core
cargo test -p iotgt-nvme                            # codec, fuzz, integration suites
cargo test -p iotgt-nvme --test io_verify           # one integration test file
cargo test -p iotgt-nvme --test layering            # the sans-IO codec scan
```

### VM interop (primary acceptance test)

```sh
iotgt-nvme/testing/run_interop.sh            # full matrix: discover/connect, fio --verify, fs stage
iotgt-nvme/testing/run_interop.sh iotgt_fio # only the fio data-integrity stage
iotgt-nvme/testing/run_affinity.sh           # multi-NUMA guest: spread_cpus placement (default-on)
iotgt-nvme/testing/run_rdma_loopback.sh      # rxe: verbs/CM + NVMe/RDMA loopback tests
iotgt-nvme/testing/run_rdma_connect.sh       # rxe: kernel nvme-rdma host bring-up
```

Requires only [virtme-ng](https://github.com/arighi/virtme-ng) (`vng`) on
`PATH`. `iotgt-nvme/testing/common/runner.sh` boots the VM,
`iotgt-nvme/testing/common/vt.sh` is the in-guest helper library every
guest test sources, and `iotgt-nvme/testing/common/vmtest.sh` is this
project's config (`VMTEST_KERNEL`, `VMTEST_NUMA_NODES`, `VMTEST_RWDIR` to
share an extra directory into the guest). The scripts derive the
workspace root (`Cargo.toml`, `target/`) two levels above
`iotgt-nvme/testing/`.
Knobs: `IOTGT_BACKEND=memory|null|file`, `IOTGT_ENABLE_KILL=1`
(kill/recovery), `IOTGT_SOAK_ONLY=N` (reconnect-leak gate),
`IOTGT_SEND_ZC=1` (zero-copy send path), `IOTGT_IO_QUEUE_SIZE=N`
(advertised IO MAXCMD ceiling; set below the host's depth, e.g. 64, to
see the guest kernel clamp to N). The harness
binds port **14420**, not 4420 — 4420 is often owned by other targets on
a dev box. Host↔guest signalling goes through the 9p marker
directory, not env vars.

### Loopback load generator

```sh
cargo run --release -p iotgt-nvme --example loadgen -- \
    --addr 127.0.0.1:14420 --conns 4 --qd 32 --bs 4096 --secs 10 --rw randread
```

## Module map

| Area | Modules |
|---|---|
| sans-IO codec | `spec`, `pdu`, `identify`, `fabrics`, `status`, `digest` |
| command execution | `dispatch`, `admin`, `io`, `fabrics_exec`, `controller` (CC/CSTS), `sqhd` (SQ-head flow control), `liveness` (keep-alive, TBKAS, controller-gone fan-out, one tick shared by both transports), mirroring kernel nvmet's `core.c` |
| target model | `subsystem`, `registry`, `event` (`CtrlEvent`) |
| NVMe side of the harness | `config` (`NvmeConfig`), `nvmet` (the nvmetcli JSON schema), `target` (port model `NvmePort`, qid routing), `ctl` (NVMe control ops as `CtlOps`), `client` (`list`/`stat` renderers) |
| `tcp` | NVMe/TCP: handshake, PDU recv loop, `NvmeTcpQueue` over its `Queue<Sqe, SendWork>`, `StreamSender` send loop; `tcp::spawn_target()` |
| `rdma` (feature `rdma`, default) | NVMe/RDMA on `iotgt::rdma`: `cmproto`, `NvmeAdmit`, the keyed SGL, `flow`, `target` (`RdmaQueue` + reap loop over a `Queue<Sqe, RdmaResp>`), `transport`; `rdma::spawn_target()` |

Both transports are `iotgt::harness::Transport` impls with
`Config = NvmeConfig`, `Port = NvmePort`, `Event = CtrlEvent`,
`OWNER_KEY = "cntlid"`. Routing: qid 0 → `Route::Admin` (admin thread),
qid n → `Route::Io(n - 1)` (io thread `(n-1) % N`). Per TCP connection:
`claim_tag`/`submit` → `await_command` → `dispatch::execute` →
`begin_respond` + push a `SendWork` → the `StreamSender` send loop
drains `queue.send` → `release_tag`. RDMA's `run_conn()` installs the
same `Queue`, with one reap loop in place of the recv and send loops.

## Invariants — do not break

- **The codec modules stay sans-IO**: no sockets, no async, no
  allocation-driven APIs in `spec`/`pdu`/`identify`/`fabrics`/`status`/
  `digest` — the decoder fuzz test and the control-thread handshake
  depend on it (`tests/layering.rs` scans those modules for IO/transport
  imports, since they share a package with the transports).
- Protocol behavior mirrors kernel nvmet (`drivers/nvme/target/tcp.c`);
  `docs/nvmet-comparison.md` tracks the mapping. Errors produce C2HTermReq
  / NVMe status codes, never panics or silent closes.
- The library's invariants (zero steady-state allocation/locks/atomic
  RMW on the IO path, mailbox-only entry to a queue thread, reactor
  cancellation safety) bind this package's IO paths too.
