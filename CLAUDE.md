# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working
with code in this repository.

## Project

`iotgt-nvme` is a userspace NVMe target on io_uring, in Rust (edition
2024, MSRV 1.91, Linux ≥ 6.15), built on the
[`iotgt`](https://github.com/io-target/iotgt) library: one package with
`src/lib.rs` and one binary, `iotgt-nvme --transport tcp|rdma`.
`docs/architecture.md` is the authoritative as-built spec for this side
— NVMe model, how the two transports fill in the library's transport
contract, milestone status. The
engine, reactor, harness and the contract itself are specified in the
library's
[`docs/architecture.md`](https://github.com/io-target/iotgt/blob/main/docs/architecture.md).
`docs/roadmap.md` lists what comes next.

A code PR does not touch `docs/architecture.md`, `docs/usage.md`,
`docs/nvmet-comparison.md` or `docs/roadmap.md`: when every PR edits
them, open PRs conflict with each other there. The commit message and
the code comments record a fix, a limit or an edge case.
`docs/roadmap.md` changes only for a big feature. A change the other
three must describe (a new option or config key, a change of design, a
new difference from nvmet) gets a docs-only PR after the code has
merged.

The project is still early-stage, with a public GitHub repo:
refactoring and public-API changes are fine when they improve the
design — no deprecation shims or backward-compatibility layers needed.

## Commands

Run from the repository root.

```sh
cargo build --release                  # the target binary
cargo build --no-default-features      # NVMe/TCP only, no rdma-core, no TLS
cargo test                             # codec, fuzz, integration suites; needs `ulimit -l unlimited` or root
cargo test --test io_verify            # one integration test file
cargo test --test layering             # the sans-IO codec scan
cargo clippy --all-targets
cargo fmt
testing/run_interop.sh                 # VM interop, the primary acceptance test
testing/run_cargo_test.sh              # the same `cargo test`, as root in the VM
```

Lints are set in `Cargo.toml` (`[lints]`): `unsafe_op_in_unsafe_fn` is
deny; `missing_docs`, `undocumented_unsafe_blocks`, and
`clippy::cast_possible_truncation` are warn — new public items need doc
comments, new `unsafe` blocks need `// SAFETY:` comments. The release
profile (also `Cargo.toml`) keeps `debug = true` for perf/flamegraph
work.

### Working with a local library checkout

`iotgt` is a git dependency on a commit of the library's `main` branch
(`rev` in `Cargo.toml`, the same for the dependency and the
dev-dependency). To work on both at once, clone `iotgt` beside this
repository and create an uncommitted (git-ignored)
`.cargo/config.toml`, as the comment in `Cargo.toml` shows:

```toml
[patch."https://github.com/io-target/iotgt"]
iotgt = { path = "../iotgt" }
```

Library API changes land on `main` of the `iotgt` repository first; this
repository then changes both `rev`s in `Cargo.toml` to the new commit.
Remove the patch before the build that updates `Cargo.lock`: with it, the
lock file records no source for `iotgt`.

### VM interop (primary acceptance test)

```sh
testing/run_interop.sh                 # full matrix: discover/connect, fio --verify, fs stage
testing/run_interop.sh iotgt_fio       # only the fio data-integrity stage
testing/run_affinity.sh                # multi-NUMA guest: spread_cpus placement (default-on)
testing/run_rdma_loopback.sh           # rxe: CM + NVMe/RDMA loopback tests
testing/run_rdma_connect.sh            # rxe: kernel nvme-rdma host bring-up
testing/run_ana.sh                     # ANA: stock host vs nvmet and iotgt on two ports, TCP and rxe
testing/run_dhchap.sh                  # DH-HMAC-CHAP: stock host vs nvmet and iotgt, TCP and rxe
testing/run_tls.sh                     # TLS 1.3 PSK and --concat: stock host vs nvmet and iotgt; tests/tls.rs with kTLS
testing/run_cargo_test.sh --test io_verify   # cargo test as root in the VM; arguments go to cargo test
```

Requires only [virtme-ng](https://github.com/arighi/virtme-ng) (`vng`) on
`PATH`: the host only builds, and `run_interop.sh` and `run_vmtest.sh`
start the target in the guest, as root, where the NVMe host reaches it
over loopback (`testing/common/with_target.sh`; a guest test asks for it
with a `# vmtest-target: runner` header). `IOTGT_TARGET=host` keeps
the target on the host instead, reached at 10.0.2.2; a user who is not
root then needs `ulimit -l` raised. `cargo test` on the host needs that
too: `testing/run_cargo_test.sh` runs it in the guest.
`testing/common/runner.sh` boots the VM, `testing/common/vt.sh`
is the in-guest helper library every guest test sources, and
`testing/common/vmtest.sh` is this project's config (`VMTEST_KERNEL`,
`VMTEST_NUMA_NODES`, `VMTEST_RWDIR` to share an extra directory into the
guest). The scripts find the repository root (`Cargo.toml`, `target/`)
themselves, through `testing/common/root.sh`.
Knobs: `IOTGT_BACKEND=memory|null|file`, `IOTGT_ENABLE_KILL=1`
(kill/recovery), `IOTGT_SOAK_ONLY=N` (reconnect-leak gate),
`IOTGT_SEND_ZC=1` (zero-copy send path), `IOTGT_IO_QUEUE_SIZE=N`
(advertised IO MAXCMD ceiling; set below the host's depth, e.g. 64, to
see the guest kernel clamp to N). The harness
binds port **14420**, not 4420 — 4420 is often owned by other targets on
a dev box. With the target in the guest nothing binds on the host; with
`IOTGT_TARGET=host` a free port is picked, unless `IOTGT_PORT` names one. The
target's log is `testing/vmtest/data/iotgt-interop.log`, or under `target/`
with `IOTGT_TARGET=host`. Host↔guest signalling goes through the 9p marker
directory, not env vars.

### Loopback load generator

```sh
cargo run --release --example loadgen -- \
    --addr 127.0.0.1:14420 --conns 4 --qd 32 --bs 4096 --secs 10 --rw randread
```

## Module map

| Area | Modules |
|---|---|
| sans-IO codec | `spec`, `pdu`, `identify`, `fabrics`, `status`, `digest`, `auth` (DH-HMAC-CHAP messages), `tls_psk` (what a TLS port parses before a handshake: the first 8 bytes, the PSK identity), `ana` (the ANA log page) |
| command execution | `dispatch`, `admin`, `io`, `fabrics_exec`, `auth_exec` (the DH-HMAC-CHAP exchange and its gate), `dhchap` (secrets, key transform, responses) with `ffdhe` (the RFC 7919 groups, DH key pairs and shared secrets), `offload` (helper threads for the FFDHE work, awaited on the admin ring), `concat` (the TLS PSKs that secure channel concatenation generated, one table per port), `controller` (CC/CSTS), `sqhd` (SQ-head flow control), `liveness` (keep-alive, TBKAS, controller-gone fan-out, one tick shared by both transports), mirroring kernel nvmet's `core.c` |
| target model | `subsystem`, `registry`, `event` (`CtrlEvent`) |
| NVMe side of the harness | `config` (`NvmeConfig`), `nvmet` (the nvmetcli JSON schema), `target` (port model `NvmePort`, qid routing), `ctl` (NVMe control ops as `CtlOps`), `client` (`list`/`stat` renderers) |
| `tcp` | NVMe/TCP: handshake, PDU recv loop, `NvmeTcpQueue` over its `Queue<Sqe, SendWork>`, `StreamSender` send loop; `tcp::spawn_target()`. `tcp::tls` (feature `tls`, default): the TLS 1.3 PSK accept path before the ICReq (`first`, `psk`, `keyring`, `s2n`, `ktls`; its parsers are the codec module `tls_psk`) |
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
  `digest`/`auth`/`tls_psk`/`ana` — the decoder fuzz test and the control-thread
  handshake depend on it (`tests/layering.rs` scans those modules for IO/transport
  imports, since they share a package with the transports).
- Protocol behavior mirrors kernel nvmet (`drivers/nvme/target/tcp.c`);
  `docs/nvmet-comparison.md` tracks the mapping. Errors produce C2HTermReq
  / NVMe status codes, never panics or silent closes.
- The library's invariants (zero steady-state allocation/locks/atomic
  RMW on the IO path, mailbox-only entry to a queue thread, reactor
  cancellation safety; see the library's
  [`CLAUDE.md`](https://github.com/io-target/iotgt/blob/main/CLAUDE.md))
  bind this package's IO paths too.
