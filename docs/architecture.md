# iotgt-nvme Architecture Guide

<!-- Every Mermaid diagram below except the sequence diagrams starts with
     `config: layout: dagre` front matter. GitHub's renderer defaults to
     the ELK layout, a 1.5 MB script that each diagram loads in its own
     iframe; with several diagrams on one page, Firefox can miss GitHub's
     10-second render deadline and show "Unable to render rich display".
     Keep the front matter on new diagrams. -->

This guide explains how `iotgt-nvme` is built. It is written for a
reader who is new to the code. It is also the as-built spec: when the
code changes, this file changes with it.

`iotgt-nvme` is an NVMe target. It adds the NVMe protocol to the
protocol-neutral `iotgt` library. Read the library's guide first: this
one only covers what NVMe adds.

Section numbers are stable. Other documents point at them.

| Related document | What it covers |
|------------------|----------------|
| [library spec](https://github.com/io-target/iotgt/blob/main/docs/architecture.md) | threads, reactor, slots, queue lifetime, harness, control socket, transport contract ("library spec" below) |
| [`nvme-tcp.md`](nvme-tcp.md) | the NVMe/TCP transport in detail |
| [`nvme-rdma.md`](nvme-rdma.md) | the NVMe/RDMA transport in detail |
| [`usage.md`](usage.md) | how to run the target |
| [`roadmap.md`](roadmap.md) | what comes next |

## Index

- [Start here](#start-here)
  - [What iotgt-nvme is](#what-iotgt-nvme-is)
  - [NVMe words used in this guide](#nvme-words-used-in-this-guide)
  - [How a host gets a disk](#how-a-host-gets-a-disk)
- [1. Bounded concurrency, NVMe-shaped](#1-bounded-concurrency-nvme-shaped)
- [2. Process and thread model](#2-process-and-thread-model)
- [3. Package map, cross-module call flow](#3-package-map-cross-module-call-flow)
  - [3.1 Assembly: the binary on the harness](#31-assembly-the-binary-on-the-harness)
  - [3.2 Queue thread: the NVMe task set](#32-queue-thread-the-nvme-task-set)
- [4. Transports](#4-transports)
  - [4.1 NVMe/RDMA on the refactored base](#41-nvmerdma-on-the-refactored-base)
  - [4.2 TLS on NVMe/TCP](#42-tls-on-nvmetcp)
- [5. NVMe model](#5-nvme-model)
- [6. Buffers per transport](#6-buffers-per-transport)
- [7. Control ops and configuration](#7-control-ops-and-configuration)
- [8. Testing strategy](#8-testing-strategy)
- [9. Milestones](#9-milestones)
- [10. Risks](#10-risks)

## Start here

### What iotgt-nvme is

A host (for example the Linux `nvme` driver) connects over TCP or RDMA
and sees ordinary NVMe disks. Each disk is a file or a block device on
the target machine, or a memory or null backend for tests.

```mermaid
---
config:
  layout: dagre
---
flowchart LR
    host["Host<br/>Linux nvme-tcp / nvme-rdma"] -- "NVMe/TCP or NVMe/RDMA" --> t
    subgraph p["iotgt-nvme process (one port)"]
        t["transport<br/>tcp / rdma"]
        n["NVMe: codec, commands,<br/>subsystems, controllers"]
        l["iotgt library"]
        t --> n --> l
    end
    l --> b["Backend<br/>file / block device / null / memory"]
```

### NVMe words used in this guide

| Word | Meaning |
|------|---------|
| Subsystem | a group of disks that a host connects to; named by an NQN |
| NQN | the unique name of a subsystem or a host |
| Namespace | one disk inside a subsystem; numbered by `nsid` |
| Controller | one host's session with one subsystem; numbered by `cntlid` |
| Admin queue | queue id (`qid`) 0 of a controller: management commands |
| IO queue | `qid` 1 and up: read and write commands |
| Connect | the first command on every queue; it creates the controller (admin queue) or joins it (IO queue) |
| CID | the host's id for one command |
| Capsule | one command or one response on the wire; small data can travel inside it ("in-capsule") |
| KATO | keep-alive timeout: how long a host may stay silent |
| AER / AEN | a request the host parks so the target can notify it later, and that notification |
| Discovery | a special subsystem that lists the real ones |

### How a host gets a disk

NVMe/TCP is shown.

```mermaid
sequenceDiagram
    participant H as Host
    participant C as control thread
    participant A as admin thread
    participant I as IO threads
    H->>C: connect, Connect command (qid 0)
    C->>A: mail the connection
    Note over A: a controller is created
    H->>A: Identify, Set Features (number of queues), ...
    H->>C: connect, Connect command (qid 1..n)
    C->>I: mail each connection to its IO thread
    H->>I: Read, Write, Flush, ...
```

On RDMA the queue id comes with the connection request, which arrives
on the `iotgt-rdma-cm` thread. The Connect command is then read on the
queue thread.

## 1. Bounded concurrency, NVMe-shaped

An NVMe queue has a fixed depth, set at Connect. The library's slot
engine is built on that bound (library spec §1). In NVMe terms:

| Rule | How |
|------|-----|
| Fixed slots | installing a queue allocates exactly `sqsize` slots |
| Tag = slot index | the transfer id (TCP TTAG, or the low 32 bits of the RDMA `wr_id`) is the slot index |
| No lookup map | the host's CID is stored in the slot and echoed back |

## 2. Process and thread model

One process serves one port, with any number of subsystems. It uses the
library's threads (library spec §2). The routing key is the NVMe queue
id:

```mermaid
---
config:
  layout: dagre
---
flowchart TB
    ctl["iotgt-control<br/>accept, handshake"]
    ctl -- "qid 0 → Route::Admin" --> admin["iotgt-admin<br/>admin queues of all controllers"]
    ctl -- "qid n → Route::Io(n - 1)" --> io["iotgt-io0 ... ioN-1<br/>IO thread (n - 1) % N"]
    cm["iotgt-rdma-cm<br/>(RDMA only)"] -. "accepted queues" .-> ctl
```

| Question | Answer |
|----------|--------|
| When is the qid known? | only after transport setup: the first Connect capsule on TCP, the connect request's private data on RDMA |
| So where does the handshake run? | on the control thread |
| What is `iotgt-rdma-cm`? | an extra thread for the RDMA connection manager's event channel. It needs an io_uring reactor, which the Tokio control thread does not have. It runs the library's CM listener. Its accepted queues go to the same admin and IO threads |

## 3. Package map, cross-module call flow

`iotgt-nvme` is one package: a library (`src/lib.rs`) plus one binary,
`iotgt-nvme --transport tcp|rdma`.

```mermaid
---
config:
  layout: dagre
---
flowchart TB
    main["main.rs<br/>flags, --config"] --> tr
    main --> hs
    subgraph tr["transports"]
        tcp["tcp"]
        rdma["rdma (feature rdma)"]
    end
    tr --> exec["command execution<br/>dispatch, admin, io, fabrics_exec,<br/>auth_exec, dhchap, ffdhe, offload,<br/>concat, controller, liveness"]
    tr --> hs["NVMe side of the harness<br/>config, nvmet, target, ctl, client"]
    exec --> model["target model<br/>subsystem, registry, event"]
    hs --> model
    exec --> codec["codec (no IO)<br/>spec, pdu, identify, fabrics, status, digest, auth, tls_psk"]
    tr --> codec
    tr --> lib["iotgt library"]
    exec --> lib
    hs --> lib
```

| Area | Modules | Job |
|------|---------|-----|
| Codec | `spec`, `pdu`, `identify`, `fabrics`, `status`, `digest`, `auth` | bytes ↔ structs. Shared by the target, the test client and the fuzz test |
| Command execution | `dispatch`, `admin`, `io`, `fabrics_exec`, `auth_exec`, `dhchap`, `ffdhe`, `offload`, `concat`, `controller`, `liveness` | run one command. Mirrors kernel nvmet's `core.c`. `offload` runs the FFDHE work on helper threads. `concat` holds the TLS PSKs that secure channel concatenation generated |
| Target model | `subsystem`, `registry`, `event` | subsystems, namespaces, live controllers, `CtrlEvent` |
| NVMe side of the harness | `config`, `nvmet`, `target`, `ctl`, `client` | `NvmeConfig`, the nvmetcli config loader, the port model `NvmePort`, control operations, `list` / `stat` output |
| Transports | `tcp`, `rdma` | the wire. `tcp` has `tls` (feature `tls`): the TLS accept path, §4.2. `rdma` has `cmproto`, `admit`, `sgl`, `flow`, `target`, `transport` |

Rules that keep it clean:

- **The codec does no IO**: no sockets, no async. It shares a package
  with the transports, so `tests/layering.rs` scans it for IO and
  transport imports (`tokio`, `iotgt::uring`, `iotgt::stream`, ...).
- **The library names no NVMe type.** The harness reaches the model only
  through the `Transport` types (`Config = NvmeConfig`,
  `Port = NvmePort`, `Event = CtrlEvent`). The control server reaches it
  only through `CtlOps` (`NvmeCtl`).
- **RDMA split.** The NVMe private-data formats and the admission rule
  (`rdma::cmproto`, `rdma::admit`) are here. The CM channel, listener,
  CQ reaping and work-request helpers are `iotgt::rdma` (library spec
  §6).
- **Features.** The package takes `iotgt` with default features off. Its
  own `rdma` feature (on by default) turns `iotgt/rdma` on. Its `tls`
  feature (on by default) brings in `s2n-tls` and `s2n-tls-sys`, which
  build s2n and AWS-LC from C; their MSRV, 1.91, is the package's. A
  `--no-default-features` build is TCP-only, has no TLS, and needs
  neither rdma-core nor libclang.

### 3.1 Assembly: the binary on the harness

```text
main()
  parse flags and optional --config
    → iotgt_nvme::TargetConfig  (= iotgt::harness::TargetConfig<NvmeConfig>)
    --config: config::apply_file()          TLS port: startup checks (§7),
                                            then one process per port
  --transport tcp   → tcp::spawn_target()   send-zc kernel probe,
                                            then harness spawn::<TcpTransport>();
                                            TLS port: its TLS state (§4.2)
  --transport rdma  → rdma::spawn_target()  harness spawn::<RdmaTransport>()
```

Both transports set the same `Transport` items:

| Item | Value |
|------|-------|
| `Config` | `NvmeConfig` |
| `Port` | `NvmePort` |
| `Event` | `CtrlEvent` |
| `OWNER_KEY` | `"cntlid"` |
| `build_port`, `ctl_ops` | delegated to [`target.rs`](../src/target.rs) |

What `spawn()` then wires up (control loop, lazy thread pool, idle
teardown, dead threads) is the library's (library spec §2.1). The NVMe
pieces:

| Topic | NVMe behavior |
|-------|---------------|
| `build_port` | builds the port model and a `Registry` with the port's cntlid range |
| Routing | `target::route_of`: qid 0 → `Admin`, qid n → `Io(n - 1)`. Never `Route::Any` |
| Events | the admin thread offers each `CtrlEvent` to the live admin connections. Each filters at delivery (`NsChanged`: only the edited subsystem) |
| Idle grace | 30 s (`--idle-teardown-secs`, `0` = never). Longer than a host reconnect (about 10 s) |
| While the pool is down | a namespace change is a no-op for the threads; the edit is already in the port model |
| Leaks | `stat` prints `leaked_connections` when it is not zero |

### 3.2 Queue thread: the NVMe task set

Each transport's `run_queue()` installs an `iotgt::queue::Queue<Sqe, W>`
(library spec §3.1) behind its own type.

| | NVMe/TCP | NVMe/RDMA |
|---|---------|-----------|
| Queue type | `NvmeTcpQueue` | `RdmaQueue` |
| Send work `W` | `SendWork` | `RdmaResp` |
| Loops | a recv loop and a send task | one reap loop that does both |
| Slot tasks | `dispatch::execute` | `dispatch::execute` |
| Liveness tick | a timer task | the reap loop's backstop |

On top of the library's tasks, every queue runs the **liveness tick**
(§5): every `liveness_interval` it calls
`ctx.liveness_tick(take_activity())` and closes the queue unless the
answer is `Alive`.

| From → to | What crosses |
|-----------|--------------|
| transport → engine | `QueueCore<Sqe>` / `SlotArray` API |
| tcp → stream | `StreamSender`, `StreamReader` |
| transport → nvme | `dispatch::execute` and codec types. The codec does no IO; the reactor never sees a PDU |
| nvme → backend | `Backend` trait behind `Arc<Namespace>` |
| control → protocol | `CtlOps::handle`, `stats_extra` (`NvmeCtl` → `Registry`, `Subsystem` add and remove) |

## 4. Transports

| | NVMe/TCP ([`nvme-tcp.md`](nvme-tcp.md)) | NVMe/RDMA ([`nvme-rdma.md`](nvme-rdma.md)) |
|---|---|---|
| Shape | nvmet-style PDU phase machine | keyed SGLs: the target posts RDMA READ and WRITE |
| In-capsule data | up to 16 KiB | up to 4 KiB |
| Larger writes | one R2T per write | RDMA READ from the host |
| Integrity | CRC32C digests | the RDMA link's own |
| Encryption | optional: TLS 1.3 with a pre-shared key, on kernel TLS (§4.2) | none |
| Send | gather send; opt-in `--send-zc` | batched work-request doorbells |
| Receive | opt-in receive ring `--recv-buf-mb` | CM thread; adaptive `--poll` |

Both fill in the library's transport contract (library spec §5) and
share the NVMe state through the `config` and `target` modules. The
NVMe-specific part of each step:

| Step | NVMe/TCP | NVMe/RDMA |
|------|----------|-----------|
| 1. Setup: where the qid comes from | the first Connect capsule | the connect request's private data |
| 3. Receive: no free tag | parks in `NvmeTcpQueue::await_tag`, until the liveness tick closes the connection | `claim_tag`, then parks the command in `parked` |
| 3. Receive: protocol violation | C2HTermReq, then close | close |
| 4. Slot task: poisoned slot array | close with an `error!` log, checked once per loop iteration; no C2HTermReq | close with an `error!` log at the next event: `CommandFlow` refuses every call once poisoned, and checks once per CQ poll |

More on these steps:

- **Setup.** Two limits, both counted from the accept. Past one the
  connection is closed, its slot is free again, and the reason is logged.

  | Limit | Up to | Enforced by |
  |-------|-------|-------------|
  | 10 s, `NvmeConfig::icreq_timeout` (TCP only) | a complete ICReq, the TLS handshake included | `TcpTransport::handshake` |
  | 120 s, `TargetConfig::handshake_timeout`, `--connect-timeout-secs` (the setup deadline) | a successful Connect | TCP: the harness, by dropping `TcpTransport::handshake`. RDMA: `run_conn` (`RdmaConn::connect_by`), as the Connect arrives in `run_queue`; it also disconnects the host. After the first command, on both: the liveness tick (§5) |

  Without them, 256 silent peers (the connection limit) would lock out
  every host; no login is needed for that. The second is long because
  Linux sets up all its IO queues, one after another, before it sends the
  first IO Connect: with TLS, four queues have taken 12 s in a busy VM.
  Neither limits how many slots one peer takes, nor how long a host whose
  Connect succeeded keeps its slot. Tests: `tests/setup_deadline.rs`,
  `tests/tls.rs`, `rxe_silent_host_is_disconnected_at_the_deadline`,
  `rxe_refused_host_is_disconnected_at_the_deadline`.
- **Receive.** nvmet avoids running out of tags by allocating
  2 × sqsize commands; it does not wait. The liveness tick reads the
  queue's activity once per tick, so every submit path counts as
  traffic, Connect included.
- **Slot task.** RDMA also poisons the queue when a response or a
  write-data READ completion arrives with nothing in flight. It does not
  release or resubmit a slot.
- **Teardown (step 6)** has NVMe additions:

```mermaid
---
config:
  layout: dagre
---
flowchart LR
    a["ctx.close()<br/>stop intake"] --> b["Queue::shutdown<br/>(library)"]
    b --> c["ctx.retire()<br/>admin queue only"]
    a -. "admin queue" .-> g["controller marked gone:<br/>its IO queues close on<br/>their next liveness tick"]
```

| Point | Detail |
|-------|--------|
| `ctx.retire()` | takes the controller out of the registry, after the drain |
| A Connect during the drain | is refused (the queue is closing), so it cannot create a controller that `retire` would miss |
| A dropped connection future (panic, cancellation) | the `abandon_on_drop` guard still marks the controller gone, and removes it if the registry lock is free |

The codec's no-IO rule holds for every transport, on top of the
library's rules (library spec §5).

### 4.1 NVMe/RDMA on the refactored base

The `rdma` module reuses the same command type (`Sqe`), `QueueCore<Sqe>`,
dispatch, controller model and discovery as TCP.
`PortConfig.trtype = TransportType::Rdma` sets the discovery TRTYPE.
Connect requests are admitted through `NvmeAdmit`. The verbs and CM
plumbing is `iotgt::rdma`.

```mermaid
sequenceDiagram
    participant H as Host
    participant T as Target
    Note over H,T: host write (data larger than in-capsule)
    H->>T: command with a keyed SGL
    T->>H: RDMA READ (pull the data into the slot's lease)
    Note over T: submit on completion, run the command
    T->>H: SEND (response)
    Note over H,T: host read
    H->>T: command with a keyed SGL
    Note over T: run the command, fill the slot
    T->>H: RDMA WRITE (push the data)
    T->>H: SEND (response)
```

| Topic | As built |
|-------|----------|
| Send work | `RdmaResp`. There is no R2T: the target posts the data movement |
| `wr_id` | `kind << 40 \| tag-or-recv-index` |
| Host write | keyed SGL → RDMA READ into the slot's pool lease → `submit` on completion. Small writes are in-capsule. No tag or no pool pages: the command parks |
| Host read | dispatch fills the slot → RDMA WRITE, then SEND with the completion (the QP keeps the order) |
| Release | after both signaled response completions are reaped |
| Memory | the pool is registered as an io_uring fixed buffer by `Queue::install`, which fails without it, and as a memory region by `RdmaQueue::new`. An early exit before the queue starts releases both. After that only a clean `Queue::shutdown` does; a teardown timeout leaks them on purpose |
| Wakeup | a persistent multishot poll on the completion channel's fd, plus the reactor park-probe |

### 4.2 TLS on NVMe/TCP

A TCP port whose mode is `TlsOnly` or `TlsOrPlain` (§7) serves TLS 1.3
with a pre-shared key. The code is `tcp::tls`, behind the `tls`
feature. It runs on the control thread, in `TcpTransport::handshake`,
before the ICReq exchange; after it the socket does kernel TLS (kTLS)
and everything else runs on it as on plain TCP. There is no TLS record
layer in user space.

```text
handshake(stream), on a TLS port        within 10 s of the accept (icreq_timeout)
  first 8 bytes, left in the socket     tls::first
    ICReq         TLS-only port         -> close, ICReq unread (a reset)
                  TLS-or-plaintext port -> the plaintext path, as on a plain port
    ClientHello                         -> TLS handshake
    anything else                       -> close
    fewer than 8 bytes: at the deadline,
      or when the host closes           -> close
  TLS handshake, s2n-tls                tls::s2n
    PSK of the identity the host offers tls::identity, tls::psk, tls::keyring
  kTLS for send and receive             s2n, then TLS_RX_EXPECT_NO_PAD
  -> accept_handshake (ICReq/ICResp), read_connect, the queue thread
```

| Topic | As built |
|-------|----------|
| First 8 bytes | `tls::first::peek` sets `SO_RCVLOWAT` to 8, waits for the socket to turn readable and reads with `MSG_PEEK`, so a short first segment costs no wakeups and the bytes stay for the ICReq exchange or for s2n. The codec module's `tls_psk::classify` says what they are. ICReq: type 0, hlen 128, plen 128. ClientHello: record type 22, version 3.x, handshake type 1. The check runs on a TLS-only port too: without it a plaintext host would wait out the deadline. Fewer than 8 bytes never fall back to plaintext |
| Deadline | none of its own: the 10 s limit up to the ICReq (§4) covers the first bytes and the TLS handshake. Past it `TcpTransport::handshake` drops the accept future, and the s2n state and the socket with it |
| s2n-tls | one `s2n_config` per port (`tls::Acceptor`), one `s2n_connection` per accepted socket, both owned through `s2n-tls-sys` (the safe crate cannot hand s2n the fd or make the kTLS calls; it only initializes the library). Server, policy `ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09` (TLS 1.3, AES-128-GCM-SHA256 and AES-256-GCM-SHA384), external PSKs only, no session tickets, self-service blinding. No certificate is ever loaded: with no PSK chosen s2n tries a certificate handshake, which fails for want of one. s2n reads and writes the fd itself; `s2n_negotiate()` is called inside `TcpStream::try_io()` and the task waits for the direction s2n was blocked in |
| PSK selection | s2n's PSK selection callback. For each offered identity (at most 4; the Linux host offers one): `choose_psk` first, which succeeds on the second call after a HelloRetryRequest; else parse the identity, look its PSK up, append that PSK and choose it. A retained identity (`R`) is looked up in the PSK store, a generated one (`G`) in the port's table of generated PSKs and nowhere else (`s2n::Psks`) |
| Identity | `NVMe<v><R\|G><hh> <hostnqn> <subsysnqn>[ <digest>]`, parsed by `tls_psk::PskIdentity`, in a codec module: pure code, built in every build, scanned by `tests/layering.rs` and fuzzed by `tests/decoder_fuzz.rs`. Versions 0 (no digest) and 1 (digest). Hash 01 is SHA-256, 02 is SHA-384. `R` is a retained PSK, `G` one that secure channel concatenation generated (`PskIdentity::generated`). Refused: an identity over 521 bytes (the longest the format allows; checked first), other versions and hash ids, anything that is not printable ASCII, an NQN over 223 bytes, a digest over 64, a version 1 identity without a digest and a version 0 identity with one |
| PSK store | the `tls::psk::PskStore` trait: `lookup(identity)` gives the key stored under exactly that identity. `Psk` zeroes its bytes on drop and prints none in `Debug`; no key byte goes into a log line or an error. Identities are logged, through `tls_psk::logged`: bytes that are not printable escaped, and the text cut after 256 characters with the identity's length |
| Generated PSKs | `concat::GeneratedPsks`, one table per port (`PortConfig::generated_psks`), in the target's memory: identity to key and expiry. A DH-HMAC-CHAP exchange with secure channel concatenation fills it (§5, Host authentication); a handshake that offers a `G` identity reads it. A key is served for 3600 s from its insert (`concat::LIFETIME`, the timeout nvmet sets on its key), to any number of connections: the admin queue and every IO queue of the controller use it, and so does a reconnect within the hour. Every insert and every lookup drops the expired entries, and with them their key bytes. Only a host that holds a DH-HMAC-CHAP key adds to it, one entry per exchange, and a host has at most 64 keys for one subsystem and hash (`concat::MAX_PER_HOST`): past that the key that would expire first goes, so the table's size is bounded by the configured hosts. An exchange on an RDMA admin queue stores its key too, as nvmet does; no handshake ever asks for it. Keys are zeroed on drop and `Debug` prints their count only. The target writes no key into a kernel keyring, and a `G` identity is never looked up in one: on a machine that is host and target, `.nvme` holds the host kernel's copies, which are not this target's to serve. A restart empties the table; the host's next reset runs the exchange again. A PSK stands for the DH-HMAC-CHAP key that authenticated the host: when `SET_HOST_DHCHAP` changes or clears that key, `GeneratedPsks::withdraw` drops all of the host's entries, after the host table has the new settings. `GeneratedPsks::insert_if` compares the exchange's key with the host table's under the PSK table's lock, so an exchange that the change overtook adds none. The host table's lock is taken inside the PSK table's, never the other way round. Connected controllers stay |
| Keyring | `tls::keyring::KeyringStore` reads `psk` keys from the keyring named by `--tls-keyring`. At startup it finds the keyring (under the caller's user keyring first, taking possession by linking `@u` and then the keyring into the process keyring; else by name in `/proc/keys`, the path of `.nvme`, where only a keyring owned by root or by the target's effective uid is taken: any user can make a keyring of any name and show it to everybody; the type, owner and name are those of `KEYCTL_DESCRIBE`, since a newline in a key description forges a line of `/proc/keys`) and holds it by serial. At each handshake it searches the keyring and reads the key, so a key added later is found without a restart. The kernel's `psk` search matches a description that only starts with the identity, and the type gives no way to ask for an exact match (`nvme_tls_psk_match_preparse`), so the found key's description is compared in full, and on a mismatch the keys of the keyring, and of keyrings nested in it, are examined for an exact one: at most 1024 of them (`SCAN_MAX`), one `KEYCTL_DESCRIBE` each, since a peer without a key can cause it. In a larger keyring an exact key beyond those is not found; the lookup is then an error and the handshake refused, never served with the longer key. The keyring itself is fixed at startup: one made later under the same name is not seen until a restart. A thread without the process keyring of the thread that opened the store links again on `EACCES` |
| A failed handshake | closes the connection at once: no TLS alert (`s2n_shutdown()` is never called), no PDU, nothing held open. Unknown identity, wrong key, a store error, an ICReq on a TLS-only port, other first bytes and the deadline all end this way. `Acceptor::accept` returns the reason as the error of `TcpTransport::handshake`, which the harness logs as the warning `connection setup failed: ...`; it names the identity, never a key ([`nvme-tcp.md`](nvme-tcp.md#what-closes-a-connection-before-the-icreq) lists the texts) |
| The acceptor | `tls::Acceptor` is part of the port model: `NvmePort.tls`, built by `TcpTransport::build_port` (`Acceptor::new`) on the control thread of the process that serves the port, after the bind and before the first accept. A port has one exactly when its mode is a TLS mode; it carries the mode, and `start_tls` in `tcp::transport` serves a connection through it or, on a port without one, as plaintext. The configuration carries no TLS state. In a build without the `tls` feature a connection that reaches a TLS port is closed without an answer; startup refuses such a port first (§7), so this is a second barrier against a plaintext downgrade |
| kTLS switch | `s2n_connection_ktls_enable_send`, `..._enable_recv`, free the connection; a failure closes. Then `setsockopt(SOL_TLS, TLS_RX_EXPECT_NO_PAD)`, which lets the kernel decrypt a record straight into the receive buffer; a host that does pad costs a second decrypt of that record, and a failure of the option is only logged |
| What reaches the queue | `QueueConn.tls`: `Some(dispatch::TlsPeer { hostnqn, generated_identity })` on a TLS connection, with the host NQN of the PSK identity, and the whole identity when the PSK is a generated one; `None` on a plaintext one. `run_queue` hands it to the dispatch context, where a command reads it as `ConnCtx::tls_peer()` |
| Connect on a TLS queue | `fabrics_exec::connect`, on the admin queue and on IO queues, discovery included: the host NQN of the PSK identity must equal the Connect's host NQN, else the Connect fails with CONNECT_INVALID_HOST\|DNR and one warning that names both NQNs. Access lists are by host NQN, so a host with a valid PSK of its own cannot connect under another host's. The identity's subsystem NQN is not compared: one PSK serves several subsystems and discovery. nvmet does not check. A generated PSK must also still be in the port's table: one that was withdrawn, replaced or expired since the handshake (Generated PSKs, above) gets AUTH_REQUIRED\|DNR and one warning |
| DH-HMAC-CHAP on a TLS queue | not asked for, as in nvmet: the admin Connect of a keyed host sets no ATR and makes no session, so nothing is gated and IO queues connect at once (§5, Connect). The same host is asked on a plaintext connection of a TLS-or-plaintext port. A host may still authenticate there: a Negotiate on the TLS admin queue of a host that Connect would have asked in plaintext starts a session whose host counts as authenticated (`auth_exec::session_for_negotiate`), so the exchange runs like a re-authentication and gates nothing. That is how a host replaces its generated PSK (§5, Secure channel concatenation). Any other AUTH command on a TLS queue without a session gets INVALID_FIELD\|DNR |
| A ClientHello where an ICReq is due | a host that does TLS on a plain port (`nvme connect --tls`, or `--concat` after its exchange): `handshake::accept_handshake` reads the first 8 bytes, and for a ClientHello sends the end of stream, discards what the host still sends until it closes (at most 1 s), and closes. A close with the ClientHello unread would be a reset, which the Linux host reports as -EACCES; nvmet shuts the socket down (`unexpected pdu type 22`) and the host reports -ETIMEDOUT, as it does here |
| TLS state of a controller's queues | `registry::QueueInfo.tls` records it for each queue at Connect; the admin queue's is the controller's. `Registry::install_io_queue` refuses an IO queue whose state differs (`IoConnectError::TlsMismatch`, CONNECT_INVALID_PARAM\|DNR), after the host check and before the authentication gate: a plaintext queue does not join a controller whose host proved itself with a PSK, nor a TLS queue a plaintext controller. nvmet has no rule here |
| Zero-copy send | off for a TLS connection (`QueueConn.send_zc`), also on a `--send-zc` port, whose plaintext connections keep it: kTLS refuses zero-copy sends. Startup logs this once |
| Queue thread | no TLS code on the IO path. When the receive loop ends with an error on a TLS connection, the log names it: `EPIPE` is the host's disconnect (kTLS reports it where plain TCP reads end-of-stream), `EIO` a record that is not data, which may be a TLS alert or a KeyUpdate; both run the normal teardown. The control thread names the same `EIO` when it comes before the queue thread has the connection, during the ICReq exchange or the read of the Connect (`connection::setup_error`): the harness logs it as `connection setup failed: ...` and the connection closes as before. `EPIPE` from the send loop is the host's disconnect too. The `EIO` line is at info level, the others at debug. Teardown sends no close_notify |
| Keys of a connection | the keys of the handshake last until the connection ends. The target cannot send a KeyUpdate: the s2n connection is freed at the kTLS switch and nothing in user space holds the traffic secrets. A KeyUpdate from the host is one of the records that end the connection (row above). The Linux host sends none, and nvmet handles none either ([spike record 3.4](design/auth-tls-spike.md#34-non-data-records)) |

## 5. NVMe model

```mermaid
---
config:
  layout: dagre
---
flowchart TB
    port["Port"] --> sub["Subsystem (NQN)"]
    port --> disc["Discovery subsystem<br/>nqn.2014-08.org.nvmexpress.discovery"]
    sub --> ns["Namespace<br/>nsid → Backend"]
    sub --> acl["Host ACL<br/>allow_any_host, allowed_hosts"]
    sub -. "Connect on the admin queue" .-> ctrl["Controller (cntlid)"]
    ctrl --> q["Queues: admin + IO"]
    ctrl --> st["CC / CSTS state<br/>enable → ready, shutdown"]
    ctrl --> live["Liveness"]
    ctrl --> aer["AER: Namespace Attribute Changed"]
```

| Controller part | As built |
|-----------------|----------|
| Queues | one admin queue plus IO queues. Set Features NUM_QUEUES grants min(requested, IO threads). An IO-queue Connect must name the subsystem and the host of the controller whose cntlid it carries, else it is refused with CONNECT_INVALID_PARAM\|DNR (`Registry::install_io_queue`) |
| CC / CSTS | the enable → ready and shutdown state machine |
| AER | AERL = 3 (4 outstanding). Event: Namespace Attribute Changed |
| Liveness | one per controller, in the registry, held by every queue of the controller. Only the control and timer paths touch it; nothing runs per command |

**Liveness** decides when a silent host is dead (`liveness.rs`). The
reported KAS is 10 s.

| Item | Meaning |
|------|---------|
| KATO | the live value; Set Features KATO updates it. Granted in whole seconds, rounded up, as nvmet does |
| Traffic mark (TBKAS) | IO traffic counts as keep-alive. Reported for every NVM controller, on TCP and RDMA |
| Gone flag | set on admin queue close, keep-alive expiry, or registry removal |
| Admin tick | expires the controller after 2 × KATO plus one tick of silence |
| IO tick | publishes its traffic, and closes the queue once the controller is gone |

The tick interval:

| Situation | Interval |
|-----------|----------|
| Controller present | KATO / 2, clamped to 250 ms .. 5 s (5 s at KATO 0); re-read before every wait |
| No controller yet (before Connect, and on an IO queue) | 250 ms |
| Admin queue whose Connect was refused | the time left to the setup deadline, clamped to 250 ms .. 5 s |

Edge cases:

- **A refused Connect, or none.** The queue has no controller, so nothing above
  ends it. The tick closes it at the setup deadline (§4,
  `Verdict::NotConnected`); until then the host may try again on it.
- **A gone controller.** A TCP IO queue follows at its next tick. An
  RDMA IO queue follows at its next 1 s backstop, which checks the gone
  flag between ticks.
- **Connect to a gone controller.** The controller stays in the registry
  until its admin queue has drained. An IO-queue Connect to it is
  refused, the same as one to an unknown cntlid.
- **After Set Features KATO.** A tick that is already asleep keeps its
  old interval. So the admin tick counts silence only from 5 s after the
  change: an IO tick still asleep on the old interval reports its
  traffic before the new limit applies.

**Host authentication** (DH-HMAC-CHAP: the NULL group and the five
FFDHE groups, with or without controller authentication). A host entry
with a `dhchap` key makes its controller wait for the host to
authenticate. It is on the admin queue only; the code is
`auth_exec.rs`, with the secrets, HMACs, R2 and the session key in
`dhchap.rs`, the RFC 7919 groups in `ffdhe.rs`, the helper threads in
`offload.rs`, and the message layouts in the sans-IO `auth.rs`.

| Step | As built |
|------|----------|
| Host table | one `subsystem::HostTable` per port process holds every `hosts[]` entry, keyed or not. `NvmeConfig` and `PortConfig` share one `Arc` of it, so the table alone owns the entries. Copy-on-write like the namespace table: a reader clones the `Arc` of the current map, `SET_HOST_DHCHAP` swaps in a changed copy, and a replaced entry's secrets are zeroed when its last reference drops |
| Connect | for a host listed by a non-discovery subsystem with `allow_any_host` off, whose table entry holds a key, on a queue that is not TLS (§4.2), the admin Connect result carries ATR (bit 17) and the admin queue's `AdminState` holds an `auth_exec::Session` with that entry. The registry marks the controller `auth_pending` |
| Gate | until the session authenticates, admin commands other than Fabrics ones, and Property Set, complete AUTH_REQUIRED\|DNR (`dispatch::execute`, `fabrics_exec`). An admin command before CC.EN gets CONNECT_CTRL_BUSY first, since the ready check comes before the gate. Property Get, AUTH_SEND and AUTH_RECEIVE are never gated |
| IO-queue Connect | refused with AUTH_REQUIRED\|DNR while the registry flag is set. IO commands themselves are unchanged |
| Exchange | AUTH_SEND takes a host message (Negotiate, Reply, Success2, Failure2), AUTH_RECEIVE returns the next controller message (Challenge, Success1; Failure1 on a refusal). The hash is the configured one if the host offers it, else the first known id it offers. The DH group is the configured one, and only if the host offers it (else DHGROUP_UNUSABLE). AUTH_RECEIVE's AL must equal the host buffer length (a keyed SGL's length is 24 bits). A Negotiate restarts the exchange at any step; `authenticated` stays set, so re-authentication does not gate a live controller |
| FFDHE | the Challenge carries the public value of a key pair drawn for this exchange. An AUTH_RECEIVE whose AL cannot hold it is refused with INTERNAL before any DH work, and the step stays. The Reply's host value must be p_size bytes with 1 < g^x < p − 1, else DHGROUP_UNUSABLE. The shared secret, left-padded to p_size, hashes to the session key Ks, and R1 is checked over Ca1 = HMAC(Ks, C1) |
| DH work | key generation and the shared secret run in `offload`: a pool of min(available_parallelism, 4) `iotgt-offload` threads, started on first use, so after the per-port fork. The handler marks the session `Busy` with a job number, drops its borrow, and awaits the result on the admin ring through a mailbox: other controllers' admin commands run meanwhile, and no borrow of the session spans the await. A session has at most one job; any AUTH command while one runs fails the session. A result the session no longer owns (it timed out or failed, or the host disconnected) is dropped. A failed session stays failed, even for a Negotiate, so it starts no more jobs. The pool never refuses a job for load, as nvmet never fails an exchange for load: jobs past the helper threads queue, first in, first out, at most one per controller, and a busy target only answers later. A command awaiting its job stops when its queue closes or its session no longer owns the job (the deadline rewound a re-authentication), woken with the parked AERs, and drops the job. So a teardown waits for no DH work, and a session that moves on leaves no job behind: a job still queued is skipped when a helper reaches it, and one already running finishes with its result dropped. A job that could not run for another reason (the pool is gone, the job panicked) completes the host's AUTH_RECEIVE for the Challenge with INTERNAL, the step staying at Challenge, and its AUTH_SEND for the Reply with INTERNAL, the session failing. INTERNAL carries no DNR, so the host reconnects and tries again; an in-band Failure1 would read as a rejected key, after which Linux 6.10 and later never reconnect. The NULL group never awaits |
| Controller authentication | a Reply with `cvalid` ≠ 0 and S2 ≠ 0 challenges the controller. Without a `ctrl_key` that is the Reply's last refusal (FAILED). Otherwise Success1 carries R2 (`rvalid` = 1): the HMAC of Ca2 (C2 in the NULL group, else HMAC(Ks, C2)) under the controller key transformed for the subsystem NQN. In the first exchange the host is authenticated at its Success2, not at the Reply, so the controller stays shut until then. In a re-authentication the controller stays usable while the Success2 is due. A host Failure2 ends the controller either way. S2 = 0 with `cvalid` set is one-way, as in nvmet |
| Secure channel concatenation | `nvme connect --concat`: the host authenticates on a plaintext admin queue, both sides derive a TLS PSK from the exchange, the host drops the queue and connects again over TLS with that PSK. A Negotiate with SC_C NEWTLSPSK (2) on a plaintext queue, or REPLACETLSPSK (3) on a TLS queue, runs the exchange for it; any other non-zero SC_C, either value on the other kind of queue, and every non-zero SC_C in a build without the `tls` feature, is refused with CONCAT_MISMATCH. So is the NULL group, after the group checks: a host that leaves NULL out of its list, as Linux does with `--concat`, gets DHGROUP_UNUSABLE first. R1 and R2 cover SC_C. The Reply must carry C2 (`cvalid`), else FAILED after R1 was checked. The Reply derives the PSK (`dhchap::concat_psk`): HMAC(Ks, C1 \|\| C2), its digest over the two NQNs, and HKDF-Expand-Label with the label `nvme-tls-psk` (the kernel's `nvme_auth_generate_psk`, `nvme_auth_generate_digest` and `nvme_auth_derive_tls_psk`; `tests/dhchap_kat.rs` has the kernel's KUnit vectors). Once the exchange has authenticated the host, at the Reply for S2 = 0 (what Linux sends), else at Success2, `auth_exec::store_psk` puts the PSK under its `NVMe1G<hh> <hostnqn> <subsysnqn> <digest>` identity into the port's table (§4.2, Generated PSKs); on a TLS queue the entry it replaces is removed first: the one that the queue's last exchange stored, or at the first exchange that of the generated PSK its connection was made with, if it was one. A failed or restarted exchange stores nothing, nor does one whose key is no longer the host's in the port's table (it still succeeds). SHA-512 has no PSK identity: the exchange succeeds and no PSK is stored, as with nvmet. The identity is logged, never the key. Whether the port serves TLS is not asked, as in nvmet: on a plain port the exchange succeeds and the host's handshake then fails (§4.2) |
| Re-authentication | each admin-queue Negotiate reloads the host's entry from the port's table (`Session::reload`), so a changed key, controller key, hash or group applies from the next exchange; a running exchange finishes with the settings it started with. An entry without a key leaves all the old settings in place (research §1.11) |
| Host data | AUTH_SEND data arrives in the capsule or by R2T on TCP, and by keyed SGL and an RDMA READ on RDMA (`rdma::sgl::host_data_in`). A host-resident AUTH_SEND longer than `ADMIN_DATA_MAX` is refused with INVALID_FIELD\|DNR before any buffer is leased: no R2T on TCP (`handle_capsule_cmd`), no RDMA READ on RDMA (`route`). One sent in a TCP capsule is over the capsule's limit (8 KiB on the admin queue), and gets SGL_INVALID_OFFSET\|DNR like any such capsule. AUTH_SEND is the only admin command whose host-resident data is fetched, on both transports: any other admin command is dispatched without an R2T (`tcp::recv::needs_r2t`) or an RDMA READ. IO queues refuse both commands with INVALID_FIELD\|DNR |
| Failure and teardown | a Failure1 delivered, a host Failure2, or an out-of-turn message ends the controller. So does a host that does not authenticate in time: the limit is KATO, or 120 s when KATO is 0. It starts at the admin Connect and an AUTH_SEND does not extend it, so a host that never sends AUTH_SEND, or restarts the exchange again and again, is closed too. After the host has authenticated, each AUTH_SEND re-arms the deadline as in nvmet, and a missed one only rewinds the exchange to Negotiate; the controller stays. A Success2 that comes after that rewind is out of turn. Delivering Failure1, or Success1 when no Success2 is due, clears the deadline; otherwise the Success2 does. The admin liveness tick reports `Verdict::AuthFailed { timed_out }`, marks the controller gone, and closes the queue; the registry flag is shut again, so no IO queue joins. Both transports act on the verdict |

Config load refuses a `ctrl_key` without `key`, but only for a host
this process would challenge: one linked by `allowed_hosts` to a served
subsystem with `allow_any_host` off. Format errors are refused for every
host entry. AUTH commands on IO queues get INVALID_FIELD|DNR: no ATR is
set there, and hosts from Linux 6.16 skip unauthenticated IO queues when
they re-authenticate. `dispatch` refuses them before the handlers' boxed
futures, so an IO thread does not allocate for one.

**Queue teardown order** (like nvmet's `percpu_ref`):

```mermaid
---
config:
  layout: dagre
---
flowchart LR
    a["fail parked AERs<br/>(ConnCtx::close)"] --> b["fail reads waiting<br/>on the buffer pool<br/>(BufPool::close)"]
    b --> c["drain executing to 0<br/>(leak if a backend<br/>never returns)"]
    c --> d["retire the controller<br/>(admin queue only)"]
```

The first two steps each fixed a real leak: parked AERs leaked on every
disconnect, and reads waiting on a full pool leaked the connection when
a host vanished mid-burst.

**Namespace table.** It is an `Arc` snapshot behind a generation
counter. Each connection checks it with one atomic load per command, and
its commands share the connection's snapshot through an `Rc`: the `Arc`'s
atomic count moves only when the table changed. A change fires the
Namespace Attribute Changed notification. Identify sets OAES.NS_ATTR, or
Linux never enables it.

**NSIDs.** A served namespace has an NSID of 1..=1024
(`subsystem::MAX_NSID`); the config file, `ADD_NAMESPACE` and
`target::build_port` (for a config built in code) refuse any other. nvmet
limits only the number of namespaces and takes a higher NSID.

Identify Controller reports NN = MNAN = 1024 on every NVM controller,
whatever namespaces exist: a Linux host sizes its ANA log buffer from
MNAN and refuses a controller with ANA whose MNAN is 0 or above NN.
Identify Namespace of an unused NSID up to 1024 is all zero, above it
INVALID_NS|DNR.

**Identify values.** They follow nvmet where interop needs it
(SQES/CQES, AERL, VWC). CAP, VS, KAS and MDTS differ; see
[`nvmet-gap-analysis.md`](nvmet-gap-analysis.md). Identify Namespace
reports the backend's `topology()` (library spec §7), like nvmet's
`nvmet_bdev_set_limits`. Every supported CNS returns 4096 bytes: an SGL of
another length is refused with DATA_SGL_LEN_INVALID|DNR.

**Supported commands:**

| Class | Commands |
|-------|----------|
| Admin | Identify CNS 0x00–0x03; Get Features (NUM_QUEUES, KATO, async event config, VWC); Set Features (NUM_QUEUES, KATO, async event config, host ID); Keep Alive; AER; Get Log Page (error, SMART, FW slot, changed NS, discovery): returns exactly the bytes NUMD asks for, zeros past the end of the log. More than `ADMIN_DATA_MAX` (8 KiB), or a discovery log offset past its end, is refused with INVALID_FIELD\|DNR; an SGL of another length with DATA_SGL_LEN_INVALID\|DNR |
| Fabrics | Connect; Property Get / Set (CAP, VS, CC, CSTS); Authentication Send / Receive (admin queue only) |
| IO | Read, Write, Flush, Write Zeroes, DSM deallocate (ONCS). VWC is always present |

## 6. Buffers per transport

The pool itself is the library's (library spec §8). How NVMe uses it:

| Command class | Lease call | When the pool is full |
|---------------|------------|-----------------------|
| IO read (both transports) | `lease_await` | waits (fails once teardown closes the pool) |
| Write payload on TCP; admin data (both) | `lease_or_owned` | heap buffer; never blocks the recv loop |
| Write payload on RDMA (in-capsule and keyed) | `try_lease` | the command parks; the lease must be in the registered pool |

| Path | As built |
|------|----------|
| Receive (TCP) | RECV into a 64 KiB scratch buffer, then copy into the slot. Write data tails of 16 KiB or more (`H2C_DIRECT_MIN`) go **straight to the slot** (`recvmsg` + `MSG_WAITALL`). Opt-in `--recv-buf-mb`: a per-connection provided-buffer ring with multishot receive |
| Send (TCP) | one gather `SENDMSG` per batch. Opt-in `--send-zc`: `SENDMSG_ZC`, only above a size limit, with a copy fallback |
| RDMA | target-posted READ / WRITE on the registered pool; in-capsule up to 4 KiB |

| Size | Value |
|------|-------|
| Largest transfer (MDTS) | 128 KiB (`MDTS_BYTES`) |
| Pool per queue | `--queue-buf-mb`, default 8 MiB. Smaller than depth × MDTS on purpose |
| Admin pool | sized so its leases never block |

## 7. Control ops and configuration

**Control socket.** The server is the library's (library spec §9).

| Property | Value |
|----------|-------|
| Default path | `$XDG_RUNTIME_DIR/iotgt.sock`, else `/tmp/iotgt.sock`. For `--transport rdma`: `iotgt-rdma.sock` |
| Override | `--control-socket` |
| Client commands | `iotgt-nvme ctl '<json>'`, `iotgt-nvme list`, `iotgt-nvme stat [-i N \| --clear]` |

| Operation | Effect |
|-----------|--------|
| `ADD_NAMESPACE`, `REMOVE_NAMESPACE` | change at run time. Connected hosts get a notification for the edited subsystem and rescan without reconnecting |
| `LIST_NAMESPACE` | namespaces per subsystem |
| `LIST_CONTROLLER` | live controllers: queues, thread ids, the live KATO, namespaces |
| `SET_HOST_DHCHAP` | changes a host's key, controller key, hash or DH group in the port's host table. Connect and every Negotiate read the table, so re-authentication uses the new settings. A changed or cleared key withdraws the host's generated TLS PSKs (§4.2). The reply and the log carry no secrets. Each port process has its own table: with several ports, send it to each port's socket |
| `GET_STATS` | the library's, plus `controllers`, `controller_info` and `subsystems`. Each queue reports its owner under `cntlid` |

The operations are the `ctl` module (`NvmeCtl`, built by
`target::ctl_ops`). The `list` and `stat` output is the `client` module.
`list` shows each IO thread's CPU group, so NIC interrupts can be
steered to match.

**Config file.** `--config` takes kernel nvmet's format (`nvmetcli
save`, `/etc/nvmet/config.json`). It is parsed by `iotgt_nvme::nvmet`
and checked before any thread starts.

| Topic | Behavior |
|-------|----------|
| Ports | each port of the binary's transport gives a listen address |
| Port TLS mode | `addr.treq` and `addr.tsas` of a TCP port give a `subsystem::TlsMode`: `Plain`, `TlsOnly` or `TlsOrPlain`, read as nvmet reads them (`Addr::tls_mode` in `nvmet`). It travels as `NvmeConfig.tls` to `PortConfig.tls`, which the TCP handshake reads through `NvmePort::tls_mode()`. An RDMA port is always `Plain`, whatever its `tsas`, which is a QP type there. A request for a secure channel that cannot be met is refused at load: `treq` = `required` on a TCP port without `tls1.3` and on any RDMA port, and any value nvmet would not write. A `TargetConfig` built in code with a TLS mode is refused by `rdma::spawn_target` |
| Discovery log | each entry carries the port's mode as nvmet formats it (`admin::build_discovery_log`): `treq` is 0x04 (SQ flow control disable, which the TCP Connect honors) on a plain TCP port, 0x05 on a TLS-only port and 0x06 on a TLS-or-plaintext port, and the two TLS modes set `tsas.tcp.sectype` to 2 (TLS 1.3). RDMA entries keep `treq` 0 and a zero `tsas` |
| TLS keyring | `--tls-keyring <NAME>` (default `.nvme`) is carried as `NvmeConfig.tls_keyring`: the keyring a TLS port reads its PSKs from (§4.2) |
| Startup checks of a TLS port | each refuses to start with a message that says what to fix. 1: a build without the `tls` feature (`config::check_tls_build`). 2: no kTLS, probed by asking for the `tls` protocol on an unconnected socket (`tls::ktls::probe`: `ENOTCONN` means it is there, `ENOENT` that it is not); the message says to load the `tls` module. 3: the PSKs cannot be read. Either the kernel has no `psk` key type, because the `nvme-keyring` module is not loaded: `add_key(2)` with an empty payload answers `ENODEV` for an unknown type and `EINVAL` for `psk`, and makes no key (`tls::keyring::psk_type_registered`; a search cannot tell, it answers `ENOKEY` for a missing type as for a missing key). Or the `--tls-keyring` keyring cannot be found or searched; the message names root, `--tls-keyring` and the `nvme-keyring` module. They run twice. `config::apply_file` runs all three for the ports of a config file before it forks a process per port (`tls::check`, which keeps nothing: the keyring is linked, searched and unlinked again), so one TLS port that cannot be served stops the whole target before any port binds. Then the process that serves a TLS port runs 2 and 3 again as it builds the port's TLS state (`tls::Acceptor::new` in `TcpTransport::build_port`, after the bind and before the first accept; check 1 again in `tcp::spawn_target`), which is also what covers a config built in code. The setup cannot be done once before the fork: a process keyring, where the link to the PSK keyring lives, is not inherited by a forked child (`copy_creds()` drops it without `CLONE_THREAD`), and the s2n state is made after the fork too. No PSK has to exist |
| Several ports | `config::apply_file()` forks one process per port (`iotgt::harness::fork_per_port`), before any thread exists: fork is only safe in a single-threaded process |
| Parent process | keeps the lowest portid and the socket path |
| Child processes | use `<socket>.port<id>`, and die with the parent (`PDEATHSIG`) |
| cntlid ranges | `nvmet::cntlid_slices` takes one overlap of the `attr.cntlid_min`..`cntlid_max` ranges of all subsystems that a TCP or RDMA port of the file exports, and cuts it into one disjoint slice per such port, in `portid` order. Ports of the other transport count too, so the TCP and the RDMA process that read the same file never give out the same cntlid. One overlap per port would not do: two ports with different overlaps could. An overlap with fewer cntlids than ports, or a value that is not a number from 1 to 65535, is refused at load; nvmet, which keeps one range per subsystem, can accept such a file. The slice travels as `NvmeConfig.cntlid_range` to the port's `Registry` |
| Subsystems | host ACLs (checked at Connect), serial and model, file namespaces (`device.path`; `device.uuid` fixes the identity) |
| What the file does not set | tuning (threads, buffers, digests, pinning) stays on command-line flags, like nvmet configfs vs module parameters |

**CPU pinning** (library spec §10) is on by default; `--no-pin` turns
it off. With the fixed routing `(n - 1) % N`, a host's per-CPU queues
meet matching target cores.

## 8. Testing strategy

| Layer | What |
|-------|------|
| Unit | per module. Codec round-trips, digest vectors, re-feed at every fragment size down to 1 byte (`tests/codec.rs`) |
| Fuzz | seeded decoder torture, and the same for the parsers of a TLS port's first bytes and PSK identity: no panic, and what parses prints back as offered and keeps the stated bounds (`tests/decoder_fuzz.rs`) |
| Layering | the codec does no IO (`tests/layering.rs`) |
| Integration | `tests/`: a Rust client on the same codec, over localhost. Malformed frames, disconnect in the middle of a write, zero-copy send, receive ring, ACLs, several ports, idle teardown |
| TLS on the wire | `tests/tls.rs`: an in-process target with an in-memory PSK store (`testing::tls::Hooks` in `NvmeConfig.tls_hooks`, which can also replace the kTLS probe) and s2n-tls's client, whose record layer is in user space. What is refused, the first bytes, the deadline and the handshake run on any machine. The tests that go past the handshake, those of the Connect on a TLS queue included, need the kernel's `tls` module and skip, saying so, where kTLS is not available; the Connect rules are also unit tests of `fabrics_exec` and `registry`, with a `TlsPeer` set on the dispatch context, which run everywhere. `tests/nvmet_config.rs` has the startup refusals. The keyring store has one test against a real keyring, not run by default (`cargo test --lib keyring -- --ignored`) |
| VM authentication | `testing/run_dhchap.sh`: kernel nvmet and iotgt with the same host keys, driven by the stock Linux host over TCP and soft-RoCE: the four (key, hash) pairs, no secret, wrong secret, the five FFDHE groups, controller authentication (right, absent, wrong and invalid controller key, as blktests nvme/044), and re-authentication through sysfs: the same key, a rotated key, and blktests nvme/045's changes of hash, group, key and controller key, made with configfs on nvmet and `SET_HOST_DHCHAP` on iotgt. It compares `nvme connect`'s status, the controller, and the host's `qid 0:` kernel log lines, per re-authentication step. `tests/auth.rs` pins the wire behavior, `tests/auth_pool_blocked.rs` what a host sees while the offload pool is busy (a binary of its own: it blocks the process's pool), and `tests/dhchap_kat.rs` known answers captured from nvmet, with the kernel's KUnit vectors of the concatenation PSK |
| VM TLS | `testing/run_tls.sh`: kernel nvmet and iotgt with the same PSKs, in one guest, driven by the stock Linux host (nvme-cli, `nvme-tcp`, a `tlshd` started in the guest). iotgt is the release binary with a config file and `--tls-keyring`, in a network namespace and a session keyring of its own. TLS-only port: a SHA-256 and a SHA-384 PSK, plain `--tls` with the key found in `.nvme`, an unknown identity, a wrong key, a plaintext host, a host with a DH-HMAC-CHAP key over TLS, and `--concat` (refused by both). TLS-or-plaintext port: `nvme connect --concat` with SHA-256/ffdhe2048 and SHA-384/ffdhe3072, each followed by `nvme reset` and a write to `tls_configured_key` (a new key each time) and a second `fio --verify`, and `--concat` for a host in the NULL group (refused); on a plain port `--concat` authenticates and then fails at the handshake. Also on the TLS-or-plaintext port: a TLS and a plaintext host, and the keyed host in plaintext with and without its secret. `nvme discover` in the three port modes. It compares `nvme connect`'s status, options and message, the controller and its TLS sysfs attributes, the namespace, `fio --verify` and the host's kernel log lines, and fails on a difference. Two cases differ on purpose and each side is asserted: a host with another host's PSK (nvmet serves it, iotgt refuses the Connect), and a 4-byte first segment on a TLS-or-plaintext port (nvmet waits and serves plaintext, iotgt closes at the deadline). Also: iotgt as an ordinary user with a keyring of its own; a second connect to nvmet after a disconnect that left the namespace open, which must look like the first; the root target finding `.nvme` in `/proc/keys`; the startup refusal for a missing keyring; and the test binary of `tests/tls.rs` run in the guest, where no kTLS test may skip. The last step searches every recorded file and the kernel log for the key material |
| VM interop (primary) | `testing/run_interop.sh`: a virtme-ng guest runs `nvme discover` / `connect` / `id-*`, fio with `--verify=crc32c`, and disconnect, for each digest mode and queue count. The target runs in the same guest, as root (`IOTGT_TARGET=host`: on the host, at `10.0.2.2:14420`). See [`testing/README.md`](../testing/README.md) |
| Performance | real-wire comparison with nvmet: `testing/run_fio_perf.sh` (see [`benchmark-plan.md`](benchmark-plan.md)) |

The library's own tests are in library spec §11.

## 9. Milestones

| # | Deliverable | Status |
|---|-------------|--------|
| M0 | workspace + this document | done |
| M1 | `iotgt::uring` reactor | done (echo: 0.065 syscalls per operation) |
| M2 | NVMe codec | done (1-byte fragmentation torture) |
| M3 | core model + handshake | done (end-to-end pipeline test) |
| M4 | fabrics + admin | done (discover and connect from a VM, digest matrix) |
| M5 | IO path (R2T, digests) | done (VM fio `--verify`, both digest modes) |
| M6 | file and block backend | done (`O_DIRECT` on ext4; block-device discard and topology tests on loop and scsi_debug) |
| M7 | control plane + config | done (a hot-added namespace reaches a connected host) |
| M8 | hardening + fuzz | done (abuse suite, kill-recovery, memory-gated soak) |
| M9 | performance pass | partly done (batched send 4.2×; gather send +22% 128K read bandwidth; direct-to-slot receive −44% cycles per IO on 128K write) |
| M10 | docs + nvmet benchmark | done (tables in [`README.md`](../README.md#performance)) |
| M11 | transport abstraction: `slotq`, `QueueCore<C>`, the contract (library spec §5) | done |
| M12 | shared send path: `StreamSender` | done |
| M13 | shared receive path: `StreamReader` | done |
| M14 | multi-transport harness: `iotgt::harness`, `Transport` | done |
| M15 | NVMe/RDMA transport | done (`sideway` verbs, `rdma-mummy-sys` CM; rxe in a VM and mlx5 interop) |
| M16 | NVMe/RDMA performance | done (fixed-buffer pool, park-probe, in-capsule writes; at or above nvmet-rdma on every single-job phase: 64k +38–44%, 4k within ±3%) |
| M17 | adaptive `--poll` (RDMA) | done (busy-poll while busy, +200 µs grace; QD1 latency: randread 52.6 → 43.1 µs, randwrite 39.5 → 29.4 µs; QD128 unchanged; admin exempt) |

Landed after M17: DH-HMAC-CHAP (the NULL and FFDHE groups, controller
authentication, re-authentication with `SET_HOST_DHCHAP`), TLS 1.3 with
a pre-shared key on NVMe/TCP (issue #6, §4.2: both port modes, the
keyring PSK store, kTLS; `testing/run_tls.sh` passes against kernel
nvmet; its throughput on real hardware is not measured yet), secure
channel concatenation (issue #7, §5: `nvme connect --concat`),
nvmetcli config, one process per port, host ACLs, TBKAS (TCP, later
RDMA), volatile write cache, block-device discard / write-zeroes / LBA
size / topology, receive ring, fixed-buffer disk IO, zero-copy send.

## 10. Risks

| Risk | Mitigation |
|------|-----------|
| Enable sequencing vs real hosts | nvme-cli in the VM test matrix |
| R2T data corruption | fragmentation torture; fio `--verify`; kill tests in the middle of a write |

The library's risks are in library spec §13.
