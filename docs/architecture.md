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
    tr --> exec["command execution<br/>dispatch, admin, io, fabrics_exec,<br/>auth_exec, dhchap, controller, liveness"]
    tr --> hs["NVMe side of the harness<br/>config, nvmet, target, ctl, client"]
    exec --> model["target model<br/>subsystem, registry, event"]
    hs --> model
    exec --> codec["codec (no IO)<br/>spec, pdu, identify, fabrics, status, digest, auth"]
    tr --> codec
    tr --> lib["iotgt library"]
    exec --> lib
    hs --> lib
```

| Area | Modules | Job |
|------|---------|-----|
| Codec | `spec`, `pdu`, `identify`, `fabrics`, `status`, `digest`, `auth` | bytes ↔ structs. Shared by the target, the test client and the fuzz test |
| Command execution | `dispatch`, `admin`, `io`, `fabrics_exec`, `auth_exec`, `dhchap`, `controller`, `liveness` | run one command. Mirrors kernel nvmet's `core.c` |
| Target model | `subsystem`, `registry`, `event` | subsystems, namespaces, live controllers, `CtrlEvent` |
| NVMe side of the harness | `config`, `nvmet`, `target`, `ctl`, `client` | `NvmeConfig`, the nvmetcli config loader, the port model `NvmePort`, control operations, `list` / `stat` output |
| Transports | `tcp`, `rdma` | the wire. `rdma` has `cmproto`, `admit`, `sgl`, `flow`, `target`, `transport` |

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
  own `rdma` feature (on by default) turns `iotgt/rdma` on. A
  `--no-default-features` build is TCP-only and needs neither rdma-core
  nor libclang.

### 3.1 Assembly: the binary on the harness

```text
main()
  parse flags and optional --config
    → iotgt_nvme::TargetConfig  (= iotgt::harness::TargetConfig<NvmeConfig>)
  --transport tcp   → tcp::spawn_target()   send-zc kernel probe,
                                            then harness spawn::<TcpTransport>()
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
| Send | gather send; opt-in `--send-zc` | batched work-request doorbells |
| Receive | opt-in receive ring `--recv-buf-mb` | CM thread; adaptive `--poll` |

Both fill in the library's transport contract (library spec §5) and
share the NVMe state through the `config` and `target` modules. The
NVMe-specific part of each step:

| Step | NVMe/TCP | NVMe/RDMA |
|------|----------|-----------|
| 1. Setup: where the qid comes from | the first Connect capsule | the connect request's private data |
| 3. Receive: no free tag | parks in `await_tag` | `claim_tag`, then parks the command in `parked` |
| 3. Receive: protocol violation | C2HTermReq, then close | close |
| 4. Slot task: poisoned slot array | close with an `error!` log, checked once per loop iteration; no C2HTermReq | close with an `error!` log at the next event: `CommandFlow` refuses every call once poisoned, and checks once per CQ poll |

More on these steps:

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
| Memory | the pool is registered as an io_uring fixed buffer by `Queue::install` and as a memory region by `RdmaQueue::new`. An early exit before the queue starts releases both. After that only a clean `Queue::shutdown` does; a teardown timeout leaks them on purpose |
| Wakeup | a persistent multishot poll on the completion channel's fd, plus the reactor park-probe |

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
| Queues | one admin queue plus IO queues. Set Features NUM_QUEUES grants min(requested, IO threads) |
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
| Admin queue whose Connect failed | 5 s (nothing to check) |

Edge cases:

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

**Host authentication** (DH-HMAC-CHAP, hash-only: the NULL DH group).
A host entry with a `dhchap` key makes its controller wait for the host
to authenticate. It is on the admin queue only; the code is
`auth_exec.rs`, with the secrets and HMACs in `dhchap.rs` and the
message layouts in the sans-IO `auth.rs`.

| Step | As built |
|------|----------|
| Connect | for a keyed host on a non-discovery subsystem, the admin Connect result carries ATR (bit 17) and the admin queue's `AdminState` holds an `auth_exec::Session`. The registry marks the controller `auth_pending` |
| Gate | until the session authenticates, admin commands other than Fabrics ones, and Property Set, complete AUTH_REQUIRED\|DNR (`dispatch::execute`, `fabrics_exec`). An admin command before CC.EN gets CONNECT_CTRL_BUSY first, since the ready check comes before the gate. Property Get, AUTH_SEND and AUTH_RECEIVE are never gated |
| IO-queue Connect | refused with AUTH_REQUIRED\|DNR while the registry flag is set. IO commands themselves are unchanged |
| Exchange | AUTH_SEND takes a host message, AUTH_RECEIVE returns the next controller message (Negotiate, Challenge, Reply, Success1; Failure1 on a refusal). The hash is the configured one if the host offers it, else the first known id it offers. The DH group must be NULL and offered. AUTH_RECEIVE's AL must equal the host buffer length (a keyed SGL's length is 24 bits). A Negotiate restarts the exchange at any step; `authenticated` stays set, so re-authentication does not gate a live controller |
| Host data | AUTH_SEND data arrives in the capsule or by R2T on TCP, and by keyed SGL and an RDMA READ on RDMA (`rdma::sgl::host_data_in`). A host-resident AUTH_SEND longer than `ADMIN_DATA_MAX` is refused with INVALID_FIELD\|DNR before any buffer is leased: no R2T on TCP (`handle_capsule_cmd`), no RDMA READ on RDMA (`route`). IO queues refuse both commands with INVALID_FIELD\|DNR |
| Failure and teardown | a Failure1 delivered, a host Failure2, or an out-of-turn message ends the controller. So does a host that does not authenticate in time: the limit is KATO, or 120 s when KATO is 0. It starts at the admin Connect and an AUTH_SEND does not extend it, so a host that never sends AUTH_SEND, or restarts the exchange again and again, is closed too. After the host has authenticated, each AUTH_SEND re-arms the deadline as in nvmet, and a missed one only rewinds the exchange to Negotiate; the controller stays. Delivering Success1 or Failure1 clears it. The admin liveness tick reports `Verdict::AuthFailed { timed_out }`, marks the controller gone, and closes the queue; the registry flag is shut again, so no IO queue joins. Both transports act on the verdict |

Not built yet: `ctrl_key` (bidirectional authentication) and the FFDHE
groups. They are refused at config load, but only for a host this
process would challenge: one linked by `allowed_hosts` to a served
subsystem with `allow_any_host` off. A `ctrl_key` without `key` is
refused the same way. Format errors are refused for every host entry.
Re-authentication reloads the host's current settings from the port's
table at each Negotiate (`SET_HOST_DHCHAP` changes them). AUTH commands
on IO queues get INVALID_FIELD|DNR.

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
counter. Each connection checks it with one atomic load per command. A
change fires the Namespace Attribute Changed notification. Identify sets
OAES.NS_ATTR, or Linux never enables it.

**Identify values.** They follow nvmet where interop needs it
(SQES/CQES, AERL, VWC). CAP, VS, KAS and MDTS differ; see
[`nvmet-gap-analysis.md`](nvmet-gap-analysis.md). Identify Namespace
reports the backend's `topology()` (library spec §7), like nvmet's
`nvmet_bdev_set_limits`.

**Supported commands:**

| Class | Commands |
|-------|----------|
| Admin | Identify CNS 0x00–0x03; Get Features (NUM_QUEUES, KATO, async event config, VWC); Set Features (NUM_QUEUES, KATO, async event config, host ID); Keep Alive; AER; Get Log Page (error, SMART, FW slot, changed NS, discovery) |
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
| `SET_HOST_DHCHAP` | changes a host's key, controller key, hash or DH group in the port's host table. Connect and every Negotiate read the table, so re-authentication uses the new settings; the reply and the log carry no secrets |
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
| Several ports | `config::apply_file()` forks one process per port (`iotgt::harness::fork_per_port`), before any thread exists: fork is only safe in a single-threaded process |
| Parent process | keeps the lowest portid and the socket path |
| Child processes | use `<socket>.port<id>`, separate cntlid ranges, and die with the parent (`PDEATHSIG`) |
| Subsystems | host ACLs (checked at Connect), serial and model, file namespaces (`device.path`; `device.uuid` fixes the identity) |
| What the file does not set | tuning (threads, buffers, digests, pinning) stays on command-line flags, like nvmet configfs vs module parameters |

**CPU pinning** (library spec §10) is on by default; `--no-pin` turns
it off. With the fixed routing `(n - 1) % N`, a host's per-CPU queues
meet matching target cores.

## 8. Testing strategy

| Layer | What |
|-------|------|
| Unit | per module. Codec round-trips, digest vectors, re-feed at every fragment size down to 1 byte (`tests/codec.rs`) |
| Fuzz | seeded decoder torture (`tests/decoder_fuzz.rs`) |
| Layering | the codec does no IO (`tests/layering.rs`) |
| Integration | `tests/`: a Rust client on the same codec, over localhost. Malformed frames, disconnect in the middle of a write, zero-copy send, receive ring, ACLs, several ports, idle teardown |
| VM authentication | `testing/run_dhchap.sh`: kernel nvmet and iotgt with the same host keys, driven by the stock Linux host over TCP and soft-RoCE: the four (key, hash) pairs, no secret, wrong secret. It compares `nvme connect`'s status, the controller, and the `qid 0:` kernel log lines. `tests/auth.rs` pins the wire behavior and `tests/dhchap_kat.rs` known answers captured from nvmet |
| VM interop (primary) | `testing/run_interop.sh`: a virtme-ng guest runs `nvme discover` / `connect` / `id-*`, fio with `--verify=crc32c`, and disconnect, against `10.0.2.2:14420` (not 4420, which is often taken), for each digest mode and queue count. See [`testing/README.md`](../testing/README.md) |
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

Landed after M17: hash-only DH-HMAC-CHAP host authentication,
nvmetcli config, one process per port, host ACLs, TBKAS (TCP, later
RDMA), volatile write cache, block-device discard / write-zeroes / LBA
size / topology, receive ring, fixed-buffer disk IO, zero-copy send.

## 10. Risks

| Risk | Mitigation |
|------|-----------|
| Enable sequencing vs real hosts | nvme-cli in the VM test matrix |
| R2T data corruption | fragmentation torture; fio `--verify`; kill tests in the middle of a write |

The library's risks are in library spec §13.
