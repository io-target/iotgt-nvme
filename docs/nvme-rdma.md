# NVMe/RDMA transport (`iotgt-nvme::rdma`)

<!-- Every Mermaid diagram below except the sequence diagrams starts with
     `config: layout: dagre` front matter. GitHub's renderer defaults to
     the ELK layout, a 1.5 MB script that each diagram loads in its own
     iframe; with several diagrams on one page, Firefox can miss GitHub's
     10-second render deadline and show "Unable to render rich display".
     Keep the front matter on new diagrams. -->

This guide explains the NVMe/RDMA transport: how a host connects over
RDMA, how data moves, and how a queue is torn down. It covers only the
RDMA layer.

It runs on the shared `iotgt::harness` queue-thread pool. It works with
the kernel host on soft-RoCE (rxe, used in the VM tests)
and on mlx5 hardware. Wire behavior mirrors kernel nvmet-rdma
(`drivers/nvme/target/rdma.c`). An error becomes an NVMe status
response or a CM reject, except the cases in
[Known divergences](#known-divergences), which end as a torn-down
queue.

| Read first | For |
|------------|-----|
| [library spec](https://github.com/io-target/iotgt/blob/main/docs/architecture.md) §2, §4, §5, §7 | threads, reactor, slots, the transport contract, backends |
| [`architecture.md`](architecture.md) §4.1, §5 | how RDMA plugs in; the NVMe model (same as TCP) |
| [`rdma-flow-control-nvmet-vs-spdk.md`](rdma-flow-control-nvmet-vs-spdk.md) | flow control compared with nvmet and SPDK |
| [`usage.md`](usage.md) | command-line flags |

## Index

- [Start here](#start-here)
  - [Words used in this guide](#words-used-in-this-guide)
  - [The two layers](#the-two-layers)
- [Wire protocol](#wire-protocol)
- [Bindings: sideway (verbs) + rdma-mummy-sys (CM)](#bindings-sideway-verbs--rdma-mummy-sys-cm)
- [Threading: CM thread → control thread → queue thread](#threading-cm-thread--control-thread--queue-thread)
- [QP and CQ sizing](#qp-and-cq-sizing)
- [Queue pipeline (`target.rs`, `flow.rs`)](#queue-pipeline-targetrs-flowrs)
  - [Shell and core](#shell-and-core)
  - [Memory regions](#memory-regions)
  - [Bootstrap](#bootstrap)
  - [wr_id](#wr_id)
  - [Ownership and the reap loop](#ownership-and-the-reap-loop)
- [Backpressure: park, never drop](#backpressure-park-never-drop)
- [Teardown and host loss](#teardown-and-host-loss)
  - [What ends a queue](#what-ends-a-queue)
  - [Liveness](#liveness)
  - [Teardown steps](#teardown-steps)
  - [Early exits, drops and panics](#early-exits-drops-and-panics)
- [Poll mode (`--poll`)](#poll-mode---poll)
- [CLI](#cli)
- [Known divergences](#known-divergences)
- [Testing](#testing)

## Start here

### Words used in this guide

| Word | Meaning |
|------|---------|
| Verbs | the RDMA programming interface (libibverbs) |
| QP | queue pair: one RDMA connection endpoint |
| CQ | completion queue: where the NIC reports finished work |
| WR | work request: one operation posted to a QP |
| SEND / RECV | a message from one side, received into a buffer the other side posted earlier |
| RDMA READ / WRITE | one-sided: the target reads from, or writes to, host memory directly |
| MR | memory region: memory registered with the NIC |
| SGL, keyed SGL | where the data is. A keyed SGL names host memory (address, length, `rkey`) that the target may READ or WRITE |
| CM | the RDMA connection manager (librdmacm); `cm_id` is one connection in it |
| Private data | bytes carried inside a CM connect request or reply |
| Doorbell | the call that tells the NIC about newly posted WRs (`ibv_post_send`, `ibv_post_recv`) |
| Capsule | one command (64-byte SQE) plus optional in-capsule data |

### The two layers

| Layer | Where | Parts |
|-------|-------|-------|
| Protocol-neutral verbs and CM | `iotgt::rdma` ([`iotgt/src/rdma/`](https://github.com/io-target/iotgt/tree/main/src/rdma), feature `rdma` of `iotgt`) | `cm` (CM channel, identifiers, events), `listener` (`RdmaListener<A: CmAdmit>`), `cq` (CQ reaping driven by the reactor), `wr` (`wr_id` encoding, WR posting), `stats` (WR counters and batch histograms), `verbs` (loopback helpers for tests, feature `test-helpers`) |
| NVMe | `iotgt-nvme::rdma` | `cmproto` (the `nvme_rdma_cm_*` private data), `admit` (`NvmeAdmit`, the admission rule), `sgl`, `flow`, `target` (the queue), `transport` (the harness plug-in) |

## Wire protocol

The host SENDs a command capsule. The target moves the data one-sided
and SENDs the response. There is no R2T, no data PDU and no digest.

```mermaid
sequenceDiagram
    participant H as Host
    participant T as Target
    Note over H,T: write (host → target), keyed SGL
    H->>T: SEND capsule
    Note over T: claim a tag, lease a pool buffer
    T->>H: RDMA READ (host buffer → slot)
    Note over T: READ done: submit, dispatch
    T->>H: SEND response
    Note over H,T: read (target → host)
    H->>T: SEND capsule
    Note over T: claim a tag, dispatch, backend fills the slot
    T->>H: RDMA WRITE (slot → host)
    T->>H: SEND response (ordered after the WRITE by the QP)
```

**The keyed SGL** sits in the SQE's `dptr` (byte 24), parsed by
`parse_keyed_sgl`:

| Field | Offset | Size |
|-------|--------|------|
| `addr` | 0 | le64 |
| `len` | 8 | 24 bits, little-endian |
| `rkey` | 11 | le32 |
| type | 15 | 1 byte |

**Host-to-target data** (IO-queue Write and DSM) arrives one of two
ways:

| Way | When | How |
|-----|------|-----|
| In-capsule | the SGL is an in-capsule offset descriptor (at most 4 KiB) | the target copies the payload into a pool lease and submits. No RDMA READ round trip |
| Keyed SGL | the SGL is keyed (any length up to MDTS) | the target posts RDMA READs into the slot's pool segments without submitting. The READ completion submits the slot (`CommandFlow::on_read_done`) |

- **Why hosts use in-capsule data.** IOCCSZ advertises
  `RDMA_INLINE_DATA_SIZE` (4 KiB), and SGLS sets the address-as-offset
  bit.
- **In-capsule RECV re-post.** The capsule's RECV is re-posted after the
  copy. That is safe: with no response yet, the host cannot reuse the
  slot.

**Bad SGLs** fail without dispatch, through a queued error response:

| Problem | Status |
|---------|--------|
| wrong in-capsule descriptor type | `SGL_INVALID_TYPE \| DNR` |
| zero length (in-capsule or keyed), or an in-capsule payload that ends past the 4 KiB in-capsule area | `DATA_SGL_LEN_INVALID \| DNR` |

## Bindings: sideway (verbs) + rdma-mummy-sys (CM)

The bindings and their raw seams belong to the library. Why `sideway`
(pinned `=0.4.3`) for verbs and `rdma-mummy-sys` for librdmacm and the
CQ-event calls, and not `ibverbs-sys` or `rdma-sys`, is in the
[library spec](https://github.com/io-target/iotgt/blob/main/docs/architecture.md)
§6.

What NVMe needs from them:

- **Private data.** sideway's CM API cannot read the connect request's
  private data (`nvme_rdma_cm_req`, which carries the qid), reply with
  private data, or reject. So `iotgt::rdma::cm` does it through
  librdmacm.
- **Remote invalidation.** `SEND_WITH_INV`
  (`iotgt::rdma::wr::wr_send_with_inv`) is posted when the host SGL asks
  for it.

## Threading: CM thread → control thread → queue thread

The CM event channel is awaited with io_uring `POLL_ADD`. The harness
control loop is plain Tokio and has no reactor. So `bind` starts a **CM
thread** (`iotgt-rdma-cm`) with its own reactor.

```mermaid
---
config:
  layout: dagre
---
flowchart LR
    cm["CM thread<br/>iotgt-rdma-cm<br/>own io_uring"] -- "RdmaRaw&lt;CmReq&gt;<br/>bounded channel (256)" --> ctl["control thread<br/>plain Tokio, same as TCP"]
    ctl -- "route by qid" --> q["queue thread<br/>run_conn"]
```

**CM thread.**

| Event | Action |
|-------|--------|
| bind | retry `rdma_bind_addr` up to 120 × 250 ms (the rxe GID may come late) |
| `CONNECT_REQUEST` | `NvmeAdmit::admit` parses the `CmReq`. Bad `recfmt` or length → reject with its `CmRej`. Good → adopt the child `cm_id`, keep a `ConnSlot`, pass `RdmaRaw<CmReq> {cm_id, req, stop}` on |
| `ESTABLISHED` | ack |
| `DISCONNECTED` | DREP, fire `stop`, drop the `ConnSlot` |

One CM channel serves all `cm_id`s (`RdmaListener<NvmeAdmit>::accept`).

**Control thread.** The handshake only wraps the request as an
`RdmaConn`. It does no wire IO: the Connect command comes later, over
the QP. Routing is the same as TCP: qid 0 → admin thread, qid n → IO
thread `(n - 1) % N`.

**Queue thread (`run_conn`).** The thread is pinned. In order:

| Step | Action |
|------|--------|
| 1 | clamp the depth (admin ≤ 32, IO ≤ `--io-queue-size`) |
| 2 | build the PD, completion channel, CQ and QP on the `cm_id`'s device |
| 3 | move the QP INIT → RTR → RTS (CM attributes) |
| 4 | `Queue::install` (`iotgt::queue`), then MRs over its pool |
| 5 | post all RECVs and arm the CQ. This is done **before** `rdma_accept`, so the first capsule is safe |
| 6 | `rdma_accept` (`CmRep` `crqsize` = depth − 1) |
| 7 | bootstrap: receive the Connect (admin: RDMA READ its data) |
| 8 | `Queue::start`, submit the Connect, then run the reap loop |

The `cm_id` crosses threads inside the `Send` types `RdmaRaw` and
`RdmaConn`. librdmacm `cm_id` calls are thread-safe.

## QP and CQ sizing

| Item | Value | Why |
|------|-------|-----|
| `max_send_sge`, `max_recv_sge` | 1 | every WR has one SGE. A bigger cap enlarges each mlx5 send WQE; `max_send_wr` × WQE then overruns `max_qp_wr` (8192) and `ibv_create_qp` fails with `EINVAL`. rxe does not check this |
| `max_send_wr` | 2 × pool pages + depth + 16, clamped to 2 × depth + 8 ..= 16384 | one data WR per contiguous pool run, plus one SEND per slot |
| `max_recv_wr` | depth + 8 | |
| CQ entries | send WRs + depth + 24 | a flush reports every WR |
| Completion vector | qid; 0 if rejected (rxe) | spreads interrupts; admin keep-alive is not starved by IO |
| `initiator_depth` (accept) | the QP's `max_rd_atomic` | must match, or the host NAKs extra READs and a reconnect storm follows |
| `responder_resources` | 0 | the host never READs the target |
| RC ACK timeout | IO: 20 (about 4.3 s); admin: the CM default | long write bursts no longer exhaust retries; admin keep-alive recovers fast |

`post_sge_runs` posts one RDMA READ or WRITE per contiguous pool run (an
unfragmented lease is one WR). This also avoids an rdma-core rxe
multi-SGE bug.

## Queue pipeline (`target.rs`, `flow.rs`)

`run_conn` owns two things:

| Object | What it is |
|--------|-----------|
| `Queue<Sqe, RdmaResp>` | from `iotgt::queue`: the `QueueCore<Sqe>` slot engine, the response send list, the slot tasks |
| `RdmaQueue` | the verbs side: QP, CQ, four MRs |

### Shell and core

`RdmaQueue` is a thin verbs shell around `CommandFlow` (`flow.rs`).

- **`CommandFlow` is a functional core.** It owns the per-command state
  and touches no verbs object. So it is unit-tested against a real slot
  engine, send list and capsule buffer.
- **The shell** polls the CQ, hands each completion to the flow, and
  posts what the flow returns as plain data.

```mermaid
---
config:
  layout: dagre
---
flowchart LR
    cq["CQ"] -- "completions" --> shell["RdmaQueue<br/>(verbs shell)"]
    shell -- "events" --> flow["CommandFlow<br/>(no verbs)"]
    flow -- "what to post" --> shell
    shell -- "RECV, READ, WRITE, SEND" --> qp["QP"]
```

| Event | Flow method | Shell posts |
|-------|-------------|-------------|
| RECV completion | `on_recv(capsules, idx)` → `Capsule` | `Repost`: the RECV, at once (one doorbell per capsule). `Hold`: nothing yet |
| READ completion | `on_read_done(tag)` (submits the write) | — |
| End of each CQ poll | `flush(capsules)` → `Flush` | the held capsules it released (one RECV doorbell each), then every staged READ on one doorbell |
| Responses drained (one wake) | `plan_response(resp)` → `ResponseWrs` | WRITE (if read data) + SEND for the whole batch, on one doorbell |
| SEND / WRITE completion | `on_response_done(tag)` (releases after the last) | — |

`on_recv` does one of four things with a command:

- claims a tag and submits it;
- stages its host data (a pool lease plus a READ in the poll's batch; an
  in-capsule payload is copied out);
- parks it;
- fails it with an error response.

It reads the RECV buffer only during the call. A held capsule is read
again by `flush`.

**RECVs are re-posted one at a time**, straight after `on_recv`.
Batching them to the end of the poll measured −3.4% on mlx5 (4k
randwrite, QD 128) and was reverted. The shell's repost site has the
details.

### Memory regions

| MR | Covers | Used by |
|----|--------|---------|
| pool | the data pool (also an io_uring fixed buffer) | READ target, WRITE source |
| recv buffers | per slot: 64-byte SQE + 4 KiB | RECV |
| response buffers | per slot: 16-byte CQE | SEND |
| cdata buffer | the admin Connect data | READ |

Who owns the pool memory:

- The pool belongs to the `Queue`, which also registers it as an
  io_uring fixed buffer.
- Its MR belongs to `RdmaQueue`'s `Verbs` part (QP, CQ, MRs and their
  buffers).
- `RdmaQueue` holds its own reference to the pool in a field declared
  after `verbs`. So the memory outlives the registration, however the
  two are released.

### Bootstrap

The first RECV is the Connect.

| Queue | Connect data (1024 bytes) |
|-------|---------------------------|
| IO | in-capsule |
| Admin | by keyed SGL, so the target RDMA-READs it into the cdata buffer first |

A host that disconnects before its Connect ends the bootstrap through
`stop`, and its connection slot is freed, within about a second: the CM
thread fires `stop` without a CQE, so a 1 s timer wakes a sleeping queue
thread.

A host whose Connect has not arrived 120 s after the control thread took
its CM request (`TargetConfig::handshake_timeout`, carried in
`RdmaConn::connect_by`), and one more second in case the queue thread was
late itself, is closed: its slot is freed, `run_conn` returns
`no Connect from the host before the setup deadline`, and the target
disconnects the cm_id. The host would not notice otherwise, and the
listener drops its own handle only on the disconnect event. This is the
queue thread's own deadline, as the harness's covers
`RdmaTransport::handshake` only, which ends before the CM accept. A host
that never completes the CM exchange loses its slot too, but the listener
keeps its handle ([library issue #7](https://github.com/io-target/iotgt/issues/7)).

A host whose Connect was refused gets the answer and may stay until the
same deadline. Then the liveness tick ends the reap loop, and `run_conn`
disconnects the cm_id, for the same reason. Any other teardown sends no
CM disconnect.

An error before the CM accept, such as buffers that cannot be registered,
rejects the request with status `NO_RSC`, as nvmet does. The listener
keeps its handle in this case too (library issue #7).

Bootstrap is verbs only. The Connect then runs through the slot pipeline
as the queue's first command (`claim_tag` + `submit` after
`Queue::start`, as on TCP). The reap loop posts its response like any
other. `on_ctx` runs before it executes.

### wr_id

`wr_id = kind << 40 | low32`. There are no lookup maps.

| Kind | Value | `low32` |
|------|-------|---------|
| RECV | 1 | recv buffer index |
| SEND | 2 | tag |
| WRITE | 3 | tag |
| READ | 4 | tag |

READ is a request WR and is not counted in `inflight[]`.

### Ownership and the reap loop

- **The reap loop alone owns** the QP, the `CommandFlow` (`inflight[]`,
  the parking lots, the READ batch) and the receive and response
  buffers.
- **One preallocated task per tag** runs `await_command →
  dispatch::execute → begin_respond → push`. Slot tasks post nothing.
- **Why a task per tag is required.** A parked Async Event Request must
  idle only its own task.
- The tasks are `iotgt::queue`'s (`Queue::start`). A clean
  `Queue::shutdown` aborts them.

The reap loop waits on five things at once:

| Wake source | Action |
|-------------|--------|
| completion channel ready (multishot `POLL_ADD`) | poll the CQ, handle the completions |
| park-probe staged completions | the same |
| response send list | yield once, take all, post on one doorbell |
| `stop.notified()` (CM `DISCONNECTED`) | teardown |
| backstop, every 1 s | re-arm and re-drain the CQ; liveness tick when due |

Any failed completion (flush or error) also leads to teardown.

| Topic | Detail |
|-------|--------|
| Park probe | at the reactor's sleep point the probe drains the CQ, so under load no completion-channel event is needed. Before sleep it arms the CQ and drains again. The backstop covers lost events (userspace verbs has no `IB_CQ_REPORT_MISSED_EVENTS`) |
| Doorbells | one RECV re-post per capsule. Per CQ poll: all RDMA READs on one `ibv_post_send`. Per wake: all responses (WRITE + SEND) on another. `GET_STATS` shows WR counts and batch histograms under `"wr"` (`recv_db` must stay all singletons) |
| Tag release | only when **both** signaled response WRs complete (WRITE + SEND; SEND alone when there is no data). Then the NIC no longer reads slot memory (transport contract, step 5) |
| The response SEND | sets `IBV_SEND_SOLICITED` (the host CQ wakes only on solicited events). It becomes `SEND_WITH_INV` when the host asked for invalidation |

## Backpressure: park, never drop

Like nvmet's `rsp_wr_wait_list` and SPDK's pending queues. Both lots
live in `CommandFlow`. They are preallocated to the queue depth and
never grow.

| Lot | When | Behavior |
|-----|------|----------|
| `parked` | no free tag | the response SEND frees the host's SQ slot before our SEND completion frees the tag, so a correct host can send one more command. Park it; drain oldest first. More parked than the depth → the host broke the depth → fatal |
| `pool_wait` | a write lease does not fit | the lease must be in the registered pool (heap memory is not registered), and the pool is smaller than depth × MDTS on purpose. Keep the tag; retry front first as leases free |

After each CQ poll, `flush` works in this order:

1. Retry `pool_wait`, front only. A waiter that still does not fit
   blocks those behind it.
2. Un-park commands from `parked`.
3. Hand back the READs to post.

So freed pages go first to commands that already hold tags, and
un-parked writes share the READ doorbell.

- **A new command does not queue behind a non-empty lot.** It tries for
  a tag and a lease when it arrives.
- **An in-capsule write keeps its RECV buffer** while it waits in either
  lot (`Capsule::Hold`). `flush` releases it once the payload is copied
  out.

## Teardown and host loss

The QP is built by hand and passed to `rdma_accept` by number. So it is
not tied to the `cm_id`: `rdma_disconnect` does not flush it.

### What ends a queue

| Trigger | Path |
|---------|------|
| Graceful (DREQ) | the CM thread sends DREP, drops the `ConnSlot`, fires `stop` |
| Failed completion | the reap loop ends. Non-flush errors log the WR class and the stashed SGL |
| Slot-lifecycle violation | the flow poisons the queue (a refused transition, or a response or READ completion with nothing in flight). Every later flow call refuses with `Poisoned`, so the CQ batch stops at the next event. The loop ends `Ok` and logs the violation once |
| Host or completion error | a tag or buffer index out of range, or more commands than the depth (`command overflow`): the loop ends with the error |
| Host vanished | liveness tick. Admin silent > 2 × KATO + one tick → down, controller marked gone. IO queue whose controller is gone → down |

`stop` is a bare `Notify`, not the mailbox. So a fully idle queue may
see it only at the next backstop (≤ 1 s).

### Liveness

The backstop runs the transport-neutral liveness tick
(`src/liveness.rs`, shared with TCP). The general rules are in
[`architecture.md`](architecture.md) §5. What is specific to RDMA:

| Topic | RDMA behavior |
|-------|---------------|
| When the tick runs | once `ctx.liveness_interval()` has passed since the last one, so at most once per backstop |
| Why whole-second KATO matters | it keeps the admin queue's expiry limit (2 × KATO + one tick, at least 2.5 s) clear of the 1 s backstop cadence |
| Between ticks | an IO queue checks `ctx.controller_gone()` (one relaxed load) on every backstop, so it follows a gone controller within a backstop (≤ 1 s) |
| Activity | the tick passes `core.slots.take_activity()`. Every submit marks it (`CommandFlow` and the Connect replay) |
| A verdict other than `Alive` | ends the reap loop like any other stop, through `halt` and `close_queue` |
| TBKAS | every IO queue reports its traffic, so RDMA controllers advertise `CTRATT.TBKAS` like TCP ones, and a busy host stops sending Keep Alive |

### Teardown steps

Teardown takes one path whatever ended the reap loop, an error
included. So a failed response post or a fatal capsule cannot leave a
ghost controller in the registry.

```mermaid
---
config:
  layout: dagre
---
flowchart LR
    a["1. remove the<br/>park probe"] --> b["2. halt:<br/>QP to error state"]
    b --> c["3. ctx.close()"]
    c --> d["4. Queue::shutdown"]
    d --> e["5. ctx.retire()<br/>(admin queue)"]
```

| Step | Detail |
|------|--------|
| 1. Remove the park probe | the reap loop does it on every exit (a guard, so a dropped future removes it too) |
| 2. `halt` | moves the QP to the error state. This only signals: the NIC stops using the queue's buffers, and the host's next send is never acknowledged |
| 3. `ctx.close()` | resolves parked AERs. On the admin queue it also marks the controller gone, so its IO queues follow on their next liveness tick |
| 4. `Queue::shutdown` | closes the buffer pool, so a read parked on a full pool fails (`ABORT_QUEUE`): it would otherwise wait for pages held by responses the stopped reap loop will never complete. Then waits up to 10 s for executing slots (a backend operation may target the pool) |
| 4a. Drained | unregister the pool buffer; drop `RdmaQueue` (QP, CQ, MRs) and the permit; then the queue |
| 4b. Timed out | leak the queue, its tasks, `RdmaQueue` and the permit |
| 5. `ctx.retire()` (admin queue) | removes the controller from the registry, after the drain (nvmet's order) |

A Connect that the drain lets run (its slot task had not picked it up
when the reap loop ended) is refused. An admin Connect on a closing
queue, or after its controller was retired or abandoned, fails with
`INVALID_FIELD`. So it cannot create a controller that nothing would
remove.

### Early exits, drops and panics

| Case | Result |
|------|--------|
| Error before `Queue::start` | a normal release: `RdmaQueue` (verbs first), then the unstarted queue, then the permit |
| After `start` | only `Queue::shutdown` frees the verbs resources and the permit |
| `run_conn` dropped or panics | its `ConnResources` guard halts the QP and leaks them with the queue |
| The controller, in that case | is not left live. The `abandon_on_drop` guard, held until step 5, marks it gone (its IO queues close) and removes it with `Registry::try_remove`, which never blocks or panics during an unwind. Only if another thread holds the registry lock at that instant does the (gone) entry stay |

Two rules about destroy order. Do not change either:

- The `Drop` of `RdmaQueue`'s `Verbs` part drains the completion channel
  before the CQ is destroyed (`ibv_destroy_cq` hangs on unacked events).
- `Verbs`' field order is the verbs destroy order, and `verbs` comes
  first in `RdmaQueue`.

## Poll mode (`--poll`)

IO queues only.

| State | What the park hook does |
|-------|-------------------------|
| Commands in flight, plus 200 µs after (`SPIN_GRACE`) | spins: drains the CQ and enters the kernel with `GETEVENTS`, so `DEFER_TASKRUN` work (backend IO, mailbox) keeps flowing |
| Idle | sleeps on events again |

- The admin queue never spins (its parked AER keeps a slot busy).
- A spinning thread owns its core. Keep benchmark clients off it.

## CLI

| Compared with TCP | Flags |
|-------------------|-------|
| Not available | `--no-hdgst`, `--no-ddgst`, `--send-zc`, `--recv-buf-mb` |
| Added | `--poll` |
| Default control socket | `$XDG_RUNTIME_DIR/iotgt-rdma.sock`, else `/tmp/iotgt-rdma.sock` |

`ctl`, `list` and `stat` are shared (the `client` module, on
`iotgt::harness::client::ctl_request`). See [`usage.md`](usage.md).

## Known divergences

| Gap | Effect |
|-----|--------|
| `conns` is pruned only on a graceful `DISCONNECTED` | an abrupt host loss leaves its `ConnSlot` (the queue still tears down through the liveness tick). A weak-reference sweep would fix it |
| `staged_len` = min(SGL length, MDTS), not checked against NLB | an undersized host SGL ends in an RDMA remote-access error → queue teardown, not `DATA_XFER_ERROR`. RDMA protection keeps local memory safe |
| Over `MAX_CONNECTIONS` (256) the harness drops the connection without `rdma_reject` | the host times out instead of getting a CM reject (malformed connects *do* get one) |
| `bind` returns the configured address | `--listen …:0` would advertise port 0 |

## Testing

| Gate | Script | Proves |
|------|--------|--------|
| Verbs loopback | `testing/run_rdma_loopback.sh` | the `rxe_` tests of this package, on rxe in the VM (CM loopback, admin reap-error teardown). The library's own (verbs loopback, CQ reaping) run from the `iotgt` repository |
| Bring-up | `testing/run_rdma_connect.sh` | rxe + kernel host: discover, connect, write and read back with `cmp`, fio verify, disconnect |
| Comparison | `testing/run_rdma_compare.sh` | the same driver against iotgt **and** nvmet-rdma (loop block devices; guest tmpfs cannot back either file backend) |
| Box performance | `testing/two_nic/realwire_rdma.sh` | mlx5, fio / fio_perf against nvmet-rdma; `ibperf` = the raw link baseline |

`testing/common/common.sh` picks the transport with `TRANSPORT=tcp|rdma`.
For rdma it ignores the digest and send-zc knobs. The `fio_verify` verb
is the data-integrity gate.

Gotchas:

| Where | Problem and fix |
|-------|-----------------|
| rxe (VM) | the guest re-adds the netdev IP after `rdma link add` so the RoCEv2 GID appears; otherwise bind can race it |
| nvmet-rdma | it listens only in `init_net`, so the target stays in the root netns and only the initiator NIC moves. `rdma system set netns exclusive` fails with `EBUSY` if any other netns exists (for example systemd `PrivateNetwork`) |
| New RoCEv2 GID | it reaches the rdma_cm cache only after a carrier event. The driver flaps the link and re-adds the IP; else `rdma_bind_addr` fails with `EADDRNOTAVAIL` (the same for nvmet-rdma and `rping`) |
| Network managers | they can remove the test IP or GID mid-run. The old "64k congestion wedge" was NetworkManager's DHCP loop ([`rdma-64k-congestion-wedge.md`](rdma-64k-congestion-wedge.md)) |
