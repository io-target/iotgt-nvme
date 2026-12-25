# NVMe/TCP transport (`iotgt-nvme::tcp`)

<!-- Every Mermaid diagram below except the sequence diagrams starts with
     `config: layout: dagre` front matter. GitHub's renderer defaults to
     the ELK layout, a 1.5 MB script that each diagram loads in its own
     iframe; with several diagrams on one page, Firefox can miss GitHub's
     10-second render deadline and show "Unable to render rich display".
     Keep the front matter on new diagrams. -->

This guide explains the NVMe/TCP transport: how bytes on a TCP socket
become NVMe commands, and how responses go back. It covers only the TCP
layer.

The protocol mirrors kernel nvmet (`drivers/nvme/target/tcp.c`). After
the handshake, an error becomes a C2HTermReq or an NVMe status code,
never a panic or a silent close.

| Read first | For |
|------------|-----|
| [library spec](https://github.com/io-target/iotgt/blob/main/docs/architecture.md) §2, §4, §5 | threads, reactor, slots, the transport contract |
| [`architecture.md`](architecture.md) §4 | how the NVMe transports fill in the contract |
| [`stream-sender.md`](https://github.com/io-target/iotgt/blob/main/docs/stream-sender.md) | the library's gather send |
| [`stream-reader.md`](https://github.com/io-target/iotgt/blob/main/docs/stream-reader.md) | the library's receive byte source |
| [`usage.md`](usage.md) | command-line flags |
| [`nvmet-comparison.md`](nvmet-comparison.md) | differences from kernel nvmet |

## Index

- [Start here](#start-here)
  - [Words used in this guide](#words-used-in-this-guide)
  - [One write and one read](#one-write-and-one-read)
- [Handshake (control thread)](#handshake-control-thread)
- [TLS (control thread, before the ICReq)](#tls-control-thread-before-the-icreq)
  - [From accept to the ICReq](#from-accept-to-the-icreq)
  - [What closes a connection before the ICReq](#what-closes-a-connection-before-the-icreq)
  - [Checks at Connect](#checks-at-connect)
  - [The queue thread on a TLS connection](#the-queue-thread-on-a-tls-connection)
  - [How a TLS connection ends](#how-a-tls-connection-ends)
- [Per-connection task set](#per-connection-task-set)
- [Recv: PDU phase machine](#recv-pdu-phase-machine)
  - [Recv wiring (`recv.rs`)](#recv-wiring-recvrs)
- [Send: drain everything, ship one op](#send-drain-everything-ship-one-op)
  - [Zero-copy send (`--send-zc`, experimental)](#zero-copy-send---send-zc-experimental)
  - [Send wiring (`send.rs`)](#send-wiring-sendrs)
- [Copy budget](#copy-budget)
- [Zero-copy receive (`--recv-buf-mb`, off by default)](#zero-copy-receive---recv-buf-mb-off-by-default)
  - [Retaining a write payload (`try_retain_payload`)](#retaining-a-write-payload-try_retain_payload)
- [Keep-alive and teardown](#keep-alive-and-teardown)
  - [The liveness task](#the-liveness-task)
  - [Teardown steps](#teardown-steps)
  - [If `run_queue` is dropped mid-flight](#if-run_queue-is-dropped-mid-flight)

## Start here

### Words used in this guide

| Word | Meaning |
|------|---------|
| PDU | one NVMe/TCP message: a header, then optional data |
| ICReq / ICResp | the first PDU from the host and the target's answer; they agree on digests and limits |
| CapsuleCmd | a PDU that carries one command (and maybe small write data, "in-capsule") |
| R2T | "ready to transfer": the target asks the host to send write data |
| H2CData | host-to-target data PDU (write data, after an R2T) |
| C2HData | target-to-host data PDU (read data) |
| TTAG | the id the target puts in an R2T; here it is the slot index |
| HDGST / DDGST | CRC32C checksums of a PDU header / of PDU data; optional |
| C2HTermReq / H2CTermReq | "terminate connection" PDU from the target / from the host |
| Scratch buffer | the 64 KiB buffer a connection receives into |
| Slot, tag, lease | see the library spec's word list |

### One write and one read

```mermaid
sequenceDiagram
    participant H as Host
    participant T as Target
    Note over H,T: write, data larger than in-capsule
    H->>T: CapsuleCmd (Write)
    T->>H: R2T (one, for the whole transfer)
    H->>T: H2CData (one or more PDUs)
    Note over T: run the command
    T->>H: response capsule
    Note over H,T: read
    H->>T: CapsuleCmd (Read)
    Note over T: run the command, fill the slot
    T->>H: C2HData
    T->>H: response capsule (left out with c2h_success)
```

## Handshake (control thread)

Plain Tokio, one task per accepted socket (`handshake.rs`,
`transport.rs`).

| Step | Check or action |
|------|-----------------|
| 1. Accept | set `TCP_NODELAY`. On a TLS port the TLS steps run here, before step 2: see [TLS](#tls-control-thread-before-the-icreq) |
| 2. ICReq | PFV must be 1.0; HPDA must be 0 |
| 3. ICResp | MAXH2CDATA = 16 MiB. HDGST / DDGST are on only if the host asks **and** the policy allows |
| 4. First capsule | must be Connect with 1024 bytes of data (DDGST checked) |
| 5. Depth check | 2 ≤ sqsize + 1 ≤ cap. The cap is 256 for admin, `--io-queue-size` for IO |
| 6. Route by qid | qid 0 → admin thread; qid n → IO thread `(n - 1) % N` |

- **Two limits, both from the accept**, on plain and TLS ports. Each
  connection is its own task, so one that waits does not hold up the
  next. Past a limit the connection is closed, its slot is free again,
  and the target logs `connection setup failed: ...`:

  | Limit | Up to | Log |
  |-------|-------|-----|
  | 10 s (`NvmeConfig::icreq_timeout`, `--icreq-timeout-secs`) | a complete ICReq, the TLS handshake included | `no complete ICReq within 10s` |
  | 120 s (`TargetConfig::handshake_timeout`, `--connect-timeout-secs`) | a successful Connect | `handshake not finished within 120s` |

  The second is longer because Linux sets up all its IO queues, one after
  another, before it sends the first IO Connect. The first queue waits
  through the TLS handshakes of all the others.
- **A Connect that is refused on the queue thread** (unknown subsystem,
  host not allowed) is answered, and the connection stays open until the
  120 s limit. So does one whose first command is not a Connect. The
  liveness tick then closes it, with
  `verdict=NotConnected` in the log.
- **Any failure just closes the socket.** No C2HTermReq, no Connect
  status. This is a known gap.
- **On a TLS connection steps 2 to 6 are the same code.** The socket
  already does TLS in the kernel, so the reads and writes here carry
  plaintext PDUs.
- **The Connect command is not run here.** It moves with the socket and
  becomes the queue's first command.

## TLS (control thread, before the ICReq)

A TCP port can serve TLS 1.3 with a pre-shared key. The port's mode
comes from the config file ([`usage.md`](usage.md#port-security)):
plaintext only, TLS only, or both ("TLS-or-plaintext"). The code is
`tcp::tls`, in a build with the `tls` cargo feature (on by default).
[`architecture.md`](architecture.md) §4.2 has the as-built detail of
each piece; this section follows one connection.

| Word | Meaning |
|------|---------|
| PSK | pre-shared key: a secret that the host and the target both hold before they connect. NVMe/TCP TLS uses no certificates |
| PSK identity | the name of a PSK, sent by the host in its first TLS message: `NVMe<v>R<hh> <hostnqn> <subsysnqn>[ <digest>]`. `<v>` is the identity version (0 or 1), `<hh>` the hash (01 = SHA-256, 02 = SHA-384), and version 1 ends with a digest of the key |
| ClientHello | the first message of a TLS handshake, from the host. It carries the PSK identity |
| kTLS | kernel TLS: the kernel encrypts and decrypts the TLS records of a socket, so the program reads and writes plaintext on it |
| PSK store | where the target gets a PSK by its identity. In a running target it is a kernel keyring (`--tls-keyring`, default `.nvme`) |
| Alert, KeyUpdate | TLS records that carry no application data: an alert reports an error or a close; a KeyUpdate asks for new keys |
| close_notify | the alert a TLS endpoint may send before it closes |

The target does the TLS handshake itself, with the s2n-tls library, on
the control thread. It runs no `tlshd` and has no TLS record code of
its own: after the handshake the socket is switched to kTLS, and the
ICReq exchange, the Connect and the queue thread use it as they use a
plain TCP socket.

### From accept to the ICReq

```mermaid
sequenceDiagram
    participant H as Host
    participant C as control thread
    participant S as PSK store
    participant Q as queue thread
    H->>C: TCP connect
    Note over C: wait for the first 8 bytes, peek at them
    H->>C: ClientHello with one PSK identity
    C->>S: look up the identity
    S-->>C: the PSK
    C->>H: rest of the TLS 1.3 handshake
    H->>C: Finished
    Note over C: switch the socket to kTLS, both directions
    H->>C: ICReq
    C->>H: ICResp
    H->>C: Connect capsule
    C->>Q: the socket, the Connect, the host NQN of the identity
    Note over Q: run the Connect with the checks below
    Q->>H: Connect response
```

| Step | What happens |
|------|--------------|
| 1. First 8 bytes | `tls::first::peek` waits until 8 bytes have arrived (the size of the NVMe/TCP common header) and looks at them with `MSG_PEEK`, so they stay in the socket; `tls_psk::classify` says what they are. An ICReq header is type 0, HLEN 128, PLEN 128. A ClientHello is a TLS handshake record (type 22, version 3.x) whose first message is type 1 |
| 2. Decide | ClientHello: go on with step 3. ICReq on a TLS-or-plaintext port: skip to the plain handshake; the connection is a plaintext one from here on. Anything else closes the connection (next table) |
| 3. TLS handshake | s2n-tls reads and writes the socket itself. TLS 1.3 only, TLS_AES_128_GCM_SHA256 or TLS_AES_256_GCM_SHA384, PSK only, no certificate, no session tickets |
| 4. PSK lookup | inside step 3. The identity the host offers is parsed, then the PSK store is asked for the key stored under exactly that identity. The hash in the identity picks the cipher suite: 01 gives AES-128-GCM, 02 gives AES-256-GCM. The keyring is searched at every handshake, so a key added while the target runs is found |
| 5. kTLS switch | the keys of the finished handshake go to the kernel for send and for receive, and the s2n connection is freed. `TLS_RX_EXPECT_NO_PAD` is then set, which lets the kernel decrypt a record straight into the reader's buffer |
| 6. Plain handshake | [steps 2 to 6 above](#handshake-control-thread), unchanged. The host NQN of the PSK identity travels with the socket to the queue thread (`QueueConn.tls`) |

The [10 s limit](#handshake-control-thread) covers all of these
steps up to the ICReq. nvmet's `tls_handshake_timeout`, also 10 s, covers the TLS
handshake only.

### What closes a connection before the ICReq

Before the ICReq exchange no PDU can carry an error, so each of these
closes the socket at once: no TLS alert, no C2HTermReq, no fallback to
plaintext. Kernel nvmet closes in the same places. The reason is in the
target's log, as a warning that starts `connection setup failed:`.

| Cause | Port mode | Text in the warning |
|-------|-----------|---------------------|
| An ICReq, from a host that does no TLS | TLS only | `a plaintext ICReq on a TLS-only port (treq 'required')`. The ICReq is left unread, so the close is a TCP reset |
| First bytes that are neither an ICReq nor a ClientHello | both TLS modes | `the first bytes are neither a TLS ClientHello nor an ICReq` |
| The host closes before 8 bytes | both TLS modes | `the peer closed after <n> bytes` |
| Fewer than 8 bytes, or an unfinished handshake, at the deadline | both TLS modes | `no complete ICReq within 10s` |
| An identity the store has no key for | both TLS modes | `TLS handshake failed: no PSK for identity '<identity>'` |
| A ClientHello, from a host that does TLS | a plain port | `a TLS ClientHello on a connection without TLS, closed without an answer`. The target sends the end of stream and discards what the host still sends, for at most 1 s, so the close is not a reset |
| A generated identity (`G` in place of `R`) that this target has no key for: none was generated, or the hour is over, or the host's DH-HMAC-CHAP key was changed, or the target was restarted | both TLS modes | `TLS handshake failed: no PSK for identity '<identity>'` |
| An identity that is not served: an unknown version or hash, not printable ASCII, longer than 521 bytes | both TLS modes | `TLS handshake failed: PSK identity '<identity>': <reason>`. In every text of this table `<identity>` is at most 256 characters, bytes that are not printable escaped; a longer one ends in `... (<n> bytes)` |
| The keyring cannot be read | both TLS modes | `TLS handshake failed: PSK lookup for identity '<identity>': <error>` |
| A key that differs from the host's | both TLS modes | `TLS handshake failed: s2n <error>` |
| The kernel refuses the kTLS switch | both TLS modes | `TLS handshake done, but no kTLS: <error>` |

Identities are logged; key bytes never are.

A Linux host sees a failed handshake as a connect that fails with
-110, and the plaintext refusal as one that fails with -104, the same
as from kernel nvmet (`testing/run_tls.sh` compares the two targets).

### Checks at Connect

The Connect runs on the queue thread (`fabrics_exec::connect`). On a
TLS connection it has the host NQN of the PSK identity
(`ConnCtx::tls_peer()`), and four rules use it.

| Rule | Applies to | Result when broken |
|------|-----------|--------------------|
| The host NQN in the Connect must be the host NQN of the PSK identity | admin and IO queues, the discovery subsystem too | CONNECT_INVALID_HOST\|DNR, and one warning with both NQNs: `connect refused: the TLS PSK was made for another host` |
| A generated PSK must still be served: it may have been withdrawn (the host's DH-HMAC-CHAP key changed), replaced or expired since the handshake | admin and IO queues, the discovery subsystem too | AUTH_REQUIRED\|DNR, and one warning: `connect refused: the generated TLS PSK is no longer valid` |
| An IO queue is TLS if and only if its admin queue is | IO queues (`Registry::install_io_queue`) | CONNECT_INVALID_PARAM\|DNR |
| A host with a DH-HMAC-CHAP key is not asked to authenticate | the admin queue of a TLS connection | nothing is refused: the Connect response has no ATR bit, no command is gated, and IO queues may connect at once |

- **Why the host NQN is checked.** Access lists name hosts by NQN.
  Without the check a host with any valid PSK could connect under
  another host's NQN. The subsystem NQN of the identity is not
  compared, so one PSK can serve several subsystems and discovery.
  nvmet does not check.
- **Why the TLS state must match.** A plaintext queue must not join a
  controller whose host proved itself with a PSK, nor a TLS queue a
  plaintext controller. This can only come up on a TLS-or-plaintext
  port. The Linux host opens every queue of a controller the same way.
- **Authentication on a TLS queue.** As in nvmet, the PSK stands in
  for DH-HMAC-CHAP. An AUTH_SEND or AUTH_RECEIVE that the host sends
  all the same gets INVALID_FIELD\|DNR, as on any queue that was not
  asked to authenticate. The same host on a plaintext connection of a
  TLS-or-plaintext port is asked as usual.

The statuses are final (DNR), so the host stops instead of retrying.

### The queue thread on a TLS connection

There is no TLS code on the IO path. The recv loop, the slot tasks and
the send loop run as described below; the kernel encrypts each
`sendmsg` and decrypts each receive.

One thing differs: **zero-copy send is off.** kTLS refuses zero-copy
sends, so a TLS connection uses copying sends also under `--send-zc`
(`QueueConn.send_zc`). Plaintext connections of the same port keep
zero-copy.

### How a TLS connection ends

| Event | What the target does |
|-------|----------------------|
| The host disconnects | the normal [teardown](#teardown-steps). On a kTLS socket the receive, or the last send, often fails with `EPIPE` where plain TCP reads end-of-stream; both are logged as a close by the host, not as an error |
| A TLS alert or a KeyUpdate arrives | the receive fails with `EIO`: a plain receive cannot take a record that is not data. The target logs `connection closed: the receive failed with EIO, which on a TLS connection may be a TLS alert or a KeyUpdate from the host; iotgt closes the connection on any TLS record that is not data` and runs the normal teardown (kernel nvmet goes on after a warning-level alert: [`nvmet-comparison.md`](nvmet-comparison.md) §2). The same `EIO` during the ICReq exchange or the read of the Connect closes the connection from the control thread, with the same text in the `connection setup failed:` warning |
| The target closes (teardown, keep-alive expiry, a protocol error) | the socket is shut down and closed as on plain TCP. The target sends no close_notify and no other alert, as nvmet sends none. A C2HTermReq, where one is due, goes out as an encrypted PDU first |

The target never sends a KeyUpdate, and it cannot follow one: the
connection closes. The Linux host sends none, and fails its own
receive when it gets one.

## Per-connection task set

`run_queue()` (`connection.rs`) installs an
`iotgt::queue::Queue<Sqe, SendWork>`: the `QueueCore<Sqe>` slot engine,
the `SendList<SendWork>`, the pool's fixed-buffer registration and the
slot tasks. It wraps the core and the send list as `NvmeTcpQueue`, for
the recv and send paths.

| Step in `run_queue` | What it does |
|---------------------|--------------|
| `Queue::install` | registers the pool as an io_uring fixed buffer and reserves the send arena. If the kernel refuses the buffer (nearly always `RLIMIT_MEMLOCK`), the target logs why and closes the connection |
| `Queue::start` | one slot task per tag: `await_command` → `dispatch::execute` → `begin_respond` → push `SendWork` |
| liveness task | every queue: keep-alive (admin), traffic and controller-gone (IO) |
| `Queue::spawn_sender` | the send task: a `StreamSender` loop |
| `submit(Connect)` | the Connect from the handshake is the first command |
| `recv_loop` | runs in this task; teardown follows on EOF or error |

The tasks never call each other. They meet only in the queue:

```mermaid
sequenceDiagram
    participant R as recv_loop
    participant Q as NvmeTcpQueue
    participant S as slot task
    participant T as send task
    R->>Q: await_tag
    R->>Q: solicit() (write)
    Q->>T: SendWork::R2t
    R->>Q: submit(tag, sqe)
    Q->>S: wake
    Note over S: dispatch, backend IO
    S->>Q: push Response
    Q->>T: drain
    Note over T: encode, gather sendmsg
    T->>Q: release_tag
```

**No free tag → wait, do not kill.** A tag is freed only after its
response batch is sent. The host may send the next command before that.
So the recv loop waits in `await_tag`. nvmet does not wait: it allocates
2 × sqsize commands, and if it still runs dry the connection errors out.

A host over its depth can make this wait endless: if every tag waits for
write data that the host sends behind the parked capsule, or never, no tag
gets free. Such a host stalls only itself. When the liveness tick closes
the connection, it ends the wait too (`NvmeTcpQueue::end_recv`), as
shutting the socket down does not. The same goes for a wait for a buffer
of the receive ring (`--recv-buf-mb`).

## Recv: PDU phase machine

`recv.rs` drives a `StreamReader`. In classic mode that is one 64 KiB
scratch buffer per connection. Any phase can stop in the middle of a PDU
and resume on the next receive.

```mermaid
---
config:
  layout: dagre
---
stateDiagram-v2
    Header --> Header: command with no data, or write that needs an R2T
    Header --> Data: in-capsule data, or H2CData
    Data --> Header: PDU done, no DDGST
    Data --> Ddgst: PDU done, DDGST on
    Ddgst --> Header: 4 bytes checked
    Header --> Discard: in-capsule data over the capsule's limit
    Discard --> Header: data and DDGST skipped
```

**Header phase.** `PduDecoder` builds one header, checks HDGST, and
routes it:

| PDU | Action | Next phase |
|-----|--------|------------|
| CapsuleCmd, no data | `await_tag`, `submit` | Header |
| CapsuleCmd, write with a transport SGL | `await_tag`, lease a buffer, send **one** R2T for the whole transfer (TTAG = tag) | Header |
| CapsuleCmd on the admin queue, transport SGL, not AUTH_SEND | `await_tag`, `submit`: no buffer and no R2T, dispatch answers it without the data (`needs_r2t`) | Header |
| CapsuleCmd, in-capsule data | `await_tag`, lease a buffer | Data |
| CapsuleCmd, more in-capsule data than the queue's capsule holds (IO: 16 KiB, `INLINE_DATA_SIZE`; admin: 8 KiB) | `await_tag`, complete with `SGL_INVALID_OFFSET \| DNR`; no buffer | Discard |
| H2CData | validate | Data |
| H2CTermReq | close, no reply | — |

**Data phase.** Copy the received window into the slot at (PDU offset +
progress). CRC32C runs inside the copy, and only when DDGST is on.

- **Direct tail** (classic mode only): when the window is empty and the
  H2CData tail is 16 KiB or more, one `recvmsg(MSG_WAITALL)` scatters it
  straight into the slot's pool segments. The CRC runs over them
  afterwards.
- **PDU done.** With no DDGST: `finish(tag)`, back to Header. With
  DDGST: go to the Ddgst phase.

**Ddgst phase.** Read 4 bytes. Match → `finish(tag)`. Mismatch → fail
this command only.

`finish(tag)` submits the command once the whole transfer has arrived.

**Discard phase.** Skip the refused command's data, and its DDGST if one
is on, as the windows arrive. Nothing is copied or checked.

| Error | Result |
|-------|--------|
| HDGST mismatch | C2HTermReq `HDR_DIGEST_ERR`, close |
| DDGST mismatch | the command fails `DATA_XFER_ERROR \| DNR`; the write is not run; the connection stays |
| Transfer > MDTS (128 KiB) | `DATA_LIMIT_EXCEEDED`, close |
| In-capsule data over the queue's capsule, up to MDTS | the command fails `SGL_INVALID_OFFSET \| DNR`; its data is skipped; the connection stays |
| H2CData: TTAG ≥ sqsize, or bad `data_len` | `INVALID_PDU_HDR`, close |
| H2CData: slot not receiving, wrong cid, offset out of order, past the buffer, zero length, or `last` with bytes missing | `DATA_OUT_OF_RANGE`, close |
| Any other PDU type | `PDU_SEQ_ERR`, close |
| H2CTermReq | close, no reply |

Rules:

- **One receive in flight per socket.** The direct tail is the next
  bytes on the stream, so the scratch receive is re-armed only after it
  lands.
- **The decoder sees only headers.** Payload goes scratch → slot or
  kernel → slot, so the codec does no IO.
- **One R2T per command** (as nvmet). The host may split the data into
  several H2CData PDUs. TTAG = slot index, so there is no lookup map.

### Recv wiring (`recv.rs`)

How this transport drives `iotgt::stream::StreamReader`
([`stream-reader.md`](https://github.com/io-target/iotgt/blob/main/docs/stream-reader.md)).

`drive_recv` builds one reader per connection:

| Condition | Reader |
|-----------|--------|
| `recv_buf_bytes > 0` (never on qid 0) and `BufRing::for_connection(..)` is `Some` | ring mode: `new_ring(fd, ring)` |
| otherwise | classic mode: `new(fd, 64 KiB)` |

64 KiB matches the kernel's largest GRO or loopback burst, so one
receive takes a whole coalesced burst (about 15 write capsules of
4 KiB).

```text
  loop:
    (window, bid) = reader.fill_with_bid().await?
    if window empty: return Ok          (orderly EOF)
    step RecvPhase over the whole window:
        Header -> feed_header (PduDecoder, handle_pdu)
        Data   -> DataPhase::advance  (copy unless retained; CRC if ddgst)
        Ddgst  -> DdgstPhase::advance (verify 4 bytes)
    reader.consume(window.len())
    if phase is Data, kind is H2C, classic mode,
       and data.remaining >= H2C_DIRECT_MIN (16 KiB):
        phase = recv_tail_direct(..).await?
```

`recv_tail_direct`:

1. Split the slot range `[dest, dest + remaining)` into sub-segments
   (`fill_subsegs`, at most `MAX_SEGS`). End the `RefCell` borrow before
   any await.
2. Build one iovec per sub-segment; call `read_direct_vectored`.
3. A short total → `RecvEnd::Closed` (an orderly close in the middle of
   a payload).
4. Data digest on: fold each sub-segment into the CRC in order, then go
   to the `Ddgst` phase. Off: finish the payload and go to `Header`.

With the data digest off, no CRC work happens on any path.

## Send: drain everything, ship one op

The send task runs `StreamSender`. Each turn:

1. Wait for one work item.
2. Take all the others that are queued.
3. Ship them as one gather `sendmsg`.

Headers and digests go into a per-batch arena. Read payloads are
referenced in place from the slots.

The transport adds two functions (`send.rs`): `stage_send_work` (encode
one item) and `release_class` (when its tag may be freed).

| Item | Tag freed |
|------|-----------|
| R2T | never (`NoRelease`) |
| Response, no data | at the send CQE (`AtCqe`) |
| Response with read data | at the zero-copy notification (`AtNotif`); at the CQE when the batch was copied |

- **One send in flight per connection.** Send SQEs on one socket are not
  ordered, so they are never pipelined. All connections of a thread
  still share one `io_uring_enter` at park.
- **Tag release is the memory-safety line.** The kernel reads slot pages
  during the send. Teardown waits for the send task before it frees the
  queue, or leaks it.
- **C2H DDGST** is computed over the slot at staging time.
- **`c2h_success`.** If the host turned off SQ flow control (Connect
  CATTR bit 2), a successful read sets SUCCESS on the C2HData and sends
  no response capsule.

### Zero-copy send (`--send-zc`, experimental)

Batches go out as `SENDMSG_ZC`. Two batches alternate, so staging goes
on while one waits for its notification. The idle sender still reaps
notifications, so a tag release never waits for new work.

| Rule | Detail |
|------|--------|
| Size gate | average payload per item < `IOTGT_ZC_MIN_BYTES` (default 12288) → copy. Pinning and IOMMU mapping cost more than copying small IO |
| Fixed buffer | the send arena is carved from the registered pool, so headers and payloads share one `buf_index` (`IORING_SEND_VECTORIZED`, no per-send pin). The first `EINVAL` / `EFAULT` / `EOPNOTSUPP` turns it off for the connection |
| Batch cap | stop gathering at 1 MiB of payload (`ZC_GATHER_CAP`) |
| Pin failure | `ENOMEM` / `ENOBUFS` (for example `RLIMIT_MEMLOCK`) → copy that batch |

**Not on TLS connections.** kTLS refuses zero-copy sends, so a TLS
connection always copies
([above](#the-queue-thread-on-a-tls-connection)).

**Why not `MSG_SPLICE_PAGES`, as nvmet does?** Splice gives pages to the
skb and never says when they are free. That is fine for nvmet's fresh
kernel pages. A userspace target must reuse its slots, so it needs a
"transmit done" signal: the `SENDMSG_ZC` notification. (io_uring also
strips `MSG_SPLICE_PAGES` from user `msg_flags`.)

### Send wiring (`send.rs`)

How this transport drives `iotgt::stream::StreamSender`
([`stream-sender.md`](https://github.com/io-target/iotgt/blob/main/docs/stream-sender.md)).

| Constant | Value | Covers |
|---|---|---|
| `ARENA_PER_ITEM` | 64 | C2HData header 24 + HDGST 4, DDGST 4, capsule 24 + HDGST 4 |
| `IOVS_PER_ITEM` | `MAX_SEGS + 3` = 35 | header, up to `MAX_SEGS` (32) payload segments, DDGST, capsule |

Setup:

1. `run_queue` calls `Queue::install` with
   `send_arena_bytes = 2 * sqsize * ARENA_PER_ITEM`. The data pool is
   registered as one fixed buffer. If that works, the pool reserves that
   many bytes as the send arena.
2. `send_loop` reads `pool.send_arena()`, asserts it is big enough, and
   pairs it with `pool.buf_index()`. If the pool is not registered,
   `pool_arena` is `None`.
3. `zc_min_avg` is the env `IOTGT_ZC_MIN_BYTES`, else
   `DEFAULT_ZC_MIN_BYTES`. `send_zc` comes from the `--send-zc` flag.

```rust
let mut sender = unsafe {
    StreamSender::new(queue.sqsize, ARENA_PER_ITEM, IOVS_PER_ITEM,
                      pool_arena, zc_min_avg)
};
sender.run(fd, send_zc, &queue.slots, &queue.send,
    |gather, work: &SendWork| {
        stage_send_work(gather, queue, work, hdr_digest, data_digest);
        release_class(work)
    }).await
```

`SendWork` (in `queue.rs`):

| Variant | Pushed by | Staged as | `release_class` |
|---|---|---|---|
| `Response(c)`, `c.data_len > 0` | slot task (`Queue::start`'s exec) | C2HData header, payload segments in place, DDGST, capsule (unless left out) | `AtNotif(c.tag)` |
| `Response(c)`, `c.data_len == 0` | slot task, `complete_receiving()` | capsule only | `AtCqe(c.tag)` |
| `R2t { tag, cid, offset, length }` | `solicit()` (recv path) | R2T PDU | `NoRelease` |

`Completion` is `{ tag, cqe: Cqe, data_len }`. R2Ts go through the same
list as responses, so their wire order is kept.

`stage_send_work` details:

- **Encode.** The `iotgt-nvme::pdu` encoders write into `arena_tail()`,
  then `push_arena()`.
- **Payload.** One `push_raw` per slot data segment, then
  `note_payload(data_len)`.
- **DDGST.** CRC32C over the slot segments, written to the arena.
- **SUCCESS.** When the host disabled SQ flow control (`sqhd_disabled`),
  data is present and the status is 0, the C2HData header sets the
  SUCCESS flag and no capsule is sent.

That is all the NVMe knowledge in the send path.

## Copy budget

The slot buffer is where payload bytes meet. It is leased per command
from the queue's `BufPool` (IO: up to MDTS, 128 KiB; admin: 8 KiB).

| Path | Copies |
|------|--------|
| In-capsule data, or H2CData bytes already in scratch | 1 (scratch → slot, CRC in the same pass) |
| H2CData tail ≥ `H2C_DIRECT_MIN` (16 KiB) | 0 (kernel → slot) |
| C2H payload | 0 in userspace (the iovec points at the slot). The default `sendmsg` copies it into the socket in the kernel; `--send-zc` pins it instead |
| Backend `file` (`O_DIRECT`; buffered only if the store refuses) | 0 |
| Backend `memory` | 1 per direction |
| Backend `null` | 0 (reads zero-fill the slot) |

- **Why one write copy.** A flat buffer absorbs any TCP segmentation, so
  backends never see transport scatter. Large tails skip the copy.
- **File IO from pooled slots** uses `READV_FIXED` / `WRITEV_FIXED` (the
  pool is registered as a fixed buffer).
- **Errors.** `BackendError` maps to an NVMe status in
  `io::nvme_status`, like nvmet's `blk_to_nvme_status`.

## Zero-copy receive (`--recv-buf-mb`, off by default)

Each IO connection gets its own provided-buffer ring with multishot
RECV
([`iotgt/src/uring/bufring.rs`](https://github.com/io-target/iotgt/blob/main/src/uring/bufring.rs)).
The backend can `WRITE_FIXED` a payload straight from ring memory. A
connection uses ring mode or classic mode, never both.

```text
 one arena = two fixed sub-buffers of recv_buf_mb/2
 ┌──────────────┬──────────────┐  IOU_PBUF_RING_INC: the kernel fills
 │ sub-buffer A │ sub-buffer B │  ONE sub-buffer over many CQEs, so a
 └──────────────┴──────────────┘  payload is contiguous = one buf_index
```

| Topic | Behavior |
|-------|----------|
| One ring per connection | a CQE gives `(bid, len)` but not the offset, so only one consumer can track it |
| Retain in place | a payload that fits in the current sub-buffer is used where it lies (`SlotData::ring`). A sub-buffer returns to the kernel only when all borrows end. A payload that crosses sub-buffers is copied |
| Backpressure | both sub-buffers busy → `-ENOBUFS` → the receive waits in `wait_for_provide` until a write frees its borrow |
| Falls back to classic | on admin queues; on kernels without `IOU_PBUF_RING_INC`; past 64 rings on one thread; when the ring's buffers cannot be registered (`RLIMIT_MEMLOCK`). `RUST_LOG=debug` logs `recv ring engaged`, or `recv ring unavailable` with the reason |
| Why off by default | measured performance-neutral for one connection on real hardware. It saves IO-thread CPU at high connection counts. Needs `IOU_PBUF_RING_INC` (kernel about 6.12 or later) |
| Cost | pinned memory = connections × `recv_buf_mb`. No direct-tail receive in ring mode. File backends then use `O_DIRECT` only if the `statx` DIO alignment allows it (ring memory is 4-byte aligned) |

### Retaining a write payload (`try_retain_payload`)

In ring mode the transport tries to keep a write payload where the
kernel put it (`try_retain_payload` in `recv.rs`).

| Condition | Result |
|---|---|
| In-capsule data, or one H2CData PDU with `offset == 0` and `length ==` the full transfer, **and** the whole payload fits in the current sub-buffer from the payload start | `ring.borrow(bid)`; the slot gets `SlotData::ring(..)` pointing into the ring. `DataPhase.retained = true`: no copy, only CRC |
| Otherwise | the normal path: copy from the window into the slot's leased buffer |

The borrow is released when the slot's data drops at `release_tag`. It
goes through the `RingProvider` handle, so `iotgt::engine` does not
depend on `iotgt::uring`.

## Keep-alive and teardown

### The liveness task

Every queue runs one liveness task (`spawn_liveness_task`) around the
transport-neutral tick in `src/liveness.rs`, shared with RDMA.

1. Sleep `ctx.liveness_interval()`. The interval rules are in
   [`architecture.md`](architecture.md) §5.
2. Call `ctx.liveness_tick(queue.take_activity())`.
3. On any verdict but `Alive`: `shutdown(fd)`. The connection then
   unwinds through receive EOF.

| Queue | Rule |
|-------|------|
| Admin: keep-alive | silent for more than 2 × KATO + one tick → `KeepAliveExpired`, and the controller's `Liveness` is marked gone. KATO 0 = off. The KATO is granted in whole seconds, rounded up, as nvmet does (`DIV_ROUND_UP` at Connect and Set Features) |
| IO: traffic-based keep-alive | (`CTRATT.TBKAS`; not on discovery controllers) IO traffic counts as "heard from". A busy host then stops sending Keep Alive |
| IO: follow the controller | once the controller is gone (its admin queue closed, or its keep-alive expired), the next IO tick returns `ControllerGone` and the IO queue closes too, as nvmet's `delete_ctrl` does |

```mermaid
sequenceDiagram
    participant I as IO thread tick
    participant L as Liveness (shared)
    participant A as admin thread tick
    Note over I: SlotArray::submit() marks activity
    I->>L: take_activity()? then mark_traffic() (one relaxed store)
    A->>L: take_traffic()? then reset last_heard
    A->>L: on expiry or ctx.close(): set gone
    I->>L: is_gone()?
    Note over I: gone: shutdown(fd)
```

More on `Liveness`:

- It belongs to the controller, is shared by all its queues, and holds
  the live KATO. So IO ticks run at KATO 0 too.
- A KATO set later by Set Features arms traffic-based keep-alive on IO
  queues that are already connected.
- An IO queue's teardown marks traffic once more (as nvmet's
  `nvmet_sq_destroy()`).
- A tick already asleep keeps its old interval (up to 5 s). So after Set
  Features KATO the admin tick counts silence only from 5 s after the
  change. Otherwise, lowering the KATO under IO could expire the
  controller before the IO ticks had reported.

**Send-task death** shuts the socket down, so the receive sees EOF at
once.

### Teardown steps

Teardown runs in `run_queue` after the recv loop, then in
`iotgt::queue::Queue::shutdown`.

```mermaid
---
config:
  layout: dagre
---
flowchart LR
    a["1. abort the<br/>liveness task"] --> b["2. ctx.close()"]
    b --> c["3. Queue::shutdown"]
    c --> d["4. free, or leak"]
    d --> e["5. ctx.retire()<br/>(admin queue)"]
```

**1. Abort the liveness task.** It holds the raw fd, so it must be gone
before the fd can be closed. Nothing is lost: step 2 does its last job.

**2. `ctx.close()`.**

| Queue | Effect |
|-------|--------|
| Admin | resolve parked AERs and mark the controller gone, so its IO queues close on their next tick |
| IO | mark the controller's traffic |

**3. `Queue::shutdown`**, given the socket and the permit:

| Order | Action | Why |
|-------|--------|-----|
| a | close the buffer pool | a read parked on a full pool fails (`ABORT_QUEUE`). It would otherwise wait for pages held by responses that a dead or stalled send task will not release |
| b | wait (up to 10 s) until no slot is executing | |
| c | close the send list | |
| d | `shutdown(fd)` | fails a parked send; ends the connection with a FIN |
| e | wait for the sender and any slot that started late, up to 10 s in all | the sender is the send task followed by a flush wait, which ends once the host has acked every byte the socket holds (`SIOCOUTQ` reads 0) |
| | 1 s into this wait, if the sender is still running: abort with `connect(fd, AF_UNSPEC)`, then keep waiting for the rest of the budget | a TCP disconnect: RST, the write and retransmit queues purged, the fd left open |

Why the abort exists:

- It is for a host that is gone or has stopped reading. A shutdown
  leaves its unacked data queued. Under `--send-zc` that pins the send
  task's notifications. Otherwise it would leave an orphaned socket
  retransmitting after the close.
- Kernel nvmet aborts the same way (`sock_no_linger()` before release).

On a kTLS socket, which is never disconnected (Linux 6.15 and later
refuse it, and before that it was not safe):

- The abort sets `SO_LINGER` `{1, 0}` instead, so the close sends the RST
  and purges the queues.
- The flush wait ends at its own limit, 2.5 s, and the close follows.

What the abort costs:

- Bytes still in the kernel's write queue are dropped.
- A C2HTermReq is always handed to the kernel before teardown starts. A
  host that acks it within that second gets it, then the FIN.
- A host that does not (closed receive window, a segment still waiting
  for retransmit) loses it to the RST. It recovers exactly as it does
  from the TermReq, less the FES diagnostic. The close is still logged
  on the target.
- A host that sends more bytes after the target's `shutdown(fd)` draws a
  RST from the kernel either way, as with nvmet. The TermReq is already
  on its way by then.

**4. Free, or leak.**

| Outcome | Action |
|---------|--------|
| Drained | abort tasks, unregister the pool buffer, close the socket, return the permit |
| Still busy, or the send task panicked (a panic can skip its zero-copy drain) | **leak** the queue, tasks, socket and permit. Never free memory the kernel may touch, and never let the fd number be reused under a leaked task |

**5. Admin queue: `ctx.retire()`** removes the controller from the
registry, after the drain (nvmet's order).

- A Connect that the drain lets run is refused (`INVALID_FIELD`: the
  queue is closing), so it cannot create a controller this would miss.
- The permit was already returned in step 4. So for a moment the pool
  counts the connection gone while `LIST_CONTROLLER` still shows the
  controller.

### If `run_queue` is dropped mid-flight

| What | Result |
|------|--------|
| The started queue, the socket, the permit | leak |
| The socket | is shut down, not closed, so the host sees the connection end. Exception: a drop inside `Queue::shutdown` before step 3d leaks the socket without shutting it down |
| The controller | does not leak. The `abandon_on_drop` guard, held until step 5, marks it gone (its IO queues close) and removes it with `Registry::try_remove`, which never blocks or panics during an unwind. Only if another thread holds the registry lock at that instant does the (gone) entry stay |

There is no `--poll` on TCP; busy-poll is RDMA-only
([`nvme-rdma.md`](nvme-rdma.md)).
