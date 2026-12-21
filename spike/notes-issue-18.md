# TLS spike, issue #18: the kTLS switch and I/O on the queue thread

After the s2n-tls handshake the spike switches the socket to kTLS for send
and receive, frees the s2n connection, and runs the ICReq exchange, the
Connect and I/O on the kTLS socket with the code that serves plain TCP. The
stock Linux host connects, sees the namespace and passes `fio --verify`, for
a SHA-256 PSK and for a SHA-384 PSK. **No change in the iotgt library is
needed**; the iotgt repository was not touched and the build uses the
pinned tag `v0.1.0` (no `.cargo/config.toml` path patch).

Everything below was observed in one VM run of the script (10 targets, 60
cases, `RESULT: PASS`) unless it says "from the source" (kernel tree at
v7.4-rc6, s2n-tls 0.3.50).

- Run it: `TLS_SPIKE_TARGETS=nvmet,iotgt testing/run_tls_spike.sh` (about
  3 minutes). Ends with `[tls-spike] RESULT: PASS`.
- With the receive ring and the late switch (about 6 minutes):
  `TLS_SPIKE_TARGETS=nvmet,iotgt,iotgt_ring,iotgt_late testing/run_tls_spike.sh`
- Record of a run: `testing/vmtest/data/tls_spike_result.txt` (git-ignored).
- Guest: kernel 7.3.7-200.fc44, nvme-cli 2.16, ktls-utils 1.4.0, OpenSSL
  3.5.9 (the crafted client). Target: s2n-tls-sys 0.3.50, iotgt `v0.1.0`.
- Code: `ktls_switch()` in `src/tcp/tls_spike.rs`, called from
  `TcpTransport::handshake` (`src/tcp/transport.rs`) right after the
  handshake; then the unchanged `accept_handshake`, `read_connect` and
  `run_queue`. `src/tcp/recv.rs` and `src/tcp/send.rs` only gained counters
  and log lines (on when `IOTGT_TLS_SPIKE` is set).

## Result per case

A success case now means the same for an iotgt target as for nvmet:
`nvme connect` exits 0, the controller has `tls_mode=tls`, the namespace
appears, and `fio --verify` (2 jobs, 4k to 128k writes, crc32c, queue depth
16) passes.

| Target | sha256 | sha384 | sha256-auto | unknown-id | wrong-key | plaintext |
|---|---|---|---|---|---|---|
| nvmet | connected, fio pass | connected, fio pass | connected, fio pass | refused | refused | refused |
| iotgt (classic receive) | connected, fio pass | connected, fio pass | connected, fio pass | refused | refused | refused |
| iotgt_ring (`--recv-buf-mb 4`) | connected, fio pass | connected, fio pass | connected, fio pass | refused | refused | refused |
| iotgt_late (200 ms before the switch) | connected, fio pass | connected, fio pass | connected, fio pass | refused | refused | refused |
| iotgt_chello, iotgt_append | connected, fio pass | connected, fio pass | connected, fio pass | refused | refused | refused |
| iotgt_hrr, iotgt_hrr_chello (HelloRetryRequest, AES-256-GCM only) | refused (no SHA-256 suite) | connected, fio pass | refused | refused | refused | refused |
| iotgt_safe (safe crate) | handshake only | handshake only | handshake only | refused | refused | refused |

- **nvmet against iotgt: "the host saw the same" in all six cases** (exit
  status, message, controller, namespace, fio, host kernel log lines; the
  controller id is normalized, and the target runs with `--io-threads 4`
  so both grant 4 I/O queues).
- The failure cases are as in issue #17: -110 for an unknown identity and a
  wrong key, -104 for a plaintext host. The plaintext case still takes 10 s
  against iotgt (s2n waits for more bytes) where nvmet answers in 0.15 s.
- iotgt_safe cannot switch: the safe crate gives no connection pointer
  (issue #17), so `ktls_switch()` fails and the connection is closed.
- After the cases, and after the three record cases below, each of iotgt,
  iotgt_ring and iotgt_late served sha256 once more: connected, fio pass.
- Leak check: 19 key strings searched in 151 recorded files and the kernel
  log, none found.
- Noise seen with nvmet and iotgt alike: `block nvmeXn1: no available path
  - failing I/O` and `Buffer I/O error ... async page read` at disconnect
  in some cases (a reader of the block device racing the removal).

## 1. The kTLS switch

**It works for both directions and both cipher suites, with the two
`s2n-tls-sys` calls.**

```text
s2n_connection_ktls_enable_send(conn)
s2n_connection_ktls_enable_recv(conn)
s2n_connection_free(conn)
```

- The config already had `s2n_config_ktls_enable_unsafe_tls13()` (issue
  #17). Nothing else is needed: no extra setsockopt, no flush. The `tls`
  module was already loaded in the guest (the host side uses it).
- Read back from the socket after the switch, on every connection:
  `TCP_ULP` = `tls`; `getsockopt(SOL_TLS, TLS_TX)` and `TLS_RX` give
  version 0x0304 and cipher type 51 (`TLS_CIPHER_AES_GCM_128`) for the
  SHA-256 PSK, 52 (`TLS_CIPHER_AES_GCM_256`) for the SHA-384 PSK. The
  spike asks for the 4-byte `tls_crypto_info` header only, so no key
  leaves the kernel.
- `/proc/net/tls_stat` in the target's namespace: `TlsTxSw` and `TlsRxSw`
  each go up by 23 per target run (4 connects of 5 queues, 3 crafted
  clients). No error counter there changes (`TlsDecryptError` included).
- Both directions carry data: the ICResp and every response go out through
  kTLS TX, the ICReq, the Connect and 134 MB of fio writes per target run
  come in through kTLS RX, and `fio --verify` reads them back intact.

**Bytes s2n had buffered: there are none, and the kernel takes over what is
still in the socket.**

- `s2n_peek()` = 0 and `s2n_peek_buffered()` = 0 before the switch on every
  one of the 125 switched connections of the run. s2n reads one
  record at a time, so the host's first application record is never pulled
  into s2n.
- That record can already be in the socket when `TLS_RX` is set. The spike
  logs `FIONREAD` before and after the two calls:

  | Target | Unread before the switch | Connections |
  |---|---|---|
  | iotgt | 0 bytes | 18 |
  | iotgt | 150 bytes (the host's ICReq record: 128 + 22) | 4 |
  | iotgt | 1246 bytes (the crafted client's ICReq and Connect in one record) | 1 |
  | iotgt_late | 150 bytes | 20 |
  | iotgt_late | 1246 bytes | 2 |
  | iotgt_late | 0 bytes (the crafted client that sends nothing) | 1 |

  Every one of them went on to a correct ICReq exchange. So a record that
  arrived before the switch stays encrypted in the TCP receive queue, and
  the kernel decrypts it once `TLS_RX` is set. iotgt_late makes that the
  normal case on purpose (`IOTGT_TLS_SPIKE_PRE_KTLS_MS=200`), and its three
  success cases pass.
- If s2n did hold bytes, the calls would refuse (from the source,
  `s2n_ktls_validate` in `s2n_ktls.c`): `S2N_ERR_RECORD_STUFFER_NEEDS_DRAINING`
  for `out`, `header_in` or `in`, `S2N_ERR_KTLS_UNSUPPORTED_CONN` for
  `buffer_in`. Not provoked: it cannot happen while receive buffering is
  off, and it is off by default.
- Freeing the s2n connection after the switch sends nothing and does not
  close the fd (issue #17 saw the same without kTLS).
- The control thread's part runs on the kTLS socket as it is:
  `accept_handshake` and `read_connect` use Tokio's plain `read`/`write`.

## 2. The queue thread's receive paths on a kTLS socket

**All three work, unchanged.** Which ran is known from two independent
counts per target run: counters in `drive_recv` (logged when a connection
ends), and a tracefs histogram of `io_uring:io_uring_submit_req` by opcode
(fio in the guest uses io_uring too, but only READ and WRITE).

| Path | Target | How it was exercised | Evidence that it ran |
|---|---|---|---|
| Classic: single-shot `RECV` into the 64 KiB scratch buffer | iotgt, iotgt_late | the default (`--recv-buf-mb 0`) | 2997 receives, 83.5 MB; 3019 `IORING_OP_RECV` submitted |
| Direct tail: `RECVMSG` with `MSG_WAITALL`, scattered into the slot buffer | iotgt, iotgt_late | fio writes up to 128k go by R2T; an H2CData tail of 16 KiB or more takes this path | 976 direct tails, 51.1 MB; 979 `IORING_OP_RECVMSG` submitted (3 more are the read-back of section 3) |
| Buffer ring: multishot `RECV` from the connection's provided-buffer ring | iotgt_ring | `--recv-buf-mb 4`, and `IOTGT_TLS_SPIKE_ADMIN_RING=1` puts the admin queue on the ring too | 2366 ring chunks, 134.6 MB, 0 classic receives; only 22 `IORING_OP_RECV` submitted for 22 connections: one multishot arm each |

- The byte totals agree: 83.5 + 51.1 MB classic plus direct, 134.6 MB on
  the ring, for the same fio job.
- `fio --verify` passes in all three success cases of each target, so the
  bytes those paths delivered are right, for AES-128-GCM and AES-256-GCM.
- The direct tail is off in ring mode by design (`!reader.is_ring()`), so
  iotgt_ring shows 0 direct tails.
- Not looked at: whether the ring's in-place retention of a write payload
  happened, and what kTLS costs on it. That is the zero-copy receive
  question of issue #20.
- One thing is different from what the code comments expect of TCP: on the
  host's disconnect about a third of the receives end with **-EPIPE**, not
  with EOF (7 of 22 connections per target run, classic and ring alike; the
  others get EOF). From the source: `tls_rx_rec_wait()` returns `sk_err`
  before it looks at `RCV_SHUTDOWN`, and `tcp_reset()` sets EPIPE when the
  reset comes after the peer's FIN. It is harmless (the debug line
  `connection closed: Broken pipe`, then the normal teardown), but issue #6
  should not log it as an error. Whether plain TCP gives EOF in the same
  place was not run.

## 3. A non-data record

**The receive fails with -EIO (errno 5), for an alert and for a KeyUpdate
alike, on the classic `RECV`, on the multishot `RECV` and on the control
thread's `read`.** The existing error path then tears the connection down;
the target keeps serving.

The stock host cannot provoke it: its kernel sends no close_notify on
disconnect (every receive at a host disconnect ended with EOF or -EPIPE,
never -EIO; from the source, `nvme_tcp` has no `tls_handshake_close()`
call). So a crafted client does:
`openssl s_client -tls1_3 -psk_identity <host0's identity> -psk <key>`,
which completes the same PSK handshake with s2n. It sends an ICReq and a
Connect for the admin queue, gets the ICResp and the Connect response back
(152 bytes, so the connection is installed on a queue thread), and then
sends the record. The PSK goes to `s_client` on its command line and
nowhere else.

| Case | Record on the wire | Who was receiving | Result |
|---|---|---|---|
| alert | close_notify (19-byte record) after the Connect | admin queue thread, classic `RECV` (iotgt, iotgt_late) | `RECV into the scratch buffer failed: errno 5` |
| alert | the same | admin queue thread, multishot `RECV` on the ring (iotgt_ring) | `multishot RECV from the buffer ring failed: errno 5` |
| keyupdate | KeyUpdate (22-byte record; `s_client` command `k`) after the Connect | classic `RECV`, and multishot `RECV` | errno 5 on both; `TlsRxRekeyReceived` goes up by 1 |
| alert-early | close_notify right after the handshake, before any ICReq | control thread, Tokio `read` in `accept_handshake` | `connection setup failed: Input/output error (os error 5)` |

What the target does then:

- Queue thread: `recv_loop` returns the error, `run_queue` logs
  `connection closed: Input/output error (os error 5)` at debug level and
  runs the normal teardown. The send path ends `ok`, the socket is closed
  with a FIN, and no alert is sent back. After the KeyUpdate the client
  later sent its own close_notify into the closed socket and got an RST;
  `s_client` reports `unexpected eof while reading`. After the
  close_notify `s_client` exits 0.
- Control thread: the harness logs `connection setup failed` and closes.
- The process stays up and the next connect works (the three record cases
  run back to back, then sha256 connects and passes fio).
- The multishot receive ends with that CQE, as for any error.

**The record can be read afterwards with what the library has.** After the
-EIO the spike issues `iotgt::uring::ops::recvmsg_raw()` (the op behind the
direct tail; the caller owns the `msghdr`) with a control buffer and one
data byte, so its `MSG_WAITALL` is satisfied at once:

| After | 1st RECVMSG | 2nd RECVMSG |
|---|---|---|
| close_notify | res 1, cmsg `SOL_TLS`/`TLS_GET_RECORD_TYPE` = 21 (alert), byte 1 (level: warning) | res 1, type 21, byte 0 (close_notify), `MSG_EOR` |
| KeyUpdate | res 1, type 22 (handshake), byte 24 (KeyUpdate) | not issued |

The same on the classic and on the ring target. So the decrypted record
stays queued after the -EIO, and a transport that wants to tell a
close_notify from a real error can do it in its error path, on the fd it
already holds. The design (section 6.4) does not ask for this: it logs
that -EIO "may be a TLS alert or KeyUpdate" and closes.

Not provoked: a non-data record in the middle of a direct tail. That
`RECVMSG` passes no control buffer either, so -EIO is expected (from the
source, `tls_record_content_type()`), possibly after a short count.

## 4. The send path

**It works unchanged: the batched plain `SENDMSG` of `StreamSender`, with
`send_zc` off.**

| Target | PDUs staged | Gathers | Most PDUs in one gather | `IORING_OP_SENDMSG` submitted |
|---|---|---|---|---|
| iotgt | 6927 | 2945 | 15 | 2971 |
| iotgt_ring | 6920 | 2306 | 16 | 2335 |
| iotgt_late | 6688 | 2895 | 31 | 2918 |

- A gather is one vectored `SENDMSG` of several PDUs (responses, C2HData
  with the read payload referenced in place, R2Ts); the count comes from
  the staging closure in `send_loop`, the op count from the tracepoint. So
  batching happened on kTLS: about 2.3 to 3 PDUs per `SENDMSG`, up to 31
  in one.
- No send failed while a connection was up. Three send loops per target
  run ended with -EPIPE at the host's disconnect (the last response to a
  host that had already closed); the others ended `ok`.
- `fio --verify` reading back through this path passes for both suites.
- Zero-copy send was not run (issue #20). `send_zc=false` on every
  connection.

## 5. Is a change in the iotgt library needed?

**No.** With iotgt `v0.1.0` as pinned:

- receive: `StreamReader` in classic and in ring mode and
  `read_direct_vectored` work on a kTLS socket as they are;
- send: `StreamSender` with plain `SENDMSG` works as it is;
- a non-data record surfaces as -EIO from the op that was receiving, which
  is all the design needs to close the connection;
- reading the record type and the alert, should issue #6 want a better log
  line, is possible with the existing `ops::recvmsg_raw()` and a
  caller-owned `msghdr` with a control buffer (section 3).

So no issue was filed and no pull request opened in the iotgt repository,
and that repository was not modified.

What would need the library, and is not asked for by the design:

- sending a close_notify on teardown: a `SENDMSG` with a
  `SOL_TLS`/`TLS_SET_RECORD_TYPE` cmsg. `ops::sendmsg_raw()` takes a
  caller-owned `msghdr` too, so even that needs no new op. Not run;
- surviving a KeyUpdate (rekey with `setsockopt(TLS_RX)`), which the design
  rules out.

## For issue #6

- Call order: handshake, `ktls_enable_send`, `ktls_enable_recv`, free the
  s2n connection, then the existing ICReq path. No drain step.
- The -EIO log line wants the wording of design section 6.4. -EPIPE on the
  host's disconnect is normal on kTLS and should read as a close.
- A TLS-or-plaintext port's 8-byte check must run before s2n sees the
  socket (issue #17); nothing here changes that.

## Not done, not checked

- Zero-copy send and what the receive ring's retention costs on kTLS:
  issue #20.
- Digests (HDGST, DDGST) on top of TLS: the host did not ask for them.
- A non-data record during a direct tail, and a NewSessionTicket (s2n
  sends none; the target never receives one as a server).
- A full receive buffer or a short send on kTLS under load: the fio job is
  small (2 jobs, 16 MB each).
- Whether plain TCP gives EOF where kTLS gives -EPIPE at disconnect.
- The branch is not pushed.
