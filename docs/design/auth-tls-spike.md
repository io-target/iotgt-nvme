# Auth and TLS: TLS spike decision record

Status: spike finished, 2026-12-21. This is the decision record of the
TLS spike,
[issue #5](https://github.com/io-target/iotgt-nvme/issues/5) (its
tickets were issues #16 to #20, this record is issue #21). It checks
the TLS part of the design in [auth-tls.md](auth-tls.md), cited here
as "design 6.3", against a running system. Issue #6 is built from this
record. The facts behind the design are in
[auth-tls-research.md](auth-tls-research.md), cited as "research §N"
or by finding id (tls-15, ...).

The spike's code and working notes are on a throwaway branch
(section 8) that will be deleted. Nothing in this record depends on
it: every fact issue #6 needs is copied in here.

## 1. Verdict

**s2n-tls stays. The openssl fallback is not taken.**

The spec's rule was: s2n-tls stays unless it cannot complete the
success path with the Linux host's `tlshd`, or cannot give the host
the same outcome as kernel nvmet on a failure path. Neither happened:

- **Success path.** With an s2n-tls server on the accept path and the
  socket switched to kTLS, the stock Linux host connects with
  `nvme connect --tls`, the namespace appears and `fio --verify`
  passes, for a hash 01 PSK (SHA-256, AES-128-GCM) and for a hash 02
  PSK (SHA-384, AES-256-GCM) (3.2, 4.1).
- **Failure paths.** For an unknown identity, a wrong key and a
  plaintext host on a TLS-only port, the host got the same exit
  status, message, kernel log lines and controller state from the
  spike as from nvmet, in 11 of 11 connects per case and target (4.2).
  No difference in the host's outcome was found.
- **No change to the iotgt library was needed.** The queue thread's
  receive and send paths work on a kTLS socket as they are, with the
  pinned tag `v0.1.0` (3.3, 3.12). No iotgt issue or pull request
  exists for this spike.

One thing is different from what the design assumed: s2n-tls is used
through the raw `s2n-tls-sys` bindings, not through the safe `s2n-tls`
crate. With the crate's vendored build the safe API cannot do the kTLS
switch (3.2). That changes how issue #6 writes the handshake code, not
which library it uses. Section 6 lists this and the other corrections
to the design.

## 2. What was run

### 2.1 Setup

Every observation comes from VM runs of one script
(`testing/run_tls_spike.sh` on the spike branch), which needs only
virtme-ng. Host and target run in the same guest:

- The **host** is the stock Linux NVMe host: the guest kernel's
  `nvme-tcp`, nvme-cli, and a `tlshd` started by the script (3.6).
- The **target** runs in a network namespace of its own, reached over
  a veth pair. It is either kernel nvmet, with a second `tlshd` of its
  own, or the spike: the `iotgt-nvme` binary with the s2n-tls
  handshake and the kTLS switch added to the TCP accept path.
- The host asks for 4 I/O queues, so one `nvme connect` is 5 TCP
  connections and 5 TLS handshakes (the admin queue and 4 I/O queues).
- `fio --verify` means: 2 jobs, writes of 4 KiB to 128 KiB, crc32c
  verification, queue depth 16.

Versions in the guest: kernel 7.3.7-200.fc44, nvme-cli 2.16, libnvme
1.16.2, keyutils 1.6.3, ktls-utils 1.4.0 (`tlshd`), GnuTLS 3.8.14,
OpenSSL 3.5.9 (used only for a crafted client), tshark 4.6.10. The
target: s2n-tls and s2n-tls-sys 0.3.50 with aws-lc-sys 0.48.0, vendored
(built by cargo), and iotgt `v0.1.0`.

"Run" below means observed in such a VM run. **"From the source"**
means read from source code and not run: the kernel tree at v7.4-rc6,
the C sources inside `s2n-tls-sys` 0.3.50, and ktls-utils 1.4.0.

After each case the script searched every recorded file and the whole
kernel log for the keys (the interchange keys and the keyring payloads,
as hex and as base64; 19 strings, 26 with the non-root user's keyring)
and found none in any run. Key serials and PSK identities do appear;
a version 1 identity includes a digest of the key, which the host sends
in clear in its ClientHello.

No performance numbers were taken. Counts below say which code path
ran, not how fast it was.

### 2.2 Cases and targets

Each target was run against the same six cases:

| Case | Host's key | Expected |
|---|---|---|
| sha256 | `NVMe1R01 <hostnqn> <subsysnqn> <digest>`, named with `--tls-key` | connects |
| sha384 | `NVMe1R02 <hostnqn> <subsysnqn> <digest>`, named with `--tls-key` | connects |
| sha256-auto | plain `--tls`: the host's kernel finds the `NVMe1R01 ...` key in its `.nvme` keyring itself | connects |
| unknown-id | an `NVMe1R01 ...` identity for a host NQN the target has no key for | refused |
| wrong-key | `NVMe0R01 <hostnqn> <subsysnqn>`: the same identity on both sides, two different keys | refused |
| plaintext | no `--tls` | refused on a TLS-only port, served on a TLS-or-plaintext port |

The wrong-key case needs identity version 0: a version 1 identity ends
in a digest of the key, so a different key always has a different
identity.

Targets, by the names used below:

| Target | What it is |
|---|---|
| `nvmet` | kernel nvmet, port `tsas=tls1.3`, `treq=required` |
| `nvmet_opt` | kernel nvmet, `tsas=tls1.3`, `treq=not required` (TLS or plaintext) |
| `iotgt` | the spike, TLS-only port, PSK selection callback, classic receive |
| `iotgt_opt` | the spike, TLS-or-plaintext port |
| `iotgt_chello`, `iotgt_append`, `iotgt_safe` | the other PSK-selection mechanisms (3.1) |
| `iotgt_hrr`, `iotgt_hrr_chello` | an s2n policy that forces a HelloRetryRequest (3.6) |
| `iotgt_ring` | the spike with `--recv-buf-mb 4` (the receive ring) |
| `iotgt_late` | the spike waiting 200 ms between the handshake and the kTLS switch |
| `iotgt_nolink` | root-run spike that does not link `.nvme` into its process keyring (3.10) |
| `iotgt_fin`, `iotgt_hold` | the spike refusing a plaintext host with a FIN; keeping the socket open 12 s after a failed handshake (4.4) |
| `iotgt_zc`, `iotgt_zc_opt`, `iotgt_zc_tlsoff` | the spike with `--send-zc` (3.5) |
| `iotgt_nopad`, `iotgt_ring_nopad`, `iotgt_ring_opt` | `TLS_RX_EXPECT_NO_PAD`; the ring on a TLS-or-plaintext port (3.5) |
| `iotgt_user`, `iotgt_user_ml`, `iotgt_user_nolink` | the spike run by an ordinary user (3.11) |

### 2.3 Words used here

| Word | Meaning |
|---|---|
| PSK, kTLS, tlshd, nvmet, `treq`, `tsas` | as in research, "Words used here" |
| PSK identity | the name of a PSK, which is also the description of its key in a kernel keyring: `NVMe<version><R or G><hash> <hostnqn> <subsysnqn>[ <digest>]` (research §2.3). Hash 01 is SHA-256, 02 is SHA-384 |
| ICReq, ICResp | the first NVMe/TCP PDUs of a connection, 128 bytes each. With TLS they travel inside the TLS session |
| ClientHello, HelloRetryRequest | the first TLS handshake message of the client; the server's answer when the client offered no key share for the group the server wants, which costs one more round trip |
| possession | the kernel keyring term: a process possesses a key that it can reach from its session, process or thread keyring. A key's permissions have separate sets for the possessor and for the owner by uid |
| `@u`, `@s` | keyctl's names for the caller's user keyring and session keyring |
| classic receive, direct tail, receive ring | the queue thread's three receive paths: a single-shot `RECV` into a 64 KiB scratch buffer; a `RECVMSG` with `MSG_WAITALL` straight into the command's buffer for a large data tail; a multishot `RECV` from a provided-buffer ring (`--recv-buf-mb`) |
| blinding | s2n-tls's delay after a failed handshake, meant to hide timing differences |

## 3. Answers to the spec's questions

### 3.1 PSK selection

**All three s2n-tls mechanisms work. Use the PSK selection callback.**

Each was run for the six cases; all three completed the handshake for
sha256, sha384 and sha256-auto and refused the three failure cases.

| Mechanism | How | Result |
|---|---|---|
| PSK selection callback (`iotgt`) | `s2n_config_set_psk_selection_callback()`. s2n calls it with the identities of the ClientHello (`s2n_offered_psk_list_next`, `s2n_offered_psk_get_identity`). The callback looks the identity up in the keyring, appends that one PSK to the connection (`s2n_connection_append_psk`) and chooses it (`s2n_offered_psk_list_choose_psk`) | works. From the source: `choose_psk` only accepts a PSK that is already appended to the connection, so the callback is "look up, append, choose", not "return a key" |
| Client-hello callback (`iotgt_chello`) | `s2n_config_set_client_hello_cb()`. The callback reads the `pre_shared_key` extension (type 41) with `s2n_client_hello_get_extension_by_id`, parses the identity list itself and appends the PSK. s2n's default selection then picks it | works. From the source: the callback runs after the ClientHello is parsed and before its extensions are processed |
| Appended candidates (`iotgt_append`) | every `psk` key of the keyring is read and appended before `s2n_negotiate()` | works, with SHA-256 and SHA-384 PSKs in one list (3 keys in the run). It reads every key of the keyring for every connection |

The PSK selection callback gets the identity already parsed, touches
one key per connection, and is the hook s2n has for this purpose. The
client-hello callback is an equal second choice that needs about 20
lines of extension parsing.

Three things found on the way, each of which issue #6 must handle:

- **The callback runs twice after a HelloRetryRequest.** s2n calls the
  PSK selection callback again for the second ClientHello. Appending
  the PSK a second time fails (`S2N_ERR_INVALID_STATE`: a PSK is
  already chosen), the spike's callback then returned failure, and the
  handshake failed. Fix, run: call
  `choose_psk` first and go to the keyring only when that fails. The
  client-hello callback is called once and has no such case.
- **No PSK chosen means a certificate handshake.** For an unknown
  identity s2n does not fail on the PSK. It goes on as a certificate
  handshake and fails with `S2N_ERR_NO_VALID_SIGNATURE_SCHEME`,
  because the config has no certificate. The outcome is right (refused,
  no alert sent), but only as long as no certificate is ever loaded
  into the config.
- **A wrong key fails with `S2N_ERR_BAD_PSK_BINDER`**, also without an
  alert.

### 3.2 The kTLS switch

**The two `s2n-tls-sys` calls work, for both directions and both cipher
suites. s2n has buffered nothing, so there is no drain step.**

```text
s2n_negotiate(conn)                      until it succeeds
s2n_connection_ktls_enable_send(conn)
s2n_connection_ktls_enable_recv(conn)
s2n_connection_free(conn)
-> the existing accept_handshake, read_connect and run_queue
```

Evidence, from the run with 10 targets and 60 cases (125 switched
connections):

- Read back from the socket after the switch, on every connection:
  `TCP_ULP` is `tls`; `getsockopt(SOL_TLS, TLS_TX)` and `TLS_RX` give
  version 0x0304 and cipher type 51 (`TLS_CIPHER_AES_GCM_128`) for the
  SHA-256 PSK, 52 (`TLS_CIPHER_AES_GCM_256`) for the SHA-384 PSK. The
  spike asked only for the 4-byte header, so no key left the kernel.
- `/proc/net/tls_stat` in the target's namespace: `TlsTxSw` and
  `TlsRxSw` each rose by 23 per target run (4 connects of 5 queues plus
  3 crafted clients). No error counter changed, `TlsDecryptError`
  included.
- Both directions carried data: the ICResp and every response went out
  through kTLS, and the ICReq, the Connect and 134 MB of fio writes per
  target run came in through it and were read back intact.
- The control thread's part runs on the kTLS socket unchanged:
  `accept_handshake` and `read_connect` use Tokio's plain `read` and
  `write`.

**Bytes s2n had already buffered: none.**

- `s2n_peek()` and `s2n_peek_buffered()` returned 0 before the switch
  on all 125 connections. s2n reads one record at a time (as long as
  `s2n_connection_set_recv_buffering` is not turned on, which kTLS
  forbids anyway, from the source), so the host's first application
  record is never pulled into s2n.
- That record can already be in the socket when `TLS_RX` is set, and
  the kernel then decrypts it. Unread bytes in the socket (`FIONREAD`)
  before the switch: 0 on 18 connections of `iotgt`; 150 on 4 (the
  host's ICReq as one record: 128 bytes plus 5 of header, 1 of content
  type and 16 of tag); 1246 on 1 (a crafted client's ICReq and Connect
  in one record). `iotgt_late` makes this the normal case by waiting
  200 ms: 150 bytes on 20 connections, 1246 on 2. Every one of them
  went on to a correct ICReq exchange, and `iotgt_late` passed all
  three success cases.
- If s2n did hold bytes, the calls would refuse
  (`S2N_ERR_RECORD_STUFFER_NEEDS_DRAINING` or
  `S2N_ERR_KTLS_UNSUPPORTED_CONN`; from the source, not provoked).
- Freeing the s2n connection after the switch does not close the fd
  (run: the connection goes on to serve I/O). That the free sends
  nothing was seen in the capture of the handshake-only run, before
  the kTLS switch existed; after the switch it was not checked
  separately.
- When the handshake completed, s2n had read 1759 bytes (SHA-256) or
  1813 (SHA-384) and written 1313 or 1329.

**What the switch needs** (run unless marked):

- The `unstable-ktls` cargo feature on both s2n crates, and
  `s2n_config_ktls_enable_unsafe_tls13()` on the config. "Unsafe" is
  s2n's name for the rekey limit: the kernel cannot rekey here, and a
  KeyUpdate breaks the connection, which the design accepts.
- s2n must do the socket I/O itself. From the source, kTLS is refused
  with `S2N_ERR_KTLS_MANAGED_IO` unless the connection uses s2n's own
  fd I/O. The spike gives s2n the Tokio stream's fd with
  `s2n_connection_set_fd()` and calls `s2n_negotiate()` inside
  `TcpStream::try_io()`; s2n's blocked status says which direction to
  wait for. This works on the non-blocking socket as it is. s2n never
  blocked on write in any run.
- From the source, `s2n_ktls_validate` also wants: the handshake
  complete; `s2n_connection_free_handshake()` not called before the
  switch; an AES-GCM suite; no renegotiation callback; no connection
  serialization.
- The kernel `tls` module must be loaded (3.11 for who can load it).
- One s2n config for the process, built on first use with
  `s2n_config_new_minimal()` (which loads no trust store), and one
  `s2n_connection` per accepted socket.

**The safe `s2n-tls` crate cannot do this in a vendored build.**
`Connection::unstable_as_ptr()` and
`config::Builder::unstable_as_ptr()` exist only under
`#[cfg(s2n_tls_external_build)]`, which is set when `s2n-tls-sys` links
a libs2n built outside cargo. With the vendored build they are a
compile error. So the design's "two calls through `s2n-tls-sys`" on a
safe `Connection` is not possible, and neither is
`s2n_connection_set_fd` nor registering the PSK selection callback.
Run: `iotgt_safe` (the client-hello callback through the safe crate,
with I/O callbacks in place of the fd) completes the handshake and then
cannot switch; the connection is closed. On the way it needed two
workarounds: `poll_negotiate()` fails with `MissingWaker` until
`set_waker()` is called, and `ClientHello` has no extension getter, so
the raw message was copied out and parsed again. The spike therefore
owns the `s2n_connection` through `s2n-tls-sys`, about 15 calls in all.
The safe crate is used for one thing, `s2n_tls::init::init()`, which
runs `s2n_init()` once with the Rust allocator.

### 3.3 Receive on the queue thread

**All three receive paths work on a kTLS socket, unchanged. The library
does not need a receive with a control buffer.**

Which path ran is known from two independent counts per target run:
counters in the receive loop, and a tracefs histogram of
`io_uring:io_uring_submit_req` by opcode.

| Path | Target | Evidence that it ran |
|---|---|---|
| Classic receive | `iotgt`, `iotgt_late` | 2997 receives, 83.5 MB; 3019 `IORING_OP_RECV` submitted |
| Direct tail | `iotgt`, `iotgt_late` (fio writes up to 128 KiB go by R2T, and a data tail of 16 KiB or more takes this path) | 976 direct tails, 51.1 MB; 979 `IORING_OP_RECVMSG` submitted |
| Receive ring | `iotgt_ring`, with the admin queue on the ring too | 2366 ring chunks, 134.6 MB, 0 classic receives; 22 `IORING_OP_RECV` submitted for 22 connections, one multishot arm each |

- The byte totals agree: 83.5 + 51.1 MB classic plus direct, 134.6 MB
  on the ring, for the same fio job.
- `fio --verify` passed in all three success cases of each target, for
  AES-128-GCM and AES-256-GCM.
- The direct tail is off in ring mode by design, so `iotgt_ring` shows
  none.

One thing differs from what the code expects of plain TCP: **at the
host's disconnect about a third of the receives end with -EPIPE, not
with EOF** (7 of 22 connections per target run, classic and ring alike;
the others get EOF). From the source: `tls_rx_rec_wait()` returns the
socket error before it looks at the receive shutdown, and `tcp_reset()`
sets EPIPE when the reset comes after the peer's FIN. It is harmless:
the normal teardown runs. Three send loops per target run also ended
with -EPIPE there (the last response to a host that had already
closed). Whether plain TCP gives EOF in the same place was not run.

### 3.4 Non-data records

**The receive fails with -EIO (errno 5), for an alert and for a
KeyUpdate alike, on the classic `RECV`, on the multishot `RECV` and on
the control thread's `read`. The existing error path closes the
connection and the target keeps serving.** This confirms research
finding tls-15 on the running kernel.

The stock host cannot provoke it: its kernel sends no close_notify at
disconnect (every receive at a host disconnect ended with EOF or
-EPIPE, never -EIO). A crafted client did:
`openssl s_client -tls1_3 -psk_identity <identity> -psk <key>`, which
completes the same PSK handshake with s2n, sends an ICReq and an admin
Connect, gets the ICResp and the Connect response (152 bytes) and then
sends the record.

| Case | Record on the wire | Who was receiving | Result |
|---|---|---|---|
| alert | close_notify, a 19-byte record, after the Connect | admin queue thread, classic `RECV` (`iotgt`, `iotgt_late`) | `RECV` failed, errno 5 |
| alert | the same | admin queue thread, multishot `RECV` on the ring (`iotgt_ring`) | multishot `RECV` failed, errno 5; the multishot ends with that CQE |
| keyupdate | KeyUpdate, a 22-byte record, after the Connect | classic `RECV`, and multishot `RECV` | errno 5 on both; the kernel's `TlsRxRekeyReceived` counter rose by 1 |
| alert-early | close_notify right after the handshake, before any ICReq | control thread, Tokio `read` in `accept_handshake` | `connection setup failed: Input/output error (os error 5)` |

What the target does then (run): the queue thread logs `connection
closed: Input/output error (os error 5)` at debug level and runs the
normal teardown; the socket is closed with a FIN and no alert is sent
back. The process stays up: the three record cases ran back to back
and the next sha256 connect passed fio.

**The record can still be read afterwards**, with what the library
already has. After the -EIO the spike issued the library's
`ops::recvmsg_raw()` (the op behind the direct tail) with a control
buffer and one data byte:

| After | 1st `RECVMSG` | 2nd `RECVMSG` |
|---|---|---|
| close_notify | 1 byte; cmsg `SOL_TLS`/`TLS_GET_RECORD_TYPE` = 21 (alert); the byte is 1 (level: warning) | 1 byte, type 21; the byte is 0 (close_notify); `MSG_EOR` |
| KeyUpdate | 1 byte; type 22 (handshake); the byte is 24 (KeyUpdate) | not issued |

So the decrypted record stays queued after the -EIO, and a transport
that wants to tell a close_notify from a real error can do it in its
error path on the fd it already holds. The design does not ask for
this: it logs that -EIO "may be a TLS alert or KeyUpdate" and closes.

Not provoked: a non-data record in the middle of a direct tail. From
the source, that `RECVMSG` passes no control buffer either, so -EIO is
expected, possibly after a short count.

**Do the session keys change during a connection?** Not with the Linux
host. This was read from the kernel source at v7.4-rc6 after the
spike, not run:

| Question | Answer from the source |
|---|---|
| Does the Linux host send a KeyUpdate? | No. Nothing in `drivers/nvme/host/tcp.c` or `net/handshake/` sends one |
| What does the Linux host do when it receives one? | It logs "TLS KeyUpdate is not supported" and fails the receive with -EKEYEXPIRED (`nvme_tcp_consume_tls_record()`) |
| What does nvmet do when it receives one? | It has no code for it either: the record is logged as unhandled (`nvmet_tcp_tls_record_ok()`), and the kernel's kTLS then stops decrypting until new keys are set, which nvmet never does |
| Can user space rekey a kTLS socket? | Yes, since Linux 6.14: after a KeyUpdate, reads fail with -EKEYEXPIRED until the new key is set with `TLS_RX`; `TLS_TX` takes a new send key the same way (`Documentation/networking/tls.rst`, "TLS 1.3 Key Updates") |
| Does the kernel limit how many records one key protects? | No. It only aborts when the 64-bit record sequence number wraps (`net/tls/tls.h`) |

So closing on a KeyUpdate matches what kernel nvmet and the Linux host
do to each other, and with a Linux host the keys of a connection last
until it ends. RFC 8446 section 5.5 advises a new AES-GCM key after
about 24 million full-size records (roughly 380 GB in one direction);
neither Linux side acts on that. Supporting KeyUpdate in the target
would be possible on Linux 6.14 or later without s2n-tls (derive the
next traffic secret, set it with `TLS_RX` or `TLS_TX`), but only a
non-Linux host would use it. The host handling above is from v7.4-rc6;
the spike's guest ran 7.3.7, where it was not checked.

### 3.5 Zero-copy

| Path | On a kTLS socket | Cost |
|---|---|---|
| Zero-copy send, `--send-zc` (`SEND_ZC`, `SENDMSG_ZC`) | **fails** with -EOPNOTSUPP (errno 95). It does not fall back to copying | none once it is off for the TLS connection |
| Receive ring, `--recv-buf-mb` (payloads kept in place in the ring) | **works**, at the same rate as on plain TCP | one copy inside the kernel per record, unless `TLS_RX_EXPECT_NO_PAD` is set |

**Zero-copy send.** With `--send-zc` the library's sender sends a
batch zero-copy when its PDUs carry 12288 bytes of payload or more on
average: first a vectored fixed-buffer `SEND_ZC`, and when that is
refused a plain `SENDMSG_ZC`. Smaller batches go out with `SENDMSG`.
`iotgt_zc`, the three success cases (15 connections):

- The connect works: every response of the bring-up is under the
  threshold and goes out with `SENDMSG` (159 `SENDMSG` ops).
- The first batch at the threshold is refused: `SEND_ZC` and then
  `SENDMSG_ZC`, once each per case, all six with -EOPNOTSUPP. Nothing
  is sent, and the connection is closed. No zero-copy batch was ever
  sent.
- The host: within a second of `new ctrl` its own reads of the new
  namespace hit this. It logs `starting error recovery` and
  `Reconnecting in 10 seconds...`; the reconnect works and the next
  large read fails the same way. Eight 128 KiB direct reads got no
  answer in 8 s, in all three cases. `nvme disconnect` ends it. The
  target stays up.
- From the source: `io_send_zc_prep()` always adds `MSG_ZEROCOPY`, and
  `tls_sw_sendmsg()` returns -EOPNOTSUPP for any flag outside its list
  before it touches the data. So research finding tls-20 holds on the
  running kernel. The library's sender goes on by copy only for ENOMEM
  and ENOBUFS and returns EOPNOTSUPP as the send error.
- All six notification CQEs carry `IORING_NOTIF_USAGE_ZC_COPIED`. That
  is not a copy: from the source, the kernel sets the flag when an op
  used no zero-copy at all, and here the op sent nothing.

**Turning it off per connection is enough.** Each connection already
has its own `send_zc` flag, set in the TCP transport's `handshake`,
which knows whether it did a TLS handshake. `iotgt_zc_tlsoff`, one
TLS-or-plaintext port with `--send-zc`:

| Connections | `send_zc` | Result |
|---|---|---|
| TLS (15, three cases) | false | connected, `fio --verify` pass; 5138 PDUs in 2477 `SENDMSG` batches |
| plaintext (5, one case) | true | connected, `fio --verify` pass; 128 zero-copy batches, 133 `SEND_ZC` ops |

The host saw the same from `iotgt_zc_tlsoff` as from `nvmet_opt` in all
six cases. No library change is needed.

**The receive ring.** In ring mode a write payload that lies whole in
one sub-buffer of the ring is retained: the command's data points at
the bytes in the ring and is never copied into a command buffer. A
payload that would run past the end of a sub-buffer is copied.
`iotgt_ring_opt`, one port, the same fio job over TLS and in plaintext:

| Socket | Connections | Write payloads | Retained in the ring | Copied |
|---|---|---|---|---|
| kTLS (three cases) | 15 | 1476, 100.7 MB | 1428, 96.3 MB (95.7 %) | 48, 4.3 MB |
| plain TCP (one case) | 5 | 492, 33.6 MB | 476, 32.1 MB (95.7 %) | 16, 1.4 MB |

All of it came in through the ring (0 classic receives, 0 direct
tails), and `fio --verify` passed in all four cases. Retention is
decided in userspace from where the payload starts in the sub-buffer,
so the transport under the socket does not enter into it. On the
TLS-only `iotgt_ring`: 1904 of 1968 payloads retained, 128.3 of
134.2 MB.

**What kTLS costs on receive, and `TLS_RX_EXPECT_NO_PAD`.** From the
source (`tls_sw_recvmsg()`): the kernel decrypts a record straight
into the receiver's buffer only when the socket is marked zero-copy
capable, and for TLS 1.3 that needs
`setsockopt(SOL_TLS, TLS_RX_EXPECT_NO_PAD, 1)`, because the content
type is the last byte of the record and padding may come before it.
Without the option every record is decrypted into a clear-text buffer
of its own and then copied. With it the kernel decrypts in place and
repeats the work only for a record that turns out to be padded.

Run: a kprobe on `alloc_skb_with_frags()`, where the clear-text buffer
comes from, counted per calling task, for the same fio job over 15
kTLS connections. The list showed the 8 busiest tasks, so a thread
with fewer calls than the eighth is missing from a sum.

| Target | `TLS_RX_EXPECT_NO_PAD` | Calls by the target's I/O threads |
|---|---|---|
| `iotgt_ring_opt` (ring) | off | 10625 |
| `iotgt_ring_nopad` (ring) | on; reads back 1 on every connection | 40 |
| `iotgt_zc_tlsoff`, `iotgt_user_ml` (classic) | off | 10667, 10715 |
| `iotgt_nopad` (classic) | on | 869 |

- With the option, retention was the same (1428 of 1476 payloads),
  `fio --verify` passed for both suites, and the kernel counters
  `TlsDecryptRetry`, `TlsRxNoPadViolation` and `TlsDecryptError` did
  not move: the Linux host sends no padding.
- The classic receive keeps about 870 allocations. The reason given is
  from the source, not traced: a record that does not fit in what is
  left of the 64 KiB scratch buffer cannot be decrypted in place.
- The option also removes the copy for the classic receive and the
  direct tail. It is one `setsockopt` after the switch, needs no
  privilege and no library change. s2n-tls does not set it.
- From the source: a host that does pad costs a second decrypt of
  those records, not an error.

The io_uring zero-copy receive op (`IORING_OP_RECV_ZC`) is a different
thing. Neither the target nor the library uses it, and by research
finding tls-19 it refuses a kTLS socket.

One limit of the setup: on the guest's veth pair every zero-copy send
is copied by the kernel on the way, with or without TLS (the plaintext
host on `iotgt_zc_opt`: 168 `SEND_ZC` ops, all 168 notifications report
a copy). So this guest cannot show a zero-copy send that stays
zero-copy.

### 3.6 tlshd

**What it offers** (run: tlshd's log at `loglevel=1`, and the
ClientHello captured with tcpdump and decoded with tshark; the same on
all 5 connections of a connect):

| Field | SHA-256 PSK (32-byte key) | SHA-384 PSK |
|---|---|---|
| Cipher suites, in order | `TLS_AES_128_GCM_SHA256` (0x1301), `TLS_AES_128_CCM_SHA256` (0x1304), and two TLS 1.2 PSK suites (0x00aa, 0xc0a6) | `TLS_AES_256_GCM_SHA384` (0x1302), `TLS_CHACHA20_POLY1305_SHA256` (0x1303), and three TLS 1.2 PSK suites (0x00ab, 0xccad, 0xccac) |
| supported_versions | TLS 1.3 only | the same |
| supported_groups, in order | X25519MLKEM768 (0x11ec), SecP256r1MLKEM768 (0x11eb), SecP384r1MLKEM1024 (0x11ed), x25519, secp256r1, x448, secp521r1, secp384r1, ffdhe2048 to ffdhe8192 | the same |
| key_share | **X25519MLKEM768 (1216 bytes) and secp256r1 (65 bytes)** | the same |
| psk_key_exchange_modes | `psk_dhe_ke` only | the same |
| pre_shared_key | one identity, the raw NVMe identity string | the same |

- The ClientHello is about 1.7 kB (1695 bytes for SHA-256, 1733 for
  SHA-384) because of the post-quantum key share.
- The TLS 1.2 suites are dead entries: only TLS 1.3 is in
  supported_versions.
- With a SHA-384 PSK tlshd also offers `TLS_CHACHA20_POLY1305_SHA256`,
  a SHA-256 suite that cannot be used with that PSK. The server must
  pick `TLS_AES_256_GCM_SHA384` for hash 02.
- GnuTLS sends the extensions in a different order each time.
- tlshd's GnuTLS priority strings: for a SHA-256 PSK
  `...:+VERS-TLS1.3:%NO_TICKETS:-CIPHER-ALL:+AES-128-GCM:+AES-128-CCM:+DHE-PSK:+ECDHE-PSK`,
  for a SHA-384 PSK the same with `+AES-256-GCM:+CHACHA20-POLY1305`.
  The key payload in the keyring was 32 bytes for a hash 01 key (run).
  The hash 02 length was not measured; from the source tlshd picks its
  SHA-384 list for a 48-byte key, and that list is what the SHA-384
  case offered.

**What was negotiated, and HelloRetryRequest.** No HelloRetryRequest
occurs with the spike's s2n policy, the same as with nvmet's tlshd:

| PSK | Cipher suite | Key-share group | HelloRetryRequest |
|---|---|---|---|
| SHA-256 (`NVMe1R01 ...`) | `TLS_AES_128_GCM_SHA256` | X25519MLKEM768 | no |
| SHA-384 (`NVMe1R02 ...`) | `TLS_AES_256_GCM_SHA384` | X25519MLKEM768 | no |

- Seen both from s2n and on the wire (one ClientHello, one
  ServerHello, selected PSK index 0).
- The policy is the existing s2n security policy
  `ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09`, which is exactly the
  design's list (from the source): TLS 1.3 only;
  `TLS_AES_128_GCM_SHA256` and `TLS_AES_256_GCM_SHA384` only; groups
  X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, then
  secp256r1, secp384r1, secp521r1. ML-KEM needs no cargo feature with
  the vendored AWS-LC. Because the policy has no ChaCha20 suite, s2n
  picked `TLS_AES_256_GCM_SHA384` for the SHA-384 PSK without help.
- A server that accepts X25519MLKEM768 or secp256r1 needs no
  HelloRetryRequest. One that insists on x25519 or secp384r1 must send
  one: both are in supported_groups but have no key share.
- **tlshd accepts a HelloRetryRequest** (run, `iotgt_hrr` and
  `iotgt_hrr_chello`, with s2n policy `20250211`, which has only
  `TLS_AES_256_GCM_SHA384` and only secp384r1): HelloRetryRequest
  (93 bytes), a second ClientHello (545 bytes, key share secp384r1
  only), ServerHello, and the handshake completes on both ends; the
  host then connects and passes fio. A SHA-256 PSK is refused under
  that policy (`S2N_ERR_CIPHER_NOT_SUPPORTED`), as expected.

**Starting it in the guest and knowing it is ready.**

- The guest has no systemd: PID 1 is `virtme-ng-init`, and
  `systemctl` says "System has not been booted with systemd". The
  script starts `tlshd` itself.
- Config, written by the script and passed with `-c`:

  ```ini
  [debug]
  loglevel=1
  tls=0
  nl=0

  [authenticate]
  ```

  `tls`, the GnuTLS debug level, stays 0 on purpose: what GnuTLS
  prints at high levels was not checked for key material.
- Start: `tlshd -s -c <config> >log 2>&1 &` (`-s` copies the log to
  stderr).
- **Readiness: wait for the line `Kernel capabilities: session_tags=...
  remote_peerids=...` in that log.** From the source: tlshd joins the
  `tlshd` multicast group of the `handshake` netlink family and only
  then logs that line, at notice level (so it should not depend on
  `loglevel`; only `loglevel=1` was run). Run: the line appeared
  within about 200 ms, and no connect in any run failed with -3
  (ESRCH, "no tlshd listening") after this wait.
- **Two tlshd processes are needed to test nvmet's failure cases in one
  guest.** From the source: tlshd's server side finds the PSK by
  searching its session keyring, and each handshake links the request's
  keyring into it. A tlshd that serves both ends, or that can reach the
  host's keyring, finds the host's key for the target, and an "unknown
  identity" is then known. So the target runs in its own network
  namespace (the handshake netlink family is per namespace), and
  nvmet's tlshd is started with `keyctl session <name> tlshd ...`, so
  its session keyring holds `.nvme` and not the host's keyring. The
  nvmet listener is born
  in the namespace of the process that writes the port's subsystem
  symlink. **A target that does its own handshake needs no tlshd on
  its side**; only the host's stays.
- tlshd logs a failed reverse lookup of the peer address once per
  handshake in the guest. Harmless.

### 3.7 Handshake time and deadline

**A handshake takes 7 to 18 ms, of which s2n is about 1 ms. The spike
used a 10 s deadline, and nothing argues for another value.**

Run, 17 handshakes in two runs:

| | Host kernel, start to done | Target, accept to done | Inside `s2n_negotiate()` |
|---|---|---|---|
| first handshake of a target process | 40 to 116 ms | 37 to 59 ms (130 to 195 ms in three earlier runs) | 0.4 to 7.7 ms |
| later handshakes | 7 to 18 ms | 7 to 18 ms | 0.3 to 1.5 ms |
| with a HelloRetryRequest (2 handshakes) | 9 and 38 ms | 8 and 38 ms | 1.4 and 1.7 ms |

- The time inside `s2n_negotiate()` is how long the control thread is
  busy: 2 or 3 calls per handshake, 4 with a HelloRetryRequest. The
  rest is waiting for the host (its netlink upcall, tlshd's fork,
  GnuTLS), during which the control thread is free.
- nvmet's tlshd in the same runs: 93 ms for the first handshake, then
  9 to 13 ms. A whole `nvme connect` (5 handshakes plus the NVMe
  connect) took 0.15 to 0.28 s against nvmet. The slow first handshake
  is there against both targets and was not looked into.
- 10 s is the host's `nvme_tcp.tls_handshake_timeout` and, from the
  source (`drivers/nvme/target/tcp.c`), the default of nvmet's
  `tls_handshake_timeout`. Run: a client that
  connects to a TLS-only port and sends nothing is closed with a FIN
  after 10.04 s by nvmet and after 10.00 s by the spike.

**s2n's blinding must be turned off.** From the source: by default
s2n sleeps 10 to 30 s inside `s2n_negotiate()` when a handshake fails,
which would stall the control thread on every wrong key. The spike
sets `S2N_SELF_SERVICE_BLINDING`; run: failures then return at once
(7 to 35 ms in the failure cases, the same as a success). Closing at
once is also what gives the host nvmet's result (4.4).

### 3.8 Build

| Command | Result |
|---|---|
| `cargo +1.91.0 check` (default features: `rdma`, `tls`) | builds |
| `cargo +1.91.0 build --no-default-features` | builds; the dependency tree has no s2n or aws-lc crate |
| `cargo +1.88.0 build --no-default-features` | builds (the optional crates are not compiled) |
| `cargo +1.88.0 check` (default features) | fails: `s2n-tls-sys@0.3.50 requires rustc 1.91` |
| `cargo build --release`, `cargo test` (toolchain 1.98) | builds; every test passes |

- The cargo feature is `tls` (`dep:s2n-tls`, `dep:s2n-tls-sys`), on by
  default. Both crates are built with `unstable-ktls`.
- `rust-version` was left at 1.88 on the spike branch. As long as it
  is, cargo's resolver prefers s2n-tls 0.3.38 (MSRV 1.84), so the
  dependency must ask for `0.3.50` explicitly.
- s2n and AWS-LC are C, built by cargo with the system C compiler.
  The first debug build of the new crates took 43 s. Nothing had to be
  installed for it on a machine that already builds the `rdma`
  feature.

### 3.9 Plaintext detection by the first 8 bytes

**It works as the design has it: the first 8 bytes tell an ICReq from
a ClientHello on the accept path, read with `MSG_PEEK` before s2n sees
the socket, and both branches then run unchanged.**

How the spike does it:

- `SO_RCVLOWAT` is set to 8, the socket is waited on for readability,
  then `recv(8, MSG_PEEK | MSG_DONTWAIT)`, and `SO_RCVLOWAT` goes back
  to 1. With the low-water mark at 8 the socket only turns readable
  when 8 bytes are there or the peer has closed, so a short first
  segment costs no wakeups and no polling loop, and the control thread
  is not held.
- A 10 s deadline. Fewer than 8 bytes by then, or a close before
  them: the connection is closed.
- The bytes stay in the socket: the plaintext path reads its ICReq as
  usual, and s2n reads its ClientHello as usual.
- ICReq: type 0, hlen 128, plen 128, that is `00 00 80 00 80 00 00 00`
  (the three fields nvmet checks). ClientHello: content type 22,
  record version 3.x, handshake type 1, that is `16 03 01 ll ll 01 ...`
  (seen from tlshd and from OpenSSL). Anything else goes to s2n, as
  the design says.

Tried, each at least once:

| First bytes | TLS-only (`iotgt`) | TLS-or-plaintext (`iotgt_opt`) |
|---|---|---|
| ICReq from the stock host | recognised, refused at once | recognised on all 5 connections; plaintext; controller, namespace, `fio --verify` pass; no `tls_mode` attribute |
| ClientHello from the stock host (SHA-256 and SHA-384 PSKs) | recognised; handshake, kTLS, fio pass | the same, `tls_mode=tls` |
| ClientHello from `openssl s_client` | recognised; handshake, ICResp and Connect response | the same |
| unknown identity, wrong key | refused, -110 | refused, -110 |

**The check is needed on a TLS-only port too.** Without it s2n takes
the ICReq for a record header and waits for more bytes, so the
plaintext host waited 10.1 s for the refusal where nvmet answers in
0.15 s (run, before the check existed). With the check the spike finds
the ICReq 5 to 50 µs after it starts waiting and drops the connection
with the 128 bytes unread. A close with unread data makes the kernel
send an RST, which is also what nvmet's close does. The design (6.3)
has `TLS-only -> tls()` with no check.

**A short or slow first segment** (a crafted client; each row run once
per target):

| Client sends | `nvmet` (required) | `nvmet_opt` (not required) | `iotgt` (TLS-only) | `iotgt_opt` (TLS or plaintext) |
|---|---|---|---|---|
| nothing, for 13 s | FIN after 10.04 s | still open after 13 s; a second client that sent a whole ICReq 2 s in got no answer in 5 s | FIN after 10.00 s | FIN after 10.00 s; the second client got its ICResp at once |
| 4 bytes of an ICReq, then nothing | FIN after 10.04 s | still open after 13 s, taken as plaintext; the other 124 bytes then get an ICResp | closed after 10.00 s | closed after 10.00 s |
| 4 bytes of an ICReq, 1 s, the rest | RST at once after the rest | ICResp | refused at once after the rest | ICResp |
| a ClientHello, whole | handshake completes | handshake completes | handshake completes | handshake completes |
| 4 bytes of a ClientHello, 1 s, the rest | handshake completes | **fails**: taken as plaintext, `unexpected pdu type 22`, closed | handshake completes | handshake completes |
| 16 bytes of 0xff | RST after 0.05 s | RST after 0.03 s | FIN after 10.00 s (s2n waits for the rest of a record) | FIN after 10.00 s |

This confirms by a run what the design expected from the source
(design 5.3, "Plaintext detection"): nvmet's peek blocks its accept
work without a deadline until a first byte arrives, and other
connections wait behind it; and nvmet takes fewer than 8 bytes as
plaintext, so a slow ICReq works by luck and a slow ClientHello fails.
The spike waits for 8 bytes, holds nothing up, and decides right both
times. The stock host cannot run into any of this: it sends the ICReq
or the ClientHello in one write.

### 3.10 The PSK from the keyring

**A PSK read from the keyring by the offered identity is the key
`tlshd` uses.** The spike looks the identity up with `KEYCTL_SEARCH`
for a `psk` key and reads it with `KEYCTL_READ`, per handshake, and
the handshake with the host's tlshd completes for hash 01 and hash 02
keys that nvme-cli inserted. iotgt does not have to reproduce
nvme-cli's key derivation.

**Reading a key needs possession, not only root.** A key nvme-cli 2.16
inserts has permissions `3b010000`: view, read, search, link and
setattr for its possessor, only "view" for its owner by uid. So
`KEYCTL_READ` by uid 0 fails with EACCES unless the key can be reached
from one of the process's own keyrings.

- Run, `iotgt_nolink` (root, in a session keyring of its own):
  `KEYCTL_SEARCH` in `.nvme` finds the key and the read fails with
  `Permission denied (os error 13)`.
- The fix: link `.nvme` into the process keyring once
  (`KEYCTL_LINK` to `KEY_SPEC_PROCESS_KEYRING`), which uid 0 may do.
  Then search and read work. tlshd gets the same from the kernel,
  which links the request's keyring into tlshd's process keyring.
- For root, `.nvme` is found by name in `/proc/keys`, the way keyutils
  does it. A non-root target needs a different lookup (3.11).

### 3.11 A non-root target

**A non-root keyring works.** An ordinary user (uid 1000, no
capability, no supplementary group) put PSKs into a keyring of its own
with nvme-cli, and the spike, run as that user, found and read them:
the stock host connected and passed `fio --verify` for a SHA-256 and a
SHA-384 PSK, and the three failure cases were refused as from nvmet
(`iotgt_user`; "the host saw the same" in all six cases). It needs
three things.

**1. The keyring goes into the user keyring.**
`keyctl newring <name> @u`. There it outlives the processes that made
and filled it and is found by any later process of that uid. A keyring
made in a session keyring is gone when the session ends.

**2. nvme-cli runs in a session keyring that holds `@u`.**

```sh
keyctl newring <name> @u                 # once
# then, in a session keyring that holds @u:
nvme gen-tls-key   --keyring=<name> --hostnqn=<h> --subsysnqn=<s> --hmac=1 --identity=1 --insert
nvme check-tls-key --keyring=<name> --hostnqn=<h> --subsysnqn=<s> --identity=1 --keydata=<interchange key> --insert
```

Run, the same `gen-tls-key --insert` under three session keyrings:

| Session keyring of the nvme-cli process | Result |
|---|---|
| none | `Failed to insert key, error 13` |
| a new one that does not hold `@u` | `Failed to insert key, error 13` |
| a new one with `@u` linked (`keyctl session - sh -c 'keyctl link @u @s && exec nvme ...'`) | `Inserted TLS key <serial>` |

The reason is possession. A keyring made with `keyctl newring` has
permissions `3f010000`: everything for its possessor, only "view" for
its owner by uid. Adding a key needs "write", so the process must
reach the keyring from its session keyring. From the source: nvme-cli
links the keyring into "the session keyring" before it adds the key,
and with no session keyring that makes the kernel install a new, empty
one, from which the keyring is out of reach. A login session has what
is needed: `pam_keyinit` gives it a session keyring that holds the
user keyring (seen in a login shell on the development machine; no
login session was run in the guest).

**3. The target takes possession by two links.**

1. `KEYCTL_SEARCH` in `KEY_SPEC_USER_KEYRING` for a `keyring` called
   `<name>`. This finds only a keyring under the caller's own `@u`.
2. `KEYCTL_LINK` of `@u` into the process keyring. `@u` grants its
   owner every permission by uid, so this always works.
3. `KEYCTL_LINK` of the named keyring into the process keyring, which
   is allowed now that the keyring is possessed through `@u`. Then
   `@u` is unlinked again.
4. Per handshake, as for root: `KEYCTL_SEARCH` for the `psk` key by
   the offered identity, then `KEYCTL_READ`.

When the search in `@u` finds nothing, the spike falls back to the
name lookup in `/proc/keys` and the single link, which is the `.nvme`
path of 3.10. This does not depend on the session keyring the target
is started in: the run starts it in a new session keyring without
`@u`, which is what a systemd service gets by default
(`KeyringMode=private`; not run under systemd). Without the links
(`iotgt_user_nolink`) the lookup fails with `Permission denied
(os error 13)` for every identity, every TLS case is refused, and the
host sees -110 as for an unknown identity.

Also seen:

- **Root cannot use the user's keyring from outside.** As uid 0 the
  keyring is not listed in `/proc/keys` and a read of one of its keys
  gives `Permission denied`. A root-run target must be given the keys
  in `.nvme` or in a keyring of root's.
- **The user cannot see `.nvme`** (its permissions are `1f1f0000`,
  owner uid 0), so the default of `--tls-keyring` can only fail for a
  non-root target.
- **Keyring names are not unique.** Any user can make a keyring with
  any name, and `/proc/keys` lists every one the caller may view. The
  search in `@u` cannot pick up another user's keyring; a lookup by
  name in `/proc/keys` could, if that user had opened its permissions.
- From the source and the documentation, not run: keys do not survive
  a reboot, the same as in `.nvme`; and a non-root user's keys are
  limited by `/proc/sys/kernel/keys/maxkeys` (200) and `maxbytes`
  (20000), which is roughly 80 to 100 PSKs per user by default.

**What else a non-root target cannot do by itself** (run, the same
user):

| Thing | Without root | What it takes |
|---|---|---|
| The `psk` key type | `add_key: No such device` until the `nvme-keyring` module is loaded. A user cannot load it, and the kernel does not load a key type on demand | root loads `nvme-keyring` once. It comes with `nvme-tcp` or `nvmet-tcp` on a machine that uses them |
| kTLS, `setsockopt(TCP_ULP, "tls")` | ENOENT as long as the `tls` module is not loaded. From the source, the kernel loads a ULP on demand only for a caller with `CAP_NET_ADMIN`. The same call as uid 0 loaded the module, and then it worked for uid 1000 | root loads `tls` once. With the module there the switch itself (`TCP_ULP`, `TLS_TX`, `TLS_RX`, `TLS_RX_EXPECT_NO_PAD`) needs no privilege: `iotgt_user` switched all 15 connections |
| The backing block device | the loop device belongs to root | the script gave it to the user. A file the user owns needs nothing |
| The port | 4420 binds (`ip_unprivileged_port_start` is 1024) | nothing |
| The control socket | the target exits at startup with `Permission denied`: the default path is in `$XDG_RUNTIME_DIR`, and the guest's environment had root's | `--control-socket <a path the user owns>`; a real login has the user's own `XDG_RUNTIME_DIR` |
| Fixed buffers for backend I/O | with the default `RLIMIT_MEMLOCK` (8 MiB in the guest) the buffer registration is refused, the target logs `fixed-buffer table full; disk IO on plain readv/writev` and does its backend I/O with `READV`/`WRITEV`. It works: `fio --verify` passes | with the limit lifted (`iotgt_user_ml`) it is back on `READV_FIXED`/`WRITEV_FIXED`. io_uring charges registered buffers to the limit for a user without `CAP_IPC_LOCK` |
| CPU pinning | works | nothing |

### 3.12 The send path and the iotgt library

**The send path works unchanged: the library's batched plain
`SENDMSG`, with zero-copy send off.** Run:

| Target | PDUs staged | Batches | Most PDUs in one batch | `IORING_OP_SENDMSG` submitted |
|---|---|---|---|---|
| `iotgt` | 6927 | 2945 | 15 | 2971 |
| `iotgt_ring` | 6920 | 2306 | 16 | 2335 |
| `iotgt_late` | 6688 | 2895 | 31 | 2918 |

A batch is one vectored `SENDMSG` of several PDUs. So batching
happened on kTLS: about 2.3 to 3 PDUs per `SENDMSG`. No send failed
while a connection was up, and `fio --verify` reading back through
this path passed for both suites.

**No change in the iotgt library is needed**, with `v0.1.0` as pinned:

- receive: the stream reader in classic and in ring mode and the
  direct tail work on a kTLS socket as they are (3.3);
- send: the stream sender with plain `SENDMSG` works as it is;
- a non-data record surfaces as -EIO from the op that was receiving,
  which is all the design needs to close the connection (3.4);
- zero-copy send is turned off by a flag the connection already has
  (3.5);
- reading the record type, should issue #6 want a better log line, is
  possible with the existing `ops::recvmsg_raw()` (3.4).

So no issue was filed and no pull request opened in the iotgt
repository. Two things would use the library's raw ops and are not
asked for by the design: sending a close_notify at teardown (a
`SENDMSG` with a `TLS_SET_RECORD_TYPE` cmsg through
`ops::sendmsg_raw()`; not run), and surviving a KeyUpdate, which the
design rules out.

## 4. What the host saw: nvmet against the spike

"The host saw" means: `nvme connect`'s exit status and message,
whether a controller and a namespace exist one second later, the
`fio --verify` result, and the host's kernel log lines. The script
compares exactly these between two targets. The `start TLS` and
`handshake done` log lines are `dev_dbg`, turned on by the script with
dynamic debug; without it only the other lines show.

### 4.1 Success cases

sha256, sha384 and sha256-auto, TLS-only port. The host saw the same
from nvmet and from the spike (the controller id is normalized, and
both targets grant 4 I/O queues).

| | nvmet | Spike |
|---|---|---|
| `nvme connect` | exit 0, `connecting to device: nvme0` | the same |
| Controller | yes; `tls_mode=tls`, `tls_key` set | the same |
| Namespace | yes | the same |
| `fio --verify` | pass | pass |
| Host kernel log | for queue 0 and then queues 1 to 4: `queue N: start TLS with key <serial>`, `queue N: TLS handshake done, key <serial>, status 0`, `queue N: TLS handshake complete`; also `creating 4 I/O queues.`, `mapped 4/0/0 default/read/poll queues.`, `new ctrl: NQN "...", addr <addr>, hostnqn: ...` | the same lines |
| Host tlshd | `Session description: (TLS1.3)--(AES-128-GCM)` or `(AES-256-GCM)`, `Handshake request succeeded`, once per queue | the same |
| On the wire | ClientHello, then ServerHello and ChangeCipherSpec (1227 bytes), then encrypted records | ClientHello, then ServerHello (1221 bytes), a ChangeCipherSpec and two encrypted records |

Seen with nvmet and the spike alike, at disconnect in some cases:
`block nvmeXn1: no available path - failing I/O` and `Buffer I/O error
... async page read`, from a reader of the block device racing the
removal.

### 4.2 Failure cases

TLS-only port. 11 connects per case and target, all 11 alike in every
column but the time.

| Case | Target | `nvme connect` exit and message (`-vvv`) | Time to fail, min / median / max | Controller | Host kernel log |
|---|---|---|---|---|---|
| unknown-id | nvmet | 1, `Failed to write to /dev/nvme-fabrics: Connection timed out` | 0.08 / 0.16 / 0.28 s | no | `nvme nvme0: queue 0: start TLS with key <serial>`; `queue 0: TLS handshake done, key 0, status -110`; `queue 0: TLS handshake complete, error -110` |
| unknown-id | spike | the same | 0.06 / 0.18 / 0.28 s | no | the same three lines |
| wrong-key | nvmet | 1, `... Connection timed out` | 0.10 / 0.14 / 0.25 s | no | the same three lines, -110 |
| wrong-key | spike | the same | 0.07 / 0.15 / 0.20 s | no | the same three lines |
| plaintext | nvmet | 1, `Failed to write to /dev/nvme-fabrics: Connection reset by peer` | 0.09 / 0.19 / 0.31 s | no | `nvme_tcp: queue 0: failed to receive icresp, error -104` |
| plaintext | spike | the same | 0.09 / 0.15 / 0.25 s | no | the same line |

Every message ends with `could not add new controller: failed to write
to nvme-fabrics device`; without `-v` that line is the whole message.

**Outcome, all three cases, both targets:** the connect fails, no
controller is left, and the host does not retry. A first connect that
fails is not retried. From the source, the errnos -110, -104 and -13
are treated alike by the host's reconnect decision, which stops only
for a DNR status, `-EKEYREJECTED` and `-ENOKEY`; a reconnect of a live
controller into a failing handshake was not run.

On the wire and on the target's side, which the host does not see as
such:

| Case | nvmet | Spike |
|---|---|---|
| unknown-id | ClientHello, then FIN from the target, no alert, no ServerHello. Its tlshd: `failed to search 'psk' key`, GnuTLS error -31. nvmet: `TLS handshake done, key 0, status -13` | ClientHello, then FIN, no alert. `keyring lookup failed: Required key not available`, then `S2N_ERR_NO_VALID_SIGNATURE_SCHEME` |
| wrong-key | ClientHello, FIN, no alert. GnuTLS error -55 | ClientHello, FIN, no alert. `S2N_ERR_BAD_PSK_BINDER` |
| plaintext | the 128-byte ICReq, then RST. Its tlshd reads the ICReq as a TLS record: GnuTLS error -15 | the 128-byte ICReq, then RST. The 8-byte check refuses; s2n never sees the socket |

**Why the host sees -110 and not an access error.** Neither target
sends a TLS alert on a failed PSK handshake; both just close. The
host's tlshd then gets `GNUTLS_E_PREMATURE_TERMINATION` and logs
`Connection terminated prematurely`, and from the source (ktls-utils
1.4.0) it turns exactly that error into ETIMEDOUT; every other GnuTLS
error, a received alert included, becomes EACCES. So a target that
sent an alert would give the host -13 and `Permission denied` (from
the source, not run). s2n sent no cleartext alert in any capture.

**Why a plaintext host sees -104 at once.** The close arrives while the
host waits for the ICResp. From the source, the host reports a short
or empty read of the ICResp as -ECONNRESET itself, so a FIN gives the
same result as an RST: run, `iotgt_fin` reads the ICReq and closes
with a FIN, and the host reports the same exit status, message and
`error -104`.

### 4.3 TLS-or-plaintext port

`nvmet_opt` against `iotgt_opt`: the host saw the same in all six
cases. The plaintext case connects (0.07 s against nvmet, 0.12 s
against the spike), with a live controller, the namespace and a
passing `fio --verify`; a plaintext controller has no `tls_mode`
attribute on either target. The TLS cases are as on the TLS-only port.
The guest kernel accepts `treq=not required` with `tsas=tls1.3` and
logs `Allow non-TLS connections while TLS1.3 is enabled`.

### 4.4 Differences

**In the host's outcome on the three failure cases, as the spike now
runs: none.** Exit status, message, controller, kernel log lines and
the kind of close (FIN for the TLS cases, RST for plaintext) are the
same, and the times overlap.

Differences that exist. None is in the stock host's outcome; the
first two are what the host would see if issue #6 did something the
spike's final form does not.

| Difference | Who sees it | Cause |
|---|---|---|
| A target that closes late after a failed handshake (10 s or more) turns the host's -110 into -13: `nvme connect` prints `Permission denied`, the log says `TLS handshake done, key 0, status -13` and `complete, error -13`, after 10.1 to 10.3 s. Run: 10 of 10 times with `iotgt_hold` | the host: errno, log text and time. The outcome is the same (fails, no controller) | the host's tlshd gives its GnuTLS handshake a 10 s timeout too. It fired first every time (GnuTLS error -319), and tlshd reports every error but a premature close as EACCES |
| With `--send-zc` left on for a TLS connection, the connect works and the first large read drops the connection; the host goes into error recovery and reconnects, again and again (3.5) | the host: I/O never completes | kTLS refuses zero-copy sends |
| A plaintext host on a TLS-only port waited 10.1 s for the refusal, before the 8-byte check was added | the host: time only | s2n took the ICReq for a record header and waited (3.9) |
| A FIN in place of an RST for the plaintext refusal (`iotgt_fin`) | nobody on the host | the host turns a short read of the ICResp into -104 itself |
| An idle or short first segment on a TLS-or-plaintext port: the spike closes after 10 s; nvmet waits without limit and then serves plaintext | a crafted client | by design (design 5.3) |
| A slow ClientHello on a TLS-or-plaintext port: the spike completes the handshake, nvmet fails it | a client whose ClientHello arrives in pieces | nvmet's short peek falls back to plaintext |
| 16 bytes of garbage: nvmet resets at once, the spike closes with a FIN after its 10 s handshake deadline | a crafted client | nvmet's tlshd rejects the record at once; s2n waits for the rest of a record it thinks is long |
| The server's first flight differs in size (4.1) | a packet capture | two TLS libraries |
| Under load the host can log `TLS handshake failed, error -110` in place of the `done` and `complete, error -110` pair | the host: log text, against either target | the host's own 10 s wait, not the target (below) |

**`TLS handshake failed` or `TLS handshake complete, error`: the
host's own timing decides, not the target.** From the source: the host
hands the socket to tlshd and waits at most 10 s. If tlshd answers in
time with an error, the host logs `TLS handshake done, key 0, status
<n>` and `TLS handshake complete, error <n>`, where `<n>` is what
tlshd reported. If tlshd does not answer in 10 s, the host logs `TLS
handshake failed, error -110` and there is no `done` line. Run:

| What | Runs | Host kernel log | Connect time |
|---|---|---|---|
| wrong-key and unknown-id, nvmet and spike, low load | 11 per case and target | 44 x `complete, error -110`; 0 x `failed` | 0.06 to 0.28 s |
| wrong-key, the host's tlshd stopped with `SIGSTOP` during the connect, nvmet | 3 | 3 x `start TLS`, then `TLS handshake failed, error -110` | 10.23 to 10.59 s |
| the same, spike | 3 | 3 x the same | 10.33 to 10.64 s |
| wrong-key (9) and unknown-id (1), `iotgt_hold` | 10 | 10 x `done, key 0, status -13` and `complete, error -13` | 10.13 to 10.34 s |

A target that closes at once cannot cause the `failed` wording. One
earlier run showed it against the spike under a load average of about
100 on the machine running the VM, where the host's side did not
finish in 10 s. The runs in this table had a 1-minute load average
between 0.67 and 1.43.

## 5. Failed experiments

Each has a known cause unless it says otherwise.

| Experiment | What happened | Cause | Where |
|---|---|---|---|
| The kTLS switch through the safe `s2n-tls` crate (`iotgt_safe`) | handshake completes, the switch is impossible | the connection pointer is not exposed in a vendored build | 3.2 |
| PSK selection callback with a forced HelloRetryRequest, first attempt | handshake failed, `S2N_ERR_INVALID_STATE` | the callback runs again for the second ClientHello and appended the PSK twice. Fixed: choose first | 3.1 |
| A SHA-256 PSK under the forced-HelloRetryRequest policy | refused, `S2N_ERR_CIPHER_NOT_SUPPORTED` | that policy has no SHA-256 suite. Expected | 3.6 |
| Root reads a `.nvme` key it only owns by uid (`iotgt_nolink`) | `KEYCTL_READ`: EACCES | the key grants "read" to its possessor only. Fixed: link `.nvme` into the process keyring | 3.10 |
| The target inheriting the test script's session keyring | a direct `KEYCTL_READ` of one `.nvme` key began to fail with EACCES after the host had used its own key of the same identity | **not found**. It does not happen with the target in a session keyring of its own, which is how every later run started it | 7 |
| A plaintext host on the TLS-only port, before the 8-byte check | refused after 10.1 s, not at once | s2n takes the ICReq for a record header and waits for more bytes | 3.9 |
| Keeping the socket open after a failed handshake (`iotgt_hold`) | the host sees -13 after 10 s, not -110 at once | the host's tlshd times out first and reports EACCES | 4.4 |
| 16 bytes of garbage to the spike | closed after 10 s, not at once | "other" first bytes go to s2n, which waits for a full record | 3.9 |
| `--send-zc` on a kTLS socket (`iotgt_zc`, `iotgt_zc_opt`) | -EOPNOTSUPP, connection closed, host in a reconnect loop | kTLS refuses `MSG_ZEROCOPY`; the sender does not fall back | 3.5 |
| nvme-cli inserting into a user's keyring with no session keyring, or one without `@u` | `Failed to insert key, error 13` | the process does not possess the keyring | 3.11 |
| The non-root target without the two links (`iotgt_user_nolink`) | every key lookup: `Permission denied` | the same: no possession | 3.11 |
| `setsockopt(TCP_ULP, "tls")` as an ordinary user, `tls` module not loaded | ENOENT | the kernel loads a ULP on demand only with `CAP_NET_ADMIN` | 3.11 |
| `add_key` of a `psk` key, `nvme-keyring` not loaded | `No such device` | the key type is registered by that module | 3.11 |
| The non-root target with the default control socket path | exits at startup, `Permission denied` | `$XDG_RUNTIME_DIR` was root's in the guest | 3.11 |
| `cargo +1.88.0 check` with default features | fails | s2n-tls-sys 0.3.50 requires rustc 1.91 | 3.8 |
| `nvme gen-tls-key --keyring=<decimal serial>` | `Failed to insert key, error 126` | nvme-cli 2.16 takes a keyring name there, not a serial | 6.3 |
| `nvme connect --tls --keyring=<name or serial>`, with or without `--tls-key-identity` | only `...,tls` is written to `/dev/nvme-fabrics`, so the host's kernel searches `.nvme` | nvme-cli 2.16 does not pass `keyring=` here | 6.3 |

## 6. What the design got wrong or left out

The design is not rewritten. Each row says where it is, what the
spike found, and what issue #6 does instead. The evidence is in the
section named.

### 6.1 Wrong

| Design | Found | Issue #6 |
|---|---|---|
| 4, TLS library table; 6.3 `tls()`: "the safe Rust API does not wrap [the kTLS calls], so two calls go through `s2n-tls-sys`" | not two calls: with the vendored build the safe crate exposes no connection pointer, so it cannot make the kTLS calls, hand s2n the fd, or register the PSK selection callback (3.2) | own the `s2n_connection` through `s2n-tls-sys` (about 15 calls), as the spike's `RawConn` wrapper does. Keep the safe crate only for `s2n_tls::init::init()` |
| 3, Constraints: the `.nvme` keys "can be read only by a process with fsuid 0" | uid 0 is not enough: the keys grant "read" to their possessor only (3.10) | link the keyring into the process keyring once at startup, before any lookup |
| 6.1, Options: the keyring "is found by description, as libnvme's `nvme_lookup_keyring` does" | that lookup (by name in `/proc/keys`, then one link) works for root and `.nvme`. It fails for a non-root user in a private session keyring, and a name in `/proc/keys` is not unique (3.11) | search the caller's user keyring first, and take possession by linking `@u` and then the keyring into the process keyring; fall back to the `/proc/keys` lookup for `.nvme` |
| 4, PSK option B: "the admin inserts the same keys into a keyring that user owns (`nvme gen-tls-key --insert --keyring <name>`)" | the keyring must hang under that user's `@u`, nvme-cli must run as that user in a session keyring that holds `@u`, and root cannot reach the keyring from outside (3.11) | document the recipe of 3.11 for a non-root target |
| 6.3: `TLS-only -> tls()`, with no look at the first bytes | a plaintext host then waits 10 s for the refusal, where nvmet refuses in 0.15 s (3.9) | run the 8-byte check on a TLS-only port too, before s2n sees the socket, and drop an ICReq at once without reading it, so the kernel sends an RST |
| 6.4: "No code change" on the queue thread | true for the data path. But the connection's `send_zc` must be false after a TLS handshake (3.5), and -EPIPE at the host's disconnect is normal on kTLS (3.3) | set `send_zc` to false per TLS connection in `handshake`; log -EPIPE on receive and send as a close, not as an error |

### 6.2 Left out

| Topic | Found | Issue #6 |
|---|---|---|
| s2n blinding | by default s2n sleeps 10 to 30 s inside `s2n_negotiate()` after a failed handshake, on the control thread (3.7) | set `S2N_SELF_SERVICE_BLINDING` |
| Closing a failed handshake | the host sees nvmet's result (-110, at once) only when the target closes promptly and sends no alert. A late close gives -13 after 10 s; an alert would give -13 (4.2, 4.4) | close at once, with no hold and no alert. s2n sent none in any run; keep it so |
| Unknown identity inside s2n | with no PSK chosen s2n tries a certificate handshake, which fails only because the config has no certificate (3.1) | never load a certificate into the s2n config |
| HelloRetryRequest and the PSK selection callback | the callback is called a second time (3.1) | call `choose_psk` first, go to the keyring only when that fails |
| The s2n policy | `ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09` is exactly the design's suite list, and its groups match tlshd's key shares, so no HelloRetryRequest occurs (3.6) | use it. It carries no ChaCha20 suite, which is what makes hash 02 pick AES-256-GCM |
| Conditions of the kTLS switch | `unstable-ktls`, `s2n_config_ktls_enable_unsafe_tls13()`, s2n's own fd I/O (`s2n_connection_set_fd`), no `s2n_connection_free_handshake()` before the switch, no receive buffering (3.2) | call order: handshake, `ktls_enable_send`, `ktls_enable_recv`, free the connection, then the existing ICReq path. No drain step |
| Driving s2n on Tokio (design 7) | `s2n_negotiate()` inside `TcpStream::try_io()`, waiting for the direction s2n's blocked status names (3.2) | as the spike |
| `TLS_RX_EXPECT_NO_PAD` | without it the kernel decrypts every TLS 1.3 record into a buffer of its own and copies it; with it, in place (3.5) | consider one `setsockopt` after the switch. It rests on the host sending no padding, which held for the Linux host. What it is worth was not measured |
| -EIO on a non-data record | confirmed for the classic `RECV`, the multishot `RECV` and the control thread's `read`; the record stays queued and can be read with a `RECVMSG` that has a control buffer (3.4) | close, with the log line of design 6.4. Reading the record type for a better log line is optional and needs no library change |
| One deadline | the spike has two separate 10 s timers, one for the 8 bytes and one for the handshake (3.9) | one deadline of 10 s from the accept is the simpler rule |
| "Other" first bytes | they go to s2n, which waits out the deadline on garbage, where nvmet resets at once (3.9) | consider closing at once anything that is neither an ICReq nor a ClientHello. Not run |
| Design 5.3, "Plaintext detection" | the row's claims about nvmet are confirmed by a run, and two concrete cases were added: a slow ClientHello fails against nvmet, and an idle client blocks nvmet's other accepts (3.9) | add both to the row and to `docs/nvmet-comparison.md` |
| Startup checks (design 6.2) | the startup check itself was not built; the script ran the same `setsockopt` on a loopback socket pair. Check 2's probe (a loopback socket pair switched to the `tls` ULP) also catches a missing `tls` module for a non-root target, as ENOENT; run as root, the probe itself loads the module. Without `nvme-keyring` nobody can insert a `psk` key (3.11) | check 2's message says to load `tls`; check 3's message names `nvme-keyring` too |
| Known limits (design 2) | besides `tls`, a TLS port needs the `nvme-keyring` module, and a non-root target needs root to have loaded both (3.11) | document it |
| A non-root target | the control socket path, `RLIMIT_MEMLOCK` and the block device's owner (3.11) | `docs/usage.md` gets the recipe and the table of 3.11 |
| MSRV and the resolver | while `rust-version` is 1.88 cargo picks s2n-tls 0.3.38 (3.8) | raise `rust-version` to 1.91 and pin `0.3.50` or later |

### 6.3 For issue #6's tests

- A target that does its own handshake needs no tlshd on its side.
  The host's tlshd is started and waited for as in 3.6. Comparing
  against nvmet's failure cases in one guest needs the second tlshd,
  the network namespace and the separate session keyring of 3.6.
- Start the target in a session keyring of its own (`keyctl session`).
  The guest's shell under `vng --exec` has no usable session keyring:
  nvme-cli fails to insert into a new keyring there (`error 13`) until
  the script itself runs under `keyctl session <name> <script>`.
- nvme-cli 2.16: `gen-tls-key --keyring` takes a keyring name, not a
  serial. `nvme connect` passes no `keyring=` to the kernel, so a host
  key outside `.nvme` must be named with `--tls-key=<decimal serial>`
  (a hex serial is misread), and the host's tlshd must be able to read
  it, for example through a shared session keyring.
- The same key on both sides: `nvme gen-tls-key ... --insert` prints
  the interchange key (`NVMeTLSkey-1:01:...:`), and
  `nvme check-tls-key ... --keydata=<interchange key> --insert` puts
  it into the other keyring. Both need `--identity=1` for an
  `NVMe1R..` identity. A test must never log the interchange key.
- The wrong-key case needs identity version 0 (2.2).
- The spike's script (`testing/run_tls_spike.sh` and
  `testing/vmtest/tls_spike.sh` on the spike branch) may be taken over
  as the start of issue #6's TLS tests.

## 7. Not answered, not run

Questions the spike could not answer:

- **Why the first handshake of a run is slow** (40 to 116 ms against
  7 to 18 ms), against nvmet and the spike alike.
- **Why a `KEYCTL_READ` failed with EACCES** when the target shared
  the test script's session keyring (section 5).
- **What `TLS_RX_EXPECT_NO_PAD` is worth.** No performance numbers
  were taken, and no host that pads its records was tried.
- **What the host's kernel does at its record limit** for one key
  (design 2, "Known limits"). Not looked at.
- **TLS device offload and zero-copy sends** (research §7, question
  14). Not looked at; every run used software kTLS.
- **Whether an I/O queue whose TLS state differs from its admin
  queue's should be refused** (design 7). Not looked at; it stays with
  issue #6. (Issue #6: nvmet has no rule, so iotgt refuses it.)

Not run:

- A reconnect of a live controller into a failing handshake, and so
  whether the host retries the same way against both targets. Read
  from the source only (4.2).
- A non-data record in the middle of a direct tail; a
  NewSessionTicket (s2n sends none, and a server never receives one).
- Header and data digests on top of TLS: the host did not ask for
  them.
- A full receive buffer or a short send on kTLS under load: the fio
  job is small. Whether s2n blocks on write with a small send buffer:
  it never did.
- A zero-copy send that stays zero-copy: the guest's veth path copies
  every one.
- Whether plain TCP gives EOF where kTLS gives -EPIPE at disconnect.
- Sending a close_notify at teardown (the design sends none).
- Closing "other" first bytes at once; fewer than 8 bytes followed by
  the client's own close.
- The non-root target under systemd, in a real login session, with
  `--recv-buf-mb` or `--send-zc` (both pin more memory against
  `RLIMIT_MEMLOCK`), or over RDMA. One uid only (1000).
- The key quota of a non-root user, and keys across a reboot.
- An idle client on `nvmet_opt` was watched for 13 s, not longer.
- Whether a host's key or host NQN is picked up from files on the
  machine when `--hostnqn` and `--hostid` are not given (research §7,
  question 7): every connect in the spike passed both.

Run once or on thin evidence:

- The short and slow first-segment cases ran once per target (3.9).
- The key-permission findings (3.10, 3.11) were run with nvme-cli
  2.16's key permissions only.
- tlshd's readiness line was observed with `loglevel=1` only.
- The reason the classic receive keeps about 870 clear-text
  allocations with `TLS_RX_EXPECT_NO_PAD` is from the source, not
  traced.
- One of the spike's 11 unknown-id captures had an RST besides the
  two FINs. Which side sent it was not looked at; the host's result
  was the same.
- One guest kernel (7.3.7), one host stack (ktls-utils 1.4.0 with
  GnuTLS 3.8.14).

## 8. The spike branch

The code, the VM script and the working notes are on the branch
`spike/tls-ktls`, at commit
[`8b5c790f415a6294cd454dae0c4685bac7651a19`](https://github.com/io-target/iotgt-nvme/tree/8b5c790f415a6294cd454dae0c4685bac7651a19).

The branch is throwaway. It has no pull request, nothing from it is
merged into main, and it will be deleted once issue #6 has taken what
it needs (the script, and the spike's `src/tcp/tls_spike.rs` as a
reference). After that the link above may stop working, which is why
this record copies the facts in and does not point at the notes.

No change to the iotgt library was needed, so there is no iotgt issue
or pull request to link (3.12).

## 9. Research questions settled

The spike settles these open questions of research §7:

| Question | Answer | Where |
|---|---|---|
| 12: records the TLS library read past the client's Finished, and the sequence numbers at hand-off | s2n-tls holds no bytes after the handshake and does the hand-off itself; a record already in the socket is decrypted by the kernel | 3.2 |
| 13: a non-data record on a provided-buffer receive | -EIO; every non-data record is fatal, as the design decided. The record can be read afterwards with a `RECVMSG` that has a control buffer | 3.4 |
| 15: how to wait until tlshd is ready | wait for its `Kernel capabilities:` log line | 3.6 |
| 16: systemd in the guest | none; the test starts tlshd itself | 3.6 |
| 17: the cipher suites tlshd offers | the table in 3.6 | 3.6 |
| 23: the errno for an unknown identity or a wrong key | the host sees -110 (ETIMEDOUT) for both, because the target closes without an alert; nvmet itself gets -13 | 4.2 |
| 24: a plaintext host on a `treq = required` port | -104 (ECONNRESET), at once, not the 10 s ICResp timeout | 4.2 |
| 26: the GnuTLS key share and HelloRetryRequest | key shares for X25519MLKEM768 and secp256r1; tlshd accepts a HelloRetryRequest | 3.6 |

Question 14 (TLS device offload) stays open (section 7).
