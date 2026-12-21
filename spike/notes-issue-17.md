# TLS spike, issue #17: the s2n-tls handshake with tlshd

s2n-tls completes the TLS 1.3 PSK handshake with the stock host's `tlshd`,
for a SHA-256 PSK and for a SHA-384 PSK, with the PSK picked by the identity
the host offers and read from the `.nvme` keyring. The connection is closed
after the handshake; kTLS and I/O are issue #18.

Everything below was observed in VM runs of `testing/run_tls_spike.sh`
unless it says "from the source" (s2n-tls 0.3.50, the C sources under
`s2n-tls-sys-0.3.50/lib/`).

- Run it: `TLS_SPIKE_TARGETS=nvmet,iotgt testing/run_tls_spike.sh` (builds
  the release binary, needs `vng`; about 2 minutes). Ends with
  `[tls-spike] RESULT: PASS`.
- Every mechanism and experiment (about 6 minutes):
  `TLS_SPIKE_TARGETS=nvmet,iotgt,iotgt_chello,iotgt_append,iotgt_safe,iotgt_hrr,iotgt_hrr_chello,iotgt_nolink testing/run_tls_spike.sh`
- Record of a run: `testing/vmtest/data/tls_spike_result.txt` (git-ignored).
- Guest: as in issue #16 (kernel 7.3.7-200.fc44, ktls-utils 1.4.0,
  GnuTLS 3.8.14). Target: s2n-tls / s2n-tls-sys 0.3.50, aws-lc-sys 0.48.0,
  vendored (built by cargo).
- Code: `src/tcp/tls_spike.rs`, called from `TcpTransport::handshake`
  (`src/tcp/transport.rs`) before the ICReq, on the control thread.
  `IOTGT_TLS_SPIKE=pskcb|chello|append|safe` makes the port TLS-only and
  picks the PSK-selection mechanism; unset, the port is plaintext as before.
  `IOTGT_TLS_SPIKE_POLICY=<name>` overrides the s2n security policy.

## What "handshake completed" means here

Against an iotgt target a success case passes when both ends say so:

- host kernel: `nvme nvme0: queue 0: TLS handshake done, key <serial>,
  status 0` and `queue 0: TLS handshake complete` (no `, error`);
- target: `tls-spike: handshake complete ...`, logged after `s2n_negotiate()`
  returned success, with the negotiated PSK identity.

The host's tlshd also logs `Handshake request succeeded` and
`Session description: (TLS1.3)--(AES-128-GCM)` (or `AES-256-GCM`). The
connect then fails with `nvme_tcp: queue 0: failed to receive icresp, error
-104`, because the spike closes the socket: expected in this ticket. Only
queue 0 is ever tried, so one handshake per case.

| Target | sha256 | sha384 | sha256-auto |
|---|---|---|---|
| iotgt (PSK selection callback) | complete | complete | complete |
| iotgt_chello (client-hello callback) | complete | complete | complete |
| iotgt_append (appended candidates) | complete | complete | complete |
| iotgt_safe (safe crate, client-hello callback) | complete | complete | complete |

## 1. Which s2n-tls mechanism selects the PSK by identity

All three work. Each was run for the three success cases and the three
failure cases.

| Mechanism | How | Result |
|---|---|---|
| **PSK selection callback** (`pskcb`) | `s2n_config_set_psk_selection_callback()`. s2n calls it with the identities of the ClientHello (`s2n_offered_psk_list_next`, `s2n_offered_psk_get_identity`). The callback looks the identity up in the keyring, appends that one PSK to the connection (`s2n_connection_append_psk`) and chooses it (`s2n_offered_psk_list_choose_psk`) | works. `choose_psk` only accepts a PSK that is already appended to the connection (from the source, `s2n_psk.c`: it matches the offered identity against `conn->psk_params.psk_list`), so the callback is "look up, append, choose", not "return a key" |
| **Client-hello callback** (`chello`) | `s2n_config_set_client_hello_cb()`. The callback reads the `pre_shared_key` extension (type 41) with `s2n_client_hello_get_extension_by_id`, parses the identity list itself, and appends the PSK of the offered identity. s2n's default selection then picks it | works. The callback runs after the ClientHello is parsed and before its extensions are processed (from the source, `s2n_client_hello_recv`), which is why appending there is early enough |
| **Appended candidates** (`append`) | every `psk` key of `.nvme` is read and appended before `s2n_negotiate()`; s2n's default selection picks the one whose identity was offered | works, with SHA-256 and SHA-384 PSKs in the same list (3 keys in the run). It reads every key of the keyring for every connection |

Recommendation for issue #6: the PSK selection callback. It gets the
identity already parsed, touches one key per connection, and is the hook
s2n has for this purpose. The client-hello callback is an equal second
choice; it needs 20 lines of extension parsing.

Things found on the way:

- **HelloRetryRequest and the PSK selection callback.** After a
  HelloRetryRequest s2n calls the callback again for the second
  ClientHello. Appending the PSK a second time fails
  (`S2N_ERR_INVALID_STATE`, `s2n_psk.c:624`: a PSK is already chosen), the
  callback then returned failure, and the handshake failed. Fix in the
  spike: try `choose_psk` first, and go to the keyring only when that
  fails. The client-hello callback is called once and has no such case.
- **No PSK chosen means a certificate handshake.** When the callback
  chooses nothing (unknown identity), s2n does not fail on the PSK: it
  goes on as a certificate handshake and fails with
  `S2N_ERR_NO_VALID_SIGNATURE_SCHEME` because the config has no
  certificate. The outcome is right (handshake refused, nothing sent), but
  only as long as no certificate is ever loaded into the config.
- **The safe `s2n-tls` crate is not enough.** See question 5: with the
  vendored build it cannot register the PSK selection callback, cannot hand
  s2n the fd, and cannot make the kTLS calls. `pskcb`, `chello` and `append`
  therefore run on `s2n-tls-sys` alone. `safe` is the client-hello callback
  through the safe crate with IO callbacks in place of the fd: it completes
  the handshake too, after two obstacles (`poll_negotiate()` fails with
  `MissingWaker` until `set_waker()` is called, even for a callback that
  returns at once; `ClientHello` has no extension getter, so the raw
  message is copied out and parsed again).
- **Reading a key needs possession, not only root.** A key nvme-cli
  inserts has no user-read permission, so `KEYCTL_READ` by uid 0 fails with
  EACCES unless the key is reachable from one of the process's own
  keyrings. Target `iotgt_nolink` shows it: started in a session keyring of
  its own, `KEYCTL_SEARCH` in `.nvme` finds the key and the read fails with
  `Permission denied (os error 13)`. The spike links `.nvme` into its
  process keyring once (`KEYCTL_LINK`, `KEY_SPEC_PROCESS_KEYRING`), which
  uid 0 may do; then search and read work. tlshd gets the same from the
  kernel, which links the keyring into tlshd's process keyring.
  Before this was understood, the target inherited the test script's
  session keyring (which had `.nvme` linked by nvme-cli, and the host's
  keyring too), and a direct `KEYCTL_READ` of one `.nvme` key started to
  fail with EACCES after the host had used its own key of the same
  identity. The cause of that was not found; it does not happen with the
  target in its own session keyring.
- `.nvme` is found by name in `/proc/keys`, the way keyutils does it.

Failure cases against iotgt (bonus; the comparison is issue #18's):

| Case | s2n error | On the wire | Host kernel |
|---|---|---|---|
| unknown-id | `S2N_ERR_NO_VALID_SIGNATURE_SCHEME` | ClientHello, then FIN. No alert | `TLS handshake complete, error -110`, same as nvmet |
| wrong-key | `S2N_ERR_BAD_PSK_BINDER` (`s2n_psk.c:483`) | ClientHello, then FIN. No alert | `error -110`, same as nvmet |
| plaintext | none: s2n takes the ICReq for a record header and waits for more bytes, until the spike's 10 s deadline | 128-byte ICReq, FIN 10 s later | `failed to receive icresp, error -104`, same text as nvmet, but after 10.1 s where nvmet answers in 0.15 s |

s2n sent no alert in any failure (no cleartext alert in any capture), so
the host sees -110 as it does from nvmet. The script's comparison of the
host-visible part says "the host saw the same" for all three; the plaintext
timing is not in that part. The 8-byte plaintext check of the design has to
run before s2n sees the socket.

## 2. HelloRetryRequest, key-share group, cipher suite

With the spike's policy, no HelloRetryRequest:

| PSK | Cipher suite | Key-share group | HelloRetryRequest |
|---|---|---|---|
| SHA-256 (`NVMe1R01 ...`) | `TLS_AES_128_GCM_SHA256` (0x1301) | X25519MLKEM768 (0x11ec) | no |
| SHA-384 (`NVMe1R02 ...`) | `TLS_AES_256_GCM_SHA384` (0x1302) | X25519MLKEM768 (0x11ec) | no |

Seen both from s2n (`handshake_type=NEGOTIATED|MIDDLEBOX_COMPAT`,
`hello_retry=false`, `group=X25519MLKEM768`) and on the wire (one
ClientHello, one ServerHello, `selected PSK index 0`). The same as nvmet's
tlshd chose. The server's flight is ServerHello (1221 bytes), a
ChangeCipherSpec, and two encrypted records.

The policy is `ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09`, an existing
s2n policy that is exactly the design's list (from the source,
`s2n_security_policies.c`): TLS 1.3 only; `TLS_AES_128_GCM_SHA256` and
`TLS_AES_256_GCM_SHA384` only; groups X25519MLKEM768, SecP256r1MLKEM768,
SecP384r1MLKEM1024, then secp256r1, secp384r1, secp521r1. ML-KEM needs no
cargo feature with the vendored AWS-LC. s2n picked `TLS_AES_256_GCM_SHA384`
for the SHA-384 PSK without help, although tlshd also offers
`TLS_CHACHA20_POLY1305_SHA256`: the policy has no ChaCha20 suite.

A HelloRetryRequest was forced to see whether tlshd accepts one (targets
`iotgt_hrr`, `iotgt_hrr_chello`: policy `20250211`, which has only
`TLS_AES_256_GCM_SHA384` and only secp384r1, for which tlshd sends no key
share):

- SHA-384 PSK: HelloRetryRequest (93 bytes, selected group 0x0018), a
  second ClientHello (545 bytes, key share secp384r1 only), ServerHello,
  and the handshake completes on both ends:
  `handshake_type=NEGOTIATED|HELLO_RETRY_REQUEST|MIDDLEBOX_COMPAT`,
  `group=secp384r1`. So tlshd does accept a HelloRetryRequest.
- SHA-256 PSK: refused, `S2N_ERR_CIPHER_NOT_SUPPORTED` (that policy has no
  SHA-256 suite). Expected.

## 3. How long the handshake takes

Three numbers per handshake: the host kernel's `start TLS` to `TLS
handshake done` on queue 0; the target's accept to `s2n_negotiate()` done
(`took_us`); and the time spent inside the `s2n_negotiate()` calls
(`in_s2n_us`), which is how long the control thread is busy.

| | Host kernel | Target, accept to done | Inside s2n |
|---|---|---|---|
| first handshake of a target process | 40 to 116 ms | 37 to 59 ms (130 to 195 ms in three earlier runs) | 0.4 to 7.7 ms |
| later handshakes | 7 to 18 ms | 7 to 18 ms | 0.3 to 1.5 ms |
| with a HelloRetryRequest (2 handshakes) | 9 and 38 ms | 8 and 38 ms | 1.4 and 1.7 ms |

14 handshakes in the full run, 3 in the default run. nvmet's tlshd in the
same runs: 93 ms for the first, then 9 to 13 ms. Almost all of the time is
the host's side (the netlink upcall, tlshd forking, GnuTLS) and waiting for
it; s2n itself needs about a millisecond, in 2 or 3 `s2n_negotiate()` calls
(4 with a HelloRetryRequest). s2n never blocked on write. The slow first
handshake is also there against nvmet and was not looked into.

A deadline of 10 s (the host's `nvme_tcp.tls_handshake_timeout`) is what
the spike uses. Nothing here argues for another value; the control thread
is not stalled while it waits, only for the time inside s2n.

**Blinding must be self-service.** By default s2n sleeps 10 to 30 s inside
`s2n_negotiate()` when a handshake fails (from the source,
`s2n_connection.c`: `nanosleep` under `S2N_BUILT_IN_BLINDING`), which would
stall the control thread on every wrong key. The spike sets
`S2N_SELF_SERVICE_BLINDING`; failures then return at once (7 to 35 ms in
the failure cases, the same as a success).

## 4. Build

| Command | Result |
|---|---|
| `cargo +1.91.0 check` (default features: `rdma`, `tls`) | builds |
| `cargo +1.91.0 build --no-default-features` | builds; `cargo tree --no-default-features` has no s2n or aws-lc crate |
| `cargo +1.88.0 build --no-default-features` | builds (the optional crates are not compiled) |
| `cargo +1.88.0 check` (default features) | fails: `s2n-tls-sys@0.3.50 requires rustc 1.91` |
| `cargo build --release`, `cargo test` (toolchain 1.98) | builds; every test passes |

- The cargo feature is `tls` (`dep:s2n-tls`, `dep:s2n-tls-sys`), on by
  default. Both crates are built with `unstable-ktls`.
- `rust-version` in `Cargo.toml` was left at 1.88 (changing the MSRV is
  issue #6's). Because of it `cargo add`/the resolver prefers s2n-tls
  0.3.38 (MSRV 1.84); the dependency asks for `0.3.50` explicitly.
- First debug build of the new crates: 43 s (s2n and AWS-LC are C, built by
  cargo with the system C compiler; nothing was installed for it on this
  box, which already had what `rdma-mummy-sys` needs).

## 5. What matters for the kTLS switch (issue #18)

- **The safe crate cannot reach the connection pointer.**
  `Connection::unstable_as_ptr()` and `config::Builder::unstable_as_ptr()`
  are `#[cfg(s2n_tls_external_build)]`, set only when `s2n-tls-sys` links a
  libs2n built outside cargo. With the vendored build they do not exist
  (compile error). So the design's "two calls through `s2n-tls-sys`" on a
  safe `Connection` is not possible; neither is `s2n_connection_set_fd`,
  nor registering the PSK selection callback. The spike owns the
  `s2n_connection` through `s2n-tls-sys` (`RawConn` in `tls_spike.rs`,
  about 15 calls in all), and issue #18 can call the kTLS functions on
  `RawConn.0`. The safe crate is still used for one thing: `s2n_tls::init::init()`,
  which runs `s2n_init()` once with the Rust allocator.
- **The kTLS calls exist and link** in the vendored build with the
  `unstable-ktls` feature: `s2n_connection_ktls_enable_send`,
  `s2n_connection_ktls_enable_recv`, `s2n_config_ktls_enable_unsafe_tls13`
  (also `s2n_sendfile`, `s2n_connection_get_key_update_counts`). The spike
  already calls `s2n_config_ktls_enable_unsafe_tls13()` on its config;
  the two enable calls were not made.
- **s2n must do the socket IO itself.** kTLS is refused with
  `S2N_ERR_KTLS_MANAGED_IO` unless the connection uses s2n's own fd IO
  (from the source, `s2n_ktls_validate`). The spike gives s2n the Tokio
  stream's fd with `s2n_connection_set_fd()` and waits for readiness with
  Tokio: `s2n_negotiate()` is called inside `TcpStream::try_io()`, and
  s2n's blocked status says which direction to wait for. This works on the
  non-blocking socket as it is. The safe crate's `poll_negotiate()` does
  not report the direction.
- **s2n buffers nothing past the handshake.** After `s2n_negotiate()`
  returned: `s2n_peek()` = 0 and `s2n_peek_buffered()` = 0 in all 17
  handshakes of the two final runs. 100 ms later the socket held 150
  unread bytes (FIONREAD) in every one of them (in an earlier run one
  first handshake showed 0: the host had not sent yet): the
  host's first record, the 128-byte ICReq plus 5 bytes of header, 1 of
  content type and 16 of tag. s2n had read 1759 bytes (SHA-256) or 1813
  (SHA-384) and written 1313 or 1329. So the ICReq is still in the socket
  for the kernel to decrypt after the switch. s2n reads one record at a
  time as long as `s2n_connection_set_recv_buffering` is not turned on;
  kTLS forbids it anyway (from the source, `ktls.h`).
- **Conditions `s2n_ktls_validate` checks** (from the source): handshake
  complete; `prf_space` still there, so `s2n_connection_free_handshake()`
  must not be called first; TLS 1.3 only with
  `s2n_config_ktls_enable_unsafe_tls13`; an AES-GCM suite; no
  renegotiation callback; no connection serialization; managed IO; and
  empty buffers (`out` for send; `header_in`, `in`, `buffer_in` for
  receive, else `S2N_ERR_RECORD_STUFFER_NEEDS_DRAINING` or
  `S2N_ERR_KTLS_UNSUPPORTED_CONN`). The enable call does
  `setsockopt(TCP_ULP, "tls")` and then `setsockopt(SOL_TLS, TLS_TX or
  TLS_RX)`; the `tls` kernel module must be loaded.
- **Freeing the connection sends nothing.** The spike drops its
  `s2n_connection` (`s2n_connection_free`) and then closes the socket: the
  capture shows no record from the target after the host's ICReq, only the
  RST of closing with unread data. s2n does not close the fd.
- **TLS 1.3 key updates.** `unsafe_tls13` is named for this: the kernel
  cannot rekey, and a KeyUpdate from the host breaks the connection (from
  the source, the comment in `s2n_ktls_validate`). The design does not
  rekey; what the host's kernel does at its record limit was not looked at.
- **One config for the process**, built on first use
  (`s2n_config_new_minimal()`, which loads no trust store), one
  `s2n_connection` per accepted socket.

## Not done, not checked

- kTLS, the ICReq exchange, I/O, the plaintext check: issue #18.
- The branch is not pushed (the ticket's last criterion); the work is
  committed locally on `spike/tls-ktls`.
- Why a first handshake is slow on the host side.
- A non-root keyring (the spec's `--tls-keyring` check).
- Whether s2n blocks on write with a small send buffer (it never did here).
- `iotgt_nolink` and the possession finding were run with nvme-cli 2.16's
  key permissions only.
- The reference script from issue #16 starts nvmet's tlshd through a shell
  function in the background, so the pid it later kills is probably the
  subshell and that tlshd may outlive `nvmet_down` (seen for iotgt, where
  the same pattern left the listener behind, and fixed there). Not checked
  for tlshd; it has no effect on the iotgt targets, which make no upcall.
