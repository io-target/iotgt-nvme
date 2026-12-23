# Auth and TLS: design

Status: approved, 2026-12-20. Tracks
[issue #1](https://github.com/io-target/iotgt-nvme/issues/1) and its
sub-issues #3 to #7 (issue #2, failing closed, is done). The facts this
design rests on are in [auth-tls-research.md](auth-tls-research.md),
cited here as "research §N" or by finding id (auth-08, tls-15, ...).

The issue #5 spike has run. Its decision record,
[auth-tls-spike.md](auth-tls-spike.md), keeps s2n-tls, answers the
TLS questions of section 8, and lists what this design got wrong or
left out for TLS
([record §6](auth-tls-spike.md#6-what-the-design-got-wrong-or-left-out)).
This design is not rewritten: where the spike corrects it, a line
starting "Spike:" points at the record. Issue #6 is built from both.
Where what issue #6 built differs from the text here, a line starting
"As built (issue #6):" points at
[`docs/architecture.md`](../architecture.md), the as-built spec.

## 1. Intent

iotgt mirrors kernel nvmet, and DH-HMAC-CHAP and TLS are the largest
gap left (gap #1 in `docs/nvmet-gap-analysis.md`). Since issue #2,
iotgt refuses any configuration that asks for them rather than serving
it insecurely. This work removes those refusals by implementing the
features, so iotgt can stand in for kernel nvmet in setups that need
in-band authentication or TLS. It must work with the stock Linux host,
nvme-cli and tlshd, with no changes on the host side.

## 2. Goals, non-goals, anti-goals

Goals:

- DH-HMAC-CHAP on NVMe/TCP and NVMe/RDMA: host authentication with
  hash only (issue #3), then FFDHE groups, controller (bidirectional)
  authentication and re-authentication (issue #4).
- TLS 1.3 with a pre-shared key on NVMe/TCP, both "TLS required" and
  "TLS or plaintext" ports (issue #6), on kTLS (proved first by the
  issue #5 spike).
- Secure concatenation (issue #7).
- The Linux host sees the same results, statuses and dmesg lines as
  with kernel nvmet for every case in research §4.4, except where
  section 5.3 lists a deliberate difference.
- Every configuration iotgt cannot serve securely is still refused at
  startup.

Non-goals:

- A userspace TLS record layer. TLS is kTLS only: no fallback when the
  kernel cannot do kTLS.
- TLS 1.2, certificates, and cipher suites other than
  TLS_AES_128_GCM_SHA256 and TLS_AES_256_GCM_SHA384.
- TLS KeyUpdate. A KeyUpdate ends the connection, as in nvmet. See
  "Known limits" below.
- Zero-copy sends on TLS connections (kTLS rejects them, tls-20).
- Writing keys into any kernel keyring. iotgt only reads PSKs.
- Writing changed DH-HMAC-CHAP settings back to the config file. A
  control-socket change affects only the running target, like
  `ADD_NAMESPACE` today (6.6).
- Getting nvmetcli to save the `dhchap` host attributes (nvmetcli 0.8
  cannot). Configs that use them are written by hand or by tests.

Anti-goals (a failure even if everything else works):

- Any path that serves plaintext or unauthenticated traffic when the
  configuration asks for TLS or authentication: a silent downgrade.
- TLS or authentication work on the IO fast path. The queue threads'
  zero-allocation, no-lock rules (CLAUDE.md, library invariants) hold
  for TLS connections too.
- A secret, key or PSK in a log line, error message, panic message or
  control-socket reply.
- A difference from nvmet that the Linux host can observe and that
  section 5.3 does not list.

Known limits, shared with kernel nvmet:

- With no KeyUpdate, one TLS key protects a whole connection. RFC 8446
  §5.5 limits AES-GCM to about 2^24.5 full-size records per key (about
  380 GB). Neither nvmet nor the Linux host rekeys, and the Linux host
  fails on a KeyUpdate it receives (tls-12), so iotgt cannot rekey
  either. s2n-tls documents the same limit for its kTLS mode.
- A TLS port needs the kernel `tls` module.
  As built (issue #6): it needs the `nvme-keyring` module too, and a
  non-root target needs root to have loaded both
  ([`usage.md`](../usage.md#what-a-tls-port-needs)).

## 3. Constraints

- **MSRV goes from 1.88 to 1.91**, for s2n-tls 0.3.50 (crates-50).
  Change `rust-version` in `Cargo.toml`, the CI job "MSRV (1.88)
  check" (`.github/workflows/ci.yml:37-49`) and the MSRV line in
  `CLAUDE.md`.
- **Linux stays at 6.11 or later** (6.15 since, for the library). TLS 1.3 rekey would need 6.14
  (s2n-tls `ktls.h`), but this design does not rekey.
- **TLS is a cargo feature, `tls`, on by default**, like `rdma`.
  s2n-tls builds C code (s2n and AWS-LC), and
  `cargo build --no-default-features` must keep working without it.
  Built without `tls`, a `tsas = tls1.3` port is still refused, as
  today. DH-HMAC-CHAP is pure Rust and always built.
- **The codec stays sans-IO.** The new DH-HMAC-CHAP message codec is
  pure parsing and encoding, and goes in the list that
  `tests/layering.rs` scans.
- **Protocol behaviour mirrors nvmet** except where section 5.3 says
  otherwise. Errors become NVMe statuses or closed connections, never
  panics.
- **Reading the default keyring needs root.** The kernel's `.nvme`
  keyring and the keys nvme-cli puts in it can be read only by a
  process with fsuid 0. No capability overrides that, and nobody can
  change the keyring's permissions (`drivers/nvme/common/keyring.c:260-264`,
  `security/keys/key.c:1007-1017`, `security/keys/permission.c:54,82`).
  Spike: uid 0 alone is not enough. The process must also possess the
  keyring, by linking it into its process keyring
  ([record 3.10](auth-tls-spike.md#310-the-psk-from-the-keyring)).

## 4. Approaches considered

### TLS library (decided by the user: s2n-tls)

| Library | For | Against |
|---|---|---|
| **s2n-tls** (picked) | Server external-PSK API (`psk::Builder`, `append_psk`); kTLS for TLS 1.3 with AES-128-GCM and AES-256-GCM, exactly the NVMe suites; reads one record at a time by default, and its kTLS switch fails instead of losing buffered bytes | MSRV 1.91; the safe Rust API does not wrap `s2n_connection_ktls_enable_send/recv`, so two calls go through `s2n-tls-sys`; builds C |
| rustls | Pure Rust, secret export for kTLS | No server external PSK in any release; the draft PR accepts only RFC 9258 imported identities, which tlshd does not send (crates-01, crates-03) |
| openssl | TLS 1.3 PSK server works today | SHA-384 PSKs need hand-written FFI; its kTLS is unreachable through `SslStream`; secrets only via the keylog callback (crates-10, crates-11, crates-27) |
| GnuTLS bindings | Same library as tlshd | LGPL, brand new or unmaintained, no kTLS or secret export (crates-12) |

If the issue #5 spike finds s2n-tls unusable, the fallback is the
openssl crate with hand-written FFI for the SHA-384 PSK callback and
kTLS installed from the keylog secrets. The spike's decision record
must say so before any TLS code lands.

Spike: s2n-tls stays ([record §1](auth-tls-spike.md#1-verdict)). The
"Against" cell above understates one point: in a vendored build the
safe `s2n-tls` crate cannot do the kTLS switch at all, so the whole
connection goes through `s2n-tls-sys`
([record 3.2](auth-tls-spike.md#32-the-ktls-switch)).

### Record layer (decided by the user: kTLS only)

- **kTLS** (picked): the TLS library does only the handshake. The
  kernel then encrypts and decrypts, so io_uring receives and sends on
  the queue thread see plaintext through the socket's own
  `recvmsg`/`sendmsg` (tls-14). The queue-thread code does not change.
- A userspace record layer would put a TLS library and its buffers on
  the IO path, against the zero-allocation rule.

### Where the handshake runs

- **The control thread** (picked), inside the TCP transport's
  per-connection `handshake` (`src/tcp/transport.rs:64`), before the
  ICReq. That code already runs per connection on Tokio and allocates
  freely.
- On the queue thread: it would allocate on the IO thread, and s2n
  must own the socket while it switches it to kTLS.

### Where TLS PSKs come from (decided by the user: B)

- A. The `.nvme` keyring only: the same as nvmet, but always needs root.
- **B. A keyring named by the new `--tls-keyring` option, default
  `.nvme`** (picked). Run as root, it works like nvmet. Run as another
  user, the admin inserts the same keys into a keyring that user owns
  (`nvme gen-tls-key --insert --keyring <name>`). Either way iotgt
  reads the exact bytes nvme-cli derived, so it never reimplements
  nvme-cli's key derivation (research open question 18).
  Spike: this works, but not as one command run by the admin. The
  keyring must hang under that user's user keyring, and nvme-cli must
  run as that user in a session keyring that holds it
  ([record 3.11](auth-tls-spike.md#311-a-non-root-target)).
- C. PSKs in the config file: iotgt would have to reproduce nvme-cli's
  derivation exactly, and the file's permissions would be the only
  protection.

### Where DH-HMAC-CHAP secrets come from (Claude's call)

- **The config file per host at startup, plus a control-socket
  operation for changes while running** (picked). At startup:
  `hosts[].dhchap`, which `src/nvmet.rs` already reads, with nvmet's
  four attributes, names and value syntax, so a test can set up both
  targets from one description. While running: `SET_HOST_DHCHAP`, the
  equivalent of writing nvmet's configfs attributes. It follows the
  existing `ADD_NAMESPACE` pattern. Issue #4 needs it, because
  re-authentication after a secret change is one of its acceptance
  tests, and blktests nvme/045 also changes the target's hash and group
  between re-authentications (research §1.11, §4.6).
- Re-reading the config file on every Negotiate, as nvmet re-reads
  configfs: file IO and parsing on the admin thread, and editing the
  file would change a live target without any explicit step.
- Separate secret files: more moving parts for no gain.

## 5. Decisions

### 5.1 Made by the user

| Decision | Choice |
|---|---|
| TLS library | s2n-tls, with MSRV raised to 1.91 |
| Record layer | kTLS only |
| PSK store | the keyring named by `--tls-keyring`, default `.nvme` |
| `tsas = tls1.3` with `treq = not required` before TLS exists | refuse to start (issue #2, done) |

### 5.2 Claude's calls, for review

The rule: match nvmet wherever the Linux host can observe the
difference, and do the more correct thing where it cannot.

| Topic (research §6) | Choice |
|---|---|
| Secrets (6.1) | config `hosts[].dhchap` at startup; `SET_HOST_DHCHAP` on the control socket while running, effective at the next admin-queue Negotiate, as nvmet |
| How exact the TLS failure results must be | the host's outcome must match nvmet: the connect fails or succeeds, and the host retries or gives up, the same way. The exact errno and dmesg text on a failed handshake may differ. Each difference found becomes a row in 5.3, not a reason to change library (6.10, issue #5) |
| Queues that authenticate (6.9) | admin queue only, as nvmet. An IO-queue Connect to a controller that has not authenticated yet is refused (5.3) |
| Non-data TLS records (6.15) | end the connection (plain RECV gets -EIO, tls-15) |
| Send flags and records (6.16) | keep iotgt's current batched SENDMSG; each send closes a record |
| close_notify on teardown (6.17) | none, as nvmet |
| DH-HMAC-CHAP on a TLS queue (6.18) | not asked for, as nvmet: no ATR when the queue has TLS |
| Secure concatenation before issue #7 (6.19) | non-zero SC_C answered with CONCAT_MISMATCH; since issue #7 only what nvmet refuses (6.7) |

### 5.3 Deliberate differences from nvmet

A Linux host using nvme-cli's defaults behaves the same against
either choice in each case. Where a non-default setup can tell the
difference, the row says so.

| Topic | nvmet | iotgt | Why |
|---|---|---|---|
| DH group (6.8) | keeps the configured group even if the host did not offer it (auth-08) | configured group if offered, else DHGROUP_UNUSABLE | nvmet's choice can pick a group the host never offered |
| Stalled exchange (6.10) | the timer, armed after each AUTH_SEND, only rewinds the step to NEGOTIATE (auth-25) | before the first authentication, one limit from Connect, never extended, fails the controller; once authenticated, the timer only rewinds the step, as in nvmet | otherwise a half-authenticated controller lives forever, and a host could hold it by restarting the exchange |
| DH key pair (6.11) | one per controller, reused | fresh per exchange | ephemeral as the spec intends, and no key pair state to keep; exchanges happen only at connect and re-auth |
| Failure quirks (6.12) | Success1 build failure not fatal; reload failure reported late (auth-17, auth-35, auth-36) | same in-band Failure1/Failure2 reporting without the quirks | quirks are accidents of nvmet's code |
| Plaintext detection on a "not required" port (6.13) | blocking 8-byte MSG_PEEK; a short peek or an error falls back to plaintext (tls-05). Two cases from a run (spike record 3.9): a ClientHello whose first 8 bytes arrive in two segments is taken as plaintext and fails, and a client that sends nothing holds up the port's other accepts | wait for 8 bytes with a deadline; an error or timeout closes. The slow ClientHello is served, and an idle client holds up nobody | a short first segment must not downgrade the port |
| PSK identity NQN (6.14) | not checked (tls-35) | the hostnqn in the identity must equal the Connect's; otherwise the Connect fails with CONNECT_INVALID_HOST\|DNR. The subsysnqn is not compared | access lists are by host NQN, so without this a host holding any valid PSK can claim another host's NQN. One PSK reused for several subsystems or for discovery still works. A host that uses a PSK made for a different host NQN (`--tls-key`) is refused, where nvmet accepts it |
| `dhchap_ctrl_key` without `dhchap_key` | silently unused | refused at startup, for a host this process would challenge | a key that silently does nothing looks like protection |
| IO-queue Connect before authentication | accepted; IO commands then fail, because CC.EN cannot be set before authentication (auth-28) | refused with AUTH_REQUIRED\|DNR | iotgt's IO commands do not check CC.EN (`src/io.rs`), so the Connect is the only gate. The Linux host connects IO queues only after authenticating |
| AUTH commands on IO queues (6.9) | accepted (`nvmet_parse_fabrics_io_cmd`), though no IO queue gets ATR | refused with INVALID_FIELD\|DNR, kept so by issue #4 | no authentication work runs on a queue thread. A host from Linux 6.16 sends none there. A host before 6.16 that re-authenticates logs one `qid N: authentication failed` warning per IO queue, and keeps working |

As built (issue #6): four more differences, each a row in
[`nvmet-comparison.md`](../nvmet-comparison.md). `treq` = `required` on
a port that cannot do TLS is refused at startup, where nvmet serves
plaintext (§7 there). An IO queue whose TLS state differs from its
admin queue's is refused (§3 there; section 7 below). An
authentication exchange that the host starts unasked on a TLS queue
gets INVALID_FIELD|DNR, where nvmet runs it (§3 there). A TLS record
that is not data ends the connection whatever it is, where nvmet goes
on after a warning-level alert (§2 there). The plaintext-detection row
also covers a TLS-only port, and first bytes that are neither an ICReq
nor a ClientHello are closed at once
([`architecture.md`](../architecture.md#42-tls-on-nvmetcp) §4.2).

## 6. Design

### 6.1 Configuration

**Hosts.** A `hosts[]` entry may carry a `dhchap` object, with nvmet's
attribute names and value syntax (research §1.12):

```json
"hosts": [
  { "nqn": "nqn.2014-08.org.nvmexpress:uuid:...",
    "dhchap": { "key": "DHHC-1:00:...:", "ctrl_key": "DHHC-1:01:...:",
                "hash": "hmac(sha384)", "dhgroup": "ffdhe3072" } }
]
```

- Defaults as nvmet: `hash` = `hmac(sha256)`, `dhgroup` = `null`. An
  empty string means unset, as configfs shows it.
- Format checks run on every `hosts[]` entry, linked or not, and any
  failure refuses to start: the DHHC-1 format and CRC of `key` and
  `ctrl_key` (research §1.7), and the hash and group names. A `hosts[]`
  NQN listed twice is refused too: configfs cannot hold two, and letting
  the last entry win could drop a key.
- One setting is refused at load: a `ctrl_key` without `key`. Issue #3
  also refused `ctrl_key` with `key`, and any `dhgroup` other than
  `null` on a host with a `key`; issue #4 serves both. A group without a
  key asks for nothing, as in nvmet. The refusal is scoped to a host
  this process would challenge: one listed in `allowed_hosts` of a
  subsystem that a port of this process's transport exports and that
  has `allow_any_host` off. The error names that subsystem. Any other
  host loads, since one config file is often shared by the TCP and the
  RDMA process. A `ctrl_key` without `key` stays refused on purpose: a
  key that silently does nothing looks like protection.
- `check_host_auth` (`src/nvmet.rs:95`) stops refusing keyed hosts and
  instead hands their keys to the subsystem model, so Connect can find
  them. The subsystem's allowed-hosts check stays as it is.
- Secrets live in a type that zeroes its memory on drop and whose
  `Debug` prints no key bytes.

**Ports.** `addr.treq` and `addr.tsas` set the port's mode, which
`NvmePort` carries to the handshake:

| tsas | treq | Mode |
|---|---|---|
| `none` or empty | `not specified`, `not required` or empty | plain |
| `tls1.3` | `required`, `not specified` or empty | TLS only (nvmet turns "not specified" into "required", research §2.1) |
| `tls1.3` | `not required` | TLS or plaintext |
| anything else | | refused, as since issue #2 (`Addr::check_security`, `src/nvmet.rs:146`) |

RDMA ports keep their current checks: their `tsas` is a QP type, and
`treq = required` is still refused.
As built (issue #6): `Addr::tls_mode` in `src/nvmet.rs` replaced
`check_security`; the messages are in
[`usage.md`](../usage.md#startup-refusals).

**Options.**

- `--tls-keyring <NAME>`, default `.nvme`: the keyring searched for
  `psk` keys. It is found by description, as libnvme's
  `nvme_lookup_keyring` does.
  Spike: that lookup fails for a non-root target in a private session
  keyring, and for root the keyring must also be linked into the
  process keyring
  ([record 3.10](auth-tls-spike.md#310-the-psk-from-the-keyring),
  [3.11](auth-tls-spike.md#311-a-non-root-target)).
- `--send-zc` does not apply to TLS connections. They use plain sends,
  and startup logs that once when a TLS port and `--send-zc` are both
  configured.
  Spike: confirmed, and it must be done per connection: with zero-copy
  send left on, the connect works and the first large read drops the
  connection ([record 3.5](auth-tls-spike.md#35-zero-copy)).

### 6.2 Startup checks

Before serving, with a message that says what to fix:

1. A TLS port in a build without the `tls` feature: refuse.
2. A TLS port when kTLS is unavailable: refuse. How to probe is the
   builder's call; one way is switching a connected loopback socket
   pair to the `tls` ULP.
3. A TLS port when the `--tls-keyring` keyring cannot be found or
   searched: refuse. The message mentions root and `--tls-keyring`.
4. Every DH-HMAC-CHAP setting parses (6.1).

No check needs any PSK to exist yet. Keys are looked up per handshake,
so an admin can add hosts without restarting iotgt.

Spike: checks 2 and 3 must also cover the kernel modules a non-root
target cannot load itself, `tls` and `nvme-keyring`
([record 6.2](auth-tls-spike.md#62-left-out)).
As built (issue #6): check 1 runs for every port before any port
process is forked; checks 2 and 3 run in each TLS port's own process
([`architecture.md`](../architecture.md#7-control-ops-and-configuration)
§7, "Startup checks of a TLS port").

### 6.3 TLS accept path (control thread)

In `TcpTransport::handshake`, before `accept_handshake`:

```text
handshake(stream, port):
  plain mode           -> today's path
  TLS-or-plaintext     -> wait for 8 bytes (deadline)
                            looks like ICReq (type 0, hlen 128) -> today's path
                            else                                -> tls()
                            error or timeout                    -> close
  TLS-only             -> tls()

tls(stream):
  s2n server: TLS 1.3 only, AES-128-GCM-SHA256 and AES-256-GCM-SHA384,
              PSK only, no session tickets, kTLS for TLS 1.3 allowed
  PSK chosen by the identity the client offers (below)
  handshake with a deadline (nvmet's value)
  switch TX and RX to kTLS (s2n-tls-sys); failure -> close
  free the s2n connection (it sends nothing)
  remember the identity's hostnqn
  -> today's accept_handshake and read_connect, now over kTLS
  QueueConn carries the identity's hostnqn to the queue
```

Spike: four corrections to this path
([record §6](auth-tls-spike.md#6-what-the-design-got-wrong-or-left-out)).
The 8-byte check is needed on a TLS-only port too, before s2n sees the
socket ([record 3.9](auth-tls-spike.md#39-plaintext-detection-by-the-first-8-bytes)).
The s2n connection is owned through `s2n-tls-sys`, not the safe crate
([record 3.2](auth-tls-spike.md#32-the-ktls-switch)). s2n's blinding
must be set to self-service, and a failed handshake must be closed at
once and without an alert, or the host sees a different error than
from nvmet
([record 3.7](auth-tls-spike.md#37-handshake-time-and-deadline),
[4.4](auth-tls-spike.md#44-differences)).

As built (issues #6 and #24): one limit of 10 s from the accept covers
the first bytes, the handshake and the ICReq, and one of 120 s the
Connect; first bytes that are neither an ICReq nor a ClientHello are closed at once and never reach s2n; and
`QueueConn` carries a `TlsPeer` with the identity's host NQN
([`architecture.md`](../architecture.md#42-tls-on-nvmetcp) §4.2).

The identity check happens when the Connect runs
(`fabrics_exec::connect`, on the admin and IO queues alike). A
mismatch gets CONNECT_INVALID_HOST|DNR and a log line with both NQNs,
so the host stops at once instead of retrying. The project rule
against silent closes applies once the NVMe/TCP connection exists.
This design closes without a status only before the ICReq exchange
(plaintext detection, TLS handshake failures), where nvmet closes too
and no PDU can carry an error yet.

PSK lookup:

- The Linux host offers one identity, `NVMe<v><R|G><hh> <hostnqn>
  <subsysnqn>[ <digest>]` (research §2.3).
- Parse it, refuse unknown versions and hash ids, then search the
  `--tls-keyring` keyring for a `psk` key with that description and
  read its payload.
- Hash 01 means SHA-256 and the AES-128-GCM suite; 02 means SHA-384
  and AES-256-GCM.
- `G` identities are generated keys from secure concatenation and are
  looked up in iotgt's own table (6.6).
  As built (issue #7): `concat::GeneratedPsks`, one table per port;
  a `G` identity is never looked up in the keyring.
- An unknown identity fails the handshake and closes the connection.
- Behind a small trait, so unit tests run without root or keyrings.

After the hand-off, `QueueConn` records that the connection is TLS, and
the send loop uses plain SENDMSG on it.

### 6.4 Queue thread on TLS connections

No code change: the receive (ring mode, multishot, and the direct tail)
and send paths work on a kTLS socket as on TCP. A non-data record makes
the receive fail with -EIO (tls-15), and the existing error path tears
the connection down. The log line for that error says it may be a TLS
alert or KeyUpdate. Teardown sends no close_notify.

Spike: confirmed, with three additions. The connection's zero-copy
send flag must be off ([record 3.5](auth-tls-spike.md#35-zero-copy)).
-EPIPE at the host's disconnect is normal on kTLS and is not an error
([record 3.3](auth-tls-spike.md#33-receive-on-the-queue-thread)). Optional:
the `TLS_RX_EXPECT_NO_PAD` socket option avoids most of the kernel's
per-record copy when the host sends no padding; what it is worth was
not measured ([record 3.5](auth-tls-spike.md#35-zero-copy)). For the -EIO,
see [record 3.4](auth-tls-spike.md#34-non-data-records).
As built (issue #6): all three are in, and `TLS_RX_EXPECT_NO_PAD` is
set after the switch
([`architecture.md`](../architecture.md#42-tls-on-nvmetcp) §4.2, rows
"kTLS switch", "Zero-copy send" and "Queue thread").

### 6.5 Discovery log

Discovery log entries carry the port's `treq` and, for TLS ports,
`tsas.tcp.sectype = 2`, as nvmet formats them (research §2.7). Today
iotgt writes `treq = 0` for every entry (`src/admin.rs:456`). Check
byte for byte against kernel nvmet fixtures
(`testing/capture-nvmet-fixtures.sh`).

### 6.6 DH-HMAC-CHAP

Pieces:

- **Codec** (sans-IO, new module): AUTH_SEND (fctype 0x05) and
  AUTH_RECEIVE (0x06) command fields, and the Negotiate, Challenge,
  Reply, Success1, Success2, Failure1 and Failure2 messages (research
  §1.1 to §1.4).
- **Crypto** (pure functions): DHHC-1 decoding and the key transform
  (§1.6, §1.7), the response HMACs (§1.6), FFDHE with the RFC 7919
  groups (issue #4), and the secure-concatenation PSK derivation (§3,
  issue #7). Crates: RustCrypto `hmac`, `sha2`, `hkdf`, `crypto-bigint`
  for FFDHE (crates-37, crates-38), `zeroize`. Compare HMACs in
  constant time.
- **Exchange state**, per controller on the admin queue (`AdminState`):
  step, T_ID, challenges, session key, deadline.

Flow:

- **Connect** (`src/fabrics_exec.rs:57`): after the subsystem and host
  checks, if the host entry has a key and the connection is not TLS,
  set ATR (bit 17) in the result and mark the admin queue
  "authentication pending" (research §1.9). Only qid 0 sets ATR.
- **Gate:** while authentication is pending, admin commands other than
  Fabrics ones get AUTH_REQUIRED|DNR. That check goes after the
  existing ready check in `dispatch::execute` (`src/dispatch.rs:328-340`).
  Property Set gets the same in `fabrics_exec`. Property Get,
  AUTH_SEND and AUTH_RECEIVE are never gated.
- **IO queues:** AUTH_SEND and AUTH_RECEIVE are refused
  (INVALID_FIELD|DNR), which keeps all of it off the queue threads. The
  Linux host sends none at Connect, because ATR is never set on an IO
  queue. During re-authentication (a `dhchap_secret` write in sysfs)
  the host runs the exchange on IO queues only in older kernels. Linux
  6.16 and later (kernel commit f791252b6496) skip every IO queue that
  has not authenticated, and neither nvmet nor iotgt sets ATR on an IO
  queue, so such a host sends no AUTH command there and logs nothing.
  A host before 6.16 runs the exchange on each IO queue after qid 0,
  with the same key. After a key change the qid 0 exchange fails first,
  and the controller ends on both targets. nvmet accepts the commands
  on IO queues (`nvmet_parse_fabrics_io_cmd`). Against iotgt an old host
  logs one `qid N: authentication failed` warning per IO queue, since
  that is soft state, and keeps working.
  An IO-queue Connect to a controller whose admin queue
  has not authenticated gets AUTH_REQUIRED|DNR (5.3). The controller
  registry holds that flag, because iotgt's IO commands do not check
  CC.EN the way nvmet's do.
- **Exchange:** as research §1.5, with the selection rules of 5.3. A
  final failure tears the controller down (§1.8).
- **Timer:** nvmet's duration (KATO, or 120 s when KATO is 0;
  auth-25). nvmet arms it after each AUTH_SEND and, when it fires, only
  rewinds the step. iotgt arms it at the admin Connect of a host that
  must authenticate. Before the first authentication it is one limit
  from Connect and an AUTH_SEND does not extend it, so a host that goes
  silent, or restarts the exchange again and again, cannot hold the
  controller. When it passes, the controller fails. Once the host has
  authenticated, each AUTH_SEND re-arms it as in nvmet, and when it
  passes the exchange is rewound to Negotiate: the controller and its
  IO queues stay. Delivering Success1 or Failure1 clears it, and a
  delivered Failure1 still ends the controller. It runs in the admin
  queue's liveness tick (`src/liveness.rs`).
- **Data:** AUTH_SEND carries host data (up to 1168 bytes for an
  ffdhe8192 Reply) and AUTH_RECEIVE returns data. Today, the only
  fabrics command with host data is Connect, and the handshake reads
  its data specially. AUTH_SEND must use the admin queue's normal
  data-out path on both transports: TCP in-capsule data or R2T, and
  RDMA keyed SGL (research open question 4).
- **Re-authentication** (issue #4): the host starts a new exchange on
  an authenticated admin queue. Each admin-queue Negotiate uses the
  host's settings as they are at that moment, with nvmet's rules
  (research §1.11): changes are soft state that take effect at the
  next exchange, and a live controller keeps its old keys if the
  secret was removed.
- **`SET_HOST_DHCHAP`** (issue #4), on the control socket:
  `{hostnqn, key, ctrl_key, hash, dhgroup}`, with each field optional,
  as with single configfs writes. Values are checked as at load time.
  A bad value is refused and changes nothing. Replies and
  `LIST_CONTROLLER` never show key bytes. The settings are shared with
  the admin thread the way the subsystem model already shares
  namespace changes, and old secrets are zeroed when replaced.

Issue #4 must measure how long ffdhe8192 key generation plus the
shared secret takes. If it would stall the admin thread for long
enough to delay other controllers' keep-alives, move that work off the
admin thread. How is the builder's call. Measured in issue #4 (research
§7, question 8): about 20 ms for the pair (key generation plus shared
secret) in ffdhe8192, so all FFDHE work runs on helper threads
(`offload`) and the admin thread awaits it.

### 6.7 Secure concatenation (issue #7)

- It needs a TLS-or-plaintext port, because the first admin connect is
  plaintext (host-32).
- SC_C NEWTLSPSK or REPLACETLSPSK on qid 0 runs the exchange with
  research §3's rules: non-null group, C2 always sent, no Success2.
- After Success1, derive the TLS PSK and its `NVMe1G..` identity with
  research §3's formulas, and store them in an in-memory table keyed
  by identity, with the kernel's 3600 s lifetime. REPLACETLSPSK
  replaces the entry.
- iotgt does its own handshake, so the generated key never goes into
  a kernel keyring.
- On the TLS reconnect, no ATR is set (the queue has TLS, 6.6). This
  matches research open question 27 once confirmed in the VM.

As built (issue #7), where it differs from the list above:

- The port's mode is not asked, as nvmet does not ask: on a TLS-only
  port the host's plaintext connection is closed before any exchange,
  and on a plain port the exchange succeeds and the handshake fails.
  `testing/run_tls.sh` compares both with nvmet.
- The PSK is derived at the Reply. It is stored once the host is
  authenticated: at the Reply when S2 = 0, which is what the Linux
  host sends, else at Success2. nvmet calls `nvmet_auth_insert_psk`
  at the same two points, but at Success2 it has already freed C1, C2
  and the session key, so it stores a key only for S2 = 0
  ([`nvmet-comparison.md`](../nvmet-comparison.md)).
- REPLACETLSPSK arrives on a TLS admin queue, where Connect started no
  session (6.6): the Negotiate starts one, with the host already
  authenticated. The new PSK replaces the entry that the queue's last
  exchange stored, at the first one that of the queue's own generated
  PSK; a queue that came in with a retained PSK has none to replace
  then.
- SHA-512 has no PSK identity: the exchange succeeds and nothing is
  stored, as with nvmet.
- No ATR on the TLS reconnect is confirmed: `tests/tls.rs`, and the
  VM run, where the host logs no `qid 0: authenticated` after the
  handshake.
- The code is `auth_exec` (rules, `store_psk`), `dhchap` (derivation)
  and `concat` (the table); [`architecture.md`](../architecture.md) §5
  has the as-built description.

### 6.8 RDMA

DH-HMAC-CHAP runs the same way on RDMA: the work lives in
`fabrics_exec` and the admin dispatch, which both transports share. TLS
does not exist on RDMA.

### 6.9 Testing

- **Oracle:** for every interop case, run the same configuration
  against kernel nvmet and iotgt in the VM and compare the host's
  result, status and dmesg lines (research §4.4). Mirror the blktests
  cases in research §4.6. Where nvme/045 writes nvmet's configfs host
  attributes, the iotgt run uses `SET_HOST_DHCHAP`.
- **Known answers:** the crypto has unit tests with values from the
  kernel and nvme-cli: DHHC-1 decoding, the key transform, responses
  and the concatenation derivation. Capture them from nvmet runs and
  `nvme check-tls-key` output rather than computing them with our own
  code.
- **Fail closed:** each startup refusal in 6.1 and 6.2, each gate in
  6.6, a wrong PSK, an unknown identity, an NQN mismatch, plaintext on
  a TLS-only port, and a short or slow first segment on a
  TLS-or-plaintext port.
- **No root in unit tests:** the PSK lookup trait gets an in-memory
  implementation. Only VM tests touch real keyrings.
- **tlshd in the guest:** guest tests start tlshd themselves and wait
  until it is ready (research open questions 15 and 16). The dev box's
  tlshd service is disabled.
  Spike: the recipe is in [record 3.6](auth-tls-spike.md#36-tlshd), and
  what else the tests need in
  [record 6.3](auth-tls-spike.md#63-for-issue-6s-tests).
- **Non-root keyring:** run iotgt as an ordinary user with
  `--tls-keyring` pointing at that user's keyring, with keys inserted by
  nvme-cli. This confirms option B works end to end.

### 6.10 Order of work

| Issue | Delivers |
|---|---|
| issue #3 | done: codec, hash-only host authentication (`null` group), ATR, gate, timer, failures, config `key` and `hash`. It refused `ctrl_key` and the FFDHE groups, which issue #4 then added |
| issue #4 | done: FFDHE groups, `ctrl_key` and Success2, re-authentication, `SET_HOST_DHCHAP`. The exchange on IO queues was left out: hosts from 6.16 do not run it there, and older ones only log a warning per IO queue (5.3) |
| issue #5 | done, see [auth-tls-spike.md](auth-tls-spike.md): s2n-tls stays. It was a spike, throwaway: s2n-tls server versus tlshd as client with a raw NVMe identity; PSK chosen per identity; kTLS switch via `s2n-tls-sys`; ICReq read over kTLS on Tokio, then IO on the io_uring queue thread; the GnuTLS key_share question (research open question 26); MSRV 1.91 builds. **Failure paths too:** unknown identity, wrong key, and a plaintext host on a TLS-only port, each run against kernel nvmet and against the spike, recording what the host sees (research open questions 23 and 24). Ends with a decision record: s2n-tls, or the openssl fallback. The fallback is chosen only if s2n-tls cannot complete the success path with tlshd, or cannot give the host the same outcome on a failure path (5.2) |
| issue #6 | done: the `tls` feature (s2n-tls, MSRV 1.91), the three port modes, the first-bytes check on both TLS modes, the keyring PSK store with a non-root path, the handshake on the control thread and the kTLS switch, the host NQN check at Connect, no ATR on a TLS queue, the refusal of an IO queue whose TLS state differs from its admin queue's, `treq` and `tsas` in the discovery log, the three startup checks, `tests/tls.rs` and the VM comparison with nvmet (`testing/run_tls.sh`). Not done: the TLS throughput measurement on real hardware. As built: [`architecture.md`](../architecture.md#42-tls-on-nvmetcp) §4.2 |
| issue #7 | secure concatenation |

The auth track (issue #3, issue #4) and the TLS track (issue #5,
issue #6) can proceed in parallel. Issue #7 needs both.

### 6.11 Documents to update with the code

`docs/architecture.md` (authoritative as-built), `docs/usage.md` (the
`dhchap` fields, `SET_HOST_DHCHAP`, port modes, `--tls-keyring`, root), and
`docs/nvmet-comparison.md` (the differences in 5.3). Also
`docs/nvmet-gap-analysis.md`, `docs/roadmap.md`, and the MSRV in
`CLAUDE.md`.

## 7. Left to the builder

- How s2n-tls picks the PSK by the offered identity: a client-hello
  callback, a PSK selection callback, or appending candidates. The
  spike shows which works.
  Spike: all three work; use the PSK selection callback
  ([record 3.1](auth-tls-spike.md#31-psk-selection)).
- How the handshake drives s2n on a non-blocking socket with Tokio
  readiness, and the exact deadlines (match nvmet's values).
  Spike: `s2n_negotiate()` inside `TcpStream::try_io()` on the fd s2n
  was given, with a 10 s deadline
  ([record 3.2](auth-tls-spike.md#32-the-ktls-switch),
  [3.7](auth-tls-spike.md#37-handshake-time-and-deadline)).
- How to probe kTLS at startup.
  Spike: the check was not built; the same `setsockopt` run on a
  loopback socket pair also catches a missing `tls` module
  ([record 6.2](auth-tls-spike.md#62-left-out)).
- Module and type names, error texts, log levels.
- Where the authentication timer lives, and whether FFDHE work leaves
  the admin thread (6.6).
- Whether an IO queue whose TLS state differs from its admin queue's
  should be refused. Check what nvmet does in issue #6 first, then
  match it, or refuse if nvmet has no rule.
  Issue #6: nvmet has no rule (`nvmet_execute_io_connect` and
  `nvmet_ctrl_find_get` compare the NQNs and the cntlid, and nothing
  reads `sq->tls_key` there), so iotgt refuses, either way round, with
  CONNECT_INVALID_PARAM|DNR.

## 8. Research questions still open

These get settled inside the issues named. "Answered" means the issue
#5 spike answered it; the link goes to the section of its decision
record, [auth-tls-spike.md](auth-tls-spike.md), that holds the answer
and its evidence.

| Question (research §7) | Settled in |
|---|---|
| 4: transport data paths for AUTH_SEND | settled in issue #3 (research §7) |
| 5: ATR and ASCR bit positions | ATR settled in issue #3 (research §7); ASCR belongs to issue #7 |
| 9: blktests nvme/044 invalid ctrl key | settled in issue #4 (research §7) |
| 12: bytes the TLS library read past the handshake, sequence numbers at hand-off | answered: s2n-tls holds none ([record 3.2](auth-tls-spike.md#32-the-ktls-switch)) |
| 13: a non-data record on a provided-buffer receive | answered: -EIO, fatal ([record 3.4](auth-tls-spike.md#34-non-data-records)) |
| 14: zero-copy send with TLS device offload | open: not looked at by the spike ([record §7](auth-tls-spike.md#7-not-answered-not-run)) |
| 15, 16: tlshd readiness and systemd in the guest | answered: wait for tlshd's `Kernel capabilities:` log line; the guest has no systemd ([record 3.6](auth-tls-spike.md#36-tlshd)) |
| 17: cipher suites tlshd offers | answered ([record 3.6](auth-tls-spike.md#36-tlshd)) |
| 21, 22: nvmet alert parsing and stalls | moot: non-data records end the connection |
| 23, 24: what the host sees on TLS failures | answered: -110 for an unknown identity or a wrong key, -104 at once for a plaintext host, the same from nvmet and the spike ([record 4.2](auth-tls-spike.md#42-failure-cases)); then issue #6 tests |
| 26: GnuTLS key_share and HelloRetryRequest | answered: key shares for X25519MLKEM768 and secp256r1; no HelloRetryRequest occurs, and tlshd accepts one ([record 3.6](auth-tls-spike.md#36-tlshd)) |
| 27: no ATR on the concatenation TLS reconnect | answered by issue #7: none; the host does not authenticate again on the TLS queue (`testing/run_tls.sh`, the `concat-*` cases) |

Settled by this design: 1 (5.3), 2 (5.2), 3 (5.3), 8 (5.3), 18 (the
keyring holds what nvme-cli derived; the spike confirmed it by a run,
[record 3.10](auth-tls-spike.md#310-the-psk-from-the-keyring)), 19
(5.3), 20 (5.3; the spike ran both behaviours,
[record 3.9](auth-tls-spike.md#39-plaintext-detection-by-the-first-8-bytes)),
25 (s2n-tls chosen, and kept by the spike).
