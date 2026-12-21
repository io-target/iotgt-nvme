# TLS spike, issue #19: failure paths and plaintext detection

The three failure cases give the host the same result from the spike as
from kernel nvmet: same exit status, same message, same kernel log lines, no
controller, no retry. **No case was found where the host's outcome differs,
so nothing here is a reason to reconsider s2n-tls.** The spike now looks at
the first 8 bytes of a connection before s2n-tls sees the socket, and tells
an ICReq from a ClientHello on a TLS-only port and on a TLS-or-plaintext
port.

Everything below was observed in VM runs of the script unless it says "from
the source" (kernel tree at v7.4-rc6; the guest runs 7.3.7-200.fc44).

- Run it (about 8 minutes, ends with `[tls-spike] RESULT: PASS`):
  `TLS_SPIKE_TARGETS=nvmet,iotgt,nvmet_opt,iotgt_opt testing/run_tls_spike.sh`
- The refused cases 11 times each (about 6 minutes):
  `TLS_SPIKE_REPEAT=10 TLS_SPIKE_TARGETS=nvmet,iotgt testing/run_tls_spike.sh unknown-id wrong-key plaintext`
- The experiments of sections 4 and 5:
  `TLS_SPIKE_TARGETS=nvmet,iotgt_fin,iotgt_hold testing/run_tls_spike.sh unknown-id wrong-key plaintext`,
  `TLS_SPIKE_REPEAT=7 TLS_SPIKE_TARGETS=iotgt_hold testing/run_tls_spike.sh wrong-key`,
  `TLS_SPIKE_STOP_TLSHD=1 TLS_SPIKE_REPEAT=2 TLS_SPIKE_TARGETS=nvmet,iotgt testing/run_tls_spike.sh wrong-key`
- Record of a run: `testing/vmtest/data/tls_spike_result.txt` (git-ignored).
- Guest as in issue #18 (kernel 7.3.7-200.fc44, nvme-cli 2.16, ktls-utils
  1.4.0, OpenSSL 3.5.9 for the crafted client).
- Code: `first_bytes()`, `classify()` and `refuse_plaintext()` in
  `src/tcp/tls_spike.rs`, called from `TcpTransport::handshake`
  (`src/tcp/transport.rs`) before `tls_spike::accept()`.
- **Machine load.** 1-minute load average of the machine running the VM,
  before and after each run relied on: 0.35 and 0.80 (four targets), 0.87
  and 1.43 (11 repeats), 0.96 and 1.02 (`iotgt_fin`, `iotgt_hold`), 1.11
  and 1.01 (`iotgt_hold`, 8 runs), 0.67 and 0.88 (tlshd stopped). The
  script now writes both values into the record.
- Leak check in every run: 19 key strings searched in the recorded files
  (up to 138) and the kernel log, none found.

Targets added to the script:

| Target | What it is |
|---|---|
| `nvmet_opt` | nvmet port with `tsas=tls1.3` and `treq=not required` (this kernel accepts it and logs `Allow non-TLS connections while TLS1.3 is enabled`) |
| `iotgt_opt` | the spike with `IOTGT_TLS_SPIKE_MODE=optional`: TLS or plaintext |
| `iotgt_fin` | the spike refusing a plaintext host with a FIN (`IOTGT_TLS_SPIKE_REFUSE=fin`) |
| `iotgt_hold` | the spike keeping the socket open 12 s after a failed handshake (`IOTGT_TLS_SPIKE_FAIL_HOLD_MS=12000`) |

## 1. What the host saw: nvmet against the spike

TLS-only port (`nvmet`: `treq=required`; `iotgt`: the default mode). 11
connects per case and target, all 11 alike in every column but the time.
The controller is looked for one second after `nvme connect` returns.

| Case | Target | `nvme connect` exit, message (`-vvv`) | Time to fail, min / median / max | Controller | Host kernel log |
|---|---|---|---|---|---|
| unknown-id | nvmet | 1, `Failed to write to /dev/nvme-fabrics: Connection timed out` | 0.08 / 0.16 / 0.28 s | no | `nvme nvme0: queue 0: start TLS with key <serial>`; `queue 0: TLS handshake done, key 0, status -110`; `queue 0: TLS handshake complete, error -110` |
| unknown-id | spike | the same | 0.06 / 0.18 / 0.28 s | no | the same three lines |
| wrong-key | nvmet | 1, `... Connection timed out` | 0.10 / 0.14 / 0.25 s | no | the same three lines, -110 |
| wrong-key | spike | the same | 0.07 / 0.15 / 0.20 s | no | the same three lines |
| plaintext | nvmet | 1, `Failed to write to /dev/nvme-fabrics: Connection reset by peer` | 0.09 / 0.19 / 0.31 s | no | `nvme_tcp: queue 0: failed to receive icresp, error -104` |
| plaintext | spike | the same | 0.09 / 0.15 / 0.25 s | no | the same line |

Every message ends with `could not add new controller: failed to write to
nvme-fabrics device`. The first two log lines of the TLS cases are
`dev_dbg` (turned on by the script). The script's comparison says "the host
saw the same" for all six cases, and so it does for `nvmet_opt` against
`iotgt_opt`.

**Outcome, all three cases, both targets:** the connect fails, no
controller is left, the host does not retry (a first connect that fails is
not retried; from the source, the three errnos -110, -104 and -13 are also
treated alike by `nvmf_should_reconnect()`, which only stops for a DNR
status, `-EKEYREJECTED` and `-ENOKEY`. A reconnect of a live controller was
not run).

On the wire and on the target side (not visible to the host as such):

| Case | nvmet | Spike |
|---|---|---|
| unknown-id | ClientHello, then FIN from the target, no alert. tlshd: `failed to search 'psk' key`, GnuTLS -31. nvmet: `TLS handshake done, key 0, status -13` | ClientHello, then FIN, no alert. `keyring lookup failed: Required key not available`, then `S2N_ERR_NO_VALID_SIGNATURE_SCHEME` |
| wrong-key | ClientHello, FIN, no alert. GnuTLS -55 | ClientHello, FIN, no alert. `S2N_ERR_BAD_PSK_BINDER` |
| plaintext | 128-byte ICReq, then RST. tlshd reads it as a record: GnuTLS -15 | 128-byte ICReq, then RST. `first bytes: Icreq`, `ICReq on a TLS-only port, refused`; s2n never sees the socket |

No cleartext alert in any capture. The host's tlshd logs `Connection
terminated prematurely` in both TLS cases against both targets, which is
where -110 comes from (issue #16).

## 2. Differences the host can see

On the three failure cases as the spike now runs: **none.** Exit status,
message, controller, kernel log lines and the kind of close (FIN for the
TLS cases, RST for plaintext) are the same, and the times overlap.

Differences that exist, none of them in the host's outcome:

| Difference | Who sees it | Cause |
|---|---|---|
| A target that closes late after a failed handshake (10 s or more) turns the host's -110 into -13: `nvme connect` prints `Permission denied`, the log says `TLS handshake done, key 0, status -13` and `complete, error -13`, after 10.1 to 10.3 s. Seen 10 of 10 times with `iotgt_hold`. The spike as it is closes at once, so this is a difference only if issue #6 keeps a failed socket open | host: errno, log text and time; the outcome is the same (fails, no controller) | the host's tlshd gives its GnuTLS handshake a timeout too; it fires first (`gnutls: The operation timed out (-319)`), and tlshd reports every error but a premature close as EACCES |
| Under load the host can log `TLS handshake failed, error -110` in place of the `done`/`complete, error -110` pair | host: log text | the host's own 10 s wait, not the target (section 5) |
| Before this ticket: a plaintext host waited 10 s for the spike's refusal | host: time only | s2n took the ICReq for a record header and waited for more bytes. Gone with the 8-byte check (section 3) |
| `iotgt_fin`: FIN in place of RST for the plaintext refusal | nobody on the host: same exit status, message and log line | the host turns a short read of the ICResp into -104 itself (section 3) |
| An idle or short first segment on a TLS-or-plaintext port: the spike closes after 10 s, nvmet waits without limit and then serves plaintext | a crafted client; the stock host always sends 128 bytes or a whole ClientHello at once | by design (section 4) |
| A slow ClientHello on a TLS-or-plaintext port: the spike completes the handshake, nvmet fails it | a client whose ClientHello arrives in pieces | nvmet's short peek falls back to plaintext (section 4) |
| 16 bytes of garbage: nvmet resets at once, the spike closes with FIN after its 10 s handshake deadline | a crafted client | nvmet's tlshd rejects the record at once; s2n waits for the rest of a record it thinks is long. Could be closed at once by the 8-byte check (section 4) |
| A client that connects to a TLS-only port and sends nothing: both close with FIN after 10.0 s | no difference | both have a 10 s handshake deadline |

## 3. Point 1: a plaintext host on the TLS-only port

**The spike now refuses at once, with an RST, as nvmet does.**

- `first_bytes()` finds `00 00 80 00 80 00 00 00` (type 0, hlen 128, plen
  128) 5 to 50 µs after the spike starts waiting, and the connection is dropped with
  the 128 bytes still unread. A close with unread data makes the kernel
  send an RST; that is also why nvmet sends one (its tlshd fails and the
  socket is closed with the ICReq unread).
- Host: exit 1, `Connection reset by peer`,
  `nvme_tcp: queue 0: failed to receive icresp, error -104`, no controller.
  11 of 11 runs the same as nvmet's 11.
- Time for `nvme connect` to fail: spike 0.09 / 0.15 / 0.25 s, nvmet 0.09 /
  0.19 / 0.31 s (min / median / max of 11). Before the check: 10.1 s.
- **RST or FIN does not matter to the host.** `iotgt_fin` reads the ICReq
  and then closes: the capture shows FIN from the target and no RST, and
  the host reports the same exit status, the same `Connection reset by
  peer` and the same `error -104` (0.20 s). From the source,
  `nvme_tcp_init_connection()`: `if (ret >= 0 && ret < sizeof(*icresp))
  ret = -ECONNRESET`, so an EOF where the ICResp should be is reported as
  -104 as well. The RST is still the better copy of nvmet, and it costs
  nothing: do not read the bytes.

## 4. Point 2: plaintext detection, and a TLS-or-plaintext port

**It works as the design has it: the first 8 bytes are enough, read with
`MSG_PEEK` before s2n sees the socket, and both branches then run
unchanged.**

How the spike does it (`first_bytes()`):

- `SO_RCVLOWAT` is set to 8, the socket is waited on for readability, then
  `recv(8, MSG_PEEK | MSG_DONTWAIT)`; `SO_RCVLOWAT` goes back to 1. With
  the low-water mark at 8 the socket only turns readable when 8 bytes are
  there or the peer has closed, so a short first segment costs no wakeups
  and no polling loop. The control thread is not held meanwhile.
- A 10 s deadline. Fewer than 8 bytes by then, or a close before them:
  the connection is closed.
- The bytes stay in the socket: the plaintext path reads its ICReq as
  usual, and s2n reads its ClientHello as usual (`s2n_connection_set_fd`
  on the same fd, handshake and kTLS switch as in issue #18).
- Classification: ICReq = type 0, hlen 128, plen 128 (the three fields
  `nvmet_tcp_try_peek_pdu()` checks); ClientHello = content type 22,
  record version 3.x, handshake type 1 (`16 03 01 ll ll 01 ...`; seen:
  `16 03 01 06 9a 01 00 06`, `... 06 c0 ...` and `... 06 6d ...` from
  tlshd, `16 03 01 06 75 01 00 06` from OpenSSL). Anything else is "other" and goes to s2n, as the design says
  ("else -> tls()").

Tried, each at least once:

| First bytes | TLS-only (`iotgt`) | TLS-or-plaintext (`iotgt_opt`) |
|---|---|---|
| ICReq from the stock host (no `--tls`) | recognised, refused at once (section 3) | recognised on all 5 connections; plaintext; controller live, namespace, `fio --verify` pass, `tls_mode` absent |
| ClientHello from the stock host (`--tls`, SHA-256 and SHA-384 PSKs) | recognised; handshake, kTLS, fio pass | the same: connected with `tls_mode=tls`, fio pass |
| ClientHello from `openssl s_client` | recognised; handshake, ICResp and Connect response (152 bytes) | the same |
| Unknown identity, wrong key | refused, -110 | refused, -110 |

**Against nvmet configured the same way** (`nvmet_opt`): the six host
cases give "the host saw the same" (plaintext: connected, 0.07 s against
nvmet, 0.12 s against the spike; the TLS cases as on the TLS-only port).
The host's kernel log is identical; a plaintext controller has no
`tls_mode` attribute on either.

**A short or slow first segment** (a crafted client; `testing/vmtest/tls_spike.sh`,
"peek cases"):

| Client sends | `nvmet` (required) | `nvmet_opt` (not required) | `iotgt` (TLS-only) | `iotgt_opt` (TLS or plaintext) |
|---|---|---|---|---|
| nothing, for 13 s | FIN after 10.04 s (handshake timeout) | still open after 13 s; **a second client that sent a whole ICReq 2 s in got no answer in 5 s** | FIN after 10.00 s | FIN after 10.00 s; the second client got its ICResp at once |
| 4 bytes of an ICReq, then nothing | FIN after 10.04 s | still open after 13 s (`short read, 4 bytes missing`: plaintext); the other 124 bytes then get an ICResp | closed after 10.00 s (RST: 4 bytes unread) | closed after 10.00 s (RST) |
| 4 bytes of an ICReq, 1 s, the rest | RST at once after the rest | ICResp | refused at once after the rest (waited 1.000 s, then `Icreq`) | ICResp (waited 1.000 s) |
| a ClientHello whole (`s_client`) | handshake, 152 bytes | handshake, 152 bytes | handshake, 152 bytes | handshake, 152 bytes |
| 4 bytes of a ClientHello, 1 s, the rest | handshake, 152 bytes | **fails**: `short read, 4 bytes missing`, plaintext, `unexpected pdu type 22`, closed; `s_client`: unexpected EOF | handshake, 152 bytes | handshake, 152 bytes (waited 1.000 s, then `ClientHello`) |
| 16 bytes of 0xff | RST after 0.05 s | RST after 0.03 s | FIN after 10.00 s (s2n waits; `handshake FAILED: deadline`) | FIN after 10.00 s |

So, as the design expected from the source (research open question 20):

- nvmet's peek blocks the accept work until a first byte arrives, without
  a deadline, and other connections wait behind it. The spike's wait holds
  nothing up and ends after 10 s.
- nvmet takes fewer than 8 bytes as plaintext. A slow ICReq then works by
  luck and a slow ClientHello fails. The spike waits for 8 bytes and
  decides right both times.
- These are differences from nvmet in the spike's favour, and the stock
  host cannot run into them: it sends the ICReq or the ClientHello in one
  write. They belong in the design's table 5.3 row "Plaintext detection on
  a not-required port".

For issue #6:

- Do the check on a TLS-only port too, as the spike does: it is what makes
  the plaintext refusal immediate. The design's 6.3 has `TLS-only -> tls()`
  with no check.
- "Other" first bytes could be closed at once (a ClientHello is as easy to
  recognise as an ICReq), which would also make the garbage case match
  nvmet's quick close. Not run: the spike follows the design and hands
  them to s2n.
- The deadline for the 8 bytes and the handshake deadline are two separate
  10 s timers in the spike; one deadline from the accept is the simpler
  rule.

## 5. Point 3: `TLS handshake failed` or `TLS handshake complete, error`

**The host's own timing decides, not the target.** At low load neither
target ever produced the `failed` wording; a stopped tlshd on the host
produces it against both.

From the source (`nvme_tcp_start_tls()` in `drivers/nvme/host/tcp.c`,
`net/handshake/`):

- The host hands the socket to tlshd (`tls_client_hello_psk()`) and waits
  for the completion, at most `tls_handshake_timeout` (10 s).
- tlshd answers in time, with an error: `nvme_tcp_tls_done()` logs `TLS
  handshake done, key 0, status <n>` (`dev_dbg`) and the waiter logs
  **`TLS handshake complete, error <n>`**. `<n>` is what tlshd reported:
  -110 when the peer closed during the handshake (ktls-utils turns
  `GNUTLS_E_PREMATURE_TERMINATION` into ETIMEDOUT, issue #16), -13 for
  every other GnuTLS error.
- tlshd does not answer within 10 s: the wait times out, the host logs
  **`TLS handshake failed, error -110`** and cancels the request. There is
  no `done` line. This -110 is the kernel's own `-ETIMEDOUT`.

So `failed` means the host's side took 10 s: its tlshd was not scheduled,
or the handshake was still open after 10 s. A target that closes at once
cannot cause it. The run that showed it against the spike was under a load
average of about 100, where the upcall, tlshd's fork and GnuTLS did not
finish in 10 s; that it hit the spike's case and not nvmet's is chance.

Runs:

| What | Runs | Host kernel log | Connect time |
|---|---|---|---|
| wrong-key, nvmet, low load | 11 | 11 x `done, key 0, status -110` + `complete, error -110`; 0 x `failed` | 0.10 to 0.25 s |
| wrong-key, spike, low load | 11 | 11 x the same; 0 x `failed` | 0.07 to 0.20 s |
| unknown-id, nvmet and spike, low load | 11 each | 22 x the same; 0 x `failed` | 0.06 to 0.28 s |
| wrong-key, host tlshd stopped (`SIGSTOP`) during the connect, nvmet | 3 | 3 x `start TLS`, then `TLS handshake failed, error -110` | 10.23 to 10.59 s |
| the same, spike | 3 | 3 x the same | 10.33 to 10.64 s |
| wrong-key (9) and unknown-id (1), `iotgt_hold` (target closes 12 s after the failure) | 10 | 10 x `done, key 0, status -13` + `complete, error -13`; `nvme connect`: `Permission denied` | 10.13 to 10.34 s |

The last row is a third wording. When the target keeps the socket open,
two 10 s timers run on the host: the kernel's wait and the GnuTLS timeout
tlshd sets from the same value. tlshd's fired first every time (the
handshake took 10030 ms by the kernel log; the kernel's timer is a
timer-wheel timer, which at 10 s and HZ=1000 has a granularity of 512 ms,
from the table in `kernel/time/timer.c`; the stopped-tlshd runs took 10.2
to 10.6 s), GnuTLS reported -319, and tlshd turned that into
EACCES. Had the kernel's timer won, the line would have been `failed,
error -110`.

For issue #6: close a failed handshake at once and without an alert (the
spike does: self-service blinding, no hold). That is what makes the host
see nvmet's -110 pair. A target that delays the close gets the host -13 or
the `failed` line, and 10 s of waiting.

## 6. Point 4: unknown identity

**The same as nvmet, 11 of 11 runs each:** exit 1, `Connection timed out`,
no controller, the three log lines with -110, FIN from the target and no
alert, 0.06 to 0.28 s. Also the same on the TLS-or-plaintext port (1 run
each). One of the spike's 11 captures had an RST besides the two FINs;
which side sent it was not looked at, and the host's result was the same.

## Acceptance criteria of issue #19

- Unknown identity, wrong key and a plaintext host on a TLS-only port run
  against the spike: yes, 11 times each, and against nvmet the same.
- Table of connect status, controller and host kernel log lines for nvmet
  and the spike: section 1.
- Every host-visible difference listed; outcome differences flagged:
  section 2. No outcome difference found.
- Plaintext detection tried: an ICReq and a ClientHello each recognised
  from the first 8 bytes on the accept path, on a TLS-only and on a
  TLS-or-plaintext port: section 4.

## Not done, not checked

- A reconnect of a live controller into a failing handshake (whether the
  host retries the same way against both targets): from the source only.
- An idle client on `nvmet_opt` was watched for 13 s, not longer.
- Closing "other" first bytes at once.
- Fewer than 8 bytes followed by the client's own close (the spike's
  `peer closed before 8 bytes` branch) was not provoked on purpose.
- Why one unknown-id capture had an extra RST.
- The peek cases ran once per target.
- The script's `iotgt_report` used to fail the run when only refused cases
  were asked for against an iotgt target (no connection reached a queue
  thread); it now skips the report then.
- The branch is not pushed.
