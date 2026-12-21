# TLS spike, issue #16: the stock host over TLS against kernel nvmet

Reference run for the TLS spike (issue #5). Everything below was observed
in one VM run of `testing/run_tls_spike.sh` unless it says "from the
source".

- Run it: `testing/run_tls_spike.sh` (needs only `vng`; about 1 minute).
  Ends with `[tls-spike] RESULT: PASS`.
- Only some cases: `testing/run_tls_spike.sh sha256 plaintext`.
- Full record of a run: `testing/vmtest/data/tls_spike_result.txt`
  (git-ignored). `TLS_SPIKE_KEEP_PCAP=1` keeps the packet captures there too.
- Guest: kernel 7.3.7-200.fc44, nvme-cli 2.16, ktls-utils 1.4.0,
  GnuTLS 3.8.14, tshark 4.6.10.
- Scripts: `testing/run_tls_spike.sh` (launcher),
  `testing/vmtest/tls_spike.sh` (guest).

## Result per case (target: kernel nvmet, port `tsas=tls1.3`, `treq=required`)

| Case | Host key | `nvme connect` exit | `nvme connect` message | Controller | Namespace | `fio --verify` |
|---|---|---|---|---|---|---|
| sha256 | `NVMe1R01 <host0> <subnqn> <digest>`, named with `--tls-key` | 0 | `connecting to device: nvme0` | yes, `tls_mode=tls`, `tls_key` set | yes | pass |
| sha384 | `NVMe1R02 <host1> <subnqn> <digest>`, named with `--tls-key` | 0 | `connecting to device: nvme0` | yes, `tls_mode=tls`, `tls_key` set | yes | pass |
| sha256-auto | plain `--tls`; the kernel finds `NVMe1R01 <host0> ...` in `.nvme` | 0 | `connecting to device: nvme0` | yes, `tls_mode=tls`, `tls_key` set | yes | pass |
| unknown-id | `NVMe1R01 <host2> <subnqn> <digest>`, which the target does not have | 1 | `Failed to write to /dev/nvme-fabrics: Connection timed out` / `could not add new controller: failed to write to nvme-fabrics device` | no | no | - |
| wrong-key | `NVMe0R01 <host3> <subnqn>`, same identity on the target, different key | 1 | same as unknown-id (`Connection timed out`) | no | no | - |
| plaintext | none (no `--tls`) | 1 | `Failed to write to /dev/nvme-fabrics: Connection reset by peer` / `could not add new controller: failed to write to nvme-fabrics device` | no | no | - |

The `Failed to write ...` line only shows with `-v`; without it the message
is the second line alone.

The host gives up in every failure case: `nvme connect` returns within
0.3 s and no controller exists one second later (no reconnect attempts).

### Kernel log lines, host side

The `start TLS` and `handshake done` lines are `dev_dbg`; the script turns
them on with dynamic debug (`func nvme_tcp_tls_done +p`,
`func nvme_tcp_start_tls +p`). Without that only the lines marked (*) show.

| Case | Host kernel log |
|---|---|
| sha256, sha384, sha256-auto | `nvme nvme0: queue 0: start TLS with key <serial>`; `queue 0: TLS handshake done, key <serial>, status 0`; `queue 0: TLS handshake complete` (*); `creating 4 I/O queues.` (*); the same three lines for queues 1 to 4; `mapped 4/0/0 default/read/poll queues.` (*); `new ctrl: NQN "...", addr 10.99.0.2:4420, hostnqn: ...` (*) |
| unknown-id | `nvme nvme0: queue 0: start TLS with key <serial>`; `queue 0: TLS handshake done, key 0, status -110`; `queue 0: TLS handshake complete, error -110` (*) |
| wrong-key | the same three lines as unknown-id, also -110 |
| plaintext | `nvme_tcp: queue 0: failed to receive icresp, error -104` (*) (no `nvme nvme0:` prefix) |

### Kernel log lines, target side (nvmet; `pr_debug` except the first)

| Case | nvmet log |
|---|---|
| success cases | `nvmet: Created nvm controller 1 for subsystem ... for NQN ..., TLS.`; per queue `nvmet_tcp: queue N: TLS ServerHello`, `nvmet_tcp_tls_key_lookup: queue N using TLS PSK <serial>`, `queue N: TLS handshake done, key <serial>, status 0` |
| unknown-id, wrong-key, plaintext | `nvmet_tcp: queue 0: TLS ServerHello`; `queue 0: TLS handshake done, key 0, status -13` |

### What tlshd logged (`loglevel=1`)

| Case | Host tlshd | Target tlshd |
|---|---|---|
| success | `Using psk identity <identity>`, `start ClientHello handshake`, `Session description: (TLS1.3)--(AES-128-GCM)` (or `AES-256-GCM`), `Handshake request succeeded`, once per queue | `Session description: ...`, `Handshake request succeeded`, once per queue |
| unknown-id | `Connection terminated prematurely`, `Handshake request failed` | `failed to search 'psk' key '<identity>'`, `gnutls: Error in password/key file. (-31)`, `Handshake request failed` |
| wrong-key | `Connection terminated prematurely`, `Handshake request failed` | `gnutls: An illegal parameter has been received. (-55)`, `Handshake request failed` |
| plaintext | nothing (the host never calls tlshd) | `audit: Received record packet of unknown type 0`, `gnutls: An unexpected TLS packet was received. (-15)`, `Handshake request failed` |

### On the wire (tcpdump on the veth, read with tshark)

| Case | First connection |
|---|---|
| success | ClientHello (1695 bytes for SHA-256, 1733 for SHA-384), ServerHello + ChangeCipherSpec (1227 bytes), then encrypted records. No HelloRetryRequest. 5 ClientHellos and 5 ServerHellos per connect (admin queue + 4 IO queues) |
| unknown-id, wrong-key | ClientHello, then the target closes with FIN. **No alert is sent**, no ServerHello |
| plaintext | the 128-byte ICReq, then the target answers with RST |

## What the failure cases answer

- **Research open question 23** (errno for an unknown identity or a wrong
  key): the host sees **-110 (ETIMEDOUT)** for both, not EACCES. Cause:
  nvmet's tlshd fails its handshake and closes the socket without sending a
  TLS alert. The host's tlshd then gets `GNUTLS_E_PREMATURE_TERMINATION`,
  which `tlshd_start_tls_handshake()` turns into ETIMEDOUT ("Ask the kernel
  to retry"); every other GnuTLS error, a received alert included, becomes
  EACCES (ktls-utils 1.4.0 `src/tlshd/handshake.c`). On the target side nvmet
  gets -13 (EACCES).
- **Expected difference for the spike target** (from the source, not run):
  a TLS library that sends an alert on these failures makes the host's tlshd
  report EACCES, so the host would log `error -13` and nvme-cli would print
  `Permission denied` where nvmet gives -110 / `Connection timed out`. To
  look identical the target must close without an alert.
- **Research open question 24** (plaintext host on a `treq=required`
  port): **-104 (ECONNRESET), at once** (connect returned in 0.15 s), not
  the 10 s ICResp timeout. The target's tlshd reads the ICReq as a TLS
  record, fails, and the socket is closed with unread data, hence the RST.

## tlshd in the guest

- The guest has no systemd: PID 1 is `virtme-ng-init`, and
  `systemctl is-active tlshd` says "System has not been booted with systemd"
  (research open question 16). The script starts `tlshd` itself.
- Config written by the script and passed with `-c`:

  ```ini
  [debug]
  loglevel=1
  tls=0
  nl=0

  [authenticate]
  ```

  `loglevel=1` gives the identity, the session description and the priority
  strings. `tls` (the GnuTLS debug level) stays 0 on purpose: what GnuTLS
  prints at high levels was not checked for key material.
- Start: `tlshd -s -c <config> >log 2>&1 &` (`-s` copies the log to stderr).
- **Readiness** (research open question 15): wait for the line
  `Kernel capabilities: session_tags=... remote_peerids=...` in that log.
  From the source (`tlshd_genl_dispatch()` in `netlink.c`): tlshd joins the
  `tlshd` multicast group of the `handshake` netlink family with
  `nl_socket_add_membership()` and only then calls
  `tlshd_detect_kernel_caps()`, which logs that line at notice level (so it
  should not depend on `loglevel`; only `loglevel=1` was run). Observed: the line appeared within ~200 ms, and the
  number of generic netlink sockets with a non-zero Groups mask in
  `/proc/net/netlink` (column `Eth` = 16) went from 0 to 1. The `Pid` column
  there is a netlink port id, not the process id, so it cannot be matched to
  tlshd's pid. No connect in any run failed with -3 (ESRCH) after this wait.
- **Two tlshd processes are needed for the failure cases on one machine**
  (from the source, `server.c` and `netlink.c`): the server side finds the
  PSK with `keyctl_search(KEY_SPEC_SESSION_KEYRING, "psk", <identity>)`, and
  each handshake child links the request's keyring into that session
  keyring. A tlshd that serves both ends, or that can reach the host's
  keyring, finds the host's key for the target. So:
  - the target is in its own network namespace (veth pair, 10.99.0.1 host,
    10.99.0.2 target; `nsenter --net`). The handshake netlink family is per
    namespace, so the host's connects go to the host's tlshd and nvmet's
    accepts to the target's. The nvmet listener is born in the namespace of
    the process that writes the port's subsystem symlink;
  - the target's tlshd is started with `keyctl session tlshd-nvmet tlshd ...`
    so its session keyring holds only `.nvme` (plus `.nfs`, `.nfsd`);
  - the host's tlshd shares the script's session keyring, which holds the
    host's keyring, so it can read the key it is told to use.
  A spike target that does its own handshake needs no tlshd on its side;
  only the host's stays.

## nvme-cli key commands (no key material shown)

`<hostN>` is `nqn.2014-08.org.nvmexpress:uuid:0a0a0a0a-1111-2222-3333-55555555555N`,
`<subnqn>` is `nqn.2026-12.io.iotgt:tls-spike`. The host's keys go into a
keyring `tls-spike-host`, the target's into `.nvme`.

```sh
keyctl session tls-spike <script>           # see "Surprises" 1
keyctl clear %:.nvme
keyctl newring tls-spike-host @s

# SHA-256 PSK (hmac 1), identity version 1 -> "NVMe1R01 <host0> <subnqn> <digest>"
nvme gen-tls-key --keyring=tls-spike-host --hostnqn=<host0> --subsysnqn=<subnqn> --hmac=1 --identity=1 --insert
#   prints the interchange key "NVMeTLSkey-1:01:...:" and "Inserted TLS key <serial>"
# the same key for the target:
nvme check-tls-key --keyring=.nvme --hostnqn=<host0> --subsysnqn=<subnqn> --identity=1 --keydata=<interchange key> --insert

# SHA-384 PSK (hmac 2) -> "NVMe1R02 <host1> <subnqn> <digest>", interchange key "NVMeTLSkey-1:02:...:"
nvme gen-tls-key --keyring=tls-spike-host --hostnqn=<host1> --subsysnqn=<subnqn> --hmac=2 --identity=1 --insert
nvme check-tls-key --keyring=.nvme --hostnqn=<host1> --subsysnqn=<subnqn> --identity=1 --keydata=<interchange key> --insert

# unknown identity: a key only the host has
nvme gen-tls-key --keyring=tls-spike-host --hostnqn=<host2> --subsysnqn=<subnqn> --hmac=1 --identity=1 --insert

# wrong key: identity version 0 -> "NVMe0R01 <host3> <subnqn>" on both sides, two different random keys
nvme gen-tls-key --keyring=tls-spike-host --hostnqn=<host3> --subsysnqn=<subnqn> --hmac=1 --identity=0 --insert
nvme gen-tls-key --keyring=.nvme          --hostnqn=<host3> --subsysnqn=<subnqn> --hmac=1 --identity=0 --insert

# connect; <serial> is the decimal form of the "Inserted TLS key" value
nvme connect -t tcp -a 10.99.0.2 -s 4420 -n <subnqn> -i 4 --hostnqn=<hostN> --hostid=<uuid> --tls --tls-key=<serial>
nvme connect ... --tls          # sha256-auto: the kernel searches .nvme itself
nvme connect ...                # plaintext
```

- The wrong-key case needs identity version 0: a version 1 identity ends in
  a digest of the key, so a different key always has a different identity.
- The key payload in the keyring was 32 bytes for an hmac 1 key (seen with
  `keyctl pipe <serial> | wc -c` in a scratch run). The hmac 2 length was
  not measured; tlshd picks its SHA-384 list for a 48-byte key (from the
  source), and that list is what the SHA-384 case offered.
- The script greps every recorded file and the whole kernel log for each
  interchange key and for each keyring payload (hex and base64) and fails if
  one is found. Result: none found. Key serials and identities (which
  include the version 1 digest, sent in clear in the ClientHello) do appear.

## What tlshd offers (research open questions 17 and 26)

Observed two ways: tlshd's own debug log (`loglevel=1`) prints its GnuTLS
priority strings at startup, and the ClientHello was captured with
`tcpdump -i <veth> tcp port 4420` and decoded with
`tshark -d tcp.port==4420,tls -Y 'tls.handshake.type == 1'`. The ClientHello
was the same on all 5 connections of a connect.

Priority strings:

- SHA-256 PSK: `-COMP-ALL:-VERS-ALL:+VERS-TLS1.3:%NO_TICKETS:-CIPHER-ALL:+AES-128-GCM:+AES-128-CCM:+DHE-PSK:+ECDHE-PSK`
- SHA-384 PSK: `-COMP-ALL:-VERS-ALL:+VERS-TLS1.3:%NO_TICKETS:-CIPHER-ALL:+AES-256-GCM:+CHACHA20-POLY1305:+DHE-PSK:+ECDHE-PSK`

ClientHello:

| Field | SHA-256 PSK (32-byte key) | SHA-384 PSK (48-byte key) |
|---|---|---|
| Cipher suites, in order | `TLS_AES_128_GCM_SHA256` (0x1301), `TLS_AES_128_CCM_SHA256` (0x1304), `TLS_DHE_PSK_WITH_AES_128_GCM_SHA256` (0x00aa), `TLS_DHE_PSK_WITH_AES_128_CCM` (0xc0a6) | `TLS_AES_256_GCM_SHA384` (0x1302), `TLS_CHACHA20_POLY1305_SHA256` (0x1303), `TLS_DHE_PSK_WITH_AES_256_GCM_SHA384` (0x00ab), `TLS_DHE_PSK_WITH_CHACHA20_POLY1305_SHA256` (0xccad), `TLS_ECDHE_PSK_WITH_CHACHA20_POLY1305_SHA256` (0xccac) |
| supported_versions | TLS 1.3 only (0x0304) | same |
| supported_groups, in order | X25519MLKEM768 (0x11ec), SecP256r1MLKEM768 (0x11eb), SecP384r1MLKEM1024 (0x11ed), x25519 (0x001d), secp256r1 (0x0017), x448 (0x001e), secp521r1 (0x0019), secp384r1 (0x0018), ffdhe2048 to ffdhe8192 (0x0100 to 0x0104) | same |
| key_share | **X25519MLKEM768 (1216 bytes) and secp256r1 (65 bytes)** | same |
| psk_key_exchange_modes | `psk_dhe_ke` (1) only | same |
| pre_shared_key | one identity, the raw NVMe identity string | same |
| Other extensions | ec_point_formats, signature_algorithms, encrypt_then_mac, extended_master_secret, record_size_limit, renegotiation_info; GnuTLS sends the extensions in a different order each time | same |

What nvmet's tlshd chose: `TLS_AES_128_GCM_SHA256` for the SHA-256 PSK and
`TLS_AES_256_GCM_SHA384` for the SHA-384 PSK, key share X25519MLKEM768,
selected identity 0, no HelloRetryRequest.

For the spike server this means:

- A server that accepts X25519MLKEM768 or secp256r1 needs no
  HelloRetryRequest. One that insists on x25519 or secp384r1 has to send
  one (both are in supported_groups but have no key share). Whether tlshd
  accepts a HelloRetryRequest was not tested here: nvmet never sends one.
- The TLS 1.2 PSK suites in the list are dead entries: only TLS 1.3 is in
  supported_versions.
- With a SHA-384 PSK tlshd also offers `TLS_CHACHA20_POLY1305_SHA256`, a
  SHA-256 suite that cannot be used with that PSK's binder hash. A server
  must still pick `TLS_AES_256_GCM_SHA384` for hash 02.

## Timing

`nvme connect` (5 handshakes plus the NVMe connect) took 0.15 to 0.28 s. On
queue 0, from the host's `start TLS` to `TLS handshake done`: 102 ms for
the first handshake of the run, then 8 and 10 ms. The cause of the slow
first one was not looked into. The host's limit is
`nvme_tcp.tls_handshake_timeout` = 10 s.

## Surprises

1. **The guest's shell has no usable session keyring.** Under
   `vng --exec`, `keyctl newring <name> @u` works, but nvme-cli then fails
   to insert into that keyring (`Failed to insert key, error 13`) and
   `keyctl link` gets "Permission denied". Running the script under
   `keyctl session <name> <script>` fixes it. Inserting into `.nvme` works
   either way.
2. **`nvme gen-tls-key --keyring` takes a keyring name, not a decimal
   serial**: with the serial it fails with `Failed to insert key, error 126`.
3. **nvme-cli 2.16 never passes `keyring=` to the kernel here.**
   `nvme connect --tls --keyring=<name or serial>`, with or without
   `--tls-key-identity=<identity>`, writes only `...,tls` to
   `/dev/nvme-fabrics` (seen with `-vvv`), so the kernel searches `.nvme`.
   `--tls-key=<decimal serial>` does arrive, as `tls_key=0x<serial>`; a hex
   serial is misread. So a host key outside `.nvme` has to be named with
   `--tls-key=<decimal serial>`, and the host's tlshd must be able to read
   it (here: through the shared session keyring), because the kernel still
   hands tlshd `.nvme` as the handshake keyring.
4. **No alert on a failed PSK handshake**, and therefore -110 on the host
   instead of an access error (see above).
5. **The key share is post-quantum by default**: X25519MLKEM768 first, and
   that is what GnuTLS on the server side picks. The ClientHello is about
   1.7 kB because of it.
6. tlshd logs `Name or service not known` (host) or
   `Temporary failure in name resolution` (target) once per handshake: its
   reverse lookup of the peer address fails in the guest. Harmless.
7. The session description tlshd logs, `(TLS1.3)--(AES-128-GCM)`, has an
   empty key-exchange field; the group only shows on the wire.

## Adding the spike target

`testing/vmtest/tls_spike.sh` runs every case against each name in
`TLS_SPIKE_TARGETS` (default `nvmet`; comma-separated) and, with two
targets, prints what differs in the comparable part of each case (exit
status, message, controller, namespace, fio, host kernel log). A target is
two functions, `<name>_up` and `<name>_down`; `iotgt_up` is a stub that
fails. It must listen TLS-only on 10.99.0.2:4420 inside the namespace
(`tgt <command>`), serve `$LOOP`, and take its PSKs from `.nvme`.

## Acceptance criteria of issue #16

- tlshd configured, started and waited for by the script: yes.
- SHA-256 PSK (AES-128-GCM) and SHA-384 PSK (AES-256-GCM) connect, the
  namespace appears, `fio --verify` passes: yes, both.
- Three failure cases run: yes.
- Per case: connect status, controller, namespace, host kernel log: yes.
- Cipher suites and key-share groups recorded: yes.
- No PSK or derived key in any output: yes, checked by the script.
