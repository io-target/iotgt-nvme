# TLS spike, issue #20: zero-copy on kTLS and a non-root keyring

Two probes on the working spike.

- **Zero-copy send (`--send-zc`) fails on a kTLS socket.** The kernel
  refuses the op with -EOPNOTSUPP; it does not fall back to copying. The
  library's sender treats that as a fatal send error, so the connection
  closes. With zero-copy send turned off for the TLS connections only, the
  same port serves TLS and plaintext hosts, and the plaintext ones keep it.
- **The zero-copy receive ring (`--recv-buf-mb`) works on a kTLS socket.**
  Write payloads are kept in place in the ring at the same rate as on plain
  TCP (95.7 % of the payload bytes on both). What kTLS adds is inside the
  kernel: for TLS 1.3 it decrypts each record into a buffer of its own and
  copies it into the ring, unless `TLS_RX_EXPECT_NO_PAD` is set on the
  socket.
- **A non-root keyring works.** An ordinary user (no capability) put PSKs
  into a keyring of its own with nvme-cli, and the spike, run as that user
  with the keyring named in `IOTGT_TLS_SPIKE_KEYRING`, found and read them:
  the stock host connected and passed `fio --verify` for a SHA-256 and a
  SHA-384 PSK. It needs the keyring linked into the user's user keyring
  (`@u`), a session keyring that holds `@u` for the nvme-cli commands, and
  two links in the target (section 3).

No performance numbers were taken. The counts below say which code path
ran, not how fast.

Everything was observed in VM runs of the script unless it says "from the
source" (kernel tree at v7.4-rc6; the guest runs 7.3.7-200.fc44).

- Run it (each ends with `[tls-spike] RESULT: PASS`):
  - zero-copy send, about 5 minutes:
    `TLS_SPIKE_TARGETS=nvmet,nvmet_opt,iotgt_zc,iotgt_zc_opt,iotgt_zc_tlsoff testing/run_tls_spike.sh`
  - the receive ring, about 7 minutes:
    `TLS_SPIKE_TARGETS=nvmet,iotgt,iotgt_nopad,iotgt_ring,iotgt_ring_nopad,iotgt_ring_opt testing/run_tls_spike.sh`
  - the non-root keyring, about 6 minutes:
    `TLS_SPIKE_TARGETS=nvmet,iotgt,iotgt_user,iotgt_user_ml,iotgt_user_nolink testing/run_tls_spike.sh`
- Record of a run: `testing/vmtest/data/tls_spike_result.txt` (git-ignored).
- Guest as in issue #19 (kernel 7.3.7-200.fc44, nvme-cli 2.16, libnvme
  1.16.2, keyutils 1.6.3, ktls-utils 1.4.0). Target: iotgt `v0.1.0` as
  pinned; the iotgt repository was not touched.
- Code: `keyring_serial()`, `rx_no_pad()` and `zc_off_for_tls()` in
  `src/tcp/tls_spike.rs`; the per-connection `send_zc` in
  `TcpTransport::handshake` (`src/tcp/transport.rs`); counters in
  `src/tcp/recv.rs` and `src/tcp/send.rs`.
- **Machine load.** 1-minute load average of the machine running the VM,
  before and after each run relied on: 0.98 and 1.45 (zero-copy send), 1.45
  and 0.73 (receive ring), 0.95 and 1.56 (non-root keyring).
- Leak check in every run: 19 key strings (26 with the user's keyring)
  searched in 85 to 103 recorded files and the kernel log, none found.

Targets added to the script:

| Target | What it is |
|---|---|
| `iotgt_zc` | the spike with `--send-zc`, TLS-only port |
| `iotgt_zc_opt` | `--send-zc` on a TLS-or-plaintext port (`IOTGT_TLS_SPIKE_MODE=optional`) |
| `iotgt_zc_tlsoff` | the same, with zero-copy send off for the TLS connections (`IOTGT_TLS_SPIKE_ZC=tls-off`) |
| `iotgt_ring_opt` | `--recv-buf-mb 4` on a TLS-or-plaintext port: the ring on kTLS next to plain TCP |
| `iotgt_ring_nopad`, `iotgt_nopad` | the ring, and the classic receive, with `TLS_RX_EXPECT_NO_PAD` (`IOTGT_TLS_SPIKE_RX_NO_PAD=1`) |
| `iotgt_user` | the target as an ordinary user, PSKs in a keyring of that user (`IOTGT_TLS_SPIKE_KEYRING`) |
| `iotgt_user_nolink` | the same without the links (`IOTGT_TLS_SPIKE_NO_LINK=1`) |
| `iotgt_user_ml` | `iotgt_user` with `RLIMIT_MEMLOCK` lifted |

## 1. Zero-copy send on kTLS: fails

**`SEND_ZC` and `SENDMSG_ZC` complete with -EOPNOTSUPP (errno 95) on a kTLS
socket. Nothing is sent, and nothing is copied in its place.**

What the sender does with `--send-zc` (the library's `StreamSender`): a
batch whose PDUs carry 12288 bytes of payload or more on average goes out
zero-copy, first as a vectored fixed-buffer `SEND_ZC`, and when that is
refused as a plain `SENDMSG_ZC`; smaller batches go out with `SENDMSG` as
without the option.

`iotgt_zc`, the three success cases (15 connections):

| | Observed |
|---|---|
| Connect | works: `nvme connect` exit 0, controller and namespace appear. Every response of the bring-up is under the threshold |
| Small batches | sent with `SENDMSG` as without the option: 159 `SENDMSG` ops on kTLS connections that have `send_zc=true` (165 PDUs staged in 162 batches, the three refused ones included) |
| First batch at the threshold | `SEND_ZC` and then `SENDMSG_ZC`, once each per case: 3 + 3 ops in the opcode histogram, all six ended with -EOPNOTSUPP. The send path logs `errno 95 (Operation not supported)` and the connection is closed. `zc_batches=0`: no zero-copy batch was ever sent |
| Notification CQEs | all six carry `IORING_NOTIF_USAGE_ZC_COPIED` (`zc_copied=6`). That is not a copy: the kernel sets the flag when a zero-copy op used no zero-copy at all (from the source, `io_notif_tw_complete`: `nd->zc_copied \|\| !nd->zc_used`), and here the op sent nothing |
| Host | within a second of `new ctrl` the host's own reads of the new namespace hit it: `nvme nvme0: starting error recovery`, `Reconnecting in 10 seconds...`. The reconnect works (handshake, connect) and the next large read fails the same way. Eight 128k direct reads got no answer in 8 s, in all three cases. `nvme disconnect` ends it |
| Target | stays up; the next connect is served |

Where the refusal comes from (from the source): `io_send_zc_prep()` always
adds `MSG_ZEROCOPY` (`io_uring/net.c`), TCP's `SOCK_SUPPORT_ZC` stays set
on a kTLS socket, so the op reaches `tls_sw_sendmsg()`, which returns
-EOPNOTSUPP for any flag outside its list (`net/tls/tls_sw.c`) before it
touches the data. So the research finding tls-20 holds on the running
kernel. `TLS_TX_ZEROCOPY_RO` is for sendfile on device offload and does not
change this.

The library does not fall back either. `ship_batch()` goes on by copy only
for ENOMEM and ENOBUFS (the pinned-page budget); EOPNOTSUPP from the plain
`SENDMSG_ZC` is returned as the send error. A fallback there would be safe,
since the refusal comes before any byte is queued, but it is not needed:

**Turning it off per connection is enough.** `QueueConn.send_zc` is already
a field of each connection, set in `TcpTransport::handshake`, which knows
whether it did a TLS handshake. `iotgt_zc_tlsoff` (one port, `--send-zc`):

| Connections | `send_zc` | Result |
|---|---|---|
| TLS (15, three cases) | false | connected, `fio --verify` pass; 5138 PDUs in 2477 `SENDMSG` batches |
| plaintext (5, one case) | true | connected, `fio --verify` pass; 128 zero-copy batches, 133 `SEND_ZC` ops |

The host saw the same from `iotgt_zc_tlsoff` as from `nvmet_opt` in all
six cases.

For comparison, the plaintext host on `iotgt_zc_opt`: zero-copy send works
on plain TCP in this setup (161 batches, 168 `SEND_ZC` ops, `fio --verify`
pass). Every one of its notifications reports that the kernel copied
(`zc_copied=168`): the path is a veth pair, where a zero-copy skb is copied
on the way, as on loopback. So this guest cannot show a zero-copy send that
stays zero-copy, on TLS or without it.

## 2. The zero-copy receive ring on kTLS: works

What "zero-copy" means for `--recv-buf-mb`: each connection receives with a
multishot `RECV` from a provided-buffer ring of its own (two sub-buffers,
consumed incrementally), and a write payload that lies whole in one
sub-buffer is **retained**: the slot's data points at the bytes in the ring
(`try_retain_payload()` in `src/tcp/recv.rs`), the sub-buffer stays pinned
until the command completes, and the payload is never copied into a slot
buffer. A payload that would run past the end of the sub-buffer is copied
into a leased buffer as in classic mode. Issue #18 showed the multishot
receive works on kTLS and left open whether retention happens there.

**It does, at the same rate as on plain TCP.** `iotgt_ring_opt`, one port,
the same fio job (2 jobs, 4k to 128k writes) over TLS and in plaintext:

| Socket | Connections | Write payloads | Retained in the ring | Copied |
|---|---|---|---|---|
| kTLS (three cases) | 15 | 1476, 100.7 MB | 1428, 96.3 MB (95.7 %) | 48, 4.3 MB |
| plain TCP (one case) | 5 | 492, 33.6 MB | 476, 32.1 MB (95.7 %) | 16, 1.4 MB |

- `fio --verify` passes in all four cases, so the retained bytes are the
  right ones, for AES-128-GCM and AES-256-GCM.
- All of it came in through the ring: 0 classic receives, 0 direct tails,
  20 `IORING_OP_RECV` submitted for 20 connections.
- `iotgt_ring` (TLS-only, with the record cases of issue #18): 1904 of
  1968 payloads retained, 128.3 of 134.2 MB.
- Retention is decided in userspace from where the payload starts in the
  sub-buffer, so the transport under the socket does not enter into it.
  The 3 % that is copied is the payloads that straddle the end of a
  sub-buffer, the same share on both.

**What kTLS costs here is a copy inside the kernel, and it can be
avoided.** From the source (`tls_sw_recvmsg()`, `tls_update_rx_zc_capable()`
in `net/tls/tls_sw.c`): the kernel decrypts a record straight into the
receiver's buffer only when `zc_capable` is set, and for TLS 1.3 that needs
`setsockopt(SOL_TLS, TLS_RX_EXPECT_NO_PAD, 1)`, because the content type is
the last byte of the record and padding may come before it. Without the
option every record is decrypted into a clear-text skb and then copied.
With it the kernel decrypts in place and repeats the work only for a record
that turns out to have padding (`TlsDecryptRetry`, `TlsRxNoPadViolation`).

Seen with a kprobe on `alloc_skb_with_frags()`, which is where the
clear-text skb comes from (`tls_alloc_clrtxt_skb()`, inlined), counted by
the task that called it. The same fio job over 15 kTLS connections each
time; the list shows the 8 busiest tasks, so a thread with fewer calls than
the eighth is missing from a sum:

| Target | `TLS_RX_EXPECT_NO_PAD` | Calls by the `iotgt-io*` threads |
|---|---|---|
| `iotgt_ring_opt` (ring) | off | 10625 |
| `iotgt_ring_nopad` (ring) | on, reads back 1 on every connection | 40 |
| `iotgt_zc_tlsoff`, `iotgt_user_ml` (classic) | off | 10667, 10715 |
| `iotgt_nopad` (classic) | on | 869 |

- With the option the retained payloads were the same (1428 of 1476,
  96.2 MB), `fio --verify` passes for both suites, and `TlsDecryptRetry`,
  `TlsRxNoPadViolation` and `TlsDecryptError` did not move: the host's
  kernel sends no padding.
- The classic receive keeps about 870 because a record that does not fit
  in what is left of the 64 KiB scratch buffer cannot be decrypted in
  place; the 2 MiB sub-buffers of the ring almost never end mid-record.
- The option is not specific to the ring: it removes the same copy for the
  classic receive and the direct tail.
- It is one `setsockopt` after the kTLS switch, which needs no privilege
  and no library change. s2n-tls does not set it.

The io_uring zero-copy receive op (`IORING_OP_RECV_ZC`, zcrx) is a
different thing; neither the target nor the library uses it, and by the
research (tls-19) it refuses a kTLS socket.

## 3. A non-root keyring: works

The user: uid 1000 in the guest, started with `setpriv --reuid 1000
--regid 1000 --clear-groups --inh-caps=-all --bounding-set=-all`, so with
no capability (`CapEff` and `CapBnd` 0) and no supplementary group.

**Result** (`iotgt_user`, the target run by that user in a session keyring
of its own, PSKs in its keyring `tls-spike-user`):

| Case | Result |
|---|---|
| sha256 (the key the user generated with `gen-tls-key --insert`) | connected, `tls_mode=tls`, `fio --verify` pass |
| sha384 (inserted by the user with `check-tls-key --insert`) | connected, `fio --verify` pass |
| sha256-auto | connected, `fio --verify` pass |
| unknown-id, wrong-key, plaintext | refused, as from nvmet |

"The host saw the same" as from nvmet in all six cases. The target logs
`PSK keyring found in the user keyring (@u): keyring;1000;1000;3f010000;tls-spike-user ... uid=1000 euid=1000`.

### What the user does

```sh
keyctl newring <name> @u                        # once; any session keyring
# then, in a session keyring that holds @u:
nvme gen-tls-key   --keyring=<name> --hostnqn=<h> --subsysnqn=<s> --hmac=1 --identity=1 --insert
nvme check-tls-key --keyring=<name> --hostnqn=<h> --subsysnqn=<s> --identity=1 --keydata=<key> --insert
```

- **The keyring goes into the user keyring (`@u`).** There it outlives the
  processes that made and filled it (four separate ones in the run, then
  the target) and is found by any later process of that uid. A keyring
  made in a session keyring is gone when the session ends.
- **nvme-cli needs a session keyring that holds `@u`.** nvme-cli links the
  keyring into the session keyring before it adds the key. In the run,
  the same `gen-tls-key --insert` gave:

  | Session keyring of the nvme-cli process | Result |
  |---|---|
  | none (the user-session keyring `_uid_ses.1000` stands in) | `Failed to insert key, error 13` |
  | a new one that does not hold `@u` (`keyctl session -`) | `Failed to insert key, error 13` |
  | a new one with `@u` linked (`keyctl session - sh -c 'keyctl link @u @s && exec nvme ...'`) | `Inserted TLS key <serial>` |

  The reason is possession. A keyring made with `keyctl newring` has
  permissions `3f010000`: everything for its possessor, only "view" for
  its owner by uid. Adding a key needs "write", so the process must
  possess the keyring, that is, reach it from its session, process or
  thread keyring. With no session keyring the user-session keyring is
  searched and `@u` under it does count (from the source,
  `search_cred_keyrings_rcu()`), but nvme-cli's link to "the session
  keyring" makes the kernel install a new, empty one first
  (`lookup_user_key()` with `KEY_LOOKUP_CREATE`: `join_session_keyring(NULL)`),
  and from then on the keyring is out of reach. The same mechanism
  explains issue #16's surprise 1 (root, in the guest's shell).
- A login session has what is needed: `pam_keyinit` gives it a session
  keyring `_ses` that holds `_uid.<uid>` (seen with `keyctl show @s` in a
  login shell on the dev box; no login session was run in the guest).

### What the target does

A key nvme-cli inserts has permissions `3b010000`: view, read, search,
link and setattr for its possessor, only "view" for its owner by uid. So
the owner's uid alone reads nothing, as root's uid alone does not for
`.nvme` (issue #17). `keyring_serial()` in the spike:

1. `KEYCTL_SEARCH` in `KEY_SPEC_USER_KEYRING` for a `keyring` called
   `<name>`: finds it, and only a keyring under the caller's own `@u`.
2. `KEYCTL_LINK` of `@u` into the process keyring. `@u` grants its owner
   every permission by uid, so this always works.
3. `KEYCTL_LINK` of the named keyring into the process keyring, which is
   allowed now that the keyring is possessed through `@u`; then `@u` is
   unlinked again. The process possesses the one keyring and its keys.
4. Per handshake, as before: `KEYCTL_SEARCH` for the `psk` key by the
   offered identity, `KEYCTL_READ`.

When the search in `@u` finds nothing the spike falls back to the name
lookup in `/proc/keys` and the single link, which is the `.nvme` path.

This does not depend on the session keyring the target is started in. The
run starts it under `keyctl session`, a new session keyring without `@u`,
which is what a systemd service gets by default (`KeyringMode=private`;
not run under systemd). In that state, without the links:

| As uid 1000, session keyring without `@u` | Result |
|---|---|
| `keyctl search @u keyring <name>` | finds it |
| list the keyring, read a key, link the keyring into the session | `Permission denied`, all three |
| the same after `keyctl link @u @s` | a key reads as 32 bytes |
| `iotgt_user_nolink` (the target, no links) | `keyring lookup failed: Permission denied (os error 13)` for every identity; every TLS case refused, the host sees -110 as for an unknown identity |

Other things seen:

- **Root cannot use the user's keyring from outside.** As uid 0 the keyring
  is not listed in `/proc/keys` and a read of one of its keys gives
  `Permission denied`. A root-run target would have to be given the keys
  in `.nvme` or in a keyring of root's.
- **The user cannot see `.nvme`** (`Can't find 'keyring:.nvme'`; its
  permissions are `1f1f0000`, owner uid 0), so the default of
  `--tls-keyring` can only fail for a non-root target.
- **Keyring names are not unique.** Any user can make a keyring with any
  name, and `/proc/keys` lists every one the caller may view. The search in
  `@u` cannot pick up another user's keyring; a lookup by name in
  `/proc/keys` could, if that user had opened its permissions.
- Keys in a keyring do not survive a reboot (not run), the same as in
  `.nvme`: whatever inserts them must run at boot.
- From the source, not run: a non-root user's keys are limited by
  `/proc/sys/kernel/keys/maxkeys` (200) and `maxbytes` (20000, description
  plus payload; a version 1 identity with a 48-byte PSK is about 200
  bytes), so roughly 80 to 100 PSKs per user by default. Root's limits are
  1000000 and 25000000.
- When a user target is in the list the script lets that user generate
  host0's key, so the key the stock host then uses came out of the user's
  `gen-tls-key --insert`.

## 4. What else a non-root target cannot do

Everything the spike needs worked without a capability once these were in
place. Observed in the same runs:

| Thing | Without root | What it takes |
|---|---|---|
| The `psk` key type | `add_key: No such device` until the `nvme-keyring` module is loaded. A user cannot load it and the kernel does not load a key type on demand | root loads `nvme-keyring` once (`modprobe`, `modules-load.d`). It comes with `nvme-tcp` or `nvmet-tcp` on a box that uses them |
| kTLS, `setsockopt(TCP_ULP, "tls")` | `No such file or directory` (ENOENT) as long as the `tls` module is not loaded: the kernel only loads a ULP on demand for a caller with `CAP_NET_ADMIN` (from the source, `__tcp_ulp_find_autoload()`). The same call as uid 0 loaded the module, and then it worked for uid 1000 | root loads `tls` once. With the module there the switch itself (`TCP_ULP`, `TLS_TX`, `TLS_RX`, `TLS_RX_EXPECT_NO_PAD`) needs no privilege: `iotgt_user` switched all 15 connections |
| The backing block device | the loop device belongs to root | the script gives it to the user (`chown`). A file the user owns needs nothing |
| The port | 4420 binds: `ip_unprivileged_port_start` is 1024 | nothing |
| The control socket | the target exits at startup with `Permission denied`: the default path is in `$XDG_RUNTIME_DIR`, and the guest's environment has root's | `--control-socket <a path the user owns>`; a real login has the user's own `XDG_RUNTIME_DIR` |
| Fixed buffers for backend I/O | with the default `RLIMIT_MEMLOCK` (8 MiB in the guest) the buffer registration is refused, the target logs `fixed-buffer table full; disk IO on plain readv/writev` (12 times) and does its backend I/O with `READV`/`WRITEV` where root uses `READV_FIXED`/`WRITEV_FIXED`. It works: `fio --verify` passes | `iotgt_user_ml`, the same user with the limit lifted, is back on `READV_FIXED`/`WRITEV_FIXED` with no warning. io_uring charges registered buffers to the limit for a user without `CAP_IPC_LOCK` |
| CPU pinning | works (`io queue affinity` lines as for root) | nothing |
| `.nvme` | not visible | a keyring of the user's own, section 3 |

Not tried as the user: `--recv-buf-mb` and `--send-zc` (both pin more
memory against the same limit), and the RDMA transport.

## For issue #6

- `--send-zc` must not reach a TLS connection: set the connection's
  `send_zc` to false after a TLS handshake, as `iotgt_zc_tlsoff` does. The
  design already says so (section 6.1); no library change is needed.
  Without it the connect works and the first large read drops the
  connection, for ever.
- `--recv-buf-mb` needs nothing on a TLS port.
- Consider `TLS_RX_EXPECT_NO_PAD` after the switch: one `setsockopt`, and
  the kernel decrypts in place. It rests on the host sending no padding,
  which held for the Linux host here; a host that pads costs a second
  decrypt of those records (from the source), not an error. Whether it is
  worth it was not measured.
- `--tls-keyring <name>` for a non-root target: look the name up in the
  caller's user keyring first, and get possession by linking `@u`, then the
  keyring, into the process keyring. Looking only in `/proc/keys` and
  linking the keyring directly, as the design's 6.1 has it from libnvme,
  works for root and `.nvme` and fails for a user in a private session
  keyring.
- Startup checks (design 6.2). Check 2's probe, a loopback socket pair
  switched to the `tls` ULP, also catches the missing `tls` module for a
  non-root target (ENOENT; run as root the probe itself loads the module),
  and its message should say to load it. Check 3's message should name
  `nvme-keyring` too: without that module the user cannot even insert a
  key.
- The docs for a non-root target need the recipe of section 3 (keyring in
  `@u`; nvme-cli in a session that holds `@u`) and the list of section 4.

## Acceptance criteria of issue #20

- Zero-copy send recorded as working, failing, or falling back on a kTLS
  socket: **fails**, -EOPNOTSUPP, section 1.
- The zero-copy receive ring recorded the same way: **works**, section 2.
- No performance numbers taken: none were.
- An ordinary user inserts a key into a keyring of its own with nvme-cli,
  and the spike, run as that user, finds and reads it: **yes**, with a
  completed handshake and I/O, section 3.

## Not done, not checked

- A zero-copy send that stays zero-copy: the guest's veth path copies
  every one, with or without TLS.
- What `TLS_RX_EXPECT_NO_PAD` is worth, and a host that sends padded
  records.
- Why the classic receive with the option still makes about 870 clear-text
  allocations was reasoned from the source, not traced.
- The non-root target under systemd, in a real login session, with
  `--recv-buf-mb` or `--send-zc`, or over RDMA.
- The key quota of a non-root user, and keys across a reboot: from the
  source and the documentation.
- One uid only (1000), with nvme-cli 2.16's key permissions.
- The branch is not pushed.
