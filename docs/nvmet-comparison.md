# iotgt vs Linux kernel nvmet — design comparison

This file maps iotgt's design onto kernel nvmet, subsystem by subsystem:
what each side does, and why iotgt differs. For *what is missing* and
*where iotgt is ahead*, ranked, see
[`nvmet-gap-analysis.md`](nvmet-gap-analysis.md).

- **nvmet source:** `drivers/nvme/target/` (`core.c`, `tcp.c`, `rdma.c`,
  `admin-cmd.c`, `fabrics-cmd.c`, `discovery.c`, `io-cmd-bdev.c`,
  `io-cmd-file.c`, `nvmet.h`), checked against v7.4-rc2. References name
  functions, not line numbers.
- **iotgt source:** `crates/` on `main` at `e12c64b` (2026-08-30).
- **Performance:** head-to-head real-wire numbers against nvmet are the
  [`README.md`](../README.md#performance) tables (method:
  [`benchmark-plan.md`](benchmark-plan.md)); internal A/B numbers
  are in [`perf-notes.md`](perf-notes.md).

---

## 1. Command lifecycle and request tracking

| Aspect | nvmet | iotgt |
|---|---|---|
| Per-command state | `struct nvmet_req` inside `nvmet_tcp_cmd`; `nvmet_tcp_alloc_cmds` preallocates `2 × sqsize` per queue | `Slot<Sqe>` array sized from the negotiated sqsize, preallocated at queue install |
| Execution model | explicit state machine, driven from work-queue context | one persistent async task per tag: await command → dispatch → complete |
| Flow | `nvmet_req_init` → `req->execute()` → `nvmet_req_complete` | `claim_tag`/`submit` → `await_command` → `dispatch::execute` → `begin_respond` + push `SendWork` |
| CID handling | lookup by command index | TCP transfer tag = slot index; the host CID is stored and echoed, never looked up |
| SQ head | `nvmet_update_sq_head`: `try_cmpxchg` loop | plain `Cell<u16>` |
| Completions to send side | lock-free `llist` (`resp_list`) | queue-local `SendList<SendWork>` |
| Teardown guard | `percpu_ref` per SQ (`nvmet_sq_init`) | executing-slot counter and a drain loop |

**Why the difference.** nvmet's atomics exist because the executor and
the transport can run on different CPUs. iotgt pins a whole queue to one
thread, so the same invariants hold with no atomics.

**Trade-off.** The data path reads as straight-line async Rust: R2T, AER
parking and backend waits are each one `.await`. Cancellation safety lives
in one place (the reactor's orphan protocol). The cost: a suspended task
is opaque. nvmet can dump `cmd->state` per command; iotgt can only infer
stuck commands from slot-state counters.

## 2. Transport: receive and send

| Aspect | nvmet (`tcp.c`) | iotgt (`iotgt-nvme::tcp`) |
|---|---|---|
| Driver | socket callbacks queue `io_work` on `queue_cpu()` = `sk->sk_incoming_cpu` (`nvmet_tcp_wq`) | io_uring completions on a pinned queue thread |
| Batching | budget loop in `nvmet_tcp_io_work`: recv 8, send 8, total 64 per wakeup | drain *all* pending responses/R2Ts into one gather `sendmsg`; park once per batch |
| Wire states | recv {PDU, DATA, DDGST}; send {DATA_PDU, DATA, R2T, DDGST, RESPONSE} | same state machines, on purpose |
| Receive buffering | per-command bounded `kernel_recvmsg` into the command's SG list | one 64 KiB connection buffer feeding the sans-IO decoder; large H2C tails recv straight into the slot (`MSG_WAITALL`) |
| Write payload copies | none beyond the one socket → SG copy | same for large H2C tails; in-capsule data and buffered prefixes copy once more (unless `--recv-buf-mb` keeps them in ring memory) |
| Read payload send | `sock_sendmsg` with `MSG_SPLICE_PAGES`: pages by reference, no copy | default `sendmsg` copies the slot into the socket; `--send-zc` (`SENDMSG_ZC`) sends by reference when the batch averages ≥ 12 KiB (`DEFAULT_ZC_MIN_BYTES`). A TLS connection always copies: kernel TLS refuses zero-copy sends, where nvmet's `MSG_SPLICE_PAGES` send is the same on a TLS socket |
| TLS handshake | the kernel hands the socket to a user-space daemon, `tlshd`, and waits (`nvmet_tcp_tls_handshake`, `tls_server_hello_psk`); `tlshd` finds the PSK in the port's keyring, `.nvme`. Limit: `tls_handshake_timeout`, 10 s | in the target process, on the control thread, through s2n-tls (`tcp::tls`); no `tlshd`. The target reads the PSK itself from the keyring named by `--tls-keyring` (default `.nvme`), which may be an ordinary user's. One limit of 10 s from the accept covers the first bytes, the handshake and the ICReq, and one of 120 s the Connect; nvmet has no limit on the last two, nor on a plaintext port. A failed handshake gives the host the same error from both (`testing/run_tls.sh`); iotgt closes it at once and sends no alert |
| TLS record layer | kTLS; receives pass a control buffer and read each record's type (`nvmet_tcp_tls_record_ok`) | kTLS; no TLS code on the queue thread, and plain receives, which fail with `EIO` on a record that is not data |
| TLS: records that are not data | a fatal alert ends the connection; a warning-level alert (close_notify) is logged and the receive goes on; any other record, a KeyUpdate included, is logged as unhandled, and kTLS then decrypts nothing more, since nvmet sets no new key | every such record ends the connection, with one log line that says it may be an alert or a KeyUpdate. The Linux host sends neither, also not close_notify at disconnect: no difference with it. Neither target sends close_notify or a KeyUpdate |
| MAXH2CDATA (ICResp) | `NVMET_TCP_MAXH2CDATA` = `0x400000` (4 MiB; the source comment says "16M") | 16 MiB (`MAX_H2C_DATA`) |
| In-capsule data (IOCCSZ) | `NVMET_TCP_DEF_INLINE_DATA_SIZE` = 4 pages (16 KiB) | 16 KiB TCP, 4 KiB RDMA (`INLINE_DATA_SIZE`, `RDMA_INLINE_DATA_SIZE`) |
| In-capsule data over the limit | `nvmet_tcp_map_data` fails the command with `SGL_INVALID_OFFSET \| DNR` when the in-capsule SGL's length is over the port's `inline_data_size`, on every queue. `nvmet_tcp_done_recv_pdu` completes it and does not skip the data, which is then parsed as the next PDU | same status when the capsule's data is over 16 KiB on an IO queue, or over 8 KiB (`NVME_TCP_ADMIN_CCSZ`) on the admin queue. The data and its digest are read and dropped with no buffer leased, and the connection stays in step (`handle_capsule_cmd`). Over MDTS: C2HTermReq `DATA_LIMIT_EXCEEDED` |
| R2T | one R2T for the whole remainder (`nvmet_setup_r2t_pdu`) | same; MAXR2T is stored but unused |
| Admin host data | the command is parsed before data is mapped (`nvmet_req_init`), so an unsupported opcode fails without an R2T (`nvmet_tcp_handle_req_failure`) | the admin queue solicits only AUTH_SEND (`needs_r2t`); any other admin command is dispatched without an R2T, and IO queues solicit by opcode direction as before |
| DDGST mismatch | `nvmet_tcp_try_recv_ddgst` sets `CMD_SEQ_ERROR`, returns `-EPROTO`: fatal controller error (`nvmet_ctrl_fatal_error`), the whole controller goes; CQE never sent | command fails with `DATA_XFER_ERROR`, connection stays (`recv.rs`) |
| Protocol errors | never sends C2HTermReq, never parses H2CTermReq; `nvmet_tcp_socket_error` → socket shutdown or `nvmet_ctrl_fatal_error` | C2HTermReq with typed FES codes; H2CTermReq is logged, then the connection closes |
| No free command slot | `nvmet_tcp_get_cmd` fails → `-ENOMEM` → connection error | recv parks until a tag frees (TCP backpressure), never terminates (`handle_capsule_cmd`) |

**Why batching differs.** Both designs amortize wakeups. nvmet caps how
much work it does per wakeup; iotgt caps how often it sleeps. Submission
batching comes for free: SQEs pile up while tasks run, and one
`io_uring_enter` flushes them all. The M9 change from one send op per
response to one per batch is in [`perf-notes.md`](perf-notes.md).

**`--send-zc` side effects.** A payload slot is reused only after the
kernel's notification CQE (roughly the host's ACK). Small batches stay on
the copy path, because the per-send IOMMU map costs more than the copy.

**RDMA in brief** (details: [`nvme-rdma.md`](nvme-rdma.md)). Both targets use one
keyed SGL per command (`msdbd = 1`), advertise one page of in-capsule
data, and reply with `SEND_WITH_INV` when the host asks. nvmet-rdma
offers SRQ (`use_srq`) and PI; iotgt offers neither, but has an
adaptive busy-poll mode (`--poll`).

## 3. Fabrics connect and controller model

| Aspect | nvmet | iotgt |
|---|---|---|
| Who reads Connect | the queue's own `io_work`, on whatever CPU the socket lands | control thread (plain Tokio) does ICReq and reads Connect, then routes the socket by qid; Connect replays as the queue's first command |
| Queue → CPU | dynamic, follows `sk_incoming_cpu` | fixed: qid 0 → admin thread, qid n → IO thread `(n-1) % N`, pinned by `spread_cpus` |
| Controller lifetime | `nvmet_ctrl` (kref) on `subsys->ctrls` | lives and dies with the admin-queue connection; a mutex registry (control-plane rate) maps cntlid → identity |
| Host ACL | `nvmet_host_allowed`: `allow_any_host` or a linked host | `Subsystem::admits`: `allow_any_host` or listed in `allowed_hosts`, else `CONNECT_INVALID_HOST`; nvmetcli config denies unless listed |
| CAP | `nvmet_init_cap`: CSS NVM (bit 37) + multi-CSS (bit 43), TO = 15 (7.5 s), MQES = max_queue_size − 1 (1023 on TCP), no CQR | `RegisterState::new`: MQES 255, CQR set, TO = 30 (15 s), no CSS bits |
| VS / VER | `NVMET_DEFAULT_VS` = 2.1.0 | 1.3.0 |
| CC write | `nvmet_update_cc`; enable checks IOSQES/IOCQES/MPS/AMS/CSS (`nvmet_start_ctrl`) and sets CFS on bad values | `write_cc`: EN/SHN state only, no field checks |
| CC.SHN | `nvmet_clear_ctrl` clears RDY and CC, sets SHST_CMPLT; queues stay ("XXX: tear down queues?") | sets SHST_COMPLETE; RDY and queues stay |
| Keep-alive | delayed work, fires `nvmet_ctrl_fatal_error` ~1 × KATO after the last Keep Alive | the admin queue's liveness tick (`src/liveness.rs`, run from a ring timer on TCP and the reap-loop backstop on RDMA) closes it after 2 × KATO + one tick of silence; the KATO is granted in whole seconds, rounded up, as nvmet does (`DIV_ROUND_UP` at Connect and Set Features); after Set Features KATO, silence counts only from 5 s (one maximum tick) after the change, so IO ticks asleep on the old interval can report first |
| TBKAS | `ctrl->reset_tbkas` set by any command on any queue (`nvmet_req_init`) | every IO queue's liveness tick publishes "saw traffic" to the controller's shared `Liveness` once per tick, never per command; advertised on every NVM controller, TCP and RDMA, as nvmet does |
| Setup that does not end in a controller | no limit, but for the TLS handshake (`tls_handshake_timeout`, 10 s): a host that sends no Connect, or whose Connect was refused, stays connected | closed 10 s after the accept without a complete ICReq (`NvmeConfig::icreq_timeout`), or 120 s after it without a successful Connect (`TargetConfig::handshake_timeout`), and its connection slot is freed |
| KAS | `NVMET_KAS` = 10 (1 s) | 100 (10 s) |
| DH-HMAC-CHAP: DH group | keeps the configured group even if the host did not offer it | uses the configured group only if offered, else DHGROUP_UNUSABLE at the Negotiate |
| DH-HMAC-CHAP: DH key pair | one per controller, made when the group is set up (`nvmet_setup_dhgroup`) and reused while the group stays the same | a fresh key pair for each exchange. Key generation and the shared secret run on helper threads (`offload`), so the admin thread keeps serving other controllers meanwhile. Jobs past the helpers queue and none is refused, so under load an exchange is only answered later, as in nvmet, which computes the DH values inline in the AUTH command's handler. A closing connection drops its job instead of waiting for it |
| DH-HMAC-CHAP: host DH value | checked only with `fips_enabled` (`dh_is_pubkey_valid`, `crypto/dh.c`). Otherwise a value out of range or of the wrong size still yields a shared secret, and a missing one (`dhvlen` 0) skips it, leaving an empty session key; the Reply then fails at R1 with FAILED (1) | always checked, before any DH work and before `hl`: a missing value, one that is not p_size bytes, or one outside 1 < g^x < p − 1 fails the Reply with DHGROUP_UNUSABLE (5) |
| DH-HMAC-CHAP: AUTH command during DH work | AUTH_SEND and AUTH_RECEIVE run one at a time under `sq->auth_lock` (`fabrics-cmd-auth.c`, since Linux 7.4), so a command sent during the DH work waits, then is taken at the step the work left | fails the session (out of turn: INCORRECT_MESSAGE), so a session never has two jobs. The Linux host waits for each answer, so it never sends one |
| DH-HMAC-CHAP: stalled exchange | the timer starts at the first AUTH_SEND and restarts after each one; when it fires it only rewinds the step to NEGOTIATE | before the first authentication, one deadline starts at the admin Connect and AUTH_SEND does not extend it; when it passes (KATO, or 120 s if KATO is 0), the liveness tick fails the controller. A keyed host that connects and never sends AUTH_SEND, or that restarts the exchange again and again, is closed too. After authentication it behaves as nvmet: each AUTH_SEND re-arms it, and a miss only rewinds the step |
| DH-HMAC-CHAP: failure quirks | a failed Success1 build is not fatal; a key reload failure is reported late | the same in-band Failure1/Failure2 reports, without the quirks |
| DH-HMAC-CHAP: `ctrl_key` without `key` | silently unused | refused at config load, for a host this process would challenge |
| DH-HMAC-CHAP: controller challenge without a `ctrl_key` | accepts the Reply, then sends Failure1 (FAILED) in place of Success1 (`nvmet_auth_success1`) | Failure1 (FAILED) for the Reply itself, its last check. The host reads the Failure1 at the same AUTH_RECEIVE |
| DH-HMAC-CHAP: changing a host's settings | configfs writes under `hosts/<nqn>/`, seen by every port | `SET_HOST_DHCHAP` on the control socket. Each port process has its own host table, so a file with several ports needs the request on each port's socket (`<socket>.port<id>`). Both apply a change at the next Negotiate |
| DH-HMAC-CHAP: re-authentication after the key is cleared | `nvmet_setup_auth` applies a changed dhgroup before it finds no secret, and keeps the old keys and hash | keeps every old setting, the group included: `Session::reload` takes an entry only when it has a key |
| DH-HMAC-CHAP: late Success2 in a re-authentication | the auth timer stops once Success1 is sent (`nvmet_auth_sq_free`), so a Success2 is taken whenever it comes | the deadline stays while a Success2 is due. When it passes (KATO after the Reply, or 120 s if KATO is 0) the exchange rewinds to Negotiate, and a Success2 after that is out of turn: the session fails and the controller ends |
| DH-HMAC-CHAP: admin command before authentication | `nvmet_check_ctrl_status` checks CC.EN, then CSTS.RDY, then authentication. Property Set waits for authentication, so an Identify before it gets CMD_SEQ_ERROR\|DNR | the ready check, then the gate, in the same order. Before CC.EN the status is CONNECT_CTRL_BUSY\|DNR, iotgt's answer to any admin command on a disabled controller (not changed by issue #4) |
| DH-HMAC-CHAP: IO-queue Connect before authentication | accepted; IO commands then fail, since CC.EN cannot be set | refused with AUTH_REQUIRED\|DNR |
| DH-HMAC-CHAP on a TLS queue | not asked for: `nvmet_setup_auth` returns before it loads the host's key when the admin queue has a TLS key (`nvmet_queue_tls_keyid`), so `nvmet_has_auth` is false, `nvmet_connect_result` sets no ATR and `nvmet_check_auth_status` gates nothing. A Negotiate the host sends all the same reloads the keys (`nvmet_setup_auth` with `reset`) and runs the exchange. With the key loaded and the queue not yet authenticated, `nvmet_check_auth_status` then refuses admin commands with AUTH_REQUIRED from that Negotiate until the host is authenticated: at the Reply, or at Success2 when the host challenges the controller | the same at Connect: no ATR, no session, no gate, for a keyed host whose admin queue is TLS. A Negotiate on such a queue starts a session (`auth_exec::session_for_negotiate`), for a host with a key at a subsystem that checks its access list, and the exchange runs. The host counts as authenticated throughout, since its PSK has authenticated it, so admin commands are served during the exchange, where nvmet refuses them; a failed exchange ends the controller on both. Without a Negotiate there is no session, and AUTH_SEND and AUTH_RECEIVE get INVALID_FIELD\|DNR, as for any host that was not asked |
| Secure concatenation: Negotiate | `nvmet_auth_negotiate`: needs `CONFIG_NVME_TARGET_TCP_TLS` and qid 0; SC_C NEWTLSPSK only on a queue without a TLS key, REPLACETLSPSK only on one with it, any other value CONCAT_MISMATCH; the NULL group with concatenation is CONCAT_MISMATCH, after the DH group checks. Whether the port does TLS is not asked. `ctrl->concat` is set and never cleared, so every later exchange of the controller is treated as one with concatenation, whatever its SC_C | the same rules in the same order, with the `tls` cargo feature in place of the kernel option; the admin queue is the only one that takes AUTH commands. Concatenation is a property of one exchange: a later Negotiate with SC_C 0 is an ordinary one (the NULL group allowed, no C2 needed, no PSK) |
| Secure concatenation: Reply | after R1: a Reply without `cvalid` is FAILED. R1 covers SC_C; R2 does since Linux 7.1 (`nvme-auth: Include SC_C in RVAL controller hash`), 0 before. In mainline after Linux 7.4 a Reply whose C2 equals C1 is FAILED too, with or without concatenation (`nvmet-auth: reject a reply whose C2 equals C1`) | the same for `cvalid`; R2 covers SC_C. A C2 that equals C1 is not refused, as it was not before issue #7: that check is not built yet. The Linux host does not challenge the controller in a concatenation exchange (S2 = 0), so its R2 is never compared |
| Secure concatenation: the generated PSK | `nvmet_auth_insert_psk` at the Reply when S2 = 0: derives the PSK and adds it to the `.nvme` keyring with a timeout of 3600 s (`nvme_tls_psk_refresh`); its tlshd finds it there at the handshake. When the host also challenges the controller (S2 ≠ 0) the call comes at Success2, after the Success1 fetch has freed C1, C2 and the session key (`nvmet_auth_sq_free`), so it derives nothing and no key is stored. A replaced key is not revoked. Nor is any key when the host's DH-HMAC-CHAP key is changed or cleared: `nvmet_auth_set_key` only replaces the stored secret, so a PSK generated with the old key opens new TLS connections until its timeout. With SHA-512 the derivation fails, a warning is logged and the exchange succeeds | the same derivation (`tests/dhchap_kat.rs` has the kernel's KUnit vectors), at the Reply, and stored there when S2 = 0. With S2 ≠ 0 the PSK is kept and stored at Success2, where nvmet stores none: such a host gets a served PSK here. The Linux host sends S2 = 0. The PSK goes into a table in the target's memory, one per port, for 3600 s (`concat::GeneratedPsks`), at most 64 for one host, subsystem and hash, the oldest dropped first. No keyring is written, and a `G` identity is never looked up in one. REPLACETLSPSK removes the entry that the queue's last exchange stored, at the first one that of the generated PSK its connection was made with. A change of the host's DH-HMAC-CHAP key removes all of the host's entries, an exchange with the old key stores none, and a Connect whose generated PSK is no longer in the table is refused. With SHA-512 a warning is logged and the exchange succeeds, with no PSK. A restart of the target loses the table, where nvmet's keys stay in the keyring: the host's next reset generates a new one |
| A ClientHello on a plain port | `unexpected pdu type 22`, then the socket is shut down; the Linux host reports -ETIMEDOUT (`TLS handshake complete, error -110`). A host gets there with `--tls`, or with `--concat` after its exchange | the same on the wire: an end of stream, then the close (`handshake::refuse_client_hello`); the host reports -110 |
| TLS: PSK identity and the Connect's host NQN | not compared: the handshake's key (`nvmet_tcp_tls_key_lookup`, `sq->tls_key`) is only kept and logged, and `nvmet_alloc_ctrl` checks the Connect's host NQN against the access list | the host NQN of the PSK identity must equal the Connect's, on the admin queue and on IO queues, else CONNECT_INVALID_HOST\|DNR. The identity's subsystem NQN is not compared. A host that connects with a PSK made for another host NQN is refused, where nvmet serves it |
| TLS: IO queue whose TLS state differs from its admin queue's | no rule: `nvmet_execute_io_connect` finds the controller by subsystem NQN, host NQN and cntlid (`nvmet_ctrl_find_get`), and `nvmet_install_queue` does not look at `sq->tls_key`. On a TLS-or-plaintext port a plaintext IO queue joins a TLS controller | refused with CONNECT_INVALID_PARAM\|DNR (`Registry::install_io_queue`), either way round. The Linux host opens every queue of a controller the same way: no difference |
| TLS: the first bytes on a TLS-or-plaintext port | `nvmet_tcp_try_peek_pdu`: one `MSG_PEEK` of 8 bytes when data arrives; a short peek or an error falls back to plaintext, and nothing limits the wait for the rest. A host that sends 4 bytes of an ICReq and the other 124 after 13 s gets an ICResp | waits for 8 bytes within the 10 s deadline counted from the accept; fewer never fall back to plaintext, and the connection is closed at the deadline (`tls::first::peek`). The same host is closed after 10 s. The Linux host sends its ICReq or ClientHello whole: no difference. `testing/run_tls.sh` asserts both |
| TLS: other first bytes | on a TLS-or-plaintext port, a ClientHello that arrives in pieces fails: the short peek takes it for plaintext (`unexpected pdu type 22`); and while one connection has sent nothing, the peek holds the port's accept work, so a second host gets no answer. On both TLS modes, bytes that are neither an ICReq nor a ClientHello are reset at once. An ICReq on a TLS-only port is reset at once | a ClientHello in pieces is served: the 8 bytes are waited for, then looked at. Each connection waits in a task of its own, so an idle one holds up nobody (`tests/tls.rs`). Other bytes, and an ICReq on a TLS-only port, are closed at once with the bytes unread, which is a reset, as from nvmet. nvmet's side of this row is from the spike's runs ([record 3.9](design/auth-tls-spike.md#39-plaintext-detection-by-the-first-8-bytes)) |
| DH-HMAC-CHAP: failed authentication on RDMA | nvmet-rdma ends the controller before the Failure1 completion is sent, so the host never sees it: its connect waits for the admin timeout, then fails with error 881. On TCP the host gets Failure1 and fails at once with -129, but for about 1 connect in 100 on a loaded machine: nvmet-tcp shuts the socket without waiting for the answer to be sent, and the host's connect fails with error 880 after the admin timeout (issue #54) | the Failure1 completion is sent, then the controller ends: the host's connect fails at once with -129, as on TCP against either target. `testing/run_dhchap.sh` therefore compares iotgt-rdma's wrong-secret case with nvmet-tcp, and lowers the guest's `admin_timeout` to 5 s so the nvmet-rdma run is short. A connect to nvmet-tcp that lost its Failure1 is made again, there and in `testing/run_tls.sh` (`testing/common/nvmet_failure1.sh`) |
| DH-HMAC-CHAP: S1 | a global counter, which the host does not check | random for each Challenge |
| DH-HMAC-CHAP: AUTH commands on IO queues | accepted (`nvmet_parse_fabrics_io_cmd`) | refused with INVALID_FIELD\|DNR, kept so by issue #4: no ATR is set on an IO queue, so a host sends none there at Connect. Hosts before 6.16 run the exchange on every IO queue when re-authenticating (sysfs `dhchap_secret` write) with the same key: one `qid N: authentication failed` warning per IO queue against iotgt, none against nvmet, and the connection keeps working. Hosts from 6.16 skip unauthenticated IO queues: no difference |

**Why a control-thread hop.** iotgt learns the qid before the socket
reaches a queue thread. So admin queues never occupy IO threads, and
qid → core mapping is deterministic, matching the host's per-CPU queue
placement. The cost: the control thread serializes connects. That rate is
irrelevant for storage (hundreds of connections), but nvmet accepts fully
distributed.

## 4. Admin commands, discovery, async events

Both serve the same core admin surface. iotgt copies nvmet's values
where the host depends on them (SQES/CQES 0x66/0x44, AERL 3, IOCCSZ from
the inline size). Two fields were found the hard way:

- **OAES must include NS_ATTR.** The host masks its AEC against OAES;
  without the bit it never enables namespace-change notices.
- **subnqn is NUL-terminated**, not space-padded.

| Aspect | nvmet | iotgt |
|---|---|---|
| AERs | up to `NVMET_ASYNC_EVENTS` = 4, else `ASYNC_LIMIT`; failed by `nvmet_async_events_failall` at SQ teardown | parked futures inside slot tasks; `ConnCtx::close` resolves them at teardown (forgetting this once leaked memory per disconnect, caught by the M8 RSS gate) |
| Namespace change | `nvmet_ns_changed` → NS_ATTR AEN + changed-NS list | `CtrlEvent::NsChanged{subsys}` filtered at delivery (`ConnCtx::deliver`) → `fire_ns_changed` → one coalesced NS_ATTR notice, only for the edited subsystem's controllers (discovery skipped) |
| Changed-NS log | real list, 0xFFFFFFFF on overflow; RAE honoured (`nvmet_clear_aen_bit`) | always the 0xFFFFFFFF "rescan all" sentinel, cleared on read; RAE ignored |
| Other logs | real error log (128 slots), SMART from `part_stat`, CMD_EFFECTS, ANA, … | ERROR / SMART / FW_SLOT zero-filled |
| Log page length | NUMD must match the SGL length (`nvmet_check_transfer_len`), and for SMART and changed-NS the size of the page; no upper limit for the discovery log | NUMD must match the SGL length; any page up to 8 KiB (`ADMIN_DATA_MAX`), padded with zeros, `INVALID_FIELD \| DNR` above |
| Discovery log | `nvmet_execute_disc_get_log_page`, LPO windowed, live `nvmet_genctr` | LPO windowed; static `genctr` 1 |
| Discovery entry `treq`, `tsas` | `nvmet_format_discovery_entry` copies the port's `disc_addr.treq` and tsas. Every port starts at `NVMF_TREQ_DISABLE_SQFLOW` (0x04); a TLS port adds "required" (0x05) or "not required" (0x06) and `tsas.tcp.sectype` 2. An RDMA entry carries qptype, prtype and cms | TCP entries match: 0x04 on a plain port, 0x05 and 0x06 with sectype 2 on the two TLS modes; `testing/run_tls.sh` compares what `nvme discover` prints for both targets in the three modes. A plain TCP port written as `treq` = `not required` lists 0x04, where nvmet lists 0x06 if `tsas` was not written after it. RDMA entries keep `treq` 0 and a zero tsas: the RDMA transport does not honor a Connect that turns SQ flow control off |
| NN, MNAN | both 1024 (`NVMET_MAX_NAMESPACES`) | the same, constant (`subsystem::MAX_NSID`); see §7 for the NSID limit |
| Identify of an unused NSID | zeros for any but 0xFFFFFFFF | zeros up to 1024, `INVALID_NS \| DNR` above |
| Multipath | CMIC = MULTI_PORT \| MULTI_CTRL \| ANA; NMIC shared | CMIC = MULTI_CTRL (bit 1); NMIC shared; no ANA |

**Multipath without ANA.** CMIC bit 1 makes the Linux host build one
namespace head per namespace (`nvme_mpath_alloc_disk`) with a path device
per controller (`/dev/nvmeXcYnZ`). The CNS 0x03 UUID gives the head its
identity. iotgt serves no ANA log page, so the host runs plain multipath
and treats every path as optimized.

## 5. IO backends

| Aspect | nvmet | iotgt |
|---|---|---|
| Structure | two backends: `io-cmd-bdev.c` (bios), `io-cmd-file.c` (kiocbs + `buffered_io_wq`) | one `Backend` trait (async fn, enum-dispatched, no per-IO boxing): null, memory (lazy 2 MiB chunks), file |
| bdev vs file | different machinery | one `FileBackend`; only the geometry probe differs (`st_size` vs `BLKGETSIZE64`) |
| Request split | bios the block layer may split and parallelize | one ring op per command region; short transfers resume |
| FUA | `REQ_FUA` (bdev) / `IOCB_DSYNC` (file) | write, then flush (one extra round trip) |
| Flush | `REQ_PREFLUSH`, no-op if `!bdev_write_cache` (bdev); `vfs_fsync` (file) | `fsync` through the ring |
| Discard (DSM AD) | `__blkdev_issue_discard` (bdev); `PUNCH_HOLE` (file) | `BLOCK_URING_CMD_DISCARD` (bdev, Linux ≥ 6.12); `PUNCH_HOLE` (file). `EOPNOTSUPP`/`EBUSY` = hint declined, success; other errors surface |
| Write Zeroes | `__blkdev_issue_zeroout` (bdev); `ZERO_RANGE` (file) | bdev: `ZERO_RANGE` (→ `blkdev_issue_zeroout`), then zero writes; file: `ZERO_RANGE` → `PUNCH_HOLE` → zero writes; only `EOPNOTSUPP` advances |
| Status mapping | `blk_to_nvme_status` | `io::nvme_status`, same codes |

**Direct IO.** Both default to direct IO. nvmet splits it by backend
through the per-namespace `buffered_io` attribute (default `false`): a
bdev namespace submits bios below the page cache, so it has no buffered
mode at all; a file namespace opens `O_DIRECT` unless `buffered_io` is
set. `buffered_io=1` on a bdev makes `nvmet_bdev_ns_enable` return
`-ENOTBLK`, so nvmet falls back to the file backend over the bdev.
iotgt keeps default-direct but has no buffered opt-in. It goes buffered
(`RWF_DONTCACHE`, then plain) only when the store refuses `O_DIRECT`
(e.g. tmpfs), or, with the recv ring on, when `statx STATX_DIOALIGN`
reports a memory alignment coarser than 4 bytes. `FileBackend::is_direct`
shows the mode in effect. Check it when you set up A/B benchmarks.

**LBA size.** Both probe it from the store, floored at 512 B:

| Store | nvmet | iotgt |
|---|---|---|
| Block device | `bdev_logical_block_size()`, uncapped | `BLKSSZGET`, uncapped |
| File | inode `i_blkbits`, capped at 4 KiB | `statx` DIO offset alignment (else `st_blksize`, e.g. btrfs), capped at 4 KiB |
| Memory / null | — | 512 B |

iotgt's file rule follows the real O_DIRECT limit. A file on a 512e disk
stays at 512 B, where nvmet advertises the filesystem's 4 KiB block.

**Topology.** For block devices both fill Identify Namespace the way
`nvmet_bdev_set_limits` does: NSFEAT atomics + OPTPERF, NAWUN/NAWUPF/NACWU
from the physical block, NPWG/NPWA from `io_min`, NPDG/NPDA from the
discard granularity, NOWS from `io_opt`. iotgt reads them with
`BLKPBSZGET`/`BLKIOMIN`/`BLKIOOPT` and sysfs `discard_granularity`
(`Backend::topology`). Files and memory advertise none, like nvmet's file
backend. So a 512e drive's 4 KiB physical block reaches the host's
`physical_block_size` and `io_min`.

**Safety.** Slot buffers are page-aligned for O_DIRECT. Teardown waits for
executing slots, because the kernel may still DMA into slot memory. If a
backend op wedges, teardown leaks the queue on purpose instead of risking
a use-after-free.

**Tests.** The bdev path (LBA probe, discard, write zeroes) is gated in
the VM on a loop device at 512 B and 4096 B sectors
(`testing/vmtest/iotgt_bdev_discard.sh`); topology on a scsi_debug 512e
disk (`testing/vmtest/iotgt_bdev_topology.sh`).

## 6. Threading and synchronization

| Aspect | nvmet | iotgt |
|---|---|---|
| Execution | per-queue `io_work` on the shared `nvmet_tcp_wq`; file IO may hop to `buffered_io_wq` | each queue pinned to one OS thread, which may serve several queues: Tokio current-thread runtime + `LocalSet`, one `SINGLE_ISSUER \| DEFER_TASKRUN` ring, no Tokio IO/time driver; `io_uring_enter` is the park |
| Cross-context sync | `percpu_ref`, `cmpxchg`, `llist`, RCU | mailboxes only (mutex queue + eventfd doorbell, control-plane rate); `!Send` handles make other paths compile errors |
| Namespace lookup | `xa_load` under RCU + `percpu_ref_tryget_live_rcu` per command (`nvmet_req_find_ns`) | versioned table: one atomic generation load per command (`NsCache`) |
| Subsystem ↔ threads | `nvmet_subsys` has no thread or workqueue of its own | same: one per-port pool (1 admin + N IO threads, `build_pool`), lazy start, idle teardown after 30 s; the subsystem is resolved per connection from Connect's `subsysnqn` |

**Placement, not granularity, is the difference.** Two controllers on
different subsystems of one port can share an IO thread on both targets.
nvmet steers `io_work` to the socket's RX CPU at run time; iotgt pins
with `spread_cpus` and hashes qid → thread.

**Trade-off.** "No locks on the hot path" is checked by the compiler, and
CPU accounting is exact: a queue's cycles are its thread's cycles. But
queues that share a thread share its CPU: one busy or slow queue delays
the others, where nvmet's workqueue would spread them. The
`DEFER_TASKRUN` park hook is the most safety-critical code; it has a 1 s
backstop against missed wakeups (`reactor.rs`).

## 7. Configuration and control plane

| Aspect | nvmet | iotgt |
|---|---|---|
| Format | configfs (mkdir/echo/symlink); nvmetcli wraps it | nvmetcli JSON as the only config format (`src/nvmet.rs`); validated before any thread starts |
| Runtime changes | ports, subsystems, links, hosts, namespaces, ANA groups, referrals — all live | namespaces only: Unix-socket JSON API `ADD_NAMESPACE` / `REMOVE_NAMESPACE` / `LIST_NAMESPACE`, plus `LIST_CONTROLLER` and `GET_STATS` |
| NSID limit | `NVMET_MAX_NAMESPACES` = 1024 limits only the number of namespaces (`nvmet_ns_alloc`); any NSID but 0 and 0xFFFFFFFF is accepted | an NSID above 1024 (`subsystem::MAX_NSID`) is refused, for an enabled namespace in the file and by `ADD_NAMESPACE`: stricter, so that no NSID is above the NN a host is told |
| Namespace-change AEN | `nvmet_ns_changed` | the API sends a typed `CtrlEvent::NsChanged` to the edited subsystem's controllers only (as nvmet does); a Linux host sees a hot-added namespace without reconnecting |
| Ignored nvmetcli attrs | — | `param`, `ana_groups`, `referrals`, PI tuning are accepted and ignored |
| Port `treq` and `tsas` | configfs attributes (`nvmet_addr_treq_store`, `nvmet_addr_tsas_store`). `tsas` = `tls1.3` makes a TLS port and turns `treq` "not specified" into "required"; `treq` = `not required` then lets plaintext in too. A value it does not know is rejected (`-EINVAL`) and the port keeps what it had | the same three modes from the same two values, read from the file in any order (`Addr::tls_mode`). A value nvmet would not write stops the target at startup: a security setting that cannot be read is not taken as "nothing asked" |
| `treq` = `required` without TLS | accepted on any port: without `tsas` = `tls1.3` the port serves plaintext and only its discovery entries say "required". Also on RDMA | refused at startup, on a TCP port without `tsas` = `tls1.3` and on every RDMA port: serving such a port in plaintext would be a silent downgrade |
| A TLS port that cannot do TLS | `tsas` = `tls1.3` is rejected without `CONFIG_NVME_TARGET_TCP_TLS` or the `.nvme` keyring. Without a running `tlshd` the port is enabled and every handshake fails | refused at startup, with what to fix: a build without the `tls` feature, no kernel TLS (the `tls` module), no `psk` key type (the `nvme-keyring` module), or a keyring that cannot be found or searched. With several ports the whole target is refused, before any port serves. No daemon is needed |
| Stats | debugfs state only | `GET_STATS`: per-queue command/byte/error counters per thread, plus RDMA WR stats |

## 8. Error handling and teardown

| Aspect | nvmet | iotgt |
|---|---|---|
| Bad PDU | socket shutdown or `nvmet_ctrl_fatal_error` | C2HTermReq with a spec FES code; the hardening suite (`tests/hardening.rs`) asserts the code and that the target stays healthy. The close after it is a FIN; only a host that has not let the send path finish 1 s later is aborted (RST, like nvmet's `sock_no_linger()`), which can drop a TermReq it had not read yet |
| KA expiry | `nvmet_ctrl_fatal_error`: CSTS.CFS, then `ops->delete_ctrl` kills every queue of the controller | the admin queue closes and marks the controller's `Liveness` gone; every IO queue follows it: on TCP at its next liveness tick (within its interval, KATO/2 clamped to 0.5–5 s; 5 s at KATO 0), on RDMA at its next backstop (≤ 1 s); the controller leaves the registry after the admin queue's drain. No CSTS.CFS |
| Slot-lifecycle violation (internal target fault) | `nvmet_tcp_fatal_error()` / socket shutdown; no term PDU for internal errors | `SlotArray` poisons itself; the connection closes with an `error!` log and no C2HTermReq (NVMe/TCP defines no FES for a target-internal fault). TCP shuts the socket down immediately via the poison hook; RDMA notices at its next completion, response or backstop tick (≤ 1 s) |
| Teardown | `percpu_ref` kill + drain | `close()` (resolve AERs; admin: mark the controller gone) → drain executing slots → abort tasks → `retire()` (registry removal, admin only); the reactor reclaims orphaned ops on their terminal CQEs. A connection future dropped mid-flight leaks its queue but abandons the controller (marked gone, removed if the registry lock is free). Reads still waiting for buffer-pool pages when teardown starts complete with `ABORT_QUEUE` (0x8, retryable) instead of holding the drain; nvmet never parks on a buffer, so it has no counterpart, and a host sees the status only if the target began the teardown while its send path still worked |
| Connect sqsize too big | `CONNECT_INVALID_PARAM` | TCP: connection closed during handshake, no Connect response; RDMA: clamped in the CM reply |

M8 ran the whole workspace under AddressSanitizer clean. The open error
gaps are ranked in [`nvmet-gap-analysis.md`](nvmet-gap-analysis.md)
(rank 3).

## 9. Target object model: ports, subsystems, controllers

Both targets use the nouns the NVMe-oF spec fixes:

- **port** — a listening address;
- **subsystem** — an NQN-named set of namespaces plus a host ACL;
- **namespace** — an NSID bound to storage;
- **controller** — one host's live session with a subsystem, created by an
  admin-queue Connect and gone with that connection.

Ports, subsystems and namespaces come from config and outlive
connections; only controllers are dynamic. The difference is how each
target stores the links between them. (§3 covers the Connect flow.)

| Aspect | nvmet | iotgt |
|---|---|---|
| Graph | global, mutable configfs tree | flattened at startup, split per process |
| Port ↔ subsystem link | symlink `ports/<id>/subsystems/<nqn>` (`nvmet_port_subsys_allow_link`), live | the JSON `ports[].subsystems` list; `build_port` freezes it into `PortConfig`: an immutable NQN → `Arc<Subsystem>` map, read-only on every queue thread |
| Multiple ports | one kernel, many ports | one process per port (`iotgt::harness::fork_per_port`) |
| Hosts | `nvmet_host` objects symlinked into `allowed_hosts` | plain strings in `allowed_hosts` |
| Subsystem | config object with a `ctrls` list | immutable identity (NQN, serial, model, ACL) around one mutable part: the versioned namespace table |
| Controller | one kref-counted `nvmet_ctrl` | three pieces split by which thread sees them (diagram) |
| cntlid | `ida_alloc_range(cntlid_min, cntlid_max)` per subsystem | a disjoint slice per port process, cut from the overlap of the exported subsystems' `cntlid_min`..`cntlid_max` over all TCP and RDMA ports of the file, so two paths to one subsystem never share a cntlid (Linux hosts reject duplicates: `nvme_validate_cntlid`) |
| Discovery | real subsystem object `nvmet_disc_subsys` | a flag plus `Option<Arc<Subsystem>>` in `AdminState` |

```text
port --exports--> subsystem --contains--> namespace --backs--> backend
  |                   ^
  | admin Connect:    | Arc<Subsystem>, bound per connection
  | resolve NQN,      |
  v admits(), cntlid  |
controller -----------+
  +- Registry[cntlid]  hostnqn, queues        (all threads, mutex)
  |    +- Liveness     KATO, traffic, gone    (Arc held by every queue)
  +- AdminState        CC/CSTS, AERs          (the qid-0 connection)
  +- IoState x N       NsCache                (one per IO connection)
```

The `Registry` (`src/registry.rs`) is the cross-thread
record. It runs at control-plane rate, so a mutex is fine, and it names
the subsystem by NQN string to stay protocol-neutral. `AdminState` and
`IoState` live in `ConnCtx` (`src/dispatch.rs`) as plain
`Cell`/`RefCell` state on their own thread, plus a clone of the
controller's `Liveness` (relaxed atomics, touched on the control and
timer paths only, never per command). No cross-thread teardown command
exists (the mailbox rule): an IO queue ends when its own liveness tick
reads the controller's `Liveness` as gone; see §8.

**Benefits.** Connect resolves the subsystem with a lock-free read of a
frozen map. The `Arc` graph is acyclic and its long-lived nodes are
immutable, so there is no port/subsystem/controller teardown ordering
problem; nvmet needs kref and `percpu_ref` for that. A process per port
makes port isolation an OS guarantee.

**Costs.** No live re-export: changing a port's subsystem set means
restarting that port's process. A subsystem on several ports is
duplicated state. Its identity stays consistent only because every copy
comes from the same config (deterministic namespace UUIDs), and a runtime
namespace add must be sent to each port's control socket.

**Simplifications considered.** `max_qid` moved from `Subsystem` to
`PortConfig` (it was always the port's IO-thread count). Discovery stays
a flag: a namespace-less `Subsystem` would remove some branches, but
discovery's Identify and log-page behavior differ enough that the flag is
smaller. The three subsystem forms (serde shape → `SubsystemConfig` →
`Subsystem`) are kept: each conversion is the one place its invariants
are enforced.

---

## Summary: what iotgt does differently on purpose

1. **Task per tag, not a state machine.** NVMe's bounded CID space turns
   "one async task per request" into a preallocation strategy. This is
   the project's central bet.
2. **No CID lookup.** TTAG = slot index; the CID is data, not a key.
3. **Park-driven batching, not budget loops.** Submission and send
   batching both fall out of the runtime's idle hook.
4. **One backend where the kernel needs two.** Userspace O_DIRECT erases
   most of the bdev/file split.
5. **Generation-cached namespace tables, not RCU + a refcount.** One
   atomic load per command.
6. **A startup-frozen object graph, not live configfs.** Runtime change is
   limited to the namespace table and the controller registry.
