# iotgt vs kernel nvmet — feature gaps

This file lists what iotgt lacks compared with kernel nvmet, ranked by
importance, and where iotgt is ahead. For how the two designs map onto
each other, see [`nvmet-comparison.md`](nvmet-comparison.md); this file
does not repeat that.

- **Snapshot:** iotgt `main` @ `e12c64b` (2026-08-30) vs Linux
  `drivers/nvme/target/` @ v7.4-rc2-717-g8f4b24882877.
- **Method:** every row below was checked by hand against both trees.
- **Path shorthand:** N = `src`,
  T = `src/tcp`, R = `src/rdma`,
  K = `drivers/nvme/target`.
- **Effort:** S = days, M = one to two weeks, L = a month or more.
- Planned work lives in [`roadmap.md`](roadmap.md).

---

## 1. Ranked open gaps

| # | Gap | Impact | Effort | Status |
|---|---|---|---|---|
| 3 | Controller error handling and lifecycle | bites when a host misbehaves | M | open |
| 4 | Admin surface: logs, RAE, Identify breadth, identity fields | `nvme-cli` and monitoring parity more than IO | M | open |
| 5 | Static discovery and control plane | no live re-export, no discovery-change AEN | M | open |
| 6 | Sizing limits: MDTS, MQES, IO-queue count | throughput ceiling on large IO and many-core hosts | S–M | open |
| 7 | Reservations, ZNS, PI | clustered hosts (reservations); PI only matters for RDMA | L | demand-driven |
| 8 | Observability: no tracepoints, no debugfs-style control | debugging in the field | S–M | open |
| 9 | Passthru | — | L | roadmap prefers a `/dev/ng` uring_cmd backend over nvmet-style passthru |

### 1. Auth and TLS (closed, see §2)

- **nvmet:** DH-HMAC-CHAP on admin and IO queues (`K/fabrics-cmd-auth.c`
  `nvmet_execute_auth_send/receive`, `K/auth.c`), per-host keys in
  configfs, `NVME_SC_AUTH_REQUIRED` gate (`nvmet_check_auth_status`),
  secure concatenation. TLS 1.3 PSK through the kernel keyring
  (`nvmet_tcp_tls_handshake`, `nvmet_tcp_tls_key_lookup`), with plaintext
  fallback (`nvmet_tcp_try_peek_pdu`) when `addr_treq` allows it.
- **iotgt:** DH-HMAC-CHAP on the admin queue is done (issues #3
  and #4): the NULL and the five FFDHE groups, all three hashes,
  controller authentication (R2, Success2), re-authentication with the
  host's current settings, `SET_HOST_DHCHAP` to change them at run
  time, the AUTH_REQUIRED gate, TCP and RDMA. AUTH commands on IO
  queues stay refused: hosts from Linux 6.16 send none there. Connect
  also checks the host ACL (`Subsystem::admits`, `N/fabrics_exec.rs`).
- **iotgt, TLS:** TLS 1.3 PSK on NVMe/TCP is done (issue #6, `T/tls/`):
  TLS-only and TLS-or-plaintext ports from `addr.treq` and `addr.tsas`,
  the first-bytes check for plaintext, PSKs from the kernel keyring
  (`--tls-keyring`, default `.nvme`), SHA-256 and SHA-384 keys, kTLS for
  the records, and `treq` / `tsas` in the discovery log. The handshake
  runs in the target (s2n-tls), so no `tlshd` is needed on the target
  side. Where it differs from nvmet on purpose is in
  [`nvmet-comparison.md`](nvmet-comparison.md) §2, §3 and §7.
- **iotgt, secure concatenation:** done (issue #7): `nvme connect
  --concat` derives the TLS PSK from the DH-HMAC-CHAP exchange, as
  against nvmet (`N/auth_exec.rs`, `N/dhchap.rs`). The generated PSKs
  are kept in the target's memory for one hour (`N/concat.rs`), not in
  a kernel keyring.
- **Not done:** a KeyUpdate ends the connection, as it does between
  nvmet and the Linux host. TLS throughput against nvmet TLS has not
  been measured on real hardware.

### 2. ANA (closed, see §2)

- **nvmet:** up to `NVMET_MAX_ANAGRPS` = 128 groups, per-port state
  (optimized / non-optimized / inaccessible / persistent-loss / change),
  `NVME_LOG_ANA`, ANA-change AEN, `nvmet_check_ana_state` on the IO path,
  CMIC includes ANA.
- **iotgt:** CMIC includes ANA and the ANA log is served (`N/ana.rs`,
  `N/admin.rs`). The groups of the namespaces and the port's state of each
  group come from the nvmetcli file (`N/nvmet.rs`), and the IO path
  refuses a command as nvmet does (`N/io.rs`). At most 32 groups.
  `SET_ANA_STATE` changes a state at run time (`N/ctl.rs`), and the host
  gets the ANA-change AEN.
- **Not done:** creating or deleting groups, or moving a namespace to
  another group, at run time.
- **Plan:** [`design/ana.md`](design/ana.md).

### 3. Controller error handling and lifecycle

| Item | nvmet | iotgt |
|---|---|---|
| KA expiry / fatal error | `nvmet_ctrl_fatal_error` sets CSTS.CFS; `ops->delete_ctrl` kills all queues | the admin queue closes and marks the controller's `Liveness` gone; every IO queue (TCP and RDMA) closes on its next liveness tick (`N/liveness.rs`). Never sets CSTS.CFS, and there is no fatal-error path besides keep-alive expiry |
| Error log | 128 slots filled by `nvmet_set_error`; CQE "more" bit | zero-filled |
| CC field checks on enable | `nvmet_start_ctrl` sets CFS on bad IOSQES/IOCQES/MPS/AMS/CSS | none |
| CC.SHN | clears RDY and CC | keeps RDY (neither side tears down queues) |
| Abort | no-op, result 1 ("not aborted") | `INVALID_OPCODE`; the host resets the same way |
| Oversized Connect sqsize | `CONNECT_INVALID_PARAM` | TCP closes the socket during the handshake (`T/transport.rs`); RDMA clamps |
| SQ flow-control disable (CATTR bit 2) | honoured | TCP honours it; RDMA always passes `sqhd_disabled = false` (`R/target.rs` `run_conn`) |
| AER limit | `NVME_SC_ASYNC_LIMIT` past 4 | advertises AERL 3 but enforces no limit; parks every AER |
| Connect `hostid` | kept on the controller (Get Features HOST_ID, reservations) | parsed, then ignored (`N/fabrics.rs`) |
| Property Set NSSR | NVM subsystem reset | not handled (constant only, `N/fabrics.rs`); only CC is writable |
| Duplicate CID on a TCP queue | caught via the per-queue command table | no check |
| `UNSUPPORTED_PARAM` FES | used for bad ICReq / PDU fields | defined (`N/pdu.rs`), never sent |

### 4. Admin surface

| Item | nvmet | iotgt |
|---|---|---|
| Identify CNS | 00, 01, 02, 03, 05, 06, 07, 08, 19h | 00, 01, 02, 03 |
| NS descriptors | UUID, NGUID, CSI | UUID only |
| Log pages | SUPPORTED, ERROR, SMART (`part_stat`), FW_SLOT, CHANGED_NS, CMD_EFFECTS, ENDURANCE_GROUP, ANA, FEATURES, RMI, RESERVATION, DISC | CHANGED_NS (sentinel only), ANA, DISC, and zero-filled ERROR / SMART / FW_SLOT |
| RAE | honoured (`nvmet_clear_aen_bit`) | ANA log only |
| LPO | discovery log only | discovery and ANA log |
| Get Features | ASYNC_EVENT, VOLATILE_WC, NUM_QUEUES, KATO, HOST_ID, WRITE_PROTECT, RESV_MASK | NUM_QUEUES, KATO, AEC, VOLATILE_WC |
| Set Features | NUM_QUEUES, KATO, ASYNC_EVENT, HOST_ID (PCI only; fabrics → `CMD_SEQ_ERROR`), WRITE_PROTECT, RESV_MASK | NUM_QUEUES, KATO, AEC; HOST_ID accepted as a no-op |
| Size revalidate | `nvmet_ns_revalidate` → changed-NS AEN | none |
| Model number | `attr_model`, default "Linux" | hard-coded "iotgt"; the nvmetcli `model` attr is parsed into `Subsystem::model` but unused |
| VID / SSVID / IEEE OUI / FR | configfs attrs; FR = `UTS_RELEASE` | 0 / 0 / 0 / "1.0" |
| VER / VS | `NVMET_DEFAULT_VS` = 2.1.0 | 1.3.0. The topology fields (NPWG, NPDG, NOWS, NSFEAT OPTPERF) are 1.4 fields: Linux reads them anyway, a strict host may not |
| CAP | CSS bits 37 + 43, TO 7.5 s, no CQR | no CSS bits, TO 15 s, CQR set |
| KAS | 10 (1 s) | 100 (10 s) |

### 5. Discovery and control plane

| Item | nvmet | iotgt |
|---|---|---|
| Live config | ports, subsystems, links, `hosts/`, `referrals/`, root `discovery_nqn` | frozen per port at startup; restart the port's process to change it |
| Discovery genctr / change AEN | `nvmet_genctr` bumped on change; `nvmet_port_disc_changed` | static genctr 1; no DISC_CHANGE AEN; OAES advertises NS_ATTR even on discovery controllers (namespace-change AENs themselves are no longer delivered to them) |
| Wildcard traddr | `disc_traddr` hook (`nvmet_tcp_disc_port_addr`) fills the real address | `0.0.0.0` advertised verbatim |
| adrfam | from the port | hard-coded IPv4 |
| Referrals | `ports/<n>/referrals/` | none |
| Host ACL changes at runtime | `allowed_hosts` symlinks, live | config only |

### 6. Sizing limits

| Item | nvmet | iotgt |
|---|---|---|
| MDTS | TCP: 0 (no limit) unless `param_mdts`; RDMA: 1 MiB (`NVMET_RDMA_MAX_MDTS` = 8) | 128 KiB (`MDTS_BYTES`) |
| MQES | TCP: 1023 (`NVMET_MAX_QUEUE_SIZE` − 1); RDMA: 127 by default (`NVME_RDMA_DEFAULT_QUEUE_SIZE`) | 255 (`MAX_QUEUE_ENTRIES` − 1); MAXCMD = `io_queue_size` (default 128) |
| IO queues | `attr_qid_max`, default 128, independent of CPUs | `max_qid` = IO-thread count, so a many-core host gets fewer queues than CPUs |

### 7. Reservations, ZNS, PI

- **nvmet:** reservations (`K/pr.c`: register / acquire / release /
  report, all six types, PREEMPT_AND_ABORT, reservation log, no PTPL); ZNS
  (`K/zns.c`, automatic on a zoned bdev); PI (T10 DIF, extended LBA). PI is
  RDMA-only: `nvmet_enable_port` rejects it on transports without
  `NVMF_METADATA_SUPPORTED`, and TCP does not set that flag.
- **iotgt:** none. ms = 0; mc, dpc, dps = 0; ONCS = DSM | WRITE_ZEROES.

### 8. Observability

- **nvmet:** tracepoints `nvmet_req_init`, `nvmet_req_complete`,
  `nvmet_async_event` (`K/trace.h`); debugfs per controller (`port`,
  `hostnqn`, `kato`, `state`, `host_traddr`, `tls_key`), and writing
  "fatal" to `state` forces `nvmet_ctrl_fatal_error`.
- **iotgt:** `GET_STATS` (per-queue counters, per-thread ring stats,
  RDMA WR stats), `LIST_CONTROLLER`, and `RUST_LOG` tracing. No
  structured per-command trace, no way to force a controller down.

---

## 2. Closed gaps

| Gap (as first found) | nvmet reference | Closed by |
|---|---|---|
| VWC not advertised → the Linux host never sent Flush or FUA (a durability bug on volatile-cache disks) | `id->vwc = NVME_CTRL_VWC_PRESENT` unconditionally; Get Features VOLATILE_WC = 1 | `741b221`: VWC present + VOLATILE_WC = 1 on IO controllers; `tests/write_cache.rs`; the guest fio stage asserts `write back` / `fua=1` |
| bdev DSM discard was a no-op while ONCS advertised DSM | `__blkdev_issue_discard` | `31335fc`: `BLOCK_URING_CMD_DISCARD`; `iotgt_bdev_discard.sh` |
| bdev Write Zeroes did not reach the device | `__blkdev_issue_zeroout` | `31335fc`: `ZERO_RANGE` → `blkdev_issue_zeroout` |
| LBA size hard-coded to 512 B (4Kn devices got `EINVAL`) | `bdev_logical_block_size()`, file `i_blkbits` | `60d4f33`: probed from the store; `iotgt_bdev_discard.sh --sector-size 4096` |
| No IO topology in Identify Namespace | `nvmet_bdev_set_limits` | `d3e8027`: `Backend::topology`; `iotgt_bdev_topology.sh` |
| No TLS: a port that asked for a secure channel was refused at startup | `nvmet_tcp_tls_handshake`, `nvmet_tcp_try_peek_pdu` | issue #6: TLS 1.3 PSK on NVMe/TCP (`T/tls/`), both port modes; `testing/run_tls.sh` compares it with nvmet |
| No in-band authentication | `nvmet_execute_auth_send/receive` | issues #3 and #4: DH-HMAC-CHAP on the admin queue; `testing/run_dhchap.sh` |
| No secure concatenation: a host needed a TLS PSK besides its DH-HMAC-CHAP secret (gap 1, the last part of auth and TLS) | `nvmet_auth_negotiate`, `nvmet_auth_insert_psk` | issue #7: `nvme connect --concat`, the PSK derived from the exchange and kept in the target's memory for one hour (`N/auth_exec.rs`, `N/concat.rs`); `testing/run_tls.sh` compares it with nvmet |
| No ANA: a host with two paths got no failover or preferred-path signal (gap 2) | `nvmet_check_ana_state`, `nvmet_port_send_ana_event` | issues #60 to #62: the ANA log, groups and states from the file, `SET_ANA_STATE` and the change AEN; `tests/ana.rs`, `testing/run_ana.sh` compares it with nvmet |
| Host ACL only a flag check | `nvmet_host_allowed` | `f4793da`: `Subsystem::admits`, deny unless listed |
| Queue-depth overrun terminated the connection | nvmet *also* drops the connection when `nvmet_tcp_get_cmd` runs dry | `4a652e5`: TCP parks recv until a tag frees. RDMA parks up to the slot count, then drops |

The guest tests are in `testing/vmtest/`. Details of each fix are in its
commit message.

## 3. Where iotgt is ahead

| Area | nvmet | iotgt |
|---|---|---|
| TCP protocol errors | never sends C2HTermReq; does not parse H2CTermReq; every error is `kernel_sock_shutdown` or `nvmet_ctrl_fatal_error` | C2HTermReq with typed FES codes: `INVALID_PDU_HDR`, `PDU_SEQ_ERR`, `DATA_OUT_OF_RANGE`, `DATA_LIMIT_EXCEEDED`, `HDR_DIGEST_ERR` (`T/recv.rs`, `N/pdu.rs`) |
| TCP DDGST mismatch | `CMD_SEQ_ERROR`, then the connection is torn down before the CQE is sent (`nvmet_tcp_try_recv_ddgst` → `-EPROTO`) | that one command fails with `DATA_XFER_ERROR`; the connection stays |
| TCP command-slot exhaustion | connection error (`-ENOMEM`) | backpressure (see §2) |
| Per-queue stats | none | `GET_STATS`, `iotgt stat -i`, no atomics on the IO path |
| RDMA completion polling | interrupt-driven CQ (`IB_POLL_WORKQUEUE`) | adaptive busy-poll (`--poll`) |

**Not ahead: zero-copy send.** nvmet already sends read data by page
reference (`sock_sendmsg` with `MSG_SPLICE_PAGES`). iotgt's default send
copies. `--send-zc` (`SENDMSG_ZC`) closes that gap for batches that
average ≥ 12 KiB; smaller ones are cheaper to copy.

## 4. Out of scope

FC / fcloop, loop and pci-epf transports; `p2pmem`; PCI-only features
(create/delete SQ/CQ, ARBITRATION, IRQ_COALESCE, IRQ_CONFIG).

## 5. Known nvmet limits (for reference)

These hold on both sides, or only on nvmet, so they are not iotgt gaps:
no EUI64 descriptor; no PTPL; no Compare / Verify / Copy / Write
Uncorrectable; no namespace management, firmware or format commands;
Abort is a no-op; one R2T per command; no CQ-full accounting; CC.SHN does
not tear down queues ("XXX: tear down queues?" in `nvmet_clear_ctrl`).
