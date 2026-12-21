# Auth and TLS: research notes

## Introduction

These notes collect the research for issue #1: in-band authentication
and TLS for `iotgt-nvme`. They record what kernel nvmet, the Linux host,
the test tools and the candidate Rust crates do, with a source for every
fact. They are not a design. They decide nothing. Section 6 lists the
decisions the design has to make and the evidence for each option.
Written 2026-12-19.

| Issue | Topic | Main sections |
|-------|-------|---------------|
| #3 | DH-HMAC-CHAP with the hash only (DH group NULL) | 1, 4, 5 |
| #4 | FFDHE groups, controller authentication, re-authentication | 1, 4, 5 |
| #5 | TLS spike: TLS 1.3 PSK and kTLS on the io_uring queue thread | 2, 5 |
| #6 | TLS 1.3 PSK for NVMe/TCP | 2, 4, 5 |
| #7 | Secure concatenation | 3, 4 |

Issue #2 (fail closed on `treq`/`tsas`) is handled separately and is
not covered here.

The reference behavior is kernel nvmet and the Linux host. For how
`iotgt-nvme` is built today, see [`architecture.md`](../architecture.md).

### Sources

| Prefix or source | What it is | Version |
|------------------|------------|---------|
| `linux:` | Linux kernel source tree | v7.4-rc6-3-g36727e33dc6a |
| `blktests:` | blktests | commit 3494185 |
| nvme-cli URLs | `nvme.c`, `fabrics.c` and man pages on GitHub | v2.16, fetched 2026-12-19 |
| ktls-utils URLs | tlshd source (`main`) and man pages on GitHub | fetched 2026-12-19 |
| `ktls-utils-1.4.0:` | files installed by the ktls-utils 1.4.0 package on the dev box, by installed path | 1.4.0 |
| `<crate>-<version>:` | source of that published Rust crate | as in the prefix |
| crates.io, docs.rs, GitHub URLs | crate versions, licenses, MSRVs, API docs, issues, PRs | fetched 2026-12-19 |
| OpenSSL and rust-openssl URLs | source and man pages on GitHub (`master`) | fetched 2026-12-19 |
| RFC 8446 | TLS 1.3 | fetched 2026-12-19 |
| `testing/...` | this repository | — |

ktls-utils is installed on the dev box
(host-37; `ktls-utils-1.4.0:/usr/share/doc/ktls-utils/README.md:1`).

### How to read citations

Each fact has its source in parentheses next to it. The source starts
with a finding ID, such as `auth-05`, followed by one or more locations.
`linux:drivers/nvme/target/auth.c:148-232` means lines 148 to 232 of
that file in the kernel tree. `linux:drivers/nvme/host/tcp.c:49-78,2187-2188`
gives two ranges in one file. A URL source says what was read on that
page.

The ID prefix names the research lane:

| Prefix | Lane |
|--------|------|
| `auth-` | DH-HMAC-CHAP in kernel nvmet |
| `tls-` | TLS in kernel nvmet, net/handshake and kTLS |
| `host-` | the Linux host, nvme-cli, blktests and the test setup |
| `crates-` | Rust crates |

Sections point at facts by ID, for example "see tls-04". Every fact was
checked against its source. Where the check found an error, the text
below uses the corrected version. Section 8 lists what could not be
confirmed.

### Words used here

| Word | Meaning |
|------|---------|
| DH-HMAC-CHAP | NVMe in-band authentication. Host and controller exchange messages in AUTH_SEND and AUTH_RECEIVE commands and prove they hold a secret by answering random challenges with HMACs. |
| NULL group | DH-HMAC-CHAP without a Diffie-Hellman exchange: only the hash is used (issue #3) |
| FFDHE group | one of the finite-field Diffie-Hellman groups ffdhe2048 to ffdhe8192 (issue #4) |
| host secret Kh, controller secret Kc | Kh proves the host to the controller; Kc proves the controller to the host. nvmet stores them as `dhchap_key` and `dhchap_ctrl_key`. |
| bidirectional | the host also checks the controller (controller authentication) |
| T_ID | transaction ID: the host picks it, every message of one exchange carries it |
| SC_C | the secure channel concatenation field of Negotiate (section 3) |
| ATR | the Connect response bit that tells the host to authenticate |
| PSK | pre-shared key for TLS 1.3 |
| kTLS | kernel TLS: once keys are installed on a socket, the kernel encrypts and decrypts the records |
| tlshd | the handshake daemon from ktls-utils; nvmet and the Linux host hand sockets to it for the TLS handshake |
| `treq`, `tsas` | port attributes: whether a secure channel is required, and the TCP security type (`none` or `tls1.3`) |
| nvmet | the Linux kernel NVMe target; "the host" means the Linux NVMe host driver |

### Contents

- [1. DH-HMAC-CHAP (issues #3, #4)](#1-dh-hmac-chap-issues-3-4)
- [2. TLS on NVMe/TCP (issues #5, #6)](#2-tls-on-nvmetcp-issues-5-6)
- [3. Secure concatenation (issue #7)](#3-secure-concatenation-issue-7)
- [4. Testing against kernel nvmet](#4-testing-against-kernel-nvmet)
- [5. Rust crates](#5-rust-crates)
- [6. Decisions this research informs](#6-decisions-this-research-informs)
- [7. Open questions](#7-open-questions)
- [8. Unverified claims](#8-unverified-claims)

## 1. DH-HMAC-CHAP (issues #3, #4)

DH-HMAC-CHAP runs on a queue after the Fabrics Connect command. The
host drives it: it sends its messages with AUTH_SEND and fetches the
controller's messages with AUTH_RECEIVE. The controller only answers.
This section describes nvmet's controller side and the Linux host's
side.

### 1.1 AUTH_SEND and AUTH_RECEIVE

Both are Fabrics commands with this layout (auth-01;
`linux:include/linux/nvme.h:1607-1617`,
`linux:include/linux/nvme.h:1764-1807`):

| Bytes | Field | Value |
|-------|-------|-------|
| 0 | opcode | 0x7F |
| 2-3 | command_id | |
| 4 | fctype | 0x05 Authentication Send, 0x06 Authentication Receive |
| 5-23 | reserved | |
| 24-39 | dptr | SGL |
| 40 | reserved | |
| 41 | SPSP0 | 0x01 |
| 42 | SPSP1 | 0x01 |
| 43 | SECP | 0xE9 |
| 44-47 | TL (Send) or AL (Receive), le32 | transfer length or allocation length |
| 48-63 | reserved | |

nvmet checks AUTH_SEND like this (auth-02;
`linux:drivers/nvme/target/fabrics-cmd-auth.c:273-315`,
`linux:drivers/nvme/target/core.c:1278-1288`,
`linux:drivers/nvme/host/auth.c:71-81`):

- SECP must be 0xE9 (NVME_AUTH_DHCHAP_PROTOCOL_IDENTIFIER), and SPSP0
  and SPSP1 must be 0x01. A mismatch completes with
  NVME_SC_INVALID_FIELD|DNR, with error_loc set to dptr.
- TL == 0 completes with INVALID_FIELD|DNR (error_loc = tl).
- If TL differs from the transport's transfer length,
  `nvmet_check_transfer_len` completes with SGL_INVALID_DATA|DNR when
  the SGL flag is set, otherwise with INVALID_FIELD|DNR.
- TL < 8 (the size of the failure message) completes with
  INVALID_FIELD|DNR.
- A failed buffer allocation completes with NVME_SC_INTERNAL.

The Linux host always sends SECP = 0xE9 and SPSP0 = SPSP1 = 0x01.

AUTH_RECEIVE gets the same SECP and SPSP checks. The smallest AL
accepted depends on the current step (auth-03;
`linux:drivers/nvme/target/fabrics-cmd-auth.c:530-557`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:586-615`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:647`,
`linux:drivers/nvme/host/auth.c:17`,
`linux:drivers/nvme/host/auth.c:801-803`):

| Step | Smallest AL | If AL is too small |
|------|-------------|--------------------|
| CHALLENGE | 16 + hl + dh_keysize, checked while the Challenge is built | NVME_SC_INTERNAL without DNR; the step stays CHALLENGE |
| SUCCESS1 | 16, or 16 + hl when C2 is pending | INVALID_FIELD\|DNR, error_loc = al |
| any other | 8 | INVALID_FIELD\|DNR, error_loc = al |

The target zero-fills a buffer of AL bytes, builds the message at
offset 0 and copies all AL bytes to the host. The Linux host always
uses AL = 4096 (CHAP_BUF_SIZE).

### 1.2 Message types

Byte 0 of every message is auth_type and byte 1 is auth_id (auth-04;
`linux:include/linux/nvme.h:1814-1829`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:468-469`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:523-524`,
`linux:drivers/nvme/host/auth.c:136-137`,
`linux:drivers/nvme/host/auth.c:433-434`). auth_type 0x00 is
NVME_AUTH_COMMON_MESSAGES and 0x01 is NVME_AUTH_DHCHAP_MESSAGES.

| Message | Direction | Command | auth_type | auth_id |
|---------|-----------|---------|-----------|---------|
| Negotiate | host to controller | AUTH_SEND | 0x00 | 0x00 |
| Challenge | controller to host | AUTH_RECEIVE | 0x01 | 0x01 |
| Reply | host to controller | AUTH_SEND | 0x01 | 0x02 |
| Success1 | controller to host | AUTH_RECEIVE | 0x01 | 0x03 |
| Success2 | host to controller | AUTH_SEND | 0x01 | 0x04 |
| Failure2 | host to controller | AUTH_SEND | 0x00 | 0xF0 |
| Failure1 | controller to host | AUTH_RECEIVE | 0x00 | 0xF1 |

### 1.3 Message layouts

Fields marked le16 or le32 are little-endian. hl is the digest length
of the selected hash (section 1.4).

#### Negotiate

Host to controller, in AUTH_SEND (auth-05;
`linux:include/linux/nvme.h:1831-1841`,
`linux:include/linux/nvme.h:1878-1886`,
`linux:drivers/nvme/host/auth.c:123-164`):

| Offset | Size | Field | Notes |
|--------|------|-------|-------|
| 0 | 1 | auth_type | 0x00 |
| 1 | 1 | auth_id | 0x00 |
| 2 | 2 | rsvd | |
| 4 | 2 | t_id (le16) | chosen by the host |
| 6 | 1 | sc_c | secure channel concatenation (section 3) |
| 7 | 1 | napd | number of protocol descriptors |
| 8 | 64 each | descriptors | |

Each descriptor:

| Offset in descriptor | Size | Field | Notes |
|----------------------|------|-------|-------|
| 0 | 1 | authid | 0x01 = DH-HMAC-CHAP |
| 1 | 1 | rsvd | |
| 2 | 1 | halen | number of hash IDs |
| 3 | 1 | dhlen | number of DH group IDs |
| 4 | 60 | idlist | hash IDs in idlist[0..halen), DH group IDs in idlist[30..30+dhlen) |

With napd = 1 the absolute offsets are: authid at 8, halen at 10, dhlen
at 11, the hash list at 12 and the DH list at 42. The message is 72
bytes.

The Linux host sends napd = 1, halen = 3 with [0x01, 0x02, 0x03], and
dhlen = 6 with [0x00 (NULL), 0x01 to 0x05]. When it asks for secure
concatenation it leaves out NULL and sends dhlen = 5. That only happens
on qid 0.

#### Challenge

Controller to host, in AUTH_RECEIVE (auth-09;
`linux:include/linux/nvme.h:1888-1902`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:451-489`):

| Offset | Size | Field | nvmet sets it to |
|--------|------|-------|------------------|
| 0 | 1 | auth_type | 0x01 |
| 1 | 1 | auth_id | 0x01 |
| 2 | 2 | rsvd | |
| 4 | 2 | t_id (le16) | the t_id of the Negotiate |
| 6 | 1 | hl | the hash length |
| 7 | 1 | rsvd | |
| 8 | 1 | hashid | the selected hash (shash_id) |
| 9 | 1 | dhgid | ctrl->dh_gid; 0 for the NULL group |
| 10 | 2 | dhvlen (le16) | dh_keysize; 0 for the NULL group |
| 12 | 4 | seqnum (le32) | S1, from nvme_auth_get_seqnum() |
| 16 | hl | C1 | hl random bytes |
| 16+hl | dhvlen | controller DH public value | FFDHE groups only |

#### Reply

Host to controller, in AUTH_SEND (auth-12;
`linux:include/linux/nvme.h:1904-1923`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:163-170`,
`linux:drivers/nvme/host/auth.c:297-346`):

| Offset | Size | Field | Notes |
|--------|------|-------|-------|
| 0 | 1 | auth_type | 0x01 |
| 1 | 1 | auth_id | 0x02 |
| 2 | 2 | rsvd | |
| 4 | 2 | t_id (le16) | |
| 6 | 1 | hl | |
| 7 | 1 | rsvd | |
| 8 | 1 | cvalid | bit 0 (NVME_AUTH_DHCHAP_RESPONSE_VALID): C2 is valid |
| 9 | 1 | rsvd | |
| 10 | 2 | dhvlen (le16) | |
| 12 | 4 | seqnum (le32) | S2 |
| 16 | hl | R1 | the host's response |
| 16+hl | hl | C2 | always present; zero when cvalid = 0 |
| 16+2*hl | dhvlen | host DH public value | FFDHE groups only |

The target requires tl >= 16 and 16 + 2*hl + dhvlen <= tl, otherwise
INCORRECT_PAYLOAD. The Linux host sends
tl = 16 + 2*hash_len + host_key_len.

#### Success1

Controller to host, in AUTH_RECEIVE (auth-17;
`linux:include/linux/nvme.h:1925-1936`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:491-516`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:618-630`,
`linux:drivers/nvme/host/auth.c:375-389`):

| Offset | Size | Field | Notes |
|--------|------|-------|-------|
| 0 | 1 | auth_type | 0x01 |
| 1 | 1 | auth_id | 0x03 |
| 2 | 2 | rsvd | |
| 4 | 2 | t_id (le16) | |
| 6 | 1 | hl | always the digest length |
| 7 | 1 | rsvd | |
| 8 | 1 | rvalid | 1 when R2 is present |
| 9 | 7 | rsvd | |
| 16 | hl | R2 | the controller's response; zero when rvalid = 0 |

If a C2 is pending, nvmet computes R2 and sets rvalid = 1. Without a
C2, rvalid = 0 and R2 stays zero. The Linux host rejects rvalid = 0 when
it asked for bidirectional authentication. What happens when building
Success1 fails is in section 1.8.

#### Success2

Host to controller, in AUTH_SEND (auth-18;
`linux:include/linux/nvme.h:1938-1944`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:393-399`,
`linux:drivers/nvme/host/auth.c:412-424`,
`linux:drivers/nvme/host/auth.c:907-915`):

| Offset | Size | Field | Notes |
|--------|------|-------|-------|
| 0 | 1 | auth_type | 0x01 |
| 1 | 1 | auth_id | 0x04 |
| 2 | 2 | rsvd | |
| 4 | 2 | t_id (le16) | |
| 6 | 10 | rsvd | |

nvmet accepts it in step SUCCESS2 after the T_ID check and marks the
queue authenticated (and inserts the PSK, with concatenation). This is
a final state. The Linux host sends Success2 only for bidirectional
authentication, after it has verified R2.

#### Failure1 and Failure2

Failure1 goes controller to host in AUTH_RECEIVE. Failure2 goes host to
controller in AUTH_SEND. Both are 8 bytes (auth-19;
`linux:include/linux/nvme.h:1946-1957`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:518-528`,
`linux:drivers/nvme/host/auth.c:426-440`):

| Offset | Size | Field | Notes |
|--------|------|-------|-------|
| 0 | 1 | auth_type | 0x00 |
| 1 | 1 | auth_id | 0xF1 Failure1, 0xF0 Failure2 |
| 2 | 2 | rsvd | |
| 4 | 2 | t_id (le16) | |
| 6 | 1 | rescode | 0x01 |
| 7 | 1 | rescode_exp | the reason (section 1.8) |

nvmet's Failure1 always uses rescode = 0x01
(NVME_AUTH_DHCHAP_FAILURE_REASON_FAILED) and
rescode_exp = sq->dhchap_status. The Linux host's Failure2 uses the same
rescode.

### 1.4 Hash and DH group IDs

Hashes (auth-10; `linux:include/linux/nvme.h:1843-1854`,
`linux:drivers/nvme/common/auth.c:89-105`,
`linux:drivers/nvme/common/auth.c:133-139`):

| ID | Hash | Digest length (hl) | nvmet configfs name |
|----|------|--------------------|---------------------|
| 0x01 | SHA-256 | 32 | `hmac(sha256)` |
| 0x02 | SHA-384 | 48 | `hmac(sha384)` |
| 0x03 | SHA-512 | 64 | `hmac(sha512)` |
| 0xFF | invalid | | |

hl in Challenge, Reply and Success1 is the digest length of the selected
hash. NVME_AUTH_MAX_DIGEST_SIZE is 64.

DH groups (auth-32; `linux:include/linux/nvme.h:1856-1865`,
`linux:drivers/nvme/common/auth.c:38-54`, `linux:crypto/dh.c:287`,
`linux:crypto/dh.c:613-616`, `linux:crypto/dh.c:635-637`,
`linux:drivers/nvme/target/auth.c:121`; crates-33;
`linux:drivers/nvme/common/auth.c:38-54`; crates-34;
`linux:drivers/nvme/common/auth.c:455-480`):

| ID | Group | Kernel kpp name | Public value size |
|----|-------|-----------------|-------------------|
| 0x00 | NULL | `null` (not a real kpp, see auth-08) | none |
| 0x01 | ffdhe2048 | `ffdhe2048(dh)` | 256 bytes |
| 0x02 | ffdhe3072 | `ffdhe3072(dh)` | 384 bytes |
| 0x03 | ffdhe4096 | `ffdhe4096(dh)` | 512 bytes |
| 0x04 | ffdhe6144 | `ffdhe6144(dh)` | 768 bytes |
| 0x05 | ffdhe8192 | `ffdhe8192(dh)` | 1024 bytes |
| 0xFF | invalid | | |

The FFDHE groups are the RFC 7919 safe primes with generator g = 2. The
public value is as long as the prime, in bytes (crypto_kpp_maxsize).
All five FFDHE groups, ffdhe6144 included, are needed for issue #4.

### 1.5 The exchange step by step

The Linux host runs one transaction per queue
(auth-40; `linux:drivers/nvme/host/auth.c:762-943`,
`linux:drivers/nvme/host/auth.c:96-121`):

```mermaid
sequenceDiagram
    participant H as Host
    participant C as Controller
    H->>C: Connect
    C-->>H: Connect response: CNTLID, ATR set
    H->>C: AUTH_SEND Negotiate (T_ID, SC_C, hash list, DH list)
    H->>C: AUTH_RECEIVE (AL = 4096)
    C-->>H: Challenge (hash, DH group, S1, C1, controller DH value)
    H->>C: AUTH_SEND Reply (R1, C2 and S2 if bidirectional, host DH value)
    H->>C: AUTH_RECEIVE (AL = 4096)
    C-->>H: Success1 (R2 if C2 was sent)
    opt bidirectional only
        H->>C: AUTH_SEND Success2
    end
```

On the controller side, nvmet goes through these steps:

1. Connect. On the admin queue, the Connect response asks the host to
   authenticate with the ATR bit (section 1.9).
2. Negotiate (AUTH_SEND). nvmet checks the message in this order
   (auth-06; `linux:drivers/nvme/target/fabrics-cmd-auth.c:52-93`,
   `linux:drivers/nvme/target/fabrics-cmd-auth.c:352-361`):
   - tl < 72: INCORRECT_PAYLOAD.
   - It stores t_id and sc_c.
   - sc_c != 0: CONCAT_MISMATCH, unless nvmet is built with TLS support
     (CONFIG_NVME_TARGET_TCP_TLS), the queue is qid 0, and sc_c is
     either NEWTLSPSK with no TLS key on the queue or REPLACETLSPSK with
     one. sc_c = 0x01 (SC) always gets CONCAT_MISMATCH.
   - napd != 1: HASH_UNUSABLE.
   - authid != 0x01: INCORRECT_PAYLOAD.
   - halen > 30 or dhlen > 30: INCORRECT_PAYLOAD. Both limits
     (NVME_AUTH_DHCHAP_MAX_HASH_IDS and MAX_DH_IDS) are 30
     (`linux:include/linux/nvme.h:2352-2353`).

   It then picks the hash and the DH group (below). Any error moves the
   step to FAILURE1 with that reason code; success moves it to
   CHALLENGE. A hash-only target without concatenation must answer any
   non-zero sc_c with CONCAT_MISMATCH.
3. Challenge (AUTH_RECEIVE). nvmet draws a fresh S1, fills C1 with
   random bytes and returns the Challenge. The step becomes REPLY
   (auth-09, auth-22).
4. Reply (AUTH_SEND). nvmet checks R1 (sections 1.6 and 1.8). Success
   moves the step to SUCCESS1; an error moves it to FAILURE1.
5. Success1 (AUTH_RECEIVE). nvmet returns Success1 and moves the step
   to SUCCESS2. `nvmet_auth_sq_free` clears C1, C2 and Ks and cancels
   the timer (auth-22; `linux:drivers/nvme/target/fabrics-cmd-auth.c:607-657`).
6. Success2 (AUTH_SEND), bidirectional only. The queue is
   authenticated (auth-18).

#### Hash selection

nvmet prefers its configured hash: `ctrl->shash_id`, copied from the
host entry's `dhchap_hash` (default `hmac(sha256)`). It uses that hash
if it appears anywhere in the host's list. Otherwise it takes the first
listed ID with a known length (1, 2 or 3) and overwrites
`ctrl->shash_id` for the whole controller. If no listed ID is usable it
returns HASH_UNUSABLE (auth-07;
`linux:drivers/nvme/target/fabrics-cmd-auth.c:95-115`,
`linux:drivers/nvme/target/auth.c:216`,
`linux:drivers/nvme/target/configfs.c:2396-2398`).

#### DH group selection, and a quirk

The loop over the host's DH list sets a local `dhgid` to the first
listed group that differs from `ctrl->dh_gid`, then breaks. `dhgid` is
never written back. So the group in use stays the one configured at
Connect (the host entry's `dhchap_dhgroup`, set up by
`nvmet_setup_dhgroup`) whenever the host lists any other group. Nothing
checks that the host offered the configured group.

The fallback path does nothing useful. `fallback_dhgid` is only ever set
from an entry equal to `ctrl->dh_gid`, so line 142 writes back the same
value. When every listed entry equals `ctrl->dh_gid` but
`crypto_has_kpp()` rejects it, the result is DHGROUP_UNUSABLE, the same
as for an empty list. The NULL group's kpp name is the string `"null"`
(`linux:drivers/nvme/common/auth.c:42-43`), which is not a real kpp. So
a host list of only [0x00] against a NULL-configured controller most
likely gets DHGROUP_UNUSABLE.

If the resulting group is NULL and concatenation was requested, nvmet
returns CONCAT_MISMATCH. With the Linux host's full list (NULL and the
five FFDHE groups), the configured group always wins (auth-08;
`linux:drivers/nvme/target/fabrics-cmd-auth.c:117-149`,
`linux:drivers/nvme/target/auth.c:179-184`).

#### Sequence numbers

S1 comes from `nvme_auth_get_seqnum()`, one global u32 behind a mutex.
The first call seeds it with `get_random_u32()`, later calls increment
it, and 0 is skipped on wraparound. S1 is drawn fresh for each
Challenge. S2 is whatever the host puts in Reply.seqnum, and the target
does not validate it. S2 == 0 means "no bidirectional authentication";
a C2 may still be carried for PSK generation. The Linux host sends
S2 = 0 only for secure concatenation and otherwise draws S2 from the
same generator (auth-11; `linux:drivers/nvme/common/auth.c:17-35`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:219`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:230-245`,
`linux:drivers/nvme/host/auth.c:332-337`).

#### When the queue counts as authenticated

After a valid Reply (auth-14;
`linux:drivers/nvme/target/fabrics-cmd-auth.c:219-247`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:393-399`,
`linux:drivers/nvme/host/auth.c:907-915`):

| Reply | `sq->authenticated` is set | Success1 |
|-------|----------------------------|----------|
| S2 == 0 | at once; with concatenation the PSK is inserted; C2 is discarded | no R2 |
| S2 != 0, cvalid == 0 (one-way) | at once | no R2; the Linux host sends no Success2 |
| S2 != 0, cvalid == 1 (bidirectional) | when Success2 arrives; C2 is saved until then | carries R2 |

#### The state machine in nvmet

The state is per SQ, in `dhchap_step`, and starts at NEGOTIATE
(auth-21; `linux:drivers/nvme/target/fabrics-cmd-auth.c:325-419`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:36-44`,
`linux:drivers/nvme/host/auth.c:780`; auth-22;
`linux:drivers/nvme/target/fabrics-cmd-auth.c:607-657`).

AUTH_SEND:

- A Negotiate (type 0x00, id 0x00) is accepted in any step and restarts
  the transaction. The per-SQ secrets are freed, and on qid 0 the
  configuration is reloaded. Validation then moves the step to
  CHALLENGE or FAILURE1. If the qid-0 reload fails, the step becomes
  FAILURE1 too (`linux:drivers/nvme/target/fabrics-cmd-auth.c:337-343`).
- Any other common message (Failure2 included), an unknown auth_type,
  or an auth_id that differs from `dhchap_step` sets the status
  INCORRECT_MESSAGE and the step FAILURE2. FAILURE2 is final and
  triggers `nvmet_ctrl_fatal_error`
  (`linux:drivers/nvme/target/fabrics-cmd-auth.c:443-444`).
- A matching auth_id with a t_id different from the one stored from
  Negotiate sets the step FAILURE1 with INCORRECT_PAYLOAD.
- A valid Reply moves the step to SUCCESS1. A valid Success2 completes
  the transaction.

AUTH_RECEIVE:

| Step | Result |
|------|--------|
| CHALLENGE | builds the Challenge; step becomes REPLY. A build failure returns NVME_SC_INTERNAL and leaves the step at CHALLENGE. |
| SUCCESS1 | builds Success1; step becomes SUCCESS2; `nvmet_auth_sq_free` clears C1, C2, Ks and cancels the timer. A build failure returns a Failure1 and leaves the step at SUCCESS1, with no fatal error (auth-17, section 1.8). |
| FAILURE1 | sets `authenticated = false` and returns a Failure1 |
| NEGOTIATE, REPLY, SUCCESS2, FAILURE2 | step becomes FAILURE1 with status FAILED; returns a Failure1 |

Whenever the step ends as FAILURE1 after an AUTH_RECEIVE, nvmet calls
`nvmet_auth_sq_free` and then `nvmet_ctrl_fatal_error`.

The T_ID is chosen by the host (Linux uses `ctrl->transaction++`), and
the target echoes it.

#### Transaction timeout

After every AUTH_SEND that leaves the step outside {SUCCESS2,
FAILURE2}, nvmet (re)arms a per-SQ delayed work for `ctrl->kato`
seconds, or 120 s when KATO is 0. This includes AUTH_SEND commands that
fail command validation. AUTH_RECEIVE never arms it, and
`nvmet_auth_sq_free` cancels it (after Success1 and in final states).
When it fires it resets `dhchap_step` to NEGOTIATE and `dhchap_tid` to
-1 (0xFFFF, as the field is u16). It does not fail the controller and
does not clear `sq->authenticated` (auth-25;
`linux:drivers/nvme/target/fabrics-cmd-auth.c:16-34`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:431-440`,
`linux:drivers/nvme/target/auth.c:234-245`,
`linux:drivers/nvme/target/nvmet.h:169`,
`linux:drivers/nvme/target/core.c:1703-1704`).

#### The host's checks

The Linux host checks that each received message has the expected
auth_type and auth_id and the same T_ID. A received Failure1 is mapped
to its rescode_exp. After a local processing error the host sends
AUTH_SEND(Failure2). Not every error leads to Failure2: a failed
Challenge validation, a failed Success1 receive, and a failed Success1
type, id or T_ID check (receiving a Failure1 included) return without
sending one (auth-40; `linux:drivers/nvme/host/auth.c:762-943`,
`linux:drivers/nvme/host/auth.c:96-121`; the early returns are at
`linux:drivers/nvme/host/auth.c:811-817` and
`linux:drivers/nvme/host/auth.c:870-884`).

### 1.6 How the responses are computed

```text
T(K, nqn)  = K                                            if xx == 0
T(K, nqn)  = HMAC_hash(xx)(K, nqn || "NVMe-over-Fabrics")    otherwise

Ca1 = C1,             Ca2 = C2                NULL group
Ca1 = HMAC_H(Ks, C1), Ca2 = HMAC_H(Ks, C2)    FFDHE group, Ks = H(g^xy mod p)

R1 = HMAC_H(T(Kh, hostnqn),
            Ca1 || LE32(S1) || LE16(T_ID) || SC_C || "HostHost"
                || hostnqn || 0x00 || subsysnqn)

R2 = HMAC_H(T(Kc, subsysnqn),
            Ca2 || LE32(S2) || LE16(T_ID) || SC_C || "Controller"
                || subsysnqn || 0x00 || hostnqn)
```

H is the hash negotiated for the exchange. xx is the transform hash
from the secret string (section 1.7).

Key transform. If xx is 0 the decoded secret is used unchanged as the
HMAC key. Otherwise the key is
HMAC_hash(xx)(key = decoded secret, msg = NQN || "NVMe-over-Fabrics").
The 17-byte literal and the NQN carry no NUL, and the output is as long
as the digest of hash(xx). The NQN is hostnqn for the host key and
subsysnqn for the controller key. The transform hash is independent of
the hash negotiated for the exchange (auth-31;
`linux:drivers/nvme/common/auth.c:320-352`,
`linux:drivers/nvme/target/auth.c:302-310`,
`linux:drivers/nvme/target/auth.c:374-382`; crates-32;
`linux:drivers/nvme/common/auth.c:331-350`).

R1, checked by the target. SC_C is one byte and "HostHost" is 8 bytes.
The NQNs are hashed by `strlen`, without a NUL terminator. The target
takes hostnqn from the Connect data (`ctrl->hostnqn`) and subsysnqn from
its configured subsystem. The Linux host computes the same sequence.
The target decides to use the augmented challenge when
`ctrl->dh_gid` is not NULL; the host decides on `dh_tfm` (auth-15;
`linux:drivers/nvme/target/auth.c:292-362`,
`linux:drivers/nvme/host/auth.c:442-510`).

R2, the controller's response. "Controller" is 10 bytes. The NQN order
is the reverse of R1's. Kc is the host entry's `dhchap_ctrl_key`
(auth-16; `linux:drivers/nvme/target/auth.c:364-431`,
`linux:drivers/nvme/host/auth.c:512-583`).

#### Diffie-Hellman (FFDHE groups)

- nvmet makes its DH key pair once per controller, in
  `nvmet_setup_dhgroup`: a random private key from
  `crypto_kpp_set_secret(tfm, NULL, 0)`, then the public value
  g^x mod p. This happens at Connect, and again on a qid-0
  re-authentication only if the configured group changed. With the same
  group the key pair is reused. The public value goes into the
  Challenge at offset 16+hl. The host's public value is read from the
  Reply at offset 16+2*hl. All DH values are big-endian and zero-padded
  on the left to the prime size (auth-33;
  `linux:drivers/nvme/target/auth.c:72-146`,
  `linux:drivers/nvme/target/auth.c:433-456`,
  `linux:drivers/nvme/common/auth.c:380-415`,
  `linux:drivers/nvme/target/fabrics-cmd-auth.c:479-484`,
  `linux:drivers/nvme/target/fabrics-cmd-auth.c:176-182`,
  `linux:lib/crypto/mpi/mpicoder.c:233-291`,
  `linux:crypto/dh.c:451-482`).
- Session key: Ks = H(g^xy mod p). The shared secret is hashed as the
  full prime-size, big-endian, zero-padded buffer, with the negotiated
  hash, so Ks is hl bytes. The augmented challenge is
  Ca = HMAC_H(key = Ks, msg = C), with Ks used directly. Ca1 replaces
  C1 in R1 and Ca2 replaces C2 in R2 whenever the group is not NULL
  (auth-34; `linux:drivers/nvme/common/auth.c:354-377`,
  `linux:drivers/nvme/common/auth.c:417-486`,
  `linux:drivers/nvme/target/auth.c:458-482`,
  `linux:drivers/nvme/target/auth.c:319-332`; crates-46;
  `linux:drivers/nvme/common/auth.c:354-378`).
- Fixed width matters. `nvme_auth_gen_session_key` sizes the DH output
  buffer as `crypto_kpp_maxsize(dh_tfm)` and hashes all of it.
  `dh_max_size` is `mpi_get_size(p)` (`linux:crypto/dh.c:251-256`), and
  `mpi_write_to_sgl` zero-fills the leading bytes
  (`linux:lib/crypto/mpi/mpicoder.c:242-283`). The secret is therefore
  hashed as a fixed-width value of 256, 384, 512, 768 or 1024 bytes. An
  implementation that strips leading zeros breaks about 1 exchange in
  256 (crates-34; `linux:drivers/nvme/common/auth.c:455-480`).
- Private key size. For the safe-prime groups the kernel draws a
  private key of N = roundup_pow_of_two(2 * max_strength) bits,
  following SP800-56Ar3 5.6.1.1.1 and 5.6.1.1.3. ffdhe2048 has
  max_strength 112 and p_size 256, so N = 256 bits. Because the
  exponent length is public, a bounded-exponent modexp that leaks only
  the bit length is acceptable (crates-35; `linux:crypto/dh.c:350-449`).
- Peer value check. `dh_is_pubkey_valid()` returns 0 at once unless
  `fips_enabled`. Only in FIPS mode does it check 2 <= y < p and
  y^q mod p == 1 with q = (p-1)/2. A Rust target should check at least
  1 < y < p-1 on the host's DH value itself, because the kernel host
  does not check by default (crates-36; `linux:crypto/dh.c:107-165`).

### 1.7 Secret format

nvmet's `dhchap_key` and `dhchap_ctrl_key` take a string of this form
(auth-29; `linux:drivers/nvme/target/auth.c:22-70`,
`linux:drivers/nvme/common/auth.c:488-512`):

```text
DHHC-1:<xx>:<base64>:
```

| xx | Transform hash |
|----|----------------|
| 0 | none: the key is used as is |
| 1 | SHA-256 |
| 2 | SHA-384 |
| 3 | SHA-512 |

- The prefix is parsed with `sscanf("DHHC-1:%hhd:%n")`. Values above 3
  are rejected with -EINVAL. key_hash is an unsigned char, so negative
  input wraps above 3 and is rejected too. Writing an empty string
  clears the key. The stored offset points past the `DHHC-1:xx:` prefix,
  and surrounding whitespace is trimmed (auth-29).
- `nvme_auth_extract_key` cuts the string at the last `:` (`strrchr`)
  and base64-decodes the rest with the standard alphabet
  (`base64_decode(..., true, BASE64_STD)`). The result must be 36, 52 or
  68 bytes: a 32-, 48- or 64-byte key followed by a 4-byte little-endian
  CRC over the key bytes. A wrong length gives -EINVAL. A CRC mismatch
  gives -EKEYREJECTED. Any key length is accepted with any transform
  hash (auth-30; `linux:drivers/nvme/common/auth.c:149-200`; crates-29;
  `linux:drivers/nvme/common/auth.c:149-200`).
- The CRC is `~crc32(~0, key, len)`. The kernel's `crc32()` is an alias
  of `crc32_le()`, the LSB-first IEEE CRC-32 with polynomial
  0xedb88320, and does no inversion itself. Inverting on both ends gives
  the standard CRC-32 (zlib, ISO-HDLC). CRC-32C is a different
  polynomial and does not fit (crates-30;
  `linux:include/linux/crc32.h:8-37`).
- The kernel's `base64_decode` with padding needs the input length to be
  a multiple of 4 with `=` padding, and rejects non-zero unused trailing
  bits (crates-31; `linux:lib/base64.c:136-186`).

### 1.8 Failures

#### Reason codes (rescode_exp)

(auth-20; `linux:include/linux/nvme.h:1959-1967`,
`linux:drivers/nvme/target/auth.c:198-200`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:369-378`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:417-419`)

| Code | Name | nvmet uses it for |
|------|------|-------------------|
| 0x01 | FAILED | generic failures, and a wrong response |
| 0x02 | NOT_USABLE | a stored key that cannot be decoded |
| 0x03 | CONCAT_MISMATCH | an sc_c it does not accept (auth-06); a NULL group with concatenation (auth-08) |
| 0x04 | HASH_UNUSABLE | napd != 1 (auth-06); no usable hash in the list (auth-07); an R2 error (auth-17) |
| 0x05 | DHGROUP_UNUSABLE | no usable DH group (auth-08); a session key that cannot be computed (auth-13); a failed DH group setup (auth-27) |
| 0x06 | INCORRECT_PAYLOAD | bad lengths or fields, or a T_ID mismatch |
| 0x07 | INCORRECT_MESSAGE | a message that does not fit the current step |

#### Reply checks, in order

(auth-13; `linux:drivers/nvme/target/fabrics-cmd-auth.c:176-218`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:382-392`,
`linux:drivers/nvme/target/auth.c:312-317`)

1. dhvlen != 0 with no DH transform (NULL group): INCORRECT_PAYLOAD.
2. The session key cannot be computed: DHGROUP_UNUSABLE.
3. No host key: FAILED.
4. hl differs from the digest length of `shash_id`
   (`nvmet_auth_host_hash` returns -EINVAL): FAILED.
5. R1 differs from the expected response, compared in constant time
   with `crypto_memneq`: FAILED.
6. cvalid == 0 while concatenation is on: FAILED.

A memory allocation failure, or a failure to copy C2, also gives
FAILED. `nvmet_auth_host_hash` also fails if the key transform or the
HMAC setup fails. Success moves the step to SUCCESS1; any error to
FAILURE1 with that code.

#### How nvmet reports a failure

Protocol failures are reported in the messages, not in the NVMe status.
AUTH_SEND and AUTH_RECEIVE complete with NVMe status 0: on receive the
status is overwritten by the result of `nvmet_copy_to_sgl`, and on send
it is never set for DH-HMAC-CHAP errors. A final FAILURE2 (on send) or
FAILURE1 (on receive) then calls `nvmet_ctrl_fatal_error`. That sets
CSTS.CFS and queues `fatal_err_work`, which calls `ops->delete_ctrl`
and tears down the whole controller, also during re-authentication
(auth-23; `linux:drivers/nvme/target/fabrics-cmd-auth.c:441-448`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:647-657`,
`linux:drivers/nvme/target/core.c:1822-1830`,
`linux:drivers/nvme/target/core.c:1607-1614`).

There are exceptions. Command field errors (section 1.1) and a failed
Challenge build (AL too small, or out of memory) complete with an NVMe
status: INVALID_FIELD or INTERNAL.

A failed Success1 build is reported in the message but is not fatal.
When `nvmet_auth_success1` fails (no controller key gives FAILED, an R2
error gives HASH_UNUSABLE), the receive path sets `dhchap_status` and
`authenticated = false`, overwrites the buffer with a Failure1 and
stops. It does not change `dhchap_step`, which stays SUCCESS1. So the
end of the function calls neither `nvmet_auth_sq_free` nor
`nvmet_ctrl_fatal_error`. The NVMe status is the copy result (auth-17;
`linux:drivers/nvme/target/fabrics-cmd-auth.c:618-630`; the end of the
function is at `linux:drivers/nvme/target/fabrics-cmd-auth.c:650-655`).

#### A host Failure2 always kills the controller

A Failure2 formed as the spec says has auth_type 0x00 (common). nvmet
routes it like any common message other than Negotiate: status
INCORRECT_MESSAGE, step FAILURE2, then a fatal controller error. The
`case NVME_AUTH_DHCHAP_MESSAGE_FAILURE2` branch, which would read
rescode_exp, is reachable only with auth_type 0x01, so a correct
Failure2 never gets there (auth-24;
`linux:drivers/nvme/target/fabrics-cmd-auth.c:328-350`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:400-408`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:417-419`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:441-444`,
`linux:drivers/nvme/host/auth.c:433`).

### 1.9 The auth-required gate

#### The ATR bit

The admin Connect response DW0 is CNTLID (bits 15:0) |
NVME_CONNECT_AUTHREQ_ATR (1 << 17 = 0x00020000) when `nvmet_has_auth()`
is true: `ctrl->host_key` is set and the queue has no TLS key. nvmet
never sets ATR on IO-queue Connects ("Do not authenticate I/O queues").
NVME_CONNECT_AUTHREQ_ASCR (1 << 18) is defined, but nvmet never sets it
(auth-26; `linux:drivers/nvme/target/fabrics-cmd.c:251-271`,
`linux:drivers/nvme/target/fabrics-cmd.c:333`,
`linux:drivers/nvme/target/fabrics-cmd.c:391`,
`linux:include/linux/nvme.h:1725-1728`,
`linux:drivers/nvme/target/nvmet.h:1015-1018`,
`linux:drivers/nvme/host/fabrics.c:472-498`,
`linux:drivers/nvme/host/fabrics.c:549-571`; host-17;
`linux:drivers/nvme/target/fabrics-cmd.c:251-271`,
`linux:drivers/nvme/target/auth.c:281-290`).

The host authenticates a queue only if its Connect result has ATR or
ASCR set. It never starts DH-HMAC-CHAP on its own. So a host given
`--dhchap-secret` connects unauthenticated, without a warning, to a
target that does not set ATR. ASCR on qid 0 without `--concat` gives
"qid 0: secure concatenation is not supported" (-EOPNOTSUPP). ASCR on
an IO queue gives "qid %d: secure concatenation is not supported"
(-EOPNOTSUPP). The low 16 bits of the admin Connect result are the
cntlid (host-16; `linux:include/linux/nvme.h:1725-1728`,
`linux:drivers/nvme/host/fabrics.c:472-498,549-571`).

#### Setup when the controller is created

`nvmet_setup_auth(ctrl, sq, reset=false)` runs at the end of
`nvmet_alloc_ctrl`. Its checks, in order (auth-27;
`linux:drivers/nvme/target/auth.c:148-232`,
`linux:drivers/nvme/target/core.c:1743-1754`):

1. The discovery subsystem: no keys, no authentication.
2. A subsystem with `allow_any_host`: no keys, no authentication
   (also host-02; `linux:drivers/nvme/target/auth.c:159-160`).
3. Host lookup. A hostnqn not in the subsystem's host list returns
   FAILED, and the Connect fails with NVME_SC_CONNECT_INVALID_HOST|DNR.
4. A queue that already has a TLS key (only when not resetting): no
   authentication.
5. DH group setup. A failure gives DHGROUP_UNUSABLE and fails the
   Connect, even when no key is configured.
6. A host entry with no `dhchap_key`: no authentication. A key that
   does not decode gives NOT_USABLE.

Setup errors other than an unknown host fail the Connect with
NVME_SC_INTERNAL, without DNR.

#### Commands allowed before authentication

`nvmet_check_auth_status` returns true when `ctrl->host_key` is NULL
and for any qid > 0. On qid 0 it returns false until
`sq->authenticated` is set. It is called from `nvmet_check_ctrl_status`
after the CC.EN and CSTS.RDY checks. So non-Fabrics admin commands
(Keep Alive included) and IO commands are gated: they get
NVME_SC_AUTH_REQUIRED (0x191)|DNR, or CMD_SEQ_ERROR|DNR first if
CC.EN = 0. Among Fabrics commands, Property Set checks authentication
itself (AUTH_REQUIRED|DNR). Property Get, AUTH_SEND and AUTH_RECEIVE
are never gated. IO queues are blocked only indirectly, because CC.EN
cannot be set before the admin queue authenticates (auth-28;
`linux:drivers/nvme/target/auth.c:281-290`,
`linux:drivers/nvme/target/core.c:1536-1555`,
`linux:drivers/nvme/target/fabrics-cmd.c:10-20`,
`linux:drivers/nvme/target/fabrics-cmd.c:42-90`,
`linux:drivers/nvme/target/admin-cmd.c:1678-1690`,
`linux:drivers/nvme/target/core.c:1119-1129`,
`linux:include/linux/nvme.h:2202`).

#### Admin queue and IO queues

AUTH_SEND and AUTH_RECEIVE are parsed on both admin and IO queues. The
exchange state (step, T_ID, C1, C2, S1, S2, Ks, authenticated, timer)
is per SQ. Keys, hash, DH transform and key pair are per controller.
Only qid 0 reloads the configuration on Negotiate, only qid 0 may use
secure concatenation, ATR is set only on qid 0, and
`nvmet_check_auth_status` never gates qid > 0. The Linux host
re-authenticates an IO queue only if that queue was authenticated at
Connect, which never happens against nvmet (auth-37;
`linux:drivers/nvme/target/fabrics-cmd.c:108-174`,
`linux:drivers/nvme/target/nvmet.h:156-185`,
`linux:drivers/nvme/target/nvmet.h:311-319`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:66-68`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:334-345`,
`linux:drivers/nvme/target/fabrics-cmd.c:256-258`,
`linux:drivers/nvme/host/auth.c:1012-1023`).

#### TCP and RDMA

The whole DH-HMAC-CHAP path is transport-independent core code
(`nvmet_parse_fabrics_admin_cmd`/`io_cmd` and
`nvmet_fabrics_*_cmd_data_len`). The transport only moves TL bytes from
host to controller and AL bytes back, like any data command. The only
transport difference is TLS, which is TCP-only: a queue with a TLS key
does not require DH-HMAC-CHAP (`nvmet_has_auth` is false and setup
skips loading keys), and concatenation needs
CONFIG_NVME_TARGET_TCP_TLS (auth-38;
`linux:drivers/nvme/target/fabrics-cmd.c:92-174`,
`linux:drivers/nvme/target/core.c:1089-1095`,
`linux:drivers/nvme/target/nvmet.h:979-995`,
`linux:drivers/nvme/target/nvmet.h:1015-1018`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:63-65`). The transport
files themselves were not searched for auth-specific code (section 7).

On the host, nvme-rdma uses the same code: `dhchap_secret` and
`dhchap_ctrl_secret` are generic options, and
`nvmf_connect_admin_queue` and `nvme_auth_*` are
transport-independent. The same dmesg lines and errno values apply
(host-40; `linux:drivers/nvme/host/fabrics.c:1317-1323,447-503`).

On a TLS queue nvmet does not ask for DH-HMAC-CHAP, but the host must
still be in the subsystem's allowed hosts. No check was found in
`nvmet_alloc_ctrl` or `nvmet_setup_auth` that ties the hostnqn and
subsysnqn in the TLS PSK identity to those in the Connect (tls-35;
`linux:drivers/nvme/target/nvmet.h:979-995`,
`linux:drivers/nvme/target/nvmet.h:1015-1018`,
`linux:drivers/nvme/target/auth.c:148-177`,
`linux:drivers/nvme/target/fabrics-cmd.c:251-271`,
`linux:drivers/nvme/target/core.c:1616-1650`,
`linux:include/linux/nvme.h:1725-1728`).

### 1.10 Controller authentication (issue #4)

Configuring `dhchap_ctrl_key` on the target does not force
bidirectional authentication. The target computes R2 only when the
host sends cvalid = 1 with S2 != 0. blktests nvme/044 connects with
only the host key to a target that has a controller key and expects
success. If the host sends C2 but the target has no controller key,
`nvmet_auth_success1` returns FAILED and the target returns a Failure1
in place of Success1. The step stays SUCCESS1, so
`nvmet_ctrl_fatal_error` is not called (auth-36;
`linux:drivers/nvme/target/fabrics-cmd-auth.c:503-511`,
`linux:drivers/nvme/target/fabrics-cmd-auth.c:618-628`,
`blktests:tests/nvme/044:47-54`; the step handling is at
`linux:drivers/nvme/target/fabrics-cmd-auth.c:619-627,650-655`).

On the host, `--dhchap-ctrl-secret` makes the Reply carry cvalid = 1, a
C2 and a fresh non-zero S2. The host checks R2 as in section 1.6. A
wrong R2 logs "qid 0: controller authentication failed". A Success1
with rvalid = 0 logs "qid 0: controller did not authenticate". Both set
-EKEYREJECTED and send a Failure2 (auth_type 0x00, auth_id 0xF0,
rescode 0x01, rescode_exp 0x01) (host-20;
`linux:drivers/nvme/host/auth.c:297-347,349-410,512-583,886-905,426-440,930-943`).

### 1.11 Re-authentication (issue #4)

Re-authentication is always started by the host, with a new Negotiate.
The target accepts it in any step. On qid 0 the target calls
`nvmet_setup_auth(reset=true)`, which reloads the host key, controller
key, hash and DH group from configfs. Old keys are kept if the secret
was removed, and the TLS shortcut is skipped. If the reload fails, the
step becomes FAILURE1 in the AUTH_SEND path; this arms the timer and is
not fatal yet. The Failure1 and the fatal error come with the host's
next AUTH_RECEIVE. `sq->authenticated` is not cleared when
re-authentication starts. Changing configfs keys does not touch a live
session ("Re-authentication is a soft state"), and the target never
starts re-authentication itself (auth-35;
`linux:drivers/nvme/target/fabrics-cmd-auth.c:328-347`,
`linux:drivers/nvme/target/auth.c:174-177`,
`linux:drivers/nvme/target/auth.c:191-216`,
`linux:drivers/nvme/target/configfs.c:2251-2264`,
`blktests:tests/nvme/045:60-104`).

On the host side, re-authentication is triggered through sysfs:

- `/sys/class/nvme/nvmeX/dhchap_secret` and `dhchap_ctrl_secret` are
  admin read-write and appear only on fabrics controllers. Reading
  prints `none` when unset. A write returns -EINVAL if the controller
  was created without that secret, or if the input is shorter than 7
  bytes or lacks `DHHC-1:`. A key that fails to parse returns its error
  and the old key stays. Otherwise the write cancels pending
  authentication work, swaps the key if it changed, logs
  "re-authenticating controller", queues `dhchap_auth_work` and returns
  success at once. The write never reports the result
  (host-24; `linux:drivers/nvme/host/sysfs.c:818-950,1006-1011`).
- `nvme_ctrl_auth_work` runs only on a LIVE controller. It re-runs the
  whole exchange on qid 0 as AUTH_SEND and AUTH_RECEIVE commands on the
  live admin queue, with a new T_ID. Then it re-authenticates only the
  IO queues that were authenticated at connect (none with
  concatenation). A failure only logs "qid 0: authentication failed"
  ("qid N: ..." for IO queues); the controller stays up. nvmet treats a
  Negotiate on an authenticated queue as "reset negotiation" and
  reloads keys (host-25;
  `linux:drivers/nvme/host/auth.c:762-781,980-1041`,
  `linux:drivers/nvme/target/fabrics-cmd-auth.c:328-347`,
  `linux:drivers/nvme/target/configfs.c:2251-2264`,
  `blktests:tests/nvme/045:57-111`).

### 1.12 Host attributes in nvmet configfs

Each `hosts/<hostnqn>` entry has four attributes (auth-39;
`linux:drivers/nvme/target/configfs.c:2251-2361`,
`linux:drivers/nvme/target/configfs.c:2387-2404`,
`linux:drivers/nvme/common/auth.c:72-87`,
`linux:drivers/nvme/common/auth.c:115-131`,
`linux:drivers/nvme/target/nvmet.h:400-410`):

| Attribute | Holds | Default and checks |
|-----------|-------|--------------------|
| `dhchap_key` | host secret Kh | setting it turns authentication on |
| `dhchap_ctrl_key` | controller secret Kc | |
| `dhchap_hash` | preferred hash | `hmac(sha256)`; accepts `hmac(sha256\|sha384\|sha512)` by prefix match, anything else -EINVAL |
| `dhchap_dhgroup` | DH group | null (0); accepts `null` or `ffdhe2048` to `ffdhe8192`; a non-null group whose kpp is missing is rejected with -EINVAL |

## 2. TLS on NVMe/TCP (issues #5, #6)

In nvmet the kernel does not run the TLS handshake itself. It hands the
socket to tlshd, which negotiates the session and programs kTLS
(tls-06, tls-32). A userspace target cannot use that path. The
`handshake` generic-netlink family exposes only HANDSHAKE_CMD_ACCEPT and
HANDSHAKE_CMD_DONE, both GENL_ADMIN_PERM, for handler agents listening
on the multicast group `tlshd`. HANDSHAKE_CMD_READY exists in the UAPI
only as a notification. Requests are submitted only inside the kernel,
through `handshake_req_submit` (`tls_server_hello_psk`), on a kernel
`struct socket` with `sock->file`. So iotgt must run the TLS 1.3 PSK
handshake itself, for example with a TLS library, and then install kTLS
(tls-34; `linux:net/handshake/genl.c:27-48`,
`linux:include/uapi/linux/handshake.h:10-77`,
`linux:net/handshake/request.c:251-321`,
`linux:net/handshake/netlink.c:90-165`).

This section describes what nvmet does, which is what the host sees on
the wire, and then what kTLS under io_uring can and cannot do.

### 2.1 Port settings: tsas and treq

`addr_tsas` (tls-24; `linux:drivers/nvme/target/configfs.c:422-425`,
`linux:drivers/nvme/target/configfs.c:474-525`,
`linux:drivers/nvme/target/configfs.c:408-414`,
`linux:include/linux/nvme.h:113-119`):

- For TCP it accepts only `none` (NVMF_TCP_SECTYPE_NONE, 0) and
  `tls1.3` (NVMF_TCP_SECTYPE_TLS13, 2). TLS12 (1) is not accepted.
- `tls1.3` needs CONFIG_NVME_TARGET_TCP_TLS (otherwise -EINVAL, "TLS is
  not supported") and a port keyring (otherwise -EINVAL, "TLS keyring
  not configured").
- Setting `tls1.3` turns the treq secure-channel bits into "required"
  if they were "not specified", and keeps them otherwise. Setting
  `none` sets "not specified". Bits above the low two (such as
  DISABLE_SQFLOW) are kept.
- Writing `addr_trtype` clears all 256 tsas bytes and sets sectype
  NONE for TCP.
- `addr_tsas`, `addr_treq` and `addr_trtype` return -EACCES while the
  port is enabled.

`addr_treq` (tls-25; `linux:drivers/nvme/target/configfs.c:159-220`,
`linux:drivers/nvme/target/configfs.c:2192`,
`linux:include/linux/nvme.h:75-84`) is stored in the low 2 bits
(NVME_TREQ_SECURE_CHANNEL_MASK = 3) of `disc_addr.treq`. A new port
starts with treq = NVMF_TREQ_DISABLE_SQFLOW (0x4).

| Value | Name | On a TCP port with tsas `tls1.3` |
|-------|------|----------------------------------|
| 0 | `not specified` | rejected with -EINVAL |
| 1 | `required` | TLS only (section 2.2) |
| 2 | `not required` | TLS or plaintext; nvmet warns "Allow non-TLS connections while TLS1.3 is enabled" |

### 2.2 Accept sequence in nvmet

```mermaid
---
config:
  layout: dagre
---
flowchart TD
    a["accept"] --> s{"port sectype<br/>tls1.3?"}
    s -- no --> p["CONNECTING<br/>plaintext ICReq"]
    s -- yes --> r{"treq<br/>required?"}
    r -- yes --> h["upcall to tlshd<br/>tls_server_hello_psk"]
    r -- no --> k{"MSG_PEEK 8 bytes"}
    k -- "ICReq, error,<br/>or short peek" --> p
    k -- "anything else,<br/>e.g. a ClientHello" --> h
    h -- "status 0, key valid" --> t["CONNECTING<br/>ICReq inside TLS"]
    h -- "upcall error, timeout,<br/>status != 0, bad key" --> x["release queue,<br/>close socket"]
```

1. On accept, `nvmet_tcp_alloc_queue` sets the queue state to
   NVMET_TCP_Q_TLS_HANDSHAKE only when the port's
   `disc_addr.tsas.tcp.sectype` is NVMF_TCP_SECTYPE_TLS13 (2). Any other
   sectype gives NVMET_TCP_Q_CONNECTING. treq is not looked at here.
   Then come `sock_alloc_file` (the handshake API needs `sock->file`),
   the connect command allocation and `nvmet_sq_init`. Only after that
   does the TLS branch run (tls-01;
   `linux:drivers/nvme/target/tcp.c:2004-2008`;
   `linux:drivers/nvme/target/tcp.c:2014-2040`;
   `linux:net/handshake/request.c:258-261`).
2. Before the peek and the upcall, nvmet restores the socket's default
   callbacks under `sk_callback_lock` (`sk_user_data = NULL`,
   `sk_data_ready = port->data_ready`). `nvmet_tcp_data_ready` also
   skips queueing io_work while the state is TLS_HANDSHAKE, so no
   NVMe/TCP receive runs during the handshake. The handshake API
   requires the consumer to ignore incoming data while a handshake is in
   progress (tls-02; `linux:drivers/nvme/target/tcp.c:2043-2050`;
   `linux:drivers/nvme/target/tcp.c:1700-1716`;
   `linux:Documentation/networking/tls-handshake.rst:210-213`).
3. The peek. `nvmet_tcp_try_peek_pdu` calls `kernel_recvmsg(MSG_PEEK)`
   for 8 bytes (`sizeof(struct nvme_tcp_hdr)`) with a
   `CMSG_LEN(sizeof(char))` control buffer. It sees plaintext only when
   hdr.type is `nvme_tcp_icreq` (0), hlen is 128
   (`sizeof(struct nvme_tcp_icreq_pdu)`) and plen is 128. It returns the
   peeked length for an ICReq; 0 for anything else (a TLS ClientHello
   starts with content type 0x16, so it is not an ICReq); the negative
   error from recvmsg; or -EAGAIN if fewer than 8 bytes were peeked. The
   peek is skipped (returns 0, meaning do TLS) when the port's treq
   secure-channel bits are NVMF_TREQ_REQUIRED (1) (tls-03;
   `linux:drivers/nvme/target/tcp.c:1825-1871`;
   `linux:include/linux/nvme-tcp.h:72-96`;
   `linux:drivers/nvme/target/nvmet.h:243-251`).
4. The decision is
   `if (!nvmet_tcp_try_peek_pdu(queue)) { if (!nvmet_tcp_tls_handshake(queue)) return; goto out_destroy_sq; }`;
   otherwise the state becomes NVMET_TCP_Q_CONNECTING and the plaintext
   path runs. Any non-zero peek result falls back to plaintext (tls-04;
   `linux:drivers/nvme/target/tcp.c:2051-2058`;
   `linux:drivers/nvme/target/tcp.c:1838-1844`). Section 2.6 has the
   consequences.
5. The upcall. `nvmet_tcp_tls_handshake` takes a queue reference and
   zeroes `tls_handshake_args`. It sets `ta_sock`,
   `ta_done = nvmet_tcp_tls_handshake_done`, `ta_data = queue`,
   `ta_keyring = key_serial(port->keyring)` and
   `ta_timeout_ms = timeout * 1000`, with no `ta_my_peerids`. It calls
   `tls_server_hello_psk(&args, GFP_KERNEL)`, which queues a SERVERHELLO
   / HANDSHAKE_AUTH_PSK request. On success it arms
   `tls_handshake_tmo_work` for `timeout * HZ`. On failure (for example
   -ESRCH when no tlshd listens on the `tlshd` multicast group, or
   -EAGAIN when too many requests are pending) the connection is
   destroyed (tls-06; `linux:drivers/nvme/target/tcp.c:1948-1977`;
   `linux:drivers/nvme/target/tcp.c:2052-2055`;
   `linux:net/handshake/tlshd.c:403-418`;
   `linux:net/handshake/netlink.c:47-49`;
   `linux:net/handshake/request.c:228-236`).
6. The timeout. The nvmet-tcp module parameter `tls_handshake_timeout`
   defaults to 10 seconds (mode 0644, range 0 to
   min(UINT_MAX/MSEC_PER_SEC, MAX_JIFFY_OFFSET/HZ)). It is sent to tlshd
   as HANDSHAKE_A_ACCEPT_TIMEOUT and also enforced by nvmet's delayed
   work. On expiry `nvmet_tcp_tls_handshake_timeout` calls
   `tls_handshake_cancel()`. If that returns false (the done callback
   won the race) it does nothing. Otherwise it sets the state to
   NVMET_TCP_Q_FAILED and calls `nvmet_tcp_schedule_release_queue`,
   which closes the socket (tls-07;
   `linux:drivers/nvme/target/tcp.c:76-100`;
   `linux:drivers/nvme/target/tcp.c:1926-1946`;
   `linux:net/handshake/tlshd.c:228-232`).
7. Completion. In `nvmet_tcp_tls_handshake_done`, status 0 sets
   `queue->tls_pskid = peerid` and the state to CONNECTING; any other
   status sets FAILED. It then cancels the timeout. On success it calls
   `nvme_tls_key_lookup(peerid)`, which does `key_lookup` and returns
   -EKEYREVOKED for a revoked or invalidated key, and stores the key in
   `sq.tls_key`. Then `nvmet_tcp_set_queue_sock` installs nvmet's
   callbacks and queues io_work; the ICReq is expected inside TLS. Any
   failure calls `nvmet_tcp_schedule_release_queue`, so the socket is
   closed with no C2HTermReq and no alert from nvmet. The agent's status
   is -HANDSHAKE_A_DONE_STATUS (default -EIO); the documented values are
   -EACCES, -ENOMEM, -EINVAL, -ENOKEY and -EIO (the documentation table
   spells the first one "-EACCESS") (tls-08;
   `linux:drivers/nvme/target/tcp.c:1873-1924`;
   `linux:drivers/nvme/common/keyring.c:28-42`;
   `linux:net/handshake/netlink.c:158-162`;
   `linux:Documentation/networking/tls-handshake.rst:179-201`).
8. After the handshake, `tls_pskid != 0` is nvmet's "TLS active" flag.
   There is no TLS-specific ICReq handling. Every receive (PDU header,
   payload, data digest) attaches a control buffer of
   `CMSG_LEN(sizeof(char))` (17 bytes on 64-bit) and runs
   `nvmet_tcp_tls_record_ok` afterwards. The per-command `recv_cbuf` is
   attached again before every `sock_recvmsg`, because each receive uses
   it up (tls-09; `linux:drivers/nvme/target/tcp.c:1246-1270`;
   `linux:drivers/nvme/target/tcp.c:1314-1337`;
   `linux:drivers/nvme/target/tcp.c:1352-1377`;
   `linux:drivers/nvme/target/tcp.c:142`).

#### The host side

For each queue, the host connects TCP and then, if `tls` or `concat` is
set and pskid != 0, runs `tls_client_hello_psk` before sending the
ICReq. ICReq and ICResp then travel inside TLS. NVME_TCP_ICRESP_MAX_RECORDS
(8) counts the ICResp record too, so at most 7 non-data TLS records may
come before the ICResp; after that the host logs "too many TLS records
before the ICResp" (-EPROTO). The handshake timeout is the module
parameter `nvme_tcp.tls_handshake_timeout` (default 10 s). On expiry the
host logs "queue %d: TLS handshake failed, error -110". The ICResp
receive uses `sk_rcvtimeo = 10*HZ`. IO queues reuse `ctrl->tls_pskid`,
the PSK accepted on qid 0 (host-09;
`linux:drivers/nvme/host/tcp.c:49-78,2187-2188,2236-2255,2089-2098,1783-1821,2470-2488`).

### 2.3 PSK identity and key lookup

#### The keyring

`nvmet_ports_make` sets `port->keyring = key_lookup(nvme_keyring_id())`,
the global `.nvme` keyring. That keyring is created with
`keyring_alloc(".nvme", GLOBAL_ROOT_UID, GLOBAL_ROOT_GID, ...)` and
permissions (KEY_POS_ALL & ~KEY_POS_SETATTR) | (KEY_USR_ALL &
~KEY_USR_SETATTR). The port has no keyring attribute, so it cannot be
changed. tlshd gets the keyring serial as HANDSHAKE_A_ACCEPT_KEYRING,
and the kernel links it into tlshd's process keyring with `key_link`
(tls-27; `linux:drivers/nvme/target/configfs.c:2167-2173`;
`linux:drivers/nvme/target/configfs.c:2127-2141`;
`linux:drivers/nvme/common/keyring.c:256-275`;
`linux:net/handshake/tlshd.c:112-143`;
`linux:net/handshake/tlshd.c:233-238`).

The nvme-keyring module creates `.nvme` and registers the key type
`psk` when it loads, so keys can only be inserted after that (nvme-tcp
and nvmet-tcp pull it in). The host uses `nvme_keyring_id()` unless
`keyring=<serial>` is given (host-07;
`linux:drivers/nvme/common/keyring.c:79-90,256-275`;
`linux:drivers/nvme/target/configfs.c:2167-2173`;
`linux:drivers/nvme/target/tcp.c:1965`;
`linux:drivers/nvme/host/tcp.c:2067-2079`).

#### Keys and identities

PSKs are keys of type `psk` (flags KEY_TYPE_NET_DOMAIN; the payload is
the raw PSK bytes). The key description is the PSK identity. A search
compares the search string with the start of the description, for
`strlen(search)` bytes. So `NVMe1R01 <hostnqn> <subnqn>` matches a
version-1 key whose description ends in ` <digest>` (tls-28;
`linux:drivers/nvme/common/keyring.c:45-90`;
`linux:drivers/nvme/common/keyring.c:113-115`).

The identity is built as `NVMe%u%c%02u %s %s` (tls-29;
`linux:drivers/nvme/common/keyring.c:105-106`;
`linux:drivers/nvme/common/keyring.c:159-160`;
`linux:include/linux/nvme-tcp.h:23-27`;
`linux:drivers/nvme/common/auth.c:567-601`;
`linux:drivers/nvme/common/auth.c:622-650`):

| Part | Meaning |
|------|---------|
| `NVMe` | literal |
| `%u` | PSK identity version, 0 or 1 |
| `%c` | `R` retained (configured) or `G` generated (by secure concatenation) |
| `%02u` | hash: 01 SHA-256, 02 SHA-384 (enum nvme_tcp_tls_cipher) |
| ` <hostnqn> <subsysnqn>` | space, host NQN, space, subsystem NQN |
| ` <digest>` | version 1 only: Base64(HMAC(PSK, hostnqn " " subsysnqn " NVMe-over-Fabrics")), 44 characters for SHA-256, 64 for SHA-384 |

The generated form is `NVMe1G%02d <hostnqn> <subnqn> <digest>`. The
server's TLS library has to pick the key by this exact identity string,
with SHA-384 for hash 02 (crates-08;
`linux:drivers/nvme/common/keyring.c:105-106`).

#### Who chooses the key

The host's `nvme_tls_psk_default` searches eight identities in this
order: retained before generated, version 1 before version 0, SHA-384
before SHA-256. The target does no search of its own. tlshd returns up
to 5 HANDSHAKE_A_DONE_REMOTE_AUTH serials; only `th_peerid[0]` (or
TLS_NO_PEERID) reaches nvmet, which only `key_lookup()`s that serial and
checks that it is not revoked or invalidated (tls-30;
`linux:drivers/nvme/common/keyring.c:191-254`;
`linux:net/handshake/tlshd.c:61-109`;
`linux:drivers/nvme/target/tcp.c:1873-1891`;
`linux:drivers/nvme/common/keyring.c:22-42`). How tlshd picks the key
for the identity the client offered is not shown by these kernel
sources (section 8).

With `--tls` and no `tls_key`, the host calls
`nvme_tls_psk_default(keyring, hostnqn, subnqn)` and searches type `psk`
for the description prefix. The full order is: R v1 SHA-384, R v1
SHA-256, R v0 SHA-384, R v0 SHA-256, then the same four for G. If
nothing matches, it logs "no valid PSK found" and returns -ENOKEY before
opening any socket. The host offers exactly one PSK identity to tlshd
(`ta_my_peerids[0] = pskid`, `ta_num_peerids = 1`) (host-08;
`linux:drivers/nvme/common/keyring.c:51-70,92-125,198-253`;
`linux:include/linux/nvme-tcp.h:23-27`;
`linux:drivers/nvme/host/tcp.c:2410-2429,2075-2076`).

The tlshd client parses the identity with
`sscanf(identity, "NVMe%01d%c%02d %*s", ...)`. Hash digit 1 selects
GNUTLS_MAC_SHA256 and 2 selects SHA-384; anything else is rejected as
"invalid key identity". If the sscanf does not match, the MAC stays at
the SHA-256 default. It calls
`gnutls_psk_allocate_client_credentials2(&psk_cred, mac)` and
`gnutls_psk_set_client_credentials(psk_cred, identity, &key, GNUTLS_PSK_KEY_RAW)`.
The identity goes on the wire as a raw external PSK identity, not as an
RFC 9258 ImportedIdentity (crates-07;
https://raw.githubusercontent.com/oracle/ktls-utils/main/src/tlshd/client.c,
lines 595-622 and 570).

### 2.4 Cipher suites

Neither nvmet nor net/handshake names a cipher suite.
`tls_handshake_args` has no cipher field; the agent negotiates the
suite and programs kTLS. The kernel only says that the hash in the PSK
identity selects "the hash function of the cipher suite associated with
the PSK identity". kTLS accepts TLS 1.3 keys for AES_GCM_128 (51),
AES_GCM_256 (52), AES_CCM_128 (53), CHACHA20_POLY1305 (54), SM4_GCM (55)
and SM4_CCM (56). ARIA (57, 58) is TLS 1.2 only. TX and RX must use the
same version and cipher (tls-32;
`linux:Documentation/networking/tls-handshake.rst:52-63`;
`linux:drivers/nvme/common/auth.c:579-582`;
`linux:include/uapi/linux/tls.h:62-116`;
`linux:net/tls/tls_main.c:100-109`;
`linux:net/tls/tls_main.c:596-619`).

What tlshd offers. Its GnuTLS priority string starts with
`-COMP-ALL` + `:-VERS-ALL:+VERS-TLS1.3:%NO_TICKETS`, adds hybrid ML-KEM
groups when GnuTLS knows them, then `:-CIPHER-ALL` plus the
kTLS-capable ciphers. `tlshd_gnutls_priority_set()` picks a list by PSK
length: a 32-byte PSK gets the SHA-256 list and a 48-byte PSK the
SHA-384 list. Both append only `:+DHE-PSK:+ECDHE-PSK`, with no plain
`+PSK`. So the host offers only DHE-PSK and ECDHE-PSK key exchange and
asks for no session tickets. The generic PSK list, used for any other
PSK length, does include `+PSK`, but NVMe PSKs are 32 or 48 bytes
(crates-06; https://raw.githubusercontent.com/oracle/ktls-utils/main/src/tlshd/ktls.c,
lines 472-510, 571, 591, 612, 680-695).

The exact suites in each list are an open question (section 7).

### 2.5 Records after the handshake

#### Record types in nvmet

`nvmet_tcp_tls_record_ok` calls `tls_get_record_type`, which returns 0
unless `cmsg_level == SOL_TLS` (282) and
`cmsg_type == TLS_GET_RECORD_TYPE` (2). Type 0 or DATA (23) is accepted.
For ALERT (21), `tls_alert_recv` reads level = data[0] and
description = data[1]; level FATAL (2) returns -ENOTCONN, any other
level (WARNING 1, for example close_notify, description 0) returns
-EAGAIN. Any other type (HANDSHAKE 22, CHANGE_CIPHER_SPEC 20, ...) is
logged as "TLS record %d unhandled" and returns -EAGAIN.

What happens to the bytes of such a record depends on where it arrived.
On the PDU-header and data-digest paths (`try_recv_pdu`,
`try_recv_ddgst`), `queue->offset` and `left` are not advanced, so the
bytes are dropped. In `nvmet_tcp_try_recv_data`, `sock_recvmsg` has
already advanced `cmd->recv_msg.msg_iter` over the record's bytes into
the command's data buffer. Only `pdu_recv` and `rbytes_done` stay
unchanged, so the bytes are written into the data buffer and the
iterator moves past them. Also, `tls_alert_recv` reads
`msg->msg_iter.kvec`, which on the data path is a bvec iterator
(tls-10; `linux:drivers/nvme/target/tcp.c:1211-1244`;
`linux:net/handshake/alert.c:74-110`;
`linux:include/net/tls_prot.h:16-32`;
`linux:include/uapi/linux/tls.h:118-119`;
`linux:include/linux/socket.h:398`; the data path is at
`linux:drivers/nvme/target/tcp.c:1327-1335`).

#### What the errors do

`nvmet_tcp_try_recv_one` turns -EAGAIN into 0, which ends the current
receive loop. Any other negative value goes to
`nvmet_tcp_socket_error`. That sets `rcv_state = RECV_ERR`, then calls
`kernel_sock_shutdown(SHUT_RDWR)` if the status is -EPIPE or
-ECONNRESET or there is no controller, and `nvmet_ctrl_fatal_error`
otherwise. A fatal alert (-ENOTCONN) or any kTLS read error (-EBADMSG,
-EIO, -EKEYEXPIRED) therefore kills the controller or the connection
(tls-11; `linux:drivers/nvme/target/tcp.c:1432-1438`;
`linux:drivers/nvme/target/tcp.c:1441-1457`;
`linux:drivers/nvme/target/tcp.c:439-459`).

#### KeyUpdate

nvmet has no KeyUpdate or rekey code; a HANDSHAKE record takes the path
above. kTLS software RX checks the first byte of every decrypted
HANDSHAKE record. If it is TLS_HANDSHAKE_KEYUPDATE (24), kTLS sets
`key_update_pending`, and every later recvmsg returns -EKEYEXPIRED until
userspace calls `setsockopt(TLS_RX)` again; meanwhile poll reports no
read events. Setting TLS_TX or TLS_RX again is allowed only for TLS 1.3
with the same version and cipher_type (otherwise -EBUSY or -EINVAL). It
clears `key_update_pending` and wakes readers. So a host KeyUpdate makes
nvmet's next read fail, which is fatal as above (tls-12;
`linux:net/tls/tls_sw.c:1121-1123`; `linux:net/tls/tls_sw.c:1550-1578`;
`linux:include/net/tls.h:64`;
`linux:Documentation/networking/tls.rst:205-225`;
`linux:net/tls/tls_main.c:658-688`; `linux:net/tls/tls_sw.c:2566-2573`;
`linux:net/tls/tls_sw.c:2682-2689`).

#### The send side

nvmet does not change its send path for TLS; there is no `tls_pskid`
branch. It sends with MSG_DONTWAIT|MSG_SPLICE_PAGES: the C2H data PDU
header with MSG_MORE added, the data pages with MSG_MORE when more
follows, and the response and R2T PDUs with MSG_MORE when more are
queued and MSG_EOR otherwise. The data digest goes out with
`kernel_sendmsg` on a kvec (no splice). On software kTLS,
MSG_SPLICE_PAGES is allowed: `tls_sw_sendmsg_splice` attaches the pages
to the plaintext sk_msg, which is still encrypted into a separate
buffer. `tls_device_sendmsg` (hardware offload) clears MSG_SPLICE_PAGES
unless TLS_TX_ZEROCOPY_RO is set (tls-22;
`linux:drivers/nvme/target/tcp.c:681-854`;
`linux:net/tls/tls_sw.c:753-782`; `linux:net/tls/tls_sw.c:875-891`;
`linux:net/tls/tls_device.c:566-573`).

#### Teardown

net/handshake provides `tls_handshake_close()`, which sends a
WARNING/CLOSE_NOTIFY alert through `tls_alert_send`. nvmet never calls
it: release restores the callbacks, puts the TLS key and `fput()`s the
socket. To send an alert on kTLS, use sendmsg with a cmsg (SOL_TLS,
TLS_SET_RECORD_TYPE = 1, type 21), a 2-byte payload {level,
description} and MSG_DONTWAIT (tls-23;
`linux:net/handshake/tlshd.c:440-457`;
`linux:net/handshake/alert.c:34-65`;
`linux:drivers/nvme/target/tcp.c:1671-1694`).

### 2.6 Plaintext fallback

nvmet serves plaintext on a TLS port only in these cases (tls-04,
tls-05, host-12):

- treq is `not required` and the peek finds an ICReq (type icreq,
  hlen = plen = 128).
- treq is `not required` and the peek returns any other non-zero value:
  a recvmsg error, or -EAGAIN from a short peek of fewer than 8 bytes.

The peek passes MSG_PEEK without MSG_DONTWAIT, and
`kernel_recvmsg` -> `sock_recvmsg` does not apply the file's O_NONBLOCK.
`tcp_recvmsg_locked` computes
`timeo = sock_rcvtimeo(sk, flags & MSG_DONTWAIT)` and
`target = sock_rcvlowat(...)`, which is 1 byte by default. So the peek
waits in the accept work until at least 1 byte arrives, and it can
return fewer than 8 bytes, which then falls back to plaintext (tls-05;
`linux:drivers/nvme/target/tcp.c:1835-1845`;
`linux:net/socket.c:1196-1202`; `linux:net/ipv4/tcp.c:2692`;
`linux:net/ipv4/tcp.c:2720`).

When treq is `required`, the peek is skipped, the queue stays in
NVMET_TCP_Q_TLS_HANDSHAKE and the socket goes to tlshd as a TLS server.
A plaintext ICReq therefore makes the server handshake fail, or time
out after `tls_handshake_timeout`, and the target releases the queue.
The host sees the connection close while it waits for the ICResp:
"queue 0: failed to receive icresp, error %d", with -104 when the close
arrives (a short or zero read becomes -ECONNRESET) or -11 after the
10 s receive timeout. nvme connect then fails (host-12;
`linux:drivers/nvme/target/tcp.c:1825-1871,1894-1946,2004-2008,2042-2060`;
`linux:drivers/nvme/host/tcp.c:1864-1871,2187-2188`;
`blktests:tests/nvme/062:70-76`; `blktests:tests/nvme/062.out:6-7`).

Secure concatenation needs a port that accepts plaintext, because the
host's first concatenation admin connection carries no TLS (host-32,
section 3).

### 2.7 Discovery log fields

`nvmet_format_discovery_entry` copies `e->treq = port->disc_addr.treq`
(byte 3 of the 1024-byte entry) and all 256 tsas bytes (offset 768)
from the port. A TLS port therefore advertises treq 0x5 (required plus
SQ flow-control disable) or 0x6 (not required plus 0x4), and
`tsas.tcp.sectype = 2` at byte 768. Referral entries use the referral's
own `disc_addr`. The discovery controller on a TLS port goes through the
same peek and TLS logic, because the queue state depends only on the
port sectype (tls-26; `linux:drivers/nvme/target/discovery.c:105-123`;
`linux:drivers/nvme/target/discovery.c:210-236`;
`linux:include/linux/nvme.h:1665-1694`;
`linux:include/linux/nvme.h:15-22`;
`linux:drivers/nvme/target/tcp.c:2004-2007`).

### 2.8 kTLS with io_uring

#### Installing kTLS

1. `setsockopt(SOL_TCP, TCP_ULP, "tls")`. This is allowed only in
   TCP_ESTABLISHED; otherwise -ENOTCONN.
2. `setsockopt(SOL_TLS = 282, TLS_TX = 1 / TLS_RX = 2, crypto_info)`
   with version TLS_1_3_VERSION = 0x0304. optlen must equal the
   cipher's struct size.
3. When TLS_RX is installed, kTLS saves the current `sk_data_ready` and
   replaces it with `tls_data_ready`.

(tls-33; `linux:Documentation/networking/tls.rst:19-64`;
`linux:net/tls/tls_main.c:1067-1068`;
`linux:net/tls/tls_main.c:691-700`;
`linux:include/uapi/linux/tls.h:40-75`;
`linux:net/tls/tls_sw.c:2475-2483`)

The key structure for AES-GCM (crates-20;
`linux:include/uapi/linux/tls.h:40-132`). TLS_CIPHER_AES_GCM_128 is 51
(IV 8, KEY 16, SALT 4, TAG 16, REC_SEQ 8); TLS_CIPHER_AES_GCM_256 is 52
(KEY 32). The same struct is used for TLS 1.3:

```c
struct tls12_crypto_info_aes_gcm_128 {
    struct tls_crypto_info info;   /* __u16 version; __u16 cipher_type; */
    unsigned char iv[8];
    unsigned char key[16];         /* key[32] in the AES-256-GCM struct */
    unsigned char salt[4];
    unsigned char rec_seq[8];
};
```

The libc crate (0.2.191) exports `tls12_crypto_info_aes_gcm_128` with
the same fields (crates-20).

A TLS library gives a 12-byte IV per direction. For AES-GCM, kTLS wants
salt = iv[0..4] and iv = iv[4..12], and rec_seq = the record sequence
number in big-endian (crates-19;
`rustls-0.23.46:src/suites.rs:197-244`).

RFC 8446 section 5.3: "A 64-bit sequence number is maintained
separately for reading and writing records" and "Each sequence number
is set to zero at the beginning of a connection and whenever the key is
changed". The first record under a key must use sequence number 0. If
no NewSessionTicket is sent and no application record has been read or
written under the application keys, both rec_seq values are 0 at
hand-off (crates-21;
https://www.rfc-editor.org/rfc/rfc8446.html#section-5.3).

A second `setsockopt(SOL_TLS, TLS_TX/TLS_RX)` on a socket is accepted
only for TLS 1.3, as a rekey. Any other version fails with -EBUSY and
bumps LINUX_MIB_TLS{TX,RX}REKEYERROR. The version and cipher_type must
match the original, otherwise -EINVAL (crates-18;
`linux:net/tls/tls_main.c:658-684`).

#### What works

| Feature | Behavior on a kTLS socket | Source |
|---------|---------------------------|--------|
| IORING_OP_RECV and IORING_OP_RECVMSG (single, multishot, bundle) | all call `sock_recvmsg` -> `inet_recvmsg` -> `sk->sk_prot->recvmsg`, which kTLS replaces with `tls_sw_recvmsg` (and poll with `tls_sk_poll`); provided-buffer receives get decrypted plaintext | tls-14; `linux:io_uring/net.c:1284`; `linux:io_uring/net.c:1100-1101`; `linux:io_uring/net.c:1002`; `linux:net/ipv4/af_inet.c:884-896`; `linux:net/tls/tls_main.c:1027-1035`; `linux:net/tls/tls_main.c:960-968` |
| Provided buffer rings, including IOU_PBUF_RING_INC | buffer selection and commit (incremental consumption by returned length, `io_kbuf_inc_commit`) do not depend on the protocol | tls-14; `linux:io_uring/kbuf.c:36-77` |
| IORING_OP_RECVMSG with a control buffer | copies the user msghdr, msg_control included. Multishot RECVMSG (needs buffer select; MSG_WAITALL gives -EINVAL) lays out each buffer as `struct io_uring_recvmsg_out {namelen, controllen, payloadlen, flags}`, then name, then control (msg_controllen from the SQE's msghdr), then payload. `out.controllen` is the cmsg bytes written; `out.flags` is msg_flags (MSG_CTRUNC, MSG_EOR) | tls-16; `linux:io_uring/net.c:720-762`; `linux:io_uring/net.c:830-851`; `linux:io_uring/net.c:956-1038` |
| Reading the record type | one recvmsg never mixes record types. The first record's type comes as a cmsg (SOL_TLS, TLS_GET_RECORD_TYPE, 1 byte). DATA records need no control buffer. After a non-DATA record the loop stops. MSG_EOR is set after every fully consumed record, DATA included | tls-13; `linux:net/tls/tls_sw.c:1628-1652`; `linux:net/tls/tls_sw.c:1998-2003`; `linux:net/tls/tls_sw.c:1668-1694`; `linux:Documentation/networking/tls.rst:166-203` |
| Zero-copy decrypt | `tls_sw_recvmsg` decrypts straight into the caller's buffer only when the iter is not a kvec, there is no MSG_PEEK, `ctx->zc_capable` is set, the whole record fits, and the record is DATA. For TLS 1.3, zc_capable needs TLS_RX_EXPECT_NO_PAD (sockopt 4). TLS 1.3 also turns off async decrypt. io_uring provided buffers are ITER_UBUF or ITER_IOVEC, so they qualify | tls-18; `linux:net/tls/tls_sw.c:1889-1909`; `linux:net/tls/tls_sw.c:2485-2491`; `linux:net/tls/tls_sw.c:2665-2671`; `linux:Documentation/networking/tls.rst:271-282`; `linux:include/uapi/linux/tls.h:43` |
| IORING_OP_SEND without bundle | a send without MSG_MORE closes and pushes the current record (`eor = !(flags & MSG_MORE)`); MSG_MORE fills a record up to `tx_max_payload_len` (default TLS_MAX_PAYLOAD_SIZE = 16384). Ciphertext always goes to a kernel buffer (msg_en). The user buffer may be reused right after the CQE (see below) | tls-21; `linux:net/tls/tls_sw.c:794`; `linux:net/tls/tls_sw.c:840-873`; `linux:net/tls/tls_sw.c:893-926`; `linux:net/tls/tls_sw.c:1001-1013`; `linux:net/tls/tls_main.c:1083`; `linux:include/net/tls.h:55` |
| Rekey | `setsockopt(TLS_RX/TLS_TX)` again, TLS 1.3 only, same cipher | tls-12, crates-18 |

On send-buffer reuse (tls-21, as corrected): encryption has not always
finished when send returns. `tls_encrypt_async_wait` runs only when
num_async > 0 and (num_zc or eor) (`linux:net/tls/tls_sw.c:1001-1013`).
Once async crypto has returned -EINPROGRESS, `ctx->async_capable = 1`
(`linux:net/tls/tls_sw.c:712`), and from then on a MSG_MORE send that
closes a full record can return while that encryption is pending. The
user buffer is still safe to reuse right after the CQE: with
`async_capable` set, data is always copied into msg_pl
(`sk_msg_memcopy_from_iter`). The zero-copy-from-iter path
(`linux:net/tls/tls_sw.c:893-923`) is used only when `!async_capable`,
and then encryption is synchronous.

#### What does not work

| Feature | What happens | Source |
|---------|--------------|--------|
| IORING_OP_RECV on a non-DATA record | IORING_OP_RECV sets `msg_control = NULL` and `msg_controllen = 0`, so a plain RECV, multishot or not, can never deliver the record type. A non-DATA record (alert, KeyUpdate, NewSessionTicket) completes the RECV with res = -EIO. Multishot ends (`mshot_finished = ret <= 0`) and the selected buffer is recycled. Draining the record needs IORING_OP_RECVMSG with msg_control | tls-15; `linux:io_uring/net.c:773-790`; `linux:io_uring/net.c:1284-1305`; `linux:io_uring/net.c:1317-1326`; `linux:net/tls/tls_sw.c:1641-1646` |
| A non-DATA record without enough control space | if `put_cmsg` fails or sets MSG_CTRUNC (msg_control NULL or msg_controllen < CMSG_LEN(1)), recvmsg returns -EIO. The decrypted record stays queued on `ctx->rx_list`, so every later plain recv also returns -EIO until a recvmsg with a control buffer takes it | tls-13; `linux:net/tls/tls_sw.c:1628-1652`; `linux:net/tls/tls_sw.c:1932-1938`; `linux:net/core/scm.c:268-282` |
| IORING_RECVSEND_BUNDLE on RECVMSG | rejected with -EINVAL | tls-16; `linux:io_uring/net.c:830-851` |
| `msg_inq` | `tcp_recvmsg` fills `msg->msg_inq`, but `tls_sw_recvmsg` never does, so io_uring's msg_inq stays -1. IORING_CQE_F_SOCK_NONEMPTY is never set; multishot recv always takes the "unknown state, retry" path (up to MULTISHOT_MAX_RETRY = 32 inline retries, then requeue); bundle receive never does its msg_inq > 1 retry and never sizes from msg_inq | tls-17; `linux:net/ipv4/tcp.c:2960-2968`; `linux:net/tls/tls_sw.c:1840-2036`; `linux:io_uring/net.c:1278-1279`; `linux:io_uring/net.c:878-879`; `linux:io_uring/net.c:912-920`; `linux:io_uring/net.c:929-945`; `linux:io_uring/net.c:111`; `linux:io_uring/net.c:1179-1182` |
| Zero-copy receive (IORING_OP_RECV_ZC) | checks `sk->sk_prot->recvmsg != tcp_recvmsg` and returns -EPROTONOSUPPORT; it reads skbs with `tcp_read_sock` directly | tls-19; `linux:io_uring/zcrx.c:1962-1974`; `linux:io_uring/zcrx.c:1931-1932` |
| IORING_OP_SEND_ZC, IORING_OP_SENDMSG_ZC | both always add MSG_ZEROCOPY (0x4000000). TCP sets SOCK_SUPPORT_ZC and TLS does not clear it, so the request reaches `tls_sw_sendmsg`, which returns -EOPNOTSUPP for any flag outside MSG_MORE\|MSG_DONTWAIT\|MSG_NOSIGNAL\|MSG_CMSG_COMPAT\|MSG_SPLICE_PAGES\|MSG_EOR\|MSG_SENDPAGE_NOPOLICY. `--send-zc` fails with -EOPNOTSUPP on software kTLS; it is rejected, not silently copied | tls-20; `linux:io_uring/net.c:1454`; `linux:io_uring/net.c:1569-1607`; `linux:net/tls/tls_sw.c:1026-1034`; `linux:include/linux/socket.h:346` |
| IORING_OP_SEND with IORING_RECVSEND_BUNDLE | adds MSG_WAITALL, which `tls_sw_sendmsg` rejects with -EOPNOTSUPP | tls-21; `linux:io_uring/net.c:419-423` |
| MSG_EOR together with MSG_MORE | -EINVAL | tls-21; `linux:net/tls/tls_sw.c:807-808` |
| MSG_SPLICE_PAGES from userspace | io_uring strips it from user sends (MSG_INTERNAL_SENDMSG_FLAGS) | tls-21; `linux:io_uring/net.c:687-692`; `linux:include/linux/socket.h:359-360` |

#### What is not known yet

Section 7 lists the open kTLS questions: how a provided-buffer receive
should handle control records, what TLS device offload does with
SEND_ZC, and how a userspace TLS library hands over records it has
already read.

## 3. Secure concatenation (issue #7)

With secure concatenation, a DH-HMAC-CHAP exchange on a plaintext admin
connection produces a TLS PSK. The host then reconnects the admin queue
over TLS with that generated PSK, and the IO queues use TLS too.

#### SC_C values

| Value | Name | Meaning |
|-------|------|---------|
| 0x00 | NOSC | no concatenation; always used on queues other than qid 0 |
| 0x01 | SC | nvmet answers CONCAT_MISMATCH |
| 0x02 | NEWTLSPSK | the host has no TLS key yet; nvmet accepts it only when the queue has no TLS key |
| 0x03 | REPLACETLSPSK | the host already has a TLS key; nvmet accepts it only when the queue has a TLS key |

(auth-05, auth-06; host-27; `linux:include/linux/nvme.h:1867-1872`)

#### Host options

Option parsing rejects these combinations with -EINVAL: `concat` with
`tls` ("Secure concatenation over TLS is not supported"), `concat` with
`tls_key` ("Cannot specify a TLS key for secure concatenation"), and
`concat` without `dhchap_secret` ("Need to enable DH-CHAP for secure
concatenation"). Only nvme-tcp allows `tls`, `keyring`, `tls_key` and
`concat`. nvme-rdma rejects them ("invalid parameter ...", -EINVAL) but
accepts `dhchap_secret` and `dhchap_ctrl_secret`, which are generic
(host-26; `linux:drivers/nvme/host/fabrics.c:1093-1109,1280-1298,1317-1323`;
`linux:drivers/nvme/host/tcp.c:3441-3452`;
`linux:drivers/nvme/host/rdma.c:2401-2410`).

#### Step by step

1. Plaintext admin connect. On the first concatenation connect,
   `opts->tls_key` is NULL, so the admin queue opens with pskid 0: plain
   TCP, no TLS (host-27; `linux:drivers/nvme/host/tcp.c:2410-2429,2244-2249`).
2. DH-HMAC-CHAP with SC_C. Negotiate carries sc_c = 0x02 NEWTLSPSK, or
   0x03 REPLACETLSPSK if `tls_key` is already set, only on qid 0. The DH
   list leaves out NULL. The Reply sets cvalid = 1 with a random C2 even
   without a controller key, sets S2 = 0, and the host forces
   `bi_directional = false`, so no Success2 is sent. SC_C is fed into
   both the host and the controller response HMACs (host-27;
   `linux:drivers/nvme/host/auth.c:139-161,320-337,494-495,566-567`).
   On the target, sc_c passes only as described in section 1.5; a NULL
   group gives CONCAT_MISMATCH (auth-08); cvalid == 0 gives FAILED
   (auth-13); and with S2 == 0 the queue is authenticated right after
   the Reply and the PSK is inserted (auth-14).
3. PSK derivation. After Success1, the host's
   `nvme_auth_secure_concat` derives the TLS PSK. It needs a DH session
   key ("no session key negotiated", -ENOKEY, if the group was NULL)
   and qid 0 ("secure concatenation not supported on I/O queues",
   -EINVAL). On failure the host logs "qid 0 failed to enable secure
   concatenation" and marks the queue unauthenticated (host-28;
   `linux:drivers/nvme/host/auth.c:685-760,916-927`;
   `linux:drivers/nvme/common/auth.c:538-565,602-664,693-780`). The
   target's `nvmet_auth_insert_psk` computes the same values (tls-31;
   `linux:drivers/nvme/target/auth.c:484-539`;
   `linux:drivers/nvme/common/auth.c:538-564`;
   `linux:drivers/nvme/common/auth.c:693-780`;
   `linux:drivers/nvme/common/keyring.c:143-188`). The formulas are
   below.
4. Keyring insertion. The host's `nvme_tls_psk_refresh` inserts the PSK
   with `key_create_or_update` as type `psk`, description
   `NVMe1G%02d <hostnqn> <subnqn> <digest>` (hash 01 or 02), into
   `opts->keyring` or `.nvme` by default, with a timeout of 3600 s
   (TP8018). Any previous generated key is revoked, and the new key is
   stored in `opts->tls_key` (host-29;
   `linux:drivers/nvme/common/keyring.c:143-188`;
   `linux:drivers/nvme/host/auth.c:740-754,675-683`). nvmet inserts the
   same key into `.nvme` with `key_set_timeout` 3600 s and stores it in
   `ctrl->tls_key` (tls-31).
5. TLS reconnect. With concatenation and no `tls_pskid`,
   `nvme_tcp_configure_admin_queue` returns right after the
   authenticated Connect and skips `nvme_enable_ctrl`.
   `nvme_tcp_setup_ctrl` then stops keep-alive, tears down the admin
   queue and sets it up again ("restart admin queue for secure
   concatenation"). The new admin socket does a TLS handshake with
   pskid = `key_serial(opts->tls_key)`, then ICReq and Connect. nvmet
   loads no authentication keys for a TLS queue (`nvmet_setup_auth`
   with reset=false returns early when the queue has a TLS key). IO
   queues need `opts->tls_key` ("no PSK generated", -ENOKEY); the host
   logs "Stale PSK id %08x" if it changed. Each IO queue then uses TLS
   with `ctrl->tls_pskid` (host-30;
   `linux:drivers/nvme/host/tcp.c:2633-2667,2762-2779,2444-2468,2470-2488`;
   `linux:drivers/nvme/target/auth.c:174-177`).
6. Reset. Reset and error recovery revoke the generated PSK when
   concat, `opts->tls_key` and `tls_pskid` are all set. The next setup
   repeats the whole plaintext DH-HMAC-CHAP plus TLS sequence and gets
   a new key serial. blktests nvme/063 warns "TLS key has not been
   renegotiated" if `tls_key` is unchanged after `nvme reset`. Writing
   `0` to `tls_configured_key` (concat only, otherwise -EOPNOTSUPP;
   non-zero gives -EINVAL) runs authentication on qid 0 and then resets
   the controller (host-31;
   `linux:drivers/nvme/host/tcp.c:2741-2760,2873-2888,2915-2944`;
   `linux:drivers/nvme/host/sysfs.c:1043-1084`;
   `blktests:tests/nvme/063:64-75`).

#### The derivations

```text
PSK      = HMAC_H(Ks, C1 || C2)
digest   = Base64( HMAC_H(PSK, hostnqn || " " || subsysnqn || " NVMe-over-Fabrics") )
PRK      = HMAC_H(salt = hash_len zero bytes, PSK)              (HKDF-Extract)
TLS PSK  = HMAC_H(PRK, BE16(L) || 0x12 || "tls13 nvme-tls-psk"
                       || len(ctx) || ctx || 0x01)             (HKDF-Expand-Label)
           with L = hash_len, ctx = sprintf("%02d %s", hash id, digest)
identity = "NVMe1G%02d <hostnqn> <subsysnqn> <digest>"
```

- The digest uses Base64 with padding (BASE64_STD) and is 44
  characters for SHA-256 and 64 for SHA-384; other hash lengths give
  -EINVAL (crates-45; `linux:drivers/nvme/common/auth.c:602-664`).
- The label is 18 bytes. SHA-512 is rejected (-EINVAL), and psk_len
  must equal hash_len (crates-44;
  `linux:drivers/nvme/common/auth.c:693-780`).
- The Rust HKDF crates (hkdf, ring, aws-lc-rs) have no Expand-Label
  helper, so the info bytes must be built by hand, as the kernel does
  (crates-44).

#### Other cases

- nvmet never sets ASCR (auth-26). On the host, ASCR on qid 0 without
  `--concat`, or on any IO queue, gives -EOPNOTSUPP (host-16).
- The host never asks for concatenation on IO queues: sc_c is non-zero
  only on qid 0. If a controller still picks the NULL group during
  concatenation, the host accepts the Challenge and completes Success1,
  then fails locally with "nvme_auth_secure_concat: qid 0 no session
  key negotiated" (-ENOKEY) and "qid 0 failed to enable secure
  concatenation", and connect fails with -126. No Failure2 is sent,
  because the error comes after the exchange (host-33;
  `linux:drivers/nvme/host/auth.c:139-146,209-238,694-705,916-928`).
  nvmet itself answers a NULL group with concatenation with
  CONCAT_MISMATCH (auth-08).
- A `treq = required` port cannot serve concatenation: it skips the
  plaintext peek, so the plaintext first connect cannot succeed
  (host-32; `blktests:tests/nvme/063:35-49,79-91`;
  `blktests:common/nvme:612-618`;
  `linux:drivers/nvme/host/tcp.c:2410-2429`).
- On the host, `/sys/class/nvme/nvmeX/tls_mode` prints `concat`, and
  `tls_configured_key` appears only with concatenation (host-13).

## 4. Testing against kernel nvmet

This section collects what is needed to run the Linux host against
kernel nvmet with authentication and TLS, and what each case should
produce. The same cases apply to iotgt.

### 4.1 Kernel configuration and feature probes

Reading `/dev/nvme-fabrics` with no controller attached prints
`instance=-1,cntlid=-1` followed by every option pattern. These include
`keyring=%d` and `tls_key=%d` (CONFIG_NVME_TCP_TLS), `dhchap_secret=%s`
and `dhchap_ctrl_secret=%s` (CONFIG_NVME_HOST_AUTH), and `tls` and
`concat` (also CONFIG_NVME_TCP_TLS). blktests gates tests by grepping
this output for `dhchap_ctrl_secret`, `tls` or `concat`. It also
requires (host-34; `linux:drivers/nvme/host/fabrics.c:677-713,1438-1456`;
`blktests:tests/nvme/rc:126-140,548-578`;
`blktests:tests/nvme/062:12-21`; `blktests:tests/nvme/063:12-22`;
`blktests:tests/nvme/043:19`):

| Tests | Requirements |
|-------|--------------|
| authentication (041, 043, 044, 045) | NVME_AUTH, NVME_TARGET_AUTH |
| FFDHE (043) | the `dh-generic` crypto algorithm |
| TLS (062, 063) | NVME_TCP_TLS, NVME_TARGET_TCP_TLS |
| nvme/062 | libnvme >= 1.11, tlshd >= 1.0.0 |

### 4.2 configfs setup

#### One-way authentication

blktests sets up one-way authentication on nvmet like this, under
`/sys/kernel/config/nvmet` (host-01; `blktests:common/nvme:8-20`,
`blktests:common/nvme:819-821`, `blktests:common/nvme:836-865`,
`blktests:common/nvme:1093-1102`):

```sh
cfs=/sys/kernel/config/nvmet
subnqn=blktests-subsystem-1
hostnqn=nqn.2014-08.org.nvmexpress:uuid:0f01fb42-9f7f-4856-b0b3-51e60b8de349

mkdir $cfs/subsystems/$subnqn
echo 0 > $cfs/subsystems/$subnqn/attr_allow_any_host
# create the namespace and the port, then:
ln -s $cfs/subsystems/$subnqn $cfs/ports/$N/subsystems/$subnqn
mkdir $cfs/hosts/$hostnqn
ln -s $cfs/hosts/$hostnqn $cfs/subsystems/$subnqn/allowed_hosts/$hostnqn
echo "DHHC-1:..." > $cfs/hosts/$hostnqn/dhchap_key
```

The blktests defaults are hostid `0f01fb42-9f7f-4856-b0b3-51e60b8de349`,
traddr 127.0.0.1 and trsvcid 4420 plus the port index (the offset is at
`blktests:common/nvme:591-592`).

`allow_any_host` turns authentication off: `nvmet_setup_auth` skips it
when the subsystem has `allow_any_host` set. This repository's
`testing/common/nvmet.sh` writes `echo 1 > $sub/attr_allow_any_host` and
creates no `hosts/` entry. A kernel-nvmet reference run with
authentication must write 0 instead, create `hosts/<hostnqn>` and add
the `allowed_hosts` link (host-02;
`linux:drivers/nvme/target/auth.c:159-160`;
`testing/common/nvmet.sh:36-38`).

#### Bidirectional authentication, hash and group

- Bidirectional: also write the controller secret to
  `hosts/<hostnqn>/dhchap_ctrl_key`, and connect with
  `--dhchap-ctrl-secret`. nvme/044 runs host-only and then
  bidirectional authentication against the same target, configured with
  `dhchap_key`, `dhchap_ctrl_key` and `dhchap_dhgroup` ffdhe2048
  (host-03; `blktests:common/nvme:859-864`;
  `blktests:tests/nvme/rc:253-259`; `blktests:tests/nvme/044:47-73`).
- Hash: write `hmac(sha256)`, `hmac(sha384)` or `hmac(sha512)` to
  `hosts/<hostnqn>/dhchap_hash`. Group: write `ffdhe2048`, `ffdhe3072`,
  `ffdhe4096`, `ffdhe6144` or `ffdhe8192` (or `null`, which the kernel
  allows but blktests never writes) to `hosts/<hostnqn>/dhchap_dhgroup`.
  A new host entry defaults to SHA-256 and group 0 (NULL). The group
  write returns -EINVAL if the group's kpp (`ffdheNNNN(dh)`) is missing;
  an unknown hash name returns -EINVAL. nvme/043 goes through all 3
  hashes and then all 5 FFDHE groups (host-04;
  `blktests:tests/nvme/rc:261-275`; `blktests:tests/nvme/043:19,44-64`;
  `linux:drivers/nvme/target/configfs.c:2310-2353,2396-2399`;
  `linux:drivers/nvme/common/auth.c:38-54`).

#### TLS port

For a TLS port, blktests writes `addr_trtype=tcp`, then
`addr_tsas=tls1.3`. Only for the "not required" variant (`--tls`) does
it also write `addr_treq="not required"`. `--force-tls` writes nothing
more, because storing tls1.3 turns "not specified" into "required".
Every port attribute returns -EACCES once the port is enabled (a
subsystem linked), and writing `addr_trtype` clears tsas, so the order
matters (host-05; `blktests:common/nvme:605-618,1043-1049`;
`linux:drivers/nvme/target/configfs.c:184-220,408-414,474-525`):

```sh
port=$cfs/ports/$N
echo tcp > $port/addr_trtype            # first: it clears tsas
echo tls1.3 > $port/addr_tsas           # treq becomes "required" if it was "not specified"
echo "not required" > $port/addr_treq   # only to accept plaintext as well
# set the address attributes, then link the subsystem last
```

The port uses the `.nvme` keyring automatically (tls-27). The PSK is
inserted into it with nvme-cli (section 4.3).

#### Secure concatenation target

nvme/063 sets up the target with `--hostkey` and `--tls`: tsas tls1.3
with treq "not required". It writes `dhchap_hash` `hmac(sha256)` and
`dhchap_dhgroup` `ffdhe2048`, and connects with
`--dhchap-secret <key> --concat`, the key coming from
`nvme gen-dhchap-key -m 1 -n <hostnqn>`. It then repeats with `-m 2`,
`hmac(sha384)` and `ffdhe3072` (host-32;
`blktests:tests/nvme/063:35-49,79-91`; `blktests:common/nvme:612-618`).

### 4.3 Keys and host commands

nvme-cli v2.16 key tools (host-35;
https://raw.githubusercontent.com/linux-nvme/nvme-cli/v2.16/nvme.c,
`gen_dhchap_key`, `gen_tls_key`, `check_tls_key`;
https://raw.githubusercontent.com/linux-nvme/nvme-cli/v2.16/Documentation/nvme-gen-tls-key.txt;
https://raw.githubusercontent.com/linux-nvme/nvme-cli/v2.16/Documentation/nvme-check-tls-key.txt):

| Command | Options | Output |
|---------|---------|--------|
| `nvme gen-dhchap-key` | `-s/--secret`, `-l/--key-length`, `-n/--nqn`, `-m/--hmac` (default 0) | `DHHC-1:%02x:%s:`; key length defaults to 32, 48 or 64 by hmac (32 for hmac 0) |
| `nvme gen-tls-key` | `-k/--keyring` (`.nvme`), `-t/--keytype` (`psk`), `-n/--hostnqn`, `-c/--subsysnqn`, `-s/--secret`, `-f/--keyfile`, `-m/--hmac` (default 1: 1 SHA-256, 2 SHA-384), `-I/--identity` (default 0; 1 = TP8018 identity with the PSK digest), `-i/--insert`, `-C/--compat` | always prints the interchange key `NVMeTLSkey-1:<hh>:<base64>:` (hh = 01 for SHA-256, 02 for SHA-384); with `-i` it then adds `Inserted TLS key %08x` |
| `nvme check-tls-key` | the same keyring, keytype, NQN, identity, insert, compat and keyfile options, plus `-d/--keydata <interchange key>` | prints the TLS identity, or inserts the key with `-i` |

blktests nvme/062 creates the PSK with one command (host-06;
`blktests:tests/nvme/062:35-39`;
https://raw.githubusercontent.com/linux-nvme/nvme-cli/v2.16/nvme.c,
`gen_tls_key` option table and defaults):

```sh
nvme gen-tls-key -n <hostnqn> -c <subsysnqn> -m 1 -I 1 -i
```

This is HMAC SHA-256, identity version 1, inserted into `.nvme` as type
`psk`. The output has both lines (the interchange key, then
`Inserted TLS key %08x`); blktests captures it and only checks that it
is not empty. There is no target-side key command: the same retained
key serves both ends of the loopback.

`nvme connect` security options in v2.16: `-S/--dhchap-secret`,
`-C/--dhchap-ctrl-secret`, `--tls`, `--concat`, `--tls-key` (key id or
interchange key), `--keyring` (id or name) and `--tls-key-identity`. A
numeric `--keyring` or `--tls-key` is passed as a key id; any other
string is looked up by name or imported through libnvme. The kernel
receives `keyring=%d`, `tls_key=%d`, `tls`, `concat`,
`dhchap_secret=%s` and `dhchap_ctrl_secret=%s` (host-36;
https://raw.githubusercontent.com/linux-nvme/nvme-cli/v2.16/fabrics.c,
`NVMF_ARGS`, `nvme_parse_tls_args`;
https://raw.githubusercontent.com/linux-nvme/nvme-cli/v2.16/Documentation/nvme-connect.txt;
`linux:drivers/nvme/host/fabrics.c:698-711`).

Bad secrets fail on the host before any network traffic. The option
parser needs at least 11 characters and the prefix `DHHC-1:`
("Invalid DH-CHAP secret %s", -EINVAL). `nvme_auth_init_ctrl` then
parses both secrets when the controller is created: the base64 must
decode to 36, 52 or 68 bytes ("Invalid key len %d", -EINVAL) and the
CRC must match ("key crc mismatch (key %08x, crc %08x)",
-EKEYREJECTED). Any of these makes `nvme_init_ctrl` fail (host-21;
`linux:drivers/nvme/host/fabrics.c:1021-1050`;
`linux:drivers/nvme/common/auth.c:149-200,488-513`;
`linux:drivers/nvme/host/core.c:5346-5348`).

On failure `nvme connect` prints "could not add new controller: %s"
and exits 1; every connect failure exits 1. A matching existing
controller gives "already connected" (-EALREADY). blktests runs
`nvme connect ... --output-format=json 2>/dev/null` and checks only
zero against non-zero (host-14;
https://raw.githubusercontent.com/linux-nvme/nvme-cli/v2.16/fabrics.c,
`nvmf_connect`;
https://raw.githubusercontent.com/linux-nvme/nvme-cli/v2.16/nvme.c,
`main`; `blktests:common/nvme:468-479`).

The write to `/dev/nvme-fabrics` creates the controller synchronously.
If setup fails (connect, authentication or TLS), the errno goes back to
the writer; a positive NVMe status becomes -EIO. In blktests, each
expected failure is followed by "disconnected 0 controller(s)" and a
successful connect by "disconnected 1 controller(s)". Reconnect never
retries -EKEYREJECTED, -ENOKEY or a status with DNR (host-15;
`linux:drivers/nvme/host/fabrics.c:1403-1436,590-603`;
`linux:drivers/nvme/host/tcp.c:3399-3439`;
`blktests:tests/nvme/041.out:2-5`; `blktests:tests/nvme/044.out:4-9`).

### 4.4 Expected results

Every connect failure below makes `nvme connect` exit 1 and leaves no
controller (host-14, host-15).

| Case | What the host shows | Source |
|------|---------------------|--------|
| One-way authentication succeeds | dmesg on nvmeX: "qid 0: authenticated with hash hmac(sha256) dhgroup null" (names from the tables, e.g. ffdhe2048), "qid 0: authenticated", then `new ctrl: NQN "<subnqn>", addr <ip:port>, hostnqn: <hostnqn>` | host-23; `linux:drivers/nvme/host/auth.c:368-373,405-408`; `linux:drivers/nvme/host/fabrics.c:495-497`; `linux:drivers/nvme/host/tcp.c:3423-3424` |
| Bidirectional authentication succeeds | as above, plus "qid 0: controller authenticated" | host-23 |
| Target has a controller key, host sends only the host secret | connect succeeds, one-way | auth-36; `blktests:tests/nvme/044:47-54` |
| Host has a secret, target does not set ATR | connect succeeds unauthenticated, no warning | host-16 |
| Host has no secret, target needs one | "qid 0: no key" (-ENOKEY, nothing on the wire), "qid 0: authentication setup failed", "failed to connect queue: 0 ret=-126"; nvme connect: "could not add new controller: Required key not available". blktests nvme/041 expects this | host-18; `linux:drivers/nvme/host/auth.c:945-963`; `linux:drivers/nvme/host/fabrics.c:483-489`; `linux:drivers/nvme/host/tcp.c:2370-2377`; `blktests:tests/nvme/041:41-45` |
| Wrong host secret | nvmet completes AUTH_SEND(Reply) with success, logs "ctrl %d qid %d host response mismatch" and moves to FAILURE1. The host's next AUTH_RECEIVE returns a Failure1 (0x00/0xF1); the host maps rescode_exp 0x01 to -EKEYREJECTED and sends no Failure2. dmesg: "qid 0: authentication failed, error -129"; nvme connect: "Key was rejected by service" | host-19; `linux:drivers/nvme/target/fabrics-cmd-auth.c:201-210,381-392`; `linux:drivers/nvme/host/auth.c:96-121,863-884`; `linux:drivers/nvme/host/fabrics.c:490-494`; `linux:include/linux/nvme.h:1820-1829,1955-1967` |
| Wrong controller secret | "qid 0: controller authentication failed", or "qid 0: controller did not authenticate" for rvalid = 0; the host sends Failure2 and fails with -129. nvme/044 step 2 (controller secret = host key) expects this | host-20; `blktests:tests/nvme/044:58-65` |
| Malformed secret | rejected locally (section 4.3) | host-21 |
| Challenge with an unknown hash or DH group (a target fault) | "qid 0: invalid HASH ID %d" or "invalid hash length %d" (rescode_exp 0x04); "invalid DH group id %d", "error %d initializing DH group %s", or an empty DH value for a non-NULL group (0x05); a DH value with group NULL (0x06). Each sends Failure2 with that code. The hash-id, hash-length, dhgid, empty-DH and NULL-DH-value cases give -EPROTO (-71); a kpp allocation failure gives PTR_ERR (e.g. -ENOENT); an oversize challenge gives -EINVAL. No blktests test covers these | host-22; `linux:drivers/nvme/host/auth.c:123-164,166-276,819-824,930-943`; `linux:drivers/nvme/host/auth.c:175-178,256-265` |
| TLS succeeds | `/sys/class/nvme/nvmeX/tls_key` prints the qid-0 PSK serial as `%08x`; `tls_mode` prints `tls`. blktests treats a controller as encrypted when `cat .../tls_key` succeeds (nvme/062 warns otherwise) | host-13; `linux:drivers/nvme/host/sysfs.c:1022-1032,1086-1109,1119-1138`; `blktests:tests/nvme/rc:580-584`; `blktests:tests/nvme/062:49-63` |
| `--tls`, no matching PSK on the host | "no valid PSK found", -ENOKEY, before any socket opens | host-08 |
| `--tls`, no tlshd running | the handshake upcall finds no listener (-ESRCH). Host: "nvme nvmeX: queue 0: failed to start TLS: -3", exit 1. Target: "failed to start TLS, err=-3", connection dropped | host-10; `linux:net/handshake/netlink.c:37-49`; `linux:net/handshake/request.c:227-235,300-305`; `linux:drivers/nvme/host/tcp.c:2083-2088`; `linux:drivers/nvme/target/tcp.c:1968-1971` |
| TLS handshake fails (e.g. wrong PSK) | the host stores tlshd's status and logs "queue 0: TLS handshake complete, error %d" (no status attribute gives -EIO). If tlshd reports success but the peer key id cannot be looked up or is revoked: "queue %d: Invalid key %x", -ENOKEY, and the keyring logs "key id %08x not found" or "key id %08x revoked". A PSK with the right identity but different key material can only fail inside tlshd/GnuTLS | host-11; `linux:net/handshake/netlink.c:133-165`; `linux:drivers/nvme/host/tcp.c:2025-2055,2099-2110`; `linux:drivers/nvme/common/keyring.c:28-42` |
| TLS handshake times out | "queue %d: TLS handshake failed, error -110" | host-09 |
| Plaintext host, port treq `required` | "queue 0: failed to receive icresp, error %d" (-104 or -11); connect fails. nvme/062 asserts only the non-zero exit and 0 controllers | host-12 |
| Plaintext host, port treq `not required` | plaintext connect is served | host-12 |
| Secure concatenation succeeds | `tls_mode` prints `concat`; nvme/063 requires a non-empty `tls_key`, and a new key after `nvme reset` | host-13; `blktests:tests/nvme/063:57-62`; host-31 |
| Concatenation with group NULL (a target fault) | "qid 0 no session key negotiated", "qid 0 failed to enable secure concatenation", -126, no Failure2 | host-33 |
| Re-authentication via sysfs | "re-authenticating controller"; the write returns success at once; a failure only logs "qid 0: authentication failed" and the controller stays up | host-24, host-25 |

`tls_key` and `tls_mode` are hidden without `tls` or `concat`, and
`tls_configured_key` without `concat`. `tls_keyring` depends only on
`keyring=` being given, so a TCP controller created with `keyring=`
but without `--tls` or `--concat` still shows it. `tls_key` prints 0
bytes if no PSK was negotiated (host-13;
`linux:drivers/nvme/host/sysfs.c:1134-1136`).

### 4.5 tlshd in the VM guest

ktls-utils 1.4.0 is installed on the dev box (host-37).

- Configuration. tlshd reads `/etc/tlshd/config` (deprecated path
  `/etc/tlshd.conf`), or a file given with `-c/--config`, and exits at
  once if the file is missing. `[authenticate] keyrings=` lists extra
  keyrings by name or serial, separated by `;`. tlshd always adds the
  `.nvme` keyring to its session keyring, so NVMe needs no `keyrings=`
  entry. The installed `/etc/tlshd/config` has only
  `[debug] loglevel=0 tls=0 nl=0`, with keyrings and all x509 lines
  commented out. The kernel also links the request's `ta_keyring`
  (`.nvme`, or the host's `keyring=`) into tlshd's process keyring
  before the handshake (host-37;
  https://raw.githubusercontent.com/oracle/ktls-utils/main/man/man5/tlshd.conf.5;
  `ktls-utils-1.4.0:/etc/tlshd/config:23-45`;
  `ktls-utils-1.4.0:/usr/share/doc/ktls-utils/README.md:1`;
  `linux:net/handshake/tlshd.c:111-140`).
- How blktests starts it. Only through systemd: the unit must be listed
  by `systemctl list-unit-files`, and `tlshd --version` must be at
  least 1.0.0; otherwise the test is skipped ("Install ktls-utils for
  tlshd"; a missing unit also adds "systemctl unit 'tlshd' is missing",
  an old version gives "tlshd version is older than ..."). It runs
  `systemctl start tlshd` unless the unit is already active, and stops
  it at the end only if it started it. The installed unit is
  Type=simple with `ExecStart=/usr/sbin/tlshd` and no arguments
  (host-38; `blktests:tests/nvme/rc:548-565`;
  `blktests:common/rc:554-563,590-608`; `blktests:tests/nvme/062:41,91`;
  `ktls-utils-1.4.0:/usr/lib/systemd/system/tlshd.service:7-9`).
- In this repository's VM. `testing/common/runner.sh` boots
  `vng --run ... --user root --exec "bash prelude; ... test"` with the
  host filesystem as the guest root over 9p, so `/usr/sbin/tlshd` and
  `/etc/tlshd/config` are visible in the guest. A guest test must start
  tlshd itself instead of calling systemctl. Three kernel constraints
  apply: it runs as root (the handshake genl ops are GENL_ADMIN_PERM);
  it runs in the same network namespace as the NVMe sockets (the family
  is netnsok and listeners are counted per namespace, so a target in
  another netns needs its own tlshd); and it must be listening before
  the first TLS or concatenation connect, or the connect fails with
  -ESRCH (host-10). In practice: `/usr/sbin/tlshd -s &` (`-s` also logs
  to stderr), registered for teardown with `vt_atexit 'kill $pid'`
  (host-39; `testing/common/runner.sh:19-22,399-411`;
  `testing/common/vt.sh:50-62`; `linux:net/handshake/genl.c:28-60`;
  `linux:net/handshake/netlink.c:37-49`;
  https://raw.githubusercontent.com/oracle/ktls-utils/main/man/man8/tlshd.8).

How to wait until tlshd is ready, and whether the guest runs systemd,
are open questions (section 7).

### 4.6 blktests tests to mirror

blktests 041 to 045 run on loop, fc, rdma and tcp
(`_require_nvme_trtype_is_fabrics`); 062 and 063 require tcp (host-40;
`blktests:common/nvme:58-63`; `blktests:tests/nvme/041:17`;
`blktests:tests/nvme/062:17`; `blktests:tests/nvme/063:19`).

| Test | What it checks | Issues | Source |
|------|----------------|--------|--------|
| nvme/041 | connect without a host secret to a target that needs one fails | #3 | host-18 |
| nvme/043 | each of the 3 hashes, then each of the 5 FFDHE groups | #3, #4 | host-04 |
| nvme/044 | host-only, then bidirectional authentication (ffdhe2048); a wrong controller secret fails | #4 | host-03, host-20 |
| nvme/045 | re-authentication through sysfs with the same and new keys, with the target hash and group changed between writes; judged only by the final fio run | #4 | host-25 |
| nvme/062 | TLS with a PSK from `gen-tls-key`; a plaintext connect to a required port fails | #6 | host-06, host-12, host-13 |
| nvme/063 | secure concatenation with SHA-256/ffdhe2048, then SHA-384/ffdhe3072; `nvme reset` renegotiates the key | #7 | host-31, host-32 |

## 5. Rust crates

| Crate | Version (date) | License | MSRV | C code | What it offers here |
|-------|----------------|---------|------|--------|---------------------|
| rustls | 0.23.46 read; 0.23.49 latest stable | Apache-2.0 OR ISC OR MIT | 1.71 | default backend aws-lc-rs builds AWS-LC C (C/C++ compiler, no CMake for non-FIPS); the `ring` backend compiles C/asm | TLS 1.3 server; secret extraction and `KernelConnection` for kTLS; FFDHE constants (data only). No server-side external PSK |
| rustls | 0.24.0-dev.4 (2026-12-18) | not recorded | 1.85 | not recorded | no PSK items; `ExtractedSecrets`, `kernel::KernelConnection`, `crypto::kx::ffdhe` |
| openssl | 0.10.83 (2026-12-19) | Apache-2.0 | 1.80.0 | links the system libssl/libcrypto through openssl-sys 0.9.119 | TLS 1.3 external-PSK server through the TLS 1.2-style callback, SHA-256 only; keylog callback gives traffic secrets; OpenSSL kTLS not reachable through `SslStream`; `Dh` without RFC 7919 groups |
| s2n-tls | 0.3.50 (2026-12-11) | Apache-2.0 | 1.91 (above the project's 1.88) | not recorded | external-PSK API; `unstable-ktls` feature |
| rgnutls | 0.4.1 (2026-12-14; first published 2026-12-04) | LGPL-2.1-or-later | 1.85 | GnuTLS | `psk::ServerConfig`; no kTLS or secret-export items; 31 downloads |
| gnutls, gnutls-sys | 0.1.3, 0.1.2 (2016-01-24) | LGPL-2.1 | not recorded | GnuTLS | unmaintained |
| ktls | 6.0.2 (2025-04-07, no release since) | MIT OR Apache-2.0 | 1.75 | through its dependencies | rustls to kTLS for Tokio streams |
| tokio-rustls | 0.26.6 (2026-09-28) | MIT OR Apache-2.0 | 1.71 | through rustls | `TlsStream::into_inner` splits the stream and the `ServerConnection` |
| libc | 0.2.191 | not recorded | not recorded | — | `tls12_crypto_info_aes_gcm_128` |
| hmac | 0.13.0 (2026-03-29) | MIT OR Apache-2.0 | 1.85 | none (0.12.1 is pure Rust) | HMAC with constant-time `verify_slice` |
| sha2 | 0.11.3 (2026-11-30; 0.11.2 yanked) | not recorded | 1.88 | none by default (0.10.9 is pure Rust); optional `asm` feature | SHA-256, SHA-384, SHA-512 |
| hkdf | 0.13.0 (2026-03-30) | not recorded | 1.85 | not recorded | HKDF extract and expand; no Expand-Label |
| ring | 0.17.14 | Apache-2.0 AND ISC | 1.66 | C/asm via cc | HMAC SHA-256/384/512, HKDF; key agreement only X25519, P-256, P-384 |
| aws-lc-rs | 1.20.0 (2026-12-12); 1.19.0 read | ISC AND (Apache-2.0 OR ISC) | 1.71 | AWS-LC via aws-lc-sys (C/C++ compiler) | HMAC, HKDF; key agreement only ECDH P-256/384/521 and X25519. The AWS-LC C library has a deprecated DH module |
| crypto-bigint | 0.7.12 (2026-12-07) | Apache-2.0 OR MIT | 1.87 | not recorded | constant-time modular exponentiation (`BoxedMontyForm`) |
| num-bigint | 0.4.8, 0.5.1 | MIT OR Apache-2.0 | not recorded | not recorded | `modpow` with no constant-time claim |
| crc32fast | 1.5.6 (2026-11-24) | MIT OR Apache-2.0 | 1.63 | none (pure Rust, `#![deny(unsafe_code)]`) | the standard CRC-32 that DHHC-1 secrets use |
| base64 | 0.23.1 (2026-08-04) | MIT OR Apache-2.0 | 1.71 | not recorded | standard alphabet with strict padding |
| crc32c | already a dependency | — | — | — | CRC-32C: the wrong polynomial for DHHC-1 |

Sources for the table: crates-01, crates-04, crates-09, crates-12,
crates-20, crates-22, crates-24, crates-30, crates-31, crates-37,
crates-39, crates-41, crates-47, crates-49 and crates-50, cited in the
notes below. "Not recorded" means the research did not capture it.
The rustls, aws-lc-rs and ring licenses are compatible with the
project's MIT OR Apache-2.0 (crates-49).

### 5.1 TLS 1.3 server with an external PSK

The host side sends a raw NVMe identity such as
`NVMe0R01 <hostnqn> <subnqn>` (crates-07, crates-08) and offers only
DHE-PSK and ECDHE-PSK without tickets (crates-06). The server must pick
the key by that identity.

rustls:

- rustls 0.23.46 has no server-side external PSK. `ServerConfig` has no
  PSK field and no identity-to-key callback. The server treats every
  offered PskIdentity as a resumption ticket
  (`attempt_tls13_ticket_decryption` goes through `ticketer.decrypt` or
  `session_storage.take`), and checks the binder with
  `KeyScheduleEarly::resumption_psk_binder_key_and_sign_verify_data`.
  An NVMe identity never matches, and the server falls back to a
  certificate handshake. The latest stable on 2026-12-19 is 0.23.49
  (crates-01; `rustls-0.23.46:src/server/tls13.rs:310-339`; the binder
  check is at `rustls-0.23.46:src/server/tls13.rs:114-116`).
- The server uses a PSK only if the client's psk_key_exchange_modes
  includes psk_dhe_ke. Otherwise it logs "Client unwilling to resume,
  PSK_DHE_KE not offered" and drops the PSK. Plain psk_ke is never used
  (crates-05; `rustls-0.23.46:src/server/tls13.rs:342-351`). This fits
  tlshd, which offers only DHE-PSK and ECDHE-PSK (crates-06).
- Issue #174 "Status of PSK Support?" is still open. In Nov 2024 a
  maintainer said rustls has no PSK implementation. On 2026-01-17 djc
  said he prefers RFC 9258 imported PSKs and is wary of replay. Funding
  comments ran May to Nov 2026; on 2026-11-30 djc pointed at the PR. A
  2026-12-04 comment (mikedilger) is about RFC 9973 (crates-02;
  https://github.com/rustls/rustls/issues/174).
- PR #3469 "Add support for preshared keys" (djc, `psk` -> `main`) is
  an open draft. Its commit titles include "server: accept external
  PSKs imported per RFC 9258" and "tls13: separate encoding an imported
  PSK identity from deriving its secret". A 2026-12-04 comment on issue
  #174 names the draft's API (`ExternalPsk` and `external_psks` config
  fields) and says the PR treats a selected PSK and a certificate as
  mutually exclusive. The API is unreleased and could change. The
  server commit accepts only RFC 9258 imported PSKs; tlshd sends a raw
  identity, so the draft as written would not match NVMe/TCP hosts
  (crates-03; https://github.com/rustls/rustls/pull/3469;
  https://github.com/rustls/rustls/issues/174).
- rustls 0.24.0-dev.4 (2026-12-18, MSRV 1.85) has no public item whose
  name contains psk, Psk, PreShared or External (crates-04;
  https://docs.rs/rustls/0.24.0-dev.4/rustls/all.html).

openssl:

- openssl 0.10.83 has `SslContextBuilder::set_psk_server_callback<F>`
  with
  `F: Fn(&mut SslRef, Option<&[u8]>, &mut [u8]) -> Result<usize, ErrorStack> + 'static + Sync + Send`.
  It does not wrap `SSL_CTX_set_psk_find_session_callback` or
  `set_psk_use_session_callback` (crates-09;
  https://docs.rs/openssl/0.10.83/openssl/ssl/struct.SslContextBuilder.html;
  `openssl-0.10.83:src/ssl/mod.rs:1474`).
- OpenSSL documents that the TLS 1.2 server PSK callback "will also
  work in TLSv1.3", but "the handshake digest will default to SHA-256
  for any returned PSK". The find-session callback takes priority; its
  SSL_SESSION must set at least the master key, ciphersuite and
  protocol version. Through the crate's callback only SHA-256 PSKs
  (hash 01) work. SHA-384 PSKs (02, TLS_AES_256_GCM_SHA384) need the
  find-session callback (crates-10;
  https://raw.githubusercontent.com/openssl/openssl/master/doc/man3/SSL_CTX_use_psk_identity_hint.pod).
- openssl-sys 0.9.119 declares only `SSL_CTX_set_psk_client_callback`,
  `SSL_CTX_set_psk_server_callback`, `SSL_get_psk_identity_hint` and
  `SSL_get_psk_identity`, under `#[cfg(not(osslconf = "OPENSSL_NO_PSK"))]`.
  It does not declare `SSL_CTX_set_psk_find_session_callback`,
  `SSL_SESSION_new`, `SSL_SESSION_set1_master_key`,
  `SSL_SESSION_set_cipher` or `SSL_CIPHER_find`. A SHA-384 PSK server
  would need hand-written FFI (crates-11;
  https://raw.githubusercontent.com/rust-openssl/rust-openssl/master/openssl-sys/src/handwritten/ssl.rs).

s2n-tls 0.3.50 (2026-12-11, Apache-2.0) has an external-PSK API:
`psk::Builder` with `set_identity`, `set_secret` and `PskHmac`,
`Connection::append_psk`, and `negotiated_psk_identity`. It also has an
`unstable-ktls` feature. Its MSRV is 1.91, above the project's 1.88
(crates-50, as corrected in verification;
https://crates.io/api/v1/crates/openssl).

GnuTLS: no maintained, permissively licensed binding exists. gnutls
0.1.3 and gnutls-sys 0.1.2 are from 2016-01-24 (LGPL-2.1). rgnutls was
first published 2026-12-04; 0.4.1 came out 2026-12-14. It is
LGPL-2.1-or-later, MSRV 1.85, with 31 downloads. It has
`psk::ServerConfig`, and its item list shows no kTLS or secret-export
items (crates-12; https://crates.io/api/v1/crates?q=gnutls;
https://crates.io/api/v1/crates/rgnutls).

### 5.2 Handing the session to kTLS

rustls:

- `ServerConnection::dangerous_extract_secrets(self) -> Result<ExtractedSecrets, Error>`
  calls `ConnectionCore::dangerous_into_kernel_connection`. It returns
  `Error::General("Secret extraction is disabled")` unless
  `enable_secret_extraction` is set, `Error::HandshakeNotComplete`
  while handshaking, and an error if `sendable_tls` is not empty. On
  success it returns tx: (write_seq, tx secret) and rx: (read_seq, rx
  secret). The secret type is the same for a PSK and a certificate
  handshake (crates-13; `rustls-0.23.46:src/conn.rs:1219-1257`).
- Unprocessed bytes are lost. Those three checks are the only ones. The
  deframer buffer that `read_tls` has filled is not checked: ciphertext
  already pulled off the socket but not processed (a partial record, or
  the host's first ICReq record) is dropped with the connection. So is
  decrypted plaintext not yet drained from `reader()`. The caller must
  stop reading at a record boundary, or process and drain everything
  before extracting (crates-14; `rustls-0.23.46:src/conn.rs:1225-1249`).
- `ServerConfig::enable_secret_extraction: bool` turns extraction on.
  `ServerConfig::send_tls13_tickets` defaults to 2, and those tickets
  are sent right after the handshake. With 2, the NewSessionTicket
  records must be flushed before extraction and they advance the TX
  sequence. Set it to 0 for NVMe/TCP (crates-15;
  `rustls-0.23.46:src/server/server_conn.rs:351-399`).
- `UnbufferedServerConnection::dangerous_extract_secrets` is deprecated
  ("does not support session tickets or key updates, use
  dangerous_into_kernel_connection() instead"). The replacement is
  `dangerous_into_kernel_connection(self) -> Result<(ExtractedSecrets, KernelConnection<ServerConnectionData>), Error>`.
  With the unbuffered API the caller owns the input buffer, so it knows
  exactly which received bytes rustls has consumed (crates-16;
  `rustls-0.23.46:src/server/server_conn.rs:970-993`).
- `KernelConnection::update_tx_secret()` and `update_rx_secret()` each
  return `Result<(u64, ConnectionTrafficSecrets), Error>` with sequence
  number 0, TLS 1.3 only. They handle a TLS 1.3 KeyUpdate after the
  hand-off. `KernelConnection` does not track the AEAD confidentiality
  limit; the user must rekey or abort before reaching it (crates-17;
  `rustls-0.23.46:src/conn/kernel.rs:115-149`).
- `ConnectionTrafficSecrets` is `#[non_exhaustive]` with `Aes128Gcm`,
  `Aes256Gcm` and `Chacha20Poly1305`, each with `key: AeadKey` and
  `iv: Iv`; `Iv` is 12 bytes (crates-19;
  `rustls-0.23.46:src/suites.rs:197-244`; `NONCE_LEN` at
  `rustls-0.23.46:src/crypto/cipher.rs:176,247`).
- rustls is sans-IO. `read_tls(&mut self, rd: &mut dyn io::Read)` pulls
  bytes from any `Read` into its buffer, and `write_tls` flushes
  `sendable_tls`. The control thread can drive the handshake by hand
  with `TcpStream::readable()`/`try_read` and so read exactly up to a
  record boundary, which avoids the loss above without tokio-rustls or
  ktls (crates-25; `rustls-0.23.46:src/conn.rs:784-814`).

tokio-rustls 0.26.6 has `server::TlsStream::into_inner(self) -> (IO, ServerConnection)`
and `get_mut(&mut self) -> (&mut IO, &mut ServerConnection)`. The
handshake can run on the control thread over `tokio::net::TcpStream`,
then be split: the `ServerConnection` goes to
`dangerous_extract_secrets`, and the stream becomes a raw fd for the
queue thread after the TLS_TX/TLS_RX setsockopt (crates-24;
https://docs.rs/tokio-rustls/0.26.6/tokio_rustls/server/struct.TlsStream.html).

The ktls crate:

- ktls 6.0.2 lives at https://github.com/rustls/ktls. It depends on
  rustls 0.23.12 (default-features = false), tokio-rustls 0.26.0, tokio
  1.39 (net, macros, io-util), nix 0.29, ktls-sys 1.0.1 and libc. Its
  README lists ktls-sys as deprecated, and the rustls/ktls-sys
  repository is archived (crates-22;
  https://docs.rs/crate/ktls/6.0.2/source/Cargo.toml.orig).
- `config_ktls_server` takes a
  `tokio_rustls::server::TlsStream<CorkStream<IO>>` and returns a
  `KtlsStream<IO>`. It drains buffered plaintext into a 128 KiB buffer,
  calls `into_inner()` and `dangerous_extract_secrets()`, then sets up
  the ULP and TLS info for TX and RX. The IO must be wrapped in
  `CorkStream`, which reads TLS record headers so that it stops at a
  record boundary. It supports AES_128_GCM, AES_256_GCM and
  CHACHA20_POLY1305 for TLS 1.3. It is tied to a Tokio stream, so it
  does not fit an fd handed to an io_uring thread without changes
  (crates-23; https://raw.githubusercontent.com/rustls/ktls/main/ktls/src/lib.rs).

OpenSSL:

- OpenSSL turns kTLS on through `BIO_ctrl(BIO_CTRL_SET_KTLS)`. The
  socket BIO's `sock_ctrl` handles it by calling
  `ktls_start(b->num, crypto_info, num)` under `#ifndef OPENSSL_NO_KTLS`
  (`crypto/bio/bss_sock.c:218-223`); the connect BIO's `conn_ctrl`
  handles it too (`crypto/bio/bss_conn.c:660-661`).
  `ktls_set_crypto_state()` in `ssl/record/methods/ktls_meth.c` (line
  286) returns OSSL_RECORD_RETURN_NON_FATAL_ERR when `BIO_set_ktls`
  fails, so OpenSSL falls back to another record layer (crates-26;
  https://raw.githubusercontent.com/openssl/openssl/master/crypto/bio/bss_sock.c).
- The openssl crate's `SslStream` always uses a custom BIO made with
  `BIO_meth_new(BIO_TYPE_NONE, "rust")`. Its ctrl handles only
  BIO_CTRL_FLUSH and BIO_CTRL_DGRAM_QUERY_MTU and returns 0 for
  everything else, BIO_CTRL_SET_KTLS included. So OpenSSL's own kTLS
  never engages through `SslStream`. Neither the crate nor openssl-sys
  has an ENABLE_KTLS option; openssl-sys defines
  `SSL_OP_NO_TICKET = 0x00004000`. `SslContextBuilder::set_keylog_callback`
  gives NSS keylog lines, which for TLS 1.3 include
  CLIENT_TRAFFIC_SECRET_0 and SERVER_TRAFFIC_SECRET_0: traffic secrets,
  but not as a structured API and without sequence numbers (crates-27;
  https://raw.githubusercontent.com/rust-openssl/rust-openssl/master/openssl/src/ssl/bio.rs;
  `openssl-0.10.83:src/ssl/mod.rs:1556`).
- In OpenSSL's `ktls_meth.c`, the Linux cipher check accepts TLS 1.3
  only when OPENSSL_KTLS_TLS13 is defined; RX is rejected when
  OPENSSL_NO_KTLS_RX is defined; record padding turns kTLS off in the
  write direction; and only the maximum fragment size is supported
  (crates-28;
  https://raw.githubusercontent.com/openssl/openssl/master/ssl/record/methods/ktls_meth.c,
  lines 128-140, 181-184, 313, 325-326).

### 5.3 DH-HMAC-CHAP building blocks

- HMAC-SHA-256, -384 and -512 are needed, for the responses and for the
  key transform. Candidates are RustCrypto `hmac` + `sha2`, or ring or
  aws-lc-rs HMAC_SHA256/384/512 (crates-32;
  `linux:drivers/nvme/common/auth.c:331-350`).
- RustCrypto releases on 2026-12-19: hmac 0.13.0 (2026-03-29, MIT OR
  Apache-2.0, MSRV 1.85), hkdf 0.13.0 (2026-03-30, MSRV 1.85), sha2
  0.11.3 (2026-11-30, MSRV 1.88, equal to the project MSRV; 0.11.2 is
  yanked). hmac 0.12.1 and sha2 0.10.9 (digest 0.10) are pure Rust.
  sha2 has an optional `asm` feature (sha2-asm) and detects CPU
  features at run time on x86 and aarch64 (crates-47;
  https://crates.io/api/v1/crates/sha2;
  https://crates.io/api/v1/crates/hmac;
  https://crates.io/api/v1/crates/hkdf).
- `Hmac<Sha256>::new_from_slice(key)` accepts a key of any size.
  `Mac::finalize()` returns `CtOutput`, which compares in constant time,
  and `Mac::verify_slice(&[u8])` returns `Ok(())` or `Err(MacError)`.
  Use `verify_slice`, not `==`, to check the host's response (crates-48;
  `hmac-0.12.1:src/lib.rs:22-66`).
- ring and aws-lc-rs both provide HMAC_SHA256/384/512 and HKDF
  (crates-41; `aws-lc-rs-1.19.0:src/agreement.rs:84-91`; HMAC at
  `aws-lc-rs-1.19.0:src/hmac.rs:151-158`).
- rustls 0.23.46 defaults to the aws_lc_rs feature, which pulls in
  aws-lc-sys. aws-lc-sys builds the AWS-LC C sources with cc and needs
  a C/C++ compiler, but not CMake for non-FIPS builds. The `ring`
  feature is the alternative; ring also compiles C/asm with cc
  (crates-49; `rustls-0.23.46:Cargo.toml:12-98`; the CMake note is in
  aws-lc-rs `lib.rs:24-29`).
- CRC: `crc32fast::hash()` computes the standard CRC-32 that DHHC-1
  uses: `Hasher::new()` starts from 0 and `update` does
  `crc = !prev ... !crc`. The existing crc32c dependency computes
  CRC-32C, a different polynomial (crates-30;
  `linux:include/linux/crc32.h:8-37`; in crc32fast 1.5.4,
  `DEFAULT_INIT_STATE = 0` is at `lib.rs:69`, the inversions at
  `baseline.rs:56,72`, `#![deny(unsafe_code)]` at `lib.rs:42`).
- base64: `general_purpose::STANDARD` decodes as strictly as the
  kernel: `DecodePaddingMode::RequireCanonical` and
  `decode_allow_trailing_bits = false` (crates-31;
  `linux:lib/base64.c:136-186`;
  `base64-0.22.1:src/engine/general_purpose/mod.rs:257-264,332,347`).

### 5.4 FFDHE arithmetic

The interop rules from section 1.6 apply: hash the shared secret at
full width (crates-34), the kernel uses a 256-bit exponent for
ffdhe2048 (crates-35), and check the host's value (crates-36).

- crypto-bigint 0.7.12 (RustCrypto). Its README says "All functions
  contained in the crate are designed to execute in constant time
  unless explicitly specified otherwise (via a `*_vartime` name
  suffix)". This assumes `debug-assertions = false` and
  `overflow-checks = false`. It reports an NCC Group audit with no
  significant findings, and notes that the code has changed since. MSRV
  1.87 fits the project's 1.88 (crates-37;
  https://raw.githubusercontent.com/RustCrypto/crypto-bigint/master/README.md;
  https://crates.io/api/v1/crates/crypto-bigint).
- Its API: `modular::BoxedMontyForm` (feature `alloc`) has
  `new(integer: BoxedUint, params: &BoxedMontyParams)`,
  `pow(&self, exponent: &BoxedUint)`,
  `pow_bounded_exp(&self, exponent: &BoxedUint, exponent_bits: u32)`
  ("exponent_bits may be leaked in the time pattern") and
  `retrieve(&self) -> BoxedUint`. `new_params_vartime(modulus: Odd<BoxedUint>)`
  is variable-time only in the modulus, which is fine for the public
  FFDHE prime (crates-38;
  https://docs.rs/crypto-bigint/0.7.12/crypto_bigint/modular/struct.BoxedMontyForm.html).
- num-bigint documents `BigUint::modpow` only as "Returns
  (self ^ exponent) % modulus" and makes no constant-time claim, so it
  does not suit the private exponent (crates-39;
  https://docs.rs/num-bigint/0.4.8/num_bigint/struct.BigUint.html).
- The group constants. rustls 0.23 re-exports
  `rustls::ffdhe_groups::{FfdheGroup { p, g }, FFDHE2048 .. FFDHE8192}`
  (big-endian, data only). In 0.24.0-dev the module moved to
  `crypto::kx::ffdhe`, so depending on rustls for the constants is
  fragile. The kernel has the same primes (`linux:crypto/dh.c:613`
  onward, under CONFIG_CRYPTO_DH_RFC7919_GROUPS) (crates-40;
  `rustls-0.23.46:src/msgs/ffdhe_groups.rs:1-70`).
- ring and aws-lc-rs have no finite-field DH. ring's agreement exports
  only X25519, ECDH_P256 and ECDH_P384 (ring `agreement.rs:65-68`);
  aws-lc-rs 1.19.0 only ECDH_P256, ECDH_P384, ECDH_P521 and X25519
  (crates-41; `aws-lc-rs-1.19.0:src/agreement.rs:84-91`).
- AWS-LC's C `dh.h` calls the DH module "deprecated and retained for
  legacy reasons only". `DH_new_by_nid` supports ffdhe2048, 3072, 4096
  and 8192, but not ffdhe6144 (that would need a custom p through
  `DH_set0_pqg`). `DH_compute_key_padded` is the preferred fixed-width
  call; `DH_compute_key` returns a variable-length secret and leaks
  timing (crates-42; `aws-lc-sys-0.47.0:aws-lc/include/openssl/dh.h:16-38`;
  also `dh.h:171-191,287-310`).
- openssl's `Dh` has `from_pqg`, `from_params`, `get_1024_160`,
  `get_2048_224`, `get_2048_256`, `generate_key`, `set_private_key`,
  `generate_params`, `set_public_key`, `set_key` and others, but no
  RFC 7919 constructor. `DhRef::compute_key` corresponds to
  `DH_compute_key`. The crate allocates a `DH_size` Vec and ignores the
  returned length. On OpenSSL 3, `DH_compute_key` strips leading zeros
  with memmove and zero-fills the tail. So when the secret has a
  leading zero byte, the Vec is full width but shifted left with
  trailing zeros, and the caller cannot repair it because the real
  length is lost. A fixed-width secret needs `DH_compute_key_padded` or
  `EVP_PKEY_derive` with padding through FFI (crates-43;
  https://docs.rs/openssl/0.10.83/openssl/dh/struct.Dh.html;
  `openssl-0.10.83:src/dh.rs:246-257`).

### 5.5 NVMe PSK derivations

Both derivations need only HMAC, an HKDF-Expand-Label built by hand,
and Base64 with the standard alphabet (crates-44, crates-45; section
3).

## 6. Decisions this research informs

Each decision lists the options and the evidence for each. Nothing here
is decided.

### 6.1 Where DH-HMAC-CHAP secrets come from (#3, #4)

- Option A: per-host entries in iotgt's configuration, with the same
  four settings as nvmet (`dhchap_key`, `dhchap_ctrl_key`,
  `dhchap_hash`, `dhchap_dhgroup`). Evidence: nvmet's attributes,
  defaults and checks (auth-39); the DHHC-1 format and CRC (auth-29,
  auth-30); in nvmet, a subsystem with `allow_any_host`, the discovery
  subsystem and a host without `dhchap_key` need no authentication,
  and an unknown host fails Connect (auth-27).
- Option B: secrets kept outside the main configuration, for example
  one file per host, referenced from it. Evidence: none of the findings
  covers this; the format and checks are the same as in A.
- Option C: secrets set or changed at run time through a control
  operation. Evidence: nvmet reloads keys on every qid-0 Negotiate and
  treats keys as soft state; a changed key takes effect only when the
  host re-authenticates (auth-35, host-25).

### 6.2 Where TLS PSKs come from (#6, #7)

- Option A: the kernel `.nvme` keyring, as nvmet and tlshd use it.
  Evidence: nvmet's port keyring is `.nvme` and cannot be changed
  (tls-27); keys are type `psk`, found by identity prefix (tls-28);
  blktests inserts one retained key that serves both ends of a loopback
  (host-06); secure concatenation inserts generated keys into the same
  keyring on both sides (tls-31, host-29).
- Option B: iotgt's own configuration, in the interchange format that
  `nvme gen-tls-key` prints (`NVMeTLSkey-1:<hh>:<base64>:`). Evidence:
  host-35, host-06. Whether the keyring holds the configured PSK or a
  derived one is open (section 7, question 18).

### 6.3 kTLS or a userspace record layer on the queue thread (#5)

- Option A: run the handshake in userspace, install kTLS, and let the
  queue thread use io_uring send and receive on the socket. Evidence
  for: receives through io_uring and provided buffers get plaintext
  (tls-14); zero-copy decrypt into io_uring buffers with
  TLS_RX_EXPECT_NO_PAD (tls-18); plain sends work and buffers are
  reusable after the CQE (tls-21); rustls can export the secrets and
  rekey (crates-13 to crates-17). Limits: a plain RECV gets -EIO on any
  non-DATA record (tls-15); RECVMSG with a control buffer is needed to
  drain it, and RECVMSG has no bundle (tls-13, tls-16); no `msg_inq`
  (tls-17); no zero-copy receive (tls-19); no SEND_ZC (tls-20); no
  bundled send and no MSG_SPLICE_PAGES from userspace (tls-21); a
  KeyUpdate blocks reads until TLS_RX is set again (tls-12).
- Option B: keep the TLS record layer in userspace on the queue thread.
  Evidence: no finding measures a userspace record layer. Library
  support is in 6.4.

### 6.4 Which TLS library (#5, #6)

- Option A: rustls. For: secret extraction and `KernelConnection` for
  kTLS (crates-13 to crates-17); sans-IO, so the handshake can stop at a
  record boundary (crates-25); psk_dhe_ke only, which matches tlshd
  (crates-05, crates-06); MSRV 1.71 (crates-49). Against: no server
  external PSK in any release (crates-01, crates-04); the draft PR
  accepts only RFC 9258 imported PSKs, which tlshd does not send
  (crates-03, crates-07).
- Option B: the openssl crate. For: a TLS 1.3 external-PSK server works
  today through the TLS 1.2-style callback (crates-09, crates-50); the
  keylog callback exposes traffic secrets (crates-27). Against: SHA-256
  PSKs only through the crate; SHA-384 needs hand-written FFI
  (crates-10, crates-11); OpenSSL's kTLS is not reachable through
  `SslStream` (crates-27); OpenSSL's TLS 1.3 kTLS depends on build
  flags (crates-28); it links the system libssl (crates-50).
- Option C: s2n-tls. For: an external-PSK API and an `unstable-ktls`
  feature (crates-50). Against: MSRV 1.91, above the project's 1.88
  (crates-50).
- Option D: a GnuTLS binding. For: tlshd, the peer's handshake agent,
  uses GnuTLS (crates-06, crates-07); rgnutls has `psk::ServerConfig`.
  Against: LGPL, new, 31 downloads, no kTLS or secret export; the older
  bindings are unmaintained (crates-12).

### 6.5 How the handshake runs before the hand-off (#5)

- Option A: tokio-rustls over a Tokio `TcpStream` on the control
  thread, then `into_inner()` and secret extraction (crates-24).
  Risk: bytes rustls has read but not processed are lost (crates-14).
- Option B: drive rustls by hand on the control thread with `read_tls`
  up to a record boundary (crates-25), or use the unbuffered API, where
  the caller owns the input buffer (crates-16).
- Option C: the ktls crate, whose `CorkStream` stops at a record
  boundary. It is tied to Tokio streams and has had no release since
  2025-04-07 (crates-22, crates-23).
- For all: with tickets off (`send_tls13_tickets = 0`) no records are
  sent before the hand-off (crates-15), and then both rec_seq values
  are 0 (crates-21).

### 6.6 HMAC, SHA-2 and HKDF crates (#3, #4, #6)

- Option A: RustCrypto `hmac`, `sha2`, `hkdf`. Evidence: pure Rust,
  sha2 0.11.3 MSRV 1.88 equals the project MSRV, constant-time
  `verify_slice` (crates-47, crates-48).
- Option B: ring or aws-lc-rs HMAC and HKDF. Evidence: both provide
  them (crates-41); both build C code; aws-lc-rs is already pulled in if
  rustls keeps its default backend (crates-49).
- For both: no crate has HKDF-Expand-Label; the info bytes are built by
  hand (crates-44).

### 6.7 FFDHE arithmetic (#4)

- Option A: crypto-bigint `BoxedMontyForm` with RFC 7919 constants.
  Evidence: constant time, audited, MSRV 1.87 (crates-37, crates-38).
  The constants exist in rustls but moved in 0.24 (crates-40).
- Option B: AWS-LC's DH through aws-lc-sys FFI. Evidence: deprecated
  module, no ffdhe6144 by NID, `DH_compute_key_padded` available
  (crates-42); whether the bindings expose these functions is open
  (section 7, question 10).
- Option C: the openssl crate's `Dh`. Evidence: no RFC 7919
  constructor, and `compute_key` loses leading zeros, so a fixed-width
  secret needs FFI (crates-43).
- Not suitable: num-bigint, which makes no constant-time claim
  (crates-39).
- For all: hash the secret at full width (crates-34), use an exponent
  size like the kernel's (crates-35), check the host's value
  (crates-36).

### 6.8 DH group selection (#3, #4)

- Option A: copy nvmet. The configured group is used whenever the host
  lists any other group, even if the host did not offer it; a list of
  only the configured group can fail (auth-08).
- Option B: use the configured group if the host offered it, otherwise
  fail with DHGROUP_UNUSABLE. Evidence: the Linux host always offers
  all six groups, so both options agree with it (auth-05, auth-08).

### 6.9 Which queues must authenticate (#3)

- Option A: the admin queue only, as nvmet: ATR only on qid 0, IO
  queues blocked only through CC.EN (auth-26, auth-28, auth-37,
  host-17).
- Option B: every queue. Evidence: the Linux host authenticates any
  queue whose Connect result has ATR (host-16), and nvmet parses
  AUTH_SEND/RECEIVE on IO queues (auth-37). The host's
  re-authentication then also covers IO queues (host-25).

### 6.10 Who ends a stalled exchange (#3, #4)

- Option A: copy nvmet's per-SQ timer, which only rewinds the step to
  NEGOTIATE after KATO or 120 s (auth-25).
- Option B: fail the controller when the timer fires. Evidence: none
  of the findings covers this beyond nvmet's behavior (auth-25).
- Option C: rely on keep-alive. Evidence: Keep Alive is itself refused
  with AUTH_REQUIRED before the admin queue authenticates (auth-28).

### 6.11 DH key pair lifetime (#4)

- Option A: one key pair per controller, reused across queues and
  re-authentications while the group is unchanged, as nvmet does
  (auth-33).
- Option B: a fresh key pair for every exchange. Evidence: none of the
  findings measures the cost; question 8 in section 7 asks what the
  spec requires.

### 6.12 Failure handling (#3, #4)

- Option A: copy nvmet exactly: report in the messages with NVMe status
  0 and tear the controller down on a final failure (auth-23),
  including its quirks: a correct Failure2 always kills the controller
  (auth-24); a failed Success1 build returns Failure1 without a fatal
  error and leaves the step at SUCCESS1 (auth-17, auth-36); a failed
  re-auth reload is reported only on the next AUTH_RECEIVE (auth-35).
- Option B: the same reporting, without the quirks. Evidence: what the
  Linux host does with each outcome (host-19, host-20, auth-40).

### 6.13 Plaintext detection on a "not required" port (#6)

- Option A: copy nvmet: a blocking 8-byte MSG_PEEK; any non-zero
  result, including a short peek or an error, falls back to plaintext
  (tls-03, tls-04, tls-05).
- Option B: wait for a full 8-byte header with a deadline, and fail
  closed on errors. Evidence: in nvmet a short first segment falls back
  to plaintext, and the peek waits in the accept work until a byte
  arrives (tls-05). Secure concatenation needs plaintext on the port
  (host-32).

### 6.14 Binding the PSK identity to the Connect NQNs (#6)

- Option A: like nvmet, no check (tls-35).
- Option B: check that the hostnqn and subsysnqn in the PSK identity
  match the Connect's. Evidence: the identity carries both NQNs
  (tls-29); nvmet only looks up the key serial tlshd returns (tls-30).

### 6.15 Non-data TLS records on the queue thread (#5, #6)

- Option A: treat any non-DATA record as fatal and keep plain RECV.
  Evidence: plain RECV gets -EIO on such records (tls-15); nvmet itself
  fails on a KeyUpdate (tls-12) and on a fatal alert (tls-11).
- Option B: receive with RECVMSG and a control buffer to read the
  record type (tls-13, tls-16); ignore warning alerts as nvmet does
  (tls-10); rekey on KeyUpdate with `update_rx_secret` and
  `setsockopt(TLS_RX)` (tls-12, crates-17, crates-18). Cost: no bundle
  on RECVMSG (tls-16) and no `msg_inq` (tls-17).

### 6.16 Send flags and record sizes on TLS queues (#5, #6)

- Option A: one record per send (no MSG_MORE). Evidence: a send without
  MSG_MORE closes the record (tls-21).
- Option B: pack PDUs into records with MSG_MORE, as nvmet does
  (tls-22), up to 16384 bytes per record (tls-21).
- For both: SEND_ZC and bundled sends fail on software kTLS (tls-20,
  tls-21).

### 6.17 close_notify at teardown (#6)

- Option A: like nvmet, close without an alert (tls-23).
- Option B: send a WARNING/CLOSE_NOTIFY alert through sendmsg with a
  TLS_SET_RECORD_TYPE cmsg before closing (tls-23).

### 6.18 DH-HMAC-CHAP on a TLS queue (#3, #6)

- Option A: like nvmet, do not ask for DH-HMAC-CHAP on a queue that has
  a TLS key (auth-26, auth-27, tls-35).
- Option B: require both when both are configured. Evidence: the host
  authenticates whenever ATR is set (host-16).

### 6.19 Secure concatenation scope (#3, #7)

- Option A: until #7, answer any non-zero SC_C with CONCAT_MISMATCH
  (auth-06).
- Option B: implement it: plaintext admin connect with an FFDHE group,
  PSK derivation and insertion, then a TLS reconnect (section 3;
  host-27 to host-33, tls-31, crates-44, crates-45). It needs a port
  that also accepts plaintext (host-32).

## 7. Open questions

Questions are grouped by the issue they affect most; other affected
issues follow in brackets.

### Issue #3

1. Should iotgt copy nvmet's DH group selection or follow a spec-like
   rule [#4]? nvmet never applies the local `dhgid`, keeps the
   configured group even when the host did not offer it, and rejects a
   list that holds only the configured group if `crypto_has_kpp()`
   refuses it (auth-08). Copying the kernel matches the Linux host,
   which offers all six groups. Copying its fallback could pick a group
   the host never offered, or reject valid minimal hosts; #3 is affected
   if a host offers only NULL.
2. Should IO queues authenticate? nvmet sets no ATR on IO-queue
   Connects and never gates qid > 0
   (`linux:drivers/nvme/target/fabrics-cmd.c:256-258`,
   `linux:drivers/nvme/target/auth.c:283-285`), but the host would
   authenticate an IO queue if ATR were set
   (`linux:drivers/nvme/host/fabrics.c:549-571`). Why the kernel stopped
   authenticating IO queues was not traced in git history. Issue #3
   says "on TCP and RDMA" without naming queues. Per-queue
   authentication adds an exchange to every IO-queue Connect on the
   queue threads, against the zero-allocation IO-path invariants.
3. Timeout semantics [#4]. nvmet's timer only rewinds the step, is not
   armed by AUTH_RECEIVE, and is cancelled after Success1, so nothing
   times out a host that never sends Success2 (auth-25). Copy this, fail
   the controller, or let keep-alive handle it (Keep Alive is gated
   before authentication)? This decides whether the liveness module or
   a separate auth timer tears down half-authenticated controllers.
4. Is the DH-HMAC-CHAP path really free of transport-specific code
   [#4]? `drivers/nvme/target/tcp.c` and `rdma.c` were not searched for
   it; auth-38 rests on the core parse and data-length paths. If a
   transport treats AUTH_SEND data specially (in-capsule size limits,
   or R2T for a large Reply: 16 + 2*64 + 1024 bytes with ffdhe8192),
   iotgt's TCP inline-data or RDMA paths may need the same.
   **Settled in issue #3** by the VM run (`testing/run_dhchap.sh`, guest
   kernel 7.3.7, nvme-cli 2.16). Yes for the message handling, no for
   the data paths. Over RDMA the Linux host sends AUTH_SEND data by
   keyed SGL, so the target must pull it with an RDMA READ before it
   dispatches the command. Over TCP the messages the NULL group needs
   (at most 8 + 16 + 2 * 64 bytes) fit in the capsule. iotgt also takes
   the R2T path, pinned by `tests/auth.rs` rather than by a stock host.
   The run found one more transport detail: AUTH_RECEIVE's SGL on RDMA
   is a keyed descriptor with a 24-bit length, followed by the key, so
   reading 32 bits made AL differ from the buffer length and failed
   every AUTH_RECEIVE. Fixed in `auth_exec`, with a wire test.
5. Do the ATR (bit 17) and ASCR (bit 18) positions in Connect response
   DW0 (`linux:include/linux/nvme.h:1725-1728`) match the NVMe
   specification text [#7]? They were not checked against the spec. If
   iotgt sets them wrong, hosts will not authenticate.
   **Settled in issue #3** by the VM run: ATR is bit 17. The Linux host
   authenticated against iotgt over TCP and RDMA for all four (key, hash)
   pairs, and it runs the exchange only when the admin Connect result has
   that bit. ASCR (bit 18) is not exercised by this run: it belongs to secure
   concatenation, issue #7.
6. Which flag does the installed nvme-cli take for the hash in
   `gen-dhchap-key` and `gen-tls-key` [#6]? The v2.16 man text says
   `-h` for `--hmac`; the source and blktests use `-m`. `--help` could
   not be run.
7. Does nvme-cli 2.16 in the guest pick up `/etc/nvme/hostnqn`,
   `hostid` or stored keys from the dev box over 9p when `--hostnqn` and
   `--hostid` are not given [#6]? That would silently change which host
   entry or PSK identity a guest test uses. blktests always passes both.

### Issue #4

8. Must the DH key pair be fresh for each exchange? nvmet makes one per
   controller and reuses it while the group is unchanged
   (`linux:drivers/nvme/target/auth.c:80-85`). The spec calls the
   exchange ephemeral; the spec text was not read (the kernel cites NVMe
   Base 2.2 §8.3.4.5.4, §8.3.5.5.4 and §8.3.5.5.9 in comments). This
   affects where the key pair lives and its cost (ffdhe8192 is
   expensive).
   **Settled in issue #4**: fresh for each exchange (design 5.3). The
   cost was measured with crypto-bigint 0.7.12 in a release build on an
   x86-64 laptop CPU, per key generation plus shared secret, which is one
   exchange's DH work: ffdhe2048 1.0 ms, ffdhe3072 2.4 ms, ffdhe4096
   6.3 ms, ffdhe6144 10.7 ms, ffdhe8192 20.4 ms. That is about 10 ms for
   each ffdhe8192 operation. iotgt runs both on helper threads
   (`offload`), and the admin thread awaits the result.
9. Is the blktests nvme/044 "invalid ctrl key"
   `DHHC-1:00:Jc/My1o0qtLCWRp+sHhAVafdfaS7YQOMYhk9zSmlatobqB8C:`
   rejected locally by its CRC (-EKEYREJECTED, no wire traffic), or does
   it fail on the wire as "controller authentication failed"? The CRC
   was not computed. This decides whether that step exercises the
   target at all.
   **Settled in issue #4** by the VM run (`testing/run_dhchap.sh`, guest
   kernel 7.3.7, nvme-cli 2.16): it is rejected locally. The CRC does
   not match, the host logs `key crc mismatch (key 021fa81b, crc
   e08833d2)`, and `nvme connect` fails while the host builds the
   controller (`nvme_init_ctrl` → `nvme_auth_init_ctrl`), before it
   connects: no `qid 0:` line, the same against nvmet and iotgt, over
   TCP and RDMA. That step does not exercise the target.
10. Do the default aws-lc-sys bindings (universal, or per-target with
    the all-bindings feature) expose `DH_new_by_nid`, `DH_set0_pqg`,
    `DH_generate_key` and `DH_compute_key_padded`? This decides whether
    FFDHE through AWS-LC works without bindgen and libclang.
11. Does `DH_compute_key` strip leading zeros under OpenSSL 3.x?
    Answered during verification: it does, and the openssl crate cannot
    repair the result (crates-43). Kept here because it rules out
    `DhRef::compute_key` for the kernel's fixed-width secret
    (crates-34).

### Issue #5

12. With a userspace TLS library on the control thread, how are records
    handled that the library read past the client Finished (such as an
    early ICReq), post-handshake messages such as NewSessionTicket, and
    the exact sequence numbers given to TLS_TX/TLS_RX? kTLS only
    decrypts bytes still in the socket, starting at the given rec_seq.
    For rustls, crates-14, crates-15, crates-16, crates-21 and crates-25
    answer most of this; the spike must still test it with the chosen
    library.
    **Answered by the issue #5 spike**: s2n-tls holds no bytes after
    the handshake ([auth-tls-spike.md](auth-tls-spike.md) 3.2).
13. How should an io_uring provided-buffer receive (with
    IOU_PBUF_RING_INC) on a kTLS socket handle a non-application record
    such as a KeyUpdate or an alert? tls-15 and tls-16 answer part of
    it: a plain RECV gets -EIO, and RECVMSG with a control buffer
    reports the type. What remains is whether the queue thread can then
    call `KernelConnection::update_rx_secret`, or must treat every
    control record as fatal.
    **Answered by the issue #5 spike**: -EIO on every receive path,
    treated as fatal ([auth-tls-spike.md](auth-tls-spike.md) 3.4).
14. With TLS device offload (TLS_HW TX), `tls_device_sendmsg` does not
    reject MSG_ZEROCOPY. Is the SEND_ZC notification then meaningful,
    or is the data copied and the notification sent at once? This only
    matters on NICs with kTLS TX offload; on software kTLS SEND_ZC fails
    (tls-20).
15. How should a guest test wait until a background tlshd has joined
    the `tlshd` multicast group before the first `--tls` or `--concat`
    connect [#6]? Connecting too early fails with -3 (host-10), and
    tlshd(8) documents no readiness signal, so a retry loop or a short
    wait is needed.
    **Answered by the issue #5 spike**: wait for tlshd's `Kernel
    capabilities:` log line ([auth-tls-spike.md](auth-tls-spike.md) 3.6).
16. Does the virtme-ng guest started by `runner.sh` run without systemd
    as PID 1? `runner.sh` uses `--exec` but still adds `systemd.mask=...`
    to the kernel command line. If systemd is absent, the test must
    start `/usr/sbin/tlshd` directly (host-39).
    **Answered by the issue #5 spike**: no systemd in the guest
    ([auth-tls-spike.md](auth-tls-spike.md) 3.6).

### Issue #6

17. Which TLS 1.3 cipher suites does tlshd (ktls-utils 1.4.0) offer and
    accept in each PSK list, and which does the NVMe/TCP transport spec
    make mandatory [#5]? The expectation is TLS_AES_128_GCM_SHA256 as
    mandatory and TLS_AES_256_GCM_SHA384 for hash 02. One summary said
    CHACHA20-POLY1305 is removed from the SHA-256 list, although
    TLS_CHACHA20_POLY1305_SHA256 is a SHA-256 suite. The kernel never
    names a suite (tls-32); iotgt must offer what tlshd and the host
    offer and tie hash 01/02 to the SHA-256/SHA-384 suites.
    **Answered by the issue #5 spike** for what tlshd offers
    ([auth-tls-spike.md](auth-tls-spike.md) 3.6). The spec text was
    not read.
18. For a retained PSK (`NVMe1R0x ...`), does the `.nvme` keyring hold
    the derived TLS PSK (HKDF with the digest, as for generated keys,
    tls-31) or the configured PSK from `NVMeTLSkey-1:0x:<base64>:`? Who
    derives it (`nvme check-tls-key --insert`)? iotgt must feed its TLS
    library exactly the bytes the host uses.
19. Should iotgt check that the NQNs in the PSK identity match the
    Connect's, though nvmet does not seem to (tls-35)? Without it, a
    host holding any valid PSK could connect as another hostnqn. The
    spec text was not checked.
20. Should iotgt copy nvmet's peek (blocking MSG_PEEK; any non-zero
    result falls back to plaintext, tls-04, tls-05), or wait for a full
    8-byte header with a deadline and fail closed? Copying lets a short
    first segment downgrade a "not required" port to plaintext and lets
    an idle client tie up the accept path.
21. Is nvmet's alert parsing correct? `tls_alert_recv` reads the alert
    through `msg->msg_iter.kvec`, but on the data path `cmd->recv_msg`
    holds a bvec iterator, and even a kvec iterator has already been
    advanced (tls-10). If this is an nvmet bug, iotgt should parse the
    2-byte alert from its own buffer instead.
22. After a warning alert or an unknown record, nvmet returns -EAGAIN,
    which ends the receive loop (tls-10, tls-11). Does io_work run again
    when more decrypted records are already queued, or can the queue
    stall until new TCP data arrives? This decides whether iotgt should
    keep receiving after a non-data record.
23. Which errno does tlshd put in HANDSHAKE_A_DONE_STATUS when the PSK
    is unknown or the key material differs (EACCES, EIO, other)? The
    host logs only "queue 0: TLS handshake complete, error %d"
    (host-11). A test that checks the errno needs the value.
    **Answered by the issue #5 spike**: the host sees -110 for both
    ([auth-tls-spike.md](auth-tls-spike.md) 4.2).
24. What exactly does a plaintext host see on a `treq = required`
    nvmet port: -104 (ECONNRESET, perhaps after an alert) or -11 (the
    10 s ICResp timeout) [#2]? iotgt's fail-closed behavior should match;
    answering needs a VM run (host-12).
    **Answered by the issue #5 spike**: -104, at once
    ([auth-tls-spike.md](auth-tls-spike.md) 4.2).
25. Will rustls PR #3469 accept raw external PSK identities with a
    server callback that selects the key by identity, or only RFC 9258
    imported identities [#5]? What will the public names be, and which
    release will carry it? tlshd sends the raw NVMe identity (crates-07,
    crates-08); an RFC 9258-only API would not interoperate. This
    decides whether #6 can use rustls or must use OpenSSL FFI.
26. Which group does a GnuTLS DHE-PSK/ECDHE-PSK client put in its first
    key_share, and does it accept a HelloRetryRequest to X25519 or
    secp256r1? rustls's default providers have no FFDHE key exchange. A
    mismatch would cost every handshake with the kernel host an extra
    round trip, or fail it.
    **Answered by the issue #5 spike**: X25519MLKEM768 and secp256r1;
    tlshd accepts a HelloRetryRequest
    ([auth-tls-spike.md](auth-tls-spike.md) 3.6).

### Issue #7

27. On the TLS-protected admin reconnect of secure concatenation, does
    nvmet's `nvmet_has_auth()` return false and leave ATR clear? If ATR
    were set, the host would run DH-HMAC-CHAP again with
    sc_c = REPLACETLSPSK on the TLS queue. auth-26 and tls-35 read
    `nvmet_has_auth` (`linux:drivers/nvme/target/nvmet.h:1015-1018`)
    and show it is false for a queue with a TLS key; a VM run should
    still confirm it.

## 8. Unverified claims

None. Every finding was checked against its source and either
confirmed or corrected; the corrected versions are used above.

Parts of findings that the check could not support were left out or
are marked in the text:

- "tlshd installs TLS_RX first" (from tls-33) was dropped. It describes
  tlshd and GnuTLS behavior, and no source for it was available. It
  needs the ktls-utils or GnuTLS source.
- How tlshd picks the key for the identity the client offered (tls-30)
  is tlshd behavior. The kernel sources cited do not show it.
- That a host list of only [0x00] against a NULL-configured nvmet gets
  DHGROUP_UNUSABLE (auth-08) is "most likely": it rests on `"null"` not
  being a registered kpp, which was not confirmed.

These findings were confirmed but rated medium confidence by the
research: auth-38, tls-05, tls-12, tls-17, tls-35, host-11, host-12,
host-35, host-39, crates-03, crates-06, crates-07, crates-12, crates-23,
crates-28, crates-39, crates-43, crates-50.
