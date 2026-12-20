# Issue #3: hash-only DH-HMAC-CHAP, implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A host whose entry has a DH-HMAC-CHAP key must authenticate on the admin queue before using the controller. This works on NVMe/TCP and NVMe/RDMA, with the null DH group and any of the three hashes. A stock Linux host sees the same results as with kernel nvmet.

**Architecture:**

- The messages go in a new sans-IO codec module, `auth`. The secrets and HMAC responses go in a pure module, `dhchap`.
- The exchange runs on the admin thread in `auth_exec`, which `fabrics_exec` calls. Its state is a `Session` held in `AdminState`.
- Admin dispatch and Property Set refuse commands until the session authenticates. The controller registry refuses an IO-queue Connect until then.
- A failed or stalled exchange ends the controller through a new verdict of the liveness tick, which both transports already act on.

**Tech Stack:**

- Rust 2024 at MSRV 1.88, with zerocopy for the wire structures.
- New crates: `hmac` 0.13, `sha2` 0.11, `base64` 0.23, `crc32fast` 1.5 and `zeroize` 1.
- `libc::getrandom` for the random values.

**Spec:** [auth-tls.md](auth-tls.md): sections 5, 6.1, 6.6, 6.8, 6.9, and the issue #3 row of 6.10. The protocol facts come from [auth-tls-research.md](auth-tls-research.md) §1. The spec comment on [issue #1](https://github.com/io-target/iotgt-nvme/issues/1) restates both.

**Branch:** work from `docs/auth-tls-design` (it holds the design and this plan), or from `main` once that branch is merged.

## Global Constraints

- MSRV stays **1.88**. Every new crate must pass `cargo +1.88.0 check --all-targets`. The MSRV rises to 1.91 only with s2n-tls, in issue #5 or issue #6.
- The codec stays sans-IO. `auth` joins `CODEC` in `tests/layering.rs` and may name only `std`, `core`, `zerocopy` and `crc32c`.
- **No secret, key or transformed key** may appear in any log line, error message, panic message or `Debug` output. R1 and C1 are not secret, but are not logged either.
- Every protocol error becomes an NVMe status or an in-band Failure1, never a panic. Nothing may index or slice by a host-supplied length before checking it.
- The IO-queue command path (`io::execute`, the queue threads' receive and send loops) does not change.
- New public items need doc comments. Use `try_from` for narrowing casts, because `clippy::cast_possible_truncation` warns.
- Wire values, verbatim from research §1:

  | Item | Value |
  |---|---|
  | fctype | AUTH_SEND `0x05`, AUTH_RECEIVE `0x06` |
  | SECP, SPSP0, SPSP1 | `0xE9`, `0x01`, `0x01` |
  | ATR | `1 << 17` in the admin Connect result |
  | AUTH_REQUIRED | `0x191` |
  | Hash ids | 1 = SHA-256, 2 = SHA-384, 3 = SHA-512; digest lengths 32, 48, 64 |
  | NULL DH group | id `0x00` |
  | Failure reasons (rescode_exp) | FAILED 1, NOT_USABLE 2, CONCAT_MISMATCH 3, HASH_UNUSABLE 4, DHGROUP_UNUSABLE 5, INCORRECT_PAYLOAD 6, INCORRECT_MESSAGE 7; rescode always 1 |
  | Messages (auth_type, auth_id) | Negotiate (0,0x00), Challenge (1,0x01), Reply (1,0x02), Success1 (1,0x03), Success2 (1,0x04), Failure2 (0,0xF0), Failure1 (0,0xF1) |

- Issue #3 scope: `ctrl_key`, the FFDHE groups, `SET_HOST_DHCHAP` and reloading settings on re-authentication belong to issue #4. Until then they are refused at load, or answered in-band with FAILED.
- Commit messages follow the repository's `area: summary` style, with **no Co-Authored-By or "Generated with" trailer**.

## Review Focus

1. **Re-authentication on a live controller.** A Linux host sends a new Negotiate after a sysfs `dhchap_secret` write, even with the same key. The exchange restarts, admin commands keep working during it, and success leaves the controller up. Pinned in Task 5 by `renegotiation_keeps_the_controller_usable`.
2. **Hostile lengths.** Cases: a Reply with `hl` = 255 and TL = 16, a Reply with `dhvlen` = 0xFFFF, a Negotiate with `halen` = 60, a 40-byte Negotiate. Each gets an in-band INCORRECT_PAYLOAD; nothing panics or slices past the buffer. Pinned in Task 5 by `hostile_lengths_fail_in_band`.
3. **A secret with surrounding whitespace or a trailing newline**, from hand-edited JSON or text copied out of configfs. It yields the same key as the trimmed string, since nvmet trims a stored secret (research auth-29). Pinned in Task 1 by `secret_whitespace_is_trimmed`.
4. **A keyed host connecting to the discovery subsystem** (`nvme discover --dhchap-secret`). It gets no ATR and is served the discovery log. Pinned in Task 4 by `discovery_connect_never_asks_to_authenticate`.
5. **A hand-written host entry with only `key`**, and no `hash` or `dhgroup`. It loads with nvmet's defaults, `hmac(sha256)` and `null`. Pinned in Task 3 by `dhchap_key_alone_takes_nvmet_defaults`.

---

## File structure

| File | Responsibility | Task |
|---|---|---|
| `src/dhchap.rs` (new) | `HashId`, `Secret` (DHHC-1, zeroized), `HostAuth` (a host's settings), key transform, R1, `fill_random` | 1, 2, 5 |
| `src/auth.rs` (new, codec) | wire constants and zerocopy message layouts | 2 |
| `src/fabrics.rs` | `fctype::AUTH_SEND/AUTH_RECEIVE`, `AuthCommand`, `CONNECT_ATR` | 2, 4 |
| `src/status.rs` | `AUTH_REQUIRED` | 4 |
| `src/auth_exec.rs` (new) | `Session` state machine, the `send` and `receive` handlers, the gate and timer queries | 4, 5, 6 |
| `src/config.rs`, `src/nvmet.rs`, `src/subsystem.rs`, `src/target.rs` | host settings from config to the subsystem model | 3 |
| `src/registry.rs`, `src/fabrics_exec.rs`, `src/dispatch.rs` | ATR, the gate, the IO-queue Connect refusal | 4 |
| `src/liveness.rs` | `Verdict::AuthFailed` | 6 |
| `src/tcp/recv.rs`, `src/rdma/sgl.rs`, `src/rdma/flow.rs` | AUTH_SEND host data by R2T and by keyed SGL | 7 |
| `tests/common/mod.rs`, `tests/auth.rs` (new) | the host side of the exchange, and the wire tests | 4 to 7 |
| `tests/dhchap_kat.rs`, `tests/fixtures/dhchap/*.txt` (new) | known answers from kernel nvmet captures | 2 |
| `testing/capture-dhchap-fixtures.sh`, `testing/vmtest/capture_dhchap_fixtures.sh` (new) | capturing those fixtures in the VM | 2 |
| `testing/run_dhchap.sh`, `testing/vmtest/iotgt_dhchap.sh` (new) | VM acceptance, nvmet against iotgt | 8 |

---

### Task 1: Secrets and host settings (`dhchap`)

**Files:**
- Create: `src/dhchap.rs`
- Modify: `src/lib.rs` (`pub mod dhchap;`), `Cargo.toml` (`base64 = "0.23"`, `crc32fast = "1.5"`, `zeroize = "1"`)

**Interfaces:**
- Produces:
  - `pub enum HashId { Sha256, Sha384, Sha512 }`, which derives `Clone, Copy, Debug, PartialEq, Eq`. Its methods:
    - `from_id(u8) -> Option<HashId>`
    - `id(self) -> u8`
    - `digest_len(self) -> usize`
    - `from_name(&str) -> Option<HashId>`, for `hmac(sha256)`, `hmac(sha384)` and `hmac(sha512)`
    - `name(self) -> &'static str`
  - `pub enum SecretError { Format, TransformHash(u8), Base64, Length(usize), Crc }`, implementing `Display` and `std::error::Error`. The messages never contain input text.
  - `pub struct Secret`: private `key: Zeroizing<Vec<u8>>` and `transform: Option<HashId>`. Its methods:
    - `parse(&str) -> Result<Secret, SecretError>`
    - `key_len(&self) -> usize`
    - `transform(&self) -> Option<HashId>`
    - `pub(crate) fn key(&self) -> &[u8]`
  - A manual `impl Debug for Secret` that prints `Secret { key_len: N, transform: .. }`.
  - `pub struct HostAuth { pub key: Secret, pub hash: HashId }`, deriving `Debug`. Its constructors:
    - `new(key: &str, hash: HashId) -> Result<HostAuth, String>`
    - `from_attrs(&BTreeMap<String, String>) -> Result<Option<HostAuth>, String>`

- [ ] **Step 1: Write the failing unit tests** in `src/dhchap.rs`'s `mod tests`. The keys were generated by nvme-cli 2.16 (`nvme gen-dhchap-key --hmac=N`), and `nvme check-dhchap-key` judged the altered ones as noted.

```rust
const XX00: &str = "DHHC-1:00:1WuZUdJlD4LK9Or8ax3HVbP0QE04UiJWTcovhEj7Wtibs87F:";
const XX01: &str = "DHHC-1:01:S05+q3gyOxfn44Dz8WS6C6zjMqqlG49a6qHOB3tz8pA+IePm:";
const XX02: &str = "DHHC-1:02:P4byn1Df/qngQFGBY1gDgid8wVA1Q3BvLNWgTckorBExl2duhKxVzvORGK5XMVCnDNr60w==:";
const XX03: &str = "DHHC-1:03:13bSioicOGVROYDC/AXiFBL9Q1ByfILWzdISP+5e6khDNzAF7Kn+/HbxDxokMODgO2by3CnnvQFrkEvTjWvhpgZAQRY=:";

#[test]
fn nvme_cli_secrets_parse() {
    for (text, len, transform) in [
        (XX00, 32, None),
        (XX01, 32, Some(HashId::Sha256)),
        (XX02, 48, Some(HashId::Sha384)),
        (XX03, 64, Some(HashId::Sha512)),
    ] {
        let s = Secret::parse(text).unwrap();
        assert_eq!((s.key_len(), s.transform()), (len, transform), "{text}");
    }
}

#[test]
fn bad_secrets_refused() {
    use SecretError::*;
    let crc = "DHHC-1:00:2WuZUdJlD4LK9Or8ax3HVbP0QE04UiJWTcovhEj7Wtibs87F:"; // nvme-cli: CRC mismatch
    let xx4 = "DHHC-1:04:1WuZUdJlD4LK9Or8ax3HVbP0QE04UiJWTcovhEj7Wtibs87F:"; // nvme-cli: invalid HMAC id 4
    assert!(matches!(Secret::parse(crc), Err(Crc)));
    assert!(matches!(Secret::parse(xx4), Err(TransformHash(4))));
    assert!(matches!(Secret::parse("DHHC-1:00:AAAA:"), Err(Length(3))));
    assert!(matches!(Secret::parse("DHHC-1:00:@@@@:"), Err(Base64)));
    assert!(matches!(Secret::parse("DHHC-2:00:AAAA:"), Err(Format)));
    assert!(matches!(Secret::parse("DHHC-1:xx:AAAA:"), Err(Format)));
}

#[test]
fn missing_trailing_colon_accepted_like_nvmet() {
    // nvmet's nvme_auth_extract_key cuts at strrchr(':'), or keeps the whole body when there
    // is none; nvme-cli 2.16 rejects this form, the kernel target does not.
    let bare = XX00.trim_end_matches(':');
    assert_eq!(Secret::parse(bare).unwrap().key(), Secret::parse(XX00).unwrap().key());
}

#[test]
fn secret_whitespace_is_trimmed() { // Review Focus 3
    let padded = format!("  {XX00}\n");
    assert_eq!(Secret::parse(&padded).unwrap().key(), Secret::parse(XX00).unwrap().key());
}

#[test]
fn debug_shows_no_key_bytes() {
    let s = Secret::parse(XX00).unwrap();
    let shown = format!("{s:?} {:?}", HostAuth::new(XX00, HashId::Sha256).unwrap());
    assert!(shown.contains("key_len: 32"), "{shown}");
    let leaked = format!("{:?}", &s.key()[..4]); // what a derived Debug of the bytes would print
    assert!(!shown.contains(leaked.trim_end_matches(']')), "{shown}");
    assert!(!shown.contains("1WuZ"), "{shown}");
}

#[test]
fn host_attrs_follow_nvmet() {
    let attrs = |pairs: &[(&str, &str)]| pairs.iter().map(|(k, v)| (k.to_string(), v.to_string())).collect::<BTreeMap<_, _>>();
    // Defaults; an empty key means "no authentication".
    let a = HostAuth::from_attrs(&attrs(&[("key", XX01)])).unwrap().unwrap();
    assert_eq!(a.hash, HashId::Sha256);
    assert!(HostAuth::from_attrs(&attrs(&[("key", ""), ("hash", "hmac(sha256)"), ("dhgroup", "null")])).unwrap().is_none());
    assert_eq!(HostAuth::from_attrs(&attrs(&[("key", XX00), ("hash", "hmac(sha512)")])).unwrap().unwrap().hash, HashId::Sha512);
    // Refusals, with the exact reasons.
    let err = |p: &[(&str, &str)]| HostAuth::from_attrs(&attrs(p)).unwrap_err();
    assert!(err(&[("ctrl_key", XX00)]).contains("ctrl_key without key"));
    assert!(err(&[("key", XX00), ("ctrl_key", XX01)]).contains("issue #4"));
    assert!(err(&[("key", XX00), ("dhgroup", "ffdhe2048")]).contains("issue #4"));
    assert!(err(&[("key", XX00), ("dhgroup", "ffdhe1024")]).contains("not one of"));
    assert!(err(&[("key", XX00), ("hash", "hmac(md5)")]).contains("not one of"));
    let bad = err(&[("key", "DHHC-1:00:AAAA:")]);
    assert!(bad.contains("key") && !bad.contains("AAAA"), "{bad}");
}
```

- [ ] **Step 2: Run, expect a compile failure** (`dhchap` doesn't exist yet). Run: `cargo test --lib dhchap`

- [ ] **Step 3: Implement `src/dhchap.rs`.**

  `Secret::parse` follows nvmet (research §1.7):
  1. Trim surrounding whitespace.
  2. Strip the `DHHC-1:` prefix; otherwise `Format`.
  3. Read `xx` up to the next `:` as decimal `u8`. Not a number gives `Format`; a value above 3 gives `TransformHash(xx)`.
  4. Take the body up to the **last** `:`, or the whole remainder when there is none, as nvmet's `strrchr` does.
  5. Decode the body with `base64::engine::general_purpose::STANDARD`. That engine requires canonical padding and rejects non-zero trailing bits, as the kernel does. A decode error gives `Base64`.
  6. The decoded length must be 36, 52 or 68; otherwise `Length(n)`.
  7. The last 4 bytes, little-endian, must equal `crc32fast::hash(key)`; otherwise `Crc`.

  The transform hash for `xx` 1 to 3 is `HashId::from_id(xx)`; `xx` 0 means no transform.

  `from_attrs` reads `key`, `ctrl_key`, `hash` and `dhgroup`. Absent and empty (after trimming) mean the same thing. Checks run in this order:
  1. A `ctrl_key` without a `key`: `"dhchap ctrl_key without key"`.
  2. Any `ctrl_key`: `"dhchap ctrl_key is not supported yet (controller authentication comes with issue #4)"`.
  3. The `hash` name. An unknown one gives `"dhchap hash '<h>' is not one of hmac(sha256), hmac(sha384), hmac(sha512)"`.
  4. The `dhgroup` name. `null` is accepted. `ffdhe2048` to `ffdhe8192` give `"dhchap dhgroup '<g>' is not supported yet (FFDHE groups come with issue #4)"`. Anything else gives `"dhchap dhgroup '<g>' is not one of null, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192"`.
  5. No `key`: `Ok(None)`.
  6. `Secret::parse(key)` errors become `"dhchap key: <SecretError>"`.

  Attribute names outside these four are ignored.

- [ ] **Step 4: Run the tests, expect them to pass.** Run: `cargo test --lib dhchap`, then `cargo clippy --all-targets` (no new warnings), then `cargo +1.88.0 check --all-targets`.

- [ ] **Step 5: Commit** `src/dhchap.rs src/lib.rs Cargo.toml Cargo.lock` with the message `dhchap: DHHC-1 secrets and per-host settings`.

---

### Task 2: Message codec and kernel known answers

**Files:**
- Create: `src/auth.rs`, `tests/dhchap_kat.rs`, `testing/capture-dhchap-fixtures.sh`, `testing/vmtest/capture_dhchap_fixtures.sh`, `tests/fixtures/dhchap/{sha256-xx00,sha256-xx01,sha384-xx02,sha512-xx03}.txt` (generated)
- Modify: `src/fabrics.rs`, `src/dhchap.rs`, `src/lib.rs` (`pub mod auth;` plus `auth` in the codec list of the module doc), `tests/layering.rs` (`"auth"` in `CODEC`), `Cargo.toml` (`hmac = "0.13"`, `sha2 = "0.11"`)

**Interfaces:**
- Consumes: `Secret`, `HashId` (Task 1).
- Produces:
  - In `fabrics`:
    - `fctype::AUTH_SEND = 0x05` and `fctype::AUTH_RECEIVE = 0x06`.
    - `pub struct AuthCommand` (64 bytes, zerocopy), with fields `opcode, resv1, cid: U16, fctype, resv2: [u8; 19], dptr: SglDescriptor, resv3: u8, spsp0, spsp1, secp, tl: U32 /* AL on receive */, resv4: [u8; 16]`.
  - In `auth` (all `#[repr(C)]` zerocopy, `FromBytes + IntoBytes + KnownLayout + Immutable`):
    - Constants: `SECP`, `SPSP`, `mod auth_type { COMMON, DHCHAP }`, `mod auth_id { NEGOTIATE, CHALLENGE, REPLY, SUCCESS1, SUCCESS2, FAILURE2, FAILURE1 }`, `mod reason { FAILED ..= INCORRECT_MESSAGE }`, `RESCODE_FAILED = 1`, `AUTHID_DHCHAP = 1`, `MAX_IDS = 30`, `DHGROUP_NULL = 0`.
    - `MsgPrefix { auth_type, auth_id, rsvd: [u8; 2], t_id: U16 }`, 6 bytes.
    - `Negotiate { auth_type, auth_id, rsvd: [u8; 2], t_id: U16, sc_c, napd, desc: ProtocolDescriptor }`, 72 bytes.
    - `ProtocolDescriptor { authid, rsvd, halen, dhlen, idlist: [u8; 60] }`, 64 bytes, with `hash_ids(&self) -> &[u8]` (`idlist[..min(halen, 30)]`) and `dh_ids(&self) -> &[u8]` (`idlist[30..30 + min(dhlen, 30)]`).
    - `ChallengeHeader { auth_type, auth_id, rsvd: [u8; 2], t_id: U16, hl, rsvd2, hashid, dhgid, dhvlen: U16, seqnum: U32 }`, 16 bytes.
    - `ReplyHeader { auth_type, auth_id, rsvd: [u8; 2], t_id: U16, hl, rsvd2, cvalid, rsvd3, dhvlen: U16, seqnum: U32 }`, 16 bytes.
    - `Success1Header { auth_type, auth_id, rsvd: [u8; 2], t_id: U16, hl, rsvd2, rvalid, rsvd3: [u8; 7] }`, 16 bytes.
    - `Success2 { auth_type, auth_id, rsvd: [u8; 2], t_id: U16, rsvd2: [u8; 10] }`, 16 bytes.
    - `Failure { auth_type, auth_id, rsvd: [u8; 2], t_id: U16, rescode, rescode_exp }`, 8 bytes.
  - In `dhchap`:
    - `pub struct Transcript<'a> { pub challenge: &'a [u8], pub seqnum: u32, pub t_id: u16, pub sc_c: u8, pub hostnqn: &'a str, pub subsysnqn: &'a str }`.
    - `pub fn transform_key(secret: &Secret, nqn: &str) -> Zeroizing<Vec<u8>>`.
    - `pub fn host_response(hash: HashId, key: &[u8], t: &Transcript<'_>) -> Vec<u8>`.
    - `pub fn verify_host_response(hash: HashId, key: &[u8], t: &Transcript<'_>, response: &[u8]) -> bool`, using `Mac::verify_slice` for the constant-time comparison.

- [ ] **Step 1: Write the capture scripts.** `testing/capture-dhchap-fixtures.sh` runs on the host. It sets `VMTEST_RWDIR="$TOP/tests/fixtures/dhchap"` (created first) and runs `"$RUN_VM" "$TESTING/vmtest/capture_dhchap_fixtures.sh"`, modelled on `testing/run_rdma_compare.sh`. The guest script (`# vmtest-requires: root nvme-cli tcpdump tshark`) does the following:
  - Load `nvmet-tcp` and `nvme-tcp`.
  - Create an nvmet subsystem `nqn.2026-12.io.iotgt:dhchap-fixture` with `attr_allow_any_host` set to 0. Its namespace is a loop device over a tmpfs file, as `iotgt_rdma_compare.sh` sets one up.
  - Create a host `nqn.2014-08.org.nvmexpress:uuid:0a0a0a0a-1111-2222-3333-444444444444`, linked into `allowed_hosts`.
  - Create a TCP port on `127.0.0.1:4420`.
  - For each case `(file, key, hash)`: `(sha256-xx00, XX00, hmac(sha256))`, `(sha256-xx01, XX01, hmac(sha256))`, `(sha384-xx02, XX02, hmac(sha384))`, `(sha512-xx03, XX03, hmac(sha512))`, using the Task 1 keys:
    1. Write `dhchap_hash` and `dhchap_key` on the host entry.
    2. Start `tcpdump -i lo -w <pcap> port 4420`.
    3. Run `nvme connect -t tcp -a 127.0.0.1 -s 4420 -n <nqn> --hostnqn=<host> --hostid=0a0a0a0a-1111-2222-3333-444444444444 --dhchap-secret=<key>`. Fail the script if no controller for the NQN appears.
    4. Run `nvme disconnect -n <nqn>`, then stop tcpdump.
    5. Extract TCP stream 0, the admin queue (it connects first), with `tshark -r <pcap> -q -z follow,tcp,raw,0`. Lines without a leading tab are host to target, and tab-indented lines are target to host.
    6. Write the fixture file:

```text
# kernel nvmet DH-HMAC-CHAP exchange, captured by testing/capture-dhchap-fixtures.sh
# kernel <uname -r>, <nvme version | head -1>
secret <key>
hash <hmac(shaN)>
hostnqn <host nqn>
subsysnqn nqn.2026-12.io.iotgt:dhchap-fixture
h2c <hex, one line, the host-to-target bytes concatenated>
c2h <hex, one line, the target-to-host bytes concatenated>
```

  - Tear everything down on exit, as `testing/capture-nvmet-fixtures.sh` does.

- [ ] **Step 2: Run the capture.** Run: `testing/capture-dhchap-fixtures.sh`. It needs KVM and vng, like every VM test. If the executor can't run VMs, stop and ask the human to run it. Expect four files in `tests/fixtures/dhchap/`, each with non-empty `h2c` and `c2h` lines.

- [ ] **Step 3: Write the failing known-answer test** `tests/dhchap_kat.rs`. A helper `fn pdus(stream: &[u8]) -> Vec<(DecodedPdu, Vec<u8>)>` walks a byte stream with `PduDecoder::new(false)`: it feeds until `is_complete()`, calls `take()`, then takes `data_len` payload bytes. Digests are off, as Linux defaults.

```rust
#[test]
fn kernel_exchanges_decode_and_verify() {
    let cases = fixtures(); // every tests/fixtures/dhchap/*.txt
    assert!(cases.len() >= 4);
    for case in cases {
        let h2c = pdus(&case.h2c);
        let c2h = pdus(&case.c2h);
        assert!(matches!(h2c[0].0.kind, PduKind::IcReq(_)), "{}: extraction", case.name);
        assert!(matches!(c2h[0].0.kind, PduKind::IcResp(_)), "{}: extraction", case.name);
        // AUTH_SEND payloads in order (CapsuleCmd, opcode 0x7F, byte 4 == AUTH_SEND) and the
        // C2HData payloads answering AUTH_RECEIVE cids, in order.
        let (negotiate, reply) = auth_sends(&h2c);
        let (challenge, success1) = auth_receives(&h2c, &c2h);
        let n = auth::Negotiate::ref_from_bytes(&negotiate).unwrap();
        assert_eq!((n.napd, n.desc.authid, n.desc.hash_ids(), n.desc.dh_ids()), (1, 1, &[1, 2, 3][..], &[0, 1, 2, 3, 4, 5][..]));
        let (ch, c1) = auth::ChallengeHeader::ref_from_prefix(&challenge).unwrap();
        let hash = dhchap::HashId::from_name(&case.hash).unwrap();
        assert_eq!((ch.hashid, ch.dhgid, ch.dhvlen.get(), usize::from(ch.hl)), (hash.id(), 0, 0, hash.digest_len()));
        let (rp, rest) = auth::ReplyHeader::ref_from_prefix(&reply).unwrap();
        let r1 = &rest[..hash.digest_len()];
        let key = dhchap::transform_key(&dhchap::Secret::parse(&case.secret).unwrap(), &case.hostnqn);
        let t = dhchap::Transcript { challenge: &c1[..hash.digest_len()], seqnum: ch.seqnum.get(), t_id: ch.t_id.get(),
                                     sc_c: n.sc_c, hostnqn: &case.hostnqn, subsysnqn: &case.subsysnqn };
        assert_eq!(dhchap::host_response(hash, &key, &t), r1, "{}: R1", case.name);
        assert!(dhchap::verify_host_response(hash, &key, &t, r1));
        assert_eq!(rp.t_id.get(), ch.t_id.get());
        let (s1, _) = auth::Success1Header::ref_from_prefix(&success1).unwrap();
        assert_eq!((s1.auth_type, s1.auth_id, s1.rvalid), (auth::auth_type::DHCHAP, auth::auth_id::SUCCESS1, 0));
    }
}
```

- [ ] **Step 4: Run, expect a compile failure.** Run: `cargo test --test dhchap_kat`

- [ ] **Step 5: Implement.** Add `auth.rs` with a `const _: () = { assert!(size_of::<..>() == N); .. }` block for every layout, as `fabrics.rs` has. Add `AuthCommand` and the new fctypes to `fabrics.rs`, with its size assert.

  In `dhchap`:
  - `transform_key` returns the secret's key unchanged when the transform is `None`. Otherwise it returns `HMAC_T(key, nqn || "NVMe-over-Fabrics")`, where `T` is the transform hash; no NUL bytes are hashed.
  - `host_response` is `HMAC_H(key, challenge || LE32(seqnum) || LE16(t_id) || sc_c || "HostHost" || hostnqn || 0x00 || subsysnqn)`, where `H` is the negotiated hash.
  - One private `fn hmac(hash: HashId, key: &[u8], parts: &[&[u8]]) -> Vec<u8>` dispatches on `HashId` over `Hmac<Sha256|Sha384|Sha512>`.

- [ ] **Step 6: Run the tests, expect them to pass.** Run: `cargo test --test dhchap_kat`, `cargo test --test layering`, `cargo test --lib`, `cargo +1.88.0 check --all-targets`. Expected: all PASS. If `hmac` 0.13 or `sha2` 0.11 doesn't build at 1.88, use `hmac` 0.12 with `sha2` 0.10.

- [ ] **Step 7: Commit** `src/auth.rs src/fabrics.rs src/dhchap.rs src/lib.rs tests/layering.rs tests/dhchap_kat.rs tests/fixtures/dhchap testing/capture-dhchap-fixtures.sh testing/vmtest/capture_dhchap_fixtures.sh Cargo.toml Cargo.lock` with the message `auth: DH-HMAC-CHAP message codec, checked against kernel nvmet captures`.

---

### Task 3: Host settings from the config to the subsystem

**Files:**
- Modify: `src/config.rs` (`SubsystemConfig`, `validate_subsystems`, the two struct literals), `src/nvmet.rs` (drop `Host::has_dhchap_key` and `check_host_auth`, attach keys, update the module doc), `src/subsystem.rs`, `src/target.rs`

**Interfaces:**
- Consumes: `HostAuth` (Task 1).
- Produces:
  - `SubsystemConfig.host_auth: BTreeMap<String, Arc<HostAuth>>`, keyed by host NQN.
  - `Subsystem::new(nqn, serial, model, allow_any_host, allowed_hosts, host_auth: BTreeMap<String, Arc<HostAuth>>, namespaces)`.
  - `Subsystem::host_auth(&self, hostnqn: &str) -> Option<&Arc<HostAuth>>`.

- [ ] **Step 1: Write the failing tests** in `src/nvmet.rs`'s `mod tests`, reusing `hosts_doc`, `dhchap_host` and `DHCHAP_KEY`. Replace `host_with_dhchap_key_refused` with:

```rust
#[test]
fn keyed_host_is_attached_to_its_subsystem() {
    let doc = hosts_doc(&dhchap_host(DHCHAP_KEY, ""), "0", r#"[ "nqn.h" ]"#);
    let t = parse(&doc, TransportType::Tcp).unwrap();
    assert_eq!(t.subsystems[0].host_auth.get("nqn.h").unwrap().hash, HashId::Sha256);
}

#[test]
fn issue_4_settings_refused() {
    for (key, ctrl_key, want) in [("", DHCHAP_KEY, "ctrl_key without key"), (DHCHAP_KEY, DHCHAP_KEY, "issue #4")] {
        let err = parse(&hosts_doc(&dhchap_host(key, ctrl_key), "0", r#"[ "nqn.h" ]"#), TransportType::Tcp).unwrap_err();
        assert!(err.contains("host 'nqn.h'") && err.contains(want), "{err}");
        assert!(!err.contains("ia6z"), "no key text: {err}");
    }
}

#[test]
fn dhchap_key_alone_takes_nvmet_defaults() { // Review Focus 5
    let hosts = format!(r#"[ {{ "nqn": "nqn.h", "dhchap": {{ "key": "{DHCHAP_KEY}" }} }} ]"#);
    let t = parse(&hosts_doc(&hosts, "0", r#"[ "nqn.h" ]"#), TransportType::Tcp).unwrap();
    assert_eq!(t.subsystems[0].host_auth["nqn.h"].hash, HashId::Sha256);
}
```

  Update `host_auth_kernel_would_not_ask_for_accepted` so each case also asserts `host_auth.is_empty()`. That covers the `allow_any_host` and unlinked-host cases. In `src/config.rs`'s tests, add `host_auth_needs_a_listed_host`: `validate_subsystems` refuses a `host_auth` entry whose NQN is missing from `allowed_hosts`, and any `host_auth` when `allow_any_host` is on.

- [ ] **Step 2: Run, expect failures.** Run: `cargo test --lib nvmet config`

- [ ] **Step 3: Implement.** In `from_str`:
  - Run `HostAuth::from_attrs` on every `hosts[]` entry first. Prefix errors with `host '<nqn>': `.
  - `Subsystem::to_config` takes the parsed map. It inserts an `Arc` clone for each `allowed_hosts` NQN that has settings, and only when `allow_any_host` is off, which is nvmet's `nvmet_setup_auth` rule.

  `validate_subsystems` adds the two refusals:
  - `"subsystem '<nqn>': host '<h>' has DH-HMAC-CHAP settings but is not in allowed_hosts"`.
  - `"subsystem '<nqn>': DH-HMAC-CHAP settings need allow_any_host off"`.

  `target.rs` passes `spec.host_auth.clone()` to `Subsystem::new`. `single_memory` and the test literal in `config.rs` use `BTreeMap::new()`.

- [ ] **Step 4: Run all the tests.** Run: `cargo test` (expect PASS), then `cargo clippy --all-targets`.

- [ ] **Step 5: Commit** with the message `nvmet: load hosts' DH-HMAC-CHAP keys into their subsystems`.

---

### Task 4: ATR, the gate, and the IO-queue Connect refusal

**Files:**
- Create: `src/auth_exec.rs` (the `Session` type and the gate query only), `tests/auth.rs`
- Modify: `src/fabrics.rs` (`pub const CONNECT_ATR: u32 = 1 << 17;`), `src/status.rs` (`pub const AUTH_REQUIRED: u16 = 0x191;`), `src/registry.rs`, `src/fabrics_exec.rs`, `src/dispatch.rs`, `src/liveness.rs` (the `allocate` call in its tests), `src/lib.rs` (`pub mod auth_exec;`), `tests/common/mod.rs`

**Interfaces:**
- Consumes: `Subsystem::host_auth` (Task 3).
- Produces:
  - Registry changes:
    - `Registry::allocate(&self, subsys_nqn, hostnqn, max_qid, kato_ms, admin_queue, discovery, auth_pending: bool) -> Option<u16>`. Every existing caller passes `false`, except Connect.
    - `ControllerEntry.auth_pending: bool`.
    - `Registry::mark_authenticated(&self, cntlid: u16)`.
    - `IoConnectError::AuthPending`.
  - `auth_exec::Session`, built by `pub(crate) fn new(host: Arc<HostAuth>) -> Session`. Its fields stay private; Task 5 fills them in. It has `pub(crate) fn pending(&self) -> bool`, which is true until authenticated, and true again once failed.
  - `AdminState.auth: RefCell<Option<Session>>` (`pub(crate)`), with `AdminState::auth_pending(&self) -> bool`.
  - Test client additions in `tests/common`:
    - `Client::connect_admin(&mut self, nqn: &str, kato_ms: u32, cid: u16) -> Cqe`
    - `Client::connect_io(&mut self, qid: u16, cntlid: u16, cid: u16) -> Cqe`
    - `Client::property_get(&mut self, offset: u32, cid: u16) -> Cqe`
    - `pub fn auth_target(key: &str, hash: HashId) -> SocketAddr`, which starts a single-memory target with `allow_any_host` off, `allowed_hosts = [HOSTNQN]`, and `host_auth = {HOSTNQN: HostAuth::new(key, hash)}`.
    - `pub fn acl_target() -> SocketAddr`: the same, with an empty `host_auth`.
    - The `KEY_XX00` to `KEY_XX03` constants, the Task 1 keys.

- [ ] **Step 1: Write the failing wire tests** in `tests/auth.rs`:

```rust
#[test]
fn keyed_host_is_asked_to_authenticate() {
    let addr = auth_target(KEY_XX00, HashId::Sha256);
    let cqe = Client::handshake(addr, false, false).connect_admin(NQN, 60_000, 1);
    assert_eq!(cqe.status.get() >> 1, status::SUCCESS);
    assert_ne!(cqe.result.get() & fabrics::CONNECT_ATR, 0, "ATR");
    assert_ne!(cqe.result.get() & 0xFFFF, 0, "cntlid");
}

#[test]
fn unkeyed_host_is_not_asked() {
    assert_eq!(connect_cqe(acl_target(), NQN).result.get() & fabrics::CONNECT_ATR, 0);
}

#[test]
fn property_set_waits_for_authentication() {
    let mut c = Client::handshake(auth_target(KEY_XX00, HashId::Sha256), false, false);
    c.connect_admin(NQN, 60_000, 1);
    assert_eq!(c.set_property_cc(fabrics::cc::EN, 2), status::AUTH_REQUIRED | status::DNR);
    assert_eq!(c.property_get(fabrics::prop::CAP, 3).status.get() >> 1, status::SUCCESS);
}

#[test]
fn io_queue_connect_waits_for_authentication() {
    let addr = auth_target(KEY_XX00, HashId::Sha256);
    let mut admin = Client::handshake(addr, false, false);
    let cntlid = u16::try_from(admin.connect_admin(NQN, 60_000, 1).result.get() & 0xFFFF).unwrap();
    let cqe = Client::handshake(addr, false, false).connect_io(1, cntlid, 1);
    assert_eq!(cqe.status.get() >> 1, status::AUTH_REQUIRED | status::DNR);
}

#[test]
fn discovery_connect_never_asks_to_authenticate() { // Review Focus 4
    let addr = auth_target(KEY_XX00, HashId::Sha256);
    let mut c = Client::handshake(addr, false, false);
    assert_eq!(c.connect_admin(fabrics::DISCOVERY_NQN, 0, 1).result.get() & fabrics::CONNECT_ATR, 0);
    c.enable_controller(2); // then the discovery log page reads as tests/discovery_log.rs reads it
}
```

- [ ] **Step 2: Run, expect failures.** Run: `cargo test --test auth`

- [ ] **Step 3: Implement.**
  - In `fabrics_exec::connect`, admin branch: after `subsys.admits(hostnqn)`, set `let host_auth = subsys.host_auth(hostnqn).cloned()`. Discovery gets `None`. Pass `host_auth.is_some()` to `allocate`. Then set `*admin.auth.borrow_mut() = host_auth.map(Session::new)`, and answer with `u32::from(cntlid) | CONNECT_ATR` when it is `Some`.
  - In `install_io_queue`, after the host check, return `Err(AuthPending)` while `entry.auth_pending` is set. `connect` maps that error to `AUTH_REQUIRED | DNR`; the other errors keep `CONNECT_INVALID_PARAM`.
  - In `dispatch::execute`, admin branch, right after the `ready()` check: `if admin.auth_pending()`, answer `AUTH_REQUIRED | DNR`.
  - In `fabrics_exec::property`, first thing on the Property Set path: the same check and status. Property Get stays ungated.

- [ ] **Step 4: Run all the tests.** Run: `cargo test` (expect PASS, existing tests included), then `cargo clippy --all-targets`.

- [ ] **Step 5: Commit** with the message `auth: ask keyed hosts to authenticate and gate their controllers`.

---

### Task 5: The exchange (AUTH_SEND and AUTH_RECEIVE)

**Files:**
- Modify: `src/auth_exec.rs`, `src/fabrics_exec.rs` (route the two fctypes), `src/admin.rs` (`fill_slot` becomes `pub(crate)`), `src/dhchap.rs` (`fill_random`), `tests/common/mod.rs`, `tests/auth.rs`

**Interfaces:**
- Consumes: the `auth` codec and `dhchap` responses (Task 2), `Session` and `Registry::mark_authenticated` (Task 4).
- Produces:
  - `pub(crate) fn send<B: Backend>(ctx: &Rc<ConnCtx<B>>, tag: u16, sqe: &Sqe) -> Outcome` and `pub(crate) fn receive<B: Backend>(ctx: &Rc<ConnCtx<B>>, tag: u16, sqe: &Sqe) -> Outcome`.
  - `dhchap::fill_random(buf: &mut [u8]) -> std::io::Result<()>`, using `libc::getrandom` with flags 0 and retrying on `EINTR`.
  - Test client additions:
    - `Client::auth_send(&mut self, msg: &[u8], cid: u16) -> Cqe`, which sends in-capsule with TL = `msg.len()`.
    - `Client::auth_send_cmd(&mut self, cmd: &AuthCommand, data: &[u8]) -> Cqe`.
    - `Client::auth_receive(&mut self, al: u32, cid: u16) -> (Cqe, Vec<u8>)`.
    - `Client::authenticate(&mut self, key: &str, t_id: u16) -> (Vec<u8>, Vec<u8>)`. It runs the Linux host's sequence: hashes `[1, 2, 3]`, groups `[0, 1, 2, 3, 4, 5]`, `sc_c` 0, AL 4096, then R1 from `dhchap::transform_key` (with `HOSTNQN`) and `dhchap::host_response`. It returns the Challenge and Success1 payloads.
    - `negotiate_msg(t_id, sc_c, hashes, groups) -> Vec<u8>`, `reply_msg(t_id, hl, r1, cvalid, seqnum) -> Vec<u8>` (C2 zeroed, dhvlen 0), and `failure_of(&[u8]) -> (u8, u8, u16)`, which returns rescode, rescode_exp and t_id, and asserts the bytes are a Failure1.

The rules the handlers implement. Research §1.1 and §1.5 give nvmet's version; the rows that differ are design 5.3's.

**Command checks**, in order. Each one completes with the status shown, and the exchange doesn't run.

| Check | Status |
|---|---|
| IO queue | INVALID_FIELD\|DNR |
| `secp != 0xE9`, `spsp0 != 1` or `spsp1 != 1` | INVALID_FIELD\|DNR |
| Send: `tl == 0` | INVALID_FIELD\|DNR |
| Send: `tl != slot.data_len()` | DATA_SGL_LEN_INVALID\|DNR |
| Send: `tl < 8` | INVALID_FIELD\|DNR |
| Send: `tl > ADMIN_DATA_MAX` | INVALID_FIELD\|DNR |
| No session (no Connect yet, discovery, or a host without settings) | INVALID_FIELD\|DNR |

**AUTH_SEND.** Copy `tl` bytes out of the slot with `slot.data().for_each_seg`. The command then completes SUCCESS; outcomes go in-band.

| Message | Accepted in | Effect |
|---|---|---|
| Negotiate (0,0x00) | any step | Store `t_id`. Then check in this order: length < 72 gives INCORRECT_PAYLOAD; `sc_c != 0` gives CONCAT_MISMATCH; `napd != 1` gives HASH_UNUSABLE; `authid != 1` gives INCORRECT_PAYLOAD; `halen > 30` or `dhlen > 30` gives INCORRECT_PAYLOAD. Hash: the configured one if listed, else the first listed id in 1 to 3, else HASH_UNUSABLE. Group: NULL must be listed, else DHGROUP_UNUSABLE. Success moves to Challenge; any error moves to Failure1 with that reason. `authenticated` is left unchanged, so re-authentication isn't gated. |
| Reply (1,0x02) | step Reply | `t_id` differs: INCORRECT_PAYLOAD. `tl < 16` or `16 + 2·hl + dhvlen > tl`: INCORRECT_PAYLOAD. `dhvlen != 0`: INCORRECT_PAYLOAD. `hl` not the negotiated length: FAILED. `verify_host_response` false: FAILED. `cvalid == 1 && seqnum != 0` (controller authentication, issue #4): FAILED. Success sets `authenticated`, calls `registry.mark_authenticated(cntlid)` and logs `info!` with the cntlid and hash name, then moves to Success1. Errors move to Failure1. |
| Success2 (1,0x04) | step Success2 | `t_id` differs: Failure1 with INCORRECT_PAYLOAD. Otherwise no change. |
| anything else | | Step Failure2, reason INCORRECT_MESSAGE, `failed = true` |

**AUTH_RECEIVE**, by step. The response is `min(al, ADMIN_DATA_MAX)` bytes, zero-filled, with the message at offset 0 and status SUCCESS. It is staged with `admin::fill_slot` and returned with `Outcome::with_data`.

| Step | Check AL | Response and next step |
|---|---|---|
| Challenge | `al < 16 + hl` gives INTERNAL (no DNR); step unchanged | Fresh S1 (random, non-zero) and C1 (`hl` random bytes). A `fill_random` error gives INTERNAL with the step unchanged. Then the Challenge (`dhgid` 0, `dhvlen` 0); step Reply. |
| Success1 | `al < 16` gives INVALID_FIELD\|DNR | Success1 (`hl` = digest length, `rvalid` 0, R2 zero); C1 is cleared; step Success2 |
| Failure1 | `al < 8` gives INVALID_FIELD\|DNR | `authenticated = false`, `failed = true`; Failure1 (rescode 1, rescode_exp = reason, stored `t_id`) |
| any other | `al < 8` gives INVALID_FIELD\|DNR | reason FAILED, `failed = true`; Failure1 |

Every failure logs `warn!` with the cntlid and the reason code, never a key.

- [ ] **Step 1: Write the failing wire tests** in `tests/auth.rs`. Each failing case opens its own connection, because a failure ends the controller.

```rust
#[test]
fn authenticates_with_each_hash_and_transform() {
    for (key, hash) in [(KEY_XX00, HashId::Sha256), (KEY_XX01, HashId::Sha256), (KEY_XX02, HashId::Sha384), (KEY_XX03, HashId::Sha512)] {
        let addr = auth_target(key, hash);
        let mut c = Client::handshake(addr, false, false);
        let cntlid = u16::try_from(c.connect_admin(NQN, 60_000, 1).result.get() & 0xFFFF).unwrap();
        let (challenge, success1) = c.authenticate(key, 7);
        let (ch, _) = auth::ChallengeHeader::ref_from_prefix(&challenge).unwrap();
        assert_eq!((ch.hashid, usize::from(ch.hl), ch.dhgid, ch.dhvlen.get(), ch.t_id.get()), (hash.id(), hash.digest_len(), 0, 0, 7));
        assert_ne!(ch.seqnum.get(), 0);
        assert_eq!(challenge.len(), 4096, "all AL bytes, zero-filled");
        let (s1, _) = auth::Success1Header::ref_from_prefix(&success1).unwrap();
        assert_eq!((s1.auth_id, s1.rvalid, usize::from(s1.hl)), (auth::auth_id::SUCCESS1, 0, hash.digest_len()));
        c.enable_controller(9);
        c.identify(spec::cns::CONTROLLER, 0, 10);
        assert_eq!(Client::handshake(addr, false, false).connect_io(1, cntlid, 1).status.get() >> 1, status::SUCCESS);
    }
}

#[test]
fn offered_hashes_pick_like_nvmet() {
    // configured SHA-512: listed -> used; not listed -> first usable id offered
    for (offered, want) in [(&[2u8, 3][..], 3u8), (&[1][..], 1), (&[0xFF, 2][..], 2)] { /* Negotiate, AUTH_RECEIVE: Challenge.hashid == want */ }
}

#[test]
fn exchange_failures_are_reported_in_band() {
    // each: AUTH_SEND completes SUCCESS; AUTH_RECEIVE(4096) completes SUCCESS carrying
    // Failure1 { rescode 1, rescode_exp = reason, t_id }
    // wrong key (R1 from KEY_XX01, target has KEY_XX00)   -> reason::FAILED
    // hashes [0xFF]                                       -> HASH_UNUSABLE
    // groups [1, 2, 3, 4, 5]                              -> DHGROUP_UNUSABLE
    // sc_c 2                                              -> CONCAT_MISMATCH
    // napd 2                                              -> HASH_UNUSABLE
    // Reply t_id 8 after Negotiate t_id 7                 -> INCORRECT_PAYLOAD
    // Reply hl 48 (tl 16 + 96) after SHA-256 negotiated   -> FAILED
    // Reply cvalid 1, seqnum 5                            -> FAILED
}

#[test]
fn out_of_order_and_host_failure2_fail_the_controller() {
    // Negotiate, then Reply before the Challenge was fetched -> AUTH_SEND SUCCESS,
    // then AUTH_RECEIVE -> Failure1 reason FAILED, and Property Set -> AUTH_REQUIRED|DNR.
    // Negotiate, Challenge, then a host Failure2 (0, 0xF0) -> Property Set -> AUTH_REQUIRED|DNR.
}

#[test]
fn auth_command_fields_are_checked() {
    // secp 0xE8 -> INVALID_FIELD|DNR; spsp0 0 -> INVALID_FIELD|DNR; tl 0 -> INVALID_FIELD|DNR;
    // tl 80 with 72 bytes in the capsule -> DATA_SGL_LEN_INVALID|DNR; tl 4 with 4 bytes -> INVALID_FIELD|DNR;
    // after a Negotiate (SHA-256): AUTH_RECEIVE al 16 -> INTERNAL (no DNR), then al 4096 -> the Challenge.
}

#[test]
fn auth_commands_need_a_keyed_admin_queue() {
    // a controller of an unkeyed host: AUTH_SEND -> INVALID_FIELD|DNR;
    // an IO queue of an authenticated controller: AUTH_SEND and AUTH_RECEIVE -> INVALID_FIELD|DNR.
}

#[test]
fn renegotiation_keeps_the_controller_usable() { // Review Focus 1
    // authenticate(t_id 7), enable; Negotiate t_id 8 -> identify still SUCCESS;
    // finish the exchange -> Success1; identify SUCCESS.
}

#[test]
fn hostile_lengths_fail_in_band() { // Review Focus 2
    // Reply hl 255 with tl 16; Reply dhvlen 0xFFFF; Negotiate halen 60; a 40-byte Negotiate:
    // each -> AUTH_SEND SUCCESS, then Failure1 INCORRECT_PAYLOAD (Reply cases after a valid
    // Negotiate and Challenge).
}
```

  Write the bodies the comments describe, with the values given.

- [ ] **Step 2: Run, expect failures.** Run: `cargo test --test auth`

- [ ] **Step 3: Implement** `send`, `receive` and `fill_random` by the tables, and route `fctype::AUTH_SEND` and `fctype::AUTH_RECEIVE` in `fabrics_exec::execute`. R1 is checked with `hostnqn` from `ctx.connect_data` (via `nqn_str`) and `subsysnqn` from the bound subsystem.

- [ ] **Step 4: Run all the tests.** Run: `cargo test` (expect PASS), then `cargo clippy --all-targets`.

- [ ] **Step 5: Commit** with the message `auth: run the DH-HMAC-CHAP exchange on the admin queue`.

---

### Task 6: Failure ends the controller, and the timer

**Files:**
- Modify: `src/auth_exec.rs`, `src/liveness.rs`, `tests/auth.rs`

**Interfaces:**
- Consumes: `Session.failed` (Task 5).
- Produces:
  - `Verdict::AuthFailed { timed_out: bool }`.
  - `AdminState::auth_ended(&self, now: Instant) -> Option<bool>`. It returns `Some(false)` when the session failed, and `Some(true)` when its deadline has passed, in which case it also sets `failed`.
  - The Session gains `deadline: Option<Instant>`.

- [ ] **Step 1: Write the failing wire tests.** They connect with KATO 1 s, so the liveness tick runs every 500 ms. A `Client::closed_within(&mut self, limit: Duration) -> bool` helper reads until EOF or reset (true) or a timeout (false).

```rust
#[test]
fn failed_exchange_closes_the_connection() {
    // wrong key: Failure1 arrives first, then the target closes within 1.5 s (keep-alive alone needs 2.5 s)
}

#[test]
fn host_failure2_closes_the_connection() { /* as above, after a host Failure2 */ }

#[test]
fn stalled_exchange_closes_the_connection() {
    // Negotiate only; a Keep Alive at 300, 600 and 900 ms each gets an answer (refused, but
    // dispatch::execute refreshes last_heard for every admin command, so keep-alive never expires);
    // then closed_within(2 s), with the auth deadline at 1 s after the Negotiate.
}
```

- [ ] **Step 2: Run, expect failures.** Run: `cargo test --test auth`

- [ ] **Step 3: Implement.**
  - After every AUTH_SEND that reaches the exchange and leaves the step outside {Success2, Failure2}, set `deadline = now + KATO`. The KATO comes from `admin.liveness`; KATO 0 means 120 s.
  - Delivering Success1 clears the deadline, and so does any failure.
  - In `liveness_tick`, admin branch, before the keep-alive check: on `auth_ended(Instant::now())`, call `liveness.mark_gone()` and return `Verdict::AuthFailed { timed_out }`.
  - The transports already close on any verdict except `Alive`, so neither needs a change.

- [ ] **Step 4: Run all the tests.** Run: `cargo test` (expect PASS), then `cargo clippy --all-targets`.

- [ ] **Step 5: Commit** with the message `auth: a failed or stalled exchange ends the controller`.

---

### Task 7: AUTH_SEND data by TCP R2T and RDMA keyed SGL

**Files:**
- Modify: `src/tcp/recv.rs` (`needs_r2t`), `src/rdma/sgl.rs` (`host_data_in`), `src/rdma/flow.rs` (both callers, and a test), `tests/auth.rs`

**Interfaces:**
- Produces:
  - `fn needs_r2t(sqe: &Sqe) -> bool`: true for a Fabrics command whose byte 4 is `fctype::AUTH_SEND`, otherwise `opcode & 0x3 == 0x1` as today.
  - `pub(in crate::rdma) fn host_data_in(io_queue: bool, sqe: &Sqe) -> bool`: on an IO queue, WRITE or DSM as today; on the admin queue, a Fabrics AUTH_SEND. A Linux nvme-rdma host sends no inline data on the admin queue, so its AUTH_SEND data arrives by keyed SGL and needs the RDMA READ.

- [ ] **Step 1: Write the failing tests.**
  - `tests/auth.rs`, `auth_send_data_by_r2t`: send a Negotiate capsule with SGL type `TYPE_TRANSPORT_DATA_BLOCK`, length 72 and no in-capsule data. Expect an `R2T { offset: 0, length: 72 }`, send the bytes with `send_h2c_data(cid, ttag, 0, &msg, true)`, and expect a SUCCESS response. The next AUTH_RECEIVE then returns the Challenge.
  - `src/rdma/flow.rs`, `admin_queue_stages_keyed_auth_send`: on `flow_with(false, 16 * PAGE)`, a keyed AUTH_SEND of length 72 (`keyed_cmd(KEYED, ..)`, then `with_op(.., FABRICS, ..)`, then byte 4 set to `AUTH_SEND`) gets `Capsule::Repost`, one `PendingRead` of length 72, and `SlotState::Ready` after `on_read_done`. `admin_queue_never_stages_host_data` must still pass unchanged.

- [ ] **Step 2: Run, expect failures.** Run: `cargo test --test auth auth_send_data_by_r2t` and `cargo test --lib rdma::flow`

- [ ] **Step 3: Implement** the two predicates, passing `&sqe` at `flow.rs`'s two call sites.

- [ ] **Step 4: Run all the tests.** Run: `cargo test` and `cargo build --no-default-features` (expect PASS), then `cargo clippy --all-targets`.

- [ ] **Step 5: Commit** with the message `tcp, rdma: carry AUTH_SEND host data by R2T and keyed SGL`.

---

### Task 8: VM acceptance against nvmet, and the docs

**Files:**
- Create: `testing/run_dhchap.sh`, `testing/vmtest/iotgt_dhchap.sh`
- Modify: `docs/architecture.md`, `docs/usage.md`, `docs/nvmet-comparison.md`, `docs/nvmet-gap-analysis.md` (gap 1's current state), `CLAUDE.md` (module map: `auth` with the codec, `dhchap` and `auth_exec` with command execution)

- [ ] **Step 1: Write the VM test.**
  - `run_dhchap.sh` builds the release binary and runs the guest script, as `run_rdma_compare.sh` does.
  - The guest script (`# vmtest-requires: root nvme-cli`) sets up the same model twice:
    - kernel nvmet through configfs: a host entry with `dhchap_key` and `dhchap_hash`, linked into `allowed_hosts`;
    - iotgt from a JSON file in nvmetcli format, with the same values under `hosts[].dhchap`, started with `--config`.
  - The namespaces are loop devices, as in `iotgt_rdma_compare.sh`.
  - It runs over TCP on loopback, then over RDMA with rxe (`common/rxe.sh`), and runs each case against nvmet, then against iotgt:

| Case | Host | Expected, both targets |
|---|---|---|
| each of the four `(key, hash)` pairs of Task 2 | `--dhchap-secret=<key>` | connected; the namespace block device appears; `dd` reads 1 MiB |
| no secret (blktests nvme/041) | no `--dhchap-secret` | connect fails |
| wrong secret | `--dhchap-secret=<another key>` | connect fails |

  - For each case, compare the two runs on three things: `nvme connect`'s exit status; whether a controller for the NQN exists afterwards; and the dmesg lines between two markers written to `/dev/kmsg`. Keep only lines containing `qid 0:`, with the `nvme nvmeN: ` prefix removed.
  - On any difference, print both sides and end with `[dhchap] RESULT: FAIL`; otherwise end with `[dhchap] RESULT: PASS`.

- [ ] **Step 2: Run it.** Run: `testing/run_dhchap.sh`. Expected: `[dhchap] RESULT: PASS`. This also settles research open questions 4 (AUTH_SEND data paths) and 5 (the ATR bit position); record both in research §7.

- [ ] **Step 3: Update the docs.**
  - `architecture.md`: the authentication path. That covers the codec, the session on `AdminState`, the gate, the IO-queue Connect refusal, and teardown through the liveness verdict.
  - `usage.md`: `hosts[].dhchap` with an example, the defaults, and what stays refused until issue #4.
  - `nvmet-comparison.md`, one row each for the differences in effect now:
    - DH group only if offered;
    - a stalled exchange fails the controller;
    - no failure quirks;
    - `ctrl_key` without `key` refused;
    - IO-queue Connect before authentication refused;
    - S1 random for each Challenge (nvmet uses a global counter; the host doesn't check it).
  - The gap analysis: gap 1's current state, hash-only DH-HMAC-CHAP done (issue #3).
  - `CLAUDE.md`: the module map.

- [ ] **Step 4: Final checks.** Run: `cargo test`, `cargo clippy --all-targets`, `cargo fmt --check`, `cargo build --no-default-features` and `cargo +1.88.0 check --all-targets`. Expected: all clean.

- [ ] **Step 5: Commit** with the message `testing, docs: DH-HMAC-CHAP acceptance against nvmet, and its documentation`.
