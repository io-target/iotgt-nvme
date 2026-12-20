# Issue #4: FFDHE groups, controller authentication and re-authentication, implementation plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** iotgt serves every DH-HMAC-CHAP setting kernel nvmet serves: the five FFDHE groups, a controller key with R2 and Success2, and re-authentication with the host's current settings, changed on a running target by a new `SET_HOST_DHCHAP` control op. A stock Linux host gets the same results as with nvmet.

**Architecture:**

- The FFDHE arithmetic goes in a new pure module, `ffdhe`. R2, the session key and the augmented challenge join `dhchap`.
- Host settings move from a per-subsystem map to one copy-on-write `HostTable` per port (each nvmet port is its own process). Connect and every admin-queue Negotiate read it. `SET_HOST_DHCHAP` writes it.
- The exchange in `auth_exec` becomes async. Modular exponentiation for an FFDHE group runs on a small helper-thread pool (`offload`), and its result returns to the admin thread through the library's mailbox. The session is never borrowed across that await.
- IO queues are untouched: AUTH commands there stay refused.

**Tech Stack:**

- Rust 2024 at MSRV 1.88.
- New crate: `crypto-bigint` 0.7.12 (`BoxedMontyForm::pow_bounded_exp`; MSRV 1.87).
- New dev-dependency: `num-bigint` 0.4, for the independent cross-check only.
- `iotgt::uring::mailbox` (in the library since v0.1.0) carries offloaded results back.

**Spec:** the spec comment on [issue #4](https://github.com/io-target/iotgt-nvme/issues/4#issuecomment-7888098609), which argues from [auth-tls.md](auth-tls.md) §5.3, §6.1, §6.6, §6.9 and the issue #4 row of §6.10. The protocol facts come from [auth-tls-research.md](auth-tls-research.md) §1.4 to §1.11, §4.2, §4.4 and §4.6.

**Branch:** `auth/dhchap-ffdhe-bidi`, from `main`.

**Measured before planning** (release build, crypto-bigint 0.7.12, this dev box): one key pair plus one shared secret takes 1.3 ms for ffdhe2048, 2.3 ms for ffdhe3072, 7.9 ms for ffdhe4096, 12.5 ms for ffdhe6144 and 20.0 ms for ffdhe8192. That is over the spec's 10 ms threshold for the two largest groups, so Task 4 moves all FFDHE exponentiation off the admin thread. One path for every group keeps the exchange code simpler than a per-group split.

## Global Constraints

- MSRV stays **1.88**. Every new crate must pass `cargo +1.88.0 check --all-targets`.
- The codec stays sans-IO. `auth` may still name only `std`, `core`, `zerocopy` and `crc32c` (`tests/layering.rs`).
- **No secret** may appear in any log line, error message, panic message, `Debug` output or control-socket reply. Secrets are keys, controller keys, transformed keys, DH private exponents, shared secrets and session keys. No error message quotes a configured or requested DH-HMAC-CHAP value, not even a hash or group name.
- Every protocol error becomes an NVMe status or an in-band Failure1, never a panic. Nothing indexes or slices by a host-supplied length before checking it.
- The IO-queue command path (`io::execute` and the queue threads' receive and send loops) does not change. No authentication work runs on an IO queue thread.
- The session (`AdminState::auth`) is never borrowed across an `.await`.
- `crypto-bigint` is built with `opt-level = 3`, `debug-assertions = false` and `overflow-checks = false` in the dev and test profiles, through `[profile.dev.package.crypto-bigint]`; release already has them. Its constant-time code relies on those settings, and the suite would crawl without them. `num-bigint` gets `opt-level = 3` the same way.
- New public items need doc comments. Use `try_from` for narrowing casts.
- Wire and crypto values, verbatim from research §1:

  | Item | Value |
  |---|---|
  | DH group ids | 0 NULL, 1 ffdhe2048, 2 ffdhe3072, 3 ffdhe4096, 4 ffdhe6144, 5 ffdhe8192 |
  | Group names (config and `SET_HOST_DHCHAP`) | `null`, `ffdhe2048`, `ffdhe3072`, `ffdhe4096`, `ffdhe6144`, `ffdhe8192` |
  | Prime size p_size (bytes) | 256, 384, 512, 768, 1024 |
  | Private exponent bits: at least twice the group's security strength (NIST SP 800-56A Rev. 3, 5.6.1.1.1), rounded up to a power of two | 256, 256, 512, 512, 512 (security strengths 112, 128, 152, 176, 200) |
  | Generator | 2 |
  | Challenge | 16-byte header; C1 at 16; controller DH value at 16+hl; `dhgid` = group id, `dhvlen` = p_size |
  | Reply | 16-byte header; R1 at 16; C2 at 16+hl (zero when `cvalid` = 0); host DH value at 16+2·hl |
  | Success1 | 16-byte header, `rvalid` at byte 8; R2 at 16 when `rvalid` = 1 |
  | Shared secret | y^x mod p, big-endian, left-padded with zeros to p_size |
  | Ks | H(shared secret at p_size bytes), H the negotiated hash |
  | Ca | HMAC_H(Ks, C); Ca = C for the NULL group |
  | R1 | HMAC_H(T(Kh, hostnqn), Ca1 ‖ LE32(S1) ‖ LE16(T_ID) ‖ SC_C ‖ "HostHost" ‖ hostnqn ‖ 0x00 ‖ subsysnqn) |
  | R2 | HMAC_H(T(Kc, subsysnqn), Ca2 ‖ LE32(S2) ‖ LE16(T_ID) ‖ SC_C ‖ "Controller" ‖ subsysnqn ‖ 0x00 ‖ hostnqn) |
  | Host DH value accepted | exactly p_size bytes, and 1 < g^x < p−1 |
  | Longest messages | ffdhe8192 Challenge 1104 bytes, ffdhe8192 Reply 1168 bytes (SHA-512) |

- Failure reasons, in check order for a Reply:
  1. lengths: INCORRECT_PAYLOAD (6);
  2. a DH value with the NULL group: INCORRECT_PAYLOAD (6);
  3. with an FFDHE group, a missing, wrongly sized or out-of-range DH value: DHGROUP_UNUSABLE (5);
  4. hl not the digest length: FAILED (1);
  5. R1 wrong: FAILED (1);
  6. a controller challenge (cvalid = 1, S2 ≠ 0) without a controller key: FAILED (1).

  A configured group the host did not offer: DHGROUP_UNUSABLE (5), at Negotiate.
- Commit messages follow the repository's `area: summary` style, with **no Co-Authored-By or "Generated with" trailer**.

## Review Focus

1. **Another controller's admin command while a host runs ffdhe8192.** The admin thread must answer it right away, not after the DH work, since that is why the work moves off the thread. Pinned in Task 5 by `ffdhe_work_does_not_hold_up_other_controllers`.
2. **A host that disconnects while its DH work runs.** The target keeps serving and the next host authenticates. No panic, no stuck worker, and the late result is dropped. Pinned in Task 5 by `disconnect_during_dh_work_leaves_the_target_serving`.
3. **An AUTH_RECEIVE whose AL holds the header and C1 but not the DH value.** It is refused before any DH work, the step stays, and a retry with a large enough AL gets the Challenge. Pinned in Task 5 by `short_al_for_an_ffdhe_challenge_is_refused_first`.
4. **`SET_HOST_DHCHAP` between a host's Challenge and its Reply.** The running exchange finishes with the settings it started with; the change applies at the next Negotiate. Pinned in Task 7 by `settings_change_mid_exchange_applies_next_time`.
5. **A key pasted into `SET_HOST_DHCHAP` with a trailing newline or surrounding spaces**, as `nvme gen-dhchap-key` output often is. It is accepted as the trimmed key, as the config loader does. Pinned in Task 7 by `set_host_dhchap_trims_like_load`.

---

## File structure

| File | Responsibility | Task |
|---|---|---|
| `src/ffdhe.rs` (new) | `DhGroup`, the RFC 7919 primes, `DhKeyPair`, the host value check | 1 |
| `src/dhchap.rs` | `session_key`, `augmented_challenge`, `controller_response`; `HostAuth` gains `ctrl_key` and `dhgroup`, its key becomes optional; `with_attrs` | 2, 3, 5, 6 |
| `tests/dhchap_kat.rs`, `tests/fixtures/dhchap/*-ctrl-*.txt` (new) | R2 known answers from kernel nvmet | 2 |
| `testing/capture-dhchap-fixtures.sh`, `testing/vmtest/capture_dhchap_fixtures.sh` | capture with a controller secret | 2 |
| `src/subsystem.rs` | `HostTable`; `Subsystem` loses `host_auth` | 3 |
| `src/config.rs`, `src/nvmet.rs`, `src/target.rs`, `src/fabrics_exec.rs` | hosts from config to the port's table; Connect reads it | 3 |
| `src/offload.rs` (new) | the helper-thread pool and `run` | 4 |
| `src/auth_exec.rs`, `src/dispatch.rs`, `src/auth.rs` | async exchange, FFDHE, R2 and Success2, reload at Negotiate | 5, 6, 7 |
| `src/ctl.rs` | `SET_HOST_DHCHAP` | 7 |
| `tests/common/mod.rs`, `tests/auth.rs` | the host side (DH, C2, R2, Success2) and the wire tests | 5, 6, 7 |
| `testing/vmtest/iotgt_dhchap.sh` | VM cases against nvmet | 8 |

---

### Task 1: FFDHE arithmetic (`ffdhe`)

**Files:**
- Create: `src/ffdhe.rs`
- Modify: `src/lib.rs` (`pub mod ffdhe;`), `Cargo.toml` (`crypto-bigint = { version = "0.7.12", default-features = false, features = ["alloc"] }`; dev-dependency `num-bigint = "0.4"`; the profile overrides from Global Constraints)

**Interfaces:**
- Produces:
  - `pub enum DhGroup { Null, Ffdhe2048, Ffdhe3072, Ffdhe4096, Ffdhe6144, Ffdhe8192 }`, deriving `Clone, Copy, Debug, PartialEq, Eq, Default` (`Null` is the default). Its methods:
    - `from_id(u8) -> Option<DhGroup>`, `id(self) -> u8`
    - `from_name(&str) -> Option<DhGroup>`, `name(self) -> &'static str`
    - `prime_len(self) -> usize` (0 for `Null`)
    - `exponent_bits(self) -> u32` (0 for `Null`)
    - `pub(crate) fn prime(self) -> &'static [u8]` (empty for `Null`)
    - `check_peer(self, value: &[u8]) -> Result<(), DhError>`: the length and range checks alone, cheap, run before any exponentiation
  - `pub enum DhError { NullGroup, Length, Range, Random }`, implementing `Display` and `std::error::Error`. `Random` is a `fill_random` failure. No message carries input bytes.
  - `pub struct DhKeyPair`: private group, private exponent `Zeroizing<BoxedUint>`, public value `Vec<u8>`. A manual `Debug` prints the group only. Its methods:
    - `generate(group: DhGroup) -> Result<DhKeyPair, DhError>`; `NullGroup` for `Null`
    - `group(&self) -> DhGroup`
    - `public_value(&self) -> &[u8]`, p_size bytes
    - `shared_secret(&self, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, DhError>`, p_size bytes, after `check_peer`
  - `DhKeyPair` and `Zeroizing<Vec<u8>>` are `Send`, because Task 4 moves them to a helper thread.

- [ ] **Step 1: Write the failing unit tests** in `src/ffdhe.rs`'s `mod tests`. The digests are SHA-256 over the prime bytes of RFC 7919, Appendix A:

```rust
#[test]
fn primes_are_rfc_7919s() {
    for (group, len, sha256) in [
        (DhGroup::Ffdhe2048, 256, "9cd3b7f336872f46c09428d1bbc19877a4d440512cda8d1c1cf0cd6e33698966"),
        (DhGroup::Ffdhe3072, 384, "0eaf67db3a839156d5013494a5318a772b5697d270d721f37f092efc69ea5a17"),
        (DhGroup::Ffdhe4096, 512, "4648414224ac881b3d0dc59b466f96d06a558278776807797ecf1f66ff397b3e"),
        (DhGroup::Ffdhe6144, 768, "227ac9066b3ddd9e193670cda2388fa884f65ba0cf98b742d1fe77a6687c79c7"),
        (DhGroup::Ffdhe8192, 1024, "770b14efaf6f049929c523113b3fa99a8d11dab1b18af3609590122075d19833"),
    ] {
        let p = group.prime();
        assert_eq!((p.len(), group.prime_len()), (len, len));
        assert!(p[..8].iter().chain(&p[len - 8..]).all(|&b| b == 0xff), "RFC 7919 shape");
        assert_eq!(hex(&Sha256::digest(p)), sha256);
    }
}

#[test]
fn group_ids_names_and_sizes() {
    use DhGroup::*;
    for (g, id, name, len, bits) in [
        (Null, 0, "null", 0, 0),
        (Ffdhe2048, 1, "ffdhe2048", 256, 256),
        (Ffdhe3072, 2, "ffdhe3072", 384, 256),
        (Ffdhe4096, 3, "ffdhe4096", 512, 512),
        (Ffdhe6144, 4, "ffdhe6144", 768, 512),
        (Ffdhe8192, 5, "ffdhe8192", 1024, 512),
    ] {
        assert_eq!((g.id(), g.name(), g.prime_len(), g.exponent_bits()), (id, name, len, bits));
        assert_eq!((DhGroup::from_id(id), DhGroup::from_name(name)), (Some(g), Some(g)));
    }
    assert_eq!((DhGroup::from_id(6), DhGroup::from_name("ffdhe1024")), (None, None));
}

#[test]
fn key_pair_and_shared_secret_match_num_bigint() {
    // For every FFDHE group: two key pairs a and b.
    // a.public_value() == pad(2^xa mod p), computed with num-bigint;
    // a.shared_secret(b.public_value()) == b.shared_secret(a.public_value()) == pad(yb^xa mod p).
}

#[test]
fn shared_secret_keeps_leading_zeros() {
    // ffdhe2048: draw key pairs until num-bigint's yb^xa mod p is shorter than 256 bytes
    // (expected within about 256 draws; give up at 4096).
    // shared_secret returns 256 bytes, out[0] == 0, and it equals the left-padded value.
}

#[test]
fn bad_peer_values_are_refused() {
    // For ffdhe2048: 255 bytes and 257 bytes -> Length; the values 0, 1, p-1, p and 2^2048-1,
    // each as 256 bytes -> Range; 2 and p-2 -> Ok, from both check_peer and shared_secret.
}

#[test]
fn private_exponent_is_bounded() {
    // For each group: xa's bit length <= exponent_bits(), and xa >= 2.
}

#[test]
#[ignore = "timing; run with --release -- --ignored"]
fn dh_cost() {
    // Print generate + shared_secret wall time per group, averaged over 5 runs.
}
```

- [ ] **Step 2: Run them to see them fail.** Run: `cargo test --lib ffdhe`. Expected: compile errors, since `DhGroup` is not defined.

- [ ] **Step 3: Implement `src/ffdhe.rs`.**
  - The primes are `&[u8; N]` byte-string constants holding the RFC 7919 primes (Appendix A.1 to A.5), written as `\xNN` escapes, 16 bytes a line, with a `\` line continuation at the end of each line.
  - The exponent is `exponent_bits / 8` random bytes from `dhchap::fill_random`, drawn again while it is below 2. It sits in a `BoxedUint` at the prime's width.
  - Montgomery parameters come from `BoxedMontyParams::new_vartime`: the prime is public. Exponentiation is `pow_bounded_exp(&x, exponent_bits)`.
  - Output is `to_be_bytes` left-padded to p_size.
  - `check_peer` compares big-endian byte strings: `y > 1`, and `y < p - 1`, where `p - 1` is the prime with its last byte decremented (it ends in 0xff).

- [ ] **Step 4: Run the tests.** Run: `cargo test --lib ffdhe`, then `cargo test --release --lib ffdhe -- --ignored --nocapture dh_cost`. Expected: all pass, and the cost line for ffdhe8192 is within a factor of two of the 20 ms above. Note the numbers for the PR.

- [ ] **Step 5: Commit** with the message `ffdhe: RFC 7919 groups, key pairs and shared secrets`.

---

### Task 2: R2, the session key, and the bidirectional known answers

**Files:**
- Modify: `src/dhchap.rs`, `tests/dhchap_kat.rs`, `testing/capture-dhchap-fixtures.sh`, `testing/vmtest/capture_dhchap_fixtures.sh`
- Create: `tests/fixtures/dhchap/sha256-xx00-ctrl-xx01.txt`, `tests/fixtures/dhchap/sha512-xx03-ctrl-xx02.txt` (captured)

**Interfaces:**
- Consumes: nothing from Task 1; this task can run before it.
- Produces, in `dhchap`:
  - `pub fn session_key(hash: HashId, shared_secret: &[u8]) -> Zeroizing<Vec<u8>>`, which is Ks = H(shared_secret).
  - `pub fn augmented_challenge(hash: HashId, session_key: &[u8], challenge: &[u8]) -> Zeroizing<Vec<u8>>`, which is Ca = HMAC_H(Ks, C).
  - `pub fn controller_response(hash: HashId, key: &[u8], t: &Transcript<'_>) -> Vec<u8>`, which is R2. The key is T(Kc, subsysnqn), which the caller gets from `transform_key(ctrl_key, subsysnqn)`. `t.challenge` is Ca2 (C2 for the NULL group), and `t.seqnum` is S2.
  - `response_input` takes the role label and builds `"HostHost" ‖ hostnqn ‖ 0 ‖ subsysnqn` for R1, or `"Controller" ‖ subsysnqn ‖ 0 ‖ hostnqn` for R2.

- [ ] **Step 1: Capture the fixtures.**
  - Extend `capture` in the guest script to `capture NAME KEY HASH [CTRL_KEY]`. With a CTRL_KEY it writes `dhchap_ctrl_key` in configfs, passes `--dhchap-ctrl-secret=CTRL_KEY` to `nvme connect`, and adds a `ctrl_secret <CTRL_KEY>` line to the fixture after `secret`.
  - Add `capture sha256-xx00-ctrl-xx01 "$XX00" "hmac(sha256)" "$XX01"` and `capture sha512-xx03-ctrl-xx02 "$XX03" "hmac(sha512)" "$XX02"`.
  - Run: `testing/capture-dhchap-fixtures.sh`. Expected: `[capture] RESULT: PASS` and the two new files. The existing four come out byte-identical apart from their random values. Keep the old files; commit only the two new ones.

- [ ] **Step 2: Write the failing tests.**
  - In `tests/dhchap_kat.rs`, `kernel_bidirectional_exchanges_verify`. For each fixture with a `ctrl_secret`:
    - the Reply has `cvalid` = 1 and S2 ≠ 0;
    - Success1 has `rvalid` = 1;
    - its R2 equals `controller_response(hash, &transform_key(&ctrl, subsysnqn), &Transcript { challenge: C2, seqnum: S2, t_id, sc_c: 0, hostnqn, subsysnqn })`;
    - the third AUTH_SEND in `h2c` is a Success2 with the same t_id. `auth_sends` returns all AUTH_SEND payloads in order.

    The existing `kernel_exchanges_decode_and_verify` must still pass for all six fixtures.
  - In `src/dhchap.rs`'s `mod tests`:
    - `session_key_is_the_plain_hash`: `session_key(Sha384, b"abc")` equals the FIPS 180-2 vector `cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7`.
    - `augmented_challenge_is_hmac_under_ks`: it equals `hmac(hash, ks, &[c])` for each hash.
    - `r2_swaps_the_role_and_nqns`: R2 differs from R1 for the same transcript and key.

- [ ] **Step 3: Run them to see them fail.** Run: `cargo test --test dhchap_kat` and `cargo test --lib dhchap`. Expected: compile errors, since `controller_response` is missing.

- [ ] **Step 4: Implement the three functions** in `src/dhchap.rs`, using `sha2::Digest` for H. Ks and Ca stay in `Zeroizing`.

- [ ] **Step 5: Run the tests.** Same commands. Expected: pass.

- [ ] **Step 6: Commit** with the message `dhchap: controller response, session key and augmented challenge`.

---

### Task 3: One host table per port

**Files:**
- Modify: `src/dhchap.rs`, `src/subsystem.rs`, `src/config.rs`, `src/nvmet.rs`, `src/target.rs`, `src/fabrics_exec.rs`, `src/testutil.rs`, `src/rdma/target.rs` and `src/tcp/connection.rs` (their test `PortConfig`s), `tests/common/mod.rs`, `tests/auth.rs`

**Interfaces:**
- Consumes: `ffdhe::DhGroup`.
- Produces:
  - `dhchap::Secret` derives `Clone`.
  - `pub struct HostAuth { pub key: Option<Secret>, pub ctrl_key: Option<Secret>, pub hash: HashId, pub dhgroup: DhGroup }`, deriving `Clone, Debug`. `Default` is written by hand, since `HashId` has none: no keys, SHA-256 and `Null`.
  - `HostAuth::new(key: &str, hash: HashId) -> Result<HostAuth, String>` is kept: key set, no controller key, `Null`.
  - `HostAuth::with_attrs(&self, attrs: &BTreeMap<String, String>) -> Result<HostAuth, String>`. Each of `key`, `ctrl_key`, `hash` and `dhgroup` that is present replaces the current value. Values are trimmed. An empty value clears a secret, or returns `hash` or `dhgroup` to the default. Messages name the attribute and never quote the value:
    - `dhchap key: <SecretError>`
    - `dhchap ctrl_key: <SecretError>`
    - `dhchap hash is not one of hmac(sha256), hmac(sha384), hmac(sha512)`
    - `dhchap dhgroup is not one of null, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192`
  - `HostAuth::from_attrs(attrs) -> Result<HostAttrs, String>` is `HostAuth::default().with_attrs(attrs)` plus the `unsupported` reasons. `HostAttrs { pub auth: HostAuth, pub unsupported: Option<String> }`. The reasons are:
    - `dhchap ctrl_key without key`: permanent;
    - the two issue #3 "not supported yet" reasons: they stay until Task 5 (FFDHE) and Task 6 (controller key).
  - `subsystem::HostTable`, holding `RwLock<Arc<BTreeMap<String, Arc<HostAuth>>>>`. Its methods:
    - `new(BTreeMap<String, Arc<HostAuth>>) -> HostTable`
    - `get(&self, hostnqn: &str) -> Option<Arc<HostAuth>>`
    - `update(&self, hostnqn: &str, change: impl FnOnce(&HostAuth) -> Result<HostAuth, String>) -> Result<Arc<HostAuth>, String>`. It copies the map, swaps it in under the write lock, and refuses an NQN with no entry with `no host entry for this hostnqn`.
  - `PortConfig.hosts: HostTable`.
  - `NvmeConfig.hosts: BTreeMap<String, Arc<HostAuth>>`: every `hosts[]` entry, keyed or not. `nvmet::NvmetTarget` gains the same `hosts` field, which `apply_file` copies over.
  - `SubsystemConfig.host_auth`, `Subsystem::host_auth` and the `Subsystem::new` parameter are removed, along with the config check that `host_auth` is a subset of `allowed_hosts`.

- [ ] **Step 1: Write the failing tests.**
  - `dhchap` unit tests:
    - `with_attrs_changes_only_what_is_named`
    - `with_attrs_empty_clears_and_resets`
    - `with_attrs_errors_never_quote_the_value`: feed each attribute the value `DHHC-1:00:not-a-key-SECRETMARK:`, and assert no error contains `SECRETMARK`.
    - Update the issue #3 tests to the new `HostAttrs` shape.
  - `nvmet` unit tests:
    - `every_host_entry_reaches_the_table`: the hosts are a keyed one, a keyless one with `hash` set, and one linked nowhere. All three are in `NvmetTarget.hosts`, and the keyless entry keeps its hash.
    - The issue #3 tests that read `subsystems[0].host_auth` read `hosts` instead. Their refusal expectations are unchanged.
  - Wire tests in `tests/auth.rs`:
    - `keyed_host_on_an_open_subsystem_is_not_asked`: the host table has a key for `HOSTNQN`, and the subsystem has `allow_any_host` on. Connect succeeds without ATR.
    - The existing tests run unchanged, through `restricted_target`, which now fills `config.proto.hosts`.

- [ ] **Step 2: Run them to see them fail.** Run: `cargo test`. Expected: compile errors.

- [ ] **Step 3: Implement.**
  - Connect challenges a host only when `!subsys.allow_any_host`, the host passed `admits`, and `ctx.port.hosts.get(hostnqn)` has `key.is_some()`.
  - `Session::new` keeps taking `Arc<HostAuth>`. Its R1 key is `host.key`, which Connect guaranteed to be set; `check_reply` answers FAILED if it is not.
  - `apply_file` sets `cfg.proto.hosts` from the port's `NvmetTarget`.

- [ ] **Step 4: Run the tests.** Run: `cargo test`. Expected: all pass.

- [ ] **Step 5: Commit** with the message `subsystem: one DH-HMAC-CHAP host table per port`.

---

### Task 4: Running work off the admin thread (`offload`)

**Files:**
- Create: `src/offload.rs`
- Modify: `src/lib.rs` (`pub(crate) mod offload;`)

**Interfaces:**
- Produces:
  - `pub(crate) async fn run<T, F>(job: F) -> std::io::Result<T> where F: FnOnce() -> T + Send + 'static, T: Send + 'static`. It runs `job` on a pool thread and awaits the result on the caller's ring through an `iotgt::uring::mailbox::mailbox::<std::thread::Result<T>>()`.
  - A job that panics yields `Err(io::Error::other("offloaded job panicked"))`. The worker catches it with `catch_unwind`, so it always sends, and the awaiting mailbox never hangs.
  - Dropping the future before the result arrives drops the mailbox. The worker's `send` then fails, and the result (with any `Zeroizing` content) is dropped on the worker.
- The pool:
  - It starts on first use: `min(available_parallelism, 4)` threads named `iotgt-offload`, fed by a `std::sync::mpsc` channel in a `OnceLock`. Its threads live as long as the process.
  - It starts on first use rather than at load, so it never exists before `fork_per_port`.

- [ ] **Step 1: Write the failing unit tests** in `src/offload.rs`, each on `iotgt::uring::runtime::QueueRuntime::new(RingConfig::default())?.block_on(...)`:
  - `job_runs_on_another_thread_and_returns`: the result comes back, and the job's `thread::current().id()` is not the caller's.
  - `panicking_job_is_an_error`
  - `many_jobs_all_complete`: 16 sequential jobs, each returning its index.

- [ ] **Step 2: Run them to see them fail.** Run: `cargo test --lib offload`. Expected: compile errors.

- [ ] **Step 3: Implement `run` and the pool.**

- [ ] **Step 4: Run the tests.** Same command. Expected: pass.

- [ ] **Step 5: Commit** with the message `offload: run blocking work on helper threads, await it on the ring`.

---

### Task 5: FFDHE in the exchange

**Files:**
- Modify: `src/auth_exec.rs`, `src/dispatch.rs`, `src/fabrics_exec.rs`, `src/auth.rs`, `src/dhchap.rs` (drop the FFDHE refusal), `tests/common/mod.rs`, `tests/auth.rs`

**Interfaces:**
- Consumes: `DhGroup`, `DhKeyPair`, `DhGroup::check_peer` (Task 1); `session_key` and `augmented_challenge` (Task 2); `HostAuth.dhgroup` (Task 3); `offload::run` (Task 4).
- Produces:
  - `auth_exec::send` and `auth_exec::receive` become `pub(crate) async fn`, with the same parameters and `Outcome`. `dispatch::execute` routes fctype `AUTH_SEND` and `AUTH_RECEIVE` to them with `.await`; `fabrics_exec::execute` loses those two arms and stays synchronous.
  - `auth::DHGROUP_FFDHE2048` to `auth::DHGROUP_FFDHE8192` (1 to 5), beside `DHGROUP_NULL`.
  - In `Session`:
    - `group: DhGroup`, the negotiated group;
    - `dh: Option<DhKeyPair>`, from the Challenge to the Reply;
    - `session_key: Option<Zeroizing<Vec<u8>>>`, from the Reply to Success1;
    - `jobs: u32`;
    - `Step::Busy(u32)`, set while job N runs;
    - `fn start_job(&mut self) -> u32`, which bumps `jobs`, sets `Busy(jobs)` and returns it;
    - `fn owns_job(&self, job: u32) -> bool`, whether the step is still `Busy(job)`. A handler checks it after the await and drops the result when it is false.

    `clear_exchange(&mut self)` empties C1, `dh` and `session_key`. A new Negotiate, `refuse`, `out_of_turn`, the Failure1 path, the deadline rewind and Success2 all call it.
  - Test host, in `tests/common/mod.rs`:
    - `pub struct HostExchange<'a> { pub key: &'a str, pub ctrl_key: Option<&'a str>, pub t_id: u16, pub hashes: &'a [u8], pub groups: &'a [u8] }`. The `ctrl_key` field is used from Task 6 on.
    - `pub enum ExchangeResult { Authenticated { challenge: Vec<u8>, success1: Vec<u8> }, Failure1 { reason: u8 }, ControllerRejected }`, deriving `Debug`.
    - `Client::run_exchange(&mut self, ex: &HostExchange) -> ExchangeResult`. It reads the Challenge's `dhgid`. For an FFDHE group it makes a `DhKeyPair`, computes Ks and Ca1, and puts its public value in the Reply.
    - `pub fn reply_msg_dh(t_id: u16, r1: &[u8], c2: &[u8], cvalid: u8, seqnum: u32, dh_value: &[u8]) -> Vec<u8>`, for hostile values.

- [ ] **Step 1: Write the failing tests.**
  - Wire tests in `tests/auth.rs`, each against a target whose host entry has the named group:
    - `authenticates_with_each_ffdhe_group`: all five groups with SHA-256, and ffdhe2048 with SHA-384 and with SHA-512. The host offers hashes 1 to 3 and groups 0 to 5. The result is `Authenticated`, the Challenge's `dhgid` is the group id and its `dhvlen` is p_size, and Identify succeeds afterwards.
    - `each_exchange_has_a_fresh_controller_key_pair`: with ffdhe2048, authenticate, then re-authenticate on the same controller. The two Challenges carry different controller DH values.
    - `configured_group_not_offered_is_dhgroup_unusable`: the target uses ffdhe3072 and the host offers 0 and 1. The result is `Failure1 { reason: 5 }`.
    - `bad_host_dh_values_are_dhgroup_unusable`: with ffdhe2048, on a fresh connection each, the Reply carries one of: no DH value; 255 bytes; 256 bytes of value 0, 1, p−1 or p. Each ends in `Failure1 { reason: 5 }`.
    - The existing `exchange_failures_are_reported_in_band` keeps its NULL-group case: a DH value with group NULL is INCORRECT_PAYLOAD.
    - Review Focus 1, `ffdhe_work_does_not_hold_up_other_controllers`:
      - controller A's host has ffdhe8192, and controller B is a plain connected admin queue;
      - A sends AUTH_RECEIVE for its Challenge without reading the response;
      - B sends a Keep Alive and reads its completion;
      - only then does A read its Challenge, which must be a valid Challenge.
    - Review Focus 2, `disconnect_during_dh_work_leaves_the_target_serving`: an ffdhe8192 host sends AUTH_RECEIVE for its Challenge and closes the socket at once. Fifty milliseconds later, a new connection authenticates with ffdhe2048.
    - Review Focus 3, `short_al_for_an_ffdhe_challenge_is_refused_first`: with ffdhe2048 and SHA-256, AUTH_RECEIVE with AL = 16 + 32 completes with an error status. The next AUTH_RECEIVE with AL = 4096 returns the Challenge.
  - Unit tests in `auth_exec`:
    - `messages_during_dh_work_fail_the_session`: put a session in `Step::Busy(1)`. A Negotiate, a Reply and an AUTH_RECEIVE each leave it failed with INCORRECT_MESSAGE or FAILED.
    - `stale_dh_result_is_dropped`: on an authenticated session, `start_job()` returns 1. Run `auth_ended` past the deadline, which rewinds the session to `Negotiate`. Then `owns_job(1)` is false.

    Existing unit tests that call a handler which is now async poll it once with `std::task::Waker::noop()`. A NULL-group or refused command never awaits.
  - In `dhchap`, `ffdhe_groups_load_with_a_key`: the FFDHE "not supported yet" reason is gone.

- [ ] **Step 2: Run them to see them fail.** Run: `cargo test --test auth` and `cargo test --lib auth_exec`. Expected: failures and compile errors.

- [ ] **Step 3: Implement.**
  - **Negotiate** sets `hash` as before, and sets `group` to `host.dhgroup` if its id is offered, otherwise DHGROUP_UNUSABLE.
  - **Challenge**, on AUTH_RECEIVE:
    1. check AL against 16 + hl + `group.prime_len()` first;
    2. for FFDHE: set `Step::Busy(n)`, release the borrow, and await `offload::run(move || DhKeyPair::generate(group))`;
    3. borrow again. If the step is no longer `Busy(n)`, complete with INVALID_FIELD|DNR. On a generate or offload error, return to `Step::Challenge` with INTERNAL, as a random failure does today. Otherwise build the Challenge with `dhgid`, `dhvlen` and the public value.
  - **Reply**, on AUTH_SEND:
    1. run the checks of Global Constraints 1 to 4 without awaiting; check 3 is `check_peer`;
    2. for FFDHE: take `dh`, set `Busy(n)`, release the borrow, and await `offload::run(move || dh.shared_secret(&peer))`;
    3. borrow again. If stale, drop the result, and the command completes SUCCESS with its outcome in-band. Otherwise Ks = `session_key`, Ca1 = `augmented_challenge(C1)`, and verify R1 over Ca1.
    4. The NULL group stays synchronous end to end.
  - **While `Busy`**, every AUTH_SEND (a Negotiate included) and every AUTH_RECEIVE is out of turn. That fails the session, so at most one job per session is ever in flight.
  - **Limits:** update the `ADMIN_DATA_MAX` const assertion to the longest Challenge and Reply in Global Constraints.
  - Remove the FFDHE "not supported yet" reason from `from_attrs`.

- [ ] **Step 4: Run the tests.** Run: `cargo test`. Expected: all pass.

- [ ] **Step 5: Commit** with the message `auth: FFDHE groups, with the DH work off the admin thread`.

---

### Task 6: Controller authentication (R2 and Success2)

**Files:**
- Modify: `src/auth_exec.rs`, `src/dhchap.rs` (drop the controller-key refusal), `tests/common/mod.rs`, `tests/auth.rs`

**Interfaces:**
- Consumes: `controller_response`, `augmented_challenge` and `transform_key` (Task 2); `HostAuth.ctrl_key` (Task 3); `HostExchange.ctrl_key` and `ExchangeResult` (Task 5).
- Produces:
  - In `Session`, `host_challenge: Option<(u32, Zeroizing<Vec<u8>>)>`: S2 and Ca2, from the Reply to Success1. Also `success2_due: bool`.
  - `respond` takes the host and subsystem NQNs, for R2.
  - The test host with `ctrl_key`:
    - it sends `cvalid` = 1, a random C2 and S2 = 0x5EED;
    - it checks R2 with `transform_key(ctrl_key, NQN)`;
    - it sends Success2 when R2 is right and returns `Authenticated`;
    - it sends Failure2 (reason FAILED) when R2 is wrong and returns `ControllerRejected`.

- [ ] **Step 1: Write the failing wire tests** in `tests/auth.rs`:
  - `bidirectional_authentication_succeeds`: with the NULL group and with ffdhe2048, the target holds a key and a ctrl_key. The result is `Authenticated`, and Success1 has `rvalid` = 1.
  - `host_only_exchange_with_a_controller_key_succeeds`: the target holds a ctrl_key and the host sends no C2. The result is `Authenticated` with `rvalid` = 0.
  - `controller_challenge_without_a_controller_key_fails`: `Failure1 { reason: 1 }`.
  - `wrong_controller_key_ends_the_controller`: the host checks R2 with another key, gets `ControllerRejected`, and the connection is `closed_within(2 s)`.
  - `admin_gate_stays_closed_until_success2`: the host stops after fetching Success1. Identify completes with AUTH_REQUIRED, and an IO-queue Connect is refused. After Success2, both succeed.
  - `missing_success2_ends_the_controller_at_the_connect_deadline`: KATO 1 s, and the host never sends Success2. The connection is `closed_within(3 s)`.
  - `success1_with_r2_needs_room_for_it`: AL = 16 completes with INVALID_FIELD|DNR, and AL = 4096 then returns R2.
  - Also, in `dhchap`, `ctrl_key_with_key_loads`: only the lone-ctrl_key reason is left.

- [ ] **Step 2: Run them to see them fail.** Run: `cargo test --test auth`. Expected: the new tests fail.

- [ ] **Step 3: Implement.**
  - **Reply.** After R1 verifies, a Reply with `cvalid` = 1 and S2 ≠ 0 needs `host.ctrl_key`, else FAILED. With the key, save S2 and Ca2: `augmented_challenge(Ks, C2)` for FFDHE, or C2 itself for NULL. On success, a session not yet authenticated with a host challenge sets `success2_due` and does not set `authenticated`; one without a host challenge sets `authenticated` as today.
  - **Success1.** With a host challenge: `rvalid` = 1, followed by R2 over `Transcript { challenge: Ca2, seqnum: S2, t_id, sc_c: 0, hostnqn, subsysnqn }`, then drop Ca2. AL must hold 16 + hl. The deadline is cleared only when `!success2_due`.
  - **Success2.** A Success2 with the right t_id while `success2_due` sets `authenticated`, clears `success2_due` and the deadline, and logs one info line, "host and controller authenticated". `take_host_message`'s `mirror_gate` then opens the IO gate.
  - Remove the controller-key "not supported yet" reason from `from_attrs`. Keep `dhchap ctrl_key without key`.

- [ ] **Step 4: Run the tests.** Run: `cargo test`. Expected: all pass.

- [ ] **Step 5: Commit** with the message `auth: controller authentication with R2 and Success2`.

---

### Task 7: Re-authentication with current settings, and `SET_HOST_DHCHAP`

**Files:**
- Modify: `src/auth_exec.rs`, `src/ctl.rs`, `tests/common/mod.rs`, `tests/auth.rs`

**Interfaces:**
- Consumes: `HostTable::get` and `HostTable::update`, and `HostAuth::with_attrs` (Task 3).
- Produces:
  - `Session::reload(&mut self, current: Option<Arc<HostAuth>>)`, called on every Negotiate before hash and group selection. It replaces `host` when `current` has a key, and otherwise keeps the old settings (research §1.11). `take_host_message` passes `ctx.port.hosts.get(hostnqn)`.
  - `NvmeRequest::SET_HOST_DHCHAP { hostnqn: String, key: Option<String>, ctrl_key: Option<String>, hash: Option<String>, dhgroup: Option<String> }`, added to `OPS`.
  - The reply: `{"hostnqn": …, "key": bool, "ctrl_key": bool, "hash": "hmac(sha256)", "dhgroup": "null"}`.
  - A request for this op that fails to parse is answered with this exact text, and never the serde error: `bad request: SET_HOST_DHCHAP takes "hostnqn" and optional strings "key", "ctrl_key", "hash" and "dhgroup"`.
  - On success, one info line: `host DH-HMAC-CHAP settings changed`, with `hostnqn` and `fields` (the names that were present, comma-joined).
  - Test support: `auth_target_with_ctl(hosts: BTreeMap<String, Arc<HostAuth>>) -> (SocketAddr, PathBuf)`, which is `restricted_target` with a control socket. The `ctl(socket, request) -> serde_json::Value` helper moves from `tests/control.rs` into `tests/common`.

- [ ] **Step 1: Write the failing tests** in `tests/auth.rs`:
  - `set_host_dhchap_reports_state_without_keys`: set a key and a ctrl_key. The reply's `key` and `ctrl_key` are true, and its text contains no `DHHC`.
  - `set_host_dhchap_refuses_bad_values_and_changes_nothing`. Each of these is refused:
    - a key with a bad CRC;
    - hash `hmac(md5)`;
    - dhgroup `ffdhe1024`;
    - a ctrl_key with key `""`;
    - an unknown hostnqn;
    - a request with a good key and a bad hash.

    Each message names its field and contains no request value. A new controller then authenticates with the original key.
  - `set_host_dhchap_parse_errors_echo_nothing`: `"key": ["DHHC-1:…"]` and an unknown field `"keyy": "DHHC-1:…"`. Each reply is the fixed text.
  - `reauthentication_uses_the_new_key_hash_and_group`:
    1. authenticate with key A on SHA-256 and NULL;
    2. `SET_HOST_DHCHAP` key B, hash `hmac(sha512)` and dhgroup `ffdhe2048`;
    3. re-authenticate with B, offering everything: the Challenge has `hashid` 3 and `dhgid` 1, and the result is `Authenticated`;
    4. a further re-authentication with A gets `Failure1 { reason: 1 }`, and the connection closes.
  - `cleared_key_keeps_the_live_controller_and_frees_new_connects`: set key `""`. The live controller re-authenticates with its old key, and a new Connect gets no ATR.
  - `added_key_challenges_the_next_connect`: the host starts keyless. After `SET_HOST_DHCHAP` sets a key, a new Connect has ATR, and the existing controller's Identify still succeeds.
  - Review Focus 4, `settings_change_mid_exchange_applies_next_time`: fetch the Challenge with key A, set key B, and Reply with A: `Authenticated`. A new Negotiate then needs B.
  - Review Focus 5, `set_host_dhchap_trims_like_load`: key `"  <XX01>\n"` is accepted, and the host authenticates with XX01.
  - In `ctl`, the existing `OPS` test now covers `SET_HOST_DHCHAP`.

- [ ] **Step 2: Run them to see them fail.** Run: `cargo test --test auth`. Expected: the new tests fail.

- [ ] **Step 3: Implement.**
  - `SET_HOST_DHCHAP` turns the present fields into an attribute map. It calls `port.hosts.update(hostnqn, |cur| …)` with `cur.with_attrs(&map)`, then refuses a result with a ctrl_key and no key (`dhchap ctrl_key without key`).
  - Connect and Negotiate read the table, so nothing needs notifying.
  - Update `docs/usage.md`'s control-op list in this task, since the op is user-facing.

- [ ] **Step 4: Run the tests.** Run: `cargo test`. Expected: all pass.

- [ ] **Step 5: Commit** with the message `ctl, auth: SET_HOST_DHCHAP, and re-authentication with current settings`.

---

### Task 8: VM acceptance against nvmet, and the docs

**Files:**
- Modify: `testing/vmtest/iotgt_dhchap.sh`, `testing/run_dhchap.sh` (only if the guest needs new inputs), `docs/architecture.md`, `docs/usage.md`, `docs/nvmet-comparison.md`, `docs/nvmet-gap-analysis.md`, `docs/roadmap.md`, `docs/design/auth-tls.md` (§5.3 table, §6.1, §6.10), `docs/design/auth-tls-research.md` (§7: open question 9, and the cost measurements), `CLAUDE.md` (module map: `ffdhe` with `dhchap`; `offload`)

- [ ] **Step 1: Extend the VM test.**
  - Model: hosts 4 to 8 each hold `XX00`/SHA-256 with dhgroup ffdhe2048 to ffdhe8192. Host 9 holds key `XX00`, ctrl_key `XX01`, SHA-384 and ffdhe2048. Both nvmet (configfs) and iotgt (the JSON file) get them.
  - New cases, run on TCP and on rxe, against nvmet and then against iotgt, compared as the issue #3 cases are:

| Case | Host | Expected, both targets |
|---|---|---|
| `ffdhe2048` to `ffdhe8192` | host 4 to 8, `--dhchap-secret=XX00` | connected, `dd` reads 1 MiB |
| `bidi` | host 9, `--dhchap-secret=XX00 --dhchap-ctrl-secret=XX01` | connected; the log has `qid 0: controller authenticated` |
| `hostonly` | host 9, `--dhchap-secret=XX00` only (nvme/044 step 1) | connected |
| `wrongctrl` | host 9, `--dhchap-ctrl-secret=XX00` (nvme/044 step 2) | refused; `controller authentication failed` |
| `invalidctrl` | host 9, ctrl secret `DHHC-1:00:Jc/My1o0qtLCWRp+sHhAVafdfaS7YQOMYhk9zSmlatobqB8C:` | the same outcome on both; record whether the connect fails before any `qid 0:` line (a local refusal) |
| `rotate` | host 0 connected. The target key changes to `XX01`: configfs on nvmet, `iotgt-nvme ctl --socket … '{"op":"SET_HOST_DHCHAP",…}'` on iotgt. Then `XX01` is written to the host's sysfs `dhchap_secret` | re-authenticated; `dd` still reads |
| `nvme045` | host 9 connected bidirectionally. Re-authenticate with the same keys. Change the target's hash to `hmac(sha512)` and its group to ffdhe3072, then set new key and ctrl_key on both sides (`XX02`, `XX03`), and re-authenticate | each step's log lines match; `dd` reads at the end |

- [ ] **Step 2: Run it.** Run: `testing/run_dhchap.sh`. Expected: `[dhchap] RESULT: PASS`. Record the `invalidctrl` outcome as research open question 9's answer.

- [ ] **Step 3: Update the docs.**
  - `architecture.md`:
    - the FFDHE path and `offload`;
    - the per-port host table;
    - reload at Negotiate;
    - R2 and Success2 gating.
  - `usage.md`:
    - `hosts[].dhchap` with `ctrl_key` and `dhgroup`;
    - `SET_HOST_DHCHAP` with an example, its reply, and the per-port socket for multi-port files (`<socket>.port<id>`).
  - `nvmet-comparison.md`:
    - replace the "until issue #4" row: AUTH on IO queues stays refused (pre-6.16 hosts log one warning per IO queue on re-authentication);
    - new rows: a fresh DH key pair per exchange; the group only if offered; Failure1 at the Reply for a controller challenge without a ctrl_key (nvmet sends Failure1 in place of Success1); `SET_HOST_DHCHAP` in place of configfs writes, one table per port process.
  - `auth-tls.md`:
    - §6.1: the refusals now gone;
    - §6.10: issue #4 done;
    - §5.3: the IO-queue row.
  - Research §7: question 9's answer and the Task 1 cost numbers.
  - `nvmet-gap-analysis.md` and `roadmap.md`: gap 1's state. DH-HMAC-CHAP is complete apart from secure concatenation (issue #7).
  - `CLAUDE.md`: the module map.

- [ ] **Step 4: Final checks.** Run: `cargo test`, `cargo clippy --all-targets`, `cargo fmt --check`, `cargo build --no-default-features` and `cargo +1.88.0 check --all-targets`. Expected: all clean.

- [ ] **Step 5: Commit** with the message `testing, docs: FFDHE, controller authentication and re-authentication against nvmet`.
