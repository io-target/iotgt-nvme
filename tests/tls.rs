#![allow(clippy::cast_possible_truncation)] // test sizes bounded by constants

//! TLS 1.3 with a PSK on an NVMe/TCP port, on the wire: an in-process
//! target whose PSKs come from an in-memory store, and a TLS client
//! that is not the target's code (s2n-tls's client, with its own
//! record layer in user space).
//!
//! The target hands the record layer to kernel TLS after the
//! handshake. Tests that go past the handshake need the kernel's `tls`
//! module and skip, saying so, on a machine that cannot do kTLS; with
//! `IOTGT_REQUIRE_KTLS=1` in the environment they fail there instead. The
//! tests of what is refused, of the first bytes, of the deadline and
//! of the handshake itself run everywhere: their targets start with
//! the startup check's kTLS probe replaced.

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::Arc;
use std::time::{Duration, Instant};

use common::tls::{ClientPsk, ConnectError, Hash, POLICY, POLICY_RETRY, TlsStream};
use common::{Client, HOSTNQN, NQN, Wire, pattern, rw_sqe};
use iotgt_nvme::pdu::PduKind;
use iotgt_nvme::subsystem::TlsMode;
use iotgt_nvme::testing::tls::{MemoryPskStore, ktls_probe};
use iotgt_nvme::{TargetConfig, spec, status};

/// Test keys: any bytes of the hash's length will do.
const KEY_256: [u8; 32] = [0x5a; 32];
const KEY_384: [u8; 48] = [0xc3; 48];

const BLOCK: u64 = 512;
/// 128 KiB: a write by R2T and a read that is one large C2HData.
const BIG: u32 = 131_072;

/// "At once": far below the handshake deadline that these targets run
/// with, yet long enough for a machine under load.
const AT_ONCE: Duration = Duration::from_secs(20);
/// The deadline of a target whose test is not about the deadline.
const LONG_DEADLINE: Duration = Duration::from_secs(120);

/// The version 0 identity of [`HOSTNQN`] at [`NQN`] for SHA-256.
fn identity_256() -> String {
    format!("NVMe0R01 {HOSTNQN} {NQN}")
}

/// The version 1 identity of [`HOSTNQN`] at [`NQN`] for SHA-384; the
/// digest is any base64 text to the target, which matches the whole
/// identity.
fn identity_384() -> String {
    format!(
        "NVMe1R02 {HOSTNQN} {NQN} hPFzDsbtw6tFvRMmtHJ9kqbmTUvhi4TDTw8vyKlw2bPuR7xQGd2drJLB6BrIVIXZ"
    )
}

fn psk_256(identity: &str) -> ClientPsk<'_> {
    ClientPsk {
        identity,
        key: &KEY_256,
        hash: Hash::Sha256,
    }
}

fn psk_384(identity: &str) -> ClientPsk<'_> {
    ClientPsk {
        identity,
        key: &KEY_384,
        hash: Hash::Sha384,
    }
}

/// A store with the two test keys.
fn store() -> Arc<MemoryPskStore> {
    let store = MemoryPskStore::new();
    store.insert(&identity_256(), &KEY_256);
    store.insert(&identity_384(), &KEY_384);
    Arc::new(store)
}

/// A target on a TLS port in `mode` with PSKs from `store`, after
/// `tune`. The kTLS probe of the startup check is replaced, so the
/// target starts on any machine.
fn target_with(
    mode: TlsMode,
    store: &Arc<MemoryPskStore>,
    tune: impl FnOnce(&mut TargetConfig),
) -> SocketAddr {
    let mut config = iotgt_nvme::config::single_memory(NQN, 64);
    config.listen = "127.0.0.1:0".parse().unwrap();
    config.io_threads = 1;
    config.pin_threads = false;
    config.proto.tls = mode;
    config.proto.tls_hooks.psk_store = Some(Arc::clone(store) as _);
    config.proto.tls_hooks.ktls_probe = Some(|| Ok(()));
    config.handshake_timeout = LONG_DEADLINE;
    config.proto.icreq_timeout = LONG_DEADLINE;
    tune(&mut config);
    iotgt_nvme::tcp::spawn_target(config).expect("target start")
}

fn target(mode: TlsMode) -> SocketAddr {
    target_with(mode, &store(), |_| {})
}

/// Set to `1`, this turns the skip of a test that needs kTLS into a
/// failure: for a run that is there to run them (the VM run of
/// `testing/run_tls.sh`), where passing by skipping would pass nothing.
const REQUIRE_KTLS: &str = "IOTGT_REQUIRE_KTLS";

/// Whether this machine can do kTLS; says why a test is skipped when
/// it cannot, and fails it instead under [`REQUIRE_KTLS`].
fn ktls(test: &str) -> bool {
    match ktls_probe() {
        Ok(()) => true,
        Err(e) => {
            let why = format!(
                "kernel TLS is not available here ({e}); \
                 load the `tls` module (as root: modprobe tls) to run it"
            );
            assert!(
                std::env::var_os(REQUIRE_KTLS).is_none_or(|v| v != "1"),
                "{test}: {REQUIRE_KTLS}=1, and {why}"
            );
            // Straight to stderr: the test harness shows what a
            // passing test prints only on request.
            let _ = writeln!(std::io::stderr(), "SKIPPED {test}: {why}");
            false
        }
    }
}

/// A TLS client's NVMe/TCP connection: handshake, then the ICReq
/// exchange over it.
fn tls_client(addr: SocketAddr, psk: ClientPsk<'_>, policy: &str) -> Client {
    let tls = TlsStream::connect(addr, psk, policy).expect("TLS handshake");
    Client::handshake_on(Wire::Tls(tls), false, false)
}

/// Write `len` bytes at `slba` and read them back, checking the data.
fn write_read_verify(io: &mut Client, cid: u16, slba: u64, len: u32, seed: u8) {
    let data = pattern(len as usize, seed);
    let nlb0 = u16::try_from(u64::from(len) / BLOCK - 1).unwrap();
    let in_capsule = len <= 4096;
    let write = rw_sqe(spec::io_opcode::WRITE, cid, slba, nlb0, len, !in_capsule);
    if in_capsule {
        io.send_capsule(&write, &data);
    } else {
        io.send_capsule(&write, &[]);
        let (decoded, _) = io.recv_pdu();
        let PduKind::R2T { ttag, length, .. } = decoded.kind else {
            panic!("expected R2T, got {:?}", decoded.kind);
        };
        assert_eq!(length, len);
        io.send_h2c_data(cid, ttag, 0, &data, true);
    }
    assert_eq!(io.recv_response().status.get() >> 1, status::SUCCESS);

    let read = rw_sqe(spec::io_opcode::READ, cid + 1, slba, nlb0, len, true);
    io.send_capsule(&read, &[]);
    let (decoded, payload) = io.recv_pdu();
    assert!(
        matches!(decoded.kind, PduKind::C2HData { .. }),
        "expected C2HData, got {:?}",
        decoded.kind
    );
    assert_eq!(io.recv_response().status.get() >> 1, status::SUCCESS);
    assert_eq!(payload, data, "read back {len} bytes at lba {slba}");
}

/// An admin and an IO queue of one controller, with small and large
/// I/O on the IO queue.
fn serve_io(mut admin: Client, mut io: Client) {
    let cntlid = admin.connect(0, 32, 0xFFFF, 1);
    assert_eq!(
        io.connect_io(1, cntlid, 1).status.get() >> 1,
        status::SUCCESS
    );
    io.stream()
        .set_read_timeout(Some(Duration::from_secs(60)))
        .unwrap();
    write_read_verify(&mut io, 10, 0, 4096, 1);
    for round in 0u8..4 {
        let slba = 64 + u64::from(round) * (u64::from(BIG) / BLOCK);
        write_read_verify(&mut io, 20 + 2 * u16::from(round), slba, BIG, round);
    }
    admin.enable_controller(2);
    assert_eq!(admin.keep_alive(3), status::SUCCESS);
}

/// Read from a raw socket until the target closes it. `Ok` when it
/// closed (a FIN, or a reset) within `limit` without sending a byte.
fn closed_without_an_answer(stream: &mut TcpStream, limit: Duration) -> Result<(), String> {
    stream.set_read_timeout(Some(limit)).unwrap();
    let mut buf = [0u8; 256];
    match common::read_some(stream, &mut buf) {
        Ok(0) => Ok(()),
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => Ok(()),
        Ok(n) => Err(format!(
            "the target answered with {n} bytes: {:02x?}",
            &buf[..n]
        )),
        Err(e) => Err(format!("not closed within {limit:?}: {e}")),
    }
}

fn icreq() -> [u8; 128] {
    let mut pdu = [0u8; 128];
    let n = iotgt_nvme::pdu::encode_icreq(&mut pdu, false, false, 4);
    assert_eq!(n, 128);
    pdu
}

// ---- the first 8 bytes --------------------------------------------------

/// nvmet resets a plaintext host on a `required` port in 0.15 s; the
/// host must not wait out the handshake deadline for it.
#[test]
fn plaintext_icreq_on_a_tls_only_port_is_closed_at_once_without_an_icresp() {
    let addr = target(TlsMode::TlsOnly);
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.write_all(&icreq()).unwrap();
    closed_without_an_answer(&mut stream, AT_ONCE).unwrap();
}

#[test]
fn first_bytes_that_are_neither_icreq_nor_client_hello_are_closed_at_once() {
    for mode in [TlsMode::TlsOnly, TlsMode::TlsOrPlain] {
        let addr = target(mode);
        for garbage in [&[0xffu8; 16][..], b"GET / HTTP/1.1\r\n\r\n", &[0u8; 8]] {
            let mut stream = TcpStream::connect(addr).unwrap();
            stream.write_all(garbage).unwrap();
            closed_without_an_answer(&mut stream, AT_ONCE)
                .unwrap_or_else(|e| panic!("{mode:?}, {garbage:02x?}: {e}"));
        }
    }
}

/// When the target closed the connection, counted from `start`, having
/// sent nothing.
fn closed_after(stream: &mut TcpStream, start: Instant) -> Duration {
    closed_without_an_answer(stream, AT_ONCE).unwrap();
    start.elapsed()
}

/// A short first segment must not downgrade the port: nvmet takes
/// fewer than 8 bytes for plaintext. Here the connection is closed at
/// the deadline, counted from the accept, on either kind of TLS port.
#[test]
fn fewer_than_8_bytes_are_closed_at_the_deadline() {
    let deadline = Duration::from_millis(600);
    for mode in [TlsMode::TlsOnly, TlsMode::TlsOrPlain] {
        let addr = target_with(mode, &store(), |c| {
            c.proto.icreq_timeout = deadline;
        });
        for sent in [&icreq()[..4], &[][..]] {
            // The accept cannot come before the connect, so neither can
            // the close come before `start + deadline`.
            let start = Instant::now();
            let mut stream = TcpStream::connect(addr).unwrap();
            stream.write_all(sent).unwrap();
            let closed = closed_after(&mut stream, start);
            assert!(closed >= deadline, "{mode:?}: closed after {closed:?}");
        }
    }
}

/// The deadline covers the handshake too: a host that starts a
/// ClientHello and stalls is closed at the deadline.
#[test]
fn a_stalled_handshake_is_closed_at_the_deadline() {
    let deadline = Duration::from_millis(600);
    let addr = target_with(TlsMode::TlsOnly, &store(), |c| {
        c.proto.icreq_timeout = deadline;
    });
    let start = Instant::now();
    let mut stream = TcpStream::connect(addr).unwrap();
    // A record header that promises 512 bytes of ClientHello.
    stream
        .write_all(&[
            0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01, 0xfc, 0x03, 0x03,
        ])
        .unwrap();
    let closed = closed_after(&mut stream, start);
    assert!(closed >= deadline, "closed after {closed:?}");
}

/// A host that sends nothing after the TLS handshake is closed at the limit
/// for its ICReq, and one that stops after the ICResp at the limit for its
/// Connect.
#[test]
fn a_host_that_stalls_after_the_tls_handshake_is_closed_at_the_deadline() {
    if !ktls("a_host_that_stalls_after_the_tls_handshake_is_closed_at_the_deadline") {
        return;
    }
    let (icreq, connect) = (Duration::from_secs(3), Duration::from_secs(5));
    let addr = target_with(TlsMode::TlsOnly, &store(), |c| {
        c.proto.icreq_timeout = icreq;
        c.handshake_timeout = connect;
    });
    let id = identity_256();
    let start = Instant::now();
    let mut silent = TlsStream::connect(addr, psk_256(&id), POLICY).expect("TLS handshake");
    let mut after_icresp = tls_client(addr, psk_256(&id), POLICY);
    assert!(start.elapsed() < icreq, "too slow to test the deadline");
    for (tls, limit) in [(&mut silent, icreq), (after_icresp.tls(), connect)] {
        closed_without_a_record(tls);
        let closed = start.elapsed();
        assert!(closed >= limit, "closed after {closed:?}, limit {limit:?}");
    }
}

/// A connection that sends nothing holds nothing up: others are
/// served while it waits for its deadline.
#[test]
fn an_idle_connection_does_not_hold_up_the_next() {
    let addr = target(TlsMode::TlsOrPlain);
    let _idle = TcpStream::connect(addr).unwrap();
    let start = Instant::now();
    let mut admin = Client::handshake(addr, false, false);
    admin.connect(0, 32, 0xFFFF, 1);
    assert!(start.elapsed() < AT_ONCE, "took {:?}", start.elapsed());
}

// ---- TLS-or-plaintext port, the plaintext side --------------------------

#[test]
fn a_plaintext_host_is_served_on_a_tls_or_plaintext_port() {
    let addr = target(TlsMode::TlsOrPlain);
    serve_io(
        Client::handshake(addr, false, false),
        Client::handshake(addr, false, false),
    );
}

/// An ICReq that arrives in two segments is still an ICReq.
#[test]
fn a_slow_icreq_is_served_on_a_tls_or_plaintext_port() {
    let addr = target(TlsMode::TlsOrPlain);
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.set_nodelay(true).unwrap();
    let pdu = icreq();
    stream.write_all(&pdu[..4]).unwrap();
    std::thread::sleep(Duration::from_millis(200));
    stream.write_all(&pdu[4..]).unwrap();
    stream.set_read_timeout(Some(AT_ONCE)).unwrap();
    let mut icresp = [0u8; 128];
    stream.read_exact(&mut icresp).expect("an ICResp");
    assert_eq!(icresp[0], iotgt_nvme::pdu::pdu_type::ICRESP);
}

// ---- the handshake ------------------------------------------------------

/// The PSK is the one stored under the identity the host offers, and
/// the identity's hash picks the cipher suite.
#[test]
fn the_handshake_completes_with_the_psk_of_the_offered_identity() {
    let addr = target(TlsMode::TlsOnly);
    let id = identity_256();
    let tls = TlsStream::connect(addr, psk_256(&id), POLICY).expect("SHA-256 PSK");
    assert_eq!(tls.cipher_suite(), "TLS_AES_128_GCM_SHA256");
    assert!(!tls.handshake_type().contains("HELLO_RETRY"));
    let id = identity_384();
    let tls = TlsStream::connect(addr, psk_384(&id), POLICY).expect("SHA-384 PSK");
    assert_eq!(tls.cipher_suite(), "TLS_AES_256_GCM_SHA384");
}

/// A host whose key share the target does not take is asked again
/// (HelloRetryRequest), and the PSK is selected a second time.
#[test]
fn the_handshake_completes_after_a_hello_retry_request() {
    let addr = target(TlsMode::TlsOnly);
    for (id, psk) in [
        (identity_256(), psk_256 as fn(&str) -> ClientPsk<'_>),
        (identity_384(), psk_384),
    ] {
        let tls = TlsStream::connect(addr, psk(&id), POLICY_RETRY).expect("handshake");
        let handshake = tls.handshake_type();
        assert!(handshake.contains("HELLO_RETRY"), "{handshake}");
    }
}

/// The refusal a host must see: a close, at once, with no TLS alert.
fn refused(addr: SocketAddr, psk: ClientPsk<'_>) {
    let start = Instant::now();
    match TlsStream::connect(addr, psk, POLICY) {
        Err(ConnectError::Closed(_)) => {}
        Err(ConnectError::Other(e)) => panic!("{}: not a plain close: {e}", psk.identity),
        Ok(_) => panic!("{}: the handshake completed", psk.identity),
    }
    assert!(start.elapsed() < AT_ONCE, "took {:?}", start.elapsed());
}

#[test]
fn an_unknown_identity_is_refused() {
    let addr = target(TlsMode::TlsOnly);
    // Another host, another subsystem, and the SHA-256 identity with
    // the other hash id: none of them has a key.
    for id in [
        format!("NVMe0R01 nqn.2014-08.org.nvmexpress:uuid:other {NQN}"),
        format!("NVMe0R01 {HOSTNQN} nqn.2026-06.io.iotgt:other"),
        format!("NVMe0R02 {HOSTNQN} {NQN}"),
        // A prefix of a stored identity, and one that it is a prefix of.
        format!("NVMe0R01 {HOSTNQN} nqn.2026-06.io.iotgt:tes"),
        format!("NVMe0R01 {HOSTNQN} {NQN}2"),
    ] {
        refused(addr, psk_256(&id));
    }
}

#[test]
fn a_wrong_key_is_refused() {
    let addr = target(TlsMode::TlsOnly);
    for mode_addr in [addr, target(TlsMode::TlsOrPlain)] {
        let id = identity_256();
        let mut psk = psk_256(&id);
        let wrong = [0x5b; 32];
        psk.key = &wrong;
        refused(mode_addr, psk);
        // The right key under the wrong hash.
        let mut psk = psk_256(&id);
        psk.hash = Hash::Sha384;
        refused(mode_addr, psk);
    }
}

/// Identities the target does not serve are refused even when the
/// store has a key under them: a generated identity (secure
/// concatenation), whose PSK is never the store's, unknown versions and
/// hash ids, and what is not an NVMe identity.
#[test]
fn identities_that_are_not_served_are_refused_whatever_the_store_holds() {
    let store = store();
    let ids = [
        format!("NVMe1G01 {HOSTNQN} {NQN} digest"),
        format!("NVMe2R01 {HOSTNQN} {NQN} digest"),
        format!("NVMe0R03 {HOSTNQN} {NQN}"),
        format!("NVMe0R01 {HOSTNQN}"),
        "client".to_owned(),
    ];
    for id in &ids {
        store.insert(id, &KEY_256);
    }
    let addr = target_with(TlsMode::TlsOnly, &store, |_| {});
    for id in &ids {
        refused(addr, psk_256(id));
    }
}

/// s2n's default is to sleep 10 to 30 s after a failed handshake, on
/// the thread that serves every handshake. Failed handshakes must not
/// delay the ones after them.
#[test]
fn a_failed_handshake_does_not_stall_the_next_connection() {
    let addr = target(TlsMode::TlsOnly);
    let id = identity_256();
    let start = Instant::now();
    for _ in 0..3 {
        let mut psk = psk_256(&id);
        let wrong = [0x11; 32];
        psk.key = &wrong;
        refused(addr, psk);
    }
    TlsStream::connect(addr, psk_256(&id), POLICY).expect("the right key, after failures");
    // Three blinding delays would be 30 s at least.
    assert!(start.elapsed() < AT_ONCE, "took {:?}", start.elapsed());
}

/// Keys are looked up at every handshake: a host added while the
/// target runs is served without a restart.
#[test]
fn a_key_added_after_startup_is_found() {
    let store = Arc::new(MemoryPskStore::new());
    let addr = target_with(TlsMode::TlsOnly, &store, |_| {});
    let id = identity_256();
    refused(addr, psk_256(&id));
    store.insert(&id, &KEY_256);
    TlsStream::connect(addr, psk_256(&id), POLICY).expect("the key added meanwhile");
}

// ---- over kernel TLS ----------------------------------------------------

#[test]
fn a_sha256_psk_host_connects_and_does_io_over_tls() {
    if !ktls("a_sha256_psk_host_connects_and_does_io_over_tls") {
        return;
    }
    let addr = target(TlsMode::TlsOnly);
    let id = identity_256();
    serve_io(
        tls_client(addr, psk_256(&id), POLICY),
        tls_client(addr, psk_256(&id), POLICY),
    );
}

#[test]
fn a_sha384_psk_host_connects_and_does_io_over_tls() {
    if !ktls("a_sha384_psk_host_connects_and_does_io_over_tls") {
        return;
    }
    let addr = target(TlsMode::TlsOnly);
    let id = identity_384();
    serve_io(
        tls_client(addr, psk_384(&id), POLICY),
        tls_client(addr, psk_384(&id), POLICY),
    );
}

#[test]
fn a_host_is_served_over_tls_after_a_hello_retry_request() {
    if !ktls("a_host_is_served_over_tls_after_a_hello_retry_request") {
        return;
    }
    let addr = target(TlsMode::TlsOnly);
    let id = identity_256();
    serve_io(
        tls_client(addr, psk_256(&id), POLICY_RETRY),
        tls_client(addr, psk_256(&id), POLICY_RETRY),
    );
}

#[test]
fn tls_and_plaintext_hosts_are_both_served_on_a_tls_or_plaintext_port() {
    if !ktls("tls_and_plaintext_hosts_are_both_served_on_a_tls_or_plaintext_port") {
        return;
    }
    let addr = target(TlsMode::TlsOrPlain);
    let id = identity_256();
    serve_io(
        tls_client(addr, psk_256(&id), POLICY),
        tls_client(addr, psk_256(&id), POLICY),
    );
    serve_io(
        Client::handshake(addr, false, false),
        Client::handshake(addr, false, false),
    );
    // Digests work under TLS as without it.
    let tls = |()| TlsStream::connect(addr, psk_256(&id), POLICY).expect("TLS handshake");
    serve_io(
        Client::handshake_on(Wire::Tls(tls(())), true, true),
        Client::handshake_on(Wire::Tls(tls(())), true, true),
    );
}

/// kTLS refuses zero-copy sends: with `--send-zc` left on for a TLS
/// connection its first large read drops the connection. Plaintext
/// connections of the same port keep zero-copy.
#[test]
fn a_tls_connection_on_a_send_zc_port_passes_data() {
    if !ktls("a_tls_connection_on_a_send_zc_port_passes_data") {
        return;
    }
    let addr = target_with(TlsMode::TlsOrPlain, &store(), |c| c.proto.send_zc = true);
    let id = identity_384();
    serve_io(
        tls_client(addr, psk_384(&id), POLICY),
        tls_client(addr, psk_384(&id), POLICY),
    );
    serve_io(
        Client::handshake(addr, false, false),
        Client::handshake(addr, false, false),
    );
}

/// A host that disconnects (no close_notify, as the Linux host) is
/// torn down like a plaintext one, and the target goes on serving.
#[test]
fn a_tls_host_that_disconnects_leaves_the_target_serving() {
    if !ktls("a_tls_host_that_disconnects_leaves_the_target_serving") {
        return;
    }
    let addr = target(TlsMode::TlsOnly);
    let id = identity_256();
    for _ in 0..3 {
        serve_io(
            tls_client(addr, psk_256(&id), POLICY),
            tls_client(addr, psk_256(&id), POLICY),
        );
    }
    // A host that goes away in the middle: a FIN, then a reset because
    // it never read the answers to its last commands. A reset after
    // the FIN is where kTLS may fail the target's receive or send with
    // EPIPE (spike record 3.3); whatever the kernel reports, it must be
    // no more than a close.
    for _ in 0..3 {
        let mut admin = tls_client(addr, psk_256(&id), POLICY);
        let cntlid = admin.connect(0, 32, 0xFFFF, 1);
        let mut io = tls_client(addr, psk_256(&id), POLICY);
        assert_eq!(
            io.connect_io(1, cntlid, 1).status.get() >> 1,
            status::SUCCESS
        );
        let nlb0 = u16::try_from(u64::from(BIG) / BLOCK - 1).unwrap();
        for cid in 10..14 {
            io.send_capsule(&rw_sqe(spec::io_opcode::READ, cid, 0, nlb0, BIG, true), &[]);
        }
        io.stream().shutdown(std::net::Shutdown::Write).unwrap();
        drop(io);
        drop(admin);
    }
    serve_io(
        tls_client(addr, psk_256(&id), POLICY),
        tls_client(addr, psk_256(&id), POLICY),
    );
}

/// A TLS host that has stopped reading is aborted at teardown, as a
/// plaintext one is: it gets a reset, and the target's kernel does not go
/// on retransmitting to it. A kTLS socket cannot be disconnected since
/// Linux 6.15, so there the reset comes with the close.
#[test]
fn a_tls_host_that_stopped_reading_is_reset_at_teardown() {
    if !ktls("a_tls_host_that_stopped_reading_is_reset_at_teardown") {
        return;
    }
    let addr = target(TlsMode::TlsOnly);
    let id = identity_256();
    let mut admin = tls_client(addr, psk_256(&id), POLICY);
    let cntlid = admin.connect(0, 32, 0xFFFF, 1);
    let mut io = tls_client(addr, psk_256(&id), POLICY);
    assert_eq!(
        io.connect_io(1, cntlid, 1).status.get() >> 1,
        status::SUCCESS
    );
    // Far more data than the socket buffers hold, never read: the host's
    // window closes with the rest unacked in the target's write queue.
    let nlb0 = u16::try_from(u64::from(BIG) / BLOCK - 1).unwrap();
    for cid in 0..30 {
        io.send_capsule(&rw_sqe(spec::io_opcode::READ, cid, 0, nlb0, BIG, true), &[]);
    }
    std::thread::sleep(Duration::from_millis(300));
    // The target sees the end of the stream and tears the queue down; the
    // host keeps its socket open and reads nothing.
    io.stream().shutdown(std::net::Shutdown::Write).unwrap();
    let start = Instant::now();
    while io.stream().take_error().unwrap().is_none() {
        assert!(
            start.elapsed() < Duration::from_secs(8),
            "no reset {:?} after the end of the stream",
            start.elapsed()
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// The target closed the TLS connection without sending a record:
/// the TCP socket itself reads end-of-stream (or a reset).
fn closed_without_a_record(tls: &mut TlsStream) {
    let mut buf = [0u8; 64];
    tls.socket().set_read_timeout(Some(AT_ONCE)).unwrap();
    match common::read_some(tls.socket(), &mut buf) {
        Ok(0) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => panic!("expected a close without a record, got {other:?}"),
    }
}

/// A TLS alert from the host ends the connection, wherever it is
/// received: the kernel fails the receive with EIO on a record that is
/// not data. The target answers with no record, not even a
/// close_notify, and goes on serving.
#[test]
fn a_tls_alert_from_the_host_closes_the_connection() {
    if !ktls("a_tls_alert_from_the_host_closes_the_connection") {
        return;
    }
    let addr = target(TlsMode::TlsOnly);
    let id = identity_256();

    // Before the ICReq: the control thread is the one receiving.
    let mut tls = TlsStream::connect(addr, psk_256(&id), POLICY).expect("TLS handshake");
    tls.send_close_notify();
    closed_without_a_record(&mut tls);

    // On a connected admin queue: its queue thread is.
    let mut admin = tls_client(addr, psk_256(&id), POLICY);
    admin.connect(0, 32, 0xFFFF, 1);
    admin.tls().send_close_notify();
    closed_without_a_record(admin.tls());

    serve_io(
        tls_client(addr, psk_256(&id), POLICY),
        tls_client(addr, psk_256(&id), POLICY),
    );
}

// ---- TLS at Connect -----------------------------------------------------

/// Another host, with a PSK of its own in [`connect_store`].
const OTHER_HOST: &str = "nqn.2014-08.org.nvmexpress:uuid:0b0b0b0b-1111-2222-3333-444444444444";

/// The identity of `hostnqn` at `subsysnqn` for SHA-256.
fn identity_of(hostnqn: &str, subsysnqn: &str) -> String {
    format!("NVMe0R01 {hostnqn} {subsysnqn}")
}

/// The test keys, a key of [`OTHER_HOST`] for [`NQN`], and a key of
/// [`HOSTNQN`] made for another subsystem.
fn connect_store() -> Arc<MemoryPskStore> {
    let store = store();
    store.insert(&identity_of(OTHER_HOST, NQN), &KEY_256);
    store.insert(&identity_of(HOSTNQN, OTHER_SUBSYS), &KEY_256);
    store
}

const OTHER_SUBSYS: &str = "nqn.2026-06.io.iotgt:other";

const INVALID_HOST: u16 = status::CONNECT_INVALID_HOST | status::DNR;

/// The cntlid of a successful admin Connect.
fn cntlid_of(cqe: &spec::Cqe) -> u16 {
    assert_eq!(cqe.status.get() >> 1, status::SUCCESS);
    u16::try_from(cqe.result.get() & 0xFFFF).unwrap()
}

/// Access lists are by host NQN: a host with a valid PSK of its own
/// must not connect under another host's NQN (design 5.3; nvmet does
/// not check). The Connect fails with a status, on the admin queue and
/// on an IO queue, and the target goes on serving.
#[test]
fn a_connect_as_another_host_than_the_psks_is_refused() {
    if !ktls("a_connect_as_another_host_than_the_psks_is_refused") {
        return;
    }
    let addr = target_with(TlsMode::TlsOnly, &connect_store(), |_| {});
    let own = identity_256();
    let others = identity_of(OTHER_HOST, NQN);

    // The admin queue, either way round.
    let mut admin = tls_client(addr, psk_256(&own), POLICY);
    let cqe = admin.connect_admin_as(OTHER_HOST, 1);
    assert_eq!(cqe.status.get() >> 1, INVALID_HOST);
    let mut admin = tls_client(addr, psk_256(&others), POLICY);
    let cqe = admin.connect_admin(NQN, 60_000, 1);
    assert_eq!(cqe.status.get() >> 1, INVALID_HOST);
    // Discovery is not exempt.
    let mut admin = tls_client(addr, psk_256(&others), POLICY);
    let cqe = admin.connect_admin(iotgt_nvme::fabrics::DISCOVERY_NQN, 0, 1);
    assert_eq!(cqe.status.get() >> 1, INVALID_HOST);

    // An IO queue: the Connect names the controller's host, the TLS
    // session of this connection is another host's.
    let mut admin = tls_client(addr, psk_256(&own), POLICY);
    let cntlid = cntlid_of(&admin.connect_admin(NQN, 60_000, 1));
    let mut io = tls_client(addr, psk_256(&others), POLICY);
    assert_eq!(io.connect_io(1, cntlid, 1).status.get() >> 1, INVALID_HOST);
    // The queue was not installed: the right host takes qid 1.
    let mut io = tls_client(addr, psk_256(&own), POLICY);
    assert_eq!(
        io.connect_io(1, cntlid, 1).status.get() >> 1,
        status::SUCCESS
    );
    // The other host is served under its own NQN.
    let mut admin = tls_client(addr, psk_256(&others), POLICY);
    cntlid_of(&admin.connect_admin_as(OTHER_HOST, 1));
}

/// Only the host NQN of the identity is compared: a PSK made for
/// another subsystem serves this one and discovery.
#[test]
fn the_subsystem_of_the_psk_identity_is_not_compared() {
    if !ktls("the_subsystem_of_the_psk_identity_is_not_compared") {
        return;
    }
    let addr = target_with(TlsMode::TlsOnly, &connect_store(), |_| {});
    let id = identity_of(HOSTNQN, OTHER_SUBSYS);
    serve_io(
        tls_client(addr, psk_256(&id), POLICY),
        tls_client(addr, psk_256(&id), POLICY),
    );
    let mut admin = tls_client(addr, psk_256(&id), POLICY);
    cntlid_of(&admin.connect_admin(iotgt_nvme::fabrics::DISCOVERY_NQN, 0, 1));
}

/// A TLS-or-plaintext port whose subsystem admits only [`HOSTNQN`],
/// which has a DH-HMAC-CHAP key.
fn keyed_target() -> SocketAddr {
    target_with(TlsMode::TlsOrPlain, &store(), |c| {
        let subsys = &mut c.proto.subsystems[0];
        subsys.allow_any_host = false;
        subsys.allowed_hosts = vec![HOSTNQN.to_owned()];
        let auth =
            iotgt_nvme::dhchap::HostAuth::new(common::KEY_XX00, iotgt_nvme::dhchap::HashId::Sha256)
                .expect("test key");
        c.proto.hosts = Arc::new(iotgt_nvme::subsystem::HostTable::new(
            [(HOSTNQN.to_owned(), Arc::new(auth))].into(),
        ));
    })
}

/// nvmet asks no host to authenticate in-band on a TLS queue: no ATR,
/// and the controller is usable at once. The same host is asked on a
/// plaintext connection of the same port.
#[test]
fn a_keyed_host_is_not_asked_to_authenticate_over_tls() {
    let addr = keyed_target();
    let atr = iotgt_nvme::fabrics::CONNECT_ATR;
    let mut plain = Client::handshake(addr, false, false);
    let cqe = plain.connect_admin(NQN, 60_000, 1);
    cntlid_of(&cqe);
    assert_ne!(cqe.result.get() & atr, 0, "ATR on a plaintext queue");

    if !ktls("a_keyed_host_is_not_asked_to_authenticate_over_tls") {
        return;
    }
    let id = identity_256();
    let mut admin = tls_client(addr, psk_256(&id), POLICY);
    let cqe = admin.connect_admin(NQN, 60_000, 1);
    let cntlid = cntlid_of(&cqe);
    assert_eq!(cqe.result.get() & atr, 0, "no ATR on a TLS queue");
    // Nothing waits for an authentication: an IO queue connects and
    // the controller is enabled.
    let mut io = tls_client(addr, psk_256(&id), POLICY);
    assert_eq!(
        io.connect_io(1, cntlid, 1).status.get() >> 1,
        status::SUCCESS
    );
    admin.enable_controller(2);
    assert_eq!(admin.keep_alive(3), status::SUCCESS);
    write_read_verify(&mut io, 10, 0, 4096, 1);
}

/// An IO queue is TLS if and only if its controller's admin queue is
/// (design 7; nvmet has no rule). The Connect fails with a status and
/// the controller keeps serving queues of its own kind.
#[test]
fn an_io_queue_whose_tls_state_differs_from_the_admin_queues_is_refused() {
    if !ktls("an_io_queue_whose_tls_state_differs_from_the_admin_queues_is_refused") {
        return;
    }
    let addr = target(TlsMode::TlsOrPlain);
    let id = identity_256();
    let refused = status::CONNECT_INVALID_PARAM | status::DNR;

    // A TLS controller, a plaintext IO queue.
    let mut admin = tls_client(addr, psk_256(&id), POLICY);
    let cntlid = cntlid_of(&admin.connect_admin(NQN, 60_000, 1));
    let mut io = Client::handshake(addr, false, false);
    assert_eq!(io.connect_io(1, cntlid, 1).status.get() >> 1, refused);
    let mut io = tls_client(addr, psk_256(&id), POLICY);
    assert_eq!(
        io.connect_io(1, cntlid, 1).status.get() >> 1,
        status::SUCCESS
    );

    // A plaintext controller, a TLS IO queue.
    let mut admin = Client::handshake(addr, false, false);
    let cntlid = cntlid_of(&admin.connect_admin(NQN, 60_000, 1));
    let mut io = tls_client(addr, psk_256(&id), POLICY);
    assert_eq!(io.connect_io(1, cntlid, 1).status.get() >> 1, refused);
    let mut io = Client::handshake(addr, false, false);
    assert_eq!(
        io.connect_io(1, cntlid, 1).status.get() >> 1,
        status::SUCCESS
    );
}

// ---- secure channel concatenation (issue #7) ----------------------------

use iotgt_nvme::dhchap::{ConcatPsk, HashId};
use iotgt_nvme::ffdhe::DhGroup;

/// A TLS-or-plaintext port whose subsystem admits only [`HOSTNQN`],
/// which has a DH-HMAC-CHAP key with `hash` and `group`: the port of
/// `nvme connect --concat`. The retained PSKs are `store`'s.
fn concat_target(hash: HashId, group: DhGroup, store: &Arc<MemoryPskStore>) -> SocketAddr {
    concat_target_ctl(hash, group, store).0
}

/// [`concat_target`] and its control socket.
fn concat_target_ctl(
    hash: HashId,
    group: DhGroup,
    store: &Arc<MemoryPskStore>,
) -> (SocketAddr, std::path::PathBuf) {
    let socket = common::ctl_socket();
    let addr = target_with(TlsMode::TlsOrPlain, store, |c| {
        c.control_socket = Some(socket.clone());
        let subsys = &mut c.proto.subsystems[0];
        subsys.allow_any_host = false;
        subsys.allowed_hosts = vec![HOSTNQN.to_owned()];
        let mut auth = iotgt_nvme::dhchap::HostAuth::new(common::KEY_XX00, hash).expect("test key");
        auth.dhgroup = group;
        c.proto.hosts = Arc::new(iotgt_nvme::subsystem::HostTable::new(
            [(HOSTNQN.to_owned(), Arc::new(auth))].into(),
        ));
    });
    (addr, socket)
}

/// The first half of `nvme connect --concat`: a plaintext admin queue
/// that is asked to authenticate, and the exchange that generates a TLS
/// PSK. The host then drops that queue, as here.
fn generate_psk(addr: SocketAddr) -> ConcatPsk {
    generate_psk_with(addr, common::KEY_XX00)
}

/// [`generate_psk`] of a host that holds `key`.
fn generate_psk_with(addr: SocketAddr, key: &str) -> ConcatPsk {
    let mut admin = Client::handshake(addr, false, false);
    let cqe = admin.connect_admin(NQN, 60_000, 1);
    cntlid_of(&cqe);
    assert_ne!(cqe.result.get() & iotgt_nvme::fabrics::CONNECT_ATR, 0);
    admin
        .concat_exchange(key, 7, common::NEWTLSPSK)
        .expect("the exchange succeeds")
        .expect("a PSK")
}

/// What the host offers at the TLS handshake for a generated PSK.
fn generated(psk: &ConcatPsk) -> ClientPsk<'_> {
    ClientPsk {
        identity: &psk.identity,
        key: &psk.key,
        hash: if psk.identity.starts_with("NVMe1G02 ") {
            Hash::Sha384
        } else {
            Hash::Sha256
        },
    }
}

/// `nvme connect --concat` to a port without TLS: the exchange
/// succeeds, as against nvmet, which asks no port whether it does TLS,
/// and the host's handshake then ends in a plain close.
#[test]
fn concatenation_on_a_plaintext_port_fails_at_the_tls_handshake() {
    let addr = target_with(TlsMode::Plain, &store(), |c| {
        let subsys = &mut c.proto.subsystems[0];
        subsys.allow_any_host = false;
        subsys.allowed_hosts = vec![HOSTNQN.to_owned()];
        let mut auth =
            iotgt_nvme::dhchap::HostAuth::new(common::KEY_XX00, HashId::Sha256).expect("test key");
        auth.dhgroup = DhGroup::Ffdhe2048;
        c.proto.hosts = Arc::new(iotgt_nvme::subsystem::HostTable::new(
            [(HOSTNQN.to_owned(), Arc::new(auth))].into(),
        ));
    });
    let psk = generate_psk(addr);
    refused(addr, generated(&psk));
}

/// The PSK that a concatenation exchange generated is served at the TLS
/// handshake that offers its `NVMe1G` identity, with the cipher suite of
/// the exchange's hash, and only with the right key.
#[test]
fn a_generated_psk_is_served_at_the_tls_handshake() {
    for (hash, group, suite) in [
        (HashId::Sha256, DhGroup::Ffdhe2048, "TLS_AES_128_GCM_SHA256"),
        (HashId::Sha384, DhGroup::Ffdhe3072, "TLS_AES_256_GCM_SHA384"),
    ] {
        let addr = concat_target(hash, group, &store());
        let psk = generate_psk(addr);
        let tls = TlsStream::connect(addr, generated(&psk), POLICY).expect("generated PSK");
        assert_eq!(tls.cipher_suite(), suite);
        // The same identity with another key.
        let wrong = vec![0x5b; psk.key.len()];
        let mut offered = generated(&psk);
        offered.key = &wrong;
        refused(addr, offered);
        // The host may connect again with it: every queue of the
        // controller does.
        TlsStream::connect(addr, generated(&psk), POLICY).expect("generated PSK, again");
    }
}

/// A generated identity is looked up in the target's own table only:
/// one that no exchange generated is refused, also when the PSK store
/// (the keyring) holds a key under it, as it does on a machine whose
/// kernel is the host too.
#[test]
fn a_generated_identity_is_not_looked_up_in_the_psk_store() {
    let store = store();
    let addr = concat_target(HashId::Sha256, DhGroup::Ffdhe2048, &store);
    // A real generated identity and key, of another target.
    let other = generate_psk(concat_target(
        HashId::Sha256,
        DhGroup::Ffdhe2048,
        &self::store(),
    ));
    store.insert(&other.identity, &other.key);
    refused(addr, generated(&other));
    // This target's own is served.
    let psk = generate_psk(addr);
    TlsStream::connect(addr, generated(&psk), POLICY).expect("generated PSK");
}

/// The second half of `nvme connect --concat`: the host connects the
/// admin queue again over TLS with the generated PSK, is not asked to
/// authenticate (no ATR), and its IO queues use the same PSK.
#[test]
fn a_host_connects_over_tls_with_its_generated_psk_and_does_io() {
    if !ktls("a_host_connects_over_tls_with_its_generated_psk_and_does_io") {
        return;
    }
    for (hash, group) in [
        (HashId::Sha256, DhGroup::Ffdhe2048),
        (HashId::Sha384, DhGroup::Ffdhe3072),
    ] {
        let addr = concat_target(hash, group, &store());
        let psk = generate_psk(addr);
        let mut admin = tls_client(addr, generated(&psk), POLICY);
        let cqe = admin.connect_admin(NQN, 60_000, 1);
        let cntlid = cntlid_of(&cqe);
        let atr = iotgt_nvme::fabrics::CONNECT_ATR;
        assert_eq!(cqe.result.get() & atr, 0, "no ATR on the TLS queue");
        let mut io = tls_client(addr, generated(&psk), POLICY);
        assert_eq!(
            io.connect_io(1, cntlid, 1).status.get() >> 1,
            status::SUCCESS
        );
        admin.enable_controller(2);
        assert_eq!(admin.keep_alive(3), status::SUCCESS);
        write_read_verify(&mut io, 10, 0, 4096, 1);
        write_read_verify(&mut io, 20, 64, BIG, 2);
    }
}

/// A generated PSK belongs to its host: the Connect on the TLS queue
/// must name the host NQN of the identity, as with a retained PSK.
#[test]
fn a_generated_psk_does_not_serve_another_host() {
    if !ktls("a_generated_psk_does_not_serve_another_host") {
        return;
    }
    let addr = concat_target(HashId::Sha256, DhGroup::Ffdhe2048, &store());
    let psk = generate_psk(addr);
    let mut admin = tls_client(addr, generated(&psk), POLICY);
    let cqe = admin.connect_admin_as(OTHER_HOST, 1);
    assert_eq!(cqe.status.get() >> 1, INVALID_HOST);
}

/// A TLS admin queue of a keyed host that connected with `psk`.
fn tls_admin(addr: SocketAddr, psk: &ConcatPsk) -> Client {
    let mut admin = tls_client(addr, generated(psk), POLICY);
    cntlid_of(&admin.connect_admin(NQN, 60_000, 1));
    admin
}

/// On a TLS queue the host holds a PSK: it asks for its replacement
/// (REPLACETLSPSK), which the Linux host does on a write to
/// `tls_configured_key`. Connect started no session there; the
/// Negotiate does. The new PSK replaces the queue's own in the table, and
/// the next one on the same queue replaces that.
#[test]
fn replacetlspsk_on_a_tls_queue_replaces_the_generated_psk() {
    if !ktls("replacetlspsk_on_a_tls_queue_replaces_the_generated_psk") {
        return;
    }
    let addr = concat_target(HashId::Sha256, DhGroup::Ffdhe2048, &store());
    let old = generate_psk(addr);

    // A new PSK is not what a TLS queue may ask for: CONCAT_MISMATCH,
    // and the failed exchange ends the controller.
    let mut admin = tls_admin(addr, &old);
    let mismatch = admin.concat_exchange(common::KEY_XX00, 7, common::NEWTLSPSK);
    assert_eq!(
        mismatch.err(),
        Some(iotgt_nvme::auth::reason::CONCAT_MISMATCH)
    );

    // The replacement: the controller stays usable throughout.
    let mut admin = tls_admin(addr, &old);
    admin.enable_controller(2);
    let new = admin
        .concat_exchange(common::KEY_XX00, 8, common::REPLACETLSPSK)
        .expect("the exchange succeeds")
        .expect("a PSK");
    assert_ne!(new.identity, old.identity);
    assert_eq!(admin.keep_alive(3), status::SUCCESS);
    // The old PSK is gone, the new one is served.
    refused(addr, generated(&old));
    let mut again = tls_admin(addr, &new);
    again.enable_controller(2);
    assert_eq!(again.keep_alive(3), status::SUCCESS);

    // A second replacement on the queue: only its PSK is served then.
    let newest = admin
        .concat_exchange(common::KEY_XX00, 9, common::REPLACETLSPSK)
        .expect("the exchange succeeds")
        .expect("a PSK");
    refused(addr, generated(&old));
    refused(addr, generated(&new));
    TlsStream::connect(addr, generated(&newest), POLICY).expect("the newest PSK");
}

/// A host re-authenticates on a TLS queue without asking for a PSK (a
/// sysfs `dhchap_secret` write on the Linux host): the exchange runs, as
/// against nvmet, and the generated PSK stays.
#[test]
fn a_keyed_host_reauthenticates_on_a_tls_queue() {
    if !ktls("a_keyed_host_reauthenticates_on_a_tls_queue") {
        return;
    }
    let addr = concat_target(HashId::Sha256, DhGroup::Ffdhe2048, &store());
    let psk = generate_psk(addr);
    let mut admin = tls_admin(addr, &psk);
    admin.enable_controller(2);
    admin.authenticate(common::KEY_XX00, 9);
    assert_eq!(admin.keep_alive(3), status::SUCCESS);
    TlsStream::connect(addr, generated(&psk), POLICY).expect("the PSK is still served");
    // Without a Negotiate there is still no session: any other AUTH
    // command on a TLS queue is refused, and changes nothing.
    let mut admin = tls_admin(addr, &psk);
    admin.enable_controller(2);
    let invalid = status::INVALID_FIELD | status::DNR;
    let (cqe, _) = admin.auth_receive(4096, 3);
    assert_eq!(cqe.status.get() >> 1, invalid);
    let cqe = admin.auth_send(&common::success2_msg(7), 4);
    assert_eq!(cqe.status.get() >> 1, invalid);
    assert_eq!(admin.keep_alive(5), status::SUCCESS);
}

/// Changes [`HOSTNQN`]'s DH-HMAC-CHAP settings on a running target.
fn set_host(socket: &std::path::Path, field: &str, value: &str) {
    let request = serde_json::json!({ "op": "SET_HOST_DHCHAP", "hostnqn": HOSTNQN, field: value });
    let reply = common::ctl(socket, &request.to_string());
    assert_eq!(reply["ok"], true, "{reply}");
}

/// A host's generated PSKs stand for the DH-HMAC-CHAP key that
/// authenticated it: a new key withdraws them (issue #34), so nobody who
/// only had the old key opens another connection. An exchange with the
/// new key gives a PSK again.
#[test]
fn a_changed_host_key_withdraws_the_generated_psks() {
    let (addr, socket) = concat_target_ctl(HashId::Sha256, DhGroup::Ffdhe2048, &store());
    let old = generate_psk(addr);
    // The same key again, and the other settings, withdraw nothing.
    set_host(&socket, "key", common::KEY_XX00);
    set_host(&socket, "ctrl_key", common::KEY_XX02);
    TlsStream::connect(addr, generated(&old), POLICY).expect("the PSK is still served");

    set_host(&socket, "key", common::KEY_XX01);
    refused(addr, generated(&old));
    let new = generate_psk_with(addr, common::KEY_XX01);
    TlsStream::connect(addr, generated(&new), POLICY).expect("a PSK of the new key");
}

/// The key changes between the Challenge and the Reply: the exchange
/// still ends with the key it started with, but its PSK is not served.
#[test]
fn an_exchange_that_the_host_key_change_overtook_gives_no_served_psk() {
    let (addr, socket) = concat_target_ctl(HashId::Sha256, DhGroup::Ffdhe2048, &store());
    let mut admin = Client::handshake(addr, false, false);
    cntlid_of(&admin.connect_admin(NQN, 60_000, 1));
    let negotiate = common::negotiate_msg(7, common::NEWTLSPSK, &[1, 2, 3], &[1, 2, 3, 4, 5]);
    let cqe = admin.auth_send(&negotiate, 2);
    assert_eq!(cqe.status.get() >> 1, status::SUCCESS);
    let (_, challenge) = admin.auth_receive(4096, 3);
    set_host(&socket, "key", common::KEY_XX01);
    let reply = common::host_reply_sc(common::KEY_XX00, &challenge, 7, true, 0, common::NEWTLSPSK);
    let cqe = admin.auth_send(&reply.msg, 4);
    assert_eq!(cqe.status.get() >> 1, status::SUCCESS);
    let (_, success1) = admin.auth_receive(4096, 5);
    assert_eq!(success1[1], iotgt_nvme::auth::auth_id::SUCCESS1);
    refused(addr, generated(&reply.psk.expect("a PSK")));
}

/// A host whose key was cleared keeps its live controller and may
/// authenticate there with the old key, but gets no served PSK from it.
#[test]
fn a_cleared_host_key_generates_no_served_psk() {
    let (addr, socket) = concat_target_ctl(HashId::Sha256, DhGroup::Ffdhe2048, &store());
    let mut admin = Client::handshake(addr, false, false);
    cntlid_of(&admin.connect_admin(NQN, 60_000, 1));
    let mut exchange = |t_id| {
        admin
            .concat_exchange(common::KEY_XX00, t_id, common::NEWTLSPSK)
            .expect("the exchange succeeds")
            .expect("a PSK")
    };
    let before = exchange(7);
    set_host(&socket, "key", "");
    refused(addr, generated(&before));
    let after = exchange(8);
    refused(addr, generated(&after));
}

/// The key changes after a TLS handshake with a generated PSK and before
/// the Connect on that connection, which is then refused. A controller
/// that is already connected stays, but takes no new IO queue.
#[test]
fn a_host_key_change_refuses_the_connect_of_an_older_handshake() {
    if !ktls("a_host_key_change_refuses_the_connect_of_an_older_handshake") {
        return;
    }
    let (addr, socket) = concat_target_ctl(HashId::Sha256, DhGroup::Ffdhe2048, &store());
    let psk = generate_psk(addr);
    let mut live = tls_client(addr, generated(&psk), POLICY);
    let cntlid = cntlid_of(&live.connect_admin(NQN, 60_000, 1));
    live.enable_controller(2);
    let mut admin = tls_client(addr, generated(&psk), POLICY);
    let mut io = tls_client(addr, generated(&psk), POLICY);
    set_host(&socket, "key", common::KEY_XX01);
    let cqe = admin.connect_admin(NQN, 60_000, 1);
    assert_eq!(cqe.status.get() >> 1, status::AUTH_REQUIRED | status::DNR);
    let cqe = io.connect_io(1, cntlid, 1);
    assert_eq!(cqe.status.get() >> 1, status::AUTH_REQUIRED | status::DNR);
    assert_eq!(live.keep_alive(3), status::SUCCESS);
}
