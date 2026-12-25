//! M8 hardening: malformed input must terminate cleanly (C2HTermReq or
//! close) and never wedge the target — every abuse case ends by proving
//! a fresh connection still completes a full IO round-trip.

mod common;

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::{Duration, Instant};

use common::{Client, HOSTNQN, NQN, connect_sqe, pattern, rw_sqe};
use iotgt_nvme::fabrics::DISCOVERY_NQN;
use iotgt_nvme::pdu::{self, PduDecoder, PduKind};
use iotgt_nvme::{digest, spec, status};
use zerocopy::IntoBytes;

fn start_target() -> std::net::SocketAddr {
    let mut config = iotgt_nvme::config::single_memory(NQN, 16);
    config.listen = "127.0.0.1:0".parse().unwrap();
    config.io_threads = 1;
    iotgt_nvme::tcp::spawn_target(config).expect("target start")
}

/// Full health probe: a fresh admin+IO connection does a 4K write/read.
fn assert_target_alive(addr: std::net::SocketAddr) {
    let mut admin = Client::handshake(addr, false, false);
    let cntlid = admin.connect(0, 32, 0xFFFF, 1);
    let mut io = Client::handshake(addr, false, false);
    io.connect(1, 32, cntlid, 1);
    let data = pattern(4096, 0x5A);
    io.send_capsule(&rw_sqe(spec::io_opcode::WRITE, 2, 0, 7, 4096, false), &data);
    assert_eq!(io.recv_response().status.get() >> 1, status::SUCCESS);
    io.send_capsule(&rw_sqe(spec::io_opcode::READ, 3, 0, 7, 4096, true), &[]);
    let (_, payload) = io.recv_pdu();
    assert_eq!(payload, data);
    let _ = io.recv_response();
}

/// Expect a C2HTermReq with `fes` (or a bare close, which some paths
/// use), then EOF.
fn expect_term_then_close(stream: &mut TcpStream, expect_fes: Option<u16>) {
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let mut buf = [0u8; 256];
    let n = common::read_some(stream, &mut buf).unwrap_or(0);
    if n == 0 {
        assert!(expect_fes.is_none(), "expected term PDU, got bare close");
        return;
    }
    let mut decoder = PduDecoder::new(false);
    decoder.feed(&buf[..n]).expect("term parses");
    assert!(decoder.is_complete(), "partial term PDU");
    let decoded = decoder.take().unwrap();
    let PduKind::H2CTerm { fes, .. } = decoded.kind else {
        panic!("expected term, got {:?}", decoded.kind);
    };
    if let Some(expect) = expect_fes {
        assert_eq!(fes, expect, "term FES");
    }
    // Then EOF.
    let n = common::read_some(stream, &mut buf).unwrap_or(0);
    assert_eq!(n, 0, "connection should close after term");
}

#[test]
fn unknown_pdu_type_terminates() {
    let addr = start_target();
    let mut admin = Client::handshake(addr, false, false);
    admin.connect(0, 32, 0xFFFF, 1);
    // Unknown type 0xEE with a plausible header.
    admin
        .stream()
        .write_all(&[0xEE, 0, 24, 0, 24, 0, 0, 0])
        .unwrap();
    expect_term_then_close(admin.stream(), Some(pdu::fes::INVALID_PDU_HDR));
    assert_target_alive(addr);
}

/// A protocol-error close is orderly: the C2HTermReq, then a FIN. The
/// target must not reset a connection whose host is still there, since a
/// RST can overtake or discard the TermReq that says why.
#[test]
fn term_close_is_a_fin_not_a_reset() {
    let addr = start_target();
    let mut admin = Client::handshake(addr, false, false);
    admin.connect(0, 32, 0xFFFF, 1);
    // One whole, unknown header: the target reads all of it, so nothing
    // unread is left to turn its close into a reset.
    admin
        .stream()
        .write_all(&[0xEE, 0, 24, 0, 24, 0, 0, 0])
        .unwrap();
    let stream = admin.stream();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    // The whole TermReq: its 24-byte header, no data.
    let mut buf = [0u8; 256];
    stream.read_exact(&mut buf[..24]).expect("term PDU");
    // Past the teardown and its 1 s abort grace, so any reset the target
    // was going to send has arrived by now.
    std::thread::sleep(Duration::from_millis(1500));
    let end = common::read_some(stream, &mut buf);
    assert!(matches!(end, Ok(0)), "expected FIN, got {end:?}");
    assert_target_alive(addr);
}

#[test]
fn oversized_plen_terminates() {
    let addr = start_target();
    let mut admin = Client::handshake(addr, false, false);
    admin.connect(0, 32, 0xFFFF, 1);
    // CapsuleCmd claiming 64 MiB PLEN (over the 32 MiB protocol cap).
    let mut hdr = [0u8; 8];
    hdr[0] = pdu::pdu_type::CAPSULE_CMD;
    hdr[2] = 72;
    hdr[4..8].copy_from_slice(&(64u32 << 20).to_le_bytes());
    admin.stream().write_all(&hdr).unwrap();
    expect_term_then_close(admin.stream(), Some(pdu::fes::INVALID_PDU_HDR));
    assert_target_alive(addr);
}

#[test]
fn bogus_ttag_h2cdata_terminates() {
    let addr = start_target();
    let mut admin = Client::handshake(addr, false, false);
    let cntlid = admin.connect(0, 32, 0xFFFF, 1);
    let mut io = Client::handshake(addr, false, false);
    io.connect(1, 32, cntlid, 1);
    // H2CData for a tag nobody solicited.
    io.send_h2c_data(7, 9999, 0, &[0u8; 64], true);
    expect_term_then_close(io.stream(), None);
    assert_target_alive(addr);
}

#[test]
fn wrong_offset_h2cdata_terminates() {
    let addr = start_target();
    let mut admin = Client::handshake(addr, false, false);
    let cntlid = admin.connect(0, 32, 0xFFFF, 1);
    let mut io = Client::handshake(addr, false, false);
    io.connect(1, 32, cntlid, 1);

    // Solicit a 128K transfer, then send data at a bogus offset.
    io.send_capsule(
        &rw_sqe(spec::io_opcode::WRITE, 4, 0, 255, 131_072, true),
        &[],
    );
    let (decoded, _) = io.recv_pdu();
    let PduKind::R2T { ttag, .. } = decoded.kind else {
        panic!("expected R2T");
    };
    io.send_h2c_data(4, ttag, 4096, &[0u8; 4096], false); // offset must be 0
    expect_term_then_close(io.stream(), Some(pdu::fes::DATA_OUT_OF_RANGE));
    assert_target_alive(addr);
}

#[test]
fn ddgst_mismatch_fails_command_keeps_connection() {
    let addr = start_target();
    let mut admin = Client::handshake(addr, true, true);
    let cntlid = admin.connect(0, 32, 0xFFFF, 1);
    let mut io = Client::handshake(addr, true, true);
    io.connect(1, 32, cntlid, 1);

    // In-capsule write with a corrupted data digest, built by hand.
    let sqe = rw_sqe(spec::io_opcode::WRITE, 5, 0, 7, 4096, false);
    let payload = pattern(4096, 1);
    let mut frame = Vec::new();
    let mut hdr = [0u8; 80];
    let n = pdu::encode_capsule_cmd(&mut hdr, &sqe, true, 4096, true);
    frame.extend_from_slice(&hdr[..n]);
    frame.extend_from_slice(&payload);
    let bad_crc = digest::crc32c(&payload) ^ 0xFFFF_FFFF;
    frame.extend_from_slice(&bad_crc.to_le_bytes());
    io.stream().write_all(&frame).unwrap();

    // The command fails with DATA_XFER_ERROR; the connection stays up,
    // by design: kernel nvmet raises a fatal controller error instead
    // (there is no NVMe/TCP data-digest-error FES).
    let cqe = io.recv_response();
    assert_eq!(cqe.cid.get(), 5);
    assert_eq!(
        cqe.status.get() >> 1,
        status::DATA_XFER_ERROR | status::DNR,
        "data digest error status"
    );
    // The same connection keeps serving: a clean write/read round-trips.
    let data = pattern(4096, 9);
    io.send_capsule(&rw_sqe(spec::io_opcode::WRITE, 6, 0, 7, 4096, false), &data);
    assert_eq!(io.recv_response().status.get() >> 1, status::SUCCESS);
    io.send_capsule(&rw_sqe(spec::io_opcode::READ, 7, 0, 7, 4096, true), &[]);
    let (_, got) = io.recv_pdu();
    assert_eq!(got, data, "connection still healthy after digest error");
    let _ = io.recv_response();
    assert_target_alive(addr);
}

/// A target whose IO queues receive through a provided-buffer ring.
fn start_ring_target() -> std::net::SocketAddr {
    let mut config = iotgt_nvme::config::single_memory(NQN, 16);
    config.listen = "127.0.0.1:0".parse().unwrap();
    config.io_threads = 1;
    config.proto.recv_buf_bytes = 256 * 1024;
    iotgt_nvme::tcp::spawn_target(config).expect("target start")
}

/// An admin connection and one IO queue (qid 1) of its controller.
fn admin_and_io(addr: std::net::SocketAddr, hdgst: bool, ddgst: bool) -> (Client, Client) {
    let mut admin = Client::handshake(addr, hdgst, ddgst);
    let cntlid = admin.connect(0, 32, 0xFFFF, 1);
    let mut io = Client::handshake(addr, hdgst, ddgst);
    io.connect(1, 32, cntlid, 1);
    (admin, io)
}

/// One command capsule with in-capsule `data`, as it goes on the wire.
fn capsule_frame(hdgst: bool, ddgst: bool, sqe: &spec::Sqe, data: &[u8]) -> Vec<u8> {
    let mut hdr = [0u8; 80];
    let len = u32::try_from(data.len()).unwrap();
    let n = pdu::encode_capsule_cmd(&mut hdr, sqe, hdgst, len, ddgst);
    let mut frame = hdr[..n].to_vec();
    frame.extend_from_slice(data);
    if ddgst {
        frame.extend_from_slice(&digest::crc32c(data).to_le_bytes());
    }
    frame
}

/// The status of the next response, which must be for `cid`.
fn status_of(client: &mut Client, cid: u16) -> u16 {
    let cqe = client.recv_response();
    assert_eq!(cqe.cid.get(), cid, "response cid");
    cqe.status.get() >> 1
}

/// Read 4 KiB at LBA 0 on an IO queue.
fn read_4k(io: &mut Client, cid: u16) -> Vec<u8> {
    io.send_capsule(&rw_sqe(spec::io_opcode::READ, cid, 0, 7, 4096, true), &[]);
    let (_, got) = io.recv_pdu();
    assert_eq!(status_of(io, cid), status::SUCCESS);
    got
}

/// One block more in-capsule data than IOCCSZ advertises, on an IO queue:
/// the command is refused as nvmet refuses it, its data is discarded, and
/// the connection stays in step with the host.
fn oversized_in_capsule_io(addr: std::net::SocketAddr, hdgst: bool, ddgst: bool) {
    let refused = status::SGL_INVALID_OFFSET | status::DNR;
    let (_admin, mut io) = admin_and_io(addr, hdgst, ddgst);
    let before = pattern(4096, 0x11);
    io.send_capsule(
        &rw_sqe(spec::io_opcode::WRITE, 2, 0, 7, 4096, false),
        &before,
    );
    assert_eq!(status_of(&mut io, 2), status::SUCCESS);

    let len = iotgt_nvme::INLINE_DATA_SIZE + 512;
    let nlb0 = u16::try_from(len / 512 - 1).unwrap();
    let big = pattern(len as usize, 0x22);
    io.send_capsule(
        &rw_sqe(spec::io_opcode::WRITE, 3, 0, nlb0, len, false),
        &big,
    );
    assert_eq!(status_of(&mut io, 3), refused, "oversized in-capsule data");
    // The next command is read from the right place, and the refused
    // write reached no backend.
    assert_eq!(read_4k(&mut io, 4), before, "refused write left the data");

    // The same with the next command right behind it on the wire, and the
    // payload arriving in two pieces.
    let after = pattern(4096, 0x33);
    let mut wire = capsule_frame(
        hdgst,
        ddgst,
        &rw_sqe(spec::io_opcode::WRITE, 5, 0, nlb0, len, false),
        &big,
    );
    wire.extend(capsule_frame(
        hdgst,
        ddgst,
        &rw_sqe(spec::io_opcode::WRITE, 6, 0, 7, 4096, false),
        &after,
    ));
    let (first, rest) = wire.split_at(8000);
    io.stream().write_all(first).unwrap();
    std::thread::sleep(Duration::from_millis(50));
    io.stream().write_all(rest).unwrap();
    assert_eq!(status_of(&mut io, 5), refused, "oversized, pipelined");
    assert_eq!(
        status_of(&mut io, 6),
        status::SUCCESS,
        "the write behind it"
    );
    assert_eq!(read_4k(&mut io, 7), after);
    assert_target_alive(addr);
}

#[test]
fn oversized_in_capsule_io_refused_keeps_connection() {
    oversized_in_capsule_io(start_target(), false, false);
}

#[test]
fn oversized_in_capsule_io_refused_with_digests() {
    oversized_in_capsule_io(start_target(), true, true);
}

#[test]
fn oversized_in_capsule_io_refused_in_ring_mode() {
    oversized_in_capsule_io(start_ring_target(), false, false);
    oversized_in_capsule_io(start_ring_target(), true, true);
}

/// The admin queue's capsule holds 8 KiB of data (`NVME_TCP_ADMIN_CCSZ`):
/// one byte more is refused, discarded, and the connection goes on.
fn oversized_in_capsule_admin(hdgst: bool, ddgst: bool) {
    let addr = start_target();
    let mut admin = Client::handshake(addr, hdgst, ddgst);
    admin.connect(0, 32, 0xFFFF, 1);
    admin.enable_controller(5);
    let refused = status::SGL_INVALID_OFFSET | status::DNR;
    let set_features = |len: u32, cid: u16| {
        let mut sqe = spec::Sqe::zeroed();
        sqe.opcode = spec::admin_opcode::SET_FEATURES;
        sqe.flags = spec::CMD_FLAGS_SGL_METABUF;
        sqe.cid.set(cid);
        sqe.dptr.length.set(len);
        sqe.dptr.sgl_type = spec::sgl::TYPE_DATA_BLOCK_OFFSET;
        sqe
    };
    // A full capsule passes the transport: the command itself is answered.
    let len = 8 * 1024;
    admin.send_capsule(&set_features(len, 6), &pattern(len as usize, 0x44));
    assert_ne!(status_of(&mut admin, 6), refused, "8 KiB fits the capsule");
    let len = len + 1;
    admin.send_capsule(&set_features(len, 2), &pattern(len as usize, 0x44));
    assert_eq!(
        status_of(&mut admin, 2),
        refused,
        "oversized in-capsule data on the admin queue"
    );
    assert_eq!(admin.keep_alive(3), status::SUCCESS, "the next command");
    assert_eq!(admin.identify(1, 0, 4).len(), 4096, "and one with data");
    assert_target_alive(addr);
}

#[test]
fn oversized_in_capsule_admin_refused_keeps_connection() {
    oversized_in_capsule_admin(false, false);
}

#[test]
fn oversized_in_capsule_admin_refused_with_digests() {
    oversized_in_capsule_admin(true, true);
}

#[test]
fn in_capsule_at_the_limit_is_accepted() {
    // Exactly what IOCCSZ advertises still goes through.
    let addr = start_target();
    let (_admin, mut io) = admin_and_io(addr, false, false);
    let len = iotgt_nvme::INLINE_DATA_SIZE;
    let nlb0 = u16::try_from(len / 512 - 1).unwrap();
    let data = pattern(len as usize, 0x55);
    io.send_capsule(
        &rw_sqe(spec::io_opcode::WRITE, 2, 0, nlb0, len, false),
        &data,
    );
    assert_eq!(status_of(&mut io, 2), status::SUCCESS);
    io.send_capsule(&rw_sqe(spec::io_opcode::READ, 3, 0, nlb0, len, true), &[]);
    let (_, got) = io.recv_pdu();
    assert_eq!(got, data);
    assert_eq!(status_of(&mut io, 3), status::SUCCESS);
}

#[test]
fn in_capsule_over_mdts_terminates() {
    // Beyond MDTS the capsule is a protocol error, as before: C2HTermReq.
    let addr = start_target();
    let (_admin, mut io) = admin_and_io(addr, false, false);
    let len = iotgt_nvme::MDTS_BYTES + 512;
    let nlb0 = u16::try_from(len / 512 - 1).unwrap();
    let mut hdr = [0u8; 80];
    let sqe = rw_sqe(spec::io_opcode::WRITE, 2, 0, nlb0, len, false);
    let n = pdu::encode_capsule_cmd(&mut hdr, &sqe, false, len, false);
    io.stream().write_all(&hdr[..n]).unwrap();
    expect_term_then_close(io.stream(), Some(pdu::fes::DATA_LIMIT_EXCEEDED));
    assert_target_alive(addr);
}

#[test]
fn garbage_after_handshake_terminates() {
    let addr = start_target();
    let mut admin = Client::handshake(addr, false, false);
    admin.connect(0, 32, 0xFFFF, 1);
    // Deterministic pseudo-random garbage.
    let mut state = 0x1234_5678_u32;
    let garbage: Vec<u8> = (0..512)
        .map(|_| {
            state = state.wrapping_mul(1664525).wrapping_add(1013904223);
            (state >> 24) as u8
        })
        .collect();
    let _ = admin.stream().write_all(&garbage);
    expect_term_then_close(admin.stream(), None);
    assert_target_alive(addr);
}

#[test]
fn mid_r2t_disconnect_recovers() {
    let addr = start_target();
    let mut admin = Client::handshake(addr, false, false);
    let cntlid = admin.connect(0, 32, 0xFFFF, 1);
    {
        let mut io = Client::handshake(addr, false, false);
        io.connect(1, 32, cntlid, 1);
        // Solicit 128K, deliver only 64K, drop the socket.
        io.send_capsule(
            &rw_sqe(spec::io_opcode::WRITE, 6, 0, 255, 131_072, true),
            &[],
        );
        let (decoded, _) = io.recv_pdu();
        assert!(matches!(decoded.kind, PduKind::R2T { .. }));
        io.send_h2c_data(6, 0, 0, &pattern(65_536, 3), false);
        // io drops here: connection torn down with the slot mid-receive.
    }
    std::thread::sleep(Duration::from_millis(200));
    assert_target_alive(addr);
}

#[test]
fn second_connect_on_admin_queue_rejected() {
    // A second Connect on an already-bound admin queue must be rejected
    // (not mint and leak another cntlid). The connection stays usable.
    let addr = start_target();
    let mut admin = Client::handshake(addr, false, false);
    let cntlid = admin.connect(0, 32, 0xFFFF, 1);
    assert!(cntlid >= 1);

    // Re-send Connect through the normal command path; expect a
    // non-success status, connection alive.
    let (sqe, data) = connect_sqe(0, 32, 0xFFFF, 0x55);
    admin.send_capsule(&sqe, data.as_bytes());
    let cqe = admin.recv_response();
    assert_eq!(cqe.cid.get(), 0x55);
    assert_ne!(
        cqe.status.get() >> 1,
        status::SUCCESS,
        "duplicate connect must fail"
    );
    // The original controller still works: enable + identify succeed.
    admin.enable_controller(0x56);
    let id = admin.identify(spec::cns::CONTROLLER, 0, 0x57);
    assert_eq!(id.len(), 4096);
}

#[test]
fn refused_io_connect_points_to_the_field_at_fault() {
    // Result DW0 of the refusal, with the values nvmet sends: the host
    // logs the field it points to. A duplicate qid is ours alone: nvmet
    // refuses that with another status and leaves DW0 at 0.
    const QID: u32 = 0x0000_002A;
    const CNTLID: u32 = 0x0001_0010;
    const SUBSYSNQN: u32 = 0x0001_0100;

    let addr = start_target(); // one IO queue granted
    let mut admin = Client::handshake(addr, false, false);
    let good = admin.connect(0, 32, 0xFFFF, 1);
    let mut io = Client::handshake(addr, false, false);
    io.connect(1, 32, good, 1);

    let bad = good + 1;
    let other_host = "nqn.2014-08.org.nvmexpress:uuid:someone-else";
    for (what, qid, cntlid, nqn, host, field) in [
        ("qid above the granted count", 1000, good, NQN, HOSTNQN, QID),
        ("qid in use", 1, good, NQN, HOSTNQN, QID),
        ("unknown cntlid", 1, bad, NQN, HOSTNQN, CNTLID),
        ("another host", 1, good, NQN, other_host, CNTLID),
        (
            "not the controller's",
            1,
            good,
            DISCOVERY_NQN,
            HOSTNQN,
            CNTLID,
        ),
        ("no such subsystem", 1, good, "nqn.none", HOSTNQN, SUBSYSNQN),
        ("nor cntlid", 1, bad, "nqn.none", HOSTNQN, SUBSYSNQN),
    ] {
        let mut io = Client::handshake(addr, false, false);
        let (sqe, mut data) = connect_sqe(qid, 32, cntlid, 1);
        data.subsysnqn = [0; 256];
        data.subsysnqn[..nqn.len()].copy_from_slice(nqn.as_bytes());
        data.hostnqn = [0; 256];
        data.hostnqn[..host.len()].copy_from_slice(host.as_bytes());
        io.send_capsule(&sqe, data.as_bytes());
        let cqe = io.recv_response();
        let refused = status::CONNECT_INVALID_PARAM | status::DNR;
        assert_eq!(cqe.status.get() >> 1, refused, "{what}");
        let result = cqe.result.get();
        assert_eq!(result, field, "{what}: {result:#010x}, not {field:#010x}");
    }
}

#[test]
fn cc_enable_before_connect_rejected() {
    // The only way to reach the dispatcher with cntlid 0 and the queue
    // still alive is a structurally-valid Connect that fails logically
    // (unknown subsystem): the connection stays up, no controller bound.
    // A Property Set CC then must be rejected (no enabling a cntlid-0
    // controller).
    let addr = start_target();
    let mut client = Client::handshake(addr, false, false);
    let (sqe, mut data) = connect_sqe(0, 32, 0xFFFF, 1);
    data.subsysnqn = [0u8; 256];
    let bogus = b"nqn.2026-06.io.iotgt:does-not-exist";
    data.subsysnqn[..bogus.len()].copy_from_slice(bogus);
    client.send_capsule(&sqe, data.as_bytes());
    let cqe = client.recv_response();
    assert_ne!(
        cqe.status.get() >> 1,
        status::SUCCESS,
        "connect to unknown subsys must fail"
    );
    // Controller never bound; CC.EN must be rejected.
    let status_code = client.set_property_cc(0x10, 2);
    assert_ne!(
        status_code,
        status::SUCCESS,
        "CC.EN before connect must fail"
    );
}

#[test]
fn kato_expiry_closes_connection() {
    let addr = start_target();
    let mut admin = Client::handshake(addr, false, false);
    // Connect with KATO = 1s, then go silent: the liveness tick runs every
    // kato/2 = 500ms and expires the controller at 2*kato + one tick =
    // 2.5s, so we must be closed in ~3s.
    let cntlid = admin.connect_with_kato(0, 32, 0xFFFF, 1, 1_000);
    assert!(cntlid >= 1);
    let start = Instant::now();
    admin
        .stream()
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    let mut buf = [0u8; 64];
    let n = common::read_some(admin.stream(), &mut buf).unwrap_or(0);
    assert_eq!(n, 0, "server should close the silent connection");
    let elapsed = start.elapsed();
    assert!(
        elapsed < Duration::from_secs(18),
        "keep-alive expiry too slow: {elapsed:?}"
    );
    // Controller must be gone: a fresh admin connect gets a new cntlid
    // and the target is healthy.
    assert_target_alive(addr);
}

/// An admin command that keeps `len` bytes of host data resident: a
/// transport SGL and no in-capsule data.
fn admin_host_data_sqe(opcode: u8, cid: u16, cdw10: u32, len: u32) -> spec::Sqe {
    let mut sqe = spec::Sqe::zeroed();
    sqe.opcode = opcode;
    sqe.flags = spec::CMD_FLAGS_SGL_METABUF;
    sqe.cid.set(cid);
    sqe.cdw10.set(cdw10);
    sqe.dptr.length.set(len);
    sqe.dptr.sgl_type = spec::sgl::TYPE_TRANSPORT_DATA_BLOCK;
    sqe
}

/// The next PDU must be the response to `cid`: no R2T comes first.
fn expect_response_without_r2t(admin: &mut Client, cid: u16, what: &str) -> u16 {
    let (decoded, _) = admin.recv_pdu();
    let PduKind::CapsuleResp(cqe) = decoded.kind else {
        panic!("{what}: expected the response, got {:?}", decoded.kind);
    };
    assert_eq!(cqe.cid.get(), cid, "{what}");
    cqe.status.get() >> 1
}

/// An admin queue of an enabled controller.
fn enabled_admin(addr: std::net::SocketAddr) -> Client {
    let mut admin = Client::handshake(addr, false, false);
    admin.connect(0, 32, 0xFFFF, 1);
    admin.enable_controller(2);
    admin
}

/// The admin queue still serves, so no slot was left waiting for data.
fn assert_admin_serves(admin: &mut Client, cid: u16) {
    assert_eq!(
        admin.get_features(spec::feat::NUM_QUEUES, cid).status.get() >> 1,
        status::SUCCESS
    );
}

// The admin queue executes one command with host data, AUTH_SEND. Any
// other admin command that announces resident host data is dispatched at
// once: no buffer is leased for it and no R2T is sent. The two tests below
// are the unsupported opcode and the supported one that reads no data.

#[test]
fn admin_queue_solicits_no_data_unsupported_opcode() {
    const SECURITY_SEND: u8 = 0x81;
    let addr = start_target();
    let mut admin = enabled_admin(addr);
    // Within the admin pool's slot, within MDTS, and beyond MDTS.
    for (cid, len) in [(3, 4096), (4, 131_072), (5, 16 << 20)] {
        admin.send_capsule(&admin_host_data_sqe(SECURITY_SEND, cid, 0, len), &[]);
        assert_eq!(
            expect_response_without_r2t(&mut admin, cid, "Security Send"),
            status::INVALID_OPCODE | status::DNR,
            "Security Send of {len} bytes"
        );
    }
    assert_admin_serves(&mut admin, 6);
    assert_target_alive(addr);
}

#[test]
fn admin_queue_solicits_no_data_set_features() {
    let addr = start_target();
    let mut admin = enabled_admin(addr);
    // Set Features never reads host data: Host Identifier is answered
    // without it.
    let host_id = u32::from(spec::feat::HOST_ID);
    admin.send_capsule(
        &admin_host_data_sqe(spec::admin_opcode::SET_FEATURES, 3, host_id, 16),
        &[],
    );
    assert_eq!(
        expect_response_without_r2t(&mut admin, 3, "Set Features"),
        status::SUCCESS
    );
    assert_admin_serves(&mut admin, 4);
    assert_target_alive(addr);
}

/// Identify returns 4096 bytes, so a host buffer of any other length is
/// refused before data is sent.
#[test]
fn identify_refuses_other_buffer_lengths() {
    let addr = start_target();
    let mut admin = enabled_admin(addr);
    let identify = |cid, cns: u8, len| {
        let mut sqe = admin_host_data_sqe(spec::admin_opcode::IDENTIFY, cid, u32::from(cns), len);
        sqe.nsid.set(1);
        sqe
    };
    for cns in [
        spec::cns::NAMESPACE,
        spec::cns::CONTROLLER,
        spec::cns::ACTIVE_NS_LIST,
        spec::cns::NS_DESC_LIST,
    ] {
        for len in [0, 512, 8192] {
            admin.send_capsule(&identify(3, cns, len), &[]);
            assert_eq!(
                expect_response_without_r2t(&mut admin, 3, "Identify"),
                status::DATA_SGL_LEN_INVALID | status::DNR,
                "CNS {cns:#x}, SGL of {len} bytes"
            );
        }
    }
    // An RDMA host's keyed SGL: the byte after the 24-bit length is the key.
    let mut keyed = identify(4, spec::cns::CONTROLLER, 4096 | 0xAB << 24);
    keyed.dptr.sgl_type = 0x40;
    admin.send_capsule(&keyed, &[]);
    let (decoded, payload) = admin.recv_pdu();
    assert!(matches!(decoded.kind, PduKind::C2HData { .. }));
    assert_eq!(payload.len(), 4096, "keyed SGL");
    assert_eq!(status_of(&mut admin, 4), status::SUCCESS);
    assert_target_alive(addr);
}

#[test]
fn io_queue_dsm_by_r2t() {
    // IO queues still solicit resident host data: a Dataset Management
    // range list behind a transport SGL arrives by R2T.
    let addr = start_target();
    let mut admin = Client::handshake(addr, false, false);
    let cntlid = admin.connect(0, 32, 0xFFFF, 1);
    let mut io = Client::handshake(addr, false, false);
    io.connect(1, 32, cntlid, 1);

    let data = pattern(4096, 0x33);
    io.send_capsule(&rw_sqe(spec::io_opcode::WRITE, 2, 0, 7, 4096, false), &data);
    assert_eq!(io.recv_response().status.get() >> 1, status::SUCCESS);

    // One range, deallocate: 8 blocks at LBA 0.
    let mut sqe = spec::Sqe::zeroed();
    sqe.opcode = spec::io_opcode::DSM;
    sqe.flags = spec::CMD_FLAGS_SGL_METABUF;
    sqe.cid.set(3);
    sqe.nsid.set(1);
    sqe.cdw11.set(1 << 2);
    sqe.dptr.length.set(16);
    sqe.dptr.sgl_type = spec::sgl::TYPE_TRANSPORT_DATA_BLOCK;
    io.send_capsule(&sqe, &[]);
    let (decoded, _) = io.recv_pdu();
    let PduKind::R2T {
        cid,
        ttag,
        offset,
        length,
    } = decoded.kind
    else {
        panic!("expected an R2T, got {:?}", decoded.kind);
    };
    assert_eq!((cid, offset, length), (3, 0, 16));
    let mut range = [0u8; 16];
    range[4..8].copy_from_slice(&8u32.to_le_bytes());
    io.send_h2c_data(3, ttag, 0, &range, true);
    assert_eq!(io.recv_response().status.get() >> 1, status::SUCCESS, "DSM");
    assert_target_alive(addr);
}
