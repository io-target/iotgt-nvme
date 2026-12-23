//! A peer that stops sending before its Connect is complete, or whose
//! Connect is refused, is closed at
//! the setup deadline (`NvmeConfig::icreq_timeout` up to the ICReq,
//! `TargetConfig::handshake_timeout` up to the Connect), and its
//! connection slot is free again.

mod common;

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::sync::{Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use common::{Client, NQN, Wire};
use iotgt_nvme::pdu::PduKind;
use iotgt_nvme::spec;
use zerocopy::IntoBytes;

/// A limit no test reaches.
const NEVER: Duration = Duration::from_secs(600);

/// The harness's connection limit.
const SLOTS: usize = 256;

/// A target with these limits up to the ICReq and up to the Connect.
fn target(icreq: Duration, connect: Duration) -> SocketAddr {
    let mut config = iotgt_nvme::config::single_memory(NQN, 8);
    config.listen = "127.0.0.1:0".parse().unwrap();
    config.io_threads = 1;
    config.proto.icreq_timeout = icreq;
    config.handshake_timeout = connect;
    // Hundreds of queues at once: keep their pinned buffers small.
    config.queue_buf_bytes = 1 << 20;
    iotgt_nvme::tcp::spawn_target(config).expect("target start")
}

fn icreq() -> [u8; 128] {
    let mut pdu = [0u8; 128];
    assert_eq!(
        iotgt_nvme::pdu::encode_icreq(&mut pdu, false, false, 4),
        128
    );
    pdu
}

/// Held by a test that fills every slot, so that one does at a time: both
/// ends of each connection are open files of this process, and two such tests
/// pass the usual limit of 1024.
fn my_turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(PoisonError::into_inner)
}

/// Where a peer stops.
#[derive(Clone, Copy, Debug)]
enum Stage {
    Silent,
    InsideIcreq,
    AfterIcresp,
    InsideConnect,
}

/// A peer that sends what comes before `stage`, and then nothing.
fn stall(addr: SocketAddr, stage: Stage) -> TcpStream {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    match stage {
        Stage::Silent => {}
        Stage::InsideIcreq => stream.write_all(&icreq()[..100]).unwrap(),
        Stage::AfterIcresp | Stage::InsideConnect => {
            stream.write_all(&icreq()).unwrap();
            stream.read_exact(&mut [0u8; 128]).expect("an ICResp");
            if let Stage::InsideConnect = stage {
                // The common header of a command capsule: type 4, HLEN 72,
                // PDO 72, PLEN 72 + 1024.
                stream.write_all(&[4, 0, 72, 72, 0x48, 4, 0, 0]).unwrap();
            }
        }
    }
    stream
}

/// Whether a new host gets an ICResp.
fn served(addr: SocketAddr) -> bool {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream.write_all(&icreq()).is_ok() && stream.read_exact(&mut [0u8; 128]).is_ok()
}

/// As many stalled peers as there are slots lock out every host, but only
/// until the limit for their stage.
#[test]
fn peers_that_stall_before_their_icreq_is_complete_free_their_slots() {
    let deadline = Duration::from_secs(3);
    let addr = target(deadline, NEVER);
    stalled_peers_lose_their_slots(addr, deadline, &[Stage::Silent, Stage::InsideIcreq]);
}

#[test]
fn peers_that_stall_before_their_connect_is_complete_free_their_slots() {
    let deadline = Duration::from_secs(3);
    let addr = target(NEVER, deadline);
    stalled_peers_lose_their_slots(addr, deadline, &[Stage::AfterIcresp, Stage::InsideConnect]);
}

fn stalled_peers_lose_their_slots(addr: SocketAddr, deadline: Duration, stages: &[Stage]) {
    let _turn = my_turn();
    let start = Instant::now();
    let stalled: Vec<_> = stages
        .iter()
        .copied()
        .cycle()
        .take(SLOTS)
        .map(|stage| (stage, stall(addr, stage)))
        .collect();
    assert!(!served(addr), "the stalled peers hold every slot");
    assert!(start.elapsed() < deadline, "too slow to test the deadline");

    for (i, (stage, mut stream)) in stalled.into_iter().enumerate() {
        match common::read_some(&mut stream, &mut [0u8; 1]) {
            Ok(0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => panic!("{stage:?}: not closed: {other:?}"),
        }
        // The accept cannot come before the connect, so no close can come
        // before this.
        let closed = start.elapsed();
        assert!(closed >= deadline, "{stage:?} {i}: closed after {closed:?}");
    }
    // A slot is free just after its socket is closed.
    let closed = Instant::now();
    while !served(addr) {
        assert!(
            closed.elapsed() < Duration::from_secs(10),
            "no slot was freed"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

/// What a peer does after its Connect was refused.
#[derive(Clone, Copy, Debug)]
enum Refused {
    /// Nothing, on an admin queue.
    Admin,
    /// Nothing, on an IO queue.
    Io,
    /// It sends more writes than the queue has tags and never sends their
    /// data, so the receive loop waits for a tag that nothing will free.
    OutOfTags,
    /// Its first command is not a Connect, but a Property Get dressed as one.
    NotAConnect,
}

/// A peer whose Connect is refused.
fn refuse(addr: SocketAddr, then: Refused) -> Client {
    let stream = TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(20)))
        .unwrap();
    stream.set_nodelay(true).unwrap();
    let mut client = Client::handshake_on(Wire::Plain(stream), false, false);
    if let Refused::NotAConnect = then {
        let (mut sqe, data) = common::connect_sqe(0, 32, 0xFFFF, 1);
        sqe.as_mut_bytes()[4] = iotgt_nvme::fabrics::fctype::PROPERTY_GET;
        client.send_capsule(&sqe, data.as_bytes());
        client.recv_response();
        return client;
    }
    let cqe = match then {
        Refused::Admin => client.connect_admin("nqn.unknown", 0, 1),
        Refused::Io => client.connect_io(1, 77, 1),
        Refused::OutOfTags => {
            // A queue of two entries, for no controller.
            let (sqe, data) = common::connect_sqe(1, 2, 77, 1);
            client.send_capsule(&sqe, data.as_bytes());
            client.recv_response()
        }
        Refused::NotAConnect => unreachable!("returned above"),
    };
    assert_eq!(
        cqe.status.get() >> 1,
        iotgt_nvme::status::CONNECT_INVALID_PARAM | iotgt_nvme::status::DNR
    );
    if let Refused::OutOfTags = then {
        for cid in 0..3 {
            let sqe = common::rw_sqe(spec::io_opcode::WRITE, cid, 0, 7, 4096, true);
            client.send_capsule(&sqe, &[]);
        }
        for _ in 0..2 {
            let (pdu, _) = client.recv_pdu();
            assert!(matches!(pdu.kind, PduKind::R2T { .. }), "{:?}", pdu.kind);
        }
    }
    client
}

/// A peer whose Connect was refused gets the answer, and may keep its slot
/// until the deadline only.
fn refused_peers_lose_their_slots(then: &[Refused]) {
    let _turn = my_turn();
    let deadline = Duration::from_secs(4);
    let addr = target(NEVER, deadline);
    let start = Instant::now();
    let refused: Vec<_> = then
        .iter()
        .cycle()
        .take(SLOTS)
        .map(|&then| (then, refuse(addr, then)))
        .collect();
    assert!(!served(addr), "the refused peers hold every slot");
    assert!(start.elapsed() < deadline, "too slow to test the deadline");

    for (i, (then, mut client)) in refused.into_iter().enumerate() {
        match common::read_some(client.stream(), &mut [0u8; 1]) {
            Ok(0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            other => panic!("{then:?} {i}: not closed: {other:?}"),
        }
        let closed = start.elapsed();
        assert!(closed >= deadline, "{then:?} {i}: closed after {closed:?}");
    }
    let closed = Instant::now();
    while !served(addr) {
        assert!(
            closed.elapsed() < Duration::from_secs(10),
            "no slot was freed"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[test]
fn refused_peers_are_closed_at_the_deadline_and_free_their_slots() {
    refused_peers_lose_their_slots(&[Refused::Admin, Refused::Io]);
}

#[test]
fn peers_that_send_no_connect_free_their_slots() {
    refused_peers_lose_their_slots(&[Refused::NotAConnect]);
}

/// Closing the socket alone does not end a receive loop that waits for a tag.
#[test]
fn refused_peers_that_use_up_their_tags_free_their_slots() {
    refused_peers_lose_their_slots(&[Refused::OutOfTags]);
}

/// The deadline ends no peer that is slow but done in time, and it does
/// not follow the connection past its setup.
#[test]
fn a_slow_peer_is_served_and_outlives_the_deadline() {
    let deadline = Duration::from_secs(3);
    let addr = target(deadline, deadline);
    let start = Instant::now();
    let stream = TcpStream::connect(addr).unwrap();
    stream.set_nodelay(true).unwrap();
    std::thread::sleep(Duration::from_millis(300));
    let mut admin = Client::handshake_on(Wire::Plain(stream), false, false);
    std::thread::sleep(Duration::from_millis(300));
    admin.connect(0, 32, 0xFFFF, 1);
    admin.enable_controller(2);
    std::thread::sleep((deadline + Duration::from_secs(1)).saturating_sub(start.elapsed()));
    assert_eq!(admin.keep_alive(3), iotgt_nvme::status::SUCCESS);
}

/// Linux sets up all its IO queues, TLS handshakes included, before it sends
/// the first IO Connect. The queue set up first may wait past the limit for the
/// ICReq, on a target whose default leaves minutes for that.
#[test]
fn a_host_may_connect_a_queue_long_after_its_icreq() {
    let limit = Duration::from_secs(1);
    let addr = target(limit, NEVER);
    let mut admin = Client::handshake(addr, false, false);
    let cntlid = admin.connect(0, 32, 0xFFFF, 1);
    let mut io = Client::handshake(addr, false, false);
    std::thread::sleep(limit * 3);
    let cqe = io.connect_io(1, cntlid, 1);
    assert_eq!(cqe.status.get() >> 1, iotgt_nvme::status::SUCCESS);

    let config = iotgt_nvme::config::single_memory(NQN, 8);
    assert_eq!(config.proto.icreq_timeout, Duration::from_secs(10));
    assert_eq!(config.handshake_timeout, Duration::from_secs(120));
}

/// `Duration::MAX` stands for no deadline.
#[test]
fn a_target_without_a_deadline_serves() {
    let addr = target(Duration::MAX, Duration::MAX);
    let mut admin = Client::handshake(addr, false, false);
    admin.connect(0, 32, 0xFFFF, 1);
}
