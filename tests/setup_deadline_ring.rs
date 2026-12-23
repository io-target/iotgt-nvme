//! `--recv-buf-mb`: a peer whose Connect was refused gives its slot back at
//! the setup deadline, also when its receive loop waits for a ring buffer.
//!
//! In ring mode a write's in-capsule payload stays in the receive ring until
//! its response is sent. A peer that sends writes and reads no response blocks
//! the send path, so both ring buffers stay in use and the receive loop waits
//! for one of them. Shutting the socket down does not end that wait.
//!
//! This file holds exactly one test: it watches the process-wide queue-thread
//! pool, which goes away only once every connection permit is back.

mod common;

use std::io::Write;
use std::time::{Duration, Instant};

use common::{Client, NQN, rw_sqe};
use iotgt_nvme::pdu::{self, PduKind};
use iotgt_nvme::{spec, status};
use zerocopy::IntoBytes;

/// Queue-thread pool threads of this process.
fn pool_threads() -> usize {
    std::fs::read_dir("/proc/self/task")
        .unwrap()
        .filter_map(|t| std::fs::read_to_string(t.ok()?.path().join("comm")).ok())
        .filter(|name| name.starts_with("iotgt-io") || name.starts_with("iotgt-admin"))
        .count()
}

#[test]
fn a_refused_peer_that_uses_up_the_ring_frees_its_slot() {
    let deadline = Duration::from_secs(10);
    let mut config = iotgt_nvme::config::single_memory(NQN, 8);
    config.listen = "127.0.0.1:0".parse().unwrap();
    config.io_threads = 1;
    config.handshake_timeout = deadline;
    config.idle_teardown = Some(Duration::from_millis(100));
    config.proto.recv_buf_bytes = 64 * 1024; // two 32 KiB buffers
    let addr = iotgt_nvme::tcp::spawn_target(config).expect("target start");

    let start = Instant::now();
    let mut io = Client::handshake(addr, false, false);
    let (sqe, data) = common::connect_sqe(1, 128, 77, 1);
    io.send_capsule(&sqe, data.as_bytes());
    let (refused, _) = io.recv_pdu();
    let PduKind::CapsuleResp(cqe) = refused.kind else {
        panic!("expected a response, got {:?}", refused.kind);
    };
    assert_ne!(cqe.status.get() >> 1, status::SUCCESS);

    // 1 KiB writes: about 60 of them fill the ring, well inside 128 tags. The
    // unread responses first have to fill the target's send buffer, which can
    // take megabytes of these 24 bytes each: so small writes, many at a time.
    let sqe = rw_sqe(spec::io_opcode::WRITE, 2, 0, 1, 1024, false);
    let mut hdr = [0u8; 80];
    let n = pdu::encode_capsule_cmd(&mut hdr, &sqe, false, 1024, false);
    let mut capsule = hdr[..n].to_vec();
    capsule.extend_from_slice(&[0u8; 1024]);
    let burst = capsule.repeat(64);
    let stream = io.stream();
    stream
        .set_write_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    while stream.write_all(&burst).is_ok() {
        assert!(
            start.elapsed() < deadline,
            "the target never stopped reading"
        );
    }
    eprintln!("the target stopped reading after {:?}", start.elapsed());
    assert!(pool_threads() > 0);

    // The deadline, up to 5 s of teardown, and the pool's idle time.
    let limit = deadline + Duration::from_secs(12);
    while pool_threads() > 0 {
        assert!(start.elapsed() < limit, "the slot was not freed");
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(start.elapsed() >= deadline, "freed early");
}
