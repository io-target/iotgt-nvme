#![allow(clippy::cast_possible_truncation)] // test sizes bounded by constants

//! `--send-zc` under a `RLIMIT_MEMLOCK` that holds one slot buffer but not
//! a full-depth batch, lowered after the queue is up: bursts, each followed
//! by an idle gap and one more read, which checks that the batch's
//! notifications are reaped and every tag is released with no further work.
//!
//! The limit no longer makes a batch part zero-copy and part copy, which
//! this test was written for: the queue's buffers are registered, and a
//! fixed-buffer send pins no pages. See `io_send_zc_memlock.rs`, and
//! io-target/iotgt issue 11 for the test of the mixed batch.
//!
//! A file of its own, as the rlimit is process-wide and the two tests use
//! different limits.

mod common;

use std::time::Duration;

use common::{Client, NQN, rw_sqe};
use iotgt_nvme::pdu::PduKind;
use iotgt_nvme::{spec, status};

const BLOCK: u64 = 512;
const BIG: u32 = 131_072;
const DEPTH: u16 = 8;

/// Two slot buffers' worth: more than one ZC op's first pins, far
/// less than a full-depth burst batch (DEPTH × 128K = 1 MiB).
fn cap_memlock() {
    let cap = libc::rlimit {
        rlim_cur: 256 * 1024,
        rlim_max: 256 * 1024,
    };
    // SAFETY: plain syscall on a local struct; lowering our own limit.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &cap) };
    assert_eq!(rc, 0, "setrlimit(RLIMIT_MEMLOCK)");
}

#[test]
fn zc_batches_over_the_memlock_limit_release_every_tag() {
    let mut config = iotgt_nvme::config::single_memory(NQN, 64);
    config.listen = "127.0.0.1:0".parse().unwrap();
    config.io_threads = 1;
    config.proto.send_zc = true;
    let addr = iotgt_nvme::tcp::spawn_target(config).expect("target start");

    // The queue-thread pool (and its io_uring rings) spawns lazily on the
    // first connection, so open both queues first to force the rings into
    // existence under the normal rlimit. Capping before they exist would
    // run ring creation — and the admin queue's serving thread — under the
    // 256K limit and hang the admin connect (which has no read timeout).
    let mut admin = Client::handshake(addr, false, false);
    let cntlid = admin.connect(0, 32, 0xFFFF, 1);
    let mut io = Client::handshake(addr, false, false);
    io.connect(1, DEPTH, cntlid, 1);
    io.stream()
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();

    // Cap only after the rings exist: pinned-page accounting happens
    // per ZC send against the limit current at send time.
    cap_memlock();

    // Seed data.
    let mut data = vec![0u8; BIG as usize];
    for (i, b) in data.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(11).wrapping_add(3);
    }
    let nlb0 = u16::try_from(u64::from(BIG) / BLOCK - 1).unwrap();
    let mut sqe = rw_sqe(spec::io_opcode::WRITE, 1, 0, nlb0, BIG, true);
    sqe.nsid.set(1);
    io.send_capsule(&sqe, &[]);
    let (decoded, _) = io.recv_pdu();
    let PduKind::R2T { ttag, .. } = decoded.kind else {
        panic!("expected R2T, got {:?}", decoded.kind);
    };
    io.send_h2c_data(1, ttag, 0, &data, true);
    let cqe = io.recv_response();
    assert_eq!(cqe.status.get() >> 1, status::SUCCESS);

    // Full-depth bursts make ~1 MiB batches, over the 256 KiB limit. The
    // idle gap + probe per round checks that reaping a batch releases
    // every tag with no further work.
    for round in 0..20 {
        for cid in 0..DEPTH {
            let mut sqe = rw_sqe(spec::io_opcode::READ, 100 + cid, 0, nlb0, BIG, true);
            sqe.nsid.set(1);
            io.send_capsule(&sqe, &[]);
        }
        let mut responses = 0;
        while responses < usize::from(DEPTH) {
            let (decoded, payload) = io.recv_pdu();
            match decoded.kind {
                PduKind::C2HData { .. } => {
                    assert_eq!(payload, data, "corrupted read in round {round}");
                }
                PduKind::CapsuleResp(cqe) => {
                    assert_eq!(cqe.status.get() >> 1, status::SUCCESS);
                    responses += 1;
                }
                other => panic!("unexpected PDU {other:?} in round {round}"),
            }
        }

        // Idle: the batch's notifs must be reaped without new
        // send work before the probe can claim a tag.
        std::thread::sleep(Duration::from_millis(10));
        let mut sqe = rw_sqe(spec::io_opcode::READ, 400, 0, nlb0, BIG, true);
        sqe.nsid.set(1);
        io.send_capsule(&sqe, &[]);
        let (decoded, _) = io.recv_pdu();
        assert!(matches!(decoded.kind, PduKind::C2HData { .. }));
        let cqe = io.recv_response();
        assert_eq!(cqe.status.get() >> 1, status::SUCCESS);
    }
}
