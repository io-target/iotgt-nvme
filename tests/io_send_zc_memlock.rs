#![allow(clippy::cast_possible_truncation)] // test sizes bounded by constants

//! `--send-zc` goes on when `RLIMIT_MEMLOCK` drops below one slot buffer
//! after the queue is up. The queue's buffers are registered with io_uring
//! at Connect, and a vectored fixed-buffer send reuses that registration,
//! so the lower limit must not fail a send, nor end the send task (the
//! host would see no completions until its 30 s IO timeout).
//!
//! This does not reach the sender's copy fallback for a send that fails
//! with ENOMEM: only plain SENDMSG_ZC pins pages, and an IO queue whose
//! buffers cannot be registered is refused. That code is in the library,
//! and so is its missing test (io-target/iotgt issue 11).
//!
//! This file holds exactly one test: the rlimit is process-wide, so
//! it must not share a binary with other tests.

mod common;

use std::time::Duration;

use common::{Client, NQN, rw_sqe};
use iotgt_nvme::pdu::PduKind;
use iotgt_nvme::{spec, status};

const BLOCK: u64 = 512;
const BIG: u32 = 131_072;
const DEPTH: u16 = 8;

/// Cap RLIMIT_MEMLOCK below one slot buffer (process-wide), so any send
/// that pinned its pages would fail with ENOMEM.
fn cap_memlock() {
    let cap = libc::rlimit {
        rlim_cur: 64 * 1024,
        rlim_max: 64 * 1024,
    };
    // SAFETY: plain syscall on a local struct; lowering our own limit.
    let rc = unsafe { libc::setrlimit(libc::RLIMIT_MEMLOCK, &cap) };
    assert_eq!(rc, 0, "setrlimit(RLIMIT_MEMLOCK)");
}

#[test]
fn zc_survives_memlock_exhaustion() {
    let mut config = iotgt_nvme::config::single_memory(NQN, 64);
    config.listen = "127.0.0.1:0".parse().unwrap();
    config.io_threads = 1;
    config.proto.send_zc = true;
    let addr = iotgt_nvme::tcp::spawn_target(config).expect("target start");

    // The queue-thread pool (and its io_uring rings) spawns lazily on the
    // first connection, so open both queues first to force the rings into
    // existence under the normal rlimit. Capping before they exist would
    // run ring creation — and the admin queue's serving thread — under the
    // 64K limit and hang the admin connect (which has no read timeout).
    let mut admin = Client::handshake(addr, false, false);
    let cntlid = admin.connect(0, 32, 0xFFFF, 1);
    let mut io = Client::handshake(addr, false, false);
    io.connect(1, DEPTH, cntlid, 1);
    // Should the send task end on a failed send, the reads below never
    // complete; fail fast instead of hanging.
    io.stream()
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();

    // Cap only after the rings exist: pinned-page accounting happens
    // per ZC send against the limit current at send time.
    cap_memlock();

    // Seed data.
    let mut data = vec![0u8; BIG as usize];
    for (i, b) in data.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(7);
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

    // Full-depth 128K read bursts: every response batch takes the ZC
    // path.
    for round in 0..10 {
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
    }
}
