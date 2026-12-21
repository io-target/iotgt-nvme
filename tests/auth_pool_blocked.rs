//! FFDHE authentication while the offload pool is busy.
//!
//! The pool never refuses a job: one that finds every helper thread busy
//! queues, as kernel nvmet only slows down under load. These tests block
//! or flood the pool's threads and watch what a host sees meanwhile.
//!
//! The pool is per process, so a busy pool stalls every FFDHE exchange in
//! this binary, short deadlines included: the tests take turns, and the
//! file holds nothing else.

mod common;

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant};

use common::{
    Client, ExchangeResult, HOSTNQN, HostExchange, KEY_XX00, NQN, auth_cmd, auth_target_with_ctl,
    ctl, group_target, negotiate_msg,
};
use iotgt_nvme::dhchap::{HashId, HostAuth};
use iotgt_nvme::fabrics::fctype;
use iotgt_nvme::ffdhe::DhGroup;
use iotgt_nvme::testing::block_pool;
use iotgt_nvme::{fabrics, spec, status};
use zerocopy::{FromBytes, FromZeros, IntoBytes};

const HASHES: [u8; 3] = [1, 2, 3];
const GROUPS: [u8; 6] = [0, 1, 2, 3, 4, 5];

/// One test at a time: they share the process's pool.
fn turn() -> MutexGuard<'static, ()> {
    static TURN: Mutex<()> = Mutex::new(());
    TURN.lock().unwrap_or_else(|e| e.into_inner())
}

/// The completion status without the phase bit.
fn st(cqe: &spec::Cqe) -> u16 {
    cqe.status.get() >> 1
}

/// A keyed host's admin queue after Connect with `kato_ms`.
fn keyed_admin(addr: std::net::SocketAddr, kato_ms: u32) -> Client {
    let mut c = Client::handshake(addr, false, false);
    assert_eq!(st(&c.connect_admin(NQN, kato_ms, 1)), status::SUCCESS);
    c
}

/// Negotiates, then asks for the Challenge without reading the answer:
/// the key pair's job is now queued.
fn ask_for_challenge(c: &mut Client) {
    let cqe = c.auth_send(&negotiate_msg(7, 0, &HASHES, &GROUPS), 0x20);
    assert_eq!(st(&cqe), status::SUCCESS, "AUTH_SEND");
    let cmd = auth_cmd(fctype::AUTH_RECEIVE, 4096, 0x21);
    c.send_capsule(&spec::Sqe::read_from_bytes(cmd.as_bytes()).unwrap(), &[]);
}

#[test]
fn exchange_waits_for_a_busy_pool_and_then_succeeds() {
    let _turn = turn();
    let addr = group_target(KEY_XX00, HashId::Sha256, DhGroup::Ffdhe2048);
    let block = block_pool().unwrap();
    let host = std::thread::spawn(move || {
        keyed_admin(addr, 60_000).run_exchange(&HostExchange {
            key: KEY_XX00,
            ctrl_key: None,
            t_id: 7,
            hashes: &HASHES,
            groups: &GROUPS,
        })
    });
    // Another controller's admin commands are answered meanwhile.
    let mut other = Client::handshake(addr, false, false);
    assert_eq!(
        st(&other.connect_admin(fabrics::DISCOVERY_NQN, 0, 1)),
        status::SUCCESS
    );
    other.enable_controller(2);
    std::thread::sleep(Duration::from_millis(300));
    assert_eq!(other.keep_alive(3), status::SUCCESS);
    // The host is neither answered nor refused while the pool is busy.
    assert!(!host.is_finished(), "the exchange ended with the pool busy");
    drop(block);
    let result = host.join().unwrap();
    assert!(
        matches!(result, ExchangeResult::Authenticated { .. }),
        "{result:?}"
    );
}

#[test]
fn burst_of_ffdhe_exchanges_all_authenticate() {
    // Far more exchanges at once than the pool has threads (at most 4):
    // they queue, and none is refused for load.
    let _turn = turn();
    let addr = group_target(KEY_XX00, HashId::Sha256, DhGroup::Ffdhe8192);
    let hosts: Vec<_> = (0..48)
        .map(|_| {
            std::thread::spawn(move || {
                keyed_admin(addr, 60_000).run_exchange(&HostExchange {
                    key: KEY_XX00,
                    ctrl_key: None,
                    t_id: 7,
                    hashes: &HASHES,
                    groups: &GROUPS,
                })
            })
        })
        .collect();
    for host in hosts {
        let result = host.join().unwrap();
        assert!(
            matches!(result, ExchangeResult::Authenticated { .. }),
            "{result:?}"
        );
    }
}

#[test]
fn disconnect_with_a_queued_job_tears_down_at_once() {
    let _turn = turn();
    let mut auth = HostAuth::new(KEY_XX00, HashId::Sha256).unwrap();
    auth.dhgroup = DhGroup::Ffdhe2048;
    let (addr, socket) = auth_target_with_ctl([(HOSTNQN.to_owned(), Arc::new(auth))].into());
    let controllers = || {
        ctl(&socket, r#"{"op":"LIST_CONTROLLER"}"#)["data"]["controllers"]
            .as_array()
            .expect("a controller list")
            .len()
    };
    let block = block_pool().unwrap();
    let mut c = keyed_admin(addr, 60_000);
    ask_for_challenge(&mut c);
    assert_eq!(controllers(), 1);
    drop(c);
    // The pool stays busy: a teardown that waited for the queued job
    // would run its whole budget (10 s) out.
    let deadline = Instant::now() + Duration::from_secs(3);
    while controllers() != 0 {
        assert!(Instant::now() < deadline, "the controller is still there");
        std::thread::sleep(Duration::from_millis(20));
    }
    drop(block);
    // The target still serves, and the pool still works.
    let result = keyed_admin(addr, 60_000).run_exchange(&HostExchange {
        key: KEY_XX00,
        ctrl_key: None,
        t_id: 8,
        hashes: &HASHES,
        groups: &GROUPS,
    });
    assert!(
        matches!(result, ExchangeResult::Authenticated { .. }),
        "{result:?}"
    );
    let _ = std::fs::remove_file(&socket);
}

#[test]
fn exchange_deadline_ends_a_controller_whose_job_is_queued() {
    let _turn = turn();
    let addr = group_target(KEY_XX00, HashId::Sha256, DhGroup::Ffdhe2048);
    let _block = block_pool().unwrap();
    // The deadline is the KATO: 1 s after Connect.
    let mut c = keyed_admin(addr, 1000);
    ask_for_challenge(&mut c);
    assert!(c.closed_within(Duration::from_secs(4)));
}

#[test]
fn reauthentication_deadline_drops_a_queued_job() {
    // An authenticated host re-authenticates while the pool is busy and
    // keeps the controller alive. The deadline rewinds the exchange, as in
    // nvmet: the AUTH_RECEIVE waiting for its key pair completes then, as
    // a late key pair does, without waiting for the pool. A command that
    // kept waiting would let the host stack one job per re-authentication.
    let _turn = turn();
    let addr = group_target(KEY_XX00, HashId::Sha256, DhGroup::Ffdhe2048);
    let mut c = keyed_admin(addr, 1000);
    c.authenticate(KEY_XX00, 6);
    c.enable_controller(2);
    let block = block_pool().unwrap();
    ask_for_challenge(&mut c);
    let mut keep_alive = spec::Sqe::new_zeroed();
    keep_alive.opcode = spec::admin_opcode::KEEP_ALIVE;
    for cid in 10..16 {
        std::thread::sleep(Duration::from_millis(300));
        keep_alive.cid.set(cid);
        c.send_capsule(&keep_alive, &[]);
    }
    c.stream()
        .set_read_timeout(Some(Duration::from_secs(3)))
        .unwrap();
    let mut done: Vec<(u16, u16)> = (0..7)
        .map(|_| {
            let cqe = c.recv_response();
            (cqe.cid.get(), st(&cqe))
        })
        .collect();
    done.sort_unstable();
    let mut expected: Vec<_> = (10..16).map(|cid| (cid, status::SUCCESS)).collect();
    expected.push((0x21, status::INVALID_FIELD | status::DNR));
    assert_eq!(done, expected);
    drop(block);
    c.stream().set_read_timeout(None).unwrap();
    // The exchange was rewound: a full re-authentication succeeds.
    c.authenticate(KEY_XX00, 9);
}
