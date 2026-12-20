//! Host authentication on the wire (issue #3): ATR on Connect, the gate
//! that holds a keyed host's controller until it authenticates, and the
//! DH-HMAC-CHAP exchange over AUTH_SEND and AUTH_RECEIVE.

mod common;

use std::time::Duration;

use common::{
    Client, KEY_XX00, KEY_XX01, KEY_XX02, KEY_XX03, NQN, acl_target, auth_cmd, auth_target,
    connect_cqe, failure_of, host_r1, negotiate_msg, open_keyed_target, reply_msg, reply_to,
};
use iotgt_nvme::dhchap::HashId;
use iotgt_nvme::fabrics::fctype;
use iotgt_nvme::pdu::PduKind;
use iotgt_nvme::{auth, fabrics, spec, status};
use zerocopy::{FromBytes, FromZeros, IntoBytes};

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
    let cqe = connect_cqe(acl_target(), NQN);
    assert_eq!(cqe.status.get() >> 1, status::SUCCESS);
    assert_eq!(cqe.result.get() & fabrics::CONNECT_ATR, 0);
}

#[test]
fn keyed_host_on_an_open_subsystem_is_not_asked() {
    let cqe = connect_cqe(open_keyed_target(KEY_XX00, HashId::Sha256), NQN);
    assert_eq!(cqe.status.get() >> 1, status::SUCCESS);
    assert_eq!(cqe.result.get() & fabrics::CONNECT_ATR, 0);
}

#[test]
fn property_set_waits_for_authentication() {
    let mut c = Client::handshake(auth_target(KEY_XX00, HashId::Sha256), false, false);
    c.connect_admin(NQN, 60_000, 1);
    assert_eq!(
        c.set_property_cc(fabrics::cc::EN, 2),
        status::AUTH_REQUIRED | status::DNR
    );
    assert_eq!(
        c.property_get(fabrics::prop::CAP, 3).status.get() >> 1,
        status::SUCCESS
    );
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
fn discovery_connect_never_asks_to_authenticate() {
    let addr = auth_target(KEY_XX00, HashId::Sha256);
    let mut c = Client::handshake(addr, false, false);
    let cqe = c.connect_admin(fabrics::DISCOVERY_NQN, 0, 1);
    assert_eq!(cqe.status.get() >> 1, status::SUCCESS);
    assert_eq!(cqe.result.get() & fabrics::CONNECT_ATR, 0);
    c.enable_controller(2);
    // The discovery log header reads like any other host's.
    let mut sqe = spec::Sqe::zeroed();
    sqe.opcode = spec::admin_opcode::GET_LOG_PAGE;
    sqe.flags = spec::CMD_FLAGS_SGL_METABUF;
    sqe.cid.set(3);
    sqe.cdw10
        .set(u32::from(spec::log_page::DISCOVERY) | (3 << 16));
    sqe.dptr.length.set(16);
    sqe.dptr.sgl_type = spec::sgl::TYPE_TRANSPORT_DATA_BLOCK;
    c.send_capsule(&sqe, &[]);
    let (decoded, payload) = c.recv_pdu();
    assert!(matches!(
        decoded.kind,
        iotgt_nvme::pdu::PduKind::C2HData { .. }
    ));
    assert_eq!(payload.len(), 16);
}

/// The Linux host's Negotiate lists: every hash, NULL and the five FFDHE groups.
const HASHES: [u8; 3] = [1, 2, 3];
const GROUPS: [u8; 6] = [0, 1, 2, 3, 4, 5];

/// The completion status without the phase bit.
fn st(cqe: &spec::Cqe) -> u16 {
    cqe.status.get() >> 1
}

/// A keyed host's admin queue after Connect; also the cntlid.
fn keyed_admin(addr: std::net::SocketAddr) -> (Client, u16) {
    let mut c = Client::handshake(addr, false, false);
    let cqe = c.connect_admin(NQN, 60_000, 1);
    assert_eq!(st(&cqe), status::SUCCESS);
    (c, u16::try_from(cqe.result.get() & 0xFFFF).unwrap())
}

/// AUTH_SEND `msg`, asserting the command completes SUCCESS (outcomes of
/// the exchange go in-band).
fn send_ok(c: &mut Client, msg: &[u8]) {
    assert_eq!(st(&c.auth_send(msg, 0x20)), status::SUCCESS, "AUTH_SEND");
}

/// Negotiate `t_id` with the Linux host's lists and fetch the Challenge.
fn negotiate_and_fetch(c: &mut Client, t_id: u16) -> Vec<u8> {
    send_ok(c, &negotiate_msg(t_id, 0, &HASHES, &GROUPS));
    let (cqe, challenge) = c.auth_receive(4096, 0x21);
    assert_eq!(st(&cqe), status::SUCCESS, "AUTH_RECEIVE");
    challenge
}

/// AUTH_RECEIVE(4096) completes SUCCESS carrying Failure1 { rescode 1,
/// rescode_exp `reason`, `t_id` }.
fn expect_failure1(c: &mut Client, reason: u8, t_id: u16) {
    let (cqe, msg) = c.auth_receive(4096, 0x22);
    assert_eq!(st(&cqe), status::SUCCESS, "AUTH_RECEIVE");
    assert_eq!(msg.len(), 4096, "all AL bytes");
    assert_eq!(failure_of(&msg), (auth::RESCODE_FAILED, reason, t_id));
}

/// Identify Controller; the status (no data is read on failure).
fn identify_status(c: &mut Client, cid: u16) -> u16 {
    let mut sqe = spec::Sqe::zeroed();
    sqe.opcode = spec::admin_opcode::IDENTIFY;
    sqe.flags = spec::CMD_FLAGS_SGL_METABUF;
    sqe.cid.set(cid);
    sqe.cdw10.set(u32::from(spec::cns::CONTROLLER));
    sqe.dptr.length.set(4096);
    sqe.dptr.sgl_type = spec::sgl::TYPE_TRANSPORT_DATA_BLOCK;
    c.send_capsule(&sqe, &[]);
    loop {
        let (pdu, _) = c.recv_pdu();
        if let PduKind::CapsuleResp(cqe) = pdu.kind {
            return st(&cqe);
        }
    }
}

#[test]
fn authenticates_with_each_hash_and_transform() {
    for (key, hash) in [
        (KEY_XX00, HashId::Sha256),
        (KEY_XX01, HashId::Sha256),
        (KEY_XX02, HashId::Sha384),
        (KEY_XX03, HashId::Sha512),
    ] {
        let addr = auth_target(key, hash);
        let mut c = Client::handshake(addr, false, false);
        let cntlid = u16::try_from(c.connect_admin(NQN, 60_000, 1).result.get() & 0xFFFF).unwrap();
        let (challenge, success1) = c.authenticate(key, 7);
        let (ch, _) = auth::ChallengeHeader::ref_from_prefix(&challenge).unwrap();
        assert_eq!(
            (
                ch.hashid,
                usize::from(ch.hl),
                ch.dhgid,
                ch.dhvlen.get(),
                ch.t_id.get()
            ),
            (hash.id(), hash.digest_len(), 0, 0, 7)
        );
        assert_ne!(ch.seqnum.get(), 0);
        assert_eq!(challenge.len(), 4096, "all AL bytes, zero-filled");
        let (s1, _) = auth::Success1Header::ref_from_prefix(&success1).unwrap();
        assert_eq!(
            (s1.auth_id, s1.rvalid, usize::from(s1.hl)),
            (auth::auth_id::SUCCESS1, 0, hash.digest_len())
        );
        c.enable_controller(9);
        c.identify(spec::cns::CONTROLLER, 0, 10);
        assert_eq!(
            Client::handshake(addr, false, false)
                .connect_io(1, cntlid, 1)
                .status
                .get()
                >> 1,
            status::SUCCESS
        );
    }
}

#[test]
fn offered_hashes_pick_like_nvmet() {
    // configured SHA-512: listed -> used; not listed -> first usable id offered
    let addr = auth_target(KEY_XX00, HashId::Sha512);
    for (offered, want) in [(&[2u8, 3][..], 3u8), (&[1][..], 1), (&[0xFF, 2][..], 2)] {
        let (mut c, _) = keyed_admin(addr);
        send_ok(&mut c, &negotiate_msg(7, 0, offered, &GROUPS));
        let (cqe, challenge) = c.auth_receive(4096, 2);
        assert_eq!(st(&cqe), status::SUCCESS);
        let (ch, _) = auth::ChallengeHeader::ref_from_prefix(&challenge).unwrap();
        let hash = HashId::from_id(want).unwrap();
        assert_eq!(
            (ch.auth_id, ch.hashid, usize::from(ch.hl)),
            (auth::auth_id::CHALLENGE, want, hash.digest_len()),
            "offered {offered:?}"
        );
    }
}

#[test]
fn exchange_failures_are_reported_in_band() {
    // Each case on its own connection: a failure ends the controller.
    let addr = auth_target(KEY_XX00, HashId::Sha256);
    let negotiate_fails = |msg: Vec<u8>, reason: u8| {
        let (mut c, _) = keyed_admin(addr);
        send_ok(&mut c, &msg);
        expect_failure1(&mut c, reason, 7);
    };
    let reply_fails = |reply: &dyn Fn(&[u8]) -> Vec<u8>, reason: u8| {
        let (mut c, _) = keyed_admin(addr);
        let challenge = negotiate_and_fetch(&mut c, 7);
        send_ok(&mut c, &reply(&challenge));
        expect_failure1(&mut c, reason, 7);
    };

    // wrong key (R1 from KEY_XX01, target has KEY_XX00)
    reply_fails(&|ch| reply_to(KEY_XX01, ch, 7), auth::reason::FAILED);
    // hashes [0xFF]
    negotiate_fails(
        negotiate_msg(7, 0, &[0xFF], &GROUPS),
        auth::reason::HASH_UNUSABLE,
    );
    // groups [1, 2, 3, 4, 5]
    negotiate_fails(
        negotiate_msg(7, 0, &HASHES, &[1, 2, 3, 4, 5]),
        auth::reason::DHGROUP_UNUSABLE,
    );
    // sc_c 2
    negotiate_fails(
        negotiate_msg(7, 2, &HASHES, &GROUPS),
        auth::reason::CONCAT_MISMATCH,
    );
    // napd 2
    let mut napd2 = negotiate_msg(7, 0, &HASHES, &GROUPS);
    auth::Negotiate::mut_from_bytes(&mut napd2).unwrap().napd = 2;
    negotiate_fails(napd2, auth::reason::HASH_UNUSABLE);
    // Reply t_id 8 after Negotiate t_id 7 (Failure1 keeps the Negotiate's)
    reply_fails(
        &|ch| reply_to(KEY_XX00, ch, 8),
        auth::reason::INCORRECT_PAYLOAD,
    );
    // Reply hl 48 (tl 16 + 96) after SHA-256 negotiated
    reply_fails(
        &|_| {
            let msg = reply_msg(7, 48, &[0xA5; 48], 0, 0);
            assert_eq!(msg.len(), 16 + 96);
            msg
        },
        auth::reason::FAILED,
    );
    // Reply cvalid 1, seqnum 5, with a correct R1: controller authentication
    // (issue #4)
    reply_fails(
        &|ch| reply_msg(7, 32, &host_r1(KEY_XX00, ch, 7), 1, 5),
        auth::reason::FAILED,
    );
}

#[test]
fn out_of_order_and_host_failure2_fail_the_controller() {
    // Each controller authenticates first, so the refused Property Set
    // shows the failure, not the missing authentication.
    let addr = auth_target(KEY_XX00, HashId::Sha256);

    // Negotiate, then a Reply before the Challenge was fetched.
    let (mut c, _) = keyed_admin(addr);
    c.authenticate(KEY_XX00, 7);
    assert_eq!(c.set_property_cc(fabrics::cc::EN, 2), status::SUCCESS);
    send_ok(&mut c, &negotiate_msg(8, 0, &HASHES, &GROUPS));
    send_ok(&mut c, &reply_msg(8, 32, &[0; 32], 0, 1));
    expect_failure1(&mut c, auth::reason::FAILED, 8);
    assert_eq!(
        c.set_property_cc(fabrics::cc::EN, 3),
        status::AUTH_REQUIRED | status::DNR
    );

    // Negotiate, Challenge, then a host Failure2.
    let (mut c, _) = keyed_admin(addr);
    c.authenticate(KEY_XX00, 7);
    assert_eq!(c.set_property_cc(fabrics::cc::EN, 2), status::SUCCESS);
    negotiate_and_fetch(&mut c, 8);
    let mut failure2 = auth::Failure::new_zeroed();
    failure2.auth_type = auth::auth_type::COMMON;
    failure2.auth_id = auth::auth_id::FAILURE2;
    failure2.t_id.set(8);
    failure2.rescode = auth::RESCODE_FAILED;
    failure2.rescode_exp = auth::reason::FAILED;
    send_ok(&mut c, failure2.as_bytes());
    assert_eq!(
        c.set_property_cc(fabrics::cc::EN, 3),
        status::AUTH_REQUIRED | status::DNR
    );
}

#[test]
fn auth_command_fields_are_checked() {
    // Command errors complete with an NVMe status and leave the session
    // alone, so one connection serves every case.
    let (mut c, _) = keyed_admin(auth_target(KEY_XX00, HashId::Sha256));
    let negotiate = negotiate_msg(7, 0, &HASHES, &GROUPS);
    let invalid = status::INVALID_FIELD | status::DNR;

    let mut cmd = auth_cmd(fctype::AUTH_SEND, 72, 2);
    cmd.secp = 0xE8;
    assert_eq!(st(&c.auth_send_cmd(&cmd, &negotiate)), invalid, "secp");
    let mut cmd = auth_cmd(fctype::AUTH_SEND, 72, 3);
    cmd.spsp0 = 0;
    assert_eq!(st(&c.auth_send_cmd(&cmd, &negotiate)), invalid, "spsp0");
    let cmd = auth_cmd(fctype::AUTH_SEND, 0, 4);
    assert_eq!(st(&c.auth_send_cmd(&cmd, &negotiate)), invalid, "tl 0");
    let cmd = auth_cmd(fctype::AUTH_SEND, 80, 5);
    assert_eq!(
        st(&c.auth_send_cmd(&cmd, &negotiate)),
        status::DATA_SGL_LEN_INVALID | status::DNR,
        "tl 80, 72 bytes"
    );
    let cmd = auth_cmd(fctype::AUTH_SEND, 4, 6);
    assert_eq!(st(&c.auth_send_cmd(&cmd, &negotiate[..4])), invalid, "tl 4");
    let big = vec![0u8; iotgt_nvme::ADMIN_DATA_MAX + 1];
    assert_eq!(st(&c.auth_send(&big, 7)), invalid, "tl > ADMIN_DATA_MAX");
    let mut cmd = auth_cmd(fctype::AUTH_RECEIVE, 4096, 8);
    cmd.spsp1 = 0;
    let (cqe, data) = c.auth_receive_cmd(&cmd);
    assert_eq!((st(&cqe), data.len()), (invalid, 0), "receive spsp1");

    // after a Negotiate (SHA-256), with the Challenge due: AL 0, and an AL
    // that is not the host buffer's length, are command errors and leave
    // the step; AL 16 is too short for the Challenge
    send_ok(&mut c, &negotiate);
    let (cqe, data) = c.auth_receive(0, 11);
    assert_eq!((st(&cqe), data.len()), (invalid, 0), "al 0");
    let mut cmd = auth_cmd(fctype::AUTH_RECEIVE, 4096, 12);
    cmd.dptr.length.set(2048);
    let (cqe, data) = c.auth_receive_cmd(&cmd);
    assert_eq!(
        (st(&cqe), data.len()),
        (status::DATA_SGL_LEN_INVALID | status::DNR, 0),
        "al 4096, SGL 2048"
    );
    // an RDMA host's keyed SGL: 24-bit length, then the key (whose first
    // byte must not count as length)
    let mut cmd = auth_cmd(fctype::AUTH_RECEIVE, 16, 13);
    cmd.dptr.length.set(16 | 0xAB << 24);
    cmd.dptr.sgl_type = 0x40;
    let (cqe, data) = c.auth_receive_cmd(&cmd);
    assert_eq!(
        (st(&cqe), data.len()),
        (status::INTERNAL, 0),
        "keyed SGL, al 16"
    );
    let (cqe, data) = c.auth_receive(16, 9);
    assert_eq!((st(&cqe), data.len()), (status::INTERNAL, 0), "al 16");
    let (cqe, challenge) = c.auth_receive(4096, 10);
    assert_eq!(st(&cqe), status::SUCCESS);
    let (ch, _) = auth::ChallengeHeader::ref_from_prefix(&challenge).unwrap();
    assert_eq!(
        (ch.auth_id, ch.hashid, ch.t_id.get()),
        (auth::auth_id::CHALLENGE, 1, 7)
    );
}

#[test]
fn auth_commands_need_a_keyed_admin_queue() {
    let invalid = status::INVALID_FIELD | status::DNR;
    let negotiate = negotiate_msg(7, 0, &HASHES, &GROUPS);

    // a controller of an unkeyed host
    let mut c = Client::handshake(acl_target(), false, false);
    assert_eq!(st(&c.connect_admin(NQN, 60_000, 1)), status::SUCCESS);
    assert_eq!(st(&c.auth_send(&negotiate, 2)), invalid, "unkeyed host");

    // a keyed host on the discovery controller
    let addr = auth_target(KEY_XX00, HashId::Sha256);
    let mut c = Client::handshake(addr, false, false);
    assert_eq!(
        st(&c.connect_admin(fabrics::DISCOVERY_NQN, 0, 1)),
        status::SUCCESS
    );
    assert_eq!(st(&c.auth_send(&negotiate, 2)), invalid, "discovery");

    // an IO queue of an authenticated controller
    let (mut admin, cntlid) = keyed_admin(addr);
    admin.authenticate(KEY_XX00, 7);
    let mut io = Client::handshake(addr, false, false);
    assert_eq!(st(&io.connect_io(1, cntlid, 1)), status::SUCCESS);
    assert_eq!(st(&io.auth_send(&negotiate, 2)), invalid, "io send");
    let (cqe, data) = io.auth_receive(4096, 3);
    assert_eq!((st(&cqe), data.len()), (invalid, 0), "io receive");
}

#[test]
fn renegotiation_keeps_the_controller_usable() {
    // Review Focus 1: a Linux host re-authenticates on a live controller
    // after a sysfs dhchap_secret write.
    let addr = auth_target(KEY_XX00, HashId::Sha256);
    let (mut c, cntlid) = keyed_admin(addr);
    c.authenticate(KEY_XX00, 7);
    c.enable_controller(2);
    send_ok(&mut c, &negotiate_msg(8, 0, &HASHES, &GROUPS));
    c.identify(spec::cns::CONTROLLER, 0, 3);
    let (cqe, challenge) = c.auth_receive(4096, 4);
    assert_eq!(st(&cqe), status::SUCCESS);
    c.identify(spec::cns::CONTROLLER, 0, 5);
    send_ok(&mut c, &reply_to(KEY_XX00, &challenge, 8));
    let (cqe, success1) = c.auth_receive(4096, 6);
    assert_eq!(st(&cqe), status::SUCCESS);
    let (s1, _) = auth::Success1Header::ref_from_prefix(&success1).unwrap();
    assert_eq!((s1.auth_id, s1.t_id.get()), (auth::auth_id::SUCCESS1, 8));
    c.identify(spec::cns::CONTROLLER, 0, 7);
    assert_eq!(
        st(&Client::handshake(addr, false, false).connect_io(1, cntlid, 1)),
        status::SUCCESS
    );
}

#[test]
fn hostile_lengths_fail_in_band() {
    // Review Focus 2: each length lies about the buffer; each gets
    // INCORRECT_PAYLOAD in-band, on its own connection.
    let addr = auth_target(KEY_XX00, HashId::Sha256);
    let reply_fails = |reply: &dyn Fn(&[u8]) -> Vec<u8>| {
        let (mut c, _) = keyed_admin(addr);
        let challenge = negotiate_and_fetch(&mut c, 7);
        send_ok(&mut c, &reply(&challenge));
        expect_failure1(&mut c, auth::reason::INCORRECT_PAYLOAD, 7);
    };
    let negotiate_fails = |msg: &[u8]| {
        let (mut c, _) = keyed_admin(addr);
        send_ok(&mut c, msg);
        expect_failure1(&mut c, auth::reason::INCORRECT_PAYLOAD, 7);
    };

    // Reply hl 255 with tl 16
    reply_fails(&|_| {
        let msg = reply_msg(7, 255, &[], 0, 0);
        assert_eq!(msg.len(), 16);
        msg
    });
    // Reply dhvlen 0xFFFF
    reply_fails(&|ch| {
        let mut msg = reply_to(KEY_XX00, ch, 7);
        let (hdr, _) = auth::ReplyHeader::mut_from_prefix(&mut msg).unwrap();
        hdr.dhvlen.set(0xFFFF);
        msg
    });
    // Negotiate halen 60
    let mut halen60 = negotiate_msg(7, 0, &HASHES, &GROUPS);
    auth::Negotiate::mut_from_bytes(&mut halen60)
        .unwrap()
        .desc
        .halen = 60;
    negotiate_fails(&halen60);
    // a 40-byte Negotiate
    negotiate_fails(&negotiate_msg(7, 0, &HASHES, &GROUPS)[..40]);
}

#[test]
fn failed_reauthentication_gates_admin_commands() {
    // The admin-command gate in dispatch: a failed re-authentication
    // closes an enabled, authenticated controller to admin commands and
    // to new IO queues.
    let addr = auth_target(KEY_XX00, HashId::Sha256);
    let (mut c, cntlid) = keyed_admin(addr);
    c.authenticate(KEY_XX00, 7);
    c.enable_controller(2);
    assert_eq!(identify_status(&mut c, 3), status::SUCCESS);
    let challenge = negotiate_and_fetch(&mut c, 8);
    send_ok(&mut c, &reply_to(KEY_XX01, &challenge, 8));
    expect_failure1(&mut c, auth::reason::FAILED, 8);
    assert_eq!(
        identify_status(&mut c, 4),
        status::AUTH_REQUIRED | status::DNR
    );
    assert_eq!(
        st(&Client::handshake(addr, false, false).connect_io(1, cntlid, 1)),
        status::AUTH_REQUIRED | status::DNR
    );
}

/// An admin queue with KATO 1 s: the liveness tick runs every 500 ms, and
/// keep-alive alone ends a silent host only after 2.5 s.
fn keyed_admin_kato_1s(addr: std::net::SocketAddr) -> Client {
    let mut c = Client::handshake(addr, false, false);
    let cqe = c.connect_admin(NQN, 1000, 1);
    assert_eq!(st(&cqe), status::SUCCESS);
    c
}

#[test]
fn failed_exchange_closes_the_connection() {
    let addr = auth_target(KEY_XX00, HashId::Sha256);
    let mut c = keyed_admin_kato_1s(addr);
    let challenge = negotiate_and_fetch(&mut c, 7);
    send_ok(&mut c, &reply_to(KEY_XX01, &challenge, 7));
    expect_failure1(&mut c, auth::reason::FAILED, 7);
    assert!(c.closed_within(Duration::from_millis(1500)));
}

#[test]
fn host_failure2_closes_the_connection() {
    let addr = auth_target(KEY_XX00, HashId::Sha256);
    let mut c = keyed_admin_kato_1s(addr);
    negotiate_and_fetch(&mut c, 7);
    let mut failure2 = auth::Failure::new_zeroed();
    failure2.auth_type = auth::auth_type::COMMON;
    failure2.auth_id = auth::auth_id::FAILURE2;
    failure2.t_id.set(7);
    failure2.rescode = auth::RESCODE_FAILED;
    failure2.rescode_exp = auth::reason::FAILED;
    send_ok(&mut c, failure2.as_bytes());
    assert!(c.closed_within(Duration::from_millis(1500)));
}

#[test]
fn stalled_exchange_closes_the_connection() {
    // The host negotiates and goes quiet, but keeps the controller alive.
    // Each admin command, refused or not, counts as being heard, so only
    // the exchange's deadline (1 s after Connect) ends it.
    let addr = auth_target(KEY_XX00, HashId::Sha256);
    let mut c = keyed_admin_kato_1s(addr);
    send_ok(&mut c, &negotiate_msg(7, 0, &HASHES, &GROUPS));
    for cid in 10..13 {
        std::thread::sleep(Duration::from_millis(300));
        // Refused (the controller is not enabled), but answered.
        assert_ne!(c.keep_alive(cid), status::SUCCESS);
    }
    assert!(c.closed_within(Duration::from_secs(2)));
}

#[test]
fn silent_keyed_host_is_closed() {
    // The host connects (gets ATR) and never sends AUTH_SEND, but keeps the
    // controller alive. The deadline starts at Connect, so it still ends.
    let addr = auth_target(KEY_XX00, HashId::Sha256);
    let mut c = keyed_admin_kato_1s(addr);
    for cid in 10..13 {
        std::thread::sleep(Duration::from_millis(300));
        // Refused (not authenticated), but answered.
        assert_ne!(c.keep_alive(cid), status::SUCCESS);
    }
    assert!(c.closed_within(Duration::from_secs(2)));
}

#[test]
fn unfetched_failure1_still_ends_the_controller() {
    // Before the first authentication, a refused Reply leaves the
    // controller up until the host fetches the Failure1. The host never
    // does, and keeps sending Keep Alives, so only the deadline from
    // Connect ends it.
    let addr = auth_target(KEY_XX00, HashId::Sha256);
    let mut c = keyed_admin_kato_1s(addr);
    let challenge = negotiate_and_fetch(&mut c, 8);
    send_ok(&mut c, &reply_to(KEY_XX01, &challenge, 8));
    for cid in 10..13 {
        std::thread::sleep(Duration::from_millis(300));
        assert_ne!(c.keep_alive(cid), status::SUCCESS, "still gated");
    }
    assert!(c.closed_within(Duration::from_secs(2)));
}

#[test]
fn restarting_the_exchange_does_not_extend_the_deadline() {
    // A keyed host loops Negotiate, Challenge, wrong Reply, Negotiate...
    // and sends Keep Alives, never fetching a Failure1. Every AUTH_SEND
    // used to re-arm the deadline, so this held the controller forever.
    // One limit runs from Connect: KATO 1 s, a tick every 500 ms, so the
    // controller is gone by 1.5 s. The loop ends at 0.9 s and the test
    // waits until 1.7 s; a deadline re-armed by the last AUTH_SEND would
    // pass at 1.9 s and be acted on at the 2.0 s tick, too late.
    let addr = auth_target(KEY_XX00, HashId::Sha256);
    let mut c = keyed_admin_kato_1s(addr);
    let start = std::time::Instant::now();
    let mut t_id = 1;
    while start.elapsed() < Duration::from_millis(900) {
        let challenge = negotiate_and_fetch(&mut c, t_id);
        send_ok(&mut c, &reply_to(KEY_XX01, &challenge, t_id));
        assert_ne!(c.keep_alive(0x40 + t_id), status::SUCCESS, "still gated");
        std::thread::sleep(Duration::from_millis(100));
        t_id += 1;
    }
    assert!(c.closed_within(Duration::from_millis(800)));
}

#[test]
fn stalled_reauthentication_keeps_the_controller() {
    // An authenticated host starts a re-authentication and stalls past
    // KATO, keeping the controller alive. As in nvmet, the deadline only
    // rewinds the exchange: the controller and its IO queues stay.
    let addr = auth_target(KEY_XX00, HashId::Sha256);
    let mut c = keyed_admin_kato_1s(addr);
    c.authenticate(KEY_XX00, 7);
    c.enable_controller(2);
    send_ok(&mut c, &negotiate_msg(8, 0, &HASHES, &GROUPS));
    for cid in 10..16 {
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(c.keep_alive(cid), status::SUCCESS, "controller stays");
    }
    assert_eq!(identify_status(&mut c, 0x50), status::SUCCESS);
    // The exchange was rewound, not left half-way: a full
    // re-authentication succeeds.
    c.authenticate(KEY_XX00, 9);
    assert_eq!(identify_status(&mut c, 0x51), status::SUCCESS);
}

#[test]
fn unfetched_reauthentication_failure1_rewinds() {
    // A refused re-authentication Reply the host never fetches: the
    // deadline rewinds the exchange like any other stall. Only a
    // delivered Failure1 ends the controller.
    let addr = auth_target(KEY_XX00, HashId::Sha256);
    let mut c = keyed_admin_kato_1s(addr);
    c.authenticate(KEY_XX00, 7);
    c.enable_controller(2);
    let challenge = negotiate_and_fetch(&mut c, 8);
    send_ok(&mut c, &reply_to(KEY_XX01, &challenge, 8));
    for cid in 10..16 {
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(c.keep_alive(cid), status::SUCCESS, "controller stays");
    }
    c.authenticate(KEY_XX00, 9);
}

#[test]
fn refused_success1_fetch_then_stall_keeps_the_controller() {
    // The Reply is accepted, so the host is authenticated; its Success1
    // AUTH_RECEIVE is refused (AL too short), and it stalls past KATO.
    let addr = auth_target(KEY_XX00, HashId::Sha256);
    let mut c = keyed_admin_kato_1s(addr);
    let challenge = negotiate_and_fetch(&mut c, 7);
    send_ok(&mut c, &reply_to(KEY_XX00, &challenge, 7));
    let (cqe, data) = c.auth_receive(4, 0x23);
    assert_eq!(st(&cqe), status::INVALID_FIELD | status::DNR);
    assert!(data.is_empty());
    c.enable_controller(2);
    for cid in 10..16 {
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(c.keep_alive(cid), status::SUCCESS, "controller stays");
    }
    assert_eq!(identify_status(&mut c, 0x50), status::SUCCESS);
}

#[test]
fn auth_send_data_by_r2t() {
    let (mut c, t_id) = (keyed_admin(auth_target(KEY_XX00, HashId::Sha256)).0, 5);
    let msg = negotiate_msg(t_id, 0, &HASHES, &GROUPS);
    assert_eq!(msg.len(), 72);
    // The host keeps the data resident: a transport SGL, no in-capsule data.
    let cid = 0x30;
    let cmd = auth_cmd(fctype::AUTH_SEND, 72, cid);
    let mut sqe = spec::Sqe::read_from_bytes(cmd.as_bytes()).unwrap();
    sqe.dptr.length.set(72);
    sqe.dptr.sgl_type = spec::sgl::TYPE_TRANSPORT_DATA_BLOCK;
    c.send_capsule(&sqe, &[]);
    let (decoded, _) = c.recv_pdu();
    let PduKind::R2T {
        cid: rcid,
        ttag,
        offset,
        length,
    } = decoded.kind
    else {
        panic!("expected an R2T, got {:?}", decoded.kind);
    };
    assert_eq!((rcid, offset, length), (cid, 0, 72));
    c.send_h2c_data(cid, ttag, 0, &msg, true);
    assert_eq!(st(&c.recv_response()), status::SUCCESS, "AUTH_SEND");
    let (cqe, challenge) = c.auth_receive(4096, 0x31);
    assert_eq!(st(&cqe), status::SUCCESS, "AUTH_RECEIVE");
    assert_eq!(challenge[1], auth::auth_id::CHALLENGE, "a Challenge");
}

#[test]
fn oversized_auth_send_refused_before_r2t() {
    // The admin data pool holds ADMIN_DATA_MAX per command. A host that
    // keeps the data resident and announces one byte more is refused
    // before any buffer is leased: no R2T, and nothing sent after it.
    let (mut c, _) = keyed_admin(auth_target(KEY_XX00, HashId::Sha256));
    let len = u32::try_from(iotgt_nvme::ADMIN_DATA_MAX + 1).unwrap();
    let cid = 0x32;
    let cmd = auth_cmd(fctype::AUTH_SEND, len, cid);
    let mut sqe = spec::Sqe::read_from_bytes(cmd.as_bytes()).unwrap();
    sqe.dptr.length.set(len);
    sqe.dptr.sgl_type = spec::sgl::TYPE_TRANSPORT_DATA_BLOCK;
    c.send_capsule(&sqe, &[]);
    let (decoded, _) = c.recv_pdu();
    let PduKind::CapsuleResp(cqe) = decoded.kind else {
        panic!("expected the refusal, got {:?}", decoded.kind);
    };
    assert_eq!(
        (cqe.cid.get(), st(&cqe)),
        (cid, status::INVALID_FIELD | status::DNR)
    );
    // The connection is still good, and the exchange has not started.
    let challenge = negotiate_and_fetch(&mut c, 5);
    assert_eq!(challenge[1], auth::auth_id::CHALLENGE);
}
