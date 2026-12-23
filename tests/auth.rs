//! Host authentication on the wire (issues #3 and #4): ATR on Connect, the
//! gate that holds a keyed host's controller until it authenticates, and
//! the DH-HMAC-CHAP exchange over AUTH_SEND and AUTH_RECEIVE, with the NULL
//! group and the FFDHE groups, and the controller's answer to a host
//! challenge (R2 and Success2).

mod common;

use std::sync::Arc;
use std::time::Duration;

use common::{
    Client, ExchangeResult, HOST_S2, HOSTNQN, HostExchange, KEY_XX00, KEY_XX01, KEY_XX02, KEY_XX03,
    NQN, acl_target, auth_cmd, auth_target, auth_target_with_ctl, connect_cqe, controller_r2, ctl,
    ctrl_key_target, failure_of, group_target, host_r1, host_reply, negotiate_msg,
    open_keyed_target, r2_of, reply_msg, reply_msg_dh, reply_to, success2_msg,
};
use iotgt_nvme::dhchap::{HashId, HostAuth};
use iotgt_nvme::fabrics::fctype;
use iotgt_nvme::ffdhe::DhGroup;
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
    // Reply cvalid 1, seqnum 5, with a correct R1: a host challenge the
    // controller has no key for
    reply_fails(
        &|ch| reply_msg(7, 32, &host_r1(KEY_XX00, ch, 7), 1, 5),
        auth::reason::FAILED,
    );
    // a DH value with the NULL group
    reply_fails(
        &|ch| reply_msg_dh(7, &host_r1(KEY_XX00, ch, 7), &[0; 32], 0, 0x5EED, &[2; 256]),
        auth::reason::INCORRECT_PAYLOAD,
    );
}

/// The FFDHE groups: the group, its wire id and its prime size.
const FFDHE: [(DhGroup, u8, u16); 5] = [
    (DhGroup::Ffdhe2048, auth::DHGROUP_FFDHE2048, 256),
    (DhGroup::Ffdhe3072, auth::DHGROUP_FFDHE3072, 384),
    (DhGroup::Ffdhe4096, auth::DHGROUP_FFDHE4096, 512),
    (DhGroup::Ffdhe6144, auth::DHGROUP_FFDHE6144, 768),
    (DhGroup::Ffdhe8192, auth::DHGROUP_FFDHE8192, 1024),
];

/// The Linux host's exchange with `key`: every hash and group offered.
fn linux_host(key: &str, t_id: u16) -> HostExchange<'_> {
    HostExchange {
        key,
        ctrl_key: None,
        t_id,
        hashes: &HASHES,
        groups: &GROUPS,
    }
}

/// `result` without its payloads, for assertion messages.
fn outcome(result: &ExchangeResult) -> String {
    match result {
        ExchangeResult::Authenticated { .. } => "Authenticated".to_owned(),
        other => format!("{other:?}"),
    }
}

/// The controller's DH value in a Challenge, checked against `dhvlen`.
fn controller_dh_value(challenge: &[u8]) -> &[u8] {
    let (ch, rest) = auth::ChallengeHeader::ref_from_prefix(challenge).unwrap();
    let hl = usize::from(ch.hl);
    &rest[hl..hl + usize::from(ch.dhvlen.get())]
}

/// An AUTH_RECEIVE with AL 4096, as a command to send without reading
/// its answer.
fn auth_receive_sqe(cid: u16) -> spec::Sqe {
    spec::Sqe::read_from_bytes(auth_cmd(fctype::AUTH_RECEIVE, 4096, cid).as_bytes()).unwrap()
}

#[test]
fn authenticates_with_each_ffdhe_group() {
    let cases = FFDHE
        .iter()
        .map(|&(group, id, p_size)| (group, id, p_size, KEY_XX01, HashId::Sha256))
        .chain([
            (DhGroup::Ffdhe2048, 1, 256, KEY_XX02, HashId::Sha384),
            (DhGroup::Ffdhe2048, 1, 256, KEY_XX03, HashId::Sha512),
        ]);
    for (group, id, p_size, key, hash) in cases {
        let (mut c, _) = keyed_admin(group_target(key, hash, group));
        let result = c.run_exchange(&linux_host(key, 7));
        let ExchangeResult::Authenticated { challenge, .. } = result else {
            panic!("{group:?} {hash:?}: {}", outcome(&result));
        };
        let (ch, _) = auth::ChallengeHeader::ref_from_prefix(&challenge).unwrap();
        assert_eq!(
            (ch.hashid, ch.dhgid, ch.dhvlen.get()),
            (hash.id(), id, p_size),
            "{group:?} {hash:?}"
        );
        group
            .check_peer(controller_dh_value(&challenge))
            .expect("the controller's DH value is in range");
        c.enable_controller(9);
        c.identify(spec::cns::CONTROLLER, 0, 10);
    }
}

#[test]
fn each_exchange_has_a_fresh_controller_key_pair() {
    let (mut c, _) = keyed_admin(group_target(KEY_XX00, HashId::Sha256, DhGroup::Ffdhe2048));
    let (first, _) = c.authenticate(KEY_XX00, 7);
    let (second, _) = c.authenticate(KEY_XX00, 8);
    assert_eq!(controller_dh_value(&first).len(), 256);
    assert_ne!(controller_dh_value(&first), controller_dh_value(&second));
}

#[test]
fn configured_group_not_offered_is_dhgroup_unusable() {
    let (mut c, _) = keyed_admin(group_target(KEY_XX00, HashId::Sha256, DhGroup::Ffdhe3072));
    let result = c.run_exchange(&HostExchange {
        groups: &[auth::DHGROUP_NULL, auth::DHGROUP_FFDHE2048],
        ..linux_host(KEY_XX00, 7)
    });
    assert!(
        matches!(
            result,
            ExchangeResult::Failure1 {
                reason: auth::reason::DHGROUP_UNUSABLE
            }
        ),
        "{}",
        outcome(&result)
    );
}

/// The RFC 7919 ffdhe2048 prime, big-endian hex.
const FFDHE2048_P: &str = "\
    ffffffffffffffffadf85458a2bb4a9aafdc5620273d3cf1d8b9c583ce2d3695\
    a9e13641146433fbcc939dce249b3ef97d2fe363630c75d8f681b202aec4617a\
    d3df1ed5d5fd65612433f51f5f066ed0856365553ded1af3b557135e7f57c935\
    984f0c70e0e68b77e2a689daf3efe8721df158a136ade73530acca4f483a797a\
    bc0ab182b324fb61d108a94bb2c8e3fbb96adab760d7f4681d4f42a3de394df4\
    ae56ede76372bb190b07a7c8ee0a6d709e02fce1cdf7e2ecc03404cd28342f61\
    9172fe9ce98583ff8e4f1232eef28183c3fe3b1b4c6fad733bb5fcbc2ec22005\
    c58ef1837d1683b2c6f34a26c1b2effa886b423861285c97ffffffffffffffff";

#[test]
fn bad_host_dh_values_are_dhgroup_unusable() {
    let addr = group_target(KEY_XX00, HashId::Sha256, DhGroup::Ffdhe2048);
    let p: Vec<u8> = (0..FFDHE2048_P.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&FFDHE2048_P[i..i + 2], 16).unwrap())
        .collect();
    assert_eq!(p.len(), 256);
    let mut p_minus_1 = p.clone();
    p_minus_1[255] -= 1;
    let mut one = vec![0; 256];
    one[255] = 1;
    for (what, value) in [
        ("no DH value", Vec::new()),
        ("255 bytes", vec![0x5A; 255]),
        ("0", vec![0; 256]),
        ("1", one),
        ("p - 1", p_minus_1),
        ("p", p),
    ] {
        // Each on its own connection: a failure ends the controller.
        let (mut c, _) = keyed_admin(addr);
        let challenge = negotiate_and_fetch(&mut c, 7);
        let r1 = host_r1(KEY_XX00, &challenge, 7);
        send_ok(&mut c, &reply_msg_dh(7, &r1, &[0; 32], 0, 0x5EED, &value));
        let (cqe, msg) = c.auth_receive(4096, 0x22);
        assert_eq!(st(&cqe), status::SUCCESS, "{what}");
        assert_eq!(
            failure_of(&msg),
            (auth::RESCODE_FAILED, auth::reason::DHGROUP_UNUSABLE, 7),
            "{what}"
        );
    }
}

#[test]
fn ffdhe_work_does_not_hold_up_other_controllers() {
    // Review Focus 1: the admin thread serves every controller's admin
    // queue, so it answers B while A's ffdhe8192 key pair is computed.
    let addr = group_target(KEY_XX00, HashId::Sha256, DhGroup::Ffdhe8192);
    let (mut a, _) = keyed_admin(addr);
    send_ok(&mut a, &negotiate_msg(7, 0, &HASHES, &GROUPS));
    // B: a discovery controller, served by the same admin thread.
    let mut b = Client::handshake(addr, false, false);
    assert_eq!(
        st(&b.connect_admin(fabrics::DISCOVERY_NQN, 0, 1)),
        status::SUCCESS
    );
    b.enable_controller(2);
    // A asks for its Challenge and does not wait for it.
    a.send_capsule(&auth_receive_sqe(0x21), &[]);
    assert_eq!(b.keep_alive(3), status::SUCCESS);
    // B is answered while A's answer is still being computed.
    a.stream().set_nonblocking(true).unwrap();
    let peek = a.stream().peek(&mut [0u8; 1]);
    a.stream().set_nonblocking(false).unwrap();
    assert!(
        matches!(&peek, Err(e) if e.kind() == std::io::ErrorKind::WouldBlock),
        "A's answer came before B's: {peek:?}"
    );
    let (cqe, challenge) = a.recv_data_and_response();
    assert_eq!(st(&cqe), status::SUCCESS);
    let (ch, _) = auth::ChallengeHeader::ref_from_prefix(&challenge).unwrap();
    assert_eq!(
        (ch.auth_id, ch.t_id.get(), ch.dhgid, ch.dhvlen.get()),
        (auth::auth_id::CHALLENGE, 7, auth::DHGROUP_FFDHE8192, 1024)
    );
    DhGroup::Ffdhe8192
        .check_peer(controller_dh_value(&challenge))
        .expect("the controller's DH value is in range");
}

#[test]
fn disconnect_during_dh_work_leaves_the_target_serving() {
    // Review Focus 2: a host that leaves while its DH work runs. Its
    // controller is torn down without waiting for the job, the result is
    // dropped, and the next host authenticates.
    const SLOW_HOST: &str = "nqn.2014-08.org.nvmexpress:uuid:0a0a0a0a-1111-2222-3333-555555555555";
    let host = |group| {
        let mut auth = HostAuth::new(KEY_XX00, HashId::Sha256).unwrap();
        auth.dhgroup = group;
        Arc::new(auth)
    };
    let (addr, socket) = auth_target_with_ctl(
        [
            (SLOW_HOST.to_owned(), host(DhGroup::Ffdhe8192)),
            (HOSTNQN.to_owned(), host(DhGroup::Ffdhe2048)),
        ]
        .into(),
    );
    // The slow host's controllers in `LIST_CONTROLLER`.
    let slow_controllers = || {
        let resp = ctl(&socket, r#"{"op":"LIST_CONTROLLER"}"#);
        resp["data"]["controllers"]
            .as_array()
            .expect("a controller list")
            .iter()
            .filter(|c| c["hostnqn"] == SLOW_HOST)
            .count()
    };
    let mut slow = Client::handshake(addr, false, false);
    let cqe = slow.connect_admin_as(SLOW_HOST, 1);
    assert_eq!(st(&cqe), status::SUCCESS);
    assert_ne!(cqe.result.get() & fabrics::CONNECT_ATR, 0, "ATR");
    assert_eq!(slow_controllers(), 1);
    send_ok(&mut slow, &negotiate_msg(7, 0, &HASHES, &GROUPS));
    slow.send_capsule(&auth_receive_sqe(0x21), &[]);
    drop(slow);
    // Gone well within the teardown budget (10 s): a job that never ends,
    // or a controller that is never retired, fails here.
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    while slow_controllers() != 0 {
        assert!(
            std::time::Instant::now() < deadline,
            "the slow host's controller is still there"
        );
        std::thread::sleep(Duration::from_millis(20));
    }
    let (mut c, _) = keyed_admin(addr);
    let (challenge, _) = c.authenticate(KEY_XX00, 7);
    let (ch, _) = auth::ChallengeHeader::ref_from_prefix(&challenge).unwrap();
    assert_eq!(ch.dhgid, auth::DHGROUP_FFDHE2048);
    c.enable_controller(2);
    c.identify(spec::cns::CONTROLLER, 0, 3);
    let _ = std::fs::remove_file(&socket);
}

#[test]
fn failed_session_starts_no_more_dh_work() {
    // A host pipelines, reading nothing: AUTH_RECEIVE (a job starts), a
    // Reply during the job (out of turn: the session fails), a Negotiate,
    // and another AUTH_RECEIVE. The failed session must not go back to the
    // Challenge and start another job.
    let (mut c, _) = keyed_admin(group_target(KEY_XX00, HashId::Sha256, DhGroup::Ffdhe8192));
    send_ok(&mut c, &negotiate_msg(7, 0, &HASHES, &GROUPS));
    c.send_capsule(&auth_receive_sqe(0x21), &[]);
    let reply = reply_msg_dh(7, &[0; 32], &[0; 32], 0, 0x5EED, &[2; 1024]);
    let send = |len: usize, cid: u16| {
        let cmd = auth_cmd(fctype::AUTH_SEND, u32::try_from(len).unwrap(), cid);
        let mut sqe = spec::Sqe::read_from_bytes(cmd.as_bytes()).unwrap();
        sqe.dptr.length.set(u32::try_from(len).unwrap());
        sqe.dptr.sgl_type = spec::sgl::TYPE_DATA_BLOCK_OFFSET;
        sqe
    };
    c.send_capsule(&send(reply.len(), 0x22), &reply);
    let negotiate = negotiate_msg(8, 0, &HASHES, &GROUPS);
    c.send_capsule(&send(negotiate.len(), 0x23), &negotiate);
    c.send_capsule(&auth_receive_sqe(0x24), &[]);
    // The answers, by cid, in whatever order they come.
    let mut answers = std::collections::BTreeMap::new();
    let mut data: std::collections::BTreeMap<u16, Vec<u8>> = Default::default();
    while answers.len() < 4 {
        let (pdu, payload) = c.recv_pdu();
        match pdu.kind {
            PduKind::C2HData { cid, .. } => data.entry(cid).or_default().extend(payload),
            PduKind::CapsuleResp(cqe) => {
                answers.insert(cqe.cid.get(), st(&cqe));
            }
            other => panic!("unexpected PDU {other:?}"),
        }
    }
    assert_eq!(answers[&0x22], status::SUCCESS, "Reply: in-band");
    assert_eq!(answers[&0x23], status::SUCCESS, "Negotiate: in-band");
    assert_eq!(answers[&0x24], status::SUCCESS, "last AUTH_RECEIVE");
    let last = data.get(&0x24).expect("the last AUTH_RECEIVE's data");
    assert_eq!(
        (last[0], last[1]),
        (auth::auth_type::COMMON, auth::auth_id::FAILURE1),
        "a Failure1, not a Challenge"
    );
}

#[test]
fn short_al_for_an_ffdhe_challenge_is_refused_first() {
    // Review Focus 3: an AL that holds the header and C1 but not the DH
    // value is refused before any DH work, and the step stays.
    let (mut c, _) = keyed_admin(group_target(KEY_XX00, HashId::Sha256, DhGroup::Ffdhe2048));
    send_ok(&mut c, &negotiate_msg(7, 0, &HASHES, &GROUPS));
    for al in [16 + 32, 16 + 32 + 255] {
        let (cqe, data) = c.auth_receive(al, 0x21);
        assert_eq!((st(&cqe), data.len()), (status::INTERNAL, 0), "al {al}");
    }
    let (cqe, challenge) = c.auth_receive(4096, 0x22);
    assert_eq!(st(&cqe), status::SUCCESS);
    let (ch, _) = auth::ChallengeHeader::ref_from_prefix(&challenge).unwrap();
    assert_eq!(
        (ch.auth_id, ch.dhgid, ch.dhvlen.get()),
        (auth::auth_id::CHALLENGE, auth::DHGROUP_FFDHE2048, 256)
    );
    // The exchange goes on from there.
    send_ok(&mut c, &reply_to(KEY_XX00, &challenge, 7));
    let (cqe, success1) = c.auth_receive(4096, 0x23);
    assert_eq!(st(&cqe), status::SUCCESS);
    assert_eq!(success1[1], auth::auth_id::SUCCESS1);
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
    // More than the admin capsule holds: the transport refuses it.
    assert_eq!(
        st(&c.auth_send(&big, 7)),
        status::SGL_INVALID_OFFSET | status::DNR,
        "tl > ADMIN_DATA_MAX"
    );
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

/// The test host's exchange with `key` and a controller key: every hash
/// and group offered, a host challenge, R2 checked with `ctrl_key`.
fn bidi_host<'a>(key: &'a str, ctrl_key: &'a str, t_id: u16) -> HostExchange<'a> {
    HostExchange {
        ctrl_key: Some(ctrl_key),
        ..linux_host(key, t_id)
    }
}

/// `result`'s Success1, asserting the exchange authenticated.
fn success1_of(result: ExchangeResult, what: &str) -> Vec<u8> {
    match result {
        ExchangeResult::Authenticated { success1, .. } => success1,
        other => panic!("{what}: {}", outcome(&other)),
    }
}

#[test]
fn bidirectional_authentication_succeeds() {
    for (group, hash, ctrl_key) in [
        (DhGroup::Null, HashId::Sha256, KEY_XX01),
        (DhGroup::Ffdhe2048, HashId::Sha256, KEY_XX01),
        (DhGroup::Ffdhe2048, HashId::Sha384, KEY_XX02),
    ] {
        let what = format!("{group:?} {hash:?}");
        let addr = ctrl_key_target(KEY_XX00, ctrl_key, hash, group);
        let (mut c, cntlid) = keyed_admin(addr);
        let success1 = success1_of(c.run_exchange(&bidi_host(KEY_XX00, ctrl_key, 7)), &what);
        let (s1, _) = auth::Success1Header::ref_from_prefix(&success1).unwrap();
        assert_eq!(
            (s1.rvalid, usize::from(s1.hl)),
            (1, hash.digest_len()),
            "{what}"
        );
        // Success2 opened the controller.
        c.enable_controller(9);
        c.identify(spec::cns::CONTROLLER, 0, 10);
        assert_eq!(
            st(&Client::handshake(addr, false, false).connect_io(1, cntlid, 1)),
            status::SUCCESS,
            "{what}"
        );
    }
}

#[test]
fn host_only_exchange_with_a_controller_key_succeeds() {
    // nvme/044 step 1: the target holds a ctrl_key, the host none.
    for group in [DhGroup::Null, DhGroup::Ffdhe2048] {
        let addr = ctrl_key_target(KEY_XX00, KEY_XX01, HashId::Sha256, group);
        let (mut c, _) = keyed_admin(addr);
        let success1 = success1_of(c.run_exchange(&linux_host(KEY_XX00, 7)), "host only");
        let (s1, _) = auth::Success1Header::ref_from_prefix(&success1).unwrap();
        assert_eq!(s1.rvalid, 0, "{group:?}");
        // No Success2 is due: Success1 opened the controller.
        c.enable_controller(9);
        c.identify(spec::cns::CONTROLLER, 0, 10);
    }
}

#[test]
fn controller_challenge_without_a_controller_key_fails() {
    for group in [DhGroup::Null, DhGroup::Ffdhe2048] {
        let (mut c, _) = keyed_admin(group_target(KEY_XX00, HashId::Sha256, group));
        let result = c.run_exchange(&bidi_host(KEY_XX00, KEY_XX01, 7));
        assert!(
            matches!(
                result,
                ExchangeResult::Failure1 {
                    reason: auth::reason::FAILED
                }
            ),
            "{group:?}: {}",
            outcome(&result)
        );
    }
}

#[test]
fn wrong_controller_key_ends_the_controller() {
    // nvme/044 step 2: the host holds another controller key.
    let addr = ctrl_key_target(KEY_XX00, KEY_XX01, HashId::Sha256, DhGroup::Null);
    // KATO 0: the time limit is 120 s and no keep-alive runs, so within
    // the bound only the host's Failure2 can end the controller, at the
    // next liveness tick (TICK_MAX apart at KATO 0).
    let mut c = Client::handshake(addr, false, false);
    assert_eq!(st(&c.connect_admin(NQN, 0, 1)), status::SUCCESS);
    let result = c.run_exchange(&bidi_host(KEY_XX00, KEY_XX02, 7));
    assert!(
        matches!(result, ExchangeResult::ControllerRejected),
        "{}",
        outcome(&result)
    );
    assert!(c.closed_within(iotgt_nvme::liveness::TICK_MAX + Duration::from_secs(2)));
}

/// Negotiate `t_id`, fetch the Challenge, send a Reply with a host
/// challenge (S2 [`HOST_S2`]) and fetch Success1 with AL 4096; asserts
/// its R2 is `ctrl_key`'s.
fn bidi_up_to_success1(c: &mut Client, ctrl_key: &str, t_id: u16) {
    let challenge = negotiate_and_fetch(c, t_id);
    let reply = host_reply(KEY_XX00, &challenge, t_id, true, HOST_S2);
    send_ok(c, &reply.msg);
    let (cqe, success1) = c.auth_receive(4096, 0x23);
    assert_eq!(st(&cqe), status::SUCCESS);
    let want = controller_r2(ctrl_key, reply.hash, &reply.ca2.unwrap(), HOST_S2, t_id);
    assert_eq!(r2_of(&success1), Some(&want[..]), "R2");
}

#[test]
fn admin_gate_stays_closed_until_success2() {
    // The controller cannot be enabled before the host authenticates, so
    // the admin gate shows at Property Set (an Identify would find the
    // controller not ready).
    let addr = ctrl_key_target(KEY_XX00, KEY_XX01, HashId::Sha256, DhGroup::Null);
    let (mut c, cntlid) = keyed_admin(addr);
    bidi_up_to_success1(&mut c, KEY_XX01, 7);
    assert_eq!(
        c.set_property_cc(fabrics::cc::EN, 2),
        status::AUTH_REQUIRED | status::DNR
    );
    assert_eq!(
        st(&Client::handshake(addr, false, false).connect_io(1, cntlid, 1)),
        status::AUTH_REQUIRED | status::DNR
    );
    send_ok(&mut c, &success2_msg(7));
    c.enable_controller(3);
    assert_eq!(identify_status(&mut c, 4), status::SUCCESS);
    assert_eq!(
        st(&Client::handshake(addr, false, false).connect_io(1, cntlid, 1)),
        status::SUCCESS
    );
}

#[test]
fn missing_success2_ends_the_controller_at_the_connect_deadline() {
    // The host fetches Success1 and R2, never sends Success2, and keeps
    // the controller alive, so only the deadline from Connect (KATO 1 s)
    // ends it: keep-alive alone would wait for 2.5 s of silence.
    let addr = ctrl_key_target(KEY_XX00, KEY_XX01, HashId::Sha256, DhGroup::Null);
    let mut c = keyed_admin_kato_1s(addr);
    bidi_up_to_success1(&mut c, KEY_XX01, 7);
    for cid in 10..13 {
        std::thread::sleep(Duration::from_millis(300));
        assert_ne!(c.keep_alive(cid), status::SUCCESS, "still gated");
    }
    assert!(c.closed_within(Duration::from_secs(2)));
}

#[test]
fn success1_with_r2_needs_room_for_it() {
    let addr = ctrl_key_target(KEY_XX00, KEY_XX01, HashId::Sha256, DhGroup::Null);
    let (mut c, _) = keyed_admin(addr);
    let challenge = negotiate_and_fetch(&mut c, 7);
    let reply = host_reply(KEY_XX00, &challenge, 7, true, HOST_S2);
    send_ok(&mut c, &reply.msg);
    // The header, or the header and all but one byte of R2: refused, and
    // the step stays.
    for al in [16, 16 + 31] {
        let (cqe, data) = c.auth_receive(al, 0x23);
        assert_eq!(
            (st(&cqe), data.len()),
            (status::INVALID_FIELD | status::DNR, 0),
            "al {al}"
        );
    }
    let (cqe, success1) = c.auth_receive(4096, 0x24);
    assert_eq!(st(&cqe), status::SUCCESS);
    let want = controller_r2(KEY_XX01, reply.hash, &reply.ca2.unwrap(), HOST_S2, 7);
    assert_eq!(r2_of(&success1), Some(&want[..]));
    send_ok(&mut c, &success2_msg(7));
    c.enable_controller(9);
}

#[test]
fn host_challenge_with_seqnum_0_is_one_way() {
    // As nvmet: S2 = 0 says the C2 is not a challenge to answer (it is
    // for a secure channel's PSK). The host is authenticated at the Reply,
    // with or without a controller key, and Success1 carries no R2.
    let with_ctrl_key = ctrl_key_target(KEY_XX00, KEY_XX01, HashId::Sha256, DhGroup::Null);
    let without = auth_target(KEY_XX00, HashId::Sha256);
    for (what, addr) in [("ctrl_key", with_ctrl_key), ("no ctrl_key", without)] {
        let (mut c, _) = keyed_admin(addr);
        let challenge = negotiate_and_fetch(&mut c, 7);
        send_ok(&mut c, &host_reply(KEY_XX00, &challenge, 7, true, 0).msg);
        let (cqe, success1) = c.auth_receive(4096, 0x23);
        assert_eq!(st(&cqe), status::SUCCESS, "{what}");
        let (s1, _) = auth::Success1Header::ref_from_prefix(&success1).unwrap();
        assert_eq!(
            (s1.auth_id, s1.rvalid),
            (auth::auth_id::SUCCESS1, 0),
            "{what}"
        );
        // No Success2 is due.
        assert_eq!(
            c.set_property_cc(fabrics::cc::EN, 2),
            status::SUCCESS,
            "{what}"
        );
    }
}

#[test]
fn reauthentication_with_a_controller_challenge() {
    // A bidirectionally authenticated controller re-authenticates the
    // same way, as a Linux host does after a sysfs dhchap_secret or
    // dhchap_ctrl_secret write. The controller stays usable throughout;
    // Success2 ends the exchange; a Failure2 for a wrong R2 still ends the
    // controller.
    let addr = ctrl_key_target(KEY_XX00, KEY_XX01, HashId::Sha256, DhGroup::Ffdhe2048);
    let mut c = keyed_admin_kato_1s(addr);
    success1_of(c.run_exchange(&bidi_host(KEY_XX00, KEY_XX01, 7)), "first");
    c.enable_controller(2);
    bidi_up_to_success1(&mut c, KEY_XX01, 8);
    // Between Success1 and Success2 the controller is still open.
    assert_eq!(identify_status(&mut c, 3), status::SUCCESS);
    send_ok(&mut c, &success2_msg(8));
    // The Success2 was taken, not out of turn: the session did not fail,
    // so the controller outlives a few ticks (KATO 1 s, 500 ms apart).
    for cid in 10..15 {
        std::thread::sleep(Duration::from_millis(300));
        assert_eq!(c.keep_alive(cid), status::SUCCESS, "controller stays");
    }
    assert_eq!(identify_status(&mut c, 4), status::SUCCESS);
    // The host holds another controller key now. Its Failure2 is the only
    // thing that can end the controller within 2 s: a stalled
    // re-authentication only rewinds, and keep-alive waits for 2.5 s.
    let result = c.run_exchange(&bidi_host(KEY_XX00, KEY_XX02, 9));
    assert!(
        matches!(result, ExchangeResult::ControllerRejected),
        "{}",
        outcome(&result)
    );
    assert!(c.closed_within(Duration::from_secs(2)));
}

/// A target whose only host is [`HOSTNQN`] with `key` on SHA-256 and the
/// NULL group, and its control socket.
fn ctl_target(key: Option<&str>) -> (std::net::SocketAddr, std::path::PathBuf) {
    let auth = match key {
        Some(key) => HostAuth::new(key, HashId::Sha256).expect("test key"),
        None => HostAuth::default(),
    };
    auth_target_with_ctl([(HOSTNQN.to_owned(), Arc::new(auth))].into())
}

/// `SET_HOST_DHCHAP` for [`HOSTNQN`] with the string fields `fields`.
fn set_host(socket: &std::path::Path, fields: serde_json::Value) -> serde_json::Value {
    let mut request = serde_json::json!({ "op": "SET_HOST_DHCHAP", "hostnqn": HOSTNQN });
    request
        .as_object_mut()
        .unwrap()
        .extend(fields.as_object().unwrap().clone());
    ctl(socket, &request.to_string())
}

#[test]
fn set_host_dhchap_reports_state_without_keys() {
    let (_, socket) = ctl_target(Some(KEY_XX00));
    let reply = set_host(
        &socket,
        serde_json::json!({ "key": KEY_XX01, "ctrl_key": KEY_XX02 }),
    );
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(
        reply["data"],
        serde_json::json!({
            "hostnqn": HOSTNQN,
            "key": true,
            "ctrl_key": true,
            "hash": "hmac(sha256)",
            "dhgroup": "null",
        })
    );
    assert!(!reply.to_string().contains("DHHC"), "{reply}");
}

#[test]
fn set_host_dhchap_refuses_bad_values_and_changes_nothing() {
    let (addr, socket) = ctl_target(Some(KEY_XX00));
    let bad_crc = KEY_XX01.replacen(":S05+", ":S06+", 1);
    let other = "nqn.2014-08.org.nvmexpress:uuid:ffffffff-0000-0000-0000-000000000000";
    // (request fields, field the message names, request value it must not echo)
    let cases = [
        (serde_json::json!({ "key": bad_crc }), "key", "S06+"),
        (serde_json::json!({ "hash": "hmac(md5)" }), "hash", "md5"),
        (
            serde_json::json!({ "dhgroup": "ffdhe1024" }),
            "dhgroup",
            "1024",
        ),
        (
            serde_json::json!({ "key": "", "ctrl_key": KEY_XX02 }),
            "ctrl_key",
            "DHHC",
        ),
        (
            serde_json::json!({ "key": KEY_XX01, "hash": "hmac(md5)" }),
            "hash",
            "DHHC",
        ),
    ];
    for (fields, name, value) in cases {
        let reply = set_host(&socket, fields.clone());
        assert_eq!(reply["ok"], false, "{fields}: {reply}");
        let error = reply["error"].as_str().unwrap();
        assert!(error.contains(name), "{name}: {error}");
        assert!(!error.contains(value), "{name} echoed {value}: {error}");
        assert!(!error.contains("DHHC"), "{error}");
    }
    let reply = ctl(
        &socket,
        &serde_json::json!({ "op": "SET_HOST_DHCHAP", "hostnqn": other, "key": KEY_XX01 })
            .to_string(),
    );
    assert_eq!(reply["ok"], false, "{reply}");
    assert!(!reply.to_string().contains("DHHC"), "{reply}");
    // The key is still the original.
    let (mut c, _) = keyed_admin(addr);
    c.authenticate(KEY_XX00, 7);
}

#[test]
fn set_host_dhchap_parse_errors_echo_nothing() {
    let (_, socket) = ctl_target(Some(KEY_XX00));
    let fixed = r#"bad request: SET_HOST_DHCHAP takes "hostnqn" and optional strings "key", "ctrl_key", "hash" and "dhgroup""#;
    for fields in [
        serde_json::json!({ "key": [KEY_XX01] }),
        serde_json::json!({ "keyy": KEY_XX01 }),
    ] {
        let reply = set_host(&socket, fields.clone());
        assert_eq!(reply["ok"], false, "{fields}: {reply}");
        assert_eq!(reply["error"], fixed, "{fields}");
    }
}

#[test]
fn reauthentication_uses_the_new_key_hash_and_group() {
    let (addr, socket) = ctl_target(Some(KEY_XX00));
    let mut c = keyed_admin_kato_1s(addr);
    c.run_exchange(&linux_host(KEY_XX00, 7));
    let reply = set_host(
        &socket,
        serde_json::json!({ "key": KEY_XX03, "hash": "hmac(sha512)", "dhgroup": "ffdhe2048" }),
    );
    assert_eq!(reply["ok"], true, "{reply}");
    let result = c.run_exchange(&linux_host(KEY_XX03, 8));
    let ExchangeResult::Authenticated { challenge, .. } = &result else {
        panic!("{}", outcome(&result));
    };
    let (ch, _) = auth::ChallengeHeader::ref_from_prefix(challenge).unwrap();
    assert_eq!((ch.hashid, ch.dhgid), (3, 1));
    // The old key no longer does.
    let result = c.run_exchange(&linux_host(KEY_XX00, 9));
    assert!(
        matches!(result, ExchangeResult::Failure1 { reason: 1 }),
        "{}",
        outcome(&result)
    );
    assert!(c.closed_within(Duration::from_secs(2)));
}

#[test]
fn cleared_key_keeps_the_live_controller_and_frees_new_connects() {
    let (addr, socket) = ctl_target(Some(KEY_XX00));
    let mut c = keyed_admin_kato_1s(addr);
    c.run_exchange(&linux_host(KEY_XX00, 7));
    let reply = set_host(&socket, serde_json::json!({ "key": "" }));
    assert_eq!(reply["ok"], true, "{reply}");
    assert_eq!(reply["data"]["key"], false);
    // The live controller keeps the settings it has.
    let result = c.run_exchange(&linux_host(KEY_XX00, 8));
    assert!(
        matches!(result, ExchangeResult::Authenticated { .. }),
        "{}",
        outcome(&result)
    );
    let cqe = connect_cqe(addr, NQN);
    assert_eq!(st(&cqe), status::SUCCESS);
    assert_eq!(cqe.result.get() & fabrics::CONNECT_ATR, 0);
}

#[test]
fn added_key_challenges_the_next_connect() {
    // A host in the table without a key: admitted by the ACL, not asked.
    let (addr, socket) = ctl_target(None);
    let mut live = Client::handshake(addr, false, false);
    let cqe = live.connect_admin(NQN, 60_000, 1);
    assert_eq!(cqe.result.get() & fabrics::CONNECT_ATR, 0, "before");
    live.enable_controller(4);
    let reply = set_host(&socket, serde_json::json!({ "key": KEY_XX00 }));
    assert_eq!(reply["ok"], true, "{reply}");
    let cqe = connect_cqe(addr, NQN);
    assert_eq!(st(&cqe), status::SUCCESS);
    assert_ne!(cqe.result.get() & fabrics::CONNECT_ATR, 0, "after");
    assert_eq!(identify_status(&mut live, 5), status::SUCCESS);
}

#[test]
fn settings_change_mid_exchange_applies_next_time() {
    let (addr, socket) = ctl_target(Some(KEY_XX00));
    let (mut c, _) = keyed_admin(addr);
    let challenge = negotiate_and_fetch(&mut c, 7);
    let reply = set_host(&socket, serde_json::json!({ "key": KEY_XX01 }));
    assert_eq!(reply["ok"], true, "{reply}");
    // The running exchange finishes with the key it started with.
    send_ok(&mut c, &reply_to(KEY_XX00, &challenge, 7));
    let (cqe, success1) = c.auth_receive(4096, 0x23);
    assert_eq!(st(&cqe), status::SUCCESS);
    let (s1, _) = auth::Success1Header::ref_from_prefix(&success1).unwrap();
    assert_eq!(s1.auth_id, auth::auth_id::SUCCESS1);
    // The next Negotiate needs the new one.
    let challenge = negotiate_and_fetch(&mut c, 8);
    send_ok(&mut c, &reply_to(KEY_XX00, &challenge, 8));
    expect_failure1(&mut c, auth::reason::FAILED, 8);
}

#[test]
fn set_host_dhchap_trims_like_load() {
    let (addr, socket) = ctl_target(Some(KEY_XX00));
    let reply = set_host(
        &socket,
        serde_json::json!({ "key": format!("  {KEY_XX01}\n") }),
    );
    assert_eq!(reply["ok"], true, "{reply}");
    let (mut c, _) = keyed_admin(addr);
    c.authenticate(KEY_XX01, 7);
}

// ---- secure channel concatenation (issue #7) -----------------------------
//
// With the `tls` feature: a build without it refuses every request for a
// TLS PSK, which is a unit test of `auth_exec`.

/// The Linux host's DH list in a concatenation Negotiate: no NULL group.
#[cfg(feature = "tls")]
const FFDHE_GROUPS: [u8; 5] = [1, 2, 3, 4, 5];

/// nvmet's rules for a Negotiate that asks for a TLS PSK
/// (`nvmet_auth_negotiate`): each violation is a Failure1 with
/// CONCAT_MISMATCH. These queues are plaintext; the rules of a TLS queue
/// are in `tests/tls.rs`.
#[cfg(feature = "tls")]
#[test]
fn concatenation_negotiate_follows_nvmets_rules() {
    let mismatch = auth::reason::CONCAT_MISMATCH;
    let fails = |addr, msg: Vec<u8>, reason: u8, what: &str| {
        let (mut c, _) = keyed_admin(addr);
        send_ok(&mut c, &msg);
        let (cqe, msg) = c.auth_receive(4096, 0x21);
        assert_eq!(st(&cqe), status::SUCCESS, "{what}");
        assert_eq!(
            failure_of(&msg),
            (auth::RESCODE_FAILED, reason, 7),
            "{what}"
        );
    };
    let ffdhe = group_target(KEY_XX00, HashId::Sha256, DhGroup::Ffdhe2048);
    // SC_C values that name no kind of PSK.
    for sc_c in [1, 4, 0xFF] {
        let msg = negotiate_msg(7, sc_c, &HASHES, &FFDHE_GROUPS);
        fails(ffdhe, msg, mismatch, "an unknown SC_C");
    }
    // A replacement needs a TLS queue: this one has no PSK to replace.
    let msg = negotiate_msg(7, common::REPLACETLSPSK, &HASHES, &FFDHE_GROUPS);
    fails(ffdhe, msg, mismatch, "REPLACETLSPSK in plaintext");
    // The NULL group gives no session key to derive a PSK from...
    let null = auth_target(KEY_XX00, HashId::Sha256);
    let msg = negotiate_msg(7, common::NEWTLSPSK, &HASHES, &GROUPS);
    fails(null, msg, mismatch, "the NULL group, offered");
    // ...and a host that leaves it out, as the Linux host does, is told
    // first that the configured group was not offered.
    let msg = negotiate_msg(7, common::NEWTLSPSK, &HASHES, &FFDHE_GROUPS);
    let unusable = auth::reason::DHGROUP_UNUSABLE;
    fails(null, msg, unusable, "the NULL group, not offered");
}

/// A concatenation Reply must carry C2 (`cvalid`), and R1 covers the
/// Negotiate's SC_C: a response computed for another SC_C is wrong.
#[cfg(feature = "tls")]
#[test]
fn concatenation_reply_needs_c2_and_covers_sc_c() {
    let addr = group_target(KEY_XX00, HashId::Sha256, DhGroup::Ffdhe2048);
    let reply_fails = |reply: &dyn Fn(&[u8]) -> Vec<u8>, what: &str| {
        let (mut c, _) = keyed_admin(addr);
        send_ok(
            &mut c,
            &negotiate_msg(7, common::NEWTLSPSK, &HASHES, &FFDHE_GROUPS),
        );
        let (cqe, challenge) = c.auth_receive(4096, 0x21);
        assert_eq!(st(&cqe), status::SUCCESS, "{what}");
        let (ch, _) = auth::ChallengeHeader::ref_from_prefix(&challenge).unwrap();
        assert_eq!(ch.auth_id, auth::auth_id::CHALLENGE, "{what}: a Challenge");
        send_ok(&mut c, &reply(&challenge));
        expect_failure1(&mut c, auth::reason::FAILED, 7);
    };
    // The right R1, but no C2.
    reply_fails(
        &|ch| common::host_reply_sc(KEY_XX00, ch, 7, false, 0, common::NEWTLSPSK).msg,
        "cvalid 0",
    );
    // C2, but R1 as for an exchange without concatenation.
    reply_fails(
        &|ch| common::host_reply_sc(KEY_XX00, ch, 7, true, 0, 0).msg,
        "R1 with SC_C 0",
    );
}

/// `nvme connect --concat` up to the TLS reconnect: the exchange with
/// NEWTLSPSK in an FFDHE group authenticates the host, with each hash.
/// The host derives a PSK with SHA-256 and SHA-384; SHA-512 has none, and
/// the exchange still succeeds, as against nvmet.
#[cfg(feature = "tls")]
#[test]
fn concatenation_exchange_authenticates_the_host() {
    for (hash, group, id) in [
        (HashId::Sha256, DhGroup::Ffdhe2048, Some("NVMe1G01")),
        (HashId::Sha384, DhGroup::Ffdhe3072, Some("NVMe1G02")),
        (HashId::Sha512, DhGroup::Ffdhe2048, None),
    ] {
        let name = hash.name();
        let addr = group_target(KEY_XX00, hash, group);
        let (mut c, _) = keyed_admin(addr);
        let psk = c
            .concat_exchange(KEY_XX00, 7, common::NEWTLSPSK)
            .unwrap_or_else(|reason| panic!("{name}: Failure1 with reason {reason}"));
        assert_eq!(psk.is_some(), id.is_some(), "{name}: a PSK");
        if let (Some(psk), Some(id)) = (&psk, id) {
            let prefix = format!("{id} {HOSTNQN} {NQN} ");
            assert!(psk.identity.starts_with(&prefix), "{name}: {psk:?}");
            assert_eq!(psk.key.len(), hash.digest_len(), "{name}");
        }
        // Authenticated: the gate is open.
        c.enable_controller(2);
        assert_eq!(c.keep_alive(3), status::SUCCESS, "{name}");
    }
}
