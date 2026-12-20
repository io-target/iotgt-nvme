//! Host authentication on the wire (issue #3): ATR on Connect, and the
//! gate that holds a keyed host's controller until it authenticates.

mod common;

use common::{Client, KEY_XX00, NQN, acl_target, auth_target, connect_cqe};
use iotgt_nvme::dhchap::HashId;
use iotgt_nvme::{fabrics, spec, status};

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
    assert_eq!(
        connect_cqe(acl_target(), NQN).result.get() & fabrics::CONNECT_ATR,
        0
    );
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
