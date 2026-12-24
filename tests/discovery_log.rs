//! Discovery log regression test, mirroring the kernel host's behavior:
//! SQ flow control disabled (SUCCESS elision active) and the two-step
//! header-probe + full-read pattern.

mod common;

use common::{Client, NQN};
use iotgt_nvme::fabrics::{self, ConnectCommand, ConnectData, fctype};
use iotgt_nvme::pdu::PduKind;
use iotgt_nvme::{spec, status};
use zerocopy::{FromBytes, FromZeros, IntoBytes};

const HOSTNQN: &str = "nqn.2014-08.org.nvmexpress:uuid:dddddddd-1111-2222-3333-444444444444";

/// Connect to the discovery subsystem with CATTR sq-flow-control
/// disabled, as the Linux host does.
fn connect_discovery(client: &mut Client) {
    let mut cmd: ConnectCommand = FromZeros::new_zeroed();
    cmd.opcode = spec::admin_opcode::FABRICS;
    cmd.fctype = fctype::CONNECT;
    cmd.cid.set(1);
    cmd.qid.set(0);
    cmd.sqsize.set(31);
    cmd.cattr = 1 << 2; // DISABLE_SQFLOW
    cmd.kato.set(120_000);
    cmd.dptr.length.set(1024);
    cmd.dptr.sgl_type = spec::sgl::TYPE_DATA_BLOCK_OFFSET;
    let mut data = ConnectData::zeroed();
    data.cntlid.set(0xFFFF);
    let disc = fabrics::DISCOVERY_NQN.as_bytes();
    data.subsysnqn[..disc.len()].copy_from_slice(disc);
    data.hostnqn[..HOSTNQN.len()].copy_from_slice(HOSTNQN.as_bytes());
    let sqe = spec::Sqe::read_from_bytes(cmd.as_bytes()).unwrap();
    client.send_capsule(&sqe, data.as_bytes());
    let cqe = client.recv_response();
    assert_eq!(cqe.status.get() >> 1, status::SUCCESS, "discovery connect");
}

/// Get Log Page for page `lid`, `len` bytes.
fn log_sqe(lid: u8, cid: u16, offset: u64, len: u32) -> spec::Sqe {
    let mut sqe = spec::Sqe::zeroed();
    sqe.opcode = spec::admin_opcode::GET_LOG_PAGE;
    sqe.flags = spec::CMD_FLAGS_SGL_METABUF;
    sqe.cid.set(cid);
    let numd = len / 4 - 1;
    sqe.cdw10.set(u32::from(lid) | (numd << 16));
    #[allow(clippy::cast_possible_truncation)]
    sqe.cdw12.set(offset as u32);
    sqe.cdw13.set(u32::try_from(offset >> 32).unwrap());
    sqe.dptr.length.set(len);
    sqe.dptr.sgl_type = spec::sgl::TYPE_TRANSPORT_DATA_BLOCK;
    sqe
}

/// Get Log Page: returns the payload (data may arrive as C2HData with
/// SUCCESS elision — no response capsule follows).
fn get_log(client: &mut Client, lid: u8, cid: u16, offset: u64, len: u32) -> Vec<u8> {
    client.send_capsule(&log_sqe(lid, cid, offset, len), &[]);
    let (decoded, payload) = client.recv_pdu();
    let PduKind::C2HData { success, last, .. } = decoded.kind else {
        panic!("expected C2HData, got {:?}", decoded.kind);
    };
    assert!(last);
    if !success {
        let cqe = client.recv_response();
        assert_eq!(cqe.status.get() >> 1, status::SUCCESS, "get log page");
    }
    payload
}

fn get_disc_log(client: &mut Client, cid: u16, offset: u64, len: u32) -> Vec<u8> {
    get_log(client, spec::log_page::DISCOVERY, cid, offset, len)
}

#[test]
fn discovery_log_is_intact_with_sqflow_disabled() {
    let mut config = iotgt_nvme::config::single_memory(NQN, 16);
    config.listen = "127.0.0.1:0".parse().unwrap();
    config.io_threads = 1;
    let addr = iotgt_nvme::tcp::spawn_target(config).expect("target start");

    let mut client = Client::handshake(addr, false, false);
    connect_discovery(&mut client);
    client.enable_controller(2);

    // Host pattern: probe the header first, then read the whole log.
    let header = get_disc_log(&mut client, 3, 0, 16);
    let numrec = u64::from_le_bytes(header[8..16].try_into().unwrap());
    assert_eq!(numrec, 1, "one NVM subsystem on this port");

    let log = get_disc_log(&mut client, 4, 0, 2048);
    assert!(log.len() >= 2048);
    let entry = &log[1024..2048];
    assert_eq!(entry[0], fabrics::trtype::TCP, "trtype");
    assert_eq!(entry[1], 1, "adrfam ipv4");
    assert_eq!(entry[2], fabrics::subtype::NVM, "subtype");
    let subnqn = &entry[256..256 + NQN.len()];
    assert_eq!(subnqn, NQN.as_bytes(), "entry subnqn");
    // A plain port, as kernel nvmet lists it: treq is "not specified"
    // plus NVMF_TREQ_DISABLE_SQFLOW (1 << 2), which nvmet_ports_make
    // gives every port, and tsas.tcp.sectype is NVMF_TCP_SECTYPE_NONE
    // (0) in an all-zero tsas (nvmet_format_discovery_entry).
    assert_eq!(entry[3], 0x04, "treq");
    assert!(entry[768..1024].iter().all(|&b| b == 0), "tsas");
}

/// The host cannot see a short transfer that completes with SUCCESS: every
/// page is exactly as long as asked, and a length the target cannot serve
/// is an error.
#[test]
fn log_pages_are_as_long_as_asked_or_refused() {
    // One entry more than fits in ADMIN_DATA_MAX after the header.
    const SUBSYSTEMS: usize = 8;
    let max = u32::try_from(iotgt_nvme::ADMIN_DATA_MAX).unwrap();

    let mut config = iotgt_nvme::config::single_memory(NQN, 1);
    config.listen = "127.0.0.1:0".parse().unwrap();
    config.io_threads = 1;
    config.proto.subsystems = (0..SUBSYSTEMS)
        .map(|i| {
            let nqn = format!("{NQN}{i}");
            let mut one = iotgt_nvme::config::single_memory(&nqn, 1);
            one.proto.subsystems.remove(0)
        })
        .collect();
    let addr = iotgt_nvme::tcp::spawn_target(config).expect("target start");

    let mut client = Client::handshake(addr, false, false);
    connect_discovery(&mut client);
    client.enable_controller(2);

    // The log in two reads. The second asks for more than is left.
    let mut log = get_disc_log(&mut client, 3, 0, max);
    log.extend(get_disc_log(&mut client, 4, u64::from(max), max));
    assert_eq!(log.len(), 2 * iotgt_nvme::ADMIN_DATA_MAX);
    for i in 0..SUBSYSTEMS {
        let subnqn = &log[1024 * (i + 1) + 256..][..NQN.len() + 1];
        assert_eq!(subnqn, format!("{NQN}{i}").as_bytes(), "entry {i}");
    }
    let tail = &log[1024 * (SUBSYSTEMS + 1)..];
    assert!(tail.iter().all(|&b| b == 0), "zeros after the log");

    // The discovery reads left data in the pool: none may show up here.
    for lid in [
        spec::log_page::ERROR,
        spec::log_page::SMART,
        spec::log_page::FW_SLOT,
        spec::log_page::CHANGED_NS,
    ] {
        let page = get_log(&mut client, lid, 5, 0, max);
        assert_eq!(page.len(), iotgt_nvme::ADMIN_DATA_MAX, "page {lid:#x}");
        assert!(page.iter().all(|&b| b == 0), "page {lid:#x}");
    }

    let mut refused = |sqe: spec::Sqe, code: u16| {
        client.send_capsule(&sqe, &[]);
        let cqe = client.recv_response();
        assert_eq!(cqe.status.get() >> 1, code | status::DNR, "{sqe:?}");
    };
    for lid in [
        spec::log_page::ERROR,
        spec::log_page::SMART,
        spec::log_page::FW_SLOT,
        spec::log_page::CHANGED_NS,
        spec::log_page::DISCOVERY,
    ] {
        refused(log_sqe(lid, 6, 0, max + 4), status::INVALID_FIELD);
        // A host buffer shorter than NUMD says.
        let mut short = log_sqe(lid, 7, 0, max);
        short.dptr.length.set(max / 2);
        refused(short, status::DATA_SGL_LEN_INVALID);
    }
    // An offset past the end of the log.
    let past = 1024 * (SUBSYSTEMS as u64 + 1) + 4;
    let sqe = log_sqe(spec::log_page::DISCOVERY, 8, past, 1024);
    refused(sqe, status::INVALID_FIELD);
}
