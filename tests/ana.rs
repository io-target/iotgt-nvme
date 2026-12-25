//! ANA (Asymmetric Namespace Access): the log page builder against the
//! Linux host's parser and against logs captured from kernel nvmet, and
//! Get Log Page 0Ch of a running target.

mod common;

use common::{Client, NQN, assert_silent, ctl, ctl_socket, log_sqe, rw_sqe};
use iotgt_nvme::ana::{self, Group, state};
use iotgt_nvme::config::NamespaceConfig;
use iotgt_nvme::identify::IdentifyNamespace;
use iotgt_nvme::spec::{Sqe, cns, feat, io_opcode, log_page};
use iotgt_nvme::status;
use iotgt_nvme::subsystem::MAX_NSID;
use zerocopy::FromBytes;

struct XorShift(u64);

impl XorShift {
    fn range(&mut self, bound: u64) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0 % bound
    }
}

/// The buffer Linux reads the log into (`nvme_mpath_init_identify`).
const HOST_BUF: usize = 16 + ana::MAX_GROUPS as usize * 32 + MAX_NSID as usize * 4;

fn build(chgcnt: u64, groups: &[Group<'_>], rgo: bool) -> Vec<u8> {
    let mut log = vec![0; ana::log_len(groups, rgo)];
    ana::write_log(&mut log, chgcnt, groups, rgo);
    log
}

fn le32(buf: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(buf[at..at + 4].try_into().unwrap())
}

/// A copy of the host's checks (`nvme_parse_ana_log`) on a buffer of
/// [`HOST_BUF`] bytes. Returns each group's id, state and NSIDs.
fn host_parse(buf: &[u8]) -> Result<Vec<(u32, u8, Vec<u32>)>, String> {
    let mut groups = Vec::new();
    let mut offset = 16;
    for _ in 0..u16::from_le_bytes([buf[8], buf[9]]) {
        if offset > buf.len() - 32 {
            return Err(format!("descriptor at {offset} past the buffer"));
        }
        let grpid = le32(buf, offset);
        let nr_nsids = le32(buf, offset + 4) as usize;
        let state = buf[offset + 16];
        if grpid == 0 || grpid > ana::MAX_GROUPS {
            return Err(format!("group id {grpid}"));
        }
        if state == 0 || state > state::CHANGE {
            return Err(format!("state {state}"));
        }
        offset += 32;
        if offset > buf.len() - nr_nsids * 4 {
            return Err(format!("{nr_nsids} NSIDs at {offset} past the buffer"));
        }
        let nsids = (0..nr_nsids).map(|i| le32(buf, offset + i * 4)).collect();
        offset += nr_nsids * 4;
        groups.push((grpid, state, nsids));
    }
    Ok(groups)
}

#[test]
fn log_passes_the_host_parser() {
    let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
    for round in 0..500 {
        // The first round is the largest log: all groups, all namespaces.
        let full = round == 0;
        let ids: Vec<u32> = (1..=ana::MAX_GROUPS)
            .filter(|_| full || rng.range(2) == 0)
            .collect();
        let mut nsids = vec![Vec::new(); ids.len()];
        let share = 1 + rng.range(8);
        for nsid in 1..=MAX_NSID {
            if !ids.is_empty() && (full || rng.range(share) == 0) {
                nsids[usize::try_from(rng.range(ids.len() as u64)).unwrap()].push(nsid);
            }
        }
        let want: Vec<(u32, u8, Vec<u32>)> = ids
            .iter()
            .zip(nsids)
            .map(|(&id, nsids)| (id, STATES[usize::try_from(rng.range(5)).unwrap()], nsids))
            .collect();
        let groups: Vec<Group<'_>> = want
            .iter()
            .map(|(grpid, state, nsids)| Group {
                grpid: *grpid,
                state: *state,
                nsids,
            })
            .collect();

        for rgo in [false, true] {
            let mut buf = build(round, &groups, rgo);
            assert!(buf.len() <= HOST_BUF, "round {round}: {} bytes", buf.len());
            assert!(!full || rgo || buf.len() == HOST_BUF, "the largest log");
            buf.resize(HOST_BUF, 0);
            let mut want = want.clone();
            if rgo {
                want.iter_mut().for_each(|(_, _, nsids)| nsids.clear());
            }
            assert_eq!(host_parse(&buf), Ok(want), "round {round}, rgo {rgo}");
        }
    }
}

#[test]
fn states_have_the_names_of_nvmet() {
    let names = [
        "optimized",
        "non-optimized",
        "inaccessible",
        "persistent-loss",
        "change",
    ];
    for (name, state) in names.into_iter().zip(STATES) {
        assert_eq!(ana::state_name(state), Some(name));
        assert_eq!(ana::state_from_name(name), Some(state));
    }
    assert_eq!(ana::state_name(0), None);
    assert_eq!(ana::state_from_name("Optimized"), None);
}

#[test]
fn group_ids_are_1_to_32() {
    assert!(ana::check_grpid(0).unwrap_err().contains("reserved"));
    ana::check_grpid(1).unwrap();
    ana::check_grpid(32).unwrap();
    assert!(ana::check_grpid(33).unwrap_err().contains("limit of 32"));
}

/// `testing/capture-ana-fixtures.sh` wrote the files; the case `fixture` of
/// `testing/vmtest/iotgt_ana.sh` says what is in them.
#[test]
fn log_matches_the_nvmet_fixtures() {
    for text in [
        include_str!("fixtures/ana/one-group.txt"),
        include_str!("fixtures/ana/two-groups.txt"),
    ] {
        let mut groups = Vec::new();
        let mut logs = 0;
        for line in text.lines() {
            let words: Vec<&str> = line.split(' ').collect();
            match words[..] {
                ["group", id, state, ref nsids @ ..] => {
                    let state = match state {
                        "optimized" => state::OPTIMIZED,
                        "non-optimized" => state::NON_OPTIMIZED,
                        "inaccessible" => state::INACCESSIBLE,
                        _ => panic!("state {state}"),
                    };
                    let nsids: Vec<u32> = nsids.iter().map(|n| n.parse().unwrap()).collect();
                    groups.push((id.parse().unwrap(), state, nsids));
                }
                [kind @ ("log" | "log_rgo"), hex] => {
                    let nvmet: Vec<u8> = (0..hex.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&hex[i..i + 2], 16).unwrap())
                        .collect();
                    // nvmet's count depends on what was configured before.
                    let chgcnt = u64::from_le_bytes(nvmet[..8].try_into().unwrap());
                    let groups: Vec<Group<'_>> = groups
                        .iter()
                        .map(|(grpid, state, nsids)| Group {
                            grpid: *grpid,
                            state: *state,
                            nsids,
                        })
                        .collect();
                    assert_eq!(build(chgcnt, &groups, kind == "log_rgo"), nvmet, "{line}");
                    logs += 1;
                }
                _ => assert!(line.starts_with('#'), "{line}"),
            }
        }
        assert_eq!(logs, 2, "log and log_rgo");
    }
}

/// The states of groups 1 to 5 on the port of [`states_target`].
const STATES: [u8; 5] = [
    state::OPTIMIZED,
    state::NON_OPTIMIZED,
    state::INACCESSIBLE,
    state::PERSISTENT_LOSS,
    state::CHANGE,
];

/// A target with namespace 1 and a control socket, and an admin queue on it.
fn target() -> (Client, std::path::PathBuf) {
    let (admin, _, socket) = start(|_| {});
    (admin, socket)
}

/// As [`target`], with namespaces 1 to 6, each in the group of its number.
/// The port does not list group 6. Also an IO queue.
fn states_target() -> (Client, Client, std::path::PathBuf) {
    let (admin, mut io, socket) = start(|config| {
        config.proto.ana_states[1..=5].copy_from_slice(&STATES);
        let namespaces = &mut config.proto.subsystems[0].namespaces;
        let first = namespaces[0].clone();
        namespaces.extend((2..=6).map(|n| NamespaceConfig {
            nsid: n,
            ana_grpid: n,
            ..first.clone()
        }));
    });
    let cqe = io.connect_io(1, 1, 1);
    assert_eq!(cqe.status.get() >> 1, status::SUCCESS);
    (admin, io, socket)
}

/// A target that `tweak` changes: an enabled admin queue, a second
/// connection and the control socket.
fn start(
    tweak: impl FnOnce(&mut iotgt_nvme::TargetConfig),
) -> (Client, Client, std::path::PathBuf) {
    let socket = ctl_socket();
    let mut config = iotgt_nvme::config::single_memory(NQN, 16);
    config.listen = "127.0.0.1:0".parse().unwrap();
    config.io_threads = 1;
    config.control_socket = Some(socket.clone());
    tweak(&mut config);
    let addr = iotgt_nvme::tcp::spawn_target(config).expect("target start");
    let mut admin = Client::handshake(addr, false, false);
    admin.connect(0, 32, 0xFFFF, 1);
    admin.enable_controller(2);
    (admin, Client::handshake(addr, false, false), socket)
}

fn ana_sqe(offset: u64, len: u32) -> Sqe {
    log_sqe(log_page::ANA, 3, offset, len)
}

/// The log of group 1, optimized, with `nsids`.
fn group1(chgcnt: u64, nsids: &[u32], rgo: bool) -> Vec<u8> {
    let group = Group {
        grpid: 1,
        state: state::OPTIMIZED,
        nsids,
    };
    build(chgcnt, &[group], rgo)
}

/// Every namespace is in group 1, and the group is optimized. A read of the
/// host's size has zeros after the log.
#[test]
fn log_page_reports_group_1_optimized() {
    let (mut admin, socket) = target();
    for rgo in [false, true] {
        let mut sqe = ana_sqe(0, u32::try_from(HOST_BUF).unwrap());
        if rgo {
            sqe.cdw10.set(sqe.cdw10.get() | 1 << 8);
        }
        let page = admin.get_log(&sqe);
        let mut want = group1(0, &[1], rgo);
        want.resize(HOST_BUF, 0);
        assert_eq!(page, want, "rgo {rgo}");
        let nsids = if rgo { vec![] } else { vec![1] };
        assert_eq!(host_parse(&page), Ok(vec![(1, state::OPTIMIZED, nsids)]));
    }
    let _ = std::fs::remove_file(&socket);
}

#[test]
fn log_page_edge_values() {
    let (mut admin, socket) = target();
    let log = group1(0, &[1], false);
    let end = log.len() as u64;

    // NUMD is 0-based: 0 asks for 4 bytes.
    assert_eq!(admin.get_log(&ana_sqe(0, 4)), log[..4]);
    assert_eq!(admin.get_log(&ana_sqe(16, 36)), log[16..], "from LPO");
    assert_eq!(admin.get_log(&ana_sqe(end, 64)), [0; 64], "LPO at the end");

    let max = u32::try_from(iotgt_nvme::ADMIN_DATA_MAX).unwrap();
    assert_eq!(admin.get_log(&ana_sqe(0, max)).len(), 8192);
    let mut short = ana_sqe(0, 4096);
    short.dptr.length.set(2048);
    let mut long = ana_sqe(0, 4096);
    long.dptr.length.set(8192);
    for (what, sqe, code) in [
        (
            "LPO past the end",
            ana_sqe(end + 4, 64),
            status::INVALID_FIELD,
        ),
        (
            "LPO above 32 bits",
            ana_sqe(1 << 32, 64),
            status::INVALID_FIELD,
        ),
        (
            "NUMD above 8 KiB",
            ana_sqe(0, max + 4),
            status::INVALID_FIELD,
        ),
        // 0x0F: nvmet's status for it (`nvmet_check_transfer_len`).
        ("SGL below NUMD", short, 0x0F),
        ("SGL above NUMD", long, 0x0F),
    ] {
        admin.send_capsule(&sqe, &[]);
        let cqe = admin.recv_response();
        assert_eq!(cqe.status.get() >> 1, code | status::DNR, "{what}");
    }
    let _ = std::fs::remove_file(&socket);
}

#[test]
fn namespace_ops_show_in_the_log() {
    let (mut admin, socket) = target();
    let add = r#"{"op":"ADD_NAMESPACE","nsid":2,"backend":{"type":"memory","size_mb":8}}"#;
    let remove = r#"{"op":"REMOVE_NAMESPACE","nsid":2}"#;
    // An op that is refused changes nothing.
    for (op, ok, chgcnt, nsids) in [
        (add, true, 1, &[1, 2][..]),
        (add, false, 1, &[1, 2]),
        (remove, true, 2, &[1]),
        (remove, false, 2, &[1]),
    ] {
        let resp = ctl(&socket, op);
        assert_eq!(resp["ok"], ok, "{resp}");
        let want = group1(chgcnt, nsids, false);
        let page = admin.get_log(&ana_sqe(0, u32::try_from(want.len()).unwrap()));
        assert_eq!(page, want, "{op}");
    }
    let _ = std::fs::remove_file(&socket);
}

/// The status of one command of each kind to `nsid`.
fn io_statuses(io: &mut Client, nsid: u32) -> [u16; 5] {
    let block = [0x5A; 512];
    // One range: 8 blocks from LBA 0.
    let mut range = [0; 16];
    range[4] = 8;
    [
        (io_opcode::WRITE, &block[..]),
        (io_opcode::READ, &[]),
        (io_opcode::FLUSH, &[]),
        (io_opcode::DSM, &range),
        (io_opcode::WRITE_ZEROES, &[]),
    ]
    .map(|(opcode, data)| {
        let read = opcode == io_opcode::READ;
        let len = if read { 512 } else { data.len() };
        let mut sqe = rw_sqe(opcode, 9, 0, 0, u32::try_from(len).unwrap(), read);
        sqe.nsid.set(nsid);
        if opcode == io_opcode::DSM {
            sqe.cdw11.set(1 << 2); // deallocate
        }
        io.send_capsule(&sqe, data);
        let cqe = if read {
            io.recv_data_and_response().0
        } else {
            io.recv_response()
        };
        cqe.status.get() >> 1
    })
}

/// The log of [`states_target`], with `more` namespaces (NSID, group).
fn states_log(chgcnt: u64, more: &[(u32, u32)], rgo: bool) -> Vec<u8> {
    let mut groups: Vec<(u32, u8, Vec<u32>)> = (1..)
        .zip(STATES.into_iter().chain([state::INACCESSIBLE]))
        .map(|(n, state)| (n, state, vec![n]))
        .collect();
    for &(nsid, grpid) in more {
        match groups.iter_mut().find(|g| g.0 == grpid) {
            Some(group) => group.2.push(nsid),
            None => groups.push((grpid, state::INACCESSIBLE, vec![nsid])),
        }
    }
    let groups: Vec<Group<'_>> = groups
        .iter()
        .map(|(grpid, state, nsids)| Group {
            grpid: *grpid,
            state: *state,
            nsids,
        })
        .collect();
    build(chgcnt, &groups, rgo)
}

fn identify_ns(admin: &mut Client, nsid: u32) -> IdentifyNamespace {
    let page = admin.identify(cns::NAMESPACE, nsid, 5);
    IdentifyNamespace::read_from_bytes(&page).expect("identify namespace")
}

#[test]
fn io_follows_the_state_of_the_group() {
    let (mut admin, mut io, socket) = states_target();
    // Path-related status without DNR: the host tries another path.
    for (nsid, code) in [
        (1, status::SUCCESS),
        (2, status::SUCCESS),
        (3, 0x302),
        (4, 0x301),
        (5, 0x303),
        (6, 0x302),
    ] {
        assert_eq!(io_statuses(&mut io, nsid), [code; 5], "nsid {nsid}");
        // The admin queue answers in every state.
        assert_eq!(identify_ns(&mut admin, nsid).nsze.get(), 32768);
    }
    let _ = std::fs::remove_file(&socket);
}

#[test]
fn identify_and_log_show_the_groups() {
    let (mut admin, _io, socket) = states_target();
    for (nsid, usable) in [
        (1, true),
        (2, true),
        (3, false),
        (4, false),
        (5, true),
        (6, false),
    ] {
        let id = identify_ns(&mut admin, nsid);
        assert_eq!(id.anagrpid.get(), nsid);
        // As in nvmet: 0 if inaccessible or persistent-loss.
        let nuse = if usable { id.nsze.get() } else { 0 };
        assert_eq!(id.nuse.get(), nuse, "nsid {nsid}");
    }
    for rgo in [false, true] {
        let mut sqe = ana_sqe(0, u32::try_from(HOST_BUF).unwrap());
        if rgo {
            sqe.cdw10.set(sqe.cdw10.get() | ana::LSP_RGO);
        }
        let page = admin.get_log(&sqe);
        let mut want = states_log(0, &[], rgo);
        want.resize(HOST_BUF, 0);
        assert_eq!(page, want, "rgo {rgo}");
        assert_eq!(host_parse(&page).unwrap().len(), 6);
    }
    let _ = std::fs::remove_file(&socket);
}

#[test]
fn an_added_namespace_is_in_its_group() {
    let (mut admin, mut io, socket) = states_target();
    // Group 9 is not listed. An op that is refused changes nothing.
    for (nsid, grpid, ok, want) in [
        (7, 2, true, states_log(1, &[(7, 2)], false)),
        (8, 0, false, states_log(1, &[(7, 2)], false)),
        (8, 33, false, states_log(1, &[(7, 2)], false)),
        (8, 9, true, states_log(2, &[(7, 2), (8, 9)], false)),
    ] {
        let request = format!(
            r#"{{"op":"ADD_NAMESPACE","nsid":{nsid},"ana_grpid":{grpid},"backend":{{"type":"memory","size_mb":8}}}}"#
        );
        let resp = ctl(&socket, &request);
        assert_eq!(resp["ok"], ok, "{resp}");
        let page = admin.get_log(&ana_sqe(0, u32::try_from(want.len()).unwrap()));
        assert_eq!(page, want, "nsid {nsid}, group {grpid}");
    }
    for (nsid, grpid, code) in [(7, 2, status::SUCCESS), (8, 9, 0x302)] {
        assert_eq!(identify_ns(&mut admin, nsid).anagrpid.get(), grpid);
        assert_eq!(io_statuses(&mut io, nsid), [code; 5], "nsid {nsid}");
    }

    let list = ctl(&socket, r#"{"op":"LIST_NAMESPACE"}"#);
    let shown: Vec<(u64, &str)> = list["data"]["namespaces"]
        .as_array()
        .unwrap()
        .iter()
        .map(|ns| {
            (
                ns["ana_grpid"].as_u64().unwrap(),
                ns["ana_state"].as_str().unwrap(),
            )
        })
        .collect();
    let want = [
        (1, "optimized"),
        (2, "non-optimized"),
        (3, "inaccessible"),
        (4, "persistent-loss"),
        (5, "change"),
        (6, "inaccessible"),
        (2, "non-optimized"),
        (9, "inaccessible"),
    ];
    assert_eq!(shown, want);
    let _ = std::fs::remove_file(&socket);
}

/// `SET_ANA_STATE` on the control socket; the reply.
fn set_state(socket: &std::path::Path, grpid: u32, state: &str) -> serde_json::Value {
    let request = format!(r#"{{"op":"SET_ANA_STATE","grpid":{grpid},"state":"{state}"}}"#);
    ctl(socket, &request)
}

/// The change count of the log, and the state of group `grpid` if it has it.
fn log_state(admin: &mut Client, sqe: &Sqe, grpid: u32) -> (u64, Option<u8>) {
    let page = admin.get_log(sqe);
    let groups = host_parse(&page).unwrap();
    let state = groups.iter().find(|g| g.0 == grpid).map(|g| g.1);
    (u64::from_le_bytes(page[..8].try_into().unwrap()), state)
}

#[test]
fn set_ana_state_opens_and_closes_a_group() {
    let (mut admin, mut io, socket) = states_target();
    let read = ana_sqe(0, u32::try_from(HOST_BUF).unwrap());

    // Refused, and nothing changes.
    let before = admin.get_log(&read);
    for (grpid, state, message) in [
        (0, "optimized", "ANA group 0 is reserved"),
        (33, "optimized", "ANA group 33 is above the limit of 32"),
        (1, "open", "unknown ANA state 'open'"),
    ] {
        let resp = set_state(&socket, grpid, state);
        assert_eq!(resp["ok"], false, "{resp}");
        assert!(resp["error"].as_str().unwrap().contains(message), "{resp}");
    }
    assert_eq!(admin.get_log(&read), before);

    // The port does not list group 6, which namespace 6 uses, nor group 9,
    // which no namespace uses. The state a group already has counts too.
    assert_eq!(io_statuses(&mut io, 6), [0x302; 5]);
    assert_eq!(log_state(&mut admin, &read, 9), (0, None));
    for (chgcnt, grpid, name, state, code) in [
        (1, 3, "optimized", state::OPTIMIZED, status::SUCCESS),
        (2, 6, "optimized", state::OPTIMIZED, status::SUCCESS),
        (3, 6, "optimized", state::OPTIMIZED, status::SUCCESS),
        (4, 1, "inaccessible", state::INACCESSIBLE, 0x302),
        (5, 1, "persistent-loss", state::PERSISTENT_LOSS, 0x301),
        (6, 1, "change", state::CHANGE, 0x303),
        (7, 1, "non-optimized", state::NON_OPTIMIZED, status::SUCCESS),
    ] {
        let resp = set_state(&socket, grpid, name);
        assert_eq!(resp["ok"], true, "{resp}");
        assert_eq!(
            log_state(&mut admin, &read, grpid),
            (chgcnt, Some(state)),
            "group {grpid} {name}"
        );
        // Namespace n is in group n.
        assert_eq!(
            io_statuses(&mut io, grpid),
            [code; 5],
            "group {grpid} {name}"
        );
    }
    assert_eq!(set_state(&socket, 9, "optimized")["ok"], true);
    assert_eq!(log_state(&mut admin, &read, 9), (8, Some(state::OPTIMIZED)));
    let _ = std::fs::remove_file(&socket);
}

/// The answer to an AER after a state change.
const ANA_NOTICE: u32 = 0x000C_0302;
/// Get Log Page, "Retain Asynchronous Event".
const RAE: u32 = 1 << 15;

/// Park an AER, change the state of group 1, and see the AER answered.
fn change_notifies(admin: &mut Client, socket: &std::path::Path, state: &str) {
    admin.post_aer(9);
    assert_eq!(set_state(socket, 1, state)["ok"], true);
    let cqe = admin.recv_response();
    assert_eq!((cqe.cid.get(), cqe.result.get()), (9, ANA_NOTICE));
}

/// Without a Set Features from the host. A second change gives no second
/// notice until the host has read the log without RAE.
#[test]
fn a_state_change_sends_one_notice_until_the_log_is_read() {
    let (mut admin, socket) = target();
    let read = ana_sqe(0, u32::try_from(HOST_BUF).unwrap());
    let mut retain = read;
    retain.cdw10.set(retain.cdw10.get() | RAE);

    change_notifies(&mut admin, &socket, "non-optimized");
    // The AER stays parked over what follows: it is the next one answered.
    admin.post_aer(10);
    set_state(&socket, 1, "inaccessible");
    assert_silent(&mut admin, "a host that has not read the log");
    let state = log_state(&mut admin, &retain, 1);
    assert_eq!(state, (2, Some(state::INACCESSIBLE)));
    set_state(&socket, 1, "change");
    assert_silent(&mut admin, "a host that read the log with RAE");
    assert_eq!(log_state(&mut admin, &read, 1), (3, Some(state::CHANGE)));
    assert_silent(&mut admin, "a host that has the last change");

    set_state(&socket, 1, "optimized");
    let cqe = admin.recv_response();
    assert_eq!((cqe.cid.get(), cqe.result.get()), (10, ANA_NOTICE));
    assert_eq!(log_state(&mut admin, &read, 1), (4, Some(state::OPTIMIZED)));
    let _ = std::fs::remove_file(&socket);
}

#[test]
fn a_host_that_cleared_the_aec_bit_gets_no_notice() {
    let (mut admin, socket) = target();
    let read = ana_sqe(0, u32::try_from(HOST_BUF).unwrap());
    let set_aec = |admin: &mut Client, aec| {
        let cqe = admin.set_features(feat::ASYNC_EVENT_CONFIG, aec, 4);
        assert_eq!(cqe.status.get() >> 1, status::SUCCESS);
    };
    // Namespace notices only.
    set_aec(&mut admin, 1 << 8);
    admin.post_aer(9);
    set_state(&socket, 1, "inaccessible");
    assert_silent(&mut admin, "a host with AEC bit 11 clear");
    assert_eq!(
        log_state(&mut admin, &read, 1),
        (1, Some(state::INACCESSIBLE))
    );
    // It was not masked meanwhile.
    set_aec(&mut admin, 1 << 11);
    set_state(&socket, 1, "optimized");
    assert_eq!(admin.recv_response().result.get(), ANA_NOTICE);
    let _ = std::fs::remove_file(&socket);
}

/// A notice that waits for an AER outlasts a log read and a cleared AEC bit,
/// as in nvmet, and no second one is queued beside it.
#[test]
fn a_queued_notice_stays_the_only_one() {
    let (mut admin, socket) = target();
    let read = ana_sqe(0, u32::try_from(HOST_BUF).unwrap());
    for (chgcnt, name, state) in [
        (1, "inaccessible", state::INACCESSIBLE),
        (2, "optimized", state::OPTIMIZED),
    ] {
        assert_eq!(set_state(&socket, 1, name)["ok"], true);
        assert_eq!(log_state(&mut admin, &read, 1), (chgcnt, Some(state)));
    }
    admin.set_features(feat::ASYNC_EVENT_CONFIG, 0, 4);
    admin.post_aer(9);
    assert_eq!(admin.recv_response().result.get(), ANA_NOTICE);
    admin.post_aer(10);
    assert_silent(&mut admin, "a host that got the notice");
    let _ = std::fs::remove_file(&socket);
}

/// The state is one of the port: the controllers of all its subsystems are
/// told, but not a discovery controller. A change before the AER is posted
/// is told too.
#[test]
fn every_nvm_controller_of_the_port_is_notified() {
    const NQN_B: &str = "nqn.2026-06.io.iotgt:ana-b";
    for nqn in [NQN_B, iotgt_nvme::fabrics::DISCOVERY_NQN] {
        let (mut admin, mut other, socket) = start(|config| {
            let mut second = config.proto.subsystems[0].clone();
            second.nqn = NQN_B.into();
            config.proto.subsystems.push(second);
        });
        other.connect_nqn(nqn, 0, 32, 0xFFFF, 1);
        other.enable_controller(2);
        change_notifies(&mut admin, &socket, "inaccessible");
        other.post_aer(9);
        if nqn == NQN_B {
            assert_eq!(other.recv_response().result.get(), ANA_NOTICE);
        } else {
            assert_silent(&mut other, "discovery controller");
        }
        let _ = std::fs::remove_file(&socket);
    }
}
