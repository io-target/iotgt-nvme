//! ANA (Asymmetric Namespace Access): the log page builder against the
//! Linux host's parser and against logs captured from kernel nvmet.

use iotgt_nvme::ana::{self, Group, state};
use iotgt_nvme::subsystem::MAX_NSID;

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
    const STATES: [u8; 5] = [
        state::OPTIMIZED,
        state::NON_OPTIMIZED,
        state::INACCESSIBLE,
        state::PERSISTENT_LOSS,
        state::CHANGE,
    ];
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
