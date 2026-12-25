//! ANA (Asymmetric Namespace Access) wire format: the log page (LID 0Ch)
//! and the values of its Identify Controller fields, as kernel nvmet has
//! them unless noted.

use zerocopy::little_endian::{U16, U32, U64};
use zerocopy::{Immutable, IntoBytes, KnownLayout};

/// Highest ANA group id, and the number of groups (`anagrpmax`,
/// `nanagrpid`). nvmet has 128; with 32, the log of 1024 namespaces that
/// Linux asks for in one command fits in [`crate::ADMIN_DATA_MAX`].
pub const MAX_GROUPS: u32 = 32;

/// ANACAP: all five states can be reported (bits 4:0).
pub const ANACAP: u8 = 0x1F;

/// ANATT: the longest time a group stays in [`state::CHANGE`], in seconds.
pub const ANATT: u8 = 10;

/// "Return Groups Only", in CDW10 of Get Log Page: descriptors without
/// their NSIDs.
pub const LSP_RGO: u32 = 1 << 8;

/// ANA states, as the log carries them.
#[allow(missing_docs)]
pub mod state {
    pub const OPTIMIZED: u8 = 0x1;
    pub const NON_OPTIMIZED: u8 = 0x2;
    pub const INACCESSIBLE: u8 = 0x3;
    pub const PERSISTENT_LOSS: u8 = 0x4;
    pub const CHANGE: u8 = 0xF;
}

/// The names of the states in nvmet's configfs and in an nvmetcli file.
const STATE_NAMES: [(&str, u8); 5] = [
    ("optimized", state::OPTIMIZED),
    ("non-optimized", state::NON_OPTIMIZED),
    ("inaccessible", state::INACCESSIBLE),
    ("persistent-loss", state::PERSISTENT_LOSS),
    ("change", state::CHANGE),
];

/// The name of a [`state`].
pub fn state_name(state: u8) -> Option<&'static str> {
    let (name, _) = STATE_NAMES.iter().find(|(_, s)| *s == state)?;
    Some(name)
}

/// The [`state`] with this name.
pub fn state_from_name(name: &str) -> Option<u8> {
    let (_, state) = STATE_NAMES.iter().find(|(n, _)| *n == name)?;
    Some(*state)
}

/// Refuse a group id that no group may have.
pub fn check_grpid(grpid: u32) -> Result<(), String> {
    match grpid {
        0 => Err("ANA group 0 is reserved".into()),
        1..=MAX_GROUPS => Ok(()),
        _ => Err(format!(
            "ANA group {grpid} is above the limit of {MAX_GROUPS}"
        )),
    }
}

/// The [`state`] of each group on a port, indexed by group id; 0 if the
/// port does not list the group. Entry 0 is unused.
pub type PortStates = [u8; MAX_GROUPS as usize + 1];

/// The states of a port that lists no group: nvmet makes group 1 with
/// every port.
pub const DEFAULT_STATES: PortStates = {
    let mut states = [0; MAX_GROUPS as usize + 1];
    states[1] = state::OPTIMIZED;
    states
};

#[derive(IntoBytes, KnownLayout, Immutable)]
#[repr(C)]
struct LogHeader {
    chgcnt: U64,
    ngrps: U16,
    rsvd10: [u8; 6],
}

/// Followed by `nnsids` NSIDs of 4 bytes each.
#[derive(IntoBytes, KnownLayout, Immutable)]
#[repr(C)]
struct GroupDesc {
    grpid: U32,
    nnsids: U32,
    chgcnt: U64,
    state: u8,
    rsvd17: [u8; 15],
}

const _: () = {
    assert!(size_of::<LogHeader>() == 16);
    assert!(size_of::<GroupDesc>() == 32);
};

/// One ANA group of the log.
pub struct Group<'a> {
    /// Group id, 1 to [`MAX_GROUPS`].
    pub grpid: u32,
    /// One of [`state`].
    pub state: u8,
    /// The group's namespaces, ascending.
    pub nsids: &'a [u32],
}

/// Bytes of the log of `groups`; `rgo` as in [`write_log`].
pub fn log_len(groups: &[Group<'_>], rgo: bool) -> usize {
    let nsids: usize = groups.iter().map(|g| g.nsids.len()).sum();
    size_of::<LogHeader>()
        + groups.len() * size_of::<GroupDesc>()
        + if rgo { 0 } else { nsids * size_of::<U32>() }
}

/// Write the log of `groups`, which are in ascending order of their ids, to
/// `out`, which is [`log_len`] bytes long. `rgo` leaves the NSIDs out
/// ([`LSP_RGO`]). Every descriptor carries the change count of the header,
/// as in nvmet.
pub fn write_log(out: &mut [u8], chgcnt: u64, groups: &[Group<'_>], rgo: bool) {
    let mut rest = out;
    let mut put = |bytes: &[u8]| {
        rest.split_off_mut(..bytes.len())
            .expect("out is log_len bytes")
            .copy_from_slice(bytes);
    };
    put(LogHeader {
        chgcnt: chgcnt.into(),
        ngrps: u16::try_from(groups.len())
            .expect("at most MAX_GROUPS")
            .into(),
        rsvd10: [0; 6],
    }
    .as_bytes());
    for group in groups {
        let nsids = if rgo { &[] } else { group.nsids };
        put(GroupDesc {
            grpid: group.grpid.into(),
            nnsids: u32::try_from(nsids.len()).expect("NSIDs are u32").into(),
            chgcnt: chgcnt.into(),
            state: group.state,
            rsvd17: [0; 15],
        }
        .as_bytes());
        for &nsid in nsids {
            put(&nsid.to_le_bytes());
        }
    }
}
