//! DH-HMAC-CHAP in-band authentication messages (NVMe base specification
//! §8.3, NVMe-oF): the wire constants and `repr(C)` zerocopy layouts of
//! the AUTH_SEND / AUTH_RECEIVE payloads. Sans-IO: parsing and building only;
//! the variable-length tails (hash values, DH values) follow their headers
//! and are sliced by the caller after checking the lengths.

use zerocopy::little_endian::{U16, U32};
use zerocopy::{FromBytes, Immutable, IntoBytes, KnownLayout};

/// Security protocol (SECP) of the NVMe in-band authentication commands.
pub const SECP: u8 = 0xE9;
/// Security protocol specific (SPSP0 and SPSP1) of those commands.
pub const SPSP: u8 = 0x01;
/// The only authentication protocol identifier, DH-HMAC-CHAP.
pub const AUTHID_DHCHAP: u8 = 1;
/// The most hash or DH group identifiers a Negotiate descriptor carries.
pub const MAX_IDS: usize = 30;
/// The null DH group identifier.
pub const DHGROUP_NULL: u8 = 0;
/// The ffdhe2048 DH group identifier (RFC 7919).
pub const DHGROUP_FFDHE2048: u8 = 1;
/// The ffdhe3072 DH group identifier (RFC 7919).
pub const DHGROUP_FFDHE3072: u8 = 2;
/// The ffdhe4096 DH group identifier (RFC 7919).
pub const DHGROUP_FFDHE4096: u8 = 3;
/// The ffdhe6144 DH group identifier (RFC 7919).
pub const DHGROUP_FFDHE6144: u8 = 4;
/// The ffdhe8192 DH group identifier (RFC 7919).
pub const DHGROUP_FFDHE8192: u8 = 5;
/// `rescode` of a Failure message: authentication failed.
pub const RESCODE_FAILED: u8 = 1;

/// Message types (`auth_type`).
pub mod auth_type {
    /// Messages common to all protocols (Negotiate, Failure).
    pub const COMMON: u8 = 0;
    /// DH-HMAC-CHAP messages.
    pub const DHCHAP: u8 = 1;
}

/// Message identifiers (`auth_id`).
pub mod auth_id {
    /// AUTH_Negotiate (common).
    pub const NEGOTIATE: u8 = 0x00;
    /// DH-HMAC-CHAP_Challenge.
    pub const CHALLENGE: u8 = 0x01;
    /// DH-HMAC-CHAP_Reply.
    pub const REPLY: u8 = 0x02;
    /// DH-HMAC-CHAP_Success1.
    pub const SUCCESS1: u8 = 0x03;
    /// DH-HMAC-CHAP_Success2.
    pub const SUCCESS2: u8 = 0x04;
    /// AUTH_Failure2 (sent by the host).
    pub const FAILURE2: u8 = 0xF0;
    /// AUTH_Failure1 (sent by the controller).
    pub const FAILURE1: u8 = 0xF1;
}

/// Failure reason codes (`rescode_exp`).
pub mod reason {
    /// Authentication failed.
    pub const FAILED: u8 = 1;
    /// Authentication is not usable.
    pub const NOT_USABLE: u8 = 2;
    /// Channel concatenation mismatch.
    pub const CONCAT_MISMATCH: u8 = 3;
    /// No usable hash function.
    pub const HASH_UNUSABLE: u8 = 4;
    /// No usable DH group.
    pub const DHGROUP_UNUSABLE: u8 = 5;
    /// The payload is malformed.
    pub const INCORRECT_PAYLOAD: u8 = 6;
    /// The message is not expected now.
    pub const INCORRECT_MESSAGE: u8 = 7;
}

/// Secure channel concatenation values of AUTH_Negotiate (`sc_c`).
pub mod sc_c {
    /// No secure channel concatenation.
    pub const NOSC: u8 = 0;
    /// Secure channel concatenation with a TLS PSK the host has yet to
    /// get: the exchange generates one.
    pub const NEWTLSPSK: u8 = 2;
    /// The host holds a generated TLS PSK and asks for a new one.
    pub const REPLACETLSPSK: u8 = 3;
}

/// The first six bytes shared by every message.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Clone, Copy, Debug)]
#[repr(C)]
pub struct MsgPrefix {
    /// [`auth_type`].
    pub auth_type: u8,
    /// [`auth_id`].
    pub auth_id: u8,
    /// Reserved.
    pub rsvd: [u8; 2],
    /// Transaction identifier.
    pub t_id: U16,
}

/// A protocol descriptor of a Negotiate message.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Clone, Copy, Debug)]
#[repr(C)]
pub struct ProtocolDescriptor {
    /// Authentication protocol id ([`AUTHID_DHCHAP`]).
    pub authid: u8,
    /// Reserved.
    pub rsvd: u8,
    /// Number of hash ids in `idlist`.
    pub halen: u8,
    /// Number of DH group ids in `idlist`.
    pub dhlen: u8,
    /// Hash ids, then (from byte 30) DH group ids.
    pub idlist: [u8; 60],
}

impl ProtocolDescriptor {
    /// The offered hash ids; a hostile `halen` is clamped to [`MAX_IDS`].
    pub fn hash_ids(&self) -> &[u8] {
        &self.idlist[..usize::from(self.halen).min(MAX_IDS)]
    }

    /// The offered DH group ids; a hostile `dhlen` is clamped to [`MAX_IDS`].
    pub fn dh_ids(&self) -> &[u8] {
        &self.idlist[MAX_IDS..MAX_IDS + usize::from(self.dhlen).min(MAX_IDS)]
    }
}

/// AUTH_Negotiate, with its single protocol descriptor.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Clone, Copy, Debug)]
#[repr(C)]
pub struct Negotiate {
    /// [`auth_type::COMMON`].
    pub auth_type: u8,
    /// [`auth_id::NEGOTIATE`].
    pub auth_id: u8,
    /// Reserved.
    pub rsvd: [u8; 2],
    /// Transaction identifier.
    pub t_id: U16,
    /// Secure channel concatenation.
    pub sc_c: u8,
    /// Number of protocol descriptors.
    pub napd: u8,
    /// The descriptor.
    pub desc: ProtocolDescriptor,
}

/// The fixed part of DH-HMAC-CHAP_Challenge; `hl` bytes of challenge value
/// and `dhvlen` bytes of DH value follow.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Clone, Copy, Debug)]
#[repr(C)]
pub struct ChallengeHeader {
    /// [`auth_type::DHCHAP`].
    pub auth_type: u8,
    /// [`auth_id::CHALLENGE`].
    pub auth_id: u8,
    /// Reserved.
    pub rsvd: [u8; 2],
    /// Transaction identifier.
    pub t_id: U16,
    /// Hash value length.
    pub hl: u8,
    /// Reserved.
    pub rsvd2: u8,
    /// Selected hash id.
    pub hashid: u8,
    /// Selected DH group id.
    pub dhgid: u8,
    /// DH value length.
    pub dhvlen: U16,
    /// Sequence number.
    pub seqnum: U32,
}

/// The fixed part of DH-HMAC-CHAP_Reply; `hl` bytes of response, `hl`
/// bytes of host challenge when `cvalid` is set, and `dhvlen` bytes of DH
/// value follow.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Clone, Copy, Debug)]
#[repr(C)]
pub struct ReplyHeader {
    /// [`auth_type::DHCHAP`].
    pub auth_type: u8,
    /// [`auth_id::REPLY`].
    pub auth_id: u8,
    /// Reserved.
    pub rsvd: [u8; 2],
    /// Transaction identifier.
    pub t_id: U16,
    /// Hash value length.
    pub hl: u8,
    /// Reserved.
    pub rsvd2: u8,
    /// A host challenge C2 follows the response.
    pub cvalid: u8,
    /// Reserved.
    pub rsvd3: u8,
    /// DH value length.
    pub dhvlen: U16,
    /// Sequence number of the host challenge.
    pub seqnum: U32,
}

/// The fixed part of DH-HMAC-CHAP_Success1; `hl` bytes of controller
/// response follow when `rvalid` is set.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Clone, Copy, Debug)]
#[repr(C)]
pub struct Success1Header {
    /// [`auth_type::DHCHAP`].
    pub auth_type: u8,
    /// [`auth_id::SUCCESS1`].
    pub auth_id: u8,
    /// Reserved.
    pub rsvd: [u8; 2],
    /// Transaction identifier.
    pub t_id: U16,
    /// Hash value length.
    pub hl: u8,
    /// Reserved.
    pub rsvd2: u8,
    /// A controller response R2 follows.
    pub rvalid: u8,
    /// Reserved.
    pub rsvd3: [u8; 7],
}

/// DH-HMAC-CHAP_Success2.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Clone, Copy, Debug)]
#[repr(C)]
pub struct Success2 {
    /// [`auth_type::DHCHAP`].
    pub auth_type: u8,
    /// [`auth_id::SUCCESS2`].
    pub auth_id: u8,
    /// Reserved.
    pub rsvd: [u8; 2],
    /// Transaction identifier.
    pub t_id: U16,
    /// Reserved.
    pub rsvd2: [u8; 10],
}

/// AUTH_Failure1 and AUTH_Failure2.
#[derive(FromBytes, IntoBytes, KnownLayout, Immutable, Clone, Copy, Debug)]
#[repr(C)]
pub struct Failure {
    /// [`auth_type::COMMON`].
    pub auth_type: u8,
    /// [`auth_id::FAILURE1`] or [`auth_id::FAILURE2`].
    pub auth_id: u8,
    /// Reserved.
    pub rsvd: [u8; 2],
    /// Transaction identifier.
    pub t_id: U16,
    /// Result code ([`RESCODE_FAILED`]).
    pub rescode: u8,
    /// Reason ([`reason`]).
    pub rescode_exp: u8,
}

const _: () = {
    assert!(size_of::<MsgPrefix>() == 6);
    assert!(size_of::<ProtocolDescriptor>() == 64);
    assert!(size_of::<Negotiate>() == 72);
    assert!(size_of::<ChallengeHeader>() == 16);
    assert!(size_of::<ReplyHeader>() == 16);
    assert!(size_of::<Success1Header>() == 16);
    assert!(size_of::<Success2>() == 16);
    assert!(size_of::<Failure>() == 8);
};
