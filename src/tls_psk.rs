//! What an NVMe/TCP port that does TLS reads from a peer before any
//! key is involved: the first 8 bytes of a connection, which tell a
//! TLS ClientHello from an NVMe/TCP ICReq, and the TLS PSK identity a
//! host offers,
//! `NVMe<v><R|G><hh> <hostnqn> <subsysnqn>[ <digest>]`
//! (`nvme_tls_psk_identity` in the kernel's `drivers/nvme/common`).
//!
//! Pure parsing of bytes from an unauthenticated peer: no I/O, and no
//! TLS library. The socket code that uses it is `tcp::tls`.

use std::fmt;

/// Bytes of a connection looked at to tell what it starts with: the
/// NVMe/TCP common header.
pub const FIRST_BYTES: usize = 8;

/// HLEN and PLEN of an ICReq.
const ICREQ_LEN: u8 = 128;
/// TLS record content type: handshake.
const TLS_HANDSHAKE: u8 = 22;
/// TLS handshake message type: ClientHello.
const TLS_CLIENT_HELLO: u8 = 1;

/// What the first 8 bytes of a connection are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FirstBytes {
    /// An NVMe/TCP ICReq header: type 0, hlen 128, plen 128, the three
    /// fields nvmet's `nvmet_tcp_try_peek_pdu` checks.
    Icreq,
    /// A TLS handshake record that starts a ClientHello: content type
    /// 22, record version 3.x, handshake type 1.
    ClientHello,
    /// Neither.
    Other,
}

/// Classify the first 8 bytes of a connection.
pub fn classify(first: &[u8; FIRST_BYTES]) -> FirstBytes {
    let b = first;
    if b[0] == crate::pdu::pdu_type::ICREQ
        && b[2] == ICREQ_LEN
        && u32::from_le_bytes([b[4], b[5], b[6], b[7]]) == u32::from(ICREQ_LEN)
    {
        FirstBytes::Icreq
    } else if b[0] == TLS_HANDSHAKE && b[1] == 3 && b[5] == TLS_CLIENT_HELLO {
        FirstBytes::ClientHello
    } else {
        FirstBytes::Other
    }
}

/// Longest NQN the specification allows, in bytes.
pub const NQN_MAX: usize = 223;

/// Longest PSK digest of a version 1 identity: the base64 text of a
/// SHA-384 HMAC (48 bytes), which is 64 characters. A SHA-256 one has
/// 44.
pub const DIGEST_MAX: usize = 64;

/// Longest identity that is served: `NVMe` and the 4 characters after
/// it, two NQNs and a digest, each of the longest kind, after one
/// space each. 8 + 1 + 223 + 1 + 223 + 1 + 64 = 521 bytes.
pub const IDENTITY_MAX: usize = 8 + 3 + 2 * NQN_MAX + DIGEST_MAX;

/// Most characters of an identity that go into a log line or an error
/// text ([`logged`]).
pub const LOGGED_MAX: usize = 256;

/// An identity as text for a log line or an error: printable ASCII
/// (other bytes escaped), cut after [`LOGGED_MAX`] characters with a
/// note of the identity's length.
#[derive(Debug, Clone, Copy)]
pub struct Logged<'a>(&'a [u8]);

/// `identity`, which is the peer's bytes, as text for a log line or an
/// error.
pub fn logged(identity: &[u8]) -> Logged<'_> {
    Logged(identity)
}

impl fmt::Display for Logged<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mut shown = 0;
        for &byte in self.0 {
            let escaped = byte.escape_ascii();
            shown += escaped.len();
            if shown > LOGGED_MAX {
                return write!(f, "... ({} bytes)", self.0.len());
            }
            write!(f, "{escaped}")?;
        }
        Ok(())
    }
}

/// The hash a PSK belongs to: the `<hh>` of its identity. It fixes the
/// HMAC of the PSK binder, and with it the cipher suite.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PskHash {
    /// `01`: SHA-256, with TLS_AES_128_GCM_SHA256.
    Sha256,
    /// `02`: SHA-384, with TLS_AES_256_GCM_SHA384.
    Sha384,
}

/// A parsed PSK identity. The NQNs borrow from the offered bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PskIdentity<'a> {
    /// Identity version: 0 (no digest) or 1 (with the PSK digest).
    pub version: u8,
    /// `G`: a PSK that secure channel concatenation generated from a
    /// DH-HMAC-CHAP exchange. `R`, a retained PSK, otherwise: one that
    /// was configured.
    pub generated: bool,
    /// The hash the PSK was made for.
    pub hash: PskHash,
    /// The host NQN the PSK was made for.
    pub hostnqn: &'a str,
    /// The subsystem NQN the PSK was made for.
    pub subsysnqn: &'a str,
    /// The PSK digest, base64, of a version 1 identity.
    pub digest: Option<&'a str>,
}

/// Why an offered identity is not served.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IdentityError {
    /// Not `NVMe<v><R|G><hh> <hostnqn> <subsysnqn>[ <digest>]` in
    /// printable ASCII, or longer than [`IDENTITY_MAX`], or an NQN
    /// over [`NQN_MAX`] bytes, or a digest over [`DIGEST_MAX`].
    Malformed,
    /// A version other than 0 and 1.
    UnknownVersion,
    /// A hash id other than 01 and 02.
    UnknownHash,
}

impl fmt::Display for IdentityError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            IdentityError::Malformed => "not an NVMe PSK identity",
            IdentityError::UnknownVersion => "unknown identity version",
            IdentityError::UnknownHash => "unknown hash id",
        })
    }
}

impl fmt::Display for PskIdentity<'_> {
    /// The identity as it was offered.
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let hash = match self.hash {
            PskHash::Sha256 => "01",
            PskHash::Sha384 => "02",
        };
        let kind = if self.generated { 'G' } else { 'R' };
        write!(
            f,
            "NVMe{}{kind}{hash} {} {}",
            self.version, self.hostnqn, self.subsysnqn
        )?;
        match self.digest {
            Some(digest) => write!(f, " {digest}"),
            None => Ok(()),
        }
    }
}

impl<'a> PskIdentity<'a> {
    /// Parse the identity a host offered.
    pub fn parse(offered: &'a [u8]) -> Result<Self, IdentityError> {
        // First of all: a TLS identity can be 65535 bytes, and nothing
        // below should walk, or a caller log, that much of a peer's
        // text.
        if offered.len() > IDENTITY_MAX {
            return Err(IdentityError::Malformed);
        }
        // Printable ASCII only: the identity is a key description, a
        // C string, and it is logged.
        if !offered.iter().all(|b| (0x20..0x7f).contains(b)) {
            return Err(IdentityError::Malformed);
        }
        let text = std::str::from_utf8(offered).map_err(|_| IdentityError::Malformed)?;
        let rest = text.strip_prefix("NVMe").ok_or(IdentityError::Malformed)?;
        let (head, rest) = rest.split_at_checked(4).ok_or(IdentityError::Malformed)?;
        let rest = rest.strip_prefix(' ').ok_or(IdentityError::Malformed)?;
        let head = head.as_bytes();
        let version = match head[0] {
            b'0' => 0,
            b'1' => 1,
            b'2'..=b'9' => return Err(IdentityError::UnknownVersion),
            _ => return Err(IdentityError::Malformed),
        };
        let generated = match head[1] {
            b'R' => false,
            b'G' => true,
            _ => return Err(IdentityError::Malformed),
        };
        let hash = match &head[2..] {
            b"01" => PskHash::Sha256,
            b"02" => PskHash::Sha384,
            [a, b] if a.is_ascii_digit() && b.is_ascii_digit() => {
                return Err(IdentityError::UnknownHash);
            }
            _ => return Err(IdentityError::Malformed),
        };
        let mut fields = rest.split(' ');
        let mut nqn = || {
            fields
                .next()
                .filter(|f| !f.is_empty() && f.len() <= NQN_MAX)
                .ok_or(IdentityError::Malformed)
        };
        let (hostnqn, subsysnqn) = (nqn()?, nqn()?);
        let digest = fields.next();
        // Version 1 ends in the PSK digest; version 0 has none.
        let digest_ok = match (version, digest) {
            (0, None) => true,
            (1, Some(d)) => !d.is_empty() && d.len() <= DIGEST_MAX,
            _ => false,
        };
        if !digest_ok || fields.next().is_some() {
            return Err(IdentityError::Malformed);
        }
        Ok(PskIdentity {
            version,
            generated,
            hash,
            hostnqn,
            subsysnqn,
            digest,
        })
    }
}
