//! Finite-field Diffie-Hellman for DH-HMAC-CHAP: the RFC 7919 groups
//! DH-HMAC-CHAP uses, key pair generation, and the shared secret.
//!
//! Pure arithmetic, no I/O. The primes are those of RFC 7919, Appendix A,
//! and the generator is 2 for every group.

use std::fmt;

use crypto_bigint::{
    BoxedUint, Odd,
    modular::{BoxedMontyForm, BoxedMontyParams},
};
use zeroize::Zeroizing;

use crate::dhchap::fill_random;

/// A DH group of DH-HMAC-CHAP: the NULL group, or one of the five RFC 7919
/// FFDHE groups, numbered as on the wire (`DHgid`).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Default)]
pub enum DhGroup {
    /// No Diffie-Hellman; the challenge is used as is.
    #[default]
    Null,
    /// ffdhe2048, 256-byte prime.
    Ffdhe2048,
    /// ffdhe3072, 384-byte prime.
    Ffdhe3072,
    /// ffdhe4096, 512-byte prime.
    Ffdhe4096,
    /// ffdhe6144, 768-byte prime.
    Ffdhe6144,
    /// ffdhe8192, 1024-byte prime.
    Ffdhe8192,
}

/// Why a DH operation failed. No message carries input bytes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DhError {
    /// The NULL group has no DH value.
    NullGroup,
    /// A DH value of the wrong length for its group.
    Length,
    /// A DH value outside 1 < value < p - 1.
    Range,
    /// The system random source failed.
    Random,
}

impl fmt::Display for DhError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            DhError::NullGroup => "the NULL DH group has no DH value",
            DhError::Length => "DH value has the wrong length",
            DhError::Range => "DH value is out of range",
            DhError::Random => "random source failed",
        })
    }
}

impl std::error::Error for DhError {}

impl DhGroup {
    /// The group for a wire `DHgid`, or `None` for an id not defined.
    pub fn from_id(id: u8) -> Option<DhGroup> {
        Some(match id {
            0 => DhGroup::Null,
            1 => DhGroup::Ffdhe2048,
            2 => DhGroup::Ffdhe3072,
            3 => DhGroup::Ffdhe4096,
            4 => DhGroup::Ffdhe6144,
            5 => DhGroup::Ffdhe8192,
            _ => return None,
        })
    }

    /// The wire `DHgid`.
    pub fn id(self) -> u8 {
        match self {
            DhGroup::Null => 0,
            DhGroup::Ffdhe2048 => 1,
            DhGroup::Ffdhe3072 => 2,
            DhGroup::Ffdhe4096 => 3,
            DhGroup::Ffdhe6144 => 4,
            DhGroup::Ffdhe8192 => 5,
        }
    }

    /// The group for its configuration name (`null`, `ffdhe2048`, ...).
    pub fn from_name(name: &str) -> Option<DhGroup> {
        Some(match name {
            "null" => DhGroup::Null,
            "ffdhe2048" => DhGroup::Ffdhe2048,
            "ffdhe3072" => DhGroup::Ffdhe3072,
            "ffdhe4096" => DhGroup::Ffdhe4096,
            "ffdhe6144" => DhGroup::Ffdhe6144,
            "ffdhe8192" => DhGroup::Ffdhe8192,
            _ => return None,
        })
    }

    /// The configuration name.
    pub fn name(self) -> &'static str {
        match self {
            DhGroup::Null => "null",
            DhGroup::Ffdhe2048 => "ffdhe2048",
            DhGroup::Ffdhe3072 => "ffdhe3072",
            DhGroup::Ffdhe4096 => "ffdhe4096",
            DhGroup::Ffdhe6144 => "ffdhe6144",
            DhGroup::Ffdhe8192 => "ffdhe8192",
        }
    }

    /// The prime's length in bytes, which is the length of every DH value
    /// of the group; 0 for `Null`.
    pub fn prime_len(self) -> usize {
        self.prime().len()
    }

    /// Bits of the private exponent: at least twice the group's security
    /// strength (NIST SP 800-56A Rev. 3, 5.6.1.1.1), rounded up to a power
    /// of two; 0 for `Null`.
    pub fn exponent_bits(self) -> u32 {
        match self {
            DhGroup::Null => 0,
            DhGroup::Ffdhe2048 | DhGroup::Ffdhe3072 => 256,
            DhGroup::Ffdhe4096 | DhGroup::Ffdhe6144 | DhGroup::Ffdhe8192 => 512,
        }
    }

    /// The prime, big-endian; empty for `Null`.
    pub(crate) fn prime(self) -> &'static [u8] {
        match self {
            DhGroup::Null => &[],
            DhGroup::Ffdhe2048 => FFDHE2048_PRIME,
            DhGroup::Ffdhe3072 => FFDHE3072_PRIME,
            DhGroup::Ffdhe4096 => FFDHE4096_PRIME,
            DhGroup::Ffdhe6144 => FFDHE6144_PRIME,
            DhGroup::Ffdhe8192 => FFDHE8192_PRIME,
        }
    }

    /// Checks a peer's DH value for length and range (`1 < value < p - 1`)
    /// alone: cheap, and run before any exponentiation. `Null` has no DH
    /// value, so it always fails with [`DhError::NullGroup`].
    pub fn check_peer(self, value: &[u8]) -> Result<(), DhError> {
        let p = self.prime();
        let (Some((&p_last, p_head)), Some((&v_last, v_head))) =
            (p.split_last(), value.split_last())
        else {
            return Err(if p.is_empty() {
                DhError::NullGroup
            } else {
                DhError::Length
            });
        };
        if value.len() != p.len() {
            return Err(DhError::Length);
        }
        // value <= 1: every byte but the last is zero and the last is 0 or 1.
        if v_head.iter().all(|&b| b == 0) && v_last <= 1 {
            return Err(DhError::Range);
        }
        // value >= p - 1. The prime ends in 0xff, so p - 1 differs from it
        // only in the last byte, which is 0xfe.
        debug_assert_eq!(p_last, 0xff);
        let ge = match v_head.cmp(p_head) {
            std::cmp::Ordering::Less => false,
            std::cmp::Ordering::Greater => true,
            std::cmp::Ordering::Equal => v_last >= p_last.wrapping_sub(1),
        };
        if ge { Err(DhError::Range) } else { Ok(()) }
    }
}

/// A key pair in one FFDHE group: a private exponent k and the public
/// value `2^k mod p`. `Send`, so the exponentiation can run on a helper
/// thread.
pub struct DhKeyPair {
    group: DhGroup,
    private: Zeroizing<BoxedUint>,
    public: Vec<u8>,
}

impl fmt::Debug for DhKeyPair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DhKeyPair")
            .field("group", &self.group)
            .finish_non_exhaustive()
    }
}

/// Montgomery parameters for the group's prime (public, so variable time).
fn params(group: DhGroup) -> Result<(BoxedMontyParams, u32), DhError> {
    let bits = u32::try_from(group.prime_len() * 8).map_err(|_| DhError::Length)?;
    let p = BoxedUint::from_be_slice(group.prime(), bits).map_err(|_| DhError::Length)?;
    let p = Option::from(Odd::new(p)).ok_or(DhError::Length)?;
    Ok((BoxedMontyParams::new_vartime(p), bits))
}

/// `base^exp mod p` as exactly `prime_len` big-endian bytes.
fn pow_padded(
    params: &BoxedMontyParams,
    base: BoxedUint,
    exp: &BoxedUint,
    exp_bits: u32,
    p_size: usize,
) -> Zeroizing<Vec<u8>> {
    // Both the Montgomery form and its retrieved value are the shared secret
    // (or the public value) in a form anyone with the public prime can undo;
    // neither wipes itself on drop.
    let mf = Zeroizing::new(BoxedMontyForm::new(base, params).pow_bounded_exp(exp, exp_bits));
    let out = Zeroizing::new(mf.retrieve());
    let bytes = Zeroizing::new(out.to_be_bytes());
    // `to_be_bytes` is as wide as the prime already; pad regardless so the
    // contract (left-padded with zeros to p_size) never depends on it.
    let mut padded = Zeroizing::new(vec![0u8; p_size]);
    let n = bytes.len().min(p_size);
    padded[p_size - n..].copy_from_slice(&bytes[bytes.len() - n..]);
    padded
}

impl DhKeyPair {
    /// Draws a private exponent and computes the public value. `Null` has
    /// no key pair ([`DhError::NullGroup`]).
    pub fn generate(group: DhGroup) -> Result<DhKeyPair, DhError> {
        if group == DhGroup::Null {
            return Err(DhError::NullGroup);
        }
        let (params, bits) = params(group)?;
        let exp_bits = group.exponent_bits();
        let mut raw = Zeroizing::new(vec![
            0u8;
            usize::try_from(exp_bits / 8)
                .map_err(|_| DhError::Length)?
        ]);
        // Drawn again while below 2 (a 2^-(exp_bits-1) event).
        let private = loop {
            fill_random(&mut raw).map_err(|_| DhError::Random)?;
            let k =
                Zeroizing::new(BoxedUint::from_be_slice(&raw, bits).map_err(|_| DhError::Length)?);
            if raw[..raw.len() - 1].iter().any(|&b| b != 0) || raw[raw.len() - 1] >= 2 {
                break k;
            }
        };
        let two = BoxedUint::from_be_slice(&[2], bits).map_err(|_| DhError::Length)?;
        let public = pow_padded(&params, two, &private, exp_bits, group.prime_len());
        Ok(DhKeyPair {
            group,
            private,
            public: public.to_vec(),
        })
    }

    /// The group of this pair.
    pub fn group(&self) -> DhGroup {
        self.group
    }

    /// The public value, `prime_len` bytes, big-endian.
    pub fn public_value(&self) -> &[u8] {
        &self.public
    }

    /// `peer^k mod p`, with k this pair's private exponent: `prime_len`
    /// bytes big-endian and zero-padded on the left, after
    /// [`DhGroup::check_peer`].
    pub fn shared_secret(&self, peer: &[u8]) -> Result<Zeroizing<Vec<u8>>, DhError> {
        self.group.check_peer(peer)?;
        let (params, bits) = params(self.group)?;
        let peer = BoxedUint::from_be_slice(peer, bits).map_err(|_| DhError::Length)?;
        Ok(pow_padded(
            &params,
            peer,
            &self.private,
            self.group.exponent_bits(),
            self.group.prime_len(),
        ))
    }
}

/// The ffdhe2048 prime of RFC 7919, Appendix A.1, big-endian.
static FFDHE2048_PRIME: &[u8; 256] = b"\
    \xff\xff\xff\xff\xff\xff\xff\xff\xad\xf8\x54\x58\xa2\xbb\x4a\x9a\
    \xaf\xdc\x56\x20\x27\x3d\x3c\xf1\xd8\xb9\xc5\x83\xce\x2d\x36\x95\
    \xa9\xe1\x36\x41\x14\x64\x33\xfb\xcc\x93\x9d\xce\x24\x9b\x3e\xf9\
    \x7d\x2f\xe3\x63\x63\x0c\x75\xd8\xf6\x81\xb2\x02\xae\xc4\x61\x7a\
    \xd3\xdf\x1e\xd5\xd5\xfd\x65\x61\x24\x33\xf5\x1f\x5f\x06\x6e\xd0\
    \x85\x63\x65\x55\x3d\xed\x1a\xf3\xb5\x57\x13\x5e\x7f\x57\xc9\x35\
    \x98\x4f\x0c\x70\xe0\xe6\x8b\x77\xe2\xa6\x89\xda\xf3\xef\xe8\x72\
    \x1d\xf1\x58\xa1\x36\xad\xe7\x35\x30\xac\xca\x4f\x48\x3a\x79\x7a\
    \xbc\x0a\xb1\x82\xb3\x24\xfb\x61\xd1\x08\xa9\x4b\xb2\xc8\xe3\xfb\
    \xb9\x6a\xda\xb7\x60\xd7\xf4\x68\x1d\x4f\x42\xa3\xde\x39\x4d\xf4\
    \xae\x56\xed\xe7\x63\x72\xbb\x19\x0b\x07\xa7\xc8\xee\x0a\x6d\x70\
    \x9e\x02\xfc\xe1\xcd\xf7\xe2\xec\xc0\x34\x04\xcd\x28\x34\x2f\x61\
    \x91\x72\xfe\x9c\xe9\x85\x83\xff\x8e\x4f\x12\x32\xee\xf2\x81\x83\
    \xc3\xfe\x3b\x1b\x4c\x6f\xad\x73\x3b\xb5\xfc\xbc\x2e\xc2\x20\x05\
    \xc5\x8e\xf1\x83\x7d\x16\x83\xb2\xc6\xf3\x4a\x26\xc1\xb2\xef\xfa\
    \x88\x6b\x42\x38\x61\x28\x5c\x97\xff\xff\xff\xff\xff\xff\xff\xff";

/// The ffdhe3072 prime of RFC 7919, Appendix A.2, big-endian.
static FFDHE3072_PRIME: &[u8; 384] = b"\
    \xff\xff\xff\xff\xff\xff\xff\xff\xad\xf8\x54\x58\xa2\xbb\x4a\x9a\
    \xaf\xdc\x56\x20\x27\x3d\x3c\xf1\xd8\xb9\xc5\x83\xce\x2d\x36\x95\
    \xa9\xe1\x36\x41\x14\x64\x33\xfb\xcc\x93\x9d\xce\x24\x9b\x3e\xf9\
    \x7d\x2f\xe3\x63\x63\x0c\x75\xd8\xf6\x81\xb2\x02\xae\xc4\x61\x7a\
    \xd3\xdf\x1e\xd5\xd5\xfd\x65\x61\x24\x33\xf5\x1f\x5f\x06\x6e\xd0\
    \x85\x63\x65\x55\x3d\xed\x1a\xf3\xb5\x57\x13\x5e\x7f\x57\xc9\x35\
    \x98\x4f\x0c\x70\xe0\xe6\x8b\x77\xe2\xa6\x89\xda\xf3\xef\xe8\x72\
    \x1d\xf1\x58\xa1\x36\xad\xe7\x35\x30\xac\xca\x4f\x48\x3a\x79\x7a\
    \xbc\x0a\xb1\x82\xb3\x24\xfb\x61\xd1\x08\xa9\x4b\xb2\xc8\xe3\xfb\
    \xb9\x6a\xda\xb7\x60\xd7\xf4\x68\x1d\x4f\x42\xa3\xde\x39\x4d\xf4\
    \xae\x56\xed\xe7\x63\x72\xbb\x19\x0b\x07\xa7\xc8\xee\x0a\x6d\x70\
    \x9e\x02\xfc\xe1\xcd\xf7\xe2\xec\xc0\x34\x04\xcd\x28\x34\x2f\x61\
    \x91\x72\xfe\x9c\xe9\x85\x83\xff\x8e\x4f\x12\x32\xee\xf2\x81\x83\
    \xc3\xfe\x3b\x1b\x4c\x6f\xad\x73\x3b\xb5\xfc\xbc\x2e\xc2\x20\x05\
    \xc5\x8e\xf1\x83\x7d\x16\x83\xb2\xc6\xf3\x4a\x26\xc1\xb2\xef\xfa\
    \x88\x6b\x42\x38\x61\x1f\xcf\xdc\xde\x35\x5b\x3b\x65\x19\x03\x5b\
    \xbc\x34\xf4\xde\xf9\x9c\x02\x38\x61\xb4\x6f\xc9\xd6\xe6\xc9\x07\
    \x7a\xd9\x1d\x26\x91\xf7\xf7\xee\x59\x8c\xb0\xfa\xc1\x86\xd9\x1c\
    \xae\xfe\x13\x09\x85\x13\x92\x70\xb4\x13\x0c\x93\xbc\x43\x79\x44\
    \xf4\xfd\x44\x52\xe2\xd7\x4d\xd3\x64\xf2\xe2\x1e\x71\xf5\x4b\xff\
    \x5c\xae\x82\xab\x9c\x9d\xf6\x9e\xe8\x6d\x2b\xc5\x22\x36\x3a\x0d\
    \xab\xc5\x21\x97\x9b\x0d\xea\xda\x1d\xbf\x9a\x42\xd5\xc4\x48\x4e\
    \x0a\xbc\xd0\x6b\xfa\x53\xdd\xef\x3c\x1b\x20\xee\x3f\xd5\x9d\x7c\
    \x25\xe4\x1d\x2b\x66\xc6\x2e\x37\xff\xff\xff\xff\xff\xff\xff\xff";

/// The ffdhe4096 prime of RFC 7919, Appendix A.3, big-endian.
static FFDHE4096_PRIME: &[u8; 512] = b"\
    \xff\xff\xff\xff\xff\xff\xff\xff\xad\xf8\x54\x58\xa2\xbb\x4a\x9a\
    \xaf\xdc\x56\x20\x27\x3d\x3c\xf1\xd8\xb9\xc5\x83\xce\x2d\x36\x95\
    \xa9\xe1\x36\x41\x14\x64\x33\xfb\xcc\x93\x9d\xce\x24\x9b\x3e\xf9\
    \x7d\x2f\xe3\x63\x63\x0c\x75\xd8\xf6\x81\xb2\x02\xae\xc4\x61\x7a\
    \xd3\xdf\x1e\xd5\xd5\xfd\x65\x61\x24\x33\xf5\x1f\x5f\x06\x6e\xd0\
    \x85\x63\x65\x55\x3d\xed\x1a\xf3\xb5\x57\x13\x5e\x7f\x57\xc9\x35\
    \x98\x4f\x0c\x70\xe0\xe6\x8b\x77\xe2\xa6\x89\xda\xf3\xef\xe8\x72\
    \x1d\xf1\x58\xa1\x36\xad\xe7\x35\x30\xac\xca\x4f\x48\x3a\x79\x7a\
    \xbc\x0a\xb1\x82\xb3\x24\xfb\x61\xd1\x08\xa9\x4b\xb2\xc8\xe3\xfb\
    \xb9\x6a\xda\xb7\x60\xd7\xf4\x68\x1d\x4f\x42\xa3\xde\x39\x4d\xf4\
    \xae\x56\xed\xe7\x63\x72\xbb\x19\x0b\x07\xa7\xc8\xee\x0a\x6d\x70\
    \x9e\x02\xfc\xe1\xcd\xf7\xe2\xec\xc0\x34\x04\xcd\x28\x34\x2f\x61\
    \x91\x72\xfe\x9c\xe9\x85\x83\xff\x8e\x4f\x12\x32\xee\xf2\x81\x83\
    \xc3\xfe\x3b\x1b\x4c\x6f\xad\x73\x3b\xb5\xfc\xbc\x2e\xc2\x20\x05\
    \xc5\x8e\xf1\x83\x7d\x16\x83\xb2\xc6\xf3\x4a\x26\xc1\xb2\xef\xfa\
    \x88\x6b\x42\x38\x61\x1f\xcf\xdc\xde\x35\x5b\x3b\x65\x19\x03\x5b\
    \xbc\x34\xf4\xde\xf9\x9c\x02\x38\x61\xb4\x6f\xc9\xd6\xe6\xc9\x07\
    \x7a\xd9\x1d\x26\x91\xf7\xf7\xee\x59\x8c\xb0\xfa\xc1\x86\xd9\x1c\
    \xae\xfe\x13\x09\x85\x13\x92\x70\xb4\x13\x0c\x93\xbc\x43\x79\x44\
    \xf4\xfd\x44\x52\xe2\xd7\x4d\xd3\x64\xf2\xe2\x1e\x71\xf5\x4b\xff\
    \x5c\xae\x82\xab\x9c\x9d\xf6\x9e\xe8\x6d\x2b\xc5\x22\x36\x3a\x0d\
    \xab\xc5\x21\x97\x9b\x0d\xea\xda\x1d\xbf\x9a\x42\xd5\xc4\x48\x4e\
    \x0a\xbc\xd0\x6b\xfa\x53\xdd\xef\x3c\x1b\x20\xee\x3f\xd5\x9d\x7c\
    \x25\xe4\x1d\x2b\x66\x9e\x1e\xf1\x6e\x6f\x52\xc3\x16\x4d\xf4\xfb\
    \x79\x30\xe9\xe4\xe5\x88\x57\xb6\xac\x7d\x5f\x42\xd6\x9f\x6d\x18\
    \x77\x63\xcf\x1d\x55\x03\x40\x04\x87\xf5\x5b\xa5\x7e\x31\xcc\x7a\
    \x71\x35\xc8\x86\xef\xb4\x31\x8a\xed\x6a\x1e\x01\x2d\x9e\x68\x32\
    \xa9\x07\x60\x0a\x91\x81\x30\xc4\x6d\xc7\x78\xf9\x71\xad\x00\x38\
    \x09\x29\x99\xa3\x33\xcb\x8b\x7a\x1a\x1d\xb9\x3d\x71\x40\x00\x3c\
    \x2a\x4e\xce\xa9\xf9\x8d\x0a\xcc\x0a\x82\x91\xcd\xce\xc9\x7d\xcf\
    \x8e\xc9\xb5\x5a\x7f\x88\xa4\x6b\x4d\xb5\xa8\x51\xf4\x41\x82\xe1\
    \xc6\x8a\x00\x7e\x5e\x65\x5f\x6a\xff\xff\xff\xff\xff\xff\xff\xff";

/// The ffdhe6144 prime of RFC 7919, Appendix A.4, big-endian.
static FFDHE6144_PRIME: &[u8; 768] = b"\
    \xff\xff\xff\xff\xff\xff\xff\xff\xad\xf8\x54\x58\xa2\xbb\x4a\x9a\
    \xaf\xdc\x56\x20\x27\x3d\x3c\xf1\xd8\xb9\xc5\x83\xce\x2d\x36\x95\
    \xa9\xe1\x36\x41\x14\x64\x33\xfb\xcc\x93\x9d\xce\x24\x9b\x3e\xf9\
    \x7d\x2f\xe3\x63\x63\x0c\x75\xd8\xf6\x81\xb2\x02\xae\xc4\x61\x7a\
    \xd3\xdf\x1e\xd5\xd5\xfd\x65\x61\x24\x33\xf5\x1f\x5f\x06\x6e\xd0\
    \x85\x63\x65\x55\x3d\xed\x1a\xf3\xb5\x57\x13\x5e\x7f\x57\xc9\x35\
    \x98\x4f\x0c\x70\xe0\xe6\x8b\x77\xe2\xa6\x89\xda\xf3\xef\xe8\x72\
    \x1d\xf1\x58\xa1\x36\xad\xe7\x35\x30\xac\xca\x4f\x48\x3a\x79\x7a\
    \xbc\x0a\xb1\x82\xb3\x24\xfb\x61\xd1\x08\xa9\x4b\xb2\xc8\xe3\xfb\
    \xb9\x6a\xda\xb7\x60\xd7\xf4\x68\x1d\x4f\x42\xa3\xde\x39\x4d\xf4\
    \xae\x56\xed\xe7\x63\x72\xbb\x19\x0b\x07\xa7\xc8\xee\x0a\x6d\x70\
    \x9e\x02\xfc\xe1\xcd\xf7\xe2\xec\xc0\x34\x04\xcd\x28\x34\x2f\x61\
    \x91\x72\xfe\x9c\xe9\x85\x83\xff\x8e\x4f\x12\x32\xee\xf2\x81\x83\
    \xc3\xfe\x3b\x1b\x4c\x6f\xad\x73\x3b\xb5\xfc\xbc\x2e\xc2\x20\x05\
    \xc5\x8e\xf1\x83\x7d\x16\x83\xb2\xc6\xf3\x4a\x26\xc1\xb2\xef\xfa\
    \x88\x6b\x42\x38\x61\x1f\xcf\xdc\xde\x35\x5b\x3b\x65\x19\x03\x5b\
    \xbc\x34\xf4\xde\xf9\x9c\x02\x38\x61\xb4\x6f\xc9\xd6\xe6\xc9\x07\
    \x7a\xd9\x1d\x26\x91\xf7\xf7\xee\x59\x8c\xb0\xfa\xc1\x86\xd9\x1c\
    \xae\xfe\x13\x09\x85\x13\x92\x70\xb4\x13\x0c\x93\xbc\x43\x79\x44\
    \xf4\xfd\x44\x52\xe2\xd7\x4d\xd3\x64\xf2\xe2\x1e\x71\xf5\x4b\xff\
    \x5c\xae\x82\xab\x9c\x9d\xf6\x9e\xe8\x6d\x2b\xc5\x22\x36\x3a\x0d\
    \xab\xc5\x21\x97\x9b\x0d\xea\xda\x1d\xbf\x9a\x42\xd5\xc4\x48\x4e\
    \x0a\xbc\xd0\x6b\xfa\x53\xdd\xef\x3c\x1b\x20\xee\x3f\xd5\x9d\x7c\
    \x25\xe4\x1d\x2b\x66\x9e\x1e\xf1\x6e\x6f\x52\xc3\x16\x4d\xf4\xfb\
    \x79\x30\xe9\xe4\xe5\x88\x57\xb6\xac\x7d\x5f\x42\xd6\x9f\x6d\x18\
    \x77\x63\xcf\x1d\x55\x03\x40\x04\x87\xf5\x5b\xa5\x7e\x31\xcc\x7a\
    \x71\x35\xc8\x86\xef\xb4\x31\x8a\xed\x6a\x1e\x01\x2d\x9e\x68\x32\
    \xa9\x07\x60\x0a\x91\x81\x30\xc4\x6d\xc7\x78\xf9\x71\xad\x00\x38\
    \x09\x29\x99\xa3\x33\xcb\x8b\x7a\x1a\x1d\xb9\x3d\x71\x40\x00\x3c\
    \x2a\x4e\xce\xa9\xf9\x8d\x0a\xcc\x0a\x82\x91\xcd\xce\xc9\x7d\xcf\
    \x8e\xc9\xb5\x5a\x7f\x88\xa4\x6b\x4d\xb5\xa8\x51\xf4\x41\x82\xe1\
    \xc6\x8a\x00\x7e\x5e\x0d\xd9\x02\x0b\xfd\x64\xb6\x45\x03\x6c\x7a\
    \x4e\x67\x7d\x2c\x38\x53\x2a\x3a\x23\xba\x44\x42\xca\xf5\x3e\xa6\
    \x3b\xb4\x54\x32\x9b\x76\x24\xc8\x91\x7b\xdd\x64\xb1\xc0\xfd\x4c\
    \xb3\x8e\x8c\x33\x4c\x70\x1c\x3a\xcd\xad\x06\x57\xfc\xcf\xec\x71\
    \x9b\x1f\x5c\x3e\x4e\x46\x04\x1f\x38\x81\x47\xfb\x4c\xfd\xb4\x77\
    \xa5\x24\x71\xf7\xa9\xa9\x69\x10\xb8\x55\x32\x2e\xdb\x63\x40\xd8\
    \xa0\x0e\xf0\x92\x35\x05\x11\xe3\x0a\xbe\xc1\xff\xf9\xe3\xa2\x6e\
    \x7f\xb2\x9f\x8c\x18\x30\x23\xc3\x58\x7e\x38\xda\x00\x77\xd9\xb4\
    \x76\x3e\x4e\x4b\x94\xb2\xbb\xc1\x94\xc6\x65\x1e\x77\xca\xf9\x92\
    \xee\xaa\xc0\x23\x2a\x28\x1b\xf6\xb3\xa7\x39\xc1\x22\x61\x16\x82\
    \x0a\xe8\xdb\x58\x47\xa6\x7c\xbe\xf9\xc9\x09\x1b\x46\x2d\x53\x8c\
    \xd7\x2b\x03\x74\x6a\xe7\x7f\x5e\x62\x29\x2c\x31\x15\x62\xa8\x46\
    \x50\x5d\xc8\x2d\xb8\x54\x33\x8a\xe4\x9f\x52\x35\xc9\x5b\x91\x17\
    \x8c\xcf\x2d\xd5\xca\xce\xf4\x03\xec\x9d\x18\x10\xc6\x27\x2b\x04\
    \x5b\x3b\x71\xf9\xdc\x6b\x80\xd6\x3f\xdd\x4a\x8e\x9a\xdb\x1e\x69\
    \x62\xa6\x95\x26\xd4\x31\x61\xc1\xa4\x1d\x57\x0d\x79\x38\xda\xd4\
    \xa4\x0e\x32\x9c\xd0\xe4\x0e\x65\xff\xff\xff\xff\xff\xff\xff\xff";

/// The ffdhe8192 prime of RFC 7919, Appendix A.5, big-endian.
static FFDHE8192_PRIME: &[u8; 1024] = b"\
    \xff\xff\xff\xff\xff\xff\xff\xff\xad\xf8\x54\x58\xa2\xbb\x4a\x9a\
    \xaf\xdc\x56\x20\x27\x3d\x3c\xf1\xd8\xb9\xc5\x83\xce\x2d\x36\x95\
    \xa9\xe1\x36\x41\x14\x64\x33\xfb\xcc\x93\x9d\xce\x24\x9b\x3e\xf9\
    \x7d\x2f\xe3\x63\x63\x0c\x75\xd8\xf6\x81\xb2\x02\xae\xc4\x61\x7a\
    \xd3\xdf\x1e\xd5\xd5\xfd\x65\x61\x24\x33\xf5\x1f\x5f\x06\x6e\xd0\
    \x85\x63\x65\x55\x3d\xed\x1a\xf3\xb5\x57\x13\x5e\x7f\x57\xc9\x35\
    \x98\x4f\x0c\x70\xe0\xe6\x8b\x77\xe2\xa6\x89\xda\xf3\xef\xe8\x72\
    \x1d\xf1\x58\xa1\x36\xad\xe7\x35\x30\xac\xca\x4f\x48\x3a\x79\x7a\
    \xbc\x0a\xb1\x82\xb3\x24\xfb\x61\xd1\x08\xa9\x4b\xb2\xc8\xe3\xfb\
    \xb9\x6a\xda\xb7\x60\xd7\xf4\x68\x1d\x4f\x42\xa3\xde\x39\x4d\xf4\
    \xae\x56\xed\xe7\x63\x72\xbb\x19\x0b\x07\xa7\xc8\xee\x0a\x6d\x70\
    \x9e\x02\xfc\xe1\xcd\xf7\xe2\xec\xc0\x34\x04\xcd\x28\x34\x2f\x61\
    \x91\x72\xfe\x9c\xe9\x85\x83\xff\x8e\x4f\x12\x32\xee\xf2\x81\x83\
    \xc3\xfe\x3b\x1b\x4c\x6f\xad\x73\x3b\xb5\xfc\xbc\x2e\xc2\x20\x05\
    \xc5\x8e\xf1\x83\x7d\x16\x83\xb2\xc6\xf3\x4a\x26\xc1\xb2\xef\xfa\
    \x88\x6b\x42\x38\x61\x1f\xcf\xdc\xde\x35\x5b\x3b\x65\x19\x03\x5b\
    \xbc\x34\xf4\xde\xf9\x9c\x02\x38\x61\xb4\x6f\xc9\xd6\xe6\xc9\x07\
    \x7a\xd9\x1d\x26\x91\xf7\xf7\xee\x59\x8c\xb0\xfa\xc1\x86\xd9\x1c\
    \xae\xfe\x13\x09\x85\x13\x92\x70\xb4\x13\x0c\x93\xbc\x43\x79\x44\
    \xf4\xfd\x44\x52\xe2\xd7\x4d\xd3\x64\xf2\xe2\x1e\x71\xf5\x4b\xff\
    \x5c\xae\x82\xab\x9c\x9d\xf6\x9e\xe8\x6d\x2b\xc5\x22\x36\x3a\x0d\
    \xab\xc5\x21\x97\x9b\x0d\xea\xda\x1d\xbf\x9a\x42\xd5\xc4\x48\x4e\
    \x0a\xbc\xd0\x6b\xfa\x53\xdd\xef\x3c\x1b\x20\xee\x3f\xd5\x9d\x7c\
    \x25\xe4\x1d\x2b\x66\x9e\x1e\xf1\x6e\x6f\x52\xc3\x16\x4d\xf4\xfb\
    \x79\x30\xe9\xe4\xe5\x88\x57\xb6\xac\x7d\x5f\x42\xd6\x9f\x6d\x18\
    \x77\x63\xcf\x1d\x55\x03\x40\x04\x87\xf5\x5b\xa5\x7e\x31\xcc\x7a\
    \x71\x35\xc8\x86\xef\xb4\x31\x8a\xed\x6a\x1e\x01\x2d\x9e\x68\x32\
    \xa9\x07\x60\x0a\x91\x81\x30\xc4\x6d\xc7\x78\xf9\x71\xad\x00\x38\
    \x09\x29\x99\xa3\x33\xcb\x8b\x7a\x1a\x1d\xb9\x3d\x71\x40\x00\x3c\
    \x2a\x4e\xce\xa9\xf9\x8d\x0a\xcc\x0a\x82\x91\xcd\xce\xc9\x7d\xcf\
    \x8e\xc9\xb5\x5a\x7f\x88\xa4\x6b\x4d\xb5\xa8\x51\xf4\x41\x82\xe1\
    \xc6\x8a\x00\x7e\x5e\x0d\xd9\x02\x0b\xfd\x64\xb6\x45\x03\x6c\x7a\
    \x4e\x67\x7d\x2c\x38\x53\x2a\x3a\x23\xba\x44\x42\xca\xf5\x3e\xa6\
    \x3b\xb4\x54\x32\x9b\x76\x24\xc8\x91\x7b\xdd\x64\xb1\xc0\xfd\x4c\
    \xb3\x8e\x8c\x33\x4c\x70\x1c\x3a\xcd\xad\x06\x57\xfc\xcf\xec\x71\
    \x9b\x1f\x5c\x3e\x4e\x46\x04\x1f\x38\x81\x47\xfb\x4c\xfd\xb4\x77\
    \xa5\x24\x71\xf7\xa9\xa9\x69\x10\xb8\x55\x32\x2e\xdb\x63\x40\xd8\
    \xa0\x0e\xf0\x92\x35\x05\x11\xe3\x0a\xbe\xc1\xff\xf9\xe3\xa2\x6e\
    \x7f\xb2\x9f\x8c\x18\x30\x23\xc3\x58\x7e\x38\xda\x00\x77\xd9\xb4\
    \x76\x3e\x4e\x4b\x94\xb2\xbb\xc1\x94\xc6\x65\x1e\x77\xca\xf9\x92\
    \xee\xaa\xc0\x23\x2a\x28\x1b\xf6\xb3\xa7\x39\xc1\x22\x61\x16\x82\
    \x0a\xe8\xdb\x58\x47\xa6\x7c\xbe\xf9\xc9\x09\x1b\x46\x2d\x53\x8c\
    \xd7\x2b\x03\x74\x6a\xe7\x7f\x5e\x62\x29\x2c\x31\x15\x62\xa8\x46\
    \x50\x5d\xc8\x2d\xb8\x54\x33\x8a\xe4\x9f\x52\x35\xc9\x5b\x91\x17\
    \x8c\xcf\x2d\xd5\xca\xce\xf4\x03\xec\x9d\x18\x10\xc6\x27\x2b\x04\
    \x5b\x3b\x71\xf9\xdc\x6b\x80\xd6\x3f\xdd\x4a\x8e\x9a\xdb\x1e\x69\
    \x62\xa6\x95\x26\xd4\x31\x61\xc1\xa4\x1d\x57\x0d\x79\x38\xda\xd4\
    \xa4\x0e\x32\x9c\xcf\xf4\x6a\xaa\x36\xad\x00\x4c\xf6\x00\xc8\x38\
    \x1e\x42\x5a\x31\xd9\x51\xae\x64\xfd\xb2\x3f\xce\xc9\x50\x9d\x43\
    \x68\x7f\xeb\x69\xed\xd1\xcc\x5e\x0b\x8c\xc3\xbd\xf6\x4b\x10\xef\
    \x86\xb6\x31\x42\xa3\xab\x88\x29\x55\x5b\x2f\x74\x7c\x93\x26\x65\
    \xcb\x2c\x0f\x1c\xc0\x1b\xd7\x02\x29\x38\x88\x39\xd2\xaf\x05\xe4\
    \x54\x50\x4a\xc7\x8b\x75\x82\x82\x28\x46\xc0\xba\x35\xc3\x5f\x5c\
    \x59\x16\x0c\xc0\x46\xfd\x82\x51\x54\x1f\xc6\x8c\x9c\x86\xb0\x22\
    \xbb\x70\x99\x87\x6a\x46\x0e\x74\x51\xa8\xa9\x31\x09\x70\x3f\xee\
    \x1c\x21\x7e\x6c\x38\x26\xe5\x2c\x51\xaa\x69\x1e\x0e\x42\x3c\xfc\
    \x99\xe9\xe3\x16\x50\xc1\x21\x7b\x62\x48\x16\xcd\xad\x9a\x95\xf9\
    \xd5\xb8\x01\x94\x88\xd9\xc0\xa0\xa1\xfe\x30\x75\xa5\x77\xe2\x31\
    \x83\xf8\x1d\x4a\x3f\x2f\xa4\x57\x1e\xfc\x8c\xe0\xba\x8a\x4f\xe8\
    \xb6\x85\x5d\xfe\x72\xb0\xa6\x6e\xde\xd2\xfb\xab\xfb\xe5\x8a\x30\
    \xfa\xfa\xbe\x1c\x5d\x71\xa8\x7e\x2f\x74\x1e\xf8\xc1\xfe\x86\xfe\
    \xa6\xbb\xfd\xe5\x30\x67\x7f\x0d\x97\xd1\x1d\x49\xf7\xa8\x44\x3d\
    \x08\x22\xe5\x06\xa9\xf4\x61\x4e\x01\x1e\x2a\x94\x83\x8f\xf8\x8c\
    \xd6\x8c\x8b\xb7\xc5\xc6\x42\x4c\xff\xff\xff\xff\xff\xff\xff\xff";

#[cfg(test)]
mod tests {
    use num_bigint::BigUint;
    use sha2::{Digest, Sha256};

    use super::*;

    const FFDHE: [DhGroup; 5] = [
        DhGroup::Ffdhe2048,
        DhGroup::Ffdhe3072,
        DhGroup::Ffdhe4096,
        DhGroup::Ffdhe6144,
        DhGroup::Ffdhe8192,
    ];

    fn hex(b: &[u8]) -> String {
        b.iter().map(|x| format!("{x:02x}")).collect()
    }

    fn pad(v: &BigUint, len: usize) -> Vec<u8> {
        let b = v.to_bytes_be();
        assert!(b.len() <= len);
        let mut out = vec![0u8; len - b.len()];
        out.extend_from_slice(&b);
        out
    }

    /// The key pair's private exponent, read from its private field (no
    /// public API exposes it) and converted to a `BigUint`, so the tests
    /// can check the public value and shared secret with `num-bigint`.
    fn exponent(k: &DhKeyPair) -> BigUint {
        BigUint::from_bytes_be(&k.private.to_be_bytes())
    }

    #[test]
    fn primes_are_rfc_7919s() {
        for (group, len, sha256) in [
            (
                DhGroup::Ffdhe2048,
                256,
                "9cd3b7f336872f46c09428d1bbc19877a4d440512cda8d1c1cf0cd6e33698966",
            ),
            (
                DhGroup::Ffdhe3072,
                384,
                "0eaf67db3a839156d5013494a5318a772b5697d270d721f37f092efc69ea5a17",
            ),
            (
                DhGroup::Ffdhe4096,
                512,
                "4648414224ac881b3d0dc59b466f96d06a558278776807797ecf1f66ff397b3e",
            ),
            (
                DhGroup::Ffdhe6144,
                768,
                "227ac9066b3ddd9e193670cda2388fa884f65ba0cf98b742d1fe77a6687c79c7",
            ),
            (
                DhGroup::Ffdhe8192,
                1024,
                "770b14efaf6f049929c523113b3fa99a8d11dab1b18af3609590122075d19833",
            ),
        ] {
            let p = group.prime();
            assert_eq!((p.len(), group.prime_len()), (len, len));
            assert!(
                p[..8].iter().chain(&p[len - 8..]).all(|&b| b == 0xff),
                "RFC 7919 shape"
            );
            assert_eq!(hex(&Sha256::digest(p)), sha256);
        }
    }

    #[test]
    fn group_ids_names_and_sizes() {
        use DhGroup::*;
        for (g, id, name, len, bits) in [
            (Null, 0, "null", 0, 0),
            (Ffdhe2048, 1, "ffdhe2048", 256, 256),
            (Ffdhe3072, 2, "ffdhe3072", 384, 256),
            (Ffdhe4096, 3, "ffdhe4096", 512, 512),
            (Ffdhe6144, 4, "ffdhe6144", 768, 512),
            (Ffdhe8192, 5, "ffdhe8192", 1024, 512),
        ] {
            assert_eq!(
                (g.id(), g.name(), g.prime_len(), g.exponent_bits()),
                (id, name, len, bits)
            );
            assert_eq!(
                (DhGroup::from_id(id), DhGroup::from_name(name)),
                (Some(g), Some(g))
            );
        }
        assert_eq!(
            (DhGroup::from_id(6), DhGroup::from_name("ffdhe1024")),
            (None, None)
        );
        assert_eq!(DhGroup::default(), Null);
        assert!(DhGroup::Null.prime().is_empty());
    }

    #[test]
    fn key_pair_and_shared_secret_match_num_bigint() {
        for group in FFDHE {
            let p = BigUint::from_bytes_be(group.prime());
            let len = group.prime_len();
            let (a, b) = (
                DhKeyPair::generate(group).unwrap(),
                DhKeyPair::generate(group).unwrap(),
            );
            assert_eq!((a.group(), a.public_value().len()), (group, len));
            for k in [&a, &b] {
                let want = BigUint::from(2u8).modpow(&exponent(k), &p);
                assert_eq!(k.public_value(), pad(&want, len), "{}", group.name());
            }
            let yb = BigUint::from_bytes_be(b.public_value());
            let want = pad(&yb.modpow(&exponent(&a), &p), len);
            let s_ab = a.shared_secret(b.public_value()).unwrap();
            let s_ba = b.shared_secret(a.public_value()).unwrap();
            assert_eq!(
                (&s_ab[..], &s_ba[..]),
                (&want[..], &want[..]),
                "{}",
                group.name()
            );
        }
    }

    #[test]
    fn shared_secret_keeps_leading_zeros() {
        let group = DhGroup::Ffdhe2048;
        let p = BigUint::from_bytes_be(group.prime());
        let b = DhKeyPair::generate(group).unwrap();
        for _ in 0..4096 {
            let a = DhKeyPair::generate(group).unwrap();
            let v = BigUint::from_bytes_be(b.public_value()).modpow(&exponent(&a), &p);
            if v.to_bytes_be().len() < 256 {
                let out = a.shared_secret(b.public_value()).unwrap();
                assert_eq!(out.len(), 256);
                assert_eq!(out[0], 0);
                assert_eq!(&out[..], &pad(&v, 256)[..]);
                return;
            }
        }
        panic!("no short shared secret in 4096 draws");
    }

    #[test]
    fn bad_peer_values_are_refused() {
        let group = DhGroup::Ffdhe2048;
        let p = BigUint::from_bytes_be(group.prime());
        let key = DhKeyPair::generate(group).unwrap();
        let be = |v: BigUint| pad(&v, 256);
        assert_eq!(group.check_peer(&[2u8; 255]), Err(DhError::Length));
        assert_eq!(group.check_peer(&[2u8; 257]), Err(DhError::Length));
        assert_eq!(group.check_peer(&[]), Err(DhError::Length));
        let all_ones = (BigUint::from(1u8) << 2048usize) - 1u8;
        for bad in [
            BigUint::from(0u8),
            BigUint::from(1u8),
            &p - 1u8,
            p.clone(),
            all_ones,
        ] {
            let v = be(bad);
            assert_eq!(group.check_peer(&v), Err(DhError::Range));
            assert_eq!(key.shared_secret(&v).unwrap_err(), DhError::Range);
        }
        for ok in [BigUint::from(2u8), &p - 2u8] {
            let v = be(ok);
            assert_eq!(group.check_peer(&v), Ok(()));
            assert!(key.shared_secret(&v).is_ok());
        }
        assert_eq!(DhGroup::Null.check_peer(&[]), Err(DhError::NullGroup));
        assert_eq!(DhGroup::Null.check_peer(&[2]), Err(DhError::NullGroup));
        assert_eq!(
            DhKeyPair::generate(DhGroup::Null).unwrap_err(),
            DhError::NullGroup
        );
    }

    #[test]
    fn private_exponent_is_bounded() {
        for group in FFDHE {
            let k = exponent(&DhKeyPair::generate(group).unwrap());
            assert!(
                k.bits() <= u64::from(group.exponent_bits()),
                "{}",
                group.name()
            );
            assert!(k >= BigUint::from(2u8), "{}", group.name());
        }
    }

    #[test]
    fn debug_prints_the_group_only() {
        let k = DhKeyPair::generate(DhGroup::Ffdhe2048).unwrap();
        assert_eq!(format!("{k:?}"), "DhKeyPair { group: Ffdhe2048, .. }");
    }

    #[test]
    fn key_pair_is_send() {
        fn send<T: Send>() {}
        send::<DhKeyPair>();
        send::<Zeroizing<Vec<u8>>>();
    }

    #[test]
    #[ignore = "timing; run with --release -- --ignored"]
    fn dh_cost() {
        for group in FFDHE {
            let peer = DhKeyPair::generate(group).unwrap();
            let t = std::time::Instant::now();
            for _ in 0..5 {
                let k = DhKeyPair::generate(group).unwrap();
                std::hint::black_box(k.shared_secret(peer.public_value()).unwrap());
            }
            println!(
                "{}: {:?} per generate + shared_secret",
                group.name(),
                t.elapsed() / 5
            );
        }
    }
}
