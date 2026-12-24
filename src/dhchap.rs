//! DH-HMAC-CHAP secrets and per-host settings.
//!
//! Pure data, no IO: [`Secret`] parses the `DHHC-1` text form (the rules of
//! kernel nvmet's `nvme_auth_extract_key`), [`HostAuth`] is one host's
//! settings from the nvmetcli `hosts[].dhchap` attributes. Key bytes are
//! zeroized on drop and never reach `Debug` or error text. The one system
//! call is [`fill_random`], the source of the controller's challenges.

use std::collections::BTreeMap;
use std::fmt;

use base64::Engine as _;
use hmac::{Hmac, KeyInit, Mac};
use sha2::{Sha256, Sha384, Sha512};
use zeroize::{Zeroize, Zeroizing};

use crate::ffdhe::DhGroup;

/// An HMAC hash of DH-HMAC-CHAP, numbered as on the wire.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HashId {
    /// `hmac(sha256)`, id 1.
    Sha256,
    /// `hmac(sha384)`, id 2.
    Sha384,
    /// `hmac(sha512)`, id 3.
    Sha512,
}

impl HashId {
    /// The hash for a wire id (1 to 3).
    pub fn from_id(id: u8) -> Option<HashId> {
        match id {
            1 => Some(HashId::Sha256),
            2 => Some(HashId::Sha384),
            3 => Some(HashId::Sha512),
            _ => None,
        }
    }

    /// The wire id.
    pub fn id(self) -> u8 {
        match self {
            HashId::Sha256 => 1,
            HashId::Sha384 => 2,
            HashId::Sha512 => 3,
        }
    }

    /// The digest length in bytes.
    pub fn digest_len(self) -> usize {
        match self {
            HashId::Sha256 => 32,
            HashId::Sha384 => 48,
            HashId::Sha512 => 64,
        }
    }

    /// The hash for a configfs name such as `hmac(sha256)`.
    pub fn from_name(name: &str) -> Option<HashId> {
        match name {
            "hmac(sha256)" => Some(HashId::Sha256),
            "hmac(sha384)" => Some(HashId::Sha384),
            "hmac(sha512)" => Some(HashId::Sha512),
            _ => None,
        }
    }

    /// The configfs name.
    pub fn name(self) -> &'static str {
        match self {
            HashId::Sha256 => "hmac(sha256)",
            HashId::Sha384 => "hmac(sha384)",
            HashId::Sha512 => "hmac(sha512)",
        }
    }
}

/// Why a `DHHC-1` secret was refused. The messages never quote the input.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SecretError {
    /// Not `DHHC-1:<xx>:...` with a decimal `xx`.
    Format,
    /// The transform hash id is above 3.
    TransformHash(u8),
    /// The body is not canonical base64.
    Base64,
    /// The decoded length (key plus CRC) is not 36, 52 or 68.
    Length(usize),
    /// The CRC-32 over the key does not match.
    Crc,
}

impl fmt::Display for SecretError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            SecretError::Format => f.write_str("not a DHHC-1:<xx>:<base64>: secret"),
            SecretError::TransformHash(id) => write!(f, "invalid transform hash id {id}"),
            SecretError::Base64 => f.write_str("secret body is not valid base64"),
            SecretError::Length(n) => {
                write!(f, "decoded secret is {n} bytes, expected 36, 52 or 68")
            }
            SecretError::Crc => f.write_str("secret CRC mismatch"),
        }
    }
}

impl std::error::Error for SecretError {}

/// A parsed `DHHC-1` secret: the key bytes and the optional transform hash.
/// Its `==` is not constant time: it is for two configured secrets, never
/// for a value from the wire.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret {
    key: Zeroizing<Vec<u8>>,
    transform: Option<HashId>,
}

impl Secret {
    /// Parses `DHHC-1:<xx>:<base64 of key + CRC-32 LE>:` as nvmet does.
    pub fn parse(text: &str) -> Result<Secret, SecretError> {
        let rest = text
            .trim()
            .strip_prefix("DHHC-1:")
            .ok_or(SecretError::Format)?;
        let (xx, rest) = rest.split_once(':').ok_or(SecretError::Format)?;
        let xx: u8 = xx.parse().map_err(|_| SecretError::Format)?;
        if xx > 3 {
            return Err(SecretError::TransformHash(xx));
        }
        // nvmet cuts at the last ':' and keeps everything when there is none.
        let body = rest.rfind(':').map_or(rest, |i| &rest[..i]);
        let decoded = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(body)
                .map_err(|_| SecretError::Base64)?,
        );
        let n = decoded.len();
        if !matches!(n, 36 | 52 | 68) {
            return Err(SecretError::Length(n));
        }
        let (key, crc) = decoded.split_at(n - 4);
        if crc32fast::hash(key) != u32::from_le_bytes([crc[0], crc[1], crc[2], crc[3]]) {
            return Err(SecretError::Crc);
        }
        Ok(Secret {
            key: Zeroizing::new(key.to_vec()),
            transform: HashId::from_id(xx),
        })
    }

    /// The key length in bytes (32, 48 or 64).
    pub fn key_len(&self) -> usize {
        self.key.len()
    }

    /// The transform hash, if the secret names one.
    pub fn transform(&self) -> Option<HashId> {
        self.transform
    }

    /// The raw key bytes.
    pub(crate) fn key(&self) -> &[u8] {
        &self.key
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "Secret {{ key_len: {}, transform: {:?} }}",
            self.key.len(),
            self.transform
        )
    }
}

/// One host's DH-HMAC-CHAP settings.
#[derive(Clone, Debug)]
pub struct HostAuth {
    /// The host's secret; a host without one is not asked to authenticate.
    pub key: Option<Secret>,
    /// The controller's secret, for bidirectional authentication.
    pub ctrl_key: Option<Secret>,
    /// The HMAC hash the target offers.
    pub hash: HashId,
    /// The Diffie-Hellman group the target offers.
    pub dhgroup: DhGroup,
}

impl Default for HostAuth {
    /// No keys, SHA-256 and the NULL group.
    fn default() -> HostAuth {
        HostAuth {
            key: None,
            ctrl_key: None,
            hash: HashId::Sha256,
            dhgroup: DhGroup::Null,
        }
    }
}

impl HostAuth {
    /// Builds settings from a secret text and a hash: no controller key,
    /// the NULL group.
    pub fn new(key: &str, hash: HashId) -> Result<HostAuth, String> {
        let key = Secret::parse(key).map_err(|e| format!("dhchap key: {e}"))?;
        Ok(HostAuth {
            key: Some(key),
            hash,
            ..HostAuth::default()
        })
    }

    /// These settings with the `key`, `ctrl_key`, `hash` and `dhgroup`
    /// attributes named in `attrs` replaced. Values are trimmed; an empty
    /// value clears a secret, or returns `hash` or `dhgroup` to the
    /// default. Errors name the attribute, never its value. The values may
    /// be any string type, so a caller can hold secrets in `Zeroizing`.
    pub fn with_attrs<V: AsRef<str>>(
        &self,
        attrs: &BTreeMap<String, V>,
    ) -> Result<HostAuth, String> {
        let mut out = self.clone();
        let get = |name: &str| attrs.get(name).map(|v| v.as_ref().trim());
        let secret = |name: &str, v: &str| -> Result<Option<Secret>, String> {
            if v.is_empty() {
                return Ok(None);
            }
            Secret::parse(v)
                .map(Some)
                .map_err(|e| format!("dhchap {name}: {e}"))
        };
        if let Some(v) = get("key") {
            out.key = secret("key", v)?;
        }
        if let Some(v) = get("ctrl_key") {
            out.ctrl_key = secret("ctrl_key", v)?;
        }
        if let Some(v) = get("hash") {
            out.hash = if v.is_empty() {
                HashId::Sha256
            } else {
                HashId::from_name(v).ok_or_else(|| {
                    "dhchap hash is not one of hmac(sha256), hmac(sha384), hmac(sha512)".to_owned()
                })?
            };
        }
        if let Some(v) = get("dhgroup") {
            out.dhgroup = if v.is_empty() {
                DhGroup::Null
            } else {
                DhGroup::from_name(v).ok_or_else(|| {
                    "dhchap dhgroup is not one of null, ffdhe2048, ffdhe3072, ffdhe4096, ffdhe6144, ffdhe8192"
                        .to_owned()
                })?
            };
        }
        Ok(out)
    }

    /// Reads the nvmetcli `dhchap` attributes of a host entry.
    ///
    /// Format errors (a bad secret, an unknown hash or group name) are
    /// `Err`. A setting that is well formed but that the target does not
    /// honor, a `ctrl_key` without a `key`, is not: it comes back in
    /// [`HostAttrs::unsupported`], for the caller to refuse where the host
    /// would be challenged.
    pub fn from_attrs(attrs: &BTreeMap<String, String>) -> Result<HostAttrs, String> {
        let auth = HostAuth::default().with_attrs(attrs)?;
        let unsupported = (auth.ctrl_key.is_some() && auth.key.is_none())
            .then(|| "dhchap ctrl_key without key".to_owned());
        Ok(HostAttrs { auth, unsupported })
    }
}

/// What [`HostAuth::from_attrs`] read from one host entry.
#[derive(Debug)]
pub struct HostAttrs {
    /// The host's settings; a keyless entry still carries its hash and
    /// group.
    pub auth: HostAuth,
    /// Why the target does not honor the entry, if so. Refuse it only
    /// where the host would be challenged.
    pub unsupported: Option<String>,
}

/// What the host's response R1 covers, besides the key.
pub struct Transcript<'a> {
    /// The controller challenge C1.
    pub challenge: &'a [u8],
    /// The Challenge message's sequence number.
    pub seqnum: u32,
    /// The transaction id.
    pub t_id: u16,
    /// The Negotiate message's secure channel concatenation byte.
    pub sc_c: u8,
    /// The host NQN.
    pub hostnqn: &'a str,
    /// The subsystem NQN.
    pub subsysnqn: &'a str,
}

/// `HMAC_hash(key, parts concatenated)`.
fn hmac(hash: HashId, key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
    fn run<M: Mac + KeyInit>(key: &[u8], parts: &[&[u8]]) -> Vec<u8> {
        // HMAC accepts a key of any length.
        let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
        for p in parts {
            mac.update(p);
        }
        // The output may be a derived key: clear the stack copy too. The
        // `zeroize` features clear the MAC state and the key block on drop.
        let mut out = mac.finalize().into_bytes();
        let bytes = out.to_vec();
        out.as_mut_slice().zeroize();
        bytes
    }
    match hash {
        HashId::Sha256 => run::<Hmac<Sha256>>(key, parts),
        HashId::Sha384 => run::<Hmac<Sha384>>(key, parts),
        HashId::Sha512 => run::<Hmac<Sha512>>(key, parts),
    }
}

/// The key DH-HMAC-CHAP uses: the secret's key as is, or, when the secret
/// names a transform hash, `HMAC_T(key, nqn || "NVMe-over-Fabrics")`.
pub fn transform_key(secret: &Secret, nqn: &str) -> Zeroizing<Vec<u8>> {
    match secret.transform() {
        None => Zeroizing::new(secret.key().to_vec()),
        Some(t) => Zeroizing::new(hmac(
            t,
            secret.key(),
            &[nqn.as_bytes(), b"NVMe-over-Fabrics"],
        )),
    }
}

/// Which side's response a [`response_input`] is built for.
#[derive(Clone, Copy)]
enum Role {
    /// The host's R1.
    Host,
    /// The controller's R2.
    Controller,
}

/// The bytes a response is computed over: `Ca || seqnum || t_id || sc_c ||
/// label || first nqn || 0x00 || second nqn`, integers little-endian. R1 uses
/// `"HostHost"` with the host NQN first; R2 uses `"Controller"` with the
/// subsystem NQN first.
fn response_input(role: Role, t: &Transcript<'_>) -> Vec<u8> {
    let (label, first, second): (&[u8], &str, &str) = match role {
        Role::Host => (b"HostHost", t.hostnqn, t.subsysnqn),
        Role::Controller => (b"Controller", t.subsysnqn, t.hostnqn),
    };
    let mut m = Vec::with_capacity(t.challenge.len() + 16 + first.len() + second.len() + 1);
    m.extend_from_slice(t.challenge);
    m.extend_from_slice(&t.seqnum.to_le_bytes());
    m.extend_from_slice(&t.t_id.to_le_bytes());
    m.push(t.sc_c);
    m.extend_from_slice(label);
    m.extend_from_slice(first.as_bytes());
    m.push(0);
    m.extend_from_slice(second.as_bytes());
    m
}

/// The host's response R1: `HMAC_H(key, `[`response_input`]`)`.
pub fn host_response(hash: HashId, key: &[u8], t: &Transcript<'_>) -> Vec<u8> {
    hmac(hash, key, &[&response_input(Role::Host, t)])
}

/// The controller's response R2: `HMAC_H(key, Ca2 || S2 || T_ID || SC_C ||
/// "Controller" || subsysnqn || 0x00 || hostnqn)`. `key` is
/// `T(Kc, subsysnqn)`; `t.challenge` is Ca2 (C2 for the NULL group) and
/// `t.seqnum` is S2.
pub fn controller_response(hash: HashId, key: &[u8], t: &Transcript<'_>) -> Vec<u8> {
    hmac(hash, key, &[&response_input(Role::Controller, t)])
}

/// The session key Ks = `H(shared_secret)`, `shared_secret` being the DH
/// shared secret left-padded to the prime's size.
pub fn session_key(hash: HashId, shared_secret: &[u8]) -> Zeroizing<Vec<u8>> {
    use sha2::Digest;
    Zeroizing::new(match hash {
        HashId::Sha256 => Sha256::digest(shared_secret).to_vec(),
        HashId::Sha384 => Sha384::digest(shared_secret).to_vec(),
        HashId::Sha512 => Sha512::digest(shared_secret).to_vec(),
    })
}

/// The augmented challenge Ca = `HMAC_H(Ks, challenge)`.
pub fn augmented_challenge(
    hash: HashId,
    session_key: &[u8],
    challenge: &[u8],
) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(hmac(hash, session_key, &[challenge]))
}

/// Whether `response` is the host's R1, compared in constant time.
pub fn verify_host_response(hash: HashId, key: &[u8], t: &Transcript<'_>, response: &[u8]) -> bool {
    fn check<M: Mac + KeyInit>(key: &[u8], msg: &[u8], response: &[u8]) -> bool {
        let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
        mac.update(msg);
        mac.verify_slice(response).is_ok()
    }
    let msg = response_input(Role::Host, t);
    match hash {
        HashId::Sha256 => check::<Hmac<Sha256>>(key, &msg, response),
        HashId::Sha384 => check::<Hmac<Sha384>>(key, &msg, response),
        HashId::Sha512 => check::<Hmac<Sha512>>(key, &msg, response),
    }
}

/// The generated PSK of secure channel concatenation:
/// `HMAC_H(Ks, C1 || C2)`, from the session key and the two challenges as
/// the Challenge and the Reply carried them (the kernel's
/// `nvme_auth_generate_psk`).
pub fn generated_psk(hash: HashId, session_key: &[u8], c1: &[u8], c2: &[u8]) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(hmac(hash, session_key, &[c1, c2]))
}

/// The PSK digest of a TLS PSK identity:
/// `Base64(HMAC_H(psk, hostnqn || " " || subsysnqn || " NVMe-over-Fabrics"))`
/// (the kernel's `nvme_auth_generate_digest`). `None` for SHA-512: an
/// identity names SHA-256 or SHA-384 only.
pub fn psk_digest(hash: HashId, psk: &[u8], hostnqn: &str, subsysnqn: &str) -> Option<String> {
    if hash == HashId::Sha512 {
        return None;
    }
    let digest = hmac(
        hash,
        psk,
        &[
            hostnqn.as_bytes(),
            b" ",
            subsysnqn.as_bytes(),
            b" NVMe-over-Fabrics",
        ],
    );
    Some(base64::engine::general_purpose::STANDARD.encode(digest))
}

/// The TLS PSK of an input PSK and its digest (the kernel's
/// `nvme_auth_derive_tls_psk`): `PRK = HKDF-Extract(0, psk)`, then
/// `HKDF-Expand-Label(PRK, "nvme-tls-psk", "<hh> <digest>", L)` with `L`
/// the hash's length, which is one HMAC block. `None` for SHA-512.
pub fn derive_tls_psk(hash: HashId, psk: &[u8], digest: &str) -> Option<Zeroizing<Vec<u8>>> {
    const LABEL: &[u8] = b"tls13 nvme-tls-psk";
    if hash == HashId::Sha512 {
        return None;
    }
    let hl = hash.digest_len();
    let prk = Zeroizing::new(hmac(hash, &vec![0u8; hl], &[psk]));
    let context = format!("{:02} {digest}", hash.id());
    // HkdfLabel of RFC 8446 section 7.1, then the block counter.
    let out_len = u16::try_from(hl).ok()?.to_be_bytes();
    let label_len = [u8::try_from(LABEL.len()).ok()?];
    let context_len = [u8::try_from(context.len()).ok()?];
    Some(Zeroizing::new(hmac(
        hash,
        &prk,
        &[
            &out_len,
            &label_len,
            LABEL,
            &context_len,
            context.as_bytes(),
            &[1],
        ],
    )))
}

/// A TLS PSK that a DH-HMAC-CHAP exchange generated, with the identity a
/// host offers for it. The key is zeroized on drop and never reaches
/// `Debug`.
pub struct ConcatPsk {
    /// `NVMe1G<hh> <hostnqn> <subsysnqn> <digest>`.
    pub identity: String,
    /// The TLS PSK.
    pub key: Zeroizing<Vec<u8>>,
}

impl fmt::Debug for ConcatPsk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ConcatPsk")
            .field("identity", &self.identity)
            .finish_non_exhaustive()
    }
}

/// What secure channel concatenation derives from an exchange: the
/// generated PSK of Ks, C1 and C2, its digest for the two NQNs, the TLS
/// PSK, and the identity (the kernel's `nvmet_auth_insert_psk`). `None`
/// for SHA-512, which has no TLS PSK.
pub fn concat_psk(
    hash: HashId,
    session_key: &[u8],
    c1: &[u8],
    c2: &[u8],
    hostnqn: &str,
    subsysnqn: &str,
) -> Option<ConcatPsk> {
    let psk = generated_psk(hash, session_key, c1, c2);
    let digest = psk_digest(hash, &psk, hostnqn, subsysnqn)?;
    let key = derive_tls_psk(hash, &psk, &digest)?;
    Some(ConcatPsk {
        identity: format!("NVMe1G{:02} {hostnqn} {subsysnqn} {digest}", hash.id()),
        key,
    })
}

/// Fills `buf` from the kernel's CSPRNG: `getrandom(2)` with no flags,
/// which blocks only until the pool is first seeded. A call a signal
/// interrupts is retried, and a short read continues where it stopped.
pub fn fill_random(buf: &mut [u8]) -> std::io::Result<()> {
    let mut filled = 0;
    while let Some(rest) = buf.get_mut(filled..).filter(|rest| !rest.is_empty()) {
        // SAFETY: `rest` is a live, exclusively borrowed region of
        // `rest.len()` writable bytes for the duration of the call.
        let n = unsafe { libc::getrandom(rest.as_mut_ptr().cast(), rest.len(), 0) };
        match usize::try_from(n) {
            Ok(0) => return Err(std::io::Error::other("getrandom returned no bytes")),
            Ok(n) => filled += n,
            Err(_) => {
                let err = std::io::Error::last_os_error();
                if err.kind() != std::io::ErrorKind::Interrupted {
                    return Err(err);
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fill_random_reaches_the_end_of_the_buffer() {
        // 300 bytes, past getrandom's 256-byte uninterruptible read. A
        // 44-byte tail left zero by chance is a 2^-352 event.
        let (mut a, mut b) = ([0u8; 300], [0u8; 300]);
        fill_random(&mut a).unwrap();
        fill_random(&mut b).unwrap();
        assert_ne!(a, b);
        assert!(a[256..].iter().any(|&x| x != 0) && b[256..].iter().any(|&x| x != 0));
        fill_random(&mut []).unwrap();
    }

    #[test]
    fn session_key_is_the_plain_hash() {
        let want = "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba1e7cc2358baeca134c825a7";
        let got: String = session_key(HashId::Sha384, b"abc")
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        assert_eq!(got, want);
    }

    #[test]
    fn augmented_challenge_is_hmac_under_ks() {
        for hash in [HashId::Sha256, HashId::Sha384, HashId::Sha512] {
            let ks = session_key(hash, &[7u8; 256]);
            let c = [9u8; 48];
            assert_eq!(
                *augmented_challenge(hash, &ks, &c),
                hmac(hash, &ks, &[&c[..]])
            );
        }
    }

    #[test]
    fn r2_swaps_the_role_and_nqns() {
        let t = Transcript {
            challenge: &[1u8; 32],
            seqnum: 5,
            t_id: 3,
            sc_c: 0,
            hostnqn: "nqn.host",
            subsysnqn: "nqn.subsys",
        };
        let key = [4u8; 32];
        let r1 = host_response(HashId::Sha256, &key, &t);
        let r2 = controller_response(HashId::Sha256, &key, &t);
        assert_ne!(r1, r2);
        let tail = |role| response_input(role, &t)[32 + 7..].to_vec();
        assert_eq!(tail(Role::Host), b"HostHostnqn.host\0nqn.subsys");
        assert_eq!(tail(Role::Controller), b"Controllernqn.subsys\0nqn.host");
    }

    const XX00: &str = "DHHC-1:00:1WuZUdJlD4LK9Or8ax3HVbP0QE04UiJWTcovhEj7Wtibs87F:";
    const XX01: &str = "DHHC-1:01:S05+q3gyOxfn44Dz8WS6C6zjMqqlG49a6qHOB3tz8pA+IePm:";
    const XX02: &str =
        "DHHC-1:02:P4byn1Df/qngQFGBY1gDgid8wVA1Q3BvLNWgTckorBExl2duhKxVzvORGK5XMVCnDNr60w==:";
    const XX03: &str = "DHHC-1:03:13bSioicOGVROYDC/AXiFBL9Q1ByfILWzdISP+5e6khDNzAF7Kn+/HbxDxokMODgO2by3CnnvQFrkEvTjWvhpgZAQRY=:";

    #[test]
    fn nvme_cli_secrets_parse() {
        for (text, len, transform) in [
            (XX00, 32, None),
            (XX01, 32, Some(HashId::Sha256)),
            (XX02, 48, Some(HashId::Sha384)),
            (XX03, 64, Some(HashId::Sha512)),
        ] {
            let s = Secret::parse(text).unwrap();
            assert_eq!((s.key_len(), s.transform()), (len, transform), "{text}");
        }
    }

    #[test]
    fn bad_secrets_refused() {
        use SecretError::*;
        let crc = "DHHC-1:00:2WuZUdJlD4LK9Or8ax3HVbP0QE04UiJWTcovhEj7Wtibs87F:"; // nvme-cli: CRC mismatch
        let xx4 = "DHHC-1:04:1WuZUdJlD4LK9Or8ax3HVbP0QE04UiJWTcovhEj7Wtibs87F:"; // nvme-cli: invalid HMAC id 4
        assert!(matches!(Secret::parse(crc), Err(Crc)));
        assert!(matches!(Secret::parse(xx4), Err(TransformHash(4))));
        assert!(matches!(Secret::parse("DHHC-1:00:AAAA:"), Err(Length(3))));
        assert!(matches!(Secret::parse("DHHC-1:00:@@@@:"), Err(Base64)));
        assert!(matches!(Secret::parse("DHHC-2:00:AAAA:"), Err(Format)));
        assert!(matches!(Secret::parse("DHHC-1:xx:AAAA:"), Err(Format)));
    }

    #[test]
    fn missing_trailing_colon_accepted_like_nvmet() {
        // nvmet's nvme_auth_extract_key cuts at strrchr(':'), or keeps the whole body when there
        // is none; nvme-cli 2.16 rejects this form, the kernel target does not.
        let bare = XX00.trim_end_matches(':');
        assert_eq!(
            Secret::parse(bare).unwrap().key(),
            Secret::parse(XX00).unwrap().key()
        );
    }

    #[test]
    fn secret_whitespace_is_trimmed() {
        // Review Focus 3
        let padded = format!("  {XX00}\n");
        assert_eq!(
            Secret::parse(&padded).unwrap().key(),
            Secret::parse(XX00).unwrap().key()
        );
    }

    #[test]
    fn debug_shows_no_key_bytes() {
        let s = Secret::parse(XX00).unwrap();
        let shown = format!("{s:?} {:?}", HostAuth::new(XX00, HashId::Sha256).unwrap());
        assert!(shown.contains("key_len: 32"), "{shown}");
        let leaked = format!("{:?}", &s.key()[..4]); // what a derived Debug of the bytes would print
        assert!(!shown.contains(leaked.trim_end_matches(']')), "{shown}");
        assert!(!shown.contains("1WuZ"), "{shown}");
    }

    #[test]
    fn host_attrs_follow_nvmet() {
        let attrs = |pairs: &[(&str, &str)]| {
            pairs
                .iter()
                .map(|(k, v)| (k.to_string(), v.to_string()))
                .collect::<BTreeMap<_, _>>()
        };
        // Defaults; an empty key means "no authentication".
        let auth = |p: &[(&str, &str)]| HostAuth::from_attrs(&attrs(p)).unwrap().auth;
        let a = auth(&[("key", XX01)]);
        assert!(a.key.is_some());
        assert_eq!(a.hash, HashId::Sha256);
        assert!(
            auth(&[("key", ""), ("hash", "hmac(sha256)"), ("dhgroup", "null")])
                .key
                .is_none()
        );
        assert_eq!(
            auth(&[("key", XX00), ("hash", "hmac(sha512)")]).hash,
            HashId::Sha512
        );
        // A keyless entry keeps its hash and group.
        let k = auth(&[("hash", "hmac(sha384)"), ("dhgroup", "ffdhe3072")]);
        assert!(k.key.is_none());
        assert_eq!((k.hash, k.dhgroup), (HashId::Sha384, DhGroup::Ffdhe3072));
        // Refused: parsed, and reported for the caller to scope.
        let unsupported = |p: &[(&str, &str)]| {
            HostAuth::from_attrs(&attrs(p))
                .unwrap()
                .unsupported
                .unwrap()
        };
        assert!(unsupported(&[("ctrl_key", XX00)]).contains("ctrl_key without key"));
        // No key: nvmet does not challenge, so the group asks for nothing.
        assert!(
            HostAuth::from_attrs(&attrs(&[("dhgroup", "ffdhe2048")]))
                .unwrap()
                .unsupported
                .is_none()
        );
        assert!(
            HostAuth::from_attrs(&attrs(&[("key", XX00)]))
                .unwrap()
                .unsupported
                .is_none()
        );
        // Format errors, with the exact reasons.
        let err = |p: &[(&str, &str)]| HostAuth::from_attrs(&attrs(p)).unwrap_err();
        assert!(err(&[("ctrl_key", "DHHC-1:00:AAAA:")]).contains("ctrl_key"));
        assert!(err(&[("key", XX00), ("dhgroup", "ffdhe1024")]).contains("not one of"));
        assert!(err(&[("key", XX00), ("hash", "hmac(md5)")]).contains("not one of"));
        let bad = err(&[("key", "DHHC-1:00:AAAA:")]);
        assert!(bad.contains("key") && !bad.contains("AAAA"), "{bad}");
    }

    #[test]
    fn ffdhe_groups_load_with_a_key() {
        for name in [
            "ffdhe2048",
            "ffdhe3072",
            "ffdhe4096",
            "ffdhe6144",
            "ffdhe8192",
        ] {
            let attrs =
                HostAuth::from_attrs(&attrs_of(&[("key", XX00), ("dhgroup", name)])).unwrap();
            assert!(
                attrs.unsupported.is_none(),
                "{name}: {:?}",
                attrs.unsupported
            );
            assert_eq!(Some(attrs.auth.dhgroup), DhGroup::from_name(name));
        }
    }

    #[test]
    fn ctrl_key_with_key_loads() {
        let attrs = HostAuth::from_attrs(&attrs_of(&[("key", XX00), ("ctrl_key", XX01)])).unwrap();
        assert!(attrs.unsupported.is_none(), "{:?}", attrs.unsupported);
        assert!(attrs.auth.key.is_some() && attrs.auth.ctrl_key.is_some());
        // The lone ctrl_key is the one setting left to refuse.
        let lone = HostAuth::from_attrs(&attrs_of(&[("ctrl_key", XX01)])).unwrap();
        assert_eq!(
            lone.unsupported.as_deref(),
            Some("dhchap ctrl_key without key")
        );
    }

    fn attrs_of(pairs: &[(&str, &str)]) -> BTreeMap<String, String> {
        pairs
            .iter()
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect()
    }

    #[test]
    fn with_attrs_changes_only_what_is_named() {
        let base = HostAuth::new(XX01, HashId::Sha384).unwrap();
        let out = base
            .with_attrs(&attrs_of(&[
                ("dhgroup", " ffdhe4096\n"),
                ("ctrl_key", XX00),
            ]))
            .unwrap();
        assert!(out.key.is_some() && out.ctrl_key.is_some());
        assert_eq!(out.hash, HashId::Sha384);
        assert_eq!(out.dhgroup, DhGroup::Ffdhe4096);
        // The original is untouched.
        assert!(base.ctrl_key.is_none() && base.dhgroup == DhGroup::Null);
        // Nothing named, nothing changed.
        let same = out.with_attrs(&BTreeMap::<String, String>::new()).unwrap();
        assert_eq!((same.hash, same.dhgroup), (out.hash, out.dhgroup));
        assert!(same.key.is_some() && same.ctrl_key.is_some());
    }

    #[test]
    fn with_attrs_empty_clears_and_resets() {
        let base = HostAuth::new(XX01, HashId::Sha512)
            .unwrap()
            .with_attrs(&attrs_of(&[("ctrl_key", XX00), ("dhgroup", "ffdhe2048")]))
            .unwrap();
        let out = base
            .with_attrs(&attrs_of(&[
                ("key", " "),
                ("ctrl_key", ""),
                ("hash", ""),
                ("dhgroup", ""),
            ]))
            .unwrap();
        assert!(out.key.is_none() && out.ctrl_key.is_none());
        assert_eq!((out.hash, out.dhgroup), (HashId::Sha256, DhGroup::Null));
    }

    #[test]
    fn with_attrs_errors_never_quote_the_value() {
        for name in ["key", "ctrl_key", "hash", "dhgroup"] {
            let err = HostAuth::default()
                .with_attrs(&attrs_of(&[(name, "DHHC-1:00:not-a-key-SECRETMARK:")]))
                .unwrap_err();
            assert!(err.contains(name), "{err}");
            assert!(!err.contains("SECRETMARK"), "{err}");
        }
    }
}
