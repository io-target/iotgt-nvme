//! Known answers for DH-HMAC-CHAP: the admin-queue byte streams of a Linux
//! host authenticating to kernel nvmet-tcp, captured by
//! `testing/capture-dhchap-fixtures.sh`. Each is decoded with the target's
//! own codec and the host's response R1 is recomputed from the secret.

use std::fs;
use std::path::Path;

use iotgt_nvme::fabrics::fctype;
use iotgt_nvme::pdu::{DecodedPdu, PduDecoder, PduKind};
use iotgt_nvme::{auth, dhchap};
use zerocopy::FromBytes;

struct Case {
    name: String,
    secret: String,
    ctrl_secret: Option<String>,
    hash: String,
    hostnqn: String,
    subsysnqn: String,
    h2c: Vec<u8>,
    c2h: Vec<u8>,
}

fn unhex(s: &str) -> Vec<u8> {
    assert!(s.len() & 1 == 0, "odd hex length");
    (0..s.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex digit"))
        .collect()
}

/// Every `tests/fixtures/dhchap/*.txt`.
fn fixtures() -> Vec<Case> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/dhchap");
    let mut cases = Vec::new();
    for entry in fs::read_dir(&dir).expect("fixture directory") {
        let path = entry.expect("dir entry").path();
        if path.extension().and_then(|e| e.to_str()) != Some("txt") {
            continue;
        }
        let text = fs::read_to_string(&path).expect("fixture text");
        let field = |key: &str| {
            text.lines()
                .find_map(|l| l.strip_prefix(key).and_then(|r| r.strip_prefix(' ')))
                .unwrap_or_else(|| panic!("{}: no `{key}` line", path.display()))
                .trim()
                .to_string()
        };
        let ctrl_secret = text
            .lines()
            .find_map(|l| l.strip_prefix("ctrl_secret "))
            .map(|v| v.trim().to_string());
        cases.push(Case {
            name: path.file_stem().unwrap().to_string_lossy().into_owned(),
            secret: field("secret"),
            ctrl_secret,
            hash: field("hash"),
            hostnqn: field("hostnqn"),
            subsysnqn: field("subsysnqn"),
            h2c: unhex(&field("h2c")),
            c2h: unhex(&field("c2h")),
        });
    }
    cases.sort_by(|a, b| a.name.cmp(&b.name));
    cases
}

/// Walks a byte stream (digests off, as Linux defaults) into its PDUs, each
/// with its payload bytes.
fn pdus(stream: &[u8]) -> Vec<(DecodedPdu, Vec<u8>)> {
    let mut dec = PduDecoder::new(false);
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < stream.len() {
        pos += dec.feed(&stream[pos..]).expect("PDU header");
        if !dec.is_complete() {
            break;
        }
        let pdu = dec.take().expect("PDU");
        let n = usize::try_from(pdu.data_len).unwrap();
        assert!(
            pos + n <= stream.len(),
            "payload past the end of the stream"
        );
        out.push((pdu, stream[pos..pos + n].to_vec()));
        pos += n;
    }
    out
}

const FABRICS_OPCODE: u8 = 0x7F;

/// The fctype of a Fabrics capsule command.
fn fabrics_fctype(kind: &PduKind) -> Option<(u8, u16)> {
    match kind {
        PduKind::CapsuleCmd(sqe) if sqe.opcode == FABRICS_OPCODE => {
            Some((zerocopy::IntoBytes::as_bytes(sqe)[4], sqe.cid.get()))
        }
        _ => None,
    }
}

/// The payloads of every AUTH_SEND command in order (Negotiate, Reply, and
/// Success2 when the host asked for controller authentication), whether in the
/// capsule or in H2CData PDUs.
fn auth_sends(h2c: &[(DecodedPdu, Vec<u8>)]) -> Vec<Vec<u8>> {
    let mut sends: Vec<(u16, Vec<u8>)> = Vec::new();
    for (pdu, data) in h2c {
        match (&pdu.kind, fabrics_fctype(&pdu.kind)) {
            (_, Some((fctype::AUTH_SEND, cid))) => sends.push((cid, data.clone())),
            (PduKind::H2CData { cid, .. }, _) => {
                if let Some((_, buf)) = sends.iter_mut().rev().find(|(c, _)| c == cid) {
                    buf.extend_from_slice(data);
                }
            }
            _ => {}
        }
    }
    assert!(sends.len() >= 2, "expected Negotiate and Reply AUTH_SENDs");
    sends.into_iter().map(|(_, buf)| buf).collect()
}

/// The C2HData payloads answering the first two AUTH_RECEIVE commands
/// (Challenge, Success1).
fn auth_receives(
    h2c: &[(DecodedPdu, Vec<u8>)],
    c2h: &[(DecodedPdu, Vec<u8>)],
) -> (Vec<u8>, Vec<u8>) {
    let cids: Vec<u16> = h2c
        .iter()
        .filter_map(|(p, _)| fabrics_fctype(&p.kind))
        .filter(|(f, _)| *f == fctype::AUTH_RECEIVE)
        .map(|(_, cid)| cid)
        .collect();
    assert!(cids.len() >= 2, "expected two AUTH_RECEIVEs");
    let mut from = 0;
    let mut answers = Vec::new();
    for cid in &cids[..2] {
        let at = c2h[from..]
            .iter()
            .position(|(p, _)| matches!(p.kind, PduKind::C2HData { cid: c, .. } if c == *cid))
            .expect("C2HData answering AUTH_RECEIVE");
        answers.push(c2h[from + at].1.clone());
        from += at + 1;
    }
    (answers.remove(0), answers.remove(0))
}

#[test]
fn kernel_exchanges_decode_and_verify() {
    let cases = fixtures();
    assert!(cases.len() >= 6);
    for case in cases {
        let h2c = pdus(&case.h2c);
        let c2h = pdus(&case.c2h);
        assert!(
            matches!(h2c[0].0.kind, PduKind::IcReq(_)),
            "{}: extraction",
            case.name
        );
        assert!(
            matches!(c2h[0].0.kind, PduKind::IcResp(_)),
            "{}: extraction",
            case.name
        );
        let sends = auth_sends(&h2c);
        let (negotiate, reply) = (&sends[0], &sends[1]);
        let (challenge, success1) = auth_receives(&h2c, &c2h);
        let n = auth::Negotiate::ref_from_bytes(negotiate).unwrap();
        assert_eq!(
            (n.napd, n.desc.authid, n.desc.hash_ids(), n.desc.dh_ids()),
            (1, 1, &[1, 2, 3][..], &[0, 1, 2, 3, 4, 5][..]),
            "{}",
            case.name
        );
        let (ch, c1) = auth::ChallengeHeader::ref_from_prefix(&challenge).unwrap();
        let hash = dhchap::HashId::from_name(&case.hash).unwrap();
        assert_eq!(
            (ch.hashid, ch.dhgid, ch.dhvlen.get(), usize::from(ch.hl)),
            (hash.id(), 0, 0, hash.digest_len()),
            "{}",
            case.name
        );
        let (rp, rest) = auth::ReplyHeader::ref_from_prefix(reply).unwrap();
        let r1 = &rest[..hash.digest_len()];
        let key =
            dhchap::transform_key(&dhchap::Secret::parse(&case.secret).unwrap(), &case.hostnqn);
        let t = dhchap::Transcript {
            challenge: &c1[..hash.digest_len()],
            seqnum: ch.seqnum.get(),
            t_id: ch.t_id.get(),
            sc_c: n.sc_c,
            hostnqn: &case.hostnqn,
            subsysnqn: &case.subsysnqn,
        };
        assert_eq!(
            dhchap::host_response(hash, &key, &t),
            r1,
            "{}: R1",
            case.name
        );
        assert!(dhchap::verify_host_response(hash, &key, &t, r1));
        assert_eq!(rp.t_id.get(), ch.t_id.get());
        let (s1, _) = auth::Success1Header::ref_from_prefix(&success1).unwrap();
        assert_eq!(
            (s1.auth_type, s1.auth_id, s1.rvalid),
            (
                auth::auth_type::DHCHAP,
                auth::auth_id::SUCCESS1,
                u8::from(case.ctrl_secret.is_some())
            ),
            "{}",
            case.name
        );
    }
}

#[test]
fn kernel_bidirectional_exchanges_verify() {
    let mut seen = 0;
    for case in fixtures() {
        let Some(ctrl_secret) = &case.ctrl_secret else {
            continue;
        };
        seen += 1;
        let h2c = pdus(&case.h2c);
        let c2h = pdus(&case.c2h);
        let sends = auth_sends(&h2c);
        assert_eq!(sends.len(), 3, "{}: Negotiate, Reply, Success2", case.name);
        let (challenge, success1) = auth_receives(&h2c, &c2h);
        let hash = dhchap::HashId::from_name(&case.hash).unwrap();
        let hl = hash.digest_len();
        let (ch, _) = auth::ChallengeHeader::ref_from_prefix(&challenge).unwrap();

        let (rp, rest) = auth::ReplyHeader::ref_from_prefix(&sends[1]).unwrap();
        assert_eq!(rp.cvalid, 1, "{}: cvalid", case.name);
        assert_ne!(rp.seqnum.get(), 0, "{}: S2", case.name);
        let c2 = &rest[hl..2 * hl];

        let (s1, r2) = auth::Success1Header::ref_from_prefix(&success1).unwrap();
        assert_eq!(s1.rvalid, 1, "{}: rvalid", case.name);
        let key = dhchap::transform_key(
            &dhchap::Secret::parse(ctrl_secret).unwrap(),
            &case.subsysnqn,
        );
        let t = dhchap::Transcript {
            challenge: c2,
            seqnum: rp.seqnum.get(),
            t_id: ch.t_id.get(),
            sc_c: 0,
            hostnqn: &case.hostnqn,
            subsysnqn: &case.subsysnqn,
        };
        assert_eq!(
            dhchap::controller_response(hash, &key, &t),
            &r2[..hl],
            "{}: R2",
            case.name
        );

        let (s2, _) = auth::Success2::ref_from_prefix(&sends[2]).unwrap();
        assert_eq!(
            (s2.auth_type, s2.auth_id, s2.t_id.get()),
            (
                auth::auth_type::DHCHAP,
                auth::auth_id::SUCCESS2,
                ch.t_id.get()
            ),
            "{}: Success2",
            case.name
        );
    }
    assert_eq!(seen, 2, "two bidirectional fixtures");
}

/// One vector of the kernel's KUnit test of the TLS PSK that secure
/// concatenation derives (`drivers/nvme/common/tests/auth_kunit.c`,
/// `test_nvme_auth_derive_tls_psk_hmac_sha256/384/512`).
struct ConcatVector {
    hash: dhchap::HashId,
    /// `HMAC(Ks, C1 || C2)`.
    psk: &'static str,
    /// The Base64 PSK digest and the TLS PSK; none for SHA-512, which
    /// has no digest.
    derived: Option<(&'static str, &'static str)>,
}

const CONCAT_VECTORS: [ConcatVector; 3] = [
    ConcatVector {
        hash: dhchap::HashId::Sha256,
        psk: "1733c59fa7f48fcf37f5f26fc4ff0268ad4f78e030f4f3b0bfd1d47e7bb1447a",
        derived: Some((
            "OldoKuTfKddMuyCznAZojkWD7P4D9/AtzDzLimtOxqI=",
            "3c17da628474a04d2247c4cab47968c915388193f7c071bd9489cc3666cd7cc8",
        )),
    },
    ConcatVector {
        hash: dhchap::HashId::Sha384,
        psk: "f14b2dd3234c459694d3bc63f8968bd6b37c2c6de849e22e118749001ce4bbe8\
              640b9e3a748cb11ce4b1d71d359cce39",
        derived: Some((
            "cffMWk8TSS7HOQebjgYEIkrPrjWPV4JE5cdPB8WhEvY4JBW5YynKyv66XscN4A9n",
            "2774753233537b3fa50eb7d16a8e43457d85f4906c005b2236616c5d80939d08\
             98fff15bb8b77119d2be0aac423e7590",
        )),
    },
    ConcatVector {
        hash: dhchap::HashId::Sha512,
        psk: "9c9f089a618b47d2d75f4b6c28070424487b445dd96e70c4c09b55e8b6000152\
              a3363c3454043f38f0b85036ded40655350aa87b8b6a282b5c1acae16233dd5b",
        derived: None,
    },
];

/// The inputs the KUnit test fixes: Ks is `'A' + i`, C1 is `i`, C2 is
/// `0xff - i`, each as long as the hash; the NQNs are these two words.
#[test]
fn concatenation_psk_matches_the_kernel_kunit_vectors() {
    for v in &CONCAT_VECTORS {
        let hl = v.hash.digest_len();
        let ks: Vec<u8> = (0..hl).map(|i| b'A' + u8::try_from(i).unwrap()).collect();
        let c1: Vec<u8> = (0..hl).map(|i| u8::try_from(i).unwrap()).collect();
        let c2: Vec<u8> = (0..hl).map(|i| 0xff - u8::try_from(i).unwrap()).collect();
        let name = v.hash.name();

        let psk = dhchap::generated_psk(v.hash, &ks, &c1, &c2);
        assert_eq!(*psk, unhex(v.psk), "{name}: generated PSK");
        let digest = dhchap::psk_digest(v.hash, &psk, "hostnqn", "subsysnqn");
        let concat = dhchap::concat_psk(v.hash, &ks, &c1, &c2, "hostnqn", "subsysnqn");
        let Some((want_digest, want_tls_psk)) = v.derived else {
            assert_eq!(digest, None, "{name}: no digest is defined");
            assert!(concat.is_none(), "{name}: no TLS PSK");
            continue;
        };
        let digest = digest.expect("a digest");
        assert_eq!(digest, want_digest, "{name}: PSK digest");
        let tls_psk = dhchap::derive_tls_psk(v.hash, &psk, &digest).expect("a TLS PSK");
        assert_eq!(*tls_psk, unhex(want_tls_psk), "{name}: TLS PSK");

        // The whole derivation, and the identity the host offers.
        let concat = concat.expect("a generated PSK");
        assert_eq!(*concat.key, unhex(want_tls_psk), "{name}: TLS PSK");
        assert_eq!(
            concat.identity,
            format!("NVMe1G{:02} hostnqn subsysnqn {want_digest}", v.hash.id()),
            "{name}: identity"
        );
    }
}
