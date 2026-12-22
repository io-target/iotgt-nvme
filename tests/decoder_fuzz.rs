#![allow(clippy::cast_possible_truncation)] // PRNG-derived test indices, all bounded

//! Deterministic property fuzz of the PDU decoder: arbitrary bytes in
//! arbitrary fragment sizes must never panic, and every accepted header
//! must satisfy the decoder's own invariants. (Scaffolding for a
//! libFuzzer target later; this seeded version runs in every `cargo
//! test`.)
//!
//! The parsers of what a TLS port reads before a handshake
//! (`tls_psk`: the first bytes, the PSK identity) get the same: they
//! never panic, and what they accept keeps their stated bounds.

use iotgt_nvme::pdu::PduDecoder;
use iotgt_nvme::tls_psk::{self, FirstBytes, PskIdentity};

struct XorShift(u64);

impl XorShift {
    fn next(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn byte(&mut self) -> u8 {
        (self.next() >> 32) as u8
    }

    fn range(&mut self, bound: u64) -> u64 {
        self.next() % bound
    }
}

/// Drive a decoder over `data` in random fragments; consume declared
/// payloads as a transport would. Returns the number of PDUs accepted.
fn drive(decoder_hdgst: bool, data: &[u8], rng: &mut XorShift) -> usize {
    let mut decoder = PduDecoder::new(decoder_hdgst);
    let mut accepted = 0;
    let mut pos = 0;
    let mut skip = 0usize;
    while pos < data.len() {
        let chunk = 1 + rng.range(97) as usize;
        let end = (pos + chunk).min(data.len());
        let mut slice = &data[pos..end];
        pos = end;
        while !slice.is_empty() {
            if skip > 0 {
                let take = skip.min(slice.len());
                skip -= take;
                slice = &slice[take..];
                continue;
            }
            match decoder.feed(slice) {
                Ok(consumed) => {
                    slice = &slice[consumed..];
                    if decoder.is_complete() {
                        match decoder.take() {
                            Ok(decoded) => {
                                accepted += 1;
                                // Invariant: payloads are bounded by the
                                // decoder's own PLEN cap.
                                assert!(decoded.data_len <= 32 * 1024 * 1024);
                                skip =
                                    decoded.data_len as usize + if decoded.ddgst { 4 } else { 0 };
                            }
                            Err(_) => return accepted, // decoder rejected: done
                        }
                    } else if slice.is_empty() {
                        break;
                    }
                }
                Err(_) => return accepted,
            }
        }
    }
    accepted
}

#[test]
fn random_bytes_never_panic() {
    let mut rng = XorShift(0x9E37_79B9_7F4A_7C15);
    for round in 0..2_000 {
        let len = 1 + rng.range(4096) as usize;
        let data: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        let hdgst = round % 2 == 0;
        drive(hdgst, &data, &mut rng);
    }
}

#[test]
fn mutated_valid_frames_never_panic() {
    let mut rng = XorShift(0xDEAD_BEEF_CAFE_F00D);
    // A valid little session: ICReq + capsule cmd with payload + R2T.
    let mut session = Vec::new();
    let mut buf = [0u8; 256];
    let n = iotgt_nvme::pdu::encode_icreq(&mut buf, true, true, 4);
    session.extend_from_slice(&buf[..n]);
    let sqe = iotgt_nvme::spec::Sqe::zeroed();
    let n = iotgt_nvme::pdu::encode_capsule_cmd(&mut buf, &sqe, false, 512, false);
    session.extend_from_slice(&buf[..n]);
    session.extend_from_slice(&[0xA5; 512]);
    let n = iotgt_nvme::pdu::encode_r2t(&mut buf, 1, 2, 0, 4096, false);
    session.extend_from_slice(&buf[..n]);

    for _ in 0..20_000 {
        let mut mutated = session.clone();
        // 1..=8 random byte mutations.
        for _ in 0..=rng.range(8) {
            let idx = rng.range(mutated.len() as u64) as usize;
            mutated[idx] = rng.byte();
        }
        drive(false, &mutated, &mut rng);
        drive(true, &mutated, &mut rng);
    }
}

/// What every identity must satisfy, parsed or not: no panic; one
/// that parses prints back as the bytes offered and keeps the bounds
/// the module states; the log text of any is bounded and printable.
fn check_identity(offered: &[u8]) -> bool {
    let logged = tls_psk::logged(offered).to_string();
    assert!(
        logged.len() <= tls_psk::LOGGED_MAX + "... (65535 bytes)".len(),
        "{}",
        logged.len()
    );
    assert!(logged.bytes().all(|b| (0x20..0x7f).contains(&b)));
    let Ok(id) = PskIdentity::parse(offered) else {
        return false;
    };
    assert_eq!(id.to_string().as_bytes(), offered);
    assert!(offered.len() <= tls_psk::IDENTITY_MAX);
    assert!(id.version <= 1);
    for nqn in [id.hostnqn, id.subsysnqn] {
        assert!((1..=tls_psk::NQN_MAX).contains(&nqn.len()));
        assert!(!nqn.contains(' '));
    }
    assert_eq!(id.digest.is_some(), id.version == 1);
    if let Some(digest) = id.digest {
        assert!((1..=tls_psk::DIGEST_MAX).contains(&digest.len()));
        assert!(!digest.contains(' '));
    }
    true
}

#[test]
fn random_psk_identities_never_panic() {
    let mut rng = XorShift(0x0123_4567_89AB_CDEF);
    for round in 0..20_000 {
        // Up to past the bound, and now and then as long as TLS allows.
        let len = if round % 500 == 0 {
            65_535
        } else {
            rng.range(600) as usize
        };
        let mut offered: Vec<u8> = (0..len).map(|_| rng.byte()).collect();
        check_identity(&offered);
        // The same bytes behind a valid start get further into the
        // parser.
        let head = b"NVMe1R02 ";
        let n = head.len().min(offered.len());
        offered[..n].copy_from_slice(&head[..n]);
        check_identity(&offered);
    }
}

#[test]
fn mutated_valid_psk_identities_never_panic() {
    let mut rng = XorShift(0xFEED_FACE_0BAD_C0DE);
    let host = "nqn.2014-08.org.nvmexpress:uuid:0a0a0a0a-1111-2222-3333-444444444444";
    let subsys = "nqn.2026-06.io.iotgt:test";
    let digest = "Qf3PT7oV0oVYQ5sBe8vfTYSMiLnUvsmdfO0SJjQHnFjWRSLs1s2LOWB7jMJ4QmXv";
    let longest = "n".repeat(tls_psk::NQN_MAX);
    let valid = [
        format!("NVMe0R01 {host} {subsys}"),
        format!("NVMe1R02 {host} {subsys} {digest}"),
        format!("NVMe1R02 {longest} {longest} {digest}"),
    ];
    for text in &valid {
        assert!(check_identity(text.as_bytes()), "{text}");
    }
    let mut parsed = 0;
    for round in 0..60_000 {
        let mut mutated = valid[round % valid.len()].clone().into_bytes();
        // 1..=4 mutations: a byte changed (often to a printable one, or
        // a space, which moves a field boundary), inserted or removed.
        for _ in 0..=rng.range(4) {
            let idx = rng.range(mutated.len() as u64) as usize;
            let byte = match rng.range(4) {
                0 => rng.byte(),
                1 => b' ',
                _ => 0x20 + (rng.byte() % 0x5f),
            };
            match rng.range(3) {
                0 => mutated[idx] = byte,
                1 => mutated.insert(idx, byte),
                _ => {
                    mutated.remove(idx);
                }
            }
            if mutated.is_empty() {
                break;
            }
        }
        parsed += usize::from(check_identity(&mutated));
    }
    // The mutations reach both sides of the parser.
    assert!(parsed > 1_000 && parsed < 59_000, "{parsed} parsed");
}

#[test]
fn first_bytes_of_any_value_are_classified() {
    let mut rng = XorShift(0x5EED_5EED_5EED_5EED);
    let mut icreq = [0u8; 128];
    iotgt_nvme::pdu::encode_icreq(&mut icreq, false, false, 4);
    let icreq: [u8; tls_psk::FIRST_BYTES] = icreq[..tls_psk::FIRST_BYTES].try_into().unwrap();
    let hello = [0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01];
    assert_eq!(tls_psk::classify(&icreq), FirstBytes::Icreq);
    assert_eq!(tls_psk::classify(&hello), FirstBytes::ClientHello);
    for round in 0..200_000 {
        let mut first = match round % 3 {
            0 => icreq,
            1 => hello,
            _ => [0u8; tls_psk::FIRST_BYTES].map(|_| rng.byte()),
        };
        if round % 3 != 2 {
            // One or two bytes of a valid start changed.
            for _ in 0..=rng.range(2) {
                first[rng.range(8) as usize] = rng.byte();
            }
        }
        // The two kinds differ in the first byte, and each is told by
        // the fields the module names.
        match tls_psk::classify(&first) {
            FirstBytes::Icreq => {
                assert_eq!((first[0], first[2]), (0, 128), "{first:02x?}");
                assert_eq!(first[4..], [128, 0, 0, 0], "{first:02x?}");
            }
            FirstBytes::ClientHello => {
                assert_eq!((first[0], first[1], first[5]), (22, 3, 1), "{first:02x?}");
            }
            FirstBytes::Other => {
                assert!(first != icreq && first != hello, "{first:02x?}");
            }
        }
    }
}
