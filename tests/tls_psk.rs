//! The parsers of what a TLS port reads before a handshake
//! (`tls_psk`): the first 8 bytes of a connection and the PSK identity.
//! The module is a codec module, built without the `tls` feature too,
//! so these run in every build.

use iotgt_nvme::tls_psk::{
    DIGEST_MAX, FirstBytes, IDENTITY_MAX, IdentityError, LOGGED_MAX, NQN_MAX, PskHash, PskIdentity,
    classify, logged,
};

#[test]
fn an_encoded_icreq_is_an_icreq() {
    // Whatever digests the host asks for, as the codec encodes it.
    for (hdgst, ddgst) in [(false, false), (true, true)] {
        let mut pdu = [0u8; 128];
        let n = iotgt_nvme::pdu::encode_icreq(&mut pdu, hdgst, ddgst, 4);
        assert_eq!(n, 128);
        let first: [u8; 8] = pdu[..8].try_into().unwrap();
        assert_eq!(classify(&first), FirstBytes::Icreq);
    }
    // The bytes of the Linux host's ICReq header (spike record 3.9).
    assert_eq!(
        classify(&[0x00, 0x00, 0x80, 0x00, 0x80, 0x00, 0x00, 0x00]),
        FirstBytes::Icreq
    );
}

#[test]
fn a_client_hello_record_is_a_client_hello() {
    // tlshd and OpenSSL: record version 3.1, any record length.
    assert_eq!(
        classify(&[0x16, 0x03, 0x01, 0x02, 0x00, 0x01, 0x00, 0x01]),
        FirstBytes::ClientHello
    );
    // Record version 3.3, as some stacks send.
    assert_eq!(
        classify(&[0x16, 0x03, 0x03, 0x00, 0xf4, 0x01, 0x00, 0x00]),
        FirstBytes::ClientHello
    );
}

#[test]
fn anything_else_is_other() {
    for first in [
        [0xff; 8],
        [0x00; 8],
        // An ICReq with another header length, or another PDU length.
        [0x00, 0x00, 0x40, 0x00, 0x80, 0x00, 0x00, 0x00],
        [0x00, 0x00, 0x80, 0x00, 0x81, 0x00, 0x00, 0x00],
        [0x00, 0x00, 0x80, 0x00, 0x80, 0x00, 0x00, 0x01],
        // Another PDU type with ICReq's lengths.
        [0x04, 0x00, 0x80, 0x00, 0x80, 0x00, 0x00, 0x00],
        // A TLS record that is not a handshake record (alert,
        // application data), SSL 2, a handshake that is not a
        // ClientHello (ServerHello).
        [0x15, 0x03, 0x03, 0x00, 0x02, 0x01, 0x00, 0x00],
        [0x17, 0x03, 0x03, 0x00, 0x20, 0x01, 0x00, 0x00],
        [0x16, 0x02, 0x00, 0x00, 0x20, 0x01, 0x00, 0x00],
        [0x16, 0x03, 0x03, 0x00, 0x20, 0x02, 0x00, 0x00],
        // "GET / HT"
        *b"GET / HT",
    ] {
        assert_eq!(classify(&first), FirstBytes::Other, "{first:02x?}");
    }
}

const HOST: &str = "nqn.2014-08.org.nvmexpress:uuid:0a0a0a0a-1111-2222-3333-444444444444";
const SUBSYS: &str = "nqn.2026-06.io.iotgt:test";

#[test]
fn version_0_identity_has_two_nqns_and_no_digest() {
    let text = format!("NVMe0R01 {HOST} {SUBSYS}");
    let id = PskIdentity::parse(text.as_bytes()).unwrap();
    assert_eq!(id.version, 0);
    assert_eq!(id.hash, PskHash::Sha256);
    assert_eq!(id.hostnqn, HOST);
    assert_eq!(id.subsysnqn, SUBSYS);
    assert_eq!(id.digest, None);
}

#[test]
fn version_1_identity_ends_in_the_digest() {
    // The shape `nvme gen-tls-key --identity=1 --hmac=2` prints.
    let digest = "Qf3PT7oV0oVYQ5sBe8vfTYSMiLnUvsmdfO0SJjQHnFjWRSLs1s2LOWB7jMJ4QmXv";
    let text = format!("NVMe1R02 {HOST} {SUBSYS} {digest}");
    let id = PskIdentity::parse(text.as_bytes()).unwrap();
    assert_eq!(id.version, 1);
    assert_eq!(id.hash, PskHash::Sha384);
    assert_eq!(id.hostnqn, HOST);
    assert_eq!(id.subsysnqn, SUBSYS);
    assert_eq!(id.digest, Some(digest));
}

fn refused(text: &str) -> IdentityError {
    PskIdentity::parse(text.as_bytes()).expect_err(text)
}

#[test]
fn unknown_versions_are_refused() {
    assert_eq!(
        refused(&format!("NVMe2R01 {HOST} {SUBSYS} d")),
        IdentityError::UnknownVersion
    );
    assert_eq!(
        refused(&format!("NVMe9R01 {HOST} {SUBSYS}")),
        IdentityError::UnknownVersion
    );
}

#[test]
fn unknown_hash_ids_are_refused() {
    for hash in ["00", "03", "99"] {
        assert_eq!(
            refused(&format!("NVMe0R{hash} {HOST} {SUBSYS}")),
            IdentityError::UnknownHash,
            "{hash}"
        );
    }
}

#[test]
fn a_generated_identity_parses_and_says_so() {
    // What the Linux host offers after `nvme connect --concat`.
    let digest = "OldoKuTfKddMuyCznAZojkWD7P4D9/AtzDzLimtOxqI=";
    let text = format!("NVMe1G01 {HOST} {SUBSYS} {digest}");
    let id = PskIdentity::parse(text.as_bytes()).unwrap();
    assert!(id.generated);
    assert_eq!((id.version, id.hash), (1, PskHash::Sha256));
    assert_eq!((id.hostnqn, id.subsysnqn), (HOST, SUBSYS));
    assert_eq!(id.digest, Some(digest));
    assert_eq!(id.to_string(), text);
    // A retained identity is not one.
    let text = format!("NVMe1R01 {HOST} {SUBSYS} {digest}");
    let id = PskIdentity::parse(text.as_bytes()).unwrap();
    assert!(!id.generated);
    assert_eq!(id.to_string(), text);
}

#[test]
fn malformed_identities_are_refused() {
    let long = "n".repeat(224);
    for text in [
        String::new(),
        "NVMe".into(),
        "NVMe0R01".into(),
        "NVMe0R01 ".into(),
        format!("NVMe0R01 {HOST}"),
        format!("NVMe0R01 {HOST} "),
        format!("NVMe0R01  {SUBSYS}"),
        format!("nvme0R01 {HOST} {SUBSYS}"),
        format!("NVMe0X01 {HOST} {SUBSYS}"),
        format!("NVMe0R1 {HOST} {SUBSYS}"),
        format!("NVMe0R0a {HOST} {SUBSYS}"),
        format!("NVMexR01 {HOST} {SUBSYS}"),
        format!("NVMe0R01{HOST} {SUBSYS}"),
        // A digest belongs to version 1 only, and version 1 needs it.
        format!("NVMe0R01 {HOST} {SUBSYS} digest"),
        format!("NVMe1R01 {HOST} {SUBSYS}"),
        format!("NVMe1R01 {HOST} {SUBSYS} "),
        format!("NVMe1R01 {HOST} {SUBSYS} digest extra"),
        format!("NVMe0R01 {long} {SUBSYS}"),
        format!("NVMe0R01 {HOST} {long}"),
    ] {
        assert_eq!(refused(&text), IdentityError::Malformed, "{text:?}");
    }
}

#[test]
fn bytes_outside_printable_ascii_are_refused() {
    for bytes in [
        &b"NVMe0R01 host\0 subsys"[..],
        b"NVMe0R01 host\n subsys",
        b"NVMe0R01 h\xc3\xb6st subsys",
        b"NVMe0R01 h\xffst subsys",
    ] {
        assert_eq!(
            PskIdentity::parse(bytes).unwrap_err(),
            IdentityError::Malformed
        );
    }
}

#[test]
fn the_longest_nqns_parse() {
    let nqn = "n".repeat(223);
    let text = format!("NVMe0R02 {nqn} {nqn}");
    let id = PskIdentity::parse(text.as_bytes()).unwrap();
    assert_eq!(id.hostnqn.len(), 223);
    assert_eq!(id.subsysnqn.len(), 223);
}

#[test]
fn the_longest_identity_parses_and_a_longer_one_does_not() {
    let nqn = "n".repeat(NQN_MAX);
    let digest = "d".repeat(DIGEST_MAX);
    let longest = format!("NVMe1R02 {nqn} {nqn} {digest}");
    assert_eq!(longest.len(), IDENTITY_MAX);
    let id = PskIdentity::parse(longest.as_bytes()).unwrap();
    assert_eq!(id.digest, Some(digest.as_str()));
    // One more byte of digest.
    assert_eq!(refused(&format!("{longest}d")), IdentityError::Malformed);
    // A digest as long as a TLS identity can be.
    let huge = format!("NVMe1R02 {HOST} {SUBSYS} {}", "d".repeat(60_000));
    assert_eq!(refused(&huge), IdentityError::Malformed);
    // Too long is refused before anything else is looked at.
    let unknown_version = format!("NVMe2R01 {HOST} {SUBSYS} {}", "d".repeat(600));
    assert_eq!(refused(&unknown_version), IdentityError::Malformed);
}

#[test]
fn a_parsed_identity_prints_as_it_was_offered() {
    for text in [
        format!("NVMe0R01 {HOST} {SUBSYS}"),
        format!("NVMe1R02 {HOST} {SUBSYS} digest"),
    ] {
        let id = PskIdentity::parse(text.as_bytes()).unwrap();
        assert_eq!(id.to_string(), text);
    }
}

#[test]
fn identity_log_text_is_bounded_and_printable() {
    // A short identity is shown whole.
    let short = format!("NVMe0R01 {HOST} {SUBSYS}");
    assert_eq!(logged(short.as_bytes()).to_string(), short);
    // Bytes that are not printable are escaped.
    assert_eq!(logged(b"a\n\0\xff").to_string(), "a\\n\\x00\\xff");
    // Whatever the peer sent, the text has a fixed bound and says
    // how much there was.
    for bytes in [vec![0xffu8; 65_535], vec![b'a'; 65_535], vec![b'\n'; 300]] {
        let text = logged(&bytes).to_string();
        let (shown, rest) = text.split_once("...").expect("cut");
        assert!(shown.len() <= LOGGED_MAX, "{}", shown.len());
        assert_eq!(rest, format!(" ({} bytes)", bytes.len()));
        assert!(text.bytes().all(|b| (0x20..0x7f).contains(&b)));
    }
    // Exactly at the bound nothing is cut.
    let exact = "a".repeat(LOGGED_MAX);
    assert_eq!(logged(exact.as_bytes()).to_string(), exact);
}
