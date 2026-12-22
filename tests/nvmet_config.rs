//! End-to-end nvmetcli-config compatibility: a target spawned from an
//! nvmetcli-format JSON file (the kernel nvmet save/restore schema)
//! serves exactly what the file says — host ACL, serial number,
//! namespace UUID, and IO through the file-backed namespace.

mod common;

use common::{Client, HOSTNQN, NQN, backing_file, pattern, rw_sqe};
use iotgt_nvme::identify::{IdentifyController, IdentifyNamespace};
use iotgt_nvme::subsystem::TransportType;
use iotgt_nvme::{spec, status};
use zerocopy::FromBytes;

const UUID: &str = "00112233-4455-6677-8899-aabbccddeeff";
const UUID_BYTES: [u8; 16] = [
    0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff,
];

/// Write a servable config (a real backing file, an ephemeral port)
/// whose only tcp port has `tsas` = `tls1.3` and the given `treq`.
fn tls_port_config(dir: &std::path::Path, treq: &str) -> std::path::PathBuf {
    let disk = backing_file(dir, "ns1.img");
    let json = format!(
        r#"{{
          "ports": [
            {{ "addr": {{ "adrfam": "ipv4", "traddr": "127.0.0.1", "trsvcid": "0",
                          "trtype": "tcp", "treq": "{treq}", "tsas": "tls1.3" }},
               "portid": 1, "subsystems": [ "{NQN}" ] }}
          ],
          "subsystems": [
            {{ "attr": {{ "allow_any_host": "1" }},
               "namespaces": [ {{ "device": {{ "path": "{}" }}, "enable": 1, "nsid": 1 }} ],
               "nqn": "{NQN}" }}
          ]
        }}"#,
        disk.display()
    );
    let config = dir.join("config.json");
    std::fs::write(&config, json).unwrap();
    config
}

/// A build without the `tls` feature cannot serve a TLS port, and
/// plaintext would be a silent downgrade: the binary must stop before
/// it serves anything, and say what to fix. Without the check the
/// target starts and serves forever, so the wait is bounded and a
/// timeout fails the test.
#[cfg(not(feature = "tls"))]
#[test]
fn tls_port_refuses_to_start_without_the_tls_feature() {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    for treq in ["required", "not required"] {
        let dir = tempfile::tempdir().unwrap();
        let config = tls_port_config(dir.path(), treq);
        let mut child = Command::new(env!("CARGO_BIN_EXE_iotgt-nvme"))
            .args(["--transport", "tcp", "--config"])
            .arg(&config)
            .arg("--control-socket")
            .arg(dir.path().join("ctl.sock"))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() > deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("treq {treq}: a build without TLS started serving a TLS port");
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let mut stderr = String::new();
        child
            .stderr
            .take()
            .unwrap()
            .read_to_string(&mut stderr)
            .unwrap();
        assert!(!status.success(), "exit {status}, stderr: {stderr}");
        assert!(stderr.contains("port 1"), "stderr: {stderr}");
        assert!(stderr.contains("`tls` feature"), "stderr: {stderr}");
    }
}

/// With the `tls` feature a TLS port loads and starts. Until the TLS
/// handshake is served, no connection to it may be answered in
/// plaintext, whether the port also takes plaintext or not: the host's
/// ICReq gets a close, never an ICResp.
#[cfg(feature = "tls")]
#[test]
fn tls_port_starts_and_never_answers_in_plaintext() {
    use std::io::{Read, Write};
    use std::time::Duration;

    for treq in ["required", "not specified", "not required"] {
        let dir = tempfile::tempdir().unwrap();
        let path = tls_port_config(dir.path(), treq);
        let mut config = iotgt_nvme::config::single_memory("nqn.overridden", 8);
        config.pin_threads = false;
        config.io_threads = 1;
        iotgt_nvme::config::apply_file(&mut config, &path, TransportType::Tcp).unwrap();
        let addr = iotgt_nvme::tcp::spawn_target(config).expect("a TLS port starts");

        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        let mut icreq = [0u8; 128];
        let n = iotgt_nvme::pdu::encode_icreq(&mut icreq, false, false, 4);
        stream.write_all(&icreq[..n]).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(10)))
            .unwrap();
        let mut buf = [0u8; 128];
        match stream.read(&mut buf) {
            // Closed: a FIN, or a reset because the ICReq was not read.
            Ok(0) => {}
            Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            Ok(n) => panic!("treq {treq}: a TLS port answered with {n} plaintext bytes"),
            Err(e) => panic!("treq {treq}: the connection was not closed: {e}"),
        }
    }
}

#[test]
fn nvmetcli_config_end_to_end() {
    let dir = tempfile::tempdir().unwrap();
    let disk = backing_file(dir.path(), "ns1.img");

    // The shape `nvmetcli save` writes (trsvcid 0 = ephemeral port,
    // for test isolation).
    let json = format!(
        r#"{{
          "hosts": [ {{ "nqn": "{HOSTNQN}" }} ],
          "ports": [
            {{ "addr": {{ "adrfam": "ipv4", "traddr": "127.0.0.1",
                          "treq": "not specified", "trsvcid": "0", "trtype": "tcp" }},
               "portid": 1, "referrals": [], "subsystems": [ "{NQN}" ] }}
          ],
          "subsystems": [
            {{ "allowed_hosts": [ "{HOSTNQN}" ],
               "attr": {{ "allow_any_host": "0", "serial": "SN1234" }},
               "namespaces": [
                 {{ "device": {{ "path": "{}", "uuid": "{UUID}" }},
                    "enable": 1, "nsid": 1 }}
               ],
               "nqn": "{NQN}" }}
          ]
        }}"#,
        disk.display()
    );
    let path = dir.path().join("config.json");
    std::fs::write(&path, json).unwrap();

    // Flags-then-overlay, as main() composes it: the file replaces the
    // target model, engine settings stay.
    let mut config = iotgt_nvme::config::single_memory("nqn.overridden", 8);
    config.pin_threads = false;
    config.io_threads = 1;
    iotgt_nvme::config::apply_file(&mut config, &path, TransportType::Tcp).unwrap();
    let addr = iotgt_nvme::tcp::spawn_target(config).expect("target start");

    // The file's ACL admits this hostnqn (allow_any_host is off).
    let mut admin = Client::handshake(addr, false, false);
    let cntlid = admin.connect(0, 32, 0xFFFF, 1);
    admin.enable_controller(2);

    // Identity flows from the file: serial, then the namespace UUID in
    // the descriptor list (NIDT 3, NIDL 16).
    let ctrl = admin.identify(spec::cns::CONTROLLER, 0, 3);
    let ctrl = IdentifyController::read_from_bytes(&ctrl).expect("identify controller");
    assert_eq!(&ctrl.sn[..6], b"SN1234");
    let desc = admin.identify(spec::cns::NS_DESC_LIST, 1, 4);
    assert_eq!(desc[0], 3, "NIDT: UUID");
    assert_eq!(desc[1], 16, "NIDL");
    assert_eq!(desc[4..20], UUID_BYTES);

    // The LBA size is probed from the backing file's filesystem (512 B on
    // a 512e disk, 4 KiB on btrfs), so size the IO from Identify Namespace
    // as a host does rather than assuming 512 B.
    let ns = admin.identify(spec::cns::NAMESPACE, 1, 5);
    let ns = IdentifyNamespace::read_from_bytes(&ns).expect("identify namespace");
    let lbads = ns.lbaf[usize::from(ns.flbas & 0xF)].lbads;
    let nlb0 = u16::try_from((4096u32 >> lbads) - 1).unwrap();

    // IO round-trips through the file-backed namespace.
    let mut io = Client::handshake(addr, false, false);
    io.connect(1, 32, cntlid, 1);
    let data = pattern(4096, 0x5a);
    let mut sqe = rw_sqe(spec::io_opcode::WRITE, 2, 0, nlb0, 4096, false);
    sqe.nsid.set(1);
    io.send_capsule(&sqe, &data);
    assert_eq!(io.recv_response().status.get() >> 1, status::SUCCESS);
    let mut sqe = rw_sqe(spec::io_opcode::READ, 3, 0, nlb0, 4096, true);
    sqe.nsid.set(1);
    io.send_capsule(&sqe, &[]);
    let (_, payload) = io.recv_pdu();
    assert_eq!(io.recv_response().status.get() >> 1, status::SUCCESS);
    assert_eq!(payload, data);
}
