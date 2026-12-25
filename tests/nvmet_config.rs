//! End-to-end nvmetcli-config compatibility: a target spawned from an
//! nvmetcli-format JSON file (the kernel nvmet save/restore schema)
//! serves exactly what the file says — host ACL, serial number,
//! namespace UUID, and IO through the file-backed namespace.

mod common;

use common::{Client, HOSTNQN, NQN, backing_file, pattern, rw_sqe};
use iotgt_nvme::identify::{IdentifyController, IdentifyNamespace};
use iotgt_nvme::subsystem::TransportType;
use iotgt_nvme::{spec, status};
use zerocopy::{FromBytes, FromZeros};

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

/// Run the binary on `config` with `extra` arguments until it exits,
/// and return its exit status and stderr. A binary that starts and
/// serves never exits, so the wait is bounded and a timeout fails the
/// test with `served`.
fn run_to_exit(
    dir: &std::path::Path,
    config: &std::path::Path,
    extra: &[&str],
    served: &str,
) -> (std::process::ExitStatus, String) {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let mut child = Command::new(env!("CARGO_BIN_EXE_iotgt-nvme"))
        .args(["--transport", "tcp", "--config"])
        .arg(config)
        .arg("--control-socket")
        .arg(dir.join("ctl.sock"))
        .args(extra)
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
            panic!("{served}");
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
    (status, stderr)
}

/// A build without the `tls` feature cannot serve a TLS port, and
/// plaintext would be a silent downgrade: the binary must stop before
/// it serves anything, and say what to fix.
#[cfg(not(feature = "tls"))]
#[test]
fn tls_port_refuses_to_start_without_the_tls_feature() {
    for treq in ["required", "not required"] {
        let dir = tempfile::tempdir().unwrap();
        let config = tls_port_config(dir.path(), treq);
        let (status, stderr) = run_to_exit(
            dir.path(),
            &config,
            &[],
            &format!("treq {treq}: a build without TLS started serving a TLS port"),
        );
        assert!(!status.success(), "exit {status}, stderr: {stderr}");
        assert!(stderr.contains("port 1"), "stderr: {stderr}");
        assert!(stderr.contains("`tls` feature"), "stderr: {stderr}");
    }
}

/// The TLS port of `tls_port_config`, loaded, with the startup checks'
/// environment replaced by `hooks` and PSKs from the keyring `keyring`
/// (the default one when `None`). Loading runs the startup checks of a
/// TLS port, as the binary does before it forks a process per port.
#[cfg(feature = "tls")]
fn tls_target_config(
    dir: &std::path::Path,
    treq: &str,
    hooks: iotgt_nvme::testing::tls::Hooks,
    keyring: Option<&str>,
) -> std::io::Result<iotgt_nvme::TargetConfig> {
    let path = tls_port_config(dir, treq);
    let mut config = iotgt_nvme::config::single_memory("nqn.overridden", 8);
    config.pin_threads = false;
    config.io_threads = 1;
    config.proto.tls_hooks = hooks;
    if let Some(keyring) = keyring {
        config.proto.tls_keyring = keyring.into();
    }
    iotgt_nvme::config::apply_file(&mut config, &path, TransportType::Tcp)?;
    Ok(config)
}

/// Hooks of a machine that can serve a TLS port: kTLS, and a PSK
/// store that needs no keyring.
#[cfg(feature = "tls")]
fn servable() -> iotgt_nvme::testing::tls::Hooks {
    use iotgt_nvme::testing::tls::{Hooks, MemoryPskStore};

    Hooks {
        ktls_probe: Some(|| Ok(())),
        psk_store: Some(std::sync::Arc::new(MemoryPskStore::new())),
        ..Hooks::default()
    }
}

/// What a TLS port that cannot be served is refused with, at both
/// places that check: loading the config file, which is before any
/// port process is forked, and starting the port itself, as a target
/// built without a config file does. `hooks` and `keyring` are the
/// environment that cannot serve it.
#[cfg(feature = "tls")]
fn refusals(
    treq: &str,
    hooks: &iotgt_nvme::testing::tls::Hooks,
    keyring: Option<&str>,
) -> [String; 2] {
    let dir = tempfile::tempdir().unwrap();
    let at_load = tls_target_config(dir.path(), treq, hooks.clone(), keyring)
        .expect_err("a config with a TLS port that cannot be served was loaded")
        .to_string();
    // The refusal names the port.
    assert!(at_load.starts_with("port 1: "), "{treq}: {at_load}");
    let mut config = tls_target_config(dir.path(), treq, servable(), keyring).unwrap();
    config.proto.tls_hooks = hooks.clone();
    let at_start = iotgt_nvme::tcp::spawn_target(config)
        .expect_err("a TLS port that cannot be served started")
        .to_string();
    [at_load, at_start]
}

/// Startup check 2: a TLS port on a kernel that cannot do kTLS is
/// refused, since there is no TLS without it; the message says to load
/// the `tls` module, which a non-root target cannot do itself.
#[cfg(feature = "tls")]
#[test]
fn tls_port_refuses_to_start_when_ktls_is_unavailable() {
    use iotgt_nvme::testing::tls::Hooks;

    for treq in ["required", "not specified", "not required"] {
        let hooks = Hooks {
            // What the probe gets while the module is not loaded.
            ktls_probe: Some(|| Err(std::io::Error::from_raw_os_error(libc::ENOENT))),
            ..servable()
        };
        for err in refusals(treq, &hooks, None) {
            assert!(err.contains("kTLS"), "{treq}: {err}");
            assert!(err.contains("`tls` module"), "{treq}: {err}");
            assert!(err.contains("modprobe tls"), "{treq}: {err}");
        }
    }
}

/// Startup check 3: a TLS port whose PSK keyring cannot be found is
/// refused; the message names the keyring and says what to fix.
#[cfg(feature = "tls")]
#[test]
fn tls_port_refuses_to_start_when_the_keyring_cannot_be_found() {
    use iotgt_nvme::testing::tls::Hooks;

    for treq in ["required", "not required"] {
        let hooks = Hooks {
            ktls_probe: Some(|| Ok(())),
            psk_type_probe: Some(|| Ok(true)),
            ..Hooks::default()
        };
        // The real lookup, of a keyring nobody has.
        for err in refusals(treq, &hooks, Some("iotgt-nvme-test-no-such-keyring")) {
            assert!(
                err.contains("'iotgt-nvme-test-no-such-keyring'"),
                "{treq}: {err}"
            );
            assert!(err.contains("cannot be found"), "{treq}: {err}");
            assert!(err.contains("root"), "{treq}: {err}");
            assert!(err.contains("--tls-keyring"), "{treq}: {err}");
            assert!(err.contains("nvme-keyring"), "{treq}: {err}");
        }
    }
}

/// Startup check 3, the key type: on a kernel without the `psk` key
/// type (the `nvme-keyring` module is not loaded) no PSK can be found,
/// and a search of a keyring does not say so. A TLS port is refused,
/// with the module's name; it is asked about before any keyring is.
#[cfg(feature = "tls")]
#[test]
fn tls_port_refuses_to_start_when_the_psk_key_type_is_missing() {
    use iotgt_nvme::testing::tls::Hooks;

    for treq in ["required", "not required"] {
        let hooks = Hooks {
            ktls_probe: Some(|| Ok(())),
            psk_type_probe: Some(|| Ok(false)),
            ..Hooks::default()
        };
        for err in refusals(treq, &hooks, Some("iotgt-nvme-test-no-such-keyring")) {
            assert!(err.contains("no `psk` key type"), "{treq}: {err}");
            assert!(err.contains("modprobe nvme-keyring"), "{treq}: {err}");
            assert!(
                err.contains("'iotgt-nvme-test-no-such-keyring'"),
                "{treq}: {err}"
            );
            assert!(!err.contains("cannot be found"), "{treq}: {err}");
        }
    }
}

/// The checks belong to TLS ports: a plain port starts on a machine
/// with neither kTLS nor the keyring.
#[cfg(feature = "tls")]
#[test]
fn plain_port_starts_without_ktls_or_a_keyring() {
    use iotgt_nvme::testing::tls::Hooks;

    let mut config = iotgt_nvme::config::single_memory(NQN, 8);
    config.listen = "127.0.0.1:0".parse().unwrap();
    config.pin_threads = false;
    config.io_threads = 1;
    config.proto.tls_keyring = "iotgt-nvme-test-no-such-keyring".into();
    config.proto.tls_hooks = Hooks {
        ktls_probe: Some(|| Err(std::io::Error::from_raw_os_error(libc::ENOENT))),
        ..Hooks::default()
    };
    let addr = iotgt_nvme::tcp::spawn_target(config).expect("a plain port starts");
    Client::handshake(addr, false, false).connect(0, 32, 0xFFFF, 1);
}

/// With kTLS and a PSK store a TLS port starts, and needs no PSK to
/// exist for that. What it then does with a plaintext host follows
/// `treq`: a port that requires TLS closes the connection without an
/// ICResp, and one that does not serves it.
#[cfg(feature = "tls")]
#[test]
fn tls_port_starts_without_any_psk_and_takes_plaintext_only_when_treq_allows() {
    use std::io::Write;
    use std::time::Duration;

    for (treq, plaintext) in [
        ("required", false),
        ("not specified", false),
        ("not required", true),
    ] {
        let dir = tempfile::tempdir().unwrap();
        let config = tls_target_config(dir.path(), treq, servable(), None).unwrap();
        let addr = iotgt_nvme::tcp::spawn_target(config).expect("a TLS port starts");

        let mut stream = std::net::TcpStream::connect(addr).unwrap();
        let mut icreq = [0u8; 128];
        let n = iotgt_nvme::pdu::encode_icreq(&mut icreq, false, false, 4);
        stream.write_all(&icreq[..n]).unwrap();
        stream
            .set_read_timeout(Some(Duration::from_secs(20)))
            .unwrap();
        let mut buf = [0u8; 128];
        match (common::read_some(&mut stream, &mut buf), plaintext) {
            // Closed: a FIN, or a reset because the ICReq was not read.
            (Ok(0), false) => {}
            (Err(e), false) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
            (Ok(n), false) => panic!("treq {treq}: answered with {n} plaintext bytes"),
            (Ok(n), true) if n > 0 => {
                assert_eq!(buf[0], iotgt_nvme::pdu::pdu_type::ICRESP, "treq {treq}");
            }
            (other, _) => panic!("treq {treq}: {other:?}"),
        }
    }
}

/// The binary itself, with nothing replaced: a TLS port whose keyring
/// does not exist never serves. Which check stops it depends on the
/// machine (kTLS first, then the `psk` key type, then the keyring);
/// each way it exits with a message that says what to fix.
#[cfg(feature = "tls")]
#[test]
fn binary_refuses_a_tls_port_it_cannot_serve() {
    let dir = tempfile::tempdir().unwrap();
    let config = tls_port_config(dir.path(), "required");
    let (status, stderr) = run_to_exit(
        dir.path(),
        &config,
        &["--tls-keyring", "iotgt-nvme-test-no-such-keyring"],
        "a TLS port without its keyring started serving",
    );
    assert!(!status.success(), "exit {status}, stderr: {stderr}");
    let no_ktls = stderr.contains("`tls` module");
    let no_keyring =
        stderr.contains("'iotgt-nvme-test-no-such-keyring'") && stderr.contains("--tls-keyring");
    assert!(no_ktls || no_keyring, "stderr: {stderr}");
}

/// A loopback address that no other test of this file listens on. They
/// run at the same time and take ephemeral ports of `127.0.0.1`.
#[cfg(feature = "tls")]
const QUIET_ADDR: std::net::Ipv4Addr = std::net::Ipv4Addr::new(127, 0, 0, 2);

/// A free TCP port of [`QUIET_ADDR`]: bound once and released, for a
/// config that must name its port. The socket never listens: a child
/// that another test forks meanwhile holds a copy of it until its exec,
/// and a copy that listens takes connections after the release.
#[cfg(feature = "tls")]
fn free_port() -> u16 {
    let socket = tokio::net::TcpSocket::new_v4().unwrap();
    socket.bind((QUIET_ADDR, 0).into()).unwrap();
    socket.local_addr().unwrap().port()
}

/// A target is served by one process per port. A TLS port that cannot
/// be served must stop all of them before any port serves: here a
/// plain port, which is the first port and so the foreground process,
/// beside a TLS port whose keyring does not exist. The binary exits
/// with the message, and the plain port never takes a connection.
#[cfg(feature = "tls")]
#[test]
fn binary_refuses_every_port_when_one_tls_port_cannot_be_served() {
    use std::io::Read;
    use std::process::{Command, Stdio};
    use std::time::{Duration, Instant};

    let dir = tempfile::tempdir().unwrap();
    let disk = backing_file(dir.path(), "ns1.img");
    let plain = free_port();
    let json = format!(
        r#"{{
          "ports": [
            {{ "addr": {{ "adrfam": "ipv4", "traddr": "{QUIET_ADDR}", "trsvcid": "{plain}",
                          "trtype": "tcp" }},
               "portid": 1, "subsystems": [ "{NQN}" ] }},
            {{ "addr": {{ "adrfam": "ipv4", "traddr": "127.0.0.1", "trsvcid": "0",
                          "trtype": "tcp", "treq": "required", "tsas": "tls1.3" }},
               "portid": 2, "subsystems": [ "{NQN}" ] }}
          ],
          "subsystems": [
            {{ "attr": {{ "allow_any_host": "1" }},
               "namespaces": [ {{ "device": {{ "path": "{}" }}, "enable": 1, "nsid": 1 }} ],
               "nqn": "{NQN}" }}
          ]
        }}"#,
        disk.display()
    );
    let config = dir.path().join("config.json");
    std::fs::write(&config, json).unwrap();

    let mut child = Command::new(env!("CARGO_BIN_EXE_iotgt-nvme"))
        .args(["--transport", "tcp", "--config"])
        .arg(&config)
        .arg("--control-socket")
        .arg(dir.path().join("ctl.sock"))
        .args(["--tls-keyring", "iotgt-nvme-test-no-such-keyring"])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    // Until the binary has exited, and once more after: the plain port
    // must refuse every connection.
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut exited: Option<std::process::ExitStatus> = None;
    loop {
        let serving = std::net::TcpStream::connect((QUIET_ADDR, plain)).is_ok();
        if serving || Instant::now() > deadline {
            child.kill().unwrap();
            child.wait().unwrap();
            assert!(
                !serving,
                "the plain port took a connection beside a TLS port that cannot be served"
            );
            panic!("the binary did not exit");
        }
        if let Some(status) = exited {
            break assert!(!status.success(), "exit {status}");
        }
        exited = child.try_wait().unwrap();
        std::thread::sleep(Duration::from_millis(20));
    }
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    // Which check stops it depends on the machine: kTLS, the `psk` key
    // type, then the keyring. Each names the TLS port and what to fix.
    assert!(stderr.contains("port 2: "), "stderr: {stderr}");
    let no_ktls = stderr.contains("`tls` module");
    let no_keyring =
        stderr.contains("'iotgt-nvme-test-no-such-keyring'") && stderr.contains("--tls-keyring");
    assert!(no_ktls || no_keyring, "stderr: {stderr}");
    assert!(!stderr.contains("listening on"), "stderr: {stderr}");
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
               "attr": {{ "allow_any_host": "0", "serial": "SN1234",
                          "cntlid_min": "100", "cntlid_max": "199" }},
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
    assert!((100..=199).contains(&cntlid), "cntlid {cntlid}");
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

/// `ana_groups` and `ana_grpid` of a file reach the IO path and Identify.
/// The port does not list group 3.
#[test]
fn ana_groups_of_the_file_are_served() {
    let dir = tempfile::tempdir().unwrap();
    let namespaces: Vec<String> = (1..=3)
        .map(|n| {
            let disk = backing_file(dir.path(), &format!("ns{n}.img"));
            format!(
                r#"{{ "device": {{ "path": "{}" }}, "enable": 1, "nsid": {n}, "ana_grpid": {n} }}"#,
                disk.display()
            )
        })
        .collect();
    let json = format!(
        r#"{{
          "ports": [
            {{ "addr": {{ "adrfam": "ipv4", "traddr": "127.0.0.1", "trsvcid": "0",
                          "trtype": "tcp" }},
               "ana_groups": [ {{ "ana": {{ "state": "non-optimized" }}, "grpid": 1 }},
                               {{ "ana": {{ "state": "persistent-loss" }}, "grpid": 2 }} ],
               "portid": 1, "subsystems": [ "{NQN}" ] }}
          ],
          "subsystems": [
            {{ "attr": {{ "allow_any_host": "1" }}, "namespaces": [ {} ], "nqn": "{NQN}" }}
          ]
        }}"#,
        namespaces.join(", ")
    );
    let path = dir.path().join("config.json");
    std::fs::write(&path, json).unwrap();
    let mut config = iotgt_nvme::config::single_memory("nqn.overridden", 8);
    config.pin_threads = false;
    config.io_threads = 1;
    iotgt_nvme::config::apply_file(&mut config, &path, TransportType::Tcp).unwrap();
    let addr = iotgt_nvme::tcp::spawn_target(config).expect("target start");

    let mut admin = Client::handshake(addr, false, false);
    let cntlid = admin.connect(0, 32, 0xFFFF, 1);
    admin.enable_controller(2);
    let mut io = Client::handshake(addr, false, false);
    io.connect(1, 32, cntlid, 1);
    for (nsid, code) in [(1, status::SUCCESS), (2, 0x301), (3, 0x302)] {
        let id = admin.identify(spec::cns::NAMESPACE, nsid, 3);
        let id = IdentifyNamespace::read_from_bytes(&id).expect("identify namespace");
        assert_eq!(id.anagrpid.get(), nsid);
        let mut sqe = spec::Sqe::new_zeroed();
        sqe.opcode = spec::io_opcode::FLUSH;
        sqe.flags = spec::CMD_FLAGS_SGL_METABUF;
        sqe.nsid.set(nsid);
        io.send_capsule(&sqe, &[]);
        assert_eq!(io.recv_response().status.get() >> 1, code, "nsid {nsid}");
    }
}
