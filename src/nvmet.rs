//! The JSON configuration schema: kernel nvmet's, as written by
//! `nvmetcli save` and restored by `nvmetcli restore`.
//!
//! That format serializes the nvmet configfs tree — top-level
//! `hosts`/`ports`/`subsystems` arrays whose attribute groups (`attr`,
//! `addr`, `device`, …) hold string-typed configfs attributes — so an
//! existing `/etc/nvmet/config.json` drives iotgt unchanged. The file
//! supplies only the target model (listen address, subsystems, host
//! ACLs, namespaces); engine tuning stays with the CLI flags, the way
//! configfs and module parameters split in the kernel.
//!
//! Attributes with no iotgt counterpart (`param`, `ana_groups`,
//! `referrals`, PI/cntlid tuning, …) are accepted and ignored, like
//! nvmetcli's own error-skipping restore. Security settings are the
//! exception: ignoring a port's request for a secure channel
//! (`addr.treq`, `addr.tsas`) would serve it in plaintext, and ignoring
//! a host's DH-HMAC-CHAP key (`hosts[].dhchap`) would admit the host
//! without authentication, so such a port or subsystem is refused
//! instead.

use std::collections::BTreeMap;
use std::net::SocketAddr;

use crate::subsystem::TransportType;
use serde::Deserialize;

use iotgt::control::config::BackendConfig;

use crate::config::{NamespaceConfig, SubsystemConfig};

/// The target model one port yields: its listen address and exported
/// subsystems. A config may define several ports for a fabric; each is
/// served by its own process (one process = one port).
#[derive(Debug)]
pub struct NvmetTarget {
    /// The port's configfs id (unique per config; names derived
    /// per-port resources such as the control socket).
    pub portid: u16,
    /// `addr.traddr:addr.trsvcid` of the port.
    pub listen: SocketAddr,
    /// The subsystems the port exports. A subsystem exported on
    /// several ports is instantiated independently by each port's
    /// process.
    pub subsystems: Vec<SubsystemConfig>,
}

/// Load and validate a config file: one [`NvmetTarget`] per port
/// serving `trtype`, sorted by portid. Errors if the file defines none.
pub fn load(path: &std::path::Path, trtype: TransportType) -> Result<Vec<NvmetTarget>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    from_str(&text, trtype).map_err(|e| format!("{}: {e}", path.display()))
}

#[derive(Deserialize)]
struct NvmetConfig {
    #[serde(default)]
    ports: Vec<Port>,
    #[serde(default)]
    subsystems: Vec<Subsystem>,
    /// Read only for DH-HMAC-CHAP keys: `allowed_hosts` entries carry
    /// the host NQNs the ACL needs.
    #[serde(default)]
    hosts: Vec<Host>,
}

/// A `hosts` entry. nvmetcli 0.8 saves only the NQN; a dump with the
/// `dhchap` attribute group also holds configfs `dhchap_key`,
/// `dhchap_ctrl_key`, `dhchap_hash` and `dhchap_dhgroup` under it.
#[derive(Deserialize)]
struct Host {
    #[serde(default)]
    nqn: String,
    #[serde(default)]
    dhchap: BTreeMap<String, String>,
}

impl Host {
    /// Whether the host has a DH-HMAC-CHAP secret. Kernel nvmet
    /// challenges a host with `key`; a lone `ctrl_key` counts too,
    /// since it asks for bidirectional authentication. `hash` and
    /// `dhgroup` always show a default, so on their own they ask for
    /// nothing. configfs shows an unset key as empty.
    fn has_dhchap_key(&self) -> bool {
        ["key", "ctrl_key"]
            .into_iter()
            .any(|k| self.dhchap.get(k).is_some_and(|v| !v.trim().is_empty()))
    }
}

/// Refuse a subsystem that kernel nvmet would make a host authenticate
/// to: one that does not allow any host and links a host with a
/// DH-HMAC-CHAP key (`nvmet_setup_auth`). iotgt has no in-band
/// authentication, so admitting that host on the ACL alone would be a
/// silent downgrade.
fn check_host_auth(subsys: &SubsystemConfig, hosts: &[Host]) -> Result<(), String> {
    if subsys.allow_any_host {
        return Ok(());
    }
    let keyed = subsys
        .allowed_hosts
        .iter()
        .find(|nqn| hosts.iter().any(|h| &h.nqn == *nqn && h.has_dhchap_key()));
    match keyed {
        Some(nqn) => Err(format!(
            "subsystem '{}': host '{nqn}' has a DH-HMAC-CHAP key, \
             and iotgt does not support in-band authentication",
            subsys.nqn
        )),
        None => Ok(()),
    }
}

#[derive(Deserialize)]
struct Port {
    addr: Addr,
    #[serde(default)]
    portid: u16,
    #[serde(default)]
    subsystems: Vec<String>,
}

#[derive(Deserialize)]
struct Addr {
    #[serde(default)]
    traddr: String,
    #[serde(default)]
    trsvcid: String,
    #[serde(default)]
    trtype: String,
    /// Secure-channel requirement (configfs `addr_treq`).
    #[serde(default)]
    treq: String,
    /// Transport-specific address subtype (configfs `addr_tsas`): the
    /// security type on TCP, the QP type on RDMA.
    #[serde(default)]
    tsas: String,
}

impl Addr {
    /// Refuse a port that asks for a secure channel. iotgt has no TLS
    /// or in-band authentication, so serving the port in plaintext
    /// would be a silent downgrade. A value kernel nvmet would not
    /// write is refused too: a security setting that cannot be read
    /// must not be taken as "nothing asked". An empty value is what
    /// configfs shows when nothing is set.
    fn check_security(&self, portid: u16) -> Result<(), String> {
        if self.trtype == "tcp" {
            match self.tsas.as_str() {
                "" | "none" => {}
                "tls1.3" => {
                    return Err(format!(
                        "port {portid}: tsas 'tls1.3' asks for TLS, which iotgt does not support"
                    ));
                }
                other => {
                    return Err(format!(
                        "port {portid}: unrecognized tsas '{other}' (expected 'none' or 'tls1.3')"
                    ));
                }
            }
        }
        match self.treq.as_str() {
            "" | "not specified" | "not required" => Ok(()),
            "required" => Err(format!(
                "port {portid}: treq 'required' asks for a secure channel, which iotgt does not support"
            )),
            other => Err(format!(
                "port {portid}: unrecognized treq '{other}' \
                 (expected 'not specified', 'required' or 'not required')"
            )),
        }
    }
}

#[derive(Deserialize)]
struct Subsystem {
    nqn: String,
    #[serde(default)]
    attr: BTreeMap<String, String>,
    #[serde(default)]
    allowed_hosts: Vec<String>,
    #[serde(default)]
    namespaces: Vec<Namespace>,
}

#[derive(Deserialize)]
struct Namespace {
    nsid: u32,
    #[serde(default)]
    device: BTreeMap<String, String>,
    #[serde(default = "default_enable")]
    enable: u8,
}

fn default_enable() -> u8 {
    1
}

fn from_str(text: &str, trtype: TransportType) -> Result<Vec<NvmetTarget>, String> {
    let config: NvmetConfig = serde_json::from_str(text).map_err(|e| e.to_string())?;
    let want = match trtype {
        TransportType::Tcp => "tcp",
        TransportType::Rdma => "rdma",
    };
    let mut ports: Vec<&Port> = config
        .ports
        .iter()
        .filter(|p| p.addr.trtype == want)
        .collect();
    if ports.is_empty() {
        return Err(format!("nvmet config has no {want} port"));
    }
    // Deterministic serving order, and unique ids for the per-port
    // resources (control socket) derived from portid.
    ports.sort_by_key(|p| p.portid);
    if ports.windows(2).any(|w| w[0].portid == w[1].portid) {
        return Err(format!("duplicate {want} portid in nvmet config"));
    }
    let mut targets = Vec::new();
    for port in ports {
        port.addr.check_security(port.portid)?;
        // SocketAddr's Display owns the IPv6 bracketing.
        let ip: std::net::IpAddr = port
            .addr
            .traddr
            .parse()
            .map_err(|_| format!("port traddr '{}' is not an IP address", port.addr.traddr))?;
        let svc: u16 =
            port.addr.trsvcid.parse().map_err(|_| {
                format!("port trsvcid '{}' is not a port number", port.addr.trsvcid)
            })?;
        // Only subsystems exported on the port are reachable (in
        // configfs, the port holds symlinks to them).
        let mut subsystems = Vec::new();
        for nqn in &port.subsystems {
            let Some(subsys) = config.subsystems.iter().find(|s| &s.nqn == nqn) else {
                return Err(format!("port exports undefined subsystem '{nqn}'"));
            };
            let subsys = subsys.to_config()?;
            check_host_auth(&subsys, &config.hosts)?;
            subsystems.push(subsys);
        }
        crate::config::validate_subsystems(&subsystems)?;
        targets.push(NvmetTarget {
            portid: port.portid,
            listen: SocketAddr::new(ip, svc),
            subsystems,
        });
    }
    Ok(targets)
}

impl Subsystem {
    fn to_config(&self) -> Result<SubsystemConfig, String> {
        let mut namespaces = Vec::new();
        for ns in &self.namespaces {
            // Kernel semantics: a disabled namespace exists in configfs
            // but is invisible to hosts.
            if ns.enable == 0 {
                continue;
            }
            let Some(path) = ns.device.get("path") else {
                return Err(format!("{}: nsid {}: no device path", self.nqn, ns.nsid));
            };
            // nguid has no iotgt counterpart and is not conflated.
            let uuid = match ns.device.get("uuid") {
                Some(text) => Some(crate::subsystem::parse_uuid(text).ok_or_else(|| {
                    format!(
                        "{}: nsid {}: device uuid '{text}' is not a hyphenated UUID",
                        self.nqn, ns.nsid
                    )
                })?),
                None => None,
            };
            namespaces.push(NamespaceConfig {
                nsid: ns.nsid,
                backend: BackendConfig::File { path: path.into() },
                uuid,
            });
        }
        Ok(SubsystemConfig {
            nqn: self.nqn.clone(),
            serial: self
                .attr
                .get("serial")
                .cloned()
                .unwrap_or_else(crate::config::default_serial),
            model: self
                .attr
                .get("model")
                .cloned()
                .unwrap_or_else(crate::config::default_model),
            // Kernel default: deny unless listed.
            allow_any_host: self.attr.get("allow_any_host").is_some_and(|v| v == "1"),
            allowed_hosts: self.allowed_hosts.clone(),
            namespaces,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Parse a document expected to define exactly one `trtype` port.
    fn parse(json: &str, trtype: TransportType) -> Result<NvmetTarget, String> {
        from_str(json, trtype).map(|mut targets| {
            assert_eq!(targets.len(), 1, "single-port doc");
            targets.remove(0)
        })
    }

    /// A one-tcp-port document exporting "nqn.a"; each test supplies
    /// only its distinguishing subsystems array.
    fn tcp_doc(subsystems: &str) -> String {
        format!(
            r#"{{ "ports": [ {{ "addr": {{ "traddr": "127.0.0.1", "trsvcid": "4420",
                              "trtype": "tcp" }}, "subsystems": [ "nqn.a" ] }} ],
                 "subsystems": {subsystems} }}"#
        )
    }

    /// A full `nvmetcli save`-shaped document — every field the kernel
    /// dumps for an rdma port (attr groups, portid, referrals, treq).
    const RDMA_EXAMPLE: &str = r#"{
      "hosts": [ { "nqn": "nqn.2014-08.org.nvmexpress:uuid:host-1" } ],
      "ports": [
        {
          "addr": { "adrfam": "ipv4", "traddr": "10.0.0.7",
                    "treq": "not specified", "trsvcid": "4420", "trtype": "rdma" },
          "portid": 2, "referrals": [], "subsystems": [ "nqn.2026-06.io.iotgt:rd" ]
        }
      ],
      "subsystems": [
        {
          "allowed_hosts": [],
          "attr": { "allow_any_host": "1" },
          "namespaces": [
            { "device": { "nguid": "0a651b8c-2d13-44e4-9c7f-5e00d1f0a923",
                          "path": "/dev/nvme9n1" },
              "enable": 1, "nsid": 1 }
          ],
          "nqn": "nqn.2026-06.io.iotgt:rd"
        }
      ]
    }"#;

    #[test]
    fn nvmetcli_rdma_example_loads() {
        let config = parse(RDMA_EXAMPLE, TransportType::Rdma).unwrap();
        assert_eq!(config.listen, "10.0.0.7:4420".parse().unwrap());
        assert_eq!(config.subsystems.len(), 1);
        let subsys = &config.subsystems[0];
        assert_eq!(subsys.nqn, "nqn.2026-06.io.iotgt:rd");
        assert!(subsys.allow_any_host);
        assert_eq!(subsys.namespaces.len(), 1);
        assert_eq!(subsys.namespaces[0].nsid, 1);
        let BackendConfig::File { path } = &subsys.namespaces[0].backend else {
            panic!("expected file backend");
        };
        assert_eq!(path.to_str(), Some("/dev/nvme9n1"));
    }

    #[test]
    fn transport_mismatch_rejected() {
        assert!(
            parse(RDMA_EXAMPLE, TransportType::Tcp)
                .unwrap_err()
                .contains("no tcp port")
        );
    }

    #[test]
    fn acl_and_serial_attrs_map() {
        let config = parse(
            &tcp_doc(
                r#"[ { "nqn": "nqn.a",
                   "attr": { "allow_any_host": "0", "serial": "SN123", "model": "Linux" },
                   "allowed_hosts": [ "hostnqn" ],
                   "namespaces": [ { "nsid": 1, "device": { "path": "/dev/sda" } } ] } ]"#,
            ),
            TransportType::Tcp,
        )
        .unwrap();
        let subsys = &config.subsystems[0];
        assert!(!subsys.allow_any_host);
        assert_eq!(subsys.allowed_hosts, ["hostnqn"]);
        assert_eq!(subsys.serial, "SN123");
        assert_eq!(subsys.model, "Linux");
    }

    #[test]
    fn device_uuid_mapped_nguid_ignored() {
        let config = parse(
            &tcp_doc(
                r#"[ { "nqn": "nqn.a", "attr": { "allow_any_host": "1" },
                   "namespaces": [ { "nsid": 1,
                     "device": { "path": "/dev/sda",
                                 "uuid": "00112233-4455-6677-8899-aabbccddeeff",
                                 "nguid": "5b1e6a44-97f2-40e9-b3d1-0c88a1c0d201" } } ] } ]"#,
            ),
            TransportType::Tcp,
        )
        .unwrap();
        assert_eq!(
            config.subsystems[0].namespaces[0].uuid,
            crate::subsystem::parse_uuid("00112233-4455-6677-8899-aabbccddeeff"),
        );
    }

    #[test]
    fn disabled_namespace_skipped() {
        let config = parse(
            &tcp_doc(
                r#"[ { "nqn": "nqn.a", "attr": { "allow_any_host": "1" },
                   "namespaces": [
                     { "nsid": 1, "device": { "path": "/dev/sda" }, "enable": 0 },
                     { "nsid": 2, "device": { "path": "/dev/sdb" }, "enable": 1 } ] } ]"#,
            ),
            TransportType::Tcp,
        )
        .unwrap();
        let nsids: Vec<u32> = config.subsystems[0]
            .namespaces
            .iter()
            .map(|n| n.nsid)
            .collect();
        assert_eq!(nsids, [2]);
    }

    #[test]
    fn ipv6_traddr_bracketed() {
        let config = parse(
            r#"{ "ports": [ { "addr": { "adrfam": "ipv6", "traddr": "::1",
                              "trsvcid": "4420", "trtype": "tcp" },
                              "subsystems": [ "nqn.a" ] } ],
                 "subsystems": [ { "nqn": "nqn.a", "attr": { "allow_any_host": "1" },
                   "namespaces": [ { "nsid": 1, "device": { "path": "/dev/sda" } } ] } ] }"#,
            TransportType::Tcp,
        )
        .unwrap();
        assert_eq!(config.listen, "[::1]:4420".parse().unwrap());
    }

    #[test]
    fn multiple_ports_yield_one_target_each() {
        // Two tcp ports with disjoint exports and one shared subsystem:
        // each becomes its own target (sorted by portid) carrying only
        // its port's exports; the shared subsystem appears in both.
        let targets = from_str(
            r#"{ "ports": [
                   { "addr": { "traddr": "127.0.0.1", "trsvcid": "4421", "trtype": "tcp" },
                     "portid": 2, "subsystems": [ "nqn.b", "nqn.shared" ] },
                   { "addr": { "traddr": "127.0.0.1", "trsvcid": "4420", "trtype": "tcp" },
                     "portid": 1, "subsystems": [ "nqn.a", "nqn.shared" ] } ],
                 "subsystems": [
                   { "nqn": "nqn.a",
                     "namespaces": [ { "nsid": 1, "device": { "path": "/dev/sda" } } ] },
                   { "nqn": "nqn.b",
                     "namespaces": [ { "nsid": 1, "device": { "path": "/dev/sdb" } } ] },
                   { "nqn": "nqn.shared",
                     "namespaces": [ { "nsid": 1, "device": { "path": "/dev/sdc" } } ] } ] }"#,
            TransportType::Tcp,
        )
        .unwrap();
        assert_eq!(targets.len(), 2);
        assert_eq!(targets[0].portid, 1);
        assert_eq!(targets[0].listen, "127.0.0.1:4420".parse().unwrap());
        let nqns = |t: &NvmetTarget| -> Vec<String> {
            t.subsystems.iter().map(|s| s.nqn.clone()).collect()
        };
        assert_eq!(nqns(&targets[0]), ["nqn.a", "nqn.shared"]);
        assert_eq!(targets[1].portid, 2);
        assert_eq!(targets[1].listen, "127.0.0.1:4421".parse().unwrap());
        assert_eq!(nqns(&targets[1]), ["nqn.b", "nqn.shared"]);
    }

    fn transport(trtype: &str) -> TransportType {
        match trtype {
            "tcp" => TransportType::Tcp,
            "rdma" => TransportType::Rdma,
            other => panic!("no transport '{other}'"),
        }
    }

    /// A one-port document (portid 7) exporting "nqn.a", with
    /// `security` spliced into the port's `addr` group (empty: none).
    fn port_doc(trtype: &str, security: &str) -> String {
        let sep = if security.is_empty() { "" } else { "," };
        format!(
            r#"{{ "ports": [ {{ "addr": {{ "traddr": "127.0.0.1", "trsvcid": "4420",
                                         "trtype": "{trtype}"{sep} {security} }},
                              "portid": 7, "subsystems": [ "nqn.a" ] }} ],
                 "subsystems": [ {{ "nqn": "nqn.a", "namespaces": [
                   {{ "nsid": 1, "device": {{ "path": "/dev/sda" }} }} ] }} ] }}"#
        )
    }

    #[test]
    fn secure_channel_requests_refused() {
        // Serving these in plaintext would be a silent downgrade, so the
        // load fails and names the port. Third field: the value the
        // error must quote, where only one setting asks for security.
        let cases = [
            (
                "tcp",
                r#""treq": "required", "tsas": "none""#,
                Some("required"),
            ),
            (
                "tcp",
                r#""treq": "not required", "tsas": "tls1.3""#,
                Some("tls1.3"),
            ),
            ("tcp", r#""treq": "required", "tsas": "tls1.3""#, None),
            (
                "rdma",
                r#""treq": "required", "tsas": "connected""#,
                Some("required"),
            ),
        ];
        for (trtype, security, quoted) in cases {
            let err = from_str(&port_doc(trtype, security), transport(trtype))
                .err()
                .unwrap_or_else(|| panic!("{trtype} {security}: loaded"));
            assert!(err.contains("port 7"), "{security}: {err}");
            if let Some(value) = quoted {
                assert!(err.contains(&format!("'{value}'")), "{security}: {err}");
            }
        }
    }

    #[test]
    fn unrecognized_security_values_refused() {
        // A security setting iotgt cannot interpret is refused, not
        // read as "nothing asked".
        let cases = [
            ("tcp", r#""treq": "mandatory""#, "mandatory"),
            ("tcp", r#""tsas": "tls1.2""#, "tls1.2"),
        ];
        for (trtype, security, value) in cases {
            let err = from_str(&port_doc(trtype, security), transport(trtype))
                .err()
                .unwrap_or_else(|| panic!("{trtype} {security}: loaded"));
            assert!(err.contains("port 7"), "{security}: {err}");
            assert!(err.contains(&format!("'{value}'")), "{security}: {err}");
        }
    }

    #[test]
    fn security_values_asking_for_nothing_accepted() {
        // Every non-security value kernel nvmet can save: absent, empty
        // (configfs shows "" for an unmatched value), the plaintext
        // values, and RDMA's tsas, which is a QP type, not security.
        let cases = [
            ("tcp", ""),
            ("tcp", r#""treq": "", "tsas": """#),
            ("tcp", r#""treq": "not specified", "tsas": "none""#),
            ("tcp", r#""treq": "not required", "tsas": "none""#),
            ("rdma", r#""treq": "not specified", "tsas": "connected""#),
            ("rdma", r#""treq": "not required", "tsas": "datagram""#),
        ];
        for (trtype, security) in cases {
            let targets = from_str(&port_doc(trtype, security), transport(trtype))
                .unwrap_or_else(|e| panic!("{trtype} {security}: {e}"));
            assert_eq!(targets[0].portid, 7);
        }
    }

    #[test]
    fn only_served_ports_checked() {
        // A TLS-only tcp port is the tcp process's problem; the rdma
        // process serving the plaintext rdma port still starts.
        let doc = r#"{ "ports": [
               { "addr": { "traddr": "127.0.0.1", "trsvcid": "4420", "trtype": "tcp",
                           "treq": "required", "tsas": "tls1.3" },
                 "portid": 1, "subsystems": [ "nqn.a" ] },
               { "addr": { "traddr": "127.0.0.1", "trsvcid": "4420", "trtype": "rdma",
                           "treq": "not specified", "tsas": "connected" },
                 "portid": 2, "subsystems": [ "nqn.a" ] } ],
             "subsystems": [ { "nqn": "nqn.a", "namespaces": [
               { "nsid": 1, "device": { "path": "/dev/sda" } } ] } ] }"#;
        let targets = from_str(doc, TransportType::Rdma).unwrap();
        assert_eq!(targets.len(), 1);
        assert_eq!(targets[0].portid, 2);
        assert!(from_str(doc, TransportType::Tcp).is_err());
    }

    /// A one-tcp-port document exporting "nqn.a", which admits the
    /// hosts in `allowed` (`allow_any_host` = `any`), with `hosts` as
    /// the top-level `hosts` array.
    fn hosts_doc(hosts: &str, any: &str, allowed: &str) -> String {
        format!(
            r#"{{ "hosts": {hosts},
                 "ports": [ {{ "addr": {{ "traddr": "127.0.0.1", "trsvcid": "4420",
                              "trtype": "tcp" }}, "subsystems": [ "nqn.a" ] }} ],
                 "subsystems": [ {{ "nqn": "nqn.a", "attr": {{ "allow_any_host": "{any}" }},
                   "allowed_hosts": {allowed},
                   "namespaces": [ {{ "nsid": 1, "device": {{ "path": "/dev/sda" }} }} ] }} ] }}"#
        )
    }

    /// The `hosts` array a dump with the `dhchap` attribute group holds
    /// for host "nqn.h": the two keys as given, `hash` and `dhgroup` at
    /// the kernel defaults.
    fn dhchap_host(key: &str, ctrl_key: &str) -> String {
        format!(
            r#"[ {{ "nqn": "nqn.h", "dhchap": {{ "ctrl_key": "{ctrl_key}", "dhgroup": "null",
                                             "hash": "hmac(sha256)", "key": "{key}" }} }} ]"#
        )
    }

    const DHCHAP_KEY: &str = "DHHC-1:00:ia6zGodOr4SEG0Zzaw398rpY0wqipUWj4jWjUh4HWUz6aQ2n:";

    #[test]
    fn host_with_dhchap_key_refused() {
        // Kernel nvmet would challenge nqn.h; letting it in on the ACL
        // alone would be a silent downgrade. A lone controller key
        // counts too: it asks for bidirectional authentication.
        let cases = [(DHCHAP_KEY, ""), ("", DHCHAP_KEY), (DHCHAP_KEY, DHCHAP_KEY)];
        for (key, ctrl_key) in cases {
            let doc = hosts_doc(&dhchap_host(key, ctrl_key), "0", r#"[ "nqn.h" ]"#);
            let err = parse(&doc, TransportType::Tcp)
                .err()
                .unwrap_or_else(|| panic!("key '{key}', ctrl_key '{ctrl_key}': loaded"));
            assert!(err.contains("'nqn.a'"), "{err}");
            assert!(err.contains("'nqn.h'"), "{err}");
            assert!(err.contains("DH-HMAC-CHAP"), "{err}");
        }
    }

    #[test]
    fn host_auth_kernel_would_not_ask_for_accepted() {
        let cases = [
            // nvmetcli 0.8: hosts carry only their NQN.
            (
                r#"[ { "nqn": "nqn.h" } ]"#.to_owned(),
                "0",
                r#"[ "nqn.h" ]"#,
            ),
            // A dump with the dhchap group, no key set: hash and
            // dhgroup always show a default.
            (dhchap_host("", ""), "0", r#"[ "nqn.h" ]"#),
            // allow_any_host: nvmet_setup_auth skips authentication.
            (dhchap_host(DHCHAP_KEY, ""), "1", r#"[ "nqn.h" ]"#),
            // The keyed host is not linked into the exported subsystem.
            (dhchap_host(DHCHAP_KEY, ""), "0", r#"[ "nqn.other" ]"#),
        ];
        for (hosts, any, allowed) in cases {
            parse(&hosts_doc(&hosts, any, allowed), TransportType::Tcp)
                .unwrap_or_else(|e| panic!("{hosts} any={any} {allowed}: {e}"));
        }
    }

    #[test]
    fn only_exported_subsystems_checked_for_host_auth() {
        // nqn.b makes nqn.h authenticate but no tcp port exports it, so
        // the tcp process still starts.
        let doc = format!(
            r#"{{ "hosts": {},
                 "ports": [ {{ "addr": {{ "traddr": "127.0.0.1", "trsvcid": "4420",
                              "trtype": "tcp" }}, "subsystems": [ "nqn.a" ] }} ],
                 "subsystems": [
                   {{ "nqn": "nqn.a", "attr": {{ "allow_any_host": "1" }},
                     "namespaces": [ {{ "nsid": 1, "device": {{ "path": "/dev/sda" }} }} ] }},
                   {{ "nqn": "nqn.b", "allowed_hosts": [ "nqn.h" ],
                     "namespaces": [ {{ "nsid": 1, "device": {{ "path": "/dev/sdb" }} }} ] }} ] }}"#,
            dhchap_host(DHCHAP_KEY, "")
        );
        let config = parse(&doc, TransportType::Tcp).unwrap();
        assert_eq!(config.subsystems.len(), 1);
    }

    #[test]
    fn bad_shapes_rejected() {
        // Two ports for the serving transport with colliding portids:
        // per-port resource names (control socket) need distinct ids.
        assert!(
            from_str(
                r#"{ "ports": [
                   { "addr": { "traddr": "127.0.0.1", "trsvcid": "4420", "trtype": "tcp" },
                     "portid": 1, "subsystems": [ "nqn.a" ] },
                   { "addr": { "traddr": "127.0.0.1", "trsvcid": "4421", "trtype": "tcp" },
                     "portid": 1, "subsystems": [ "nqn.a" ] } ],
                 "subsystems": [ { "nqn": "nqn.a", "namespaces": [
                   { "nsid": 1, "device": { "path": "/dev/sda" } } ] } ] }"#,
                TransportType::Tcp,
            )
            .unwrap_err()
            .contains("duplicate tcp portid")
        );
        // Port symlink to a subsystem the file never defines.
        assert!(
            parse(
                r#"{ "ports": [ { "addr": { "traddr": "127.0.0.1", "trsvcid": "4420",
                              "trtype": "tcp" }, "subsystems": [ "nqn.ghost" ] } ],
                 "subsystems": [] }"#,
                TransportType::Tcp,
            )
            .unwrap_err()
            .contains("undefined subsystem")
        );
        // Enabled namespace without a backing device path.
        assert!(
            parse(
                &tcp_doc(r#"[ { "nqn": "nqn.a", "namespaces": [ { "nsid": 1 } ] } ]"#),
                TransportType::Tcp,
            )
            .unwrap_err()
            .contains("no device path")
        );
        // Malformed device uuid is a load error, not a silent fallback.
        assert!(
            parse(
                &tcp_doc(
                    r#"[ { "nqn": "nqn.a", "namespaces": [ { "nsid": 1,
                       "device": { "path": "/dev/sda", "uuid": "not-a-uuid" } } ] } ]"#,
                ),
                TransportType::Tcp,
            )
            .unwrap_err()
            .contains("hyphenated UUID")
        );
        // Structural validation runs on the loaded model.
        assert!(
            parse(
                &tcp_doc(
                    r#"[ { "nqn": "nqn.a", "namespaces": [
                       { "nsid": 1, "device": { "path": "/dev/sda" } },
                       { "nsid": 1, "device": { "path": "/dev/sdb" } } ] } ]"#,
                ),
                TransportType::Tcp,
            )
            .unwrap_err()
            .contains("duplicate nsid")
        );
    }
}
