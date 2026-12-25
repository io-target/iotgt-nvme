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
//! Attributes with no iotgt counterpart (`param`, `referrals`, PI
//! tuning, …) are accepted and ignored, like nvmetcli's own
//! error-skipping restore. The ANA groups are honored: a port's
//! `ana_groups` and a namespace's `ana_grpid`, with ids from 1 to
//! [`ana::MAX_GROUPS`]. What could serve a path in another state than the
//! file meant is refused: a group that a port lists twice, or a group
//! without its `grpid`. A subsystem's `cntlid_min` and
//! `cntlid_max` are honored: the range that all exported subsystems have
//! in common is cut into one slice per port. Security settings are not
//! ignored either. A port's `addr.treq` and `addr.tsas` set what it accepts
//! ([`TlsMode`]): plaintext, TLS 1.3, or both. A request for a secure
//! channel that cannot be met is refused, since ignoring it would serve
//! the port in plaintext. A host's DH-HMAC-CHAP settings (`hosts[].dhchap`)
//! are loaded, not ignored: each host entry must parse, and the keys
//! attach to the subsystems with `allow_any_host` off that list the
//! host, as in nvmet's `nvmet_setup_auth`. A `ctrl_key` without a `key`
//! is refused, but only for a host this process would challenge: one
//! listed by a served subsystem with `allow_any_host` off. Format errors
//! are refused for every entry.

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::num::NonZeroU16;
use std::sync::Arc;

use crate::ana;
use crate::registry::CNTLID_MAX;
use crate::subsystem::{TlsMode, TransportType};
use serde::Deserialize;
use serde_json::Value;

use iotgt::control::config::BackendConfig;

use crate::config::{NamespaceConfig, SubsystemConfig};
use crate::dhchap::HostAuth;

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
    /// What the port accepts: plaintext, TLS, or both (`addr.treq` and
    /// `addr.tsas`).
    pub tls: TlsMode,
    /// The subsystems the port exports. A subsystem exported on
    /// several ports is instantiated independently by each port's
    /// process.
    pub subsystems: Vec<SubsystemConfig>,
    /// The cntlids this port may allocate, inclusive. Disjoint from those
    /// of every other TCP and RDMA port of the file.
    pub cntlid_range: (u16, u16),
    /// The port's `ana_groups`.
    pub ana_states: ana::PortStates,
    /// Every `hosts[]` entry of the file, keyed or not, by hostnqn. Hosts
    /// are global in nvmet: they do not depend on the exported subsystems.
    pub hosts: BTreeMap<String, Arc<HostAuth>>,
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
    /// Read only for DH-HMAC-CHAP settings: `allowed_hosts` entries
    /// carry the host NQNs the ACL needs.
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
    #[serde(default, deserialize_with = "dhchap_attrs")]
    dhchap: BTreeMap<String, String>,
}

/// The `dhchap` attribute group, read without serde's own type errors:
/// those quote the offending value, and here that may be a key.
fn dhchap_attrs<'de, D>(deserializer: D) -> Result<BTreeMap<String, String>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    use serde::de::Error;
    let serde_json::Value::Object(map) = serde_json::Value::deserialize(deserializer)? else {
        return Err(D::Error::custom("hosts[].dhchap must be an object"));
    };
    map.into_iter()
        .map(|(name, value)| match value {
            serde_json::Value::String(text) => Ok((name, text)),
            _ => Err(D::Error::custom(format!(
                "hosts[].dhchap '{name}' must be a string"
            ))),
        })
        .collect()
}

#[derive(Deserialize)]
struct Port {
    addr: Addr,
    #[serde(default)]
    portid: u16,
    #[serde(default)]
    subsystems: Vec<String>,
    #[serde(default)]
    ana_groups: Vec<AnaGroup>,
}

#[derive(Deserialize)]
struct AnaGroup {
    grpid: Option<Value>,
    #[serde(default)]
    ana: BTreeMap<String, String>,
}

/// An ANA group id. nvmetcli saves it as a number in one place and as a
/// string in another, and restores both.
fn ana_grpid(value: &Value) -> Result<u32, String> {
    let id = match value {
        Value::String(text) => text.parse().ok(),
        _ => value.as_u64().and_then(|id| id.try_into().ok()),
    };
    let id = id.ok_or_else(|| format!("ANA group id {value} is not a number"))?;
    ana::check_grpid(id)?;
    Ok(id)
}

impl Port {
    /// The state of each group that the port lists, and of group 1, which
    /// nvmet makes with every port.
    fn ana_states(&self) -> Result<ana::PortStates, String> {
        let mut states = [0; ana::DEFAULT_STATES.len()];
        for group in &self.ana_groups {
            let grpid = group.grpid.as_ref().ok_or("ANA group without a grpid")?;
            let grpid = ana_grpid(grpid)?;
            let state = match group.ana.get("state") {
                Some(name) => ana::state_from_name(name)
                    .ok_or_else(|| format!("ANA group {grpid}: unknown state '{name}'"))?,
                // As in nvmet.
                None if grpid == 1 => ana::state::OPTIMIZED,
                None => ana::state::INACCESSIBLE,
            };
            let slot = &mut states[grpid as usize];
            if *slot != 0 {
                return Err(format!("ANA group {grpid} is listed more than once"));
            }
            *slot = state;
        }
        if states[1] == 0 {
            states[1] = ana::state::OPTIMIZED;
        }
        Ok(states)
    }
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

/// The secure-channel requirement a port's `treq` names.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Treq {
    /// `not specified`, or the empty value configfs shows when nothing
    /// is set.
    NotSpecified,
    Required,
    NotRequired,
}

impl Addr {
    /// What the port accepts, from `treq` and `tsas`, as kernel nvmet
    /// reads them: a TCP port with `tsas` = `tls1.3` does TLS, and
    /// takes plaintext too only with `treq` = `not required`. nvmet
    /// turns `not specified` into `required` on such a port
    /// (`nvmet_addr_tsas_store`).
    ///
    /// A port that asks for a secure channel nothing can provide is
    /// refused, since serving it in plaintext would be a silent
    /// downgrade: `treq` = `required` on a TCP port without `tls1.3`,
    /// and on every RDMA port, whose `tsas` is a QP type. A value
    /// kernel nvmet would not write is refused too: a security setting
    /// that cannot be read must not be taken as "nothing asked".
    fn tls_mode(&self, portid: u16) -> Result<TlsMode, String> {
        let treq = match self.treq.as_str() {
            "" | "not specified" => Treq::NotSpecified,
            "required" => Treq::Required,
            "not required" => Treq::NotRequired,
            other => {
                return Err(format!(
                    "port {portid}: unrecognized treq '{other}' \
                     (expected 'not specified', 'required' or 'not required')"
                ));
            }
        };
        let tls13 = self.trtype == "tcp"
            && match self.tsas.as_str() {
                "" | "none" => false,
                "tls1.3" => true,
                other => {
                    return Err(format!(
                        "port {portid}: unrecognized tsas '{other}' \
                         (expected 'none' or 'tls1.3')"
                    ));
                }
            };
        match (tls13, treq) {
            (true, Treq::NotRequired) => Ok(TlsMode::TlsOrPlain),
            (true, Treq::Required | Treq::NotSpecified) => Ok(TlsMode::TlsOnly),
            (false, Treq::NotSpecified | Treq::NotRequired) => Ok(TlsMode::Plain),
            (false, Treq::Required) if self.trtype == "tcp" => Err(format!(
                "port {portid}: treq 'required' asks for a secure channel, \
                 which a TCP port provides only with tsas 'tls1.3'"
            )),
            (false, Treq::Required) => Err(format!(
                "port {portid}: treq 'required' asks for a secure channel, \
                 which iotgt does not support on this transport"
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
    #[serde(default)]
    ana_grpid: Option<Value>,
    /// Holds `ana_grpid` once more, as `grpid`.
    #[serde(default)]
    ana: BTreeMap<String, Value>,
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
    // Every host entry must parse, linked or not (design 6.2).
    let mut host_auth: BTreeMap<&str, ParsedHost> = BTreeMap::new();
    for host in &config.hosts {
        let attrs =
            HostAuth::from_attrs(&host.dhchap).map_err(|e| format!("host '{}': {e}", host.nqn))?;
        let parsed = ParsedHost {
            auth: Arc::new(attrs.auth),
            unsupported: attrs.unsupported,
        };
        // configfs holds one host per NQN. Letting the last entry win
        // would drop a key and admit the host unauthenticated.
        if host_auth.insert(&host.nqn, parsed).is_some() {
            return Err(format!("host '{}' is listed more than once", host.nqn));
        }
    }
    let hosts: BTreeMap<String, Arc<HostAuth>> = host_auth
        .iter()
        .map(|(nqn, host)| ((*nqn).to_owned(), Arc::clone(&host.auth)))
        .collect();
    // Deterministic serving order. The sort is stable, so the TCP and the
    // RDMA process of one file agree on it even if they share a portid.
    let mut all_ports: Vec<&Port> = config
        .ports
        .iter()
        .filter(|p| matches!(p.addr.trtype.as_str(), "tcp" | "rdma"))
        .collect();
    all_ports.sort_by_key(|p| p.portid);
    let ports: Vec<&Port> = all_ports
        .iter()
        .copied()
        .filter(|p| p.addr.trtype == want)
        .collect();
    if ports.is_empty() {
        return Err(format!("nvmet config has no {want} port"));
    }
    // Unique ids for the per-port resources (control socket) derived
    // from portid.
    if ports.windows(2).any(|w| w[0].portid == w[1].portid) {
        return Err(format!("duplicate {want} portid in nvmet config"));
    }
    let slices = cntlid_slices(&config.subsystems, &all_ports)?;
    let mut targets = Vec::new();
    for (port, cntlid_range) in all_ports.into_iter().zip(slices) {
        if port.addr.trtype != want {
            continue;
        }
        let tls = port.addr.tls_mode(port.portid)?;
        let ana_states = port
            .ana_states()
            .map_err(|e| format!("port {}: {e}", port.portid))?;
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
            let subsys = subsys.to_config(&host_auth)?;
            subsystems.push(subsys);
        }
        crate::config::validate_subsystems(&subsystems)?;
        targets.push(NvmetTarget {
            portid: port.portid,
            listen: SocketAddr::new(ip, svc),
            tls,
            subsystems,
            cntlid_range,
            ana_states,
            hosts: hosts.clone(),
        });
    }
    Ok(targets)
}

/// The inclusive cntlid slice of each of `ports`, all TCP and RDMA ports
/// of the file.
///
/// Each port is served by a process of its own, and a multipath host
/// rejects a second path to a subsystem with a duplicate cntlid
/// (`nvme_validate_cntlid`), so the slices are disjoint. They are cut from
/// one overlap of the ranges of all exported subsystems: two ports with
/// an overlap each could still hand out the same cntlid.
fn cntlid_slices(subsystems: &[Subsystem], ports: &[&Port]) -> Result<Vec<(u16, u16)>, String> {
    // nvmet takes a `cntlid_max` up to 65535; the ids above CNTLID_MAX
    // are reserved.
    let (mut min, mut max) = (1, CNTLID_MAX);
    for subsys in subsystems {
        if ports.iter().any(|p| p.subsystems.contains(&subsys.nqn)) {
            min = min.max(subsys.cntlid_attr("cntlid_min")?.unwrap_or(min));
            max = max.min(subsys.cntlid_attr("cntlid_max")?.unwrap_or(max));
        }
    }
    let count = (min..=max).len();
    if count < ports.len() {
        return Err(format!(
            "the cntlid ranges (attr.cntlid_min to attr.cntlid_max) of the exported \
             subsystems have {count} cntlids in common, but the file has {} tcp and \
             rdma ports, which need one each",
            ports.len()
        ));
    }
    let ports = u16::try_from(ports.len()).expect("at most one port per cntlid");
    let slice = (max - min + 1) / ports;
    Ok((0..ports)
        .map(|index| {
            let first = min + index * slice;
            // The last port takes the remainder.
            let last = if index + 1 == ports {
                max
            } else {
                first + slice - 1
            };
            (first, last)
        })
        .collect())
}

/// A host entry after its format checks.
struct ParsedHost {
    /// Its DH-HMAC-CHAP settings.
    auth: Arc<HostAuth>,
    /// Why the target does not honor the entry. Refused only where
    /// the host would be challenged.
    unsupported: Option<String>,
}

impl Subsystem {
    /// The value of `cntlid_min` or `cntlid_max`, if the file sets it.
    fn cntlid_attr(&self, name: &str) -> Result<Option<u16>, String> {
        let Some(text) = self.attr.get(name) else {
            return Ok(None);
        };
        match text.parse::<NonZeroU16>() {
            Ok(value) => Ok(Some(value.get())),
            Err(_) => Err(format!(
                "subsystem '{}': {name} '{text}' is not a number from 1 to 65535",
                self.nqn
            )),
        }
    }

    fn to_config(&self, host_auth: &BTreeMap<&str, ParsedHost>) -> Result<SubsystemConfig, String> {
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
            // The order of nvmetcli's restore: `ana_grpid` is written last.
            let mut grpid = 1;
            for value in [ns.ana.get("grpid"), ns.ana_grpid.as_ref()]
                .into_iter()
                .flatten()
            {
                grpid =
                    ana_grpid(value).map_err(|e| format!("{}: nsid {}: {e}", self.nqn, ns.nsid))?;
            }
            namespaces.push(NamespaceConfig {
                nsid: ns.nsid,
                backend: BackendConfig::File { path: path.into() },
                uuid,
                ana_grpid: grpid,
            });
        }
        let allow_any_host = self.attr.get("allow_any_host").is_some_and(|v| v == "1");
        // nvmet_setup_auth: only a subsystem that checks the ACL asks a
        // listed host to authenticate, so only there is a setting the
        // target does not honor refused.
        if !allow_any_host {
            for nqn in &self.allowed_hosts {
                if let Some(why) = host_auth
                    .get(nqn.as_str())
                    .and_then(|h| h.unsupported.as_ref())
                {
                    return Err(format!("subsystem '{}': host '{nqn}': {why}", self.nqn));
                }
            }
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
            allow_any_host,
            allowed_hosts: self.allowed_hosts.clone(),
            namespaces,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dhchap::HashId;
    use crate::ffdhe::DhGroup;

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

    /// A one-port document whose port has `ana_groups` (empty: none) and
    /// whose namespace has the extra members `ns`.
    fn ana_doc(ana_groups: &str, ns: &str) -> String {
        let groups = if ana_groups.is_empty() {
            String::new()
        } else {
            format!(r#""ana_groups": {ana_groups},"#)
        };
        let sep = if ns.is_empty() { "" } else { "," };
        format!(
            r#"{{ "ports": [ {{ "addr": {{ "traddr": "127.0.0.1", "trsvcid": "4420",
                              "trtype": "tcp" }}, "portid": 7, {groups}
                              "subsystems": [ "nqn.a" ] }} ],
                 "subsystems": [ {{ "nqn": "nqn.a", "namespaces": [
                   {{ "nsid": 1, "device": {{ "path": "/dev/sda" }}{sep} {ns} }} ] }} ] }}"#
        )
    }

    /// The states of the port of [`ana_doc`] and the group of its namespace.
    fn ana_of(ana_groups: &str, ns: &str) -> Result<(ana::PortStates, u32), String> {
        let target = parse(&ana_doc(ana_groups, ns), TransportType::Tcp)?;
        Ok((
            target.ana_states,
            target.subsystems[0].namespaces[0].ana_grpid,
        ))
    }

    #[test]
    fn ana_defaults_to_group_1_optimized() {
        assert_eq!(ana_of("", "").unwrap(), (ana::DEFAULT_STATES, 1));
        // Every port has group 1, also one that lists only others.
        let (states, _) =
            ana_of(r#"[ { "grpid": 2, "ana": { "state": "change" } } ]"#, "").unwrap();
        assert_eq!(states[..4], [0, ana::state::OPTIMIZED, 0xF, 0]);
    }

    #[test]
    fn ana_groups_set_the_port_states() {
        let groups = r#"[ { "grpid": 1, "ana": { "state": "non-optimized" } },
                          { "grpid": "2", "ana": { "state": "optimized" } },
                          { "grpid": 3, "ana": { "state": "inaccessible" } },
                          { "grpid": 4, "ana": { "state": "persistent-loss" } },
                          { "grpid": 32, "ana": { "state": "change" } },
                          { "grpid": 6 } ]"#;
        let (states, _) = ana_of(groups, "").unwrap();
        assert_eq!(states[..8], [0, 2, 1, 3, 4, 0, 3, 0]);
        assert_eq!(states[32], 0xF);
        // nvmet's default of a listed group 1.
        let (states, _) = ana_of(r#"[ { "grpid": 1 } ]"#, "").unwrap();
        assert_eq!(states, ana::DEFAULT_STATES);
    }

    #[test]
    fn a_namespace_group_has_two_forms() {
        for (ns, grpid) in [
            (r#""ana_grpid": 3"#, 3),
            (r#""ana_grpid": "3""#, 3),
            (r#""ana": { "grpid": "3" }"#, 3),
            (r#""ana": { "grpid": 32 }"#, 32),
            (r#""ana": { "grpid": "3" }, "ana_grpid": 4"#, 4),
        ] {
            assert_eq!(ana_of("", ns).unwrap().1, grpid, "{ns}");
        }
    }

    #[test]
    fn bad_ana_values_refused() {
        for (groups, want) in [
            (r#"[ { "grpid": 0 } ]"#, "port 7: ANA group 0"),
            (r#"[ { "grpid": 33 } ]"#, "port 7: ANA group 33"),
            (r#"[ { "grpid": "x" } ]"#, r#"port 7: ANA group id "x""#),
            (r#"[ { "grpid": -1 } ]"#, "port 7: ANA group id -1"),
            (r#"[ { "grpid": 4294967298 } ]"#, "is not a number"),
            (
                r#"[ { "grpid": 2, "ana": { "state": "standby" } } ]"#,
                "port 7: ANA group 2: unknown state 'standby'",
            ),
            (
                r#"[ { "grpid": 2 }, { "grpid": "2" } ]"#,
                "port 7: ANA group 2 is listed more than once",
            ),
            (
                r#"[ { "ana": { "state": "optimized" } } ]"#,
                "port 7: ANA group without a grpid",
            ),
        ] {
            let err = ana_of(groups, "").unwrap_err();
            assert!(err.contains(want), "{groups}: {err}");
        }
        for (ns, want) in [
            (r#""ana_grpid": 0"#, "nqn.a: nsid 1: ANA group 0"),
            (r#""ana_grpid": 33"#, "nqn.a: nsid 1: ANA group 33"),
            (r#""ana_grpid": 2, "ana": { "grpid": "0" }"#, "ANA group 0"),
        ] {
            let err = ana_of("", ns).unwrap_err();
            assert!(err.contains(want), "{ns}: {err}");
        }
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
    fn tcp_port_tls_mode_follows_treq_and_tsas() {
        // The table of design 6.1. nvmet turns "not specified" into
        // "required" when tsas is set to tls1.3 (nvmet_addr_tsas_store).
        let cases = [
            ("", TlsMode::Plain),
            (r#""treq": "", "tsas": """#, TlsMode::Plain),
            (r#""treq": "not specified", "tsas": "none""#, TlsMode::Plain),
            (r#""treq": "not required", "tsas": "none""#, TlsMode::Plain),
            (r#""treq": "not required""#, TlsMode::Plain),
            (r#""treq": "required", "tsas": "tls1.3""#, TlsMode::TlsOnly),
            (
                r#""treq": "not specified", "tsas": "tls1.3""#,
                TlsMode::TlsOnly,
            ),
            (r#""treq": "", "tsas": "tls1.3""#, TlsMode::TlsOnly),
            (r#""tsas": "tls1.3""#, TlsMode::TlsOnly),
            (
                r#""treq": "not required", "tsas": "tls1.3""#,
                TlsMode::TlsOrPlain,
            ),
        ];
        for (security, mode) in cases {
            let targets = from_str(&port_doc("tcp", security), TransportType::Tcp)
                .unwrap_or_else(|e| panic!("{security}: {e}"));
            assert_eq!(targets[0].portid, 7);
            assert_eq!(targets[0].tls, mode, "{security}");
        }
    }

    #[test]
    fn secure_channel_without_a_way_to_serve_it_refused() {
        // A secure channel is asked for, and nothing can provide it: TCP
        // without tls1.3, and RDMA always. Serving these in plaintext
        // would be a silent downgrade, so the load fails, names the
        // port and quotes the value.
        let cases = [
            ("tcp", r#""treq": "required", "tsas": "none""#),
            ("tcp", r#""treq": "required", "tsas": """#),
            ("tcp", r#""treq": "required""#),
            ("rdma", r#""treq": "required", "tsas": "connected""#),
        ];
        for (trtype, security) in cases {
            let err = from_str(&port_doc(trtype, security), transport(trtype))
                .err()
                .unwrap_or_else(|| panic!("{trtype} {security}: loaded"));
            assert!(err.contains("port 7"), "{security}: {err}");
            assert!(err.contains("'required'"), "{security}: {err}");
        }
    }

    #[test]
    fn unrecognized_security_values_refused() {
        // A security setting iotgt cannot interpret is refused, not
        // read as "nothing asked".
        let cases = [
            ("tcp", r#""treq": "mandatory""#, "mandatory"),
            ("tcp", r#""tsas": "tls1.2""#, "tls1.2"),
            (
                "tcp",
                r#""treq": "mandatory", "tsas": "tls1.3""#,
                "mandatory",
            ),
            ("tcp", r#""treq": "required", "tsas": "TLS1.3""#, "TLS1.3"),
            ("rdma", r#""treq": "mandatory""#, "mandatory"),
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
    fn rdma_port_is_plain_whatever_its_tsas() {
        // RDMA's tsas is a QP type, not security: every value kernel
        // nvmet can save loads, and none of them, not even one spelled
        // like TCP's, makes a TLS port.
        let cases = [
            "",
            r#""treq": "", "tsas": """#,
            r#""treq": "not specified", "tsas": "connected""#,
            r#""treq": "not required", "tsas": "datagram""#,
            r#""treq": "not specified", "tsas": "tls1.3""#,
        ];
        for security in cases {
            let targets = from_str(&port_doc("rdma", security), TransportType::Rdma)
                .unwrap_or_else(|e| panic!("{security}: {e}"));
            assert_eq!(targets[0].portid, 7);
            assert_eq!(targets[0].tls, TlsMode::Plain, "{security}");
        }
    }

    #[test]
    fn only_served_ports_checked() {
        // A tcp port asking for what cannot be served is the tcp
        // process's problem; the rdma process serving the plaintext
        // rdma port still starts.
        let doc = r#"{ "ports": [
               { "addr": { "traddr": "127.0.0.1", "trsvcid": "4420", "trtype": "tcp",
                           "treq": "required", "tsas": "none" },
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
    fn keyed_host_reaches_the_table() {
        let doc = hosts_doc(&dhchap_host(DHCHAP_KEY, ""), "0", r#"[ "nqn.h" ]"#);
        let t = parse(&doc, TransportType::Tcp).unwrap();
        let host = &t.hosts["nqn.h"];
        assert!(host.key.is_some());
        assert_eq!(host.hash, HashId::Sha256);
    }

    #[test]
    fn every_host_entry_reaches_the_table() {
        let hosts = format!(
            r#"[ {{ "nqn": "nqn.keyed", "dhchap": {{ "key": "{DHCHAP_KEY}" }} }},
                 {{ "nqn": "nqn.keyless", "dhchap": {{ "hash": "hmac(sha512)" }} }},
                 {{ "nqn": "nqn.unlinked" }} ]"#
        );
        let t = parse(
            &hosts_doc(&hosts, "0", r#"[ "nqn.keyed", "nqn.keyless" ]"#),
            TransportType::Tcp,
        )
        .unwrap();
        assert_eq!(t.hosts.len(), 3);
        assert!(t.hosts["nqn.keyed"].key.is_some());
        assert!(t.hosts["nqn.keyless"].key.is_none());
        assert_eq!(t.hosts["nqn.keyless"].hash, HashId::Sha512);
        assert!(t.hosts["nqn.unlinked"].key.is_none());
    }

    #[test]
    fn lone_ctrl_key_is_refused() {
        let doc = hosts_doc(&dhchap_host("", DHCHAP_KEY), "0", r#"[ "nqn.h" ]"#);
        let err = parse(&doc, TransportType::Tcp).unwrap_err();
        assert!(
            err.contains("host 'nqn.h'") && err.contains("ctrl_key without key"),
            "{err}"
        );
        assert!(!err.contains("ia6z"), "no key text: {err}");
    }

    #[test]
    fn keyed_host_with_a_ctrl_key_loads_on_a_served_acl_subsystem() {
        let doc = hosts_doc(&dhchap_host(DHCHAP_KEY, DHCHAP_KEY), "0", r#"[ "nqn.h" ]"#);
        let t = parse(&doc, TransportType::Tcp).unwrap();
        assert!(t.hosts["nqn.h"].key.is_some());
        assert!(t.hosts["nqn.h"].ctrl_key.is_some());
    }

    /// A `hosts` array with one host "nqn.h" and the given `dhchap` map body.
    fn host_with(dhchap: &str) -> String {
        format!(r#"[ {{ "nqn": "nqn.h", "dhchap": {{ {dhchap} }} }} ]"#)
    }

    /// Two ports, one tcp and one rdma. "nqn.a" (tcp) has `allow_any_host`
    /// on and lists nothing; "nqn.b" (rdma) is an ACL subsystem that lists
    /// "nqn.h". One config file shared by both processes.
    fn two_transport_doc(hosts: &str) -> String {
        format!(
            r#"{{ "hosts": {hosts},
                 "ports": [
                   {{ "addr": {{ "traddr": "127.0.0.1", "trsvcid": "4420", "trtype": "tcp" }},
                     "portid": 1, "subsystems": [ "nqn.a" ] }},
                   {{ "addr": {{ "traddr": "127.0.0.1", "trsvcid": "4420", "trtype": "rdma" }},
                     "portid": 2, "subsystems": [ "nqn.b" ] }} ],
                 "subsystems": [
                   {{ "nqn": "nqn.a", "attr": {{ "allow_any_host": "1" }},
                     "namespaces": [ {{ "nsid": 1, "device": {{ "path": "/dev/sda" }} }} ] }},
                   {{ "nqn": "nqn.b", "allowed_hosts": [ "nqn.h" ],
                     "namespaces": [ {{ "nsid": 1, "device": {{ "path": "/dev/sdb" }} }} ] }} ] }}"#
        )
    }

    #[test]
    fn lone_ctrl_key_is_refused_only_where_the_host_is_challenged() {
        let dhchap = format!(r#""ctrl_key": "{DHCHAP_KEY}""#);
        // Linked only to an allow_any_host subsystem: never challenged.
        parse(
            &hosts_doc(&host_with(&dhchap), "1", r#"[ "nqn.h" ]"#),
            TransportType::Tcp,
        )
        .unwrap_or_else(|e| panic!("any host: {e}"));
        // Linked only to a subsystem the other transport exports.
        parse(&two_transport_doc(&host_with(&dhchap)), TransportType::Tcp)
            .unwrap_or_else(|e| panic!("other transport: {e}"));
        // Not linked to anything.
        parse(
            &hosts_doc(&host_with(&dhchap), "0", r#"[ "nqn.other" ]"#),
            TransportType::Tcp,
        )
        .unwrap_or_else(|e| panic!("unlinked: {e}"));
        // Linked to a served ACL subsystem: refused, naming it.
        let doc = hosts_doc(&host_with(&dhchap), "0", r#"[ "nqn.h" ]"#);
        let err = parse(&doc, TransportType::Tcp).unwrap_err();
        assert!(
            err.contains("subsystem 'nqn.a'")
                && err.contains("host 'nqn.h'")
                && err.contains("ctrl_key without key"),
            "{err}"
        );
        assert!(!err.contains("ia6z"), "no key text: {err}");
        // The rdma process serves nqn.b, so it refuses.
        let err = parse(&two_transport_doc(&host_with(&dhchap)), TransportType::Rdma).unwrap_err();
        assert!(err.contains("subsystem 'nqn.b'"), "{err}");
    }

    #[test]
    fn keyed_ffdhe_host_loads_on_a_served_acl_subsystem() {
        let hosts = host_with(&format!(r#""key": "{DHCHAP_KEY}", "dhgroup": "ffdhe8192""#));
        let t = parse(
            &hosts_doc(&hosts, "0", r#"[ "nqn.h" ]"#),
            TransportType::Tcp,
        )
        .unwrap();
        assert!(t.hosts["nqn.h"].key.is_some());
        assert_eq!(t.hosts["nqn.h"].dhgroup, DhGroup::Ffdhe8192);
    }

    #[test]
    fn ffdhe_group_without_a_key_is_not_a_challenge() {
        // nvmet_setup_auth returns early for a host without a key, so the
        // group asks for nothing; PR #8 loaded it and so must this.
        let hosts = host_with(r#""dhgroup": "ffdhe2048""#);
        let t = parse(
            &hosts_doc(&hosts, "0", r#"[ "nqn.h" ]"#),
            TransportType::Tcp,
        )
        .unwrap();
        assert!(t.hosts["nqn.h"].key.is_none());
        // A name nobody knows is a format error wherever the host is.
        let hosts = host_with(r#""dhgroup": "ffdhe1024""#);
        let err = parse(&hosts_doc(&hosts, "1", "[]"), TransportType::Tcp).unwrap_err();
        assert!(
            err.contains("host 'nqn.h'") && err.contains("not one of"),
            "{err}"
        );
    }

    #[test]
    fn format_errors_are_refused_on_an_unlinked_host() {
        for dhchap in [
            r#""key": "DHHC-1:00:AAAA:""#.to_owned(),
            r#""ctrl_key": "DHHC-1:00:AAAA:""#.to_owned(),
            format!(r#""key": "{DHCHAP_KEY}", "hash": "md5""#),
            format!(r#""key": "{DHCHAP_KEY}", "dhgroup": "ffdhe1024""#),
        ] {
            let doc = hosts_doc(&host_with(&dhchap), "1", "[]");
            let err = parse(&doc, TransportType::Tcp)
                .err()
                .unwrap_or_else(|| panic!("{dhchap}: loaded"));
            assert!(err.contains("host 'nqn.h'"), "{err}");
            assert!(!err.contains("AAAA") && !err.contains("ia6z"), "{err}");
        }
    }

    #[test]
    fn duplicate_host_entry_is_refused() {
        // configfs holds one host per NQN, so a duplicate is a hand-written
        // mistake. Letting the last entry win would drop a key and admit
        // the host without authentication.
        let keyed = format!(r#"{{ "nqn": "nqn.h", "dhchap": {{ "key": "{DHCHAP_KEY}" }} }}"#);
        let bare = r#"{ "nqn": "nqn.h" }"#;
        let ffdhe = format!(
            r#"{{ "nqn": "nqn.h", "dhchap": {{ "key": "{DHCHAP_KEY}", "dhgroup": "ffdhe2048" }} }}"#
        );
        for pair in [
            [&keyed, bare],
            [bare, &keyed],
            [&keyed, &keyed],
            [&ffdhe, bare],
        ] {
            let hosts = format!("[ {}, {} ]", pair[0], pair[1]);
            let err = parse(
                &hosts_doc(&hosts, "0", r#"[ "nqn.h" ]"#),
                TransportType::Tcp,
            )
            .err()
            .unwrap_or_else(|| panic!("{hosts}: loaded"));
            assert!(
                err.contains("'nqn.h'") && err.contains("more than once"),
                "{err}"
            );
            assert!(!err.contains("DHHC-1") && !err.contains("ia6z"), "{err}");
        }
    }

    #[test]
    fn dhchap_key_alone_takes_nvmet_defaults() {
        // Review Focus 5: a hand-written entry with only `key`.
        let hosts = format!(r#"[ {{ "nqn": "nqn.h", "dhchap": {{ "key": "{DHCHAP_KEY}" }} }} ]"#);
        let t = parse(
            &hosts_doc(&hosts, "0", r#"[ "nqn.h" ]"#),
            TransportType::Tcp,
        )
        .unwrap();
        assert_eq!(t.hosts["nqn.h"].hash, HashId::Sha256);
    }

    #[test]
    fn a_misshapen_dhchap_group_does_not_echo_the_key() {
        for shape in [
            format!(r#""{DHCHAP_KEY}""#),
            format!(r#"[ "{DHCHAP_KEY}" ]"#),
            format!(r#"{{ "key": [ "{DHCHAP_KEY}" ] }}"#),
            format!(r#"{{ "key": {{ "k": "{DHCHAP_KEY}" }} }}"#),
        ] {
            let hosts = format!(r#"[ {{ "nqn": "nqn.h", "dhchap": {shape} }} ]"#);
            let err = parse(&hosts_doc(&hosts, "0", "[]"), TransportType::Tcp).unwrap_err();
            assert!(!err.contains("DHHC-1"), "{err}");
            assert!(err.contains("dhchap"), "{err}");
        }
    }

    #[test]
    fn every_host_entry_is_parsed_even_if_unlinked() {
        // Design 6.2: every setting must parse at startup.
        let hosts = format!(
            r#"[ {{ "nqn": "nqn.x", "dhchap": {{ "key": "{DHCHAP_KEY}", "hash": "md5" }} }} ]"#
        );
        let err = parse(&hosts_doc(&hosts, "1", "[]"), TransportType::Tcp).unwrap_err();
        assert!(
            err.contains("host 'nqn.x'") && err.contains("dhchap hash"),
            "{err}"
        );
        assert!(!err.contains("md5"), "{err}");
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
            let t = parse(&hosts_doc(&hosts, any, allowed), TransportType::Tcp)
                .unwrap_or_else(|e| panic!("{hosts} any={any} {allowed}: {e}"));
            // Loaded without refusal; the entry is in the table either way.
            assert_eq!(t.hosts.len(), 1, "{hosts} {any} {allowed}");
        }
    }

    #[test]
    fn only_exported_subsystems_get_host_auth() {
        // nqn.b makes nqn.h authenticate but no tcp port exports it, so
        // no subsystem of it reaches the served model.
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
        assert!(config.hosts["nqn.h"].key.is_some());
    }

    /// The cntlid slices of the tcp ports of `doc`, then of its rdma ports.
    fn cntlid_slices_of(doc: &str) -> Vec<(u16, u16)> {
        [TransportType::Tcp, TransportType::Rdma]
            .into_iter()
            .flat_map(|trtype| from_str(doc, trtype).unwrap())
            .map(|t| t.cntlid_range)
            .collect()
    }

    fn assert_disjoint(slices: &[(u16, u16)]) {
        let mut sorted = slices.to_vec();
        sorted.sort_unstable();
        assert!(sorted.iter().all(|(min, max)| min <= max), "{slices:?}");
        assert!(sorted.windows(2).all(|w| w[0].1 < w[1].0), "{slices:?}");
    }

    /// A document with `ports` given as (trtype, portid, exported NQN), and
    /// the subsystems "nqn.a" and "nqn.b" with the given `attr` bodies.
    fn cntlid_doc(ports: &[(&str, u16, &str)], a: &str, b: &str) -> String {
        let ports: Vec<String> = ports
            .iter()
            .map(|(trtype, portid, nqn)| {
                format!(
                    r#"{{ "addr": {{ "traddr": "127.0.0.1", "trsvcid": "4420",
                                    "trtype": "{trtype}" }},
                         "portid": {portid}, "subsystems": [ "{nqn}" ] }}"#
                )
            })
            .collect();
        format!(
            r#"{{ "ports": [ {} ],
                 "subsystems": [ {{ "nqn": "nqn.a", "attr": {{ {a} }} }},
                                 {{ "nqn": "nqn.b", "attr": {{ {b} }} }} ] }}"#,
            ports.join(",")
        )
    }

    #[test]
    fn cntlid_slices_are_disjoint_over_both_transports() {
        // Equal portids too: they are unique per transport only.
        let ports = [
            ("rdma", 0, "nqn.a"),
            ("tcp", 0, "nqn.a"),
            ("tcp", 1, "nqn.b"),
        ];
        let slices = cntlid_slices_of(&cntlid_doc(&ports, "", ""));
        assert_eq!(slices.len(), 3);
        assert_disjoint(&slices);
    }

    #[test]
    fn cntlid_slices_are_disjoint_for_mixed_ranges() {
        let ports = [
            ("tcp", 1, "nqn.a"),
            ("rdma", 2, "nqn.b"),
            ("tcp", 3, "nqn.b"),
        ];
        let slices = cntlid_slices_of(&cntlid_doc(
            &ports,
            r#""cntlid_min": "10", "cntlid_max": "109""#,
            r#""cntlid_min": "60", "cntlid_max": "65535""#,
        ));
        // tcp 1, tcp 3, rdma 2: all in the overlap, 60 to 109.
        assert_eq!(slices, [(60, 75), (92, 109), (76, 91)]);
    }

    #[test]
    fn cntlid_slices_of_one_transport_without_the_attributes() {
        // A port of a transport iotgt does not serve takes no slice.
        let ports = [
            ("tcp", 2, "nqn.b"),
            ("loop", 0, "nqn.a"),
            ("tcp", 1, "nqn.a"),
        ];
        let slices = |doc: &str| -> Vec<(u16, u16)> {
            let targets = from_str(doc, TransportType::Tcp).unwrap();
            targets.iter().map(|t| t.cntlid_range).collect()
        };
        assert_eq!(
            slices(&cntlid_doc(&ports, "", "")),
            [(1, 0x7FF7), (0x7FF8, CNTLID_MAX)]
        );
        assert_eq!(slices(&cntlid_doc(&ports[..1], "", "")), [(1, CNTLID_MAX)]);
    }

    #[test]
    fn cntlid_range_without_room_for_every_port_refused() {
        let ports = [("tcp", 1, "nqn.a"), ("rdma", 2, "nqn.b")];
        let refused = |a: &str, b: &str| {
            // By the process of either transport.
            let doc = cntlid_doc(&ports, a, b);
            let err = from_str(&doc, TransportType::Tcp).unwrap_err();
            assert_eq!(from_str(&doc, TransportType::Rdma).unwrap_err(), err);
            err
        };
        // No overlap, and one cntlid for two ports.
        let err = refused(r#""cntlid_max": "10""#, r#""cntlid_min": "11""#);
        assert!(err.contains("0 cntlids in common"), "{err}");
        let err = refused(r#""cntlid_max": "10""#, r#""cntlid_min": "10""#);
        assert!(err.contains("1 cntlids in common"), "{err}");
        let err = refused("", r#""cntlid_min": "65520""#);
        assert!(err.contains("0 cntlids in common"), "{err}");
        // Just enough.
        let doc = cntlid_doc(&ports, r#""cntlid_max": "10""#, r#""cntlid_min": "9""#);
        assert_eq!(cntlid_slices_of(&doc), [(9, 9), (10, 10)]);
        for bad in ["", "0", "-1", "abc", "65536"] {
            let err = refused("", &format!(r#""cntlid_max": "{bad}""#));
            assert!(
                err.contains("'nqn.b'")
                    && err.contains("cntlid_max")
                    && err.contains("not a number"),
                "{err}"
            );
        }
        // A port of the other transport that exports an undefined subsystem
        // counts, but adds no range.
        let doc = cntlid_doc(&[("tcp", 1, "nqn.a"), ("rdma", 2, "nqn.ghost")], "", "");
        let targets = from_str(&doc, TransportType::Tcp).unwrap();
        assert_eq!(targets[0].cntlid_range, (1, 0x7FF7));
        // A subsystem that no port exports does not count.
        let doc = cntlid_doc(&ports[..1], "", r#""cntlid_max": "abc""#);
        from_str(&doc, TransportType::Tcp).unwrap();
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
        assert!(
            parse(
                &tcp_doc(
                    r#"[ { "nqn": "nqn.a", "namespaces": [
                       { "nsid": 1025, "device": { "path": "/dev/sda" } } ] } ]"#,
                ),
                TransportType::Tcp,
            )
            .unwrap_err()
            .contains("nsid 1025 is above the limit of 1024")
        );
    }
}
