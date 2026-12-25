//! NVMe target configuration: [`NvmeConfig`], the protocol half of the
//! harness [`TargetConfig`](iotgt::harness::TargetConfig), and the
//! target-model structures an nvmetcli-format config file
//! ([`crate::nvmet`]) loads into.

use std::io;
use std::path::Path;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::ana;
use crate::registry::CNTLID_MAX;
use crate::subsystem::{HostTable, TlsMode, TransportType, check_nsid};
use iotgt::control::config::BackendConfig;

/// The keyring TLS PSKs are read from unless `--tls-keyring` names
/// another: the one nvme-cli and kernel nvmet use.
pub const DEFAULT_TLS_KEYRING: &str = ".nvme";

/// The NVMe-owned part of the target configuration, carried in
/// [`TargetConfig::proto`](iotgt::harness::TargetConfig::proto).
#[derive(Debug, Clone)]
pub struct NvmeConfig {
    /// Accept a host's header-digest request (TCP).
    pub allow_hdgst: bool,
    /// Accept a host's data-digest request (TCP).
    pub allow_ddgst: bool,
    /// Time limit from the accept to a complete ICReq, a TLS port's handshake
    /// included (TCP). Past it the connection is closed.
    ///
    /// Shorter than `TargetConfig::handshake_timeout`, which a host has until
    /// its Connect succeeds: a host answers at once up to here, but Linux then
    /// sets up all its other IO queues, one after another, before it sends the
    /// first IO Connect.
    pub icreq_timeout: Duration,
    /// Zero-copy sends (SENDMSG_ZC) with notification-gated buffer
    /// reuse (TCP).
    pub send_zc: bool,
    /// Busy-poll the transport's completion sources on the IO queue threads
    /// instead of sleeping on events (`--poll`): trades one core per IO
    /// thread for per-IO latency. Transport-interpreted; TCP ignores it.
    pub poll: bool,
    /// Advertised IO MAXCMD ceiling (entries): the maximum IO queue
    /// depth the host may use. The admin queue is unaffected.
    pub io_queue_size: u16,
    /// Per-CONNECTION receive-ring size in bytes (`0` = ring off; the classic
    /// per-recv scratch buffer is used). When non-zero and supported, each IO
    /// connection owns a provided-buffer ring of this size and recv draws from
    /// it (zero-copy receive); memory scales as (connections × this).
    pub recv_buf_bytes: usize,
    /// What the port accepts on a new connection: plaintext, TLS 1.3,
    /// or both (TCP; an RDMA port is always plain). From the config
    /// file's `addr.treq` and `addr.tsas`; a target built from flags
    /// alone is plain.
    pub tls: TlsMode,
    /// Name of the keyring a TLS port reads its PSKs from
    /// (`--tls-keyring`, default [`DEFAULT_TLS_KEYRING`]). Read by the
    /// TLS handshake only; a plain port never looks at it.
    pub tls_keyring: String,
    /// Test hooks of a TLS port; all unset in production.
    #[cfg(feature = "tls")]
    #[doc(hidden)]
    pub tls_hooks: crate::tcp::tls::Hooks,
    /// Subsystems served on this port.
    pub subsystems: Vec<SubsystemConfig>,
    /// DH-HMAC-CHAP settings of every host entry, keyed or not, by
    /// hostnqn. Hosts are global in nvmet, not per subsystem.
    /// The table is shared with the port; it holds the only reference to each
    /// entry, so a replaced entry's secrets drop with it.
    pub hosts: Arc<HostTable>,
    /// Allocatable cntlid slice, inclusive. A config file gives
    /// each of its ports a disjoint slice (see
    /// [`crate::nvmet::NvmetTarget::cntlid_range`]); a target without one
    /// owns the full spec range.
    pub cntlid_range: (u16, u16),
    /// ANA state of each group on this port.
    pub ana_states: ana::PortStates,
    /// Test-only: artificial per-write delay (microseconds) injected into
    /// memory-backed namespaces, emulating a slow real disk so recv-side data
    /// buffers stay referenced across the write. `0` keeps writes synchronous.
    pub mem_write_delay_us: u64,
}

/// The full NVMe target configuration: the harness engine knobs plus
/// [`NvmeConfig`]. Built from CLI flags — optionally overlaid with an
/// nvmetcli-format file ([`apply_file`]) — or [`single_memory`] in tests.
pub type TargetConfig = iotgt::harness::TargetConfig<NvmeConfig>;

/// The default [`NvmeConfig::icreq_timeout`]: what nvmet and the Linux host
/// each give a TLS handshake.
pub const DEFAULT_ICREQ_TIMEOUT: Duration = Duration::from_secs(10);

/// The default `TargetConfig::handshake_timeout`, from the accept until the
/// host's Connect has succeeded. Long enough for a host to do the TLS
/// handshakes of all its queues first; four of them have taken 12 s in a busy
/// VM.
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(120);

/// The setup deadline of a connection taken now, with `limit`
/// (`TargetConfig::handshake_timeout`) for its setup. A limit past what the
/// clock can hold, such as [`Duration::MAX`] for none, is about 30 years.
pub fn setup_deadline(limit: Duration) -> Instant {
    const NEVER: Duration = Duration::from_secs(30 * 365 * 24 * 3600);
    Instant::now() + limit.min(NEVER)
}

/// One subsystem, one memory namespace — the test/bring-up shape.
pub fn single_memory(nqn: &str, size_mb: u64) -> TargetConfig {
    TargetConfig {
        listen: "0.0.0.0:4420".parse().expect("static addr"),
        io_threads: 2,
        pin_threads: false,
        queue_buf_bytes: iotgt::engine::pool::DEFAULT_POOL_MB * 1024 * 1024,
        control_socket: None,
        idle_teardown: Some(Duration::from_secs(30)),
        handshake_timeout: DEFAULT_CONNECT_TIMEOUT,
        proto: NvmeConfig {
            allow_hdgst: true,
            allow_ddgst: true,
            icreq_timeout: DEFAULT_ICREQ_TIMEOUT,
            send_zc: false,
            poll: false,
            io_queue_size: 128,
            recv_buf_bytes: 0,
            tls: TlsMode::Plain,
            tls_keyring: DEFAULT_TLS_KEYRING.into(),
            #[cfg(feature = "tls")]
            tls_hooks: Default::default(),
            hosts: Arc::default(),
            subsystems: vec![SubsystemConfig {
                nqn: nqn.into(),
                serial: default_serial(),
                model: default_model(),
                allow_any_host: true,
                allowed_hosts: vec![],
                namespaces: vec![NamespaceConfig {
                    nsid: 1,
                    backend: BackendConfig::Memory { size_mb },
                    uuid: None,
                    ana_grpid: 1,
                }],
            }],
            cntlid_range: (1, CNTLID_MAX),
            ana_states: ana::DEFAULT_STATES,
            mem_write_delay_us: 0,
        },
    }
}

/// Overlay an nvmetcli-format config file (kernel nvmet's
/// save/restore schema): the file owns the target model — listen
/// address and subsystems — while engine tuning keeps whatever the
/// flags/defaults set.
///
/// A file defining several ports for `trtype` is served one
/// process per port: this call forks the extra port processes
/// ([`iotgt::harness::fork_per_port`]) and returns in every one of them
/// with its own port's model. The calling (foreground) process keeps
/// the lowest portid and its configured control socket; each forked
/// port derives `<socket>.port<id>` and dies with the parent
/// (`PDEATHSIG`).
///
/// A port the target cannot serve stops the call before any process is
/// forked: a TLS port in a build without the `tls` feature, or on a
/// machine without kernel TLS or without the PSK keyring that
/// `cfg.proto.tls_keyring` names (so that is set before the call).
///
/// Must be called before the target is spawned; the multi-port path
/// verifies the process is still single-threaded and errors otherwise.
pub fn apply_file(cfg: &mut TargetConfig, path: &Path, trtype: TransportType) -> io::Result<()> {
    let targets = crate::nvmet::load(path, trtype).map_err(io::Error::other)?;
    // Before any port process is forked: one port that cannot be served
    // stops them all, before any of them serves.
    for target in &targets {
        check_tls_build(target.tls)
            .map_err(|e| io::Error::other(format!("port {}: {e}", target.portid)))?;
    }
    // What every TLS port needs is the same (kernel TLS and the PSK
    // keyring), so it is checked once. Each port's process then sets up
    // its own TLS state, which a fork does not carry.
    #[cfg(feature = "tls")]
    if let Some(target) = targets.iter().find(|target| target.tls.is_tls()) {
        crate::tcp::tls::check(&cfg.proto)
            .map_err(|e| io::Error::other(format!("port {}: {e}", target.portid)))?;
    }
    let (index, mine) = iotgt::harness::fork_per_port(targets)?;
    cfg.listen = mine.listen;
    cfg.proto.tls = mine.tls;
    cfg.proto.subsystems = mine.subsystems;
    cfg.proto.hosts = Arc::new(HostTable::new(mine.hosts));
    cfg.proto.cntlid_range = mine.cntlid_range;
    cfg.proto.ana_states = mine.ana_states;
    if index > 0
        && let Some(sock) = &mut cfg.control_socket
    {
        sock.as_mut_os_string()
            .push(format!(".port{}", mine.portid));
    }
    Ok(())
}

/// Startup check: a port that does TLS needs a build with the `tls`
/// cargo feature. Without it the port is refused, since serving it in
/// plaintext would be a silent downgrade. The error says what to fix.
pub fn check_tls_build(mode: TlsMode) -> Result<(), String> {
    if mode.is_tls() && !cfg!(feature = "tls") {
        return Err(
            "tsas 'tls1.3' asks for TLS, but this binary was built without the `tls` feature; \
             rebuild with it (it is on by default: drop --no-default-features, \
             or add --features tls), or set the port's tsas to 'none'"
                .into(),
        );
    }
    Ok(())
}

/// One NVM subsystem.
#[derive(Debug, Clone)]
#[allow(missing_docs)] // schema: field names are the documented format
pub struct SubsystemConfig {
    pub nqn: String,
    pub serial: String,
    pub model: String,
    pub allow_any_host: bool,
    /// Hostnqns admitted when `allow_any_host` is off (nvmet-style ACL).
    pub allowed_hosts: Vec<String>,
    pub namespaces: Vec<NamespaceConfig>,
}

pub(crate) fn default_serial() -> String {
    "IOTGT0001".into()
}

pub(crate) fn default_model() -> String {
    "iotgt".into()
}

/// One namespace.
#[derive(Debug, Clone)]
#[allow(missing_docs)] // schema: field names are the documented format
pub struct NamespaceConfig {
    pub nsid: u32,
    pub backend: BackendConfig,
    /// Namespace UUID (nvmet's `device.uuid`); `None` derives one from
    /// (subsystem NQN, nsid). Set to keep host-visible identity
    /// (`/dev/disk/by-id`) across targets.
    pub uuid: Option<[u8; 16]>,
    /// ANA group (nvmet's `ana_grpid`).
    pub ana_grpid: u32,
}

/// Structural validation of a subsystem list, whatever source built it.
pub fn validate_subsystems(subsystems: &[SubsystemConfig]) -> Result<(), String> {
    if subsystems.is_empty() {
        return Err("at least one subsystem is required".into());
    }
    for subsys in subsystems {
        if subsys.nqn.is_empty() || subsys.nqn.len() > 223 {
            return Err(format!(
                "subsystem nqn '{}' invalid (1..=223 chars)",
                subsys.nqn
            ));
        }
        let mut seen = std::collections::BTreeSet::new();
        for ns in &subsys.namespaces {
            check_nsid(ns.nsid).map_err(|err| format!("{}: {err}", subsys.nqn))?;
            ana::check_grpid(ns.ana_grpid)
                .map_err(|err| format!("{}: nsid {}: {err}", subsys.nqn, ns.nsid))?;
            if !seen.insert(ns.nsid) {
                return Err(format!("{}: duplicate nsid {}", subsys.nqn, ns.nsid));
            }
            if let BackendConfig::Memory { size_mb } | BackendConfig::Null { size_mb } = &ns.backend
                && *size_mb == 0
            {
                return Err(format!(
                    "{}: nsid {}: size_mb must be > 0",
                    subsys.nqn, ns.nsid
                ));
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn subsystem(namespaces: Vec<NamespaceConfig>) -> SubsystemConfig {
        SubsystemConfig {
            nqn: "nqn.2026-06.io.iotgt:a".into(),
            serial: default_serial(),
            model: default_model(),
            allow_any_host: true,
            allowed_hosts: vec![],
            namespaces,
        }
    }

    fn mem(nsid: u32, size_mb: u64) -> NamespaceConfig {
        NamespaceConfig {
            nsid,
            backend: BackendConfig::Memory { size_mb },
            uuid: None,
            ana_grpid: 1,
        }
    }

    #[test]
    fn tls_keyring_defaults_to_the_nvme_keyring() {
        // `.nvme` is where `nvme gen-tls-key --insert` puts a PSK.
        assert_eq!(single_memory("nqn.a", 1).proto.tls_keyring, ".nvme");
    }

    #[test]
    fn valid_subsystems_pass() {
        validate_subsystems(&[subsystem(vec![mem(1, 64), mem(1024, 64)])]).unwrap();
    }

    #[test]
    fn structural_defects_rejected() {
        assert!(
            validate_subsystems(&[])
                .unwrap_err()
                .contains("at least one subsystem")
        );
        assert!(
            validate_subsystems(&[subsystem(vec![mem(1, 1), mem(1, 1)])])
                .unwrap_err()
                .contains("duplicate nsid")
        );
        assert!(
            validate_subsystems(&[subsystem(vec![mem(0, 1)])])
                .unwrap_err()
                .contains("reserved")
        );
        assert!(
            validate_subsystems(&[subsystem(vec![mem(1, 0)])])
                .unwrap_err()
                .contains("size_mb")
        );
        let mut bad_group = subsystem(vec![mem(1, 1)]);
        bad_group.namespaces[0].ana_grpid = 33;
        assert!(
            validate_subsystems(&[bad_group])
                .unwrap_err()
                .contains("nsid 1: ANA group 33")
        );
        let mut long_nqn = subsystem(vec![mem(1, 1)]);
        long_nqn.nqn = "n".repeat(224);
        assert!(
            validate_subsystems(&[long_nqn])
                .unwrap_err()
                .contains("nqn")
        );
    }
}
