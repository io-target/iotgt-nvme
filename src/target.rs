//! The NVMe side of the harness, shared by both transports: the port state
//! every connection of a bind shares ([`NvmePort`]), the NVMe control ops,
//! and routing a connection to a queue thread by its qid. The TCP and RDMA
//! [`Transport`](iotgt::harness::Transport) impls delegate here.

use std::collections::BTreeMap;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;

use crate::ana;
use crate::event::CtrlEvent;
use crate::registry::Registry;
use crate::subsystem::{
    AnaStates, Namespace, PortConfig, Subsystem, TlsMode, TransportType, check_nsid,
};
use iotgt::backend::AnyBackend;
use iotgt::control::server::{CtlOps, build_backend};
use iotgt::harness::Route;

use crate::config::TargetConfig;
use crate::ctl::NvmeCtl;

/// NVMe state built once per bind and shared by every connection on it
/// (the transports' [`Transport::Port`](iotgt::harness::Transport::Port)).
pub struct NvmePort {
    /// The served port model: subsystems with their namespace tables, plus
    /// the per-port limits a Connect is checked against.
    pub port: Arc<PortConfig<AnyBackend>>,
    /// The port's live controllers; cntlids come from the configured
    /// `cntlid_range`.
    pub registry: Arc<Registry>,
    /// The TLS state of a TCP port that does TLS; `None` on a plain
    /// port, and always on RDMA. The TCP handshake serves a connection
    /// through it before the ICReq exchange.
    #[cfg(feature = "tls")]
    pub(crate) tls: Option<crate::tcp::tls::Acceptor>,
}

impl NvmePort {
    /// What the port accepts on a new connection: plaintext, TLS 1.3,
    /// or both. The TCP handshake reads it before the first byte.
    pub fn tls_mode(&self) -> TlsMode {
        self.port.tls
    }
}

/// Build the port state from the configured subsystems. `bound` is the
/// listener's actual local address, so ephemeral ports (`--listen …:0`)
/// report the real port in discovery log entries and `LIST_CONTROLLER`,
/// not the configured 0. `trtype` is the serving fabric. The port comes
/// without TLS state; the TCP transport adds it for a TLS port.
pub fn build_port(
    cfg: &TargetConfig,
    bound: SocketAddr,
    trtype: TransportType,
) -> io::Result<NvmePort> {
    let nvme = &cfg.proto;
    for (grpid, state) in nvme.ana_states.iter().enumerate().skip(1) {
        if *state != 0 && ana::state_name(*state).is_none() {
            return Err(io::Error::other(format!(
                "ANA group {grpid}: unknown state {state:#x}"
            )));
        }
    }
    let ana = AnaStates::new(&nvme.ana_states);
    let mut subsystems = BTreeMap::new();
    for spec in &nvme.subsystems {
        let mut namespaces = BTreeMap::new();
        for ns in &spec.namespaces {
            // Again here: a config built in code has passed no other check.
            check_nsid(ns.nsid)
                .and_then(|()| {
                    ana::check_grpid(ns.ana_grpid).map_err(|err| format!("nsid {}: {err}", ns.nsid))
                })
                .map_err(|err| io::Error::other(format!("{}: {err}", spec.nqn)))?;
            warn_unlisted(&ana, &spec.nqn, ns.nsid, ns.ana_grpid);
            let backend =
                build_backend(&ns.backend, nvme.recv_buf_bytes > 0).map_err(io::Error::other)?;
            // Test-only slow-disk emulation for memory namespaces.
            if nvme.mem_write_delay_us > 0
                && let AnyBackend::Memory(m) = &backend
            {
                m.set_write_delay_us(nvme.mem_write_delay_us);
            }
            // Configured identity wins; otherwise derive from (NQN, nsid).
            let uuid = ns
                .uuid
                .unwrap_or_else(|| crate::subsystem::namespace_uuid(&spec.nqn, ns.nsid));
            namespaces.insert(
                ns.nsid,
                Arc::new(Namespace {
                    nsid: ns.nsid,
                    backend: Arc::new(backend),
                    uuid,
                    anagrpid: ns.ana_grpid,
                }),
            );
        }
        let subsystem = Arc::new(Subsystem::new(
            spec.nqn.clone(),
            spec.serial.clone(),
            spec.model.clone(),
            spec.allow_any_host,
            spec.allowed_hosts.clone(),
            namespaces,
        ));
        subsystems.insert(spec.nqn.clone(), subsystem);
    }
    let port = Arc::new(PortConfig {
        traddr: bound.ip().to_string(),
        trsvcid: bound.port().to_string(),
        trtype,
        tls: nvme.tls,
        max_qid: u16::try_from(cfg.io_threads.max(1)).unwrap_or(1),
        io_queue_size: nvme.io_queue_size,
        queue_buf_bytes: cfg.queue_buf_bytes,
        recv_buf_bytes: nvme.recv_buf_bytes,
        poll: nvme.poll,
        subsystems,
        hosts: Arc::clone(&nvme.hosts),
        generated_psks: Arc::default(),
        ana_chgcnt: Default::default(),
        ana,
    });
    let registry = Registry::new(nvme.cntlid_range.0, nvme.cntlid_range.1);
    Ok(NvmePort {
        port,
        registry,
        #[cfg(feature = "tls")]
        tls: None,
    })
}

/// Warn if the port does not list the ANA group of a namespace that it is
/// about to serve.
pub(crate) fn warn_unlisted(ana: &AnaStates, nqn: &str, nsid: u32, grpid: u32) {
    if !ana.listed(grpid) {
        tracing::warn!(
            subsys = nqn,
            nsid,
            ana_grpid = grpid,
            "the port does not list the namespace's ANA group: served as inaccessible, as in nvmet"
        );
    }
}

/// The NVMe control ops over `port`. `notify` routes a controller event
/// (namespace or ANA state change) to the admin queue thread; `groups` is
/// each IO thread's online CPU group, reported per queue by
/// `LIST_CONTROLLER`.
pub fn ctl_ops(
    port: &Arc<NvmePort>,
    notify: Box<dyn Fn(CtrlEvent) + Send + Sync>,
    groups: &[String],
) -> Box<dyn CtlOps> {
    Box::new(NvmeCtl {
        port: Arc::clone(&port.port),
        registry: Arc::clone(&port.registry),
        notify,
        io_thread_groups: groups.to_vec(),
    })
}

/// The queue thread for a connection by its NVMe qid: the admin queue
/// (qid 0) goes to the admin thread, IO qid n to IO thread `(n - 1) % N`.
pub fn route_of(qid: u16) -> Route {
    match qid {
        0 => Route::Admin,
        n => Route::Io(usize::from(n) - 1),
    }
}

#[cfg(test)]
mod tests {
    use super::{build_port, ctl_ops, route_of};
    use crate::ana::state;
    use crate::config::{TargetConfig, single_memory};
    use crate::subsystem::TransportType;
    use crate::testutil::logged;
    use iotgt::harness::Route;
    use serde_json::json;
    use std::sync::Arc;

    /// Builds the port of `cfg`; its log, or the error.
    fn build(cfg: &TargetConfig) -> Result<String, String> {
        let mut result = Ok(());
        let log = logged(|| {
            result = build_port(cfg, cfg.listen, TransportType::Tcp).map(drop);
        });
        result.map(|()| log).map_err(|err| err.to_string())
    }

    #[test]
    fn a_namespace_in_an_unlisted_group_is_warned_about() {
        let mut cfg = single_memory("nqn.a", 1);
        assert_eq!(build(&cfg).unwrap(), "", "group 1");
        cfg.proto.subsystems[0].namespaces[0].ana_grpid = 5;
        let log = build(&cfg).unwrap();
        assert!(
            log.contains("WARN") && log.contains("nqn.a") && log.contains("nsid=1 ana_grpid=5"),
            "{log}"
        );
        cfg.proto.ana_states[5] = state::INACCESSIBLE;
        assert_eq!(build(&cfg).unwrap(), "", "listed");

        // And one that is added later.
        let port = build_port(&cfg, cfg.listen, TransportType::Tcp).unwrap();
        let ops = ctl_ops(&Arc::new(port), Box::new(|_| {}), &[]);
        for (nsid, grpid, warned) in [(2, 5, false), (3, 6, true)] {
            let request = json!({
                "op": "ADD_NAMESPACE", "nsid": nsid, "ana_grpid": grpid,
                "backend": { "type": "memory", "size_mb": 1 },
            });
            let log = logged(|| drop(ops.handle("ADD_NAMESPACE", request)));
            assert!(log.contains("namespace added"), "{log}");
            assert_eq!(log.contains("nsid=3 ana_grpid=6"), warned, "{log}");
        }
    }

    #[test]
    fn a_state_change_is_logged_and_lists_the_group() {
        let cfg = single_memory("nqn.a", 1);
        let port = build_port(&cfg, cfg.listen, TransportType::Tcp).unwrap();
        let ops = ctl_ops(&Arc::new(port), Box::new(|_| {}), &[]);
        let run = |op: &str, request| logged(|| drop(ops.handle(op, request)));
        let set = |grpid: u32| {
            let request = json!({ "op": "SET_ANA_STATE", "grpid": grpid, "state": "change" });
            run("SET_ANA_STATE", request)
        };
        assert_eq!(set(33), "", "refused");
        let log = set(6);
        assert_eq!(log.lines().count(), 1, "{log}");
        assert!(
            log.contains("ANA state changed ana_grpid=6 state=change"),
            "{log}"
        );
        // Listed now: no warning that it is served as inaccessible.
        let add = json!({
            "op": "ADD_NAMESPACE", "nsid": 2, "ana_grpid": 6,
            "backend": { "type": "memory", "size_mb": 1 },
        });
        let log = run("ADD_NAMESPACE", add);
        assert!(
            log.contains("namespace added") && !log.contains("WARN"),
            "{log}"
        );
    }

    #[test]
    fn a_config_built_in_code_is_checked() {
        for grpid in [0, 33] {
            let mut cfg = single_memory("nqn.a", 1);
            cfg.proto.subsystems[0].namespaces[0].ana_grpid = grpid;
            assert!(
                build(&cfg)
                    .unwrap_err()
                    .contains("nqn.a: nsid 1: ANA group")
            );
        }
        let mut cfg = single_memory("nqn.a", 1);
        cfg.proto.ana_states[2] = 7;
        assert_eq!(build(&cfg).unwrap_err(), "ANA group 2: unknown state 0x7");
    }

    #[test]
    fn route_of_maps_admin_and_io_qids() {
        assert_eq!(route_of(0), Route::Admin);
        assert_eq!(route_of(1), Route::Io(0));
        assert_eq!(route_of(5), Route::Io(4));
        assert_eq!(route_of(u16::MAX), Route::Io(usize::from(u16::MAX) - 1));
    }
}
