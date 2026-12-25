//! NVMe control ops (`ADD_NAMESPACE`, `REMOVE_NAMESPACE`,
//! `LIST_NAMESPACE`, `LIST_CONTROLLER`, `SET_ANA_STATE`,
//! `SET_HOST_DHCHAP`) and the NVMe fields of `GET_STATS`, plugged into the
//! neutral server as [`CtlOps`] (built by [`crate::target::ctl_ops`]).
//!
//! Namespace mutations go through the subsystem's versioned table (IO
//! threads pick them up via their generation caches) and nudge
//! connected controllers' AERs through the `notify` callback (a mailbox
//! send to the admin thread), as does `SET_ANA_STATE`.
//! `SET_HOST_DHCHAP` replaces a host's entry in the port's DH-HMAC-CHAP
//! host table, which the next Connect and Negotiate read. Its secrets
//! reach no reply, error or log line, and this module's copies of them are
//! zeroed on drop.

use std::collections::BTreeMap;
use std::sync::Arc;

use crate::ana;
use crate::event::CtrlEvent;
use crate::registry::Registry;
use crate::subsystem::{Namespace, PortConfig, Subsystem, check_nsid};
use crate::target::warn_unlisted;
use iotgt::backend::AnyBackend;
use iotgt::control::config::BackendConfig;
use iotgt::control::server::{CtlOps, Response, build_backend};
use iotgt::engine::backend::Backend;
use serde::Deserialize;
use serde_json::json;
use tracing::info;
use zeroize::Zeroizing;

/// NVMe control request (the protocol ops; `GET_STATS` is the server's).
#[derive(Debug, Deserialize)]
#[serde(tag = "op", deny_unknown_fields)]
#[allow(non_camel_case_types)]
enum NvmeRequest {
    ADD_NAMESPACE {
        /// Defaults to the only subsystem when just one is configured.
        #[serde(default)]
        subsysnqn: Option<String>,
        nsid: u32,
        backend: BackendConfig,
        #[serde(default = "default_grpid")]
        ana_grpid: u32,
    },
    REMOVE_NAMESPACE {
        #[serde(default)]
        subsysnqn: Option<String>,
        nsid: u32,
    },
    LIST_NAMESPACE {
        #[serde(default)]
        subsysnqn: Option<String>,
    },
    LIST_CONTROLLER,
    /// Changes the ANA state of a group on this port, listed or not.
    SET_ANA_STATE {
        grpid: u32,
        state: String,
    },
    /// Changes a host's DH-HMAC-CHAP settings; absent fields stay, an empty
    /// string clears a secret or resets the hash or group.
    SET_HOST_DHCHAP {
        hostnqn: String,
        #[serde(default)]
        key: Option<Redacted>,
        #[serde(default)]
        ctrl_key: Option<Redacted>,
        #[serde(default)]
        hash: Option<String>,
        #[serde(default)]
        dhgroup: Option<String>,
    },
}

/// The ANA group of a namespace that names none, as in nvmet.
fn default_grpid() -> u32 {
    1
}

/// A request string that may hold a secret: its `Debug` prints nothing of
/// it, and it is zeroed on drop.
#[derive(Deserialize)]
#[serde(transparent)]
struct Redacted(Zeroizing<String>);

impl std::fmt::Debug for Redacted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("<redacted>")
    }
}

/// The answer to a `SET_HOST_DHCHAP` that does not parse. Fixed, because
/// the parser's message can echo a key.
const SET_HOST_DHCHAP_USAGE: &str = "bad request: SET_HOST_DHCHAP takes \"hostnqn\" and optional strings \"key\", \"ctrl_key\", \"hash\" and \"dhgroup\"";

/// The NVMe side of the control API.
pub struct NvmeCtl {
    /// The port model: the namespace ops change its subsystems'
    /// namespaces, and `SET_HOST_DHCHAP` its host table.
    pub port: Arc<PortConfig<AnyBackend>>,
    /// Live controllers, for `LIST_CONTROLLER` and `GET_STATS`.
    pub registry: Arc<Registry>,
    /// Invoked after a namespace or ANA state change: routes a typed
    /// controller event to the admin queue thread.
    pub notify: Box<dyn Fn(CtrlEvent) + Send + Sync>,
    /// Full online CPU group (kernel cpulist) for each IO thread, indexed by
    /// io-thread number (qid n maps to io thread `(n-1) % len`). The thread is
    /// pinned to the group's first CPU; `LIST_CONTROLLER` reports the whole
    /// group so the harness can steer NIC IRQ affinity across it.
    pub io_thread_groups: Vec<String>,
}

/// The ops [`NvmeCtl`] claims; each names an [`NvmeRequest`] variant
/// (kept in step by `ops_name_every_request_variant`).
const OPS: &[&str] = &[
    "ADD_NAMESPACE",
    "REMOVE_NAMESPACE",
    "LIST_NAMESPACE",
    "LIST_CONTROLLER",
    "SET_ANA_STATE",
    "SET_HOST_DHCHAP",
];

impl CtlOps for NvmeCtl {
    fn handle(&self, op: &str, request: serde_json::Value) -> Option<Response> {
        if !OPS.contains(&op) {
            return None;
        }
        Some(match serde_json::from_value::<NvmeRequest>(request) {
            Ok(request) => self.execute(request),
            Err(_) if op == "SET_HOST_DHCHAP" => Response::err(SET_HOST_DHCHAP_USAGE),
            Err(err) => Response::err(format!("bad request: {err}")),
        })
    }

    fn stats_extra(&self) -> serde_json::Map<String, serde_json::Value> {
        let subsystems: Vec<_> = self
            .port
            .subsystems
            .values()
            .map(|subsys| {
                json!({
                    "nqn": subsys.nqn,
                    "namespaces": subsys.snapshot().len(),
                })
            })
            .collect();
        // Identity for the per-queue rows: which controller (and
        // subsystem/host) each cntlid belongs to.
        let controller_info: Vec<_> = self
            .registry
            .snapshot()
            .into_iter()
            .map(|entry| {
                json!({
                    "cntlid": entry.cntlid,
                    "subsysnqn": entry.subsys_nqn,
                    "hostnqn": entry.hostnqn,
                    "discovery": entry.discovery,
                })
            })
            .collect();
        let mut map = serde_json::Map::new();
        map.insert("controllers".into(), json!(self.registry.len()));
        map.insert("controller_info".into(), json!(controller_info));
        map.insert("subsystems".into(), json!(subsystems));
        map
    }
}

impl NvmeCtl {
    /// Namespace JSON body shared by `LIST_NAMESPACE` and `LIST_CONTROLLER`.
    fn ns_json(&self, ns: &Namespace<AnyBackend>) -> serde_json::Value {
        json!({
            "nsid": ns.nsid,
            "blocks": ns.backend.nr_blocks(),
            "block_shift": ns.backend.block_shift(),
            "ana_grpid": ns.anagrpid,
            "ana_state": ana::state_name(self.port.ana.state(ns.anagrpid)),
        })
    }

    fn resolve(&self, subsysnqn: Option<&str>) -> Result<&Arc<Subsystem<AnyBackend>>, Response> {
        match subsysnqn {
            Some(nqn) => self
                .port
                .subsystem(nqn)
                .ok_or_else(|| Response::err(format!("unknown subsystem '{nqn}'"))),
            None if self.port.subsystems.len() == 1 => {
                Ok(self.port.subsystems.values().next().expect("len 1"))
            }
            None => Err(Response::err("subsysnqn required (multiple subsystems)")),
        }
    }

    /// `SET_HOST_DHCHAP`: applies the present fields to the host's entry in
    /// the port's table, all or nothing. A changed or cleared `key`
    /// withdraws the TLS PSKs generated with the old one. Neither the
    /// request's values nor the secrets reach the reply, an error or the
    /// log, and the values are zeroed when the request is done.
    fn set_host_dhchap(
        &self,
        hostnqn: &str,
        fields: [(&str, Option<Zeroizing<String>>); 4],
    ) -> Response {
        let names: Vec<&str> = fields
            .iter()
            .filter(|(_, v)| v.is_some())
            .map(|(n, _)| *n)
            .collect();
        let attrs: BTreeMap<String, Zeroizing<String>> = fields
            .into_iter()
            .filter_map(|(n, v)| v.map(|v| (n.to_owned(), v)))
            .collect();
        let mut key_changed = false;
        let updated = self.port.hosts.update(hostnqn, |cur| {
            let new = cur.with_attrs(&attrs)?;
            if new.ctrl_key.is_some() && new.key.is_none() {
                return Err("dhchap ctrl_key without key".to_owned());
            }
            key_changed = new.key != cur.key;
            Ok(new)
        });
        match updated {
            Ok(new) => {
                if key_changed {
                    self.port.generated_psks.withdraw(hostnqn);
                }
                info!(
                    hostnqn,
                    fields = names.join(","),
                    "host DH-HMAC-CHAP settings changed"
                );
                Response::ok(Some(json!({
                    "hostnqn": hostnqn,
                    "key": new.key.is_some(),
                    "ctrl_key": new.ctrl_key.is_some(),
                    "hash": new.hash.name(),
                    "dhgroup": new.dhgroup.name(),
                })))
            }
            Err(err) => Response::err(err),
        }
    }

    /// Runs `change` on a namespace table or the ANA states and, if it
    /// succeeds, raises the change count of the ANA log, both under the
    /// port's lock.
    fn change_ana_log(&self, change: impl FnOnce() -> Result<(), String>) -> Result<(), String> {
        let mut chgcnt = self.port.ana_chgcnt.lock().expect("ANA lock poisoned");
        change()?;
        *chgcnt += 1;
        Ok(())
    }

    fn execute(&self, request: NvmeRequest) -> Response {
        match request {
            NvmeRequest::SET_HOST_DHCHAP {
                hostnqn,
                key,
                ctrl_key,
                hash,
                dhgroup,
            } => self.set_host_dhchap(
                &hostnqn,
                [
                    ("key", key.map(|k| k.0)),
                    ("ctrl_key", ctrl_key.map(|k| k.0)),
                    ("hash", hash.map(Zeroizing::new)),
                    ("dhgroup", dhgroup.map(Zeroizing::new)),
                ],
            ),
            NvmeRequest::ADD_NAMESPACE {
                subsysnqn,
                nsid,
                backend,
                ana_grpid,
            } => {
                let subsys = match self.resolve(subsysnqn.as_deref()) {
                    Ok(subsys) => subsys,
                    Err(response) => return response,
                };
                if let Err(err) = check_nsid(nsid).and_then(|()| ana::check_grpid(ana_grpid)) {
                    return Response::err(err);
                }
                let backend = match build_backend(&backend, self.port.recv_buf_bytes > 0) {
                    Ok(backend) => backend,
                    Err(err) => return Response::err(err.to_string()),
                };
                let ns = Namespace {
                    nsid,
                    backend: Arc::new(backend),
                    // Derived from the resolved subsystem NQN (not the request's
                    // optional selector), unique per subsystem. Deliberately no
                    // uuid in this payload: only the config file can pin one;
                    // runtime adds always take the derived identity.
                    uuid: crate::subsystem::namespace_uuid(&subsys.nqn, nsid),
                    anagrpid: ana_grpid,
                };
                if let Err(err) = self.change_ana_log(|| subsys.add_namespace(ns)) {
                    return Response::err(err);
                }
                info!(nsid, subsys = %subsys.nqn, "namespace added");
                warn_unlisted(&self.port.ana, &subsys.nqn, nsid, ana_grpid);
                (self.notify)(CtrlEvent::NsChanged {
                    subsys: subsys.nqn.as_str().into(),
                });
                Response::ok(None)
            }
            NvmeRequest::REMOVE_NAMESPACE { subsysnqn, nsid } => {
                let subsys = match self.resolve(subsysnqn.as_deref()) {
                    Ok(subsys) => subsys,
                    Err(response) => return response,
                };
                if let Err(err) = self.change_ana_log(|| subsys.remove_namespace(nsid)) {
                    return Response::err(err);
                }
                info!(nsid, subsys = %subsys.nqn, "namespace removed");
                (self.notify)(CtrlEvent::NsChanged {
                    subsys: subsys.nqn.as_str().into(),
                });
                Response::ok(None)
            }
            NvmeRequest::LIST_NAMESPACE { subsysnqn } => {
                let subsys = match self.resolve(subsysnqn.as_deref()) {
                    Ok(subsys) => subsys,
                    Err(response) => return response,
                };
                let table = subsys.snapshot();
                let list: Vec<_> = table.values().map(|ns| self.ns_json(ns)).collect();
                Response::ok(Some(json!({ "namespaces": list })))
            }
            NvmeRequest::SET_ANA_STATE { grpid, state } => {
                let changed = ana::check_grpid(grpid).and_then(|()| {
                    let new = ana::state_from_name(&state)
                        .ok_or_else(|| format!("unknown ANA state '{state}'"))?;
                    // The state it already has is a change too, as in nvmet.
                    self.change_ana_log(|| {
                        self.port.ana.set(grpid, new);
                        Ok(())
                    })
                });
                if let Err(err) = changed {
                    return Response::err(err);
                }
                info!(ana_grpid = grpid, %state, "ANA state changed");
                // After the change: a log read that the notice causes sees it.
                (self.notify)(CtrlEvent::AnaChanged);
                Response::ok(None)
            }
            NvmeRequest::LIST_CONTROLLER => self.list_controller(),
        }
    }

    fn list_controller(&self) -> Response {
        let controllers: Vec<_> = self
            .registry
            .snapshot()
            .into_iter()
            .map(|entry| {
                let namespaces: Vec<_> = self
                    .port
                    .subsystem(&entry.subsys_nqn)
                    .map(|subsys| {
                        subsys
                            .snapshot()
                            .values()
                            .map(|ns| self.ns_json(ns))
                            .collect()
                    })
                    .unwrap_or_default();
                let n = self.io_thread_groups.len();
                let queues: Vec<_> = entry
                    .queues
                    .iter()
                    .map(|q| {
                        // qid 0 is the admin thread (unpinned); io qid n is
                        // served by io thread (n-1) % n_io_threads.
                        let group = if q.qid == 0 || n == 0 {
                            "*"
                        } else {
                            &self.io_thread_groups[(usize::from(q.qid) - 1) % n]
                        };
                        // Live affinity (re-read by tid), so it reflects
                        // any post-connect re-pinning -- not the snapshot
                        // taken at Connect (q.cpus).
                        let cpus = iotgt::cpus::thread::cpus_of(q.tid);
                        json!({ "qid": q.qid, "depth": q.sqsize, "tid": q.tid,
                                "cpus": cpus, "group_cpus": group, "peer": q.peer })
                    })
                    .collect();
                json!({
                    "cntlid": entry.cntlid,
                    "subsysnqn": entry.subsys_nqn,
                    "hostnqn": entry.hostnqn,
                    "discovery": entry.discovery,
                    "kato_ms": entry.liveness.kato_ms(),
                    "queues": queues,
                    "namespaces": namespaces,
                })
            })
            .collect();
        // Discoverable inventory: what the discovery log would
        // advertise, reported even with no controller connected.
        let port_subsystems: Vec<_> = self
            .port
            .subsystems
            .values()
            .map(|subsys| {
                let namespaces: Vec<_> = subsys
                    .snapshot()
                    .values()
                    .map(|ns| self.ns_json(ns))
                    .collect();
                json!({ "nqn": subsys.nqn, "namespaces": namespaces })
            })
            .collect();
        // An array from day one: multi-port is on the roadmap and
        // the wire shape shouldn't need a breaking rename then.
        Response::ok(Some(json!({
            "pid": std::process::id(),
            "ports": [{
                "traddr": self.port.traddr,
                "trsvcid": self.port.trsvcid,
                "subsystems": port_subsystems,
            }],
            "controllers": controllers,
        })))
    }
}

#[cfg(test)]
mod tests {
    /// A `SET_HOST_DHCHAP` request's `Debug` shows no secret.
    #[test]
    fn set_host_dhchap_debug_hides_secrets() {
        let request: NvmeRequest = serde_json::from_value(serde_json::json!({
            "op": "SET_HOST_DHCHAP", "hostnqn": "h",
            "key": "DHHC-1:00:abc:", "ctrl_key": "DHHC-1:00:def:",
        }))
        .unwrap();
        let shown = format!("{request:?}");
        assert!(!shown.contains("DHHC") && !shown.contains("abc"), "{shown}");
    }

    use super::{NvmeRequest, OPS};

    /// `OPS` and the `NvmeRequest` variants cannot drift: every name in
    /// `OPS` is a variant (a bare `{"op": name}` parses, or fails only
    /// for a missing field), and serde's list of expected variants is
    /// exactly `OPS`.
    #[test]
    fn ops_name_every_request_variant() {
        for op in OPS {
            if let Err(err) = serde_json::from_value::<NvmeRequest>(serde_json::json!({ "op": op }))
            {
                assert!(err.to_string().starts_with("missing field"), "{op}: {err}");
            }
        }
        let err = serde_json::from_value::<NvmeRequest>(serde_json::json!({ "op": "NO_SUCH_OP" }))
            .unwrap_err()
            .to_string();
        let expected: Vec<String> = OPS.iter().map(|op| format!("`{op}`")).collect();
        assert_eq!(
            err,
            format!(
                "unknown variant `NO_SUCH_OP`, expected one of {}",
                expected.join(", ")
            )
        );
    }
}
