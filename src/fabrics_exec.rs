//! Fabrics command execution: Connect (admin + IO) and Property Get/Set.
//! AUTH_SEND and AUTH_RECEIVE, which may await DH work, are routed to
//! `auth_exec` by `dispatch::execute`.

use std::rc::Rc;
use std::sync::Arc;

use crate::fabrics::{self, ConnectCommand, PropertyCommand, fctype, prop};
use crate::spec::Sqe;
use crate::status;
use tracing::{debug, info, warn};
use zerocopy::{FromBytes, IntoBytes};

use crate::auth_exec::Session;
use crate::controller::CcEffect;
use crate::dispatch::{ConnCtx, Outcome, Role};
use crate::liveness::granted_kato_ms;
use crate::registry::{IoConnectError, QueueInfo};
use iotgt::cpus::thread::{current_cpus, current_tid};
use iotgt::engine::backend::Backend;

/// NUL/space-trimmed string from a fixed NQN field.
pub fn nqn_str(raw: &[u8]) -> &str {
    let end = raw.iter().position(|&b| b == 0).unwrap_or(raw.len());
    std::str::from_utf8(&raw[..end]).unwrap_or("").trim_end()
}

/// This queue's identity for the registry. Connect executes on the
/// owning queue thread, so the tid recorded here is the thread serving
/// this queue.
fn queue_info<B: Backend>(ctx: &ConnCtx<B>) -> QueueInfo {
    QueueInfo {
        qid: ctx.queue.qid(),
        sqsize: ctx.queue.sqsize(),
        tid: current_tid(),
        cpus: current_cpus(),
        peer: ctx.peer.clone(),
        tls: ctx.tls_peer().is_some(),
    }
}

/// Route one fabrics command other than the in-band authentication ones
/// (Connect, Property Get / Set).
pub fn execute<B: Backend>(ctx: &Rc<ConnCtx<B>>, sqe: &Sqe) -> Outcome {
    let cmd_bytes = sqe.as_bytes();
    let fct = cmd_bytes[4];
    match fct {
        fctype::CONNECT => connect(ctx, sqe),
        fctype::PROPERTY_GET | fctype::PROPERTY_SET => property(ctx, sqe, fct),
        _ => {
            warn!(
                qid = ctx.queue.qid(),
                fctype = fct,
                "unsupported fabrics command"
            );
            Outcome::status(ctx.cqe(0, sqe.cid.get(), status::INVALID_OPCODE | status::DNR))
        }
    }
}

fn connect<B: Backend>(ctx: &Rc<ConnCtx<B>>, sqe: &Sqe) -> Outcome {
    let cmd = ConnectCommand::ref_from_bytes(sqe.as_bytes()).expect("64B, align 1");
    let cid = cmd.cid.get();
    let data = &ctx.connect_data;
    let subsysnqn = nqn_str(&data.subsysnqn);
    let hostnqn = nqn_str(&data.hostnqn);
    // Whatever it returns, the admin queue's pre-Connect window is over
    // (`ConnCtx::liveness_interval`).
    if let Role::Admin(admin) = &ctx.role {
        admin.connect_ran.set(true);
    }

    if cmd.recfmt.get() != 0 {
        return Outcome::status(ctx.cqe(0, cid, status::CONNECT_FORMAT | status::DNR));
    }
    // On a TLS connection the PSK must be one made for the host that
    // connects (design 5.3): access lists are by host NQN, so without
    // this a host holding any valid PSK could connect under another
    // host's NQN. The identity's subsystem is not compared: one PSK may
    // serve several subsystems and discovery. nvmet has no such check.
    if let Some(tls) = ctx.tls_peer()
        && tls.hostnqn != hostnqn
    {
        warn!(
            qid = ctx.queue.qid(),
            hostnqn,
            psk_hostnqn = tls.hostnqn,
            "connect refused: the TLS PSK was made for another host"
        );
        return Outcome::status(ctx.cqe(0, cid, status::CONNECT_INVALID_HOST | status::DNR));
    }
    // A generated PSK must still be served: it may have been withdrawn
    // since the handshake (`GeneratedPsks::withdraw`), and nothing after
    // this asks the host for its new key. DNR: this PSK is never served
    // again.
    if let Some(identity) = ctx.tls_peer().and_then(|t| t.generated_identity.as_ref())
        && ctx
            .port
            .generated_psks
            .lookup(identity, std::time::Instant::now())
            .is_none()
    {
        warn!(
            qid = ctx.queue.qid(),
            hostnqn, "connect refused: the generated TLS PSK is no longer valid"
        );
        return Outcome::status(ctx.cqe(0, cid, status::AUTH_REQUIRED | status::DNR));
    }

    match &ctx.role {
        Role::Admin(admin) => {
            // The queue is tearing down (`close`), or its controller was
            // already retired or abandoned: a slot task that only now runs
            // the Connect (during the drain, or from a queue leaked when
            // its connection future was dropped) must not create a
            // controller, since nothing would remove it. nvmet refuses a
            // command on a dying SQ the same way.
            if admin.closing.get() || admin.retired.get() {
                return Outcome::status(ctx.cqe(0, cid, status::INVALID_FIELD | status::DNR));
            }
            // One Connect per queue: a second Connect on an already-bound
            // admin queue would mint and leak another cntlid and silently
            // overwrite the controller's identity (the connect_data is
            // fixed at queue setup, so it would also ignore the new
            // capsule). Reject, as nvmet does.
            if admin.cntlid.get() != 0 {
                return Outcome::status(ctx.cqe(
                    0,
                    cid,
                    status::CONNECT_INVALID_PARAM | status::DNR,
                ));
            }
            // Resolve the subsystem: the well-known discovery NQN or a
            // configured NVM subsystem.
            let discovery = subsysnqn == fabrics::DISCOVERY_NQN;
            // The host's key, if it has one. Discovery never authenticates.
            let mut host_auth = None;
            if discovery {
                admin.discovery.set(true);
            } else {
                let Some(subsys) = ctx.port.subsystem(subsysnqn) else {
                    info!(subsysnqn, "connect to unknown subsystem");
                    return Outcome::status(ctx.cqe(
                        status::connect_invalid_param_result(true, 256),
                        cid,
                        status::CONNECT_INVALID_PARAM | status::DNR,
                    ));
                };
                if !subsys.admits(hostnqn) {
                    info!(subsysnqn, hostnqn, "connect from disallowed host");
                    return Outcome::status(ctx.cqe(
                        0,
                        cid,
                        status::CONNECT_INVALID_HOST | status::DNR,
                    ));
                }
                // nvmet_setup_auth: only a subsystem that checks the ACL
                // asks a listed host with a key to authenticate, and not
                // on a TLS queue, where it loads no host key: the PSK has
                // already authenticated the host (design 5.2).
                if !subsys.allow_any_host && ctx.tls_peer().is_none() {
                    host_auth = ctx
                        .port
                        .hosts
                        .get(hostnqn)
                        .filter(|host| host.key.is_some());
                }
                *admin.subsys.borrow_mut() = Some(Arc::clone(subsys));
            }
            if data.cntlid.get() != 0xFFFF {
                // Dynamic controller model only.
                return Outcome::status(ctx.cqe(
                    status::connect_invalid_param_result(true, 16),
                    cid,
                    status::CONNECT_INVALID_PARAM | status::DNR,
                ));
            }
            // IO queues the controller may install: the port's offered
            // count (discovery controllers get none).
            let max_qid = if discovery { 0 } else { ctx.port.max_qid };
            // Discovery controllers default to 120s KATO, others take the
            // host's value, rounded up to whole seconds as nvmet does.
            let kato = granted_kato_ms(if cmd.kato.get() == 0 && discovery {
                120_000
            } else {
                cmd.kato.get()
            });
            let Some(cntlid) = ctx.registry.allocate(
                subsysnqn,
                hostnqn,
                max_qid,
                kato,
                queue_info(ctx),
                discovery,
                host_auth.is_some(),
            ) else {
                return Outcome::status(ctx.cqe(0, cid, status::CONNECT_CTRL_BUSY | status::DNR));
            };
            admin.cntlid.set(cntlid);
            ctx.queue.stats().owner.set(u32::from(cntlid));
            // The controller's shared liveness: its KATO (seeded with the
            // value granted here) and the traffic mark its IO queues
            // publish into.
            if let Some(liveness) = ctx.registry.liveness(cntlid) {
                let _ = admin.liveness.set(liveness);
            }
            info!(
                cntlid,
                subsysnqn,
                hostnqn,
                kato,
                tls = ctx.tls_peer().is_some(),
                "controller created"
            );
            let mut result = u32::from(cntlid);
            if let Some(host_auth) = host_auth {
                *admin.auth.borrow_mut() = Some(Box::new(Session::new(
                    host_auth,
                    std::time::Instant::now(),
                    crate::auth_exec::auth_timeout(admin),
                )));
                result |= fabrics::CONNECT_ATR;
            }
            Outcome::status(ctx.cqe(result, cid, status::SUCCESS))
        }
        Role::Io(io) => {
            if io.cntlid.get() != 0 {
                // Already connected: reject a duplicate Connect.
                return Outcome::status(ctx.cqe(
                    0,
                    cid,
                    status::CONNECT_INVALID_PARAM | status::DNR,
                ));
            }
            let cntlid = data.cntlid.get();
            match ctx
                .registry
                .install_io_queue(cntlid, subsysnqn, hostnqn, queue_info(ctx))
            {
                Ok(entry) => {
                    io.cntlid.set(cntlid);
                    ctx.queue.stats().owner.set(u32::from(cntlid));
                    // Always hold the controller's liveness, even at KATO
                    // 0: a later Set Features KATO arms traffic-based
                    // keep-alive on this queue too, and the KATO is read
                    // live rather than snapshotted here.
                    let _ = io.liveness.set(Arc::clone(&entry.liveness));
                    if !entry.discovery
                        && let Some(subsys) = ctx.port.subsystem(&entry.subsys_nqn)
                    {
                        let _ = io.subsys.set(Arc::clone(subsys));
                    }
                    debug!(cntlid, qid = ctx.queue.qid(), "io queue connected");
                    Outcome::status(ctx.cqe(u32::from(cntlid), cid, status::SUCCESS))
                }
                Err(IoConnectError::AuthPending) => {
                    warn!(
                        cntlid,
                        qid = ctx.queue.qid(),
                        "io connect before authentication"
                    );
                    Outcome::status(ctx.cqe(0, cid, status::AUTH_REQUIRED | status::DNR))
                }
                Err(err) => {
                    warn!(cntlid, qid = ctx.queue.qid(), ?err, "io connect rejected");
                    // As nvmet: the qid, subsysnqn if this port has no such
                    // subsystem, else cntlid. nvmet refuses QueueExists with
                    // another status and has no TlsMismatch.
                    let (in_data, offset) = match err {
                        IoConnectError::InvalidQid | IoConnectError::QueueExists => (false, 42),
                        _ if subsysnqn != fabrics::DISCOVERY_NQN
                            && ctx.port.subsystem(subsysnqn).is_none() =>
                        {
                            (true, 256)
                        }
                        _ => (true, 16),
                    };
                    Outcome::status(ctx.cqe(
                        status::connect_invalid_param_result(in_data, offset),
                        cid,
                        status::CONNECT_INVALID_PARAM | status::DNR,
                    ))
                }
            }
        }
    }
}

fn property<B: Backend>(ctx: &Rc<ConnCtx<B>>, sqe: &Sqe, fct: u8) -> Outcome {
    let cmd = PropertyCommand::ref_from_bytes(sqe.as_bytes()).expect("64B, align 1");
    let cid = cmd.cid.get();
    let Role::Admin(admin) = &ctx.role else {
        return Outcome::status(ctx.cqe(0, cid, status::INVALID_FIELD | status::DNR));
    };
    let offset = cmd.offset.get();

    if fct == fctype::PROPERTY_GET {
        let value: u64 = match offset {
            prop::CAP => admin.regs.borrow().cap,
            // NVMe 1.3.0. (Kernel nvmet reports NVMET_DEFAULT_VS = 2.1.0.)
            prop::VS => 0x0001_0300,
            prop::CC => u64::from(admin.regs.borrow().cc()),
            prop::CSTS => u64::from(admin.regs.borrow().csts()),
            _ => {
                return Outcome::status(ctx.cqe(0, cid, status::INVALID_FIELD | status::DNR));
            }
        };
        let mut cqe = ctx.cqe(0, cid, status::SUCCESS);
        // Property Get returns the value in DW0+DW1.
        #[allow(clippy::cast_possible_truncation)]
        cqe.result.set(value as u32);
        #[allow(clippy::cast_possible_truncation)]
        cqe.rsvd.set((value >> 32) as u32);
        return Outcome::status(cqe);
    }

    // Property Set: refused until a keyed host authenticates, so it can
    // not enable the controller first.
    if admin.auth_pending() {
        return Outcome::status(ctx.cqe(0, cid, status::AUTH_REQUIRED | status::DNR));
    }
    let value = cmd.value.get();
    match offset {
        prop::CC => {
            // CC writes are only valid after Connect has bound the
            // controller; enabling an unbound controller (cntlid 0,
            // no subsystem) violates the fabrics enable sequence.
            if admin.cntlid.get() == 0 {
                return Outcome::status(ctx.cqe(0, cid, status::INVALID_FIELD | status::DNR));
            }
            #[allow(clippy::cast_possible_truncation)]
            let effect = admin.regs.borrow_mut().write_cc(value as u32);
            match effect {
                CcEffect::Enabled => debug!(cntlid = admin.cntlid.get(), "controller enabled"),
                CcEffect::Shutdown => {
                    info!(cntlid = admin.cntlid.get(), "controller shutdown requested");
                }
                CcEffect::Disabled => {
                    debug!(cntlid = admin.cntlid.get(), "controller disabled");
                }
                CcEffect::None => {}
            }
            Outcome::status(ctx.cqe(0, cid, status::SUCCESS))
        }
        _ => Outcome::status(ctx.cqe(0, cid, status::INVALID_FIELD | status::DNR)),
    }
}

#[cfg(test)]
mod tests {
    use crate::registry::Registry;

    use super::*;
    use crate::dispatch::ConnCtx;
    use crate::testutil::NoBackend;
    use crate::testutil::{
        HOST, SUBSYS, connect_data, connect_sqe, discovery_admin, io_ctx_of, keyed_admin, logged,
        tls_peer,
    };

    /// The combined status code of an outcome (SCT/SC, DNR, no phase bit).
    fn status_of(outcome: &Outcome) -> u16 {
        outcome.cqe.status.get() >> 1
    }

    #[test]
    fn connect_grants_kato_in_whole_seconds() {
        let registry = Registry::new(1, 0xffef);
        let ctx = discovery_admin(&registry);
        let outcome = execute(&ctx, &connect_sqe(1_500));
        assert_eq!(status_of(&outcome), status::SUCCESS);
        let cntlid = u16::try_from(outcome.cqe.result.get()).expect("cntlid");
        assert_eq!(registry.liveness(cntlid).unwrap().kato_ms(), 2_000);
    }

    /// A Connect that reaches an admin queue already tearing down (a slot
    /// task that only got to it during the drain) is refused, as nvmet
    /// refuses commands on a dying SQ: nothing would retire a controller
    /// created now.
    #[test]
    fn connect_on_a_closing_admin_queue_is_refused() {
        let registry = Registry::new(1, 0xffef);
        let ctx = discovery_admin(&registry);
        ctx.close();
        let outcome = execute(&ctx, &connect_sqe(0));
        assert_eq!(status_of(&outcome), status::INVALID_FIELD | status::DNR);
        assert!(registry.is_empty(), "no controller created");
    }

    /// The abandon guard fired before Connect (the connection future was
    /// dropped and its queue leaked): a slot task of the leaked queue that
    /// runs the Connect later must not register a controller.
    #[test]
    fn connect_after_abandon_is_refused() {
        let registry = Registry::new(1, 0xffef);
        let ctx = discovery_admin(&registry);
        drop(ctx.abandon_on_drop());
        let outcome = execute(&ctx, &connect_sqe(0));
        assert_eq!(status_of(&outcome), status::INVALID_FIELD | status::DNR);
        assert!(registry.is_empty(), "no controller created");
    }

    const OTHER_HOST: &str = "nqn.2014-08.org.nvmexpress:uuid:other-host";

    /// The cntlid of a successful Connect.
    fn cntlid_of(outcome: &Outcome) -> u16 {
        assert_eq!(status_of(outcome), status::SUCCESS);
        u16::try_from(outcome.cqe.result.get() & 0xFFFF).expect("cntlid")
    }

    /// The status of a Connect on `ctx`, and what it logged.
    fn connect_logged(ctx: &Rc<ConnCtx<NoBackend>>) -> (u16, String) {
        let mut status = 0;
        let log = logged(|| status = status_of(&execute(ctx, &connect_sqe(0))));
        (status, log)
    }

    /// Access lists are by host NQN, so the PSK that made the TLS session
    /// must be the Connect's host's (design 5.3): a host holding any valid
    /// PSK must not connect under another host's NQN. nvmet does not check.
    #[test]
    fn tls_psk_of_another_host_fails_the_admin_connect() {
        let registry = Registry::new(1, 0xffef);
        for ctx in [discovery_admin(&registry), keyed_admin(&registry)] {
            ctx.set_tls_peer(tls_peer(OTHER_HOST));
            let (status, log) = connect_logged(&ctx);
            assert_eq!(status, status::CONNECT_INVALID_HOST | status::DNR);
            assert!(registry.is_empty(), "no controller created");
            assert_eq!(log.lines().count(), 1, "one log line: {log}");
            assert!(log.contains(HOST) && log.contains(OTHER_HOST), "{log}");
        }
    }

    /// The PSK's host is the Connect's host: served. Only the host NQN of
    /// the identity counts, so the discovery subsystem and any NVM
    /// subsystem are reached with the same PSK.
    #[test]
    fn tls_psk_of_the_connecting_host_is_served() {
        let registry = Registry::new(1, 0xffef);
        for ctx in [discovery_admin(&registry), keyed_admin(&registry)] {
            ctx.set_tls_peer(tls_peer(HOST));
            assert_eq!(status_of(&execute(&ctx, &connect_sqe(0))), status::SUCCESS);
        }
    }

    /// An IO queue of the TLS controller `cntlid`, with the TLS session
    /// of a PSK made for `psk_host`.
    fn tls_io(registry: &Arc<Registry>, cntlid: u16, psk_host: &str) -> Rc<ConnCtx<NoBackend>> {
        let io = io_ctx_of(registry, connect_data(SUBSYS, cntlid));
        io.set_tls_peer(tls_peer(psk_host));
        io
    }

    /// A TLS admin queue's controller on [`SUBSYS`].
    fn tls_controller(registry: &Arc<Registry>) -> (Rc<ConnCtx<NoBackend>>, u16) {
        let admin = keyed_admin(registry);
        admin.set_tls_peer(tls_peer(HOST));
        let cntlid = cntlid_of(&execute(&admin, &connect_sqe(0)));
        (admin, cntlid)
    }

    /// The same check on an IO queue: each connection has its own TLS
    /// session, made with a PSK of its own.
    #[test]
    fn tls_psk_of_another_host_fails_the_io_connect() {
        let registry = Registry::new(1, 0xffef);
        let (_admin, cntlid) = tls_controller(&registry);
        let io = tls_io(&registry, cntlid, OTHER_HOST);
        let (status, log) = connect_logged(&io);
        assert_eq!(status, status::CONNECT_INVALID_HOST | status::DNR);
        assert_eq!(registry.snapshot()[0].queues.len(), 1, "no queue installed");
        assert_eq!(log.lines().count(), 1, "one log line: {log}");
        assert!(log.contains(HOST) && log.contains(OTHER_HOST), "{log}");

        let io = tls_io(&registry, cntlid, HOST);
        assert_eq!(cntlid_of(&execute(&io, &connect_sqe(0))), cntlid);
    }

    /// An IO queue joins its controller only under the NQN of the
    /// controller's subsystem, as in nvmet (`nvmet_ctrl_find_get`).
    #[test]
    fn io_connect_that_names_another_subsystem_is_refused() {
        let registry = Registry::new(1, 0xffef);
        let (_admin, cntlid) = tls_controller(&registry);
        let io = io_ctx_of(&registry, connect_data("nqn.other", cntlid));
        io.set_tls_peer(tls_peer(HOST));
        let (status, log) = connect_logged(&io);
        assert_eq!(status, status::CONNECT_INVALID_PARAM | status::DNR);
        assert!(log.contains("SubsystemMismatch"), "{log}");
        assert_eq!(registry.snapshot()[0].queues.len(), 1, "no queue installed");
    }

    /// A generated PSK that was withdrawn between the TLS handshake and
    /// the Connect opens neither a controller nor an IO queue.
    #[test]
    fn a_withdrawn_psk_fails_the_connect() {
        let registry = Registry::new(1, 0xffef);
        let generated = |ctx: Rc<ConnCtx<NoBackend>>| {
            let identity = format!("NVMe1G01 {HOST} {SUBSYS} digest");
            let key = zeroize::Zeroizing::new(vec![0xA5; 32]);
            let now = std::time::Instant::now();
            let table = &ctx.port.generated_psks;
            assert!(table.insert_if(identity.clone(), key, now, || true));
            let mut peer = tls_peer(HOST);
            peer.generated_identity = Some(identity);
            ctx.set_tls_peer(peer);
            ctx
        };
        let admin = generated(keyed_admin(&registry));
        let cntlid = cntlid_of(&execute(&admin, &connect_sqe(0)));

        let late = generated(keyed_admin(&registry));
        late.port.generated_psks.withdraw(HOST);
        let (status, log) = connect_logged(&late);
        assert_eq!(status, status::AUTH_REQUIRED | status::DNR);
        assert!(log.contains("no longer valid"), "{log}");
        assert_eq!(registry.len(), 1, "no controller created");

        let io = generated(io_ctx_of(&registry, connect_data(SUBSYS, cntlid)));
        io.port.generated_psks.withdraw(HOST);
        assert_eq!(connect_logged(&io).0, status::AUTH_REQUIRED | status::DNR);
        assert_eq!(registry.snapshot()[0].queues.len(), 1, "no queue installed");
    }

    /// nvmet asks no host to authenticate in-band on a TLS queue
    /// (`nvmet_setup_auth` loads no host key when the admin queue has a
    /// TLS key, so `nvmet_has_auth` is false): no ATR, no gate on the
    /// admin queue, and IO queues may connect at once.
    #[test]
    fn keyed_host_on_a_tls_queue_is_not_asked_to_authenticate() {
        let registry = Registry::new(1, 0xffef);
        let (admin, cntlid) = tls_controller(&registry);
        let state = admin.admin().unwrap();
        assert!(state.auth.borrow().is_none(), "no session");
        assert!(!state.auth_pending());
        assert!(!registry.snapshot()[0].auth_pending);
        let io = tls_io(&registry, cntlid, HOST);
        assert_eq!(cntlid_of(&execute(&io, &connect_sqe(0))), cntlid);
    }

    /// The same host on a plaintext queue of the same port is asked.
    #[test]
    fn keyed_host_on_a_plaintext_queue_is_asked_to_authenticate() {
        let registry = Registry::new(1, 0xffef);
        let admin = keyed_admin(&registry);
        let outcome = execute(&admin, &connect_sqe(0));
        assert_eq!(status_of(&outcome), status::SUCCESS);
        assert_ne!(outcome.cqe.result.get() & fabrics::CONNECT_ATR, 0, "ATR");
        assert!(admin.admin().unwrap().auth_pending());
        assert!(registry.snapshot()[0].auth_pending);
    }

    /// nvmet has no rule for an IO queue whose TLS state differs from its
    /// admin queue's (`nvmet_execute_io_connect` and `nvmet_ctrl_find_get`
    /// compare the NQNs and the cntlid only); the design refuses it. A
    /// plaintext queue must not join a controller whose host proved
    /// itself with a PSK, and the other way round.
    #[test]
    fn io_queue_whose_tls_state_differs_from_the_admin_queues_is_refused() {
        let refused = status::CONNECT_INVALID_PARAM | status::DNR;
        // A TLS controller, a plaintext IO queue.
        let registry = Registry::new(1, 0xffef);
        let (_admin, cntlid) = tls_controller(&registry);
        let io = io_ctx_of(&registry, connect_data(SUBSYS, cntlid));
        let (status, log) = connect_logged(&io);
        assert_eq!(status, refused);
        assert!(log.contains("TlsMismatch"), "{log}");
        assert_eq!(registry.snapshot()[0].queues.len(), 1, "no queue installed");

        // A plaintext controller, a TLS IO queue. The refusal comes
        // before the one for a host that has yet to authenticate.
        let registry = Registry::new(1, 0xffef);
        let admin = keyed_admin(&registry);
        let cntlid = cntlid_of(&execute(&admin, &connect_sqe(0)));
        let io = tls_io(&registry, cntlid, HOST);
        let (status, log) = connect_logged(&io);
        assert_eq!(status, refused);
        assert!(log.contains("TlsMismatch"), "{log}");
        assert_eq!(registry.snapshot()[0].queues.len(), 1, "no queue installed");
    }
}
