//! Command dispatch: per-connection context and routing.
//!
//! Every command arrives in a slot; the slot task calls [`execute`]
//! which routes by queue role and opcode. Fabrics handlers live in
//! [`crate::fabrics_exec`], admin handlers in [`crate::admin`]; the IO
//! path proper lands with the IO milestone.

use std::cell::{Cell, OnceCell, RefCell};
use std::rc::Rc;
use std::sync::Arc;
use std::time::Instant;

use zerocopy::IntoBytes;

use crate::fabrics::{ConnectData, fctype};
use crate::spec::{Cqe, Sqe, admin_opcode};
use crate::sqhd::SqHead;
use crate::status;

use crate::controller::RegisterState;
use crate::event::CtrlEvent;
use crate::registry::{Liveness, Registry};
use crate::subsystem::{NsCache, PortConfig, Subsystem};
use iotgt::engine::backend::Backend;
use iotgt::engine::queue::QueueCore;

/// What the TLS handshake of a connection established. A connection
/// that has one is a TLS connection; a plaintext connection has none.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TlsPeer {
    /// The host NQN of the PSK identity the handshake used: the host
    /// that the key was made for.
    pub hostnqn: String,
    /// The whole identity when the PSK is a generated one (secure
    /// channel concatenation, `NVMe1G...`): the entry of this port's
    /// [`GeneratedPsks`](crate::concat::GeneratedPsks) that a new
    /// generated PSK of the connection replaces, and that Connect needs
    /// to be there still.
    pub generated_identity: Option<String>,
}

/// Per-connection dispatch context (single-threaded, shared by the
/// connection's tasks via `Rc`).
#[allow(missing_docs)]
pub struct ConnCtx<B> {
    pub queue: Rc<QueueCore<Sqe>>,
    /// SQ-head counter for this connection's CQEs (shared with the
    /// transport's send path).
    pub sqhd: Rc<SqHead>,
    pub port: Arc<PortConfig<B>>,
    pub registry: Arc<Registry>,
    /// Connect data of this queue's Connect command.
    pub connect_data: Box<ConnectData>,
    /// Peer "ip:port" of this queue's TCP connection (for `LIST_CONTROLLER`).
    pub peer: String,
    /// Set by the transport before the Connect runs, on a TLS
    /// connection only; see [`ConnCtx::tls_peer`].
    tls: OnceCell<TlsPeer>,
    /// The setup deadline: a queue without a controller is closed once this
    /// has passed (see [`ConnCtx::liveness_tick`]).
    pub(crate) connect_by: Instant,
    pub role: Role<B>,
}

/// Queue role, fixed at Connect routing time by qid.
#[allow(missing_docs)]
pub enum Role<B> {
    Admin(AdminState<B>),
    Io(IoState<B>),
}

/// Admin-queue controller state (the controller lives and dies with its
/// admin queue connection, as on fabrics).
#[allow(missing_docs)]
pub struct AdminState<B> {
    pub regs: RefCell<RegisterState>,
    /// Set once Connect executes.
    pub cntlid: Cell<u16>,
    pub subsys: RefCell<Option<Arc<Subsystem<B>>>>,
    /// This controller serves the well-known discovery subsystem.
    pub discovery: Cell<bool>,
    /// When the host was last heard from: bumped by every received admin
    /// command, and by the IO queues' traffic when the liveness tick takes
    /// it. Keep-alive expiry counts silence from here (see
    /// [`crate::liveness`]).
    pub last_heard: Cell<Instant>,
    /// When Set Features last changed the KATO: the keep-alive check
    /// counts no silence until one maximum tick after it, so IO queues
    /// still asleep on the old interval can report first.
    pub(crate) kato_changed: Cell<Option<Instant>>,
    /// The controller's shared [`Liveness`] (its live KATO, the
    /// traffic-based keep-alive mark and the gone flag), set once Connect
    /// has a cntlid. Set Features KATO writes the KATO here, so its IO
    /// queues see it too; the admin liveness tick takes the traffic mark,
    /// so traffic on any IO queue counts as being heard from
    /// (`CTRATT.TBKAS`).
    pub liveness: OnceCell<Arc<Liveness>>,
    /// A Connect has run on this queue. With no `liveness` bound, it was
    /// refused: the liveness tick slows down (see
    /// [`ConnCtx::liveness_interval`]).
    pub(crate) connect_ran: Cell<bool>,
    /// Pending async events (result dwords).
    pub events: RefCell<std::collections::VecDeque<u32>>,
    /// The wakers of parked AER futures, woken by an event and at close.
    /// A command awaiting a DH job parks its waker here too, for the wake
    /// at close.
    pub aer_wakers: RefCell<Vec<std::task::Waker>>,
    /// Async event configuration (Set Features AEC).
    pub aec: Cell<u32>,
    /// Namespace inventory changed since the host last read the
    /// Changed-NS log page.
    pub ns_changed: Cell<bool>,
    /// An ANA change notice was sent, and the host has not read the ANA log
    /// without RAE since: no further one is.
    pub(crate) ana_masked: Cell<bool>,
    /// Connection teardown in progress: parked AERs must resolve so
    /// their slots stop counting as executing.
    pub closing: Cell<bool>,
    /// The controller has been retired or abandoned (see
    /// [`ConnCtx::retire`]); neither may run twice.
    pub(crate) retired: Cell<bool>,
    /// Host authentication state, set at Connect for a keyed host, and
    /// at the first Negotiate on a TLS queue of one, which Connect did
    /// not ask. `None`: no authentication is required. Boxed: most controllers
    /// have none, and the IO queues' `Role` stays small.
    pub(crate) auth: RefCell<Option<Box<crate::auth_exec::Session>>>,
}

impl<B> AdminState<B> {
    /// True while the host must authenticate before using the controller.
    pub(crate) fn auth_pending(&self) -> bool {
        self.auth
            .borrow()
            .as_ref()
            .is_some_and(|session| session.pending())
    }

    /// The ANA log changed: notify the host, unless it disabled the notice
    /// or has not read the log since the last one.
    fn fire_ana_changed(&self) {
        if self.aec.get() & crate::AEN_CFG_ANA_CHANGE != 0 && !self.ana_masked.replace(true) {
            // Notice (2) | info ANA change (0x03) <<8 | ANA log page (0x0C) <<16.
            self.queue_notice(0x000C_0302);
        }
    }

    /// Complete one parked AER with `notice`, or the next one the host
    /// posts. A single pending notice of a kind suffices (the host reads
    /// everything again), so coalesce rather than letting the queue grow
    /// unbounded when no AER is posted.
    fn queue_notice(&self, notice: u32) {
        let mut events = self.events.borrow_mut();
        if !events.contains(&notice) {
            events.push_back(notice);
        }
        drop(events);
        for waker in self.aer_wakers.borrow_mut().drain(..) {
            waker.wake();
        }
    }
}

/// IO-queue state.
#[allow(missing_docs)]
pub struct IoState<B> {
    /// Set once the IO-queue Connect validates against the registry.
    pub cntlid: Cell<u16>,
    /// Write-once at Connect: readable without a borrow guard, so slot
    /// tasks can hold `&Subsystem` across backend awaits safely.
    pub subsys: OnceCell<Arc<Subsystem<B>>>,
    /// Generation-validated namespace-table cache (hot path).
    pub ns_cache: NsCache<B>,
    /// The controller's shared [`Liveness`], always set at Connect, even
    /// with KATO 0: the KATO is read live from it (a later Set Features
    /// KATO reaches this queue too), this queue's liveness tick marks its
    /// traffic there (once per tick, never per command), and reads the
    /// gone flag to follow the controller down.
    pub liveness: OnceCell<Arc<Liveness>>,
}

impl<B: Backend> ConnCtx<B> {
    /// Record that this queue's connection is a TLS connection, and
    /// what its handshake established. The transport calls it once,
    /// before the queue's Connect runs; a later call changes nothing.
    pub fn set_tls_peer(&self, peer: TlsPeer) {
        let _ = self.tls.set(peer);
    }

    /// The TLS handshake of this queue's connection: `Some` on a TLS
    /// connection, with the host NQN of its PSK identity, `None` on a
    /// plaintext one (and on RDMA).
    pub fn tls_peer(&self) -> Option<&TlsPeer> {
        self.tls.get()
    }

    /// Context for an admin queue: owns the controller registers.
    /// `connect_by` is the connection's setup deadline.
    pub fn new_admin(
        queue: Rc<QueueCore<Sqe>>,
        sqhd: Rc<SqHead>,
        port: Arc<PortConfig<B>>,
        registry: Arc<Registry>,
        connect_data: Box<ConnectData>,
        peer: String,
        connect_by: Instant,
    ) -> Rc<Self> {
        Rc::new(ConnCtx {
            queue,
            sqhd,
            port,
            registry,
            connect_data,
            peer,
            tls: OnceCell::new(),
            connect_by,
            role: Role::Admin(AdminState {
                regs: RefCell::new(RegisterState::new(iotgt::engine::MAX_QUEUE_ENTRIES)),
                cntlid: Cell::new(0),
                subsys: RefCell::new(None),
                discovery: Cell::new(false),
                last_heard: Cell::new(Instant::now()),
                kato_changed: Cell::new(None),
                liveness: OnceCell::new(),
                connect_ran: Cell::new(false),
                events: RefCell::new(std::collections::VecDeque::new()),
                aer_wakers: RefCell::new(Vec::new()),
                // Optional notices enabled until the host programs AEC
                // (nvmet behaves the same).
                aec: Cell::new(crate::AEN_CFG_NS_ATTR | crate::AEN_CFG_ANA_CHANGE),
                ns_changed: Cell::new(false),
                ana_masked: Cell::new(false),
                closing: Cell::new(false),
                retired: Cell::new(false),
                auth: RefCell::new(None),
            }),
        })
    }

    /// Context for an IO queue. `connect_by` as for
    /// [`new_admin`](Self::new_admin).
    pub fn new_io(
        queue: Rc<QueueCore<Sqe>>,
        sqhd: Rc<SqHead>,
        port: Arc<PortConfig<B>>,
        registry: Arc<Registry>,
        connect_data: Box<ConnectData>,
        peer: String,
        connect_by: Instant,
    ) -> Rc<Self> {
        Rc::new(ConnCtx {
            queue,
            sqhd,
            port,
            registry,
            connect_data,
            peer,
            tls: OnceCell::new(),
            connect_by,
            role: Role::Io(IoState {
                cntlid: Cell::new(0),
                subsys: OnceCell::new(),
                ns_cache: NsCache::default(),
                liveness: OnceCell::new(),
            }),
        })
    }

    /// The admin state, when this is an admin-queue context.
    pub fn admin(&self) -> Option<&AdminState<B>> {
        match &self.role {
            Role::Admin(state) => Some(state),
            Role::Io(_) => None,
        }
    }

    /// Whether a Connect on this queue has succeeded, which bound it to its
    /// controller.
    pub fn connected(&self) -> bool {
        match &self.role {
            Role::Admin(admin) => admin.liveness.get().is_some(),
            Role::Io(io) => io.liveness.get().is_some(),
        }
    }

    /// Build a CQE for this queue.
    pub fn cqe(&self, result: u32, cid: u16, status_code: u16) -> Cqe {
        Cqe::new(
            result,
            self.sqhd.advance(),
            self.queue.qid(),
            cid,
            status_code,
        )
    }

    /// Begin teardown. On an admin queue: mark the controller gone, so
    /// its IO queues close on their next liveness tick (nvmet's controller
    /// teardown takes all its queues down), and resolve parked AER futures
    /// (their completions go nowhere — the socket is gone — but the slots
    /// leave `Executing`, letting the drain finish instead of timing out
    /// and leaking the queue), the userspace analog of
    /// nvmet_async_events_failall(). On an IO queue: publish one last
    /// traffic tick, the analog of nvmet_sq_destroy()'s `reset_tbkas`.
    ///
    /// The controller stays in the registry until
    /// [`retire`](Self::retire), after the drain.
    pub fn close(&self) {
        match &self.role {
            Role::Admin(admin) => {
                if let Some(liveness) = admin.liveness.get() {
                    liveness.mark_gone();
                }
                admin.closing.set(true);
                for waker in admin.aer_wakers.borrow_mut().drain(..) {
                    waker.wake();
                }
            }
            // An IO queue going away is itself a sign of life (the host is
            // reconnecting or tearing the controller down in order), and
            // its last commands may not have been published yet. Grant one
            // more keep-alive period, as nvmet_sq_destroy() does.
            Role::Io(io) => {
                if let Some(liveness) = io.liveness.get() {
                    liveness.mark_traffic();
                }
            }
        }
    }

    /// Weak handles for the harness pool: a side-effect-free liveness
    /// probe and an event-delivery trigger ([`deliver`](Self::deliver)),
    /// both holding only a `Weak` on this context. Plain boxed closures
    /// (not a named type) so the pool needs no NVMe types.
    #[allow(clippy::type_complexity)]
    pub fn ctrl_link(self: &Rc<Self>) -> (Box<dyn Fn() -> bool>, Box<dyn Fn(&CtrlEvent)>) {
        let alive = Rc::downgrade(self);
        let fire = Rc::downgrade(self);
        (
            Box::new(move || alive.strong_count() > 0),
            Box::new(move |ev| {
                if let Some(ctx) = fire.upgrade() {
                    ctx.deliver(ev);
                }
            }),
        )
    }

    /// Handle a controller event. The subsystem filter runs here, at
    /// delivery, because a TCP admin connection registers its link before
    /// Connect has bound it to a subsystem. Discovery controllers and
    /// not-yet-connected admin queues have no subsystem and are skipped.
    fn deliver(&self, ev: &CtrlEvent) {
        let Role::Admin(admin) = &self.role else {
            return;
        };
        match ev {
            CtrlEvent::NsChanged { subsys } => {
                let matches = admin
                    .subsys
                    .borrow()
                    .as_ref()
                    .is_some_and(|s| s.nqn.as_str() == &**subsys);
                if matches {
                    self.fire_ns_changed();
                }
            }
            CtrlEvent::AnaChanged => {
                if admin.subsys.borrow().is_some() {
                    admin.fire_ana_changed();
                }
            }
        }
    }

    /// Namespace inventory changed: complete one parked AER with the
    /// NS_ATTR notice (if the host enabled it) so the host rescans.
    pub fn fire_ns_changed(&self) {
        let Role::Admin(admin) = &self.role else {
            return;
        };
        admin.ns_changed.set(true);
        if admin.aec.get() & crate::AEN_CFG_NS_ATTR == 0 {
            return;
        }
        // AER result DW0: type Notice (2) | info NS_ATTR_CHANGED (0) <<8
        // | Changed-NS log page (0x04) <<16.
        admin.queue_notice(0x0004_0002);
    }
}

/// Outcome of dispatching one command.
#[allow(missing_docs)]
pub struct Outcome {
    pub cqe: Cqe,
    /// C2H bytes the send path reads from the slot buffer.
    pub data_len: u32,
}

#[allow(missing_docs)]
impl Outcome {
    pub fn status(cqe: Cqe) -> Outcome {
        Outcome { cqe, data_len: 0 }
    }

    pub fn with_data(cqe: Cqe, data_len: u32) -> Outcome {
        Outcome { cqe, data_len }
    }
}

/// Route one command. `tag`'s slot holds any in-capsule payload.
pub async fn execute<B: Backend>(ctx: &Rc<ConnCtx<B>>, tag: u16, sqe: &Sqe) -> Outcome {
    if let Role::Admin(admin) = &ctx.role {
        admin.last_heard.set(Instant::now());
    }

    // Fabrics commands are legal on both queue types.
    if sqe.opcode == admin_opcode::FABRICS {
        iotgt::engine::queue::stat_add(&ctx.queue.stats().other_cmds, 1);
        // The in-band authentication commands may await DH work done off
        // this thread. Boxed, so that rare wait does not grow every slot
        // task's future, the IO queues' included. An IO queue refuses them
        // before the box, so an IO thread does not allocate for one.
        return match sqe.as_bytes()[4] {
            fctype::AUTH_SEND | fctype::AUTH_RECEIVE if matches!(ctx.role, Role::Io(_)) => {
                crate::auth_exec::refuse_on_io_queue(ctx, sqe)
            }
            fctype::AUTH_SEND => Box::pin(crate::auth_exec::send(ctx, tag, sqe)).await,
            fctype::AUTH_RECEIVE => Box::pin(crate::auth_exec::receive(ctx, tag, sqe)).await,
            _ => crate::fabrics_exec::execute(ctx, sqe),
        };
    }

    match &ctx.role {
        Role::Admin(admin) => {
            iotgt::engine::queue::stat_add(&ctx.queue.stats().other_cmds, 1);
            // Everything but Connect/Property requires an enabled
            // controller.
            if !admin.regs.borrow().ready() {
                return Outcome::status(ctx.cqe(
                    0,
                    sqe.cid.get(),
                    status::CONNECT_CTRL_BUSY | status::DNR,
                ));
            }
            // A keyed host has not authenticated (design §6.6).
            if admin.auth_pending() {
                return Outcome::status(ctx.cqe(
                    0,
                    sqe.cid.get(),
                    status::AUTH_REQUIRED | status::DNR,
                ));
            }
            crate::admin::execute(ctx, admin, tag, sqe).await
        }
        Role::Io(io) => crate::io::execute(ctx, io, tag, sqe).await,
    }
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use zerocopy::{FromBytes, FromZeros};

    use super::*;
    use crate::fabrics::AuthCommand;
    use crate::testutil::{allocations, io_ctx};

    #[test]
    fn auth_command_on_an_io_queue_is_refused_without_allocating() {
        let registry = Registry::new(1, 0xffef);
        let ctx = io_ctx(&registry);
        for fct in [fctype::AUTH_SEND, fctype::AUTH_RECEIVE] {
            let mut cmd = AuthCommand::new_zeroed();
            cmd.opcode = admin_opcode::FABRICS;
            cmd.fctype = fct;
            cmd.cid.set(9);
            (cmd.secp, cmd.spsp0, cmd.spsp1) =
                (crate::auth::SECP, crate::auth::SPSP, crate::auth::SPSP);
            cmd.tl.set(16);
            let sqe = Sqe::read_from_bytes(cmd.as_bytes()).unwrap();
            let mut cx = Context::from_waker(Waker::noop());
            let before = allocations();
            let polled = pin!(execute(&ctx, 0, &sqe)).poll(&mut cx);
            let allocated = allocations() - before;
            let Poll::Ready(outcome) = polled else {
                panic!("fctype {fct:#x}: not refused at once");
            };
            assert_eq!(
                outcome.cqe.status.get() >> 1,
                status::INVALID_FIELD | status::DNR,
                "fctype {fct:#x}"
            );
            assert_eq!(outcome.cqe.cid.get(), 9, "fctype {fct:#x}");
            assert_eq!(
                allocated, 0,
                "fctype {fct:#x}: allocations on the IO thread"
            );
        }
    }
}
