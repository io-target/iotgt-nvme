//! Host authentication on the admin queue: DH-HMAC-CHAP with the NULL DH
//! group (issue #3).
//!
//! A [`Session`] exists for a controller whose host has a key. Until it
//! reports authenticated, the controller refuses admin commands and
//! Property Set, and the registry refuses its IO-queue Connects.
//!
//! [`send`] (AUTH_SEND) and [`receive`] (AUTH_RECEIVE) run the exchange as
//! a step machine after nvmet's (`fabrics-cmd-auth.c`, research §1.5):
//! Negotiate, Challenge, Reply, Success1. A malformed command completes
//! with an NVMe error status and leaves the session alone. Anything else
//! the host gets wrong is answered in-band, by the Failure1 its next
//! AUTH_RECEIVE returns, and fails the session for good. Both handlers are
//! synchronous: the session's borrow never spans an await, since dispatch
//! borrows it for every admin command.

use std::fmt;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::{debug, info, warn};
use zerocopy::{FromBytes, FromZeros, IntoBytes};

use crate::ADMIN_DATA_MAX;
use crate::auth::{
    self, ChallengeHeader, Failure, MsgPrefix, Negotiate, ReplyHeader, Success1Header, auth_id,
    auth_type, reason,
};
use crate::dhchap::{self, HashId, HostAuth, Transcript};
use crate::dispatch::{AdminState, ConnCtx, Outcome, Role};
use crate::fabrics::AuthCommand;
use crate::fabrics_exec::nqn_str;
use crate::registry::Registry;
use crate::spec::Sqe;
use crate::status;
use iotgt::engine::backend::Backend;

/// The answer to a malformed AUTH_SEND or AUTH_RECEIVE.
const INVALID: u16 = status::INVALID_FIELD | status::DNR;

/// Where the exchange stands (nvmet's `dhchap_step`): the message the
/// controller takes or returns next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// Waiting for a Negotiate (one is taken at any step).
    Negotiate,
    /// The next AUTH_RECEIVE returns the Challenge.
    Challenge,
    /// Waiting for the host's Reply.
    Reply,
    /// The next AUTH_RECEIVE returns Success1.
    Success1,
    /// The exchange is done; a Success2 is taken, and changes nothing.
    Success2,
    /// The next AUTH_RECEIVE returns a Failure1 with [`Session::reason`].
    Failure1,
    /// The host sent a message out of turn; the session has failed.
    Failure2,
}

/// One controller's authentication state.
pub(crate) struct Session {
    /// The host's settings as they were at Connect (reloading them on
    /// re-authentication is issue #4).
    host: Arc<HostAuth>,
    /// The host has completed an exchange.
    authenticated: bool,
    /// An exchange failed. Sticky: the controller is on its way down.
    failed: bool,
    /// Where the exchange stands.
    step: Step,
    /// The last Negotiate's transaction id, echoed in every answer.
    t_id: u16,
    /// The hash the last Negotiate settled on.
    hash: HashId,
    /// S1, the last Challenge's sequence number.
    seqnum: u32,
    /// C1, the last Challenge's random value (`hash.digest_len()` bytes);
    /// empty outside the Challenge to Success1 window.
    challenge: Vec<u8>,
    /// The reason code the next Failure1 carries.
    reason: u8,
    /// When the exchange runs out of time. Before the first
    /// authentication it is one limit from Connect, never extended. Once
    /// authenticated, each AUTH_SEND that leaves an exchange unfinished
    /// re-arms it. Cleared when Success1 is delivered, on failure, and
    /// when it passes (see [`AdminState::auth_ended`]).
    deadline: Option<Instant>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // C1 is not secret, but stays out of logs like R1.
        f.debug_struct("Session")
            .field("host", &self.host)
            .field("authenticated", &self.authenticated)
            .field("failed", &self.failed)
            .field("step", &self.step)
            .field("t_id", &self.t_id)
            .field("hash", &self.hash)
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// A session for a host that has not authenticated yet. The host has
    /// `timeout` from `now`, the Connect, to authenticate. That limit is
    /// never extended, so a host that goes silent, or that keeps
    /// restarting the exchange, cannot hold the controller.
    pub(crate) fn new(host: Arc<HostAuth>, now: Instant, timeout: Duration) -> Session {
        let hash = host.hash;
        Session {
            host,
            authenticated: false,
            failed: false,
            step: Step::Negotiate,
            t_id: 0,
            hash,
            seqnum: 0,
            challenge: Vec::new(),
            reason: reason::FAILED,
            deadline: Some(now + timeout),
        }
    }

    /// After an AUTH_SEND: once the host has authenticated, it has
    /// `timeout` to send the exchange's next message or fetch the
    /// controller's, unless the exchange is over (nvmet's
    /// `auth_expired_work`). Before that it does nothing: the limit from
    /// Connect stands, so restarting the exchange cannot extend it.
    fn arm(&mut self, now: Instant, timeout: Duration) {
        if self.authenticated && !matches!(self.step, Step::Success2 | Step::Failure2) {
            self.deadline = Some(now + timeout);
        }
    }

    /// True while the controller must refuse the host: before it
    /// authenticates, and again once the exchange has failed.
    pub(crate) fn pending(&self) -> bool {
        !self.authenticated || self.failed
    }

    /// Takes one AUTH_SEND message.
    fn accept(&mut self, cntlid: u16, msg: &[u8], hostnqn: &str, subsysnqn: &str) {
        let Ok((prefix, _)) = MsgPrefix::ref_from_prefix(msg) else {
            // Not reached: `send` refuses a TL under 8 bytes.
            return self.refuse(cntlid, reason::INCORRECT_PAYLOAD, "message under 6 bytes");
        };
        let t_id = prefix.t_id.get();
        match (prefix.auth_type, prefix.auth_id) {
            (auth_type::COMMON, auth_id::NEGOTIATE) => {
                // Restarts the exchange at any step. `authenticated` stays,
                // so re-authentication does not gate the controller; a
                // failed session stays failed.
                self.t_id = t_id;
                self.challenge.clear();
                match self.negotiate(msg) {
                    Ok(hash) => {
                        self.hash = hash;
                        self.step = Step::Challenge;
                    }
                    Err(code) => self.refuse(cntlid, code, "negotiate refused"),
                }
            }
            (auth_type::DHCHAP, auth_id::REPLY) if self.step == Step::Reply => {
                if t_id != self.t_id {
                    return self.refuse(cntlid, reason::INCORRECT_PAYLOAD, "reply t_id mismatch");
                }
                match self.check_reply(msg, hostnqn, subsysnqn) {
                    Ok(()) => {
                        self.authenticated = true;
                        self.step = Step::Success1;
                        info!(cntlid, hash = self.hash.name(), "host authenticated");
                    }
                    Err(code) => self.refuse(cntlid, code, "reply refused"),
                }
            }
            (auth_type::DHCHAP, auth_id::SUCCESS2) if self.step == Step::Success2 => {
                if t_id != self.t_id {
                    self.refuse(cntlid, reason::INCORRECT_PAYLOAD, "success2 t_id mismatch");
                }
            }
            (kind, id) => self.out_of_turn(cntlid, kind, id),
        }
    }

    /// Checks a Negotiate in nvmet's order; the hash it settles on, or the
    /// failure reason.
    fn negotiate(&self, msg: &[u8]) -> Result<HashId, u8> {
        let (neg, _) = Negotiate::ref_from_prefix(msg).map_err(|_| reason::INCORRECT_PAYLOAD)?;
        // No secure channel concatenation (issue #7).
        if neg.sc_c != 0 {
            return Err(reason::CONCAT_MISMATCH);
        }
        if neg.napd != 1 {
            return Err(reason::HASH_UNUSABLE);
        }
        let desc = &neg.desc;
        if desc.authid != auth::AUTHID_DHCHAP {
            return Err(reason::INCORRECT_PAYLOAD);
        }
        if usize::from(desc.halen) > auth::MAX_IDS || usize::from(desc.dhlen) > auth::MAX_IDS {
            return Err(reason::INCORRECT_PAYLOAD);
        }
        // The configured hash if offered, else the first usable one offered.
        let offered = desc.hash_ids();
        let hash = if offered.contains(&self.host.hash.id()) {
            self.host.hash
        } else {
            offered
                .iter()
                .find_map(|&id| HashId::from_id(id))
                .ok_or(reason::HASH_UNUSABLE)?
        };
        if !desc.dh_ids().contains(&auth::DHGROUP_NULL) {
            return Err(reason::DHGROUP_UNUSABLE);
        }
        Ok(hash)
    }

    /// Checks a Reply whose t_id matched, in nvmet's order: the lengths,
    /// the DH value, the response, then the controller authentication this
    /// target cannot do yet.
    fn check_reply(&self, msg: &[u8], hostnqn: &str, subsysnqn: &str) -> Result<(), u8> {
        let (hdr, values) =
            ReplyHeader::ref_from_prefix(msg).map_err(|_| reason::INCORRECT_PAYLOAD)?;
        let hl = usize::from(hdr.hl);
        let dhvlen = usize::from(hdr.dhvlen.get());
        // R1 and C2 (`hl` bytes each), then the DH value.
        if 2 * hl + dhvlen > values.len() {
            return Err(reason::INCORRECT_PAYLOAD);
        }
        // The NULL group has no DH value.
        if dhvlen != 0 {
            return Err(reason::INCORRECT_PAYLOAD);
        }
        if hl != self.hash.digest_len() {
            return Err(reason::FAILED);
        }
        let response = values.get(..hl).ok_or(reason::INCORRECT_PAYLOAD)?;
        let transcript = Transcript {
            challenge: &self.challenge,
            seqnum: self.seqnum,
            t_id: self.t_id,
            // A Negotiate with any other sc_c was refused.
            sc_c: 0,
            hostnqn,
            subsysnqn,
        };
        // Connect only starts a session for a host with a key.
        let Some(host_key) = &self.host.key else {
            return Err(reason::FAILED);
        };
        let key = dhchap::transform_key(host_key, hostnqn);
        if !dhchap::verify_host_response(self.hash, &key, &transcript, response) {
            return Err(reason::FAILED);
        }
        // A host challenge with S2 != 0 asks the controller to authenticate
        // too, which needs a controller key (issue #4).
        if hdr.cvalid == 1 && hdr.seqnum.get() != 0 {
            return Err(reason::FAILED);
        }
        Ok(())
    }

    /// The exchange failed with `code`; the next AUTH_RECEIVE reports it.
    fn refuse(&mut self, cntlid: u16, code: u8, what: &str) {
        self.step = Step::Failure1;
        self.reason = code;
        self.challenge.clear();
        warn!(cntlid, reason = code, "authentication failed: {what}");
    }

    /// The host sent a message the step does not take: the session fails.
    fn out_of_turn(&mut self, cntlid: u16, kind: u8, id: u8) {
        warn!(
            cntlid,
            auth_type = kind,
            auth_id = id,
            step = ?self.step,
            reason = reason::INCORRECT_MESSAGE,
            "authentication failed: message out of turn"
        );
        self.step = Step::Failure2;
        self.reason = reason::INCORRECT_MESSAGE;
        self.failed = true;
        self.deadline = None;
        self.challenge.clear();
    }

    /// The AUTH_RECEIVE answer for the current step: the message at offset
    /// 0 of `min(al, ADMIN_DATA_MAX)` zero-filled bytes, or the NVMe status
    /// that refuses the command (the step then stays).
    fn respond(&mut self, cntlid: u16, al: usize) -> Result<Vec<u8>, u16> {
        let mut msg = match self.step {
            Step::Challenge => self.challenge_msg(cntlid, al)?,
            Step::Success1 => {
                if al < size_of::<Success1Header>() {
                    return Err(INVALID);
                }
                let mut hdr = Success1Header::new_zeroed();
                hdr.auth_type = auth_type::DHCHAP;
                hdr.auth_id = auth_id::SUCCESS1;
                hdr.t_id.set(self.t_id);
                hdr.hl = u8::try_from(self.hash.digest_len()).map_err(|_| status::INTERNAL)?;
                // rvalid 0, R2 zero: no controller authentication.
                self.challenge.clear();
                self.deadline = None;
                self.step = Step::Success2;
                hdr.as_bytes().to_vec()
            }
            step => {
                if al < size_of::<Failure>() {
                    return Err(INVALID);
                }
                if step != Step::Failure1 {
                    // An AUTH_RECEIVE out of turn.
                    self.step = Step::Failure1;
                    self.reason = reason::FAILED;
                }
                self.authenticated = false;
                self.failed = true;
                self.deadline = None;
                self.challenge.clear();
                warn!(
                    cntlid,
                    reason = self.reason,
                    "authentication failed: Failure1 sent"
                );
                let mut failure = Failure::new_zeroed();
                failure.auth_type = auth_type::COMMON;
                failure.auth_id = auth_id::FAILURE1;
                failure.t_id.set(self.t_id);
                failure.rescode = auth::RESCODE_FAILED;
                failure.rescode_exp = self.reason;
                failure.as_bytes().to_vec()
            }
        };
        // Every message fits: each arm checked `al`, and the longest, a
        // SHA-512 Challenge, is 80 bytes.
        msg.resize(al.min(ADMIN_DATA_MAX), 0);
        Ok(msg)
    }

    /// The Challenge for the negotiated hash, with a fresh S1 and C1.
    fn challenge_msg(&mut self, cntlid: u16, al: usize) -> Result<Vec<u8>, u16> {
        let hl = self.hash.digest_len();
        if al < size_of::<ChallengeHeader>() + hl {
            warn!(cntlid, al, "AUTH_RECEIVE too short for the challenge");
            return Err(status::INTERNAL);
        }
        let mut hdr = ChallengeHeader::new_zeroed();
        hdr.hl = u8::try_from(hl).map_err(|_| status::INTERNAL)?;
        let (seqnum, challenge) = fresh_challenge(hl).map_err(|err| {
            warn!(cntlid, %err, "no random bytes for the challenge");
            status::INTERNAL
        })?;
        hdr.auth_type = auth_type::DHCHAP;
        hdr.auth_id = auth_id::CHALLENGE;
        hdr.t_id.set(self.t_id);
        hdr.hashid = self.hash.id();
        // dhvlen stays 0: the NULL group has no DH value.
        hdr.dhgid = auth::DHGROUP_NULL;
        hdr.seqnum.set(seqnum);
        let mut msg = hdr.as_bytes().to_vec();
        msg.extend_from_slice(&challenge);
        self.seqnum = seqnum;
        self.challenge = challenge;
        self.step = Step::Reply;
        Ok(msg)
    }
}

const _: () = assert!(ADMIN_DATA_MAX >= size_of::<ChallengeHeader>() + 64);

/// A fresh S1 (random, never 0) and C1 (`hl` random bytes).
fn fresh_challenge(hl: usize) -> std::io::Result<(u32, Vec<u8>)> {
    let mut s1 = [0u8; 4];
    while s1 == [0; 4] {
        dhchap::fill_random(&mut s1)?;
    }
    let mut c1 = vec![0u8; hl];
    dhchap::fill_random(&mut c1)?;
    Ok((u32::from_le_bytes(s1), c1))
}

/// AUTH_SEND (fabrics `0x05`): one host message of the exchange. A
/// malformed command completes with an NVMe error status and changes
/// nothing; any other completes SUCCESS, its outcome going in-band.
pub(crate) fn send<B: Backend>(ctx: &Rc<ConnCtx<B>>, tag: u16, sqe: &Sqe) -> Outcome {
    let cmd = AuthCommand::ref_from_bytes(sqe.as_bytes()).expect("64B, align 1");
    let code = match take_host_message(ctx, tag, cmd) {
        Ok(()) => status::SUCCESS,
        Err(code) => {
            warn!(qid = ctx.queue.qid, status = code, "AUTH_SEND refused");
            code
        }
    };
    Outcome::status(ctx.cqe(0, cmd.cid.get(), code))
}

/// AUTH_SEND's command checks, in order, then the message.
fn take_host_message<B: Backend>(ctx: &ConnCtx<B>, tag: u16, cmd: &AuthCommand) -> Result<(), u16> {
    let admin = admin_queue(ctx, cmd)?;
    let slot = ctx.queue.slot(tag);
    let tl = cmd.tl.get();
    if tl == 0 {
        return Err(INVALID);
    }
    if tl != slot.data_len() {
        return Err(status::DATA_SGL_LEN_INVALID | status::DNR);
    }
    let tl = usize::try_from(tl).map_err(|_| INVALID)?;
    // Under 8 bytes is not even a Failure2.
    if tl < size_of::<Failure>() || tl > ADMIN_DATA_MAX {
        return Err(INVALID);
    }
    let mut auth = admin.auth.borrow_mut();
    let session = auth.as_mut().ok_or(INVALID)?;
    // The transport gathered the host data into the slot before dispatch.
    let mut msg = Vec::with_capacity(tl);
    slot.data()
        .for_each_seg(0, tl, |chunk| msg.extend_from_slice(chunk));
    let subsys = admin.subsys.borrow();
    let subsysnqn = subsys.as_ref().map_or("", |s| s.nqn.as_str());
    let cntlid = admin.cntlid.get();
    let was_pending = session.pending();
    session.accept(cntlid, &msg, nqn_str(&ctx.connect_data.hostnqn), subsysnqn);
    session.arm(Instant::now(), auth_timeout(admin));
    mirror_gate(&ctx.registry, cntlid, was_pending, session.pending());
    Ok(())
}

/// AUTH_RECEIVE (fabrics `0x06`): the controller's next message, by step,
/// for the host's buffer of AL bytes.
pub(crate) fn receive<B: Backend>(ctx: &Rc<ConnCtx<B>>, tag: u16, sqe: &Sqe) -> Outcome {
    let cmd = AuthCommand::ref_from_bytes(sqe.as_bytes()).expect("64B, align 1");
    let cid = cmd.cid.get();
    match controller_message(ctx, cmd) {
        Ok(msg) => {
            let len = crate::admin::fill_slot(ctx, tag, &msg);
            Outcome::with_data(ctx.cqe(0, cid, status::SUCCESS), len)
        }
        Err(code) => {
            warn!(qid = ctx.queue.qid, status = code, "AUTH_RECEIVE refused");
            Outcome::status(ctx.cqe(0, cid, code))
        }
    }
}

/// AUTH_RECEIVE's command checks, in order, then the message.
fn controller_message<B: Backend>(ctx: &ConnCtx<B>, cmd: &AuthCommand) -> Result<Vec<u8>, u16> {
    let admin = admin_queue(ctx, cmd)?;
    let al = cmd.tl.get();
    if al == 0 {
        return Err(INVALID);
    }
    // AL must be the host buffer's length (nvmet's
    // `nvmet_check_transfer_len`): the response is sized from AL, and the
    // transport sends all of it into the buffer the SGL describes.
    if al != host_buffer_len(&cmd.dptr) {
        return Err(status::DATA_SGL_LEN_INVALID | status::DNR);
    }
    let mut auth = admin.auth.borrow_mut();
    let session = auth.as_mut().ok_or(INVALID)?;
    let al = usize::try_from(al).unwrap_or(usize::MAX);
    let cntlid = admin.cntlid.get();
    let was_pending = session.pending();
    let msg = session.respond(cntlid, al)?;
    mirror_gate(&ctx.registry, cntlid, was_pending, session.pending());
    Ok(msg)
}

/// The length of the host buffer an SGL descriptor describes. A keyed SGL
/// data block (RDMA, type 4) has a 24-bit length: the byte after it is the
/// first byte of the key, not part of the length.
fn host_buffer_len(sgl: &crate::spec::SglDescriptor) -> u32 {
    const KEYED_DATA_BLOCK: u8 = 0x4;
    let len = sgl.length.get();
    if sgl.sgl_type >> 4 == KEYED_DATA_BLOCK {
        len & 0x00FF_FFFF
    } else {
        len
    }
}

/// The checks both commands open with: an admin queue still serving its
/// controller, and DH-HMAC-CHAP's security protocol. The Linux host never sends either on an IO queue
/// (since 6.16; older hosts do during re-authentication).
fn admin_queue<'a, B>(ctx: &'a ConnCtx<B>, cmd: &AuthCommand) -> Result<&'a AdminState<B>, u16> {
    let Role::Admin(admin) = &ctx.role else {
        return Err(INVALID);
    };
    // As Connect: a slot task running after `close` or the controller's
    // retirement must not write registry state by a cntlid that may
    // already belong to another controller.
    if admin.closing.get() || admin.retired.get() {
        return Err(INVALID);
    }
    if (cmd.secp, cmd.spsp0, cmd.spsp1) != (auth::SECP, auth::SPSP, auth::SPSP) {
        return Err(INVALID);
    }
    Ok(admin)
}

/// Keeps the registry's IO-queue gate equal to [`Session::pending`]: open
/// once the host authenticates, shut again when the session fails, so no
/// IO queue joins a failed controller. Connect shut it for a keyed host,
/// so a session that fails before ever authenticating finds it shut.
fn mirror_gate(registry: &Registry, cntlid: u16, was_pending: bool, pending: bool) {
    match (was_pending, pending) {
        (true, false) => registry.mark_authenticated(cntlid),
        (false, true) => registry.mark_unauthenticated(cntlid),
        _ => {}
    }
}

/// The authentication time limit: the controller's KATO, or 120 s when it
/// has none. Before the first authentication it is the whole budget from
/// Connect; afterwards it is the time between the messages of an exchange.
pub(crate) fn auth_timeout<B>(admin: &AdminState<B>) -> Duration {
    match admin.kato_ms() {
        0 => Duration::from_secs(120),
        kato_ms => Duration::from_millis(u64::from(kato_ms)),
    }
}

impl<B> AdminState<B> {
    /// Whether the host's authentication has ended the controller:
    /// `Some(false)` when the session failed, `Some(true)` when the host
    /// ran out of time before it ever authenticated (the session is then
    /// marked failed), `None` otherwise. The caller shuts the registry's
    /// gate on a timeout, which no AUTH command mirrors.
    ///
    /// An authenticated host that runs out of time is not ended: the
    /// exchange is rewound to Negotiate, as nvmet's `auth_expired_work`
    /// does, and the controller and its IO queues stay. That covers a
    /// stalled re-authentication and a refused Success1 fetch.
    pub(crate) fn auth_ended(&self, now: Instant) -> Option<bool> {
        let mut auth = self.auth.borrow_mut();
        let session = auth.as_mut()?;
        if session.failed {
            return Some(false);
        }
        if session.deadline.is_some_and(|deadline| now >= deadline) {
            session.deadline = None;
            if session.authenticated {
                session.step = Step::Negotiate;
                session.challenge.clear();
                // nvmet sets dhchap_tid to -1.
                session.t_id = u16::MAX;
                debug!(
                    cntlid = self.cntlid.get(),
                    "authentication exchange timed out, rewound to negotiate"
                );
                return None;
            }
            session.failed = true;
            warn!(
                cntlid = self.cntlid.get(),
                step = ?session.step,
                "authentication failed: timed out"
            );
            return Some(true);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth;
    use crate::testutil::{connect_sqe, discovery_admin};

    const KEY: &str = "DHHC-1:00:1WuZUdJlD4LK9Or8ax3HVbP0QE04UiJWTcovhEj7Wtibs87F:";

    /// A closing admin queue's controller, authenticated, whose session
    /// would fail on the next AUTH_RECEIVE and so shut the registry's gate.
    fn closing_admin_with_pending_failure()
    -> (Arc<Registry>, Rc<ConnCtx<crate::testutil::NoBackend>>) {
        let registry = Registry::new(1, 0xffef);
        let ctx = discovery_admin(&registry);
        let outcome = crate::fabrics_exec::execute(&ctx, 0, &connect_sqe(0));
        assert_eq!(outcome.cqe.status.get() >> 1, status::SUCCESS);
        let Role::Admin(admin) = &ctx.role else {
            unreachable!("admin queue")
        };
        let mut session = Session::new(
            Arc::new(HostAuth::new(KEY, HashId::Sha256).expect("test key")),
            Instant::now(),
            Duration::from_secs(60),
        );
        session.authenticated = true;
        session.step = Step::Failure1;
        *admin.auth.borrow_mut() = Some(session);
        ctx.close();
        (registry, ctx)
    }

    #[test]
    fn auth_receive_on_a_closing_queue_leaves_the_registry_alone() {
        let (registry, ctx) = closing_admin_with_pending_failure();
        let mut cmd = AuthCommand::new_zeroed();
        (cmd.secp, cmd.spsp0, cmd.spsp1) = (auth::SECP, auth::SPSP, auth::SPSP);
        cmd.tl.set(20);
        cmd.dptr.length.set(20);
        assert_eq!(controller_message(&ctx, &cmd).unwrap_err(), INVALID);
        assert!(!registry.snapshot()[0].auth_pending, "gate untouched");
    }

    /// A session for `KEY` whose deadline is `timeout` after `t0`.
    fn session(t0: Instant, timeout: Duration) -> Session {
        Session::new(
            Arc::new(HostAuth::new(KEY, HashId::Sha256).expect("test key")),
            t0,
            timeout,
        )
    }

    /// A connected admin queue; the session is for the test to install.
    fn admin_ctx() -> Rc<ConnCtx<crate::testutil::NoBackend>> {
        let registry = Registry::new(1, 0xffef);
        let ctx = discovery_admin(&registry);
        let outcome = crate::fabrics_exec::execute(&ctx, 0, &connect_sqe(0));
        assert_eq!(outcome.cqe.status.get() >> 1, status::SUCCESS);
        ctx
    }

    #[test]
    fn deadline_rewinds_an_authenticated_session_and_fails_the_rest() {
        let ctx = admin_ctx();
        let Role::Admin(admin) = &ctx.role else {
            unreachable!("admin queue")
        };
        let t0 = Instant::now();
        let late = t0 + Duration::from_secs(61);
        // Authenticated, mid re-authentication: rewound, nothing ends.
        let mut s = session(t0, Duration::from_secs(60));
        s.authenticated = true;
        s.step = Step::Reply;
        s.t_id = 7;
        s.challenge = vec![1; 32];
        *admin.auth.borrow_mut() = Some(s);
        assert_eq!(admin.auth_ended(t0 + Duration::from_secs(59)), None);
        assert_eq!(admin.auth_ended(late), None);
        let auth = admin.auth.borrow();
        let s = auth.as_ref().unwrap();
        assert_eq!(s.step, Step::Negotiate);
        assert!(s.challenge.is_empty());
        assert_eq!(s.t_id, 0xFFFF, "nvmet's dhchap_tid = -1");
        assert_eq!(s.deadline, None);
        assert!(!s.pending() && !s.failed);
        drop(auth);
        // Not yet authenticated: the same deadline fails the session.
        *admin.auth.borrow_mut() = Some(session(t0, Duration::from_secs(60)));
        assert_eq!(admin.auth_ended(late), Some(true));
        let auth = admin.auth.borrow();
        let s = auth.as_ref().unwrap();
        assert!(s.failed && s.pending());
    }

    #[test]
    fn arm_extends_the_deadline_only_once_authenticated() {
        let t0 = Instant::now();
        let timeout = Duration::from_secs(10);
        let later = t0 + Duration::from_secs(6);
        // Before the first authentication the limit from Connect stands.
        let mut s = session(t0, timeout);
        s.step = Step::Challenge;
        s.arm(later, timeout);
        assert_eq!(s.deadline, Some(t0 + timeout));
        // Once authenticated, each AUTH_SEND re-arms it...
        s.authenticated = true;
        s.arm(later, timeout);
        assert_eq!(s.deadline, Some(later + timeout));
        // ...unless the exchange is over.
        for step in [Step::Success2, Step::Failure2] {
            s.deadline = Some(t0);
            s.step = step;
            s.arm(later, timeout);
            assert_eq!(s.deadline, Some(t0), "{step:?}");
        }
    }
}
