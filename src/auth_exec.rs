//! Host authentication on the admin queue: DH-HMAC-CHAP with the NULL DH
//! group and the five FFDHE groups (issues #3 and #4).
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
//! AUTH_RECEIVE returns, and fails the session for good.
//!
//! A host that holds a controller key challenges the controller in its
//! Reply (C2, and a non-zero S2). The controller answers with R2 in
//! Success1, from the host's controller key, and the host then sends
//! Success2 if R2 is right, or Failure2, which fails the session. In the
//! first exchange such a host is authenticated at the Success2, not at the
//! Reply: until then its controller stays shut. A re-authentication keeps
//! the controller usable meanwhile.
//!
//! In an FFDHE group, the Challenge's key pair and the Reply's shared
//! secret take milliseconds of modular exponentiation. The admin thread
//! serves every controller's admin queue, so that work runs on a helper
//! thread ([`crate::offload`]): the handler marks the session
//! [`Step::Busy`] with a job number, drops its borrow of the session, and
//! awaits the result. Dispatch borrows the session for every admin
//! command, so no borrow spans an await. While a job runs, any AUTH
//! command fails the session, so a session has at most one job in flight;
//! a result for a job the session no longer owns (a timeout rewound it,
//! or it failed) is dropped. The pool queues a job it has no free thread
//! for and never refuses one, and a queue that closes drops its job
//! ([`await_job`]). The NULL group never awaits.
//!
//! Secure channel concatenation (issue #7, `nvme connect --concat`): a
//! Negotiate whose SC_C asks for a TLS PSK runs the exchange in an FFDHE
//! group, and the Reply derives the PSK from the session key and the two
//! challenges ([`dhchap::concat_psk`]). Once the exchange has
//! authenticated the host, the PSK goes into the port's table
//! ([`crate::concat::GeneratedPsks`]), where the TLS handshake of the
//! host's next connection finds it. The rules are nvmet's
//! (`nvmet_auth_negotiate`, `nvmet_auth_reply`): NEWTLSPSK on a plaintext
//! queue, REPLACETLSPSK on a TLS queue, never the NULL group, and a
//! Reply that carries C2. Connect asks no host to authenticate on a TLS
//! queue, so such a queue has no session until its host sends a
//! Negotiate ([`session_for_negotiate`]).

use std::fmt;
use std::io;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use tracing::{debug, info, warn};
use zerocopy::{FromBytes, FromZeros, IntoBytes};
use zeroize::Zeroizing;

use crate::ADMIN_DATA_MAX;
use crate::auth::{
    self, ChallengeHeader, Failure, MsgPrefix, Negotiate, ReplyHeader, Success1Header, auth_id,
    auth_type, reason, sc_c,
};
use crate::dhchap::{self, ConcatPsk, HashId, HostAuth, Transcript};
use crate::dispatch::{AdminState, ConnCtx, Outcome, Role};
use crate::fabrics::AuthCommand;
use crate::fabrics_exec::nqn_str;
use crate::ffdhe::{DhError, DhGroup, DhKeyPair};
use crate::offload;
use crate::registry::Registry;
use crate::spec::Sqe;
use crate::status;
use iotgt::engine::backend::Backend;

/// The answer to a malformed AUTH_SEND or AUTH_RECEIVE.
const INVALID: u16 = status::INVALID_FIELD | status::DNR;

/// The longest Challenge: SHA-512's C1 and an ffdhe8192 DH value.
const LONGEST_CHALLENGE: usize = size_of::<ChallengeHeader>() + 64 + 1024;
/// The longest Reply: SHA-512's R1 and C2, and an ffdhe8192 DH value.
const LONGEST_REPLY: usize = size_of::<ReplyHeader>() + 2 * 64 + 1024;

/// Where the exchange stands (nvmet's `dhchap_step`): the message the
/// controller takes or returns next.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Step {
    /// Waiting for a Negotiate (one is taken at any step but `Busy`, in a
    /// session that has not failed).
    Negotiate,
    /// The next AUTH_RECEIVE returns the Challenge.
    Challenge,
    /// Waiting for the host's Reply.
    Reply,
    /// The next AUTH_RECEIVE returns Success1, with R2 when the host
    /// challenged the controller.
    Success1,
    /// Success1 was delivered. A Success2 is taken: it ends an exchange
    /// that waits for one ([`Session::success2_due`]), and changes nothing
    /// otherwise.
    Success2,
    /// The next AUTH_RECEIVE returns a Failure1 with [`Session::reason`].
    Failure1,
    /// The session has failed for good: the host sent a message out of
    /// turn or a Failure2, or ran out of time before it ever authenticated.
    Failure2,
    /// Job N computes DH values off the admin thread: the Challenge's key
    /// pair, or the Reply's shared secret. Every AUTH command is out of
    /// turn until it is done.
    Busy(u32),
}

/// One controller's authentication state.
pub(crate) struct Session {
    /// The host's settings: as they were at Connect, then as the table
    /// held them at each Negotiate ([`Session::reload`]).
    host: Arc<HostAuth>,
    /// The host has completed an exchange.
    authenticated: bool,
    /// An exchange failed. Sticky: the controller is on its way down, and
    /// the session stays at Failure1 or Failure2. Every AUTH_SEND, even a
    /// Negotiate, is out of turn, and every AUTH_RECEIVE returns a
    /// Failure1, so a failed session starts no DH job.
    failed: bool,
    /// Where the exchange stands.
    step: Step,
    /// The admin queue is a TLS connection. Such a session starts at the
    /// queue's first Negotiate, with the host already authenticated by
    /// its PSK ([`Session::on_tls`]).
    tls: bool,
    /// The last Negotiate's transaction id, echoed in every answer.
    t_id: u16,
    /// The last accepted Negotiate's SC_C: [`sc_c::NOSC`], or the kind of
    /// TLS PSK the exchange generates. R1 and R2 cover it.
    sc_c: u8,
    /// The hash the last Negotiate settled on.
    hash: HashId,
    /// The DH group the last Negotiate settled on.
    group: DhGroup,
    /// S1, the last Challenge's sequence number.
    seqnum: u32,
    /// C1, the last Challenge's random value (`hash.digest_len()` bytes);
    /// empty outside the Challenge to Success1 window.
    challenge: Vec<u8>,
    /// The controller's key pair, from the Challenge to the Reply (FFDHE).
    dh: Option<DhKeyPair>,
    /// The host's challenge, from the Reply to Success1: S2, and Ca2 (C2
    /// itself in the NULL group, else C2 under the session key Ks), which
    /// R2 covers.
    host_challenge: Option<HostChallenge>,
    /// The host challenged the controller in the last accepted Reply, and
    /// has not sent its Success2 yet. Set by each accepted Reply, cleared
    /// by the Success2; read only at Success1 and Success2, which only an
    /// accepted Reply leads to. Not one of the exchange's values: it
    /// outlives Success1, which clears those.
    success2_due: bool,
    /// The TLS PSK the last accepted Reply derived, in an exchange that
    /// asked for one, until [`Session::take_psk`] hands it out.
    generated: Option<ConcatPsk>,
    /// On a TLS queue, the identity of the last PSK that its exchanges
    /// stored in the port's table: the one the next exchange replaces.
    stored: Option<String>,
    /// The number of the last DH job started (see [`Step::Busy`]).
    jobs: u32,
    /// The reason code the next Failure1 carries.
    reason: u8,
    /// When the exchange runs out of time. Before the first
    /// authentication it is one limit from Connect, never extended. Once
    /// authenticated, each AUTH_SEND that leaves an exchange unfinished
    /// re-arms it. Cleared when the exchange ends (Success1 delivered, or
    /// the Success2 when one is due), on failure, and when it passes (see
    /// [`AdminState::auth_ended`]).
    deadline: Option<Instant>,
}

impl fmt::Debug for Session {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // C1 is not secret but stays out of logs, like R1. The key pair,
        // Ca2 and a generated PSK are secret.
        f.debug_struct("Session")
            .field("host", &self.host)
            .field("authenticated", &self.authenticated)
            .field("failed", &self.failed)
            .field("success2_due", &self.success2_due)
            .field("step", &self.step)
            .field("tls", &self.tls)
            .field("t_id", &self.t_id)
            .field("sc_c", &self.sc_c)
            .field("hash", &self.hash)
            .field("group", &self.group)
            .field("reason", &self.reason)
            .finish_non_exhaustive()
    }
}

/// A Reply that passed every check made before the DH work.
struct Reply<'m> {
    /// R1, `hl` bytes.
    response: &'m [u8],
    /// The host's DH value; empty in the NULL group.
    dh_value: &'m [u8],
    /// C2, `hl` bytes: random when `cvalid` is set.
    c2: &'m [u8],
    /// The Reply says that C2 is valid.
    cvalid: bool,
    /// S2 and C2, when `cvalid` is set and S2 is not 0: the host asks the
    /// controller to authenticate too. With S2 = 0, C2 is not a challenge
    /// (nvmet drops it), and the exchange is one-way.
    host_challenge: Option<(u32, &'m [u8])>,
}

/// The DH work an AUTH_SEND left to do: the Reply's shared secret, from
/// the controller's key pair and the host's DH value.
struct SecretJob<'m> {
    /// The job number; the session is [`Step::Busy`] with it.
    job: u32,
    /// The controller's key pair, taken from the session.
    dh: DhKeyPair,
    /// The checked Reply.
    reply: Reply<'m>,
}

/// What an AUTH_RECEIVE answers.
enum Answer {
    /// The message, ready to send.
    Message(Vec<u8>),
    /// The Challenge, once job `job` has drawn a key pair in `group`.
    KeyPair {
        /// The job number; the session is [`Step::Busy`] with it.
        job: u32,
        /// The negotiated group.
        group: DhGroup,
    },
}

/// The outcome of a DH job: the offload's error, or the job's.
type JobResult<T> = io::Result<Result<T, DhError>>;

/// A host challenge as the session keeps it: S2, and Ca2 (secret).
type HostChallenge = (u32, Zeroizing<Vec<u8>>);

impl Session {
    /// A session for a host that has not authenticated yet. The host has
    /// `timeout` from `now`, the Connect, to authenticate. That limit is
    /// never extended, so a host that goes silent, or that keeps
    /// restarting the exchange, cannot hold the controller.
    pub(crate) fn new(host: Arc<HostAuth>, now: Instant, timeout: Duration) -> Session {
        let (hash, group) = (host.hash, host.dhgroup);
        Session {
            host,
            authenticated: false,
            failed: false,
            step: Step::Negotiate,
            tls: false,
            t_id: 0,
            sc_c: sc_c::NOSC,
            hash,
            group,
            seqnum: 0,
            challenge: Vec::new(),
            dh: None,
            host_challenge: None,
            success2_due: false,
            generated: None,
            stored: None,
            jobs: 0,
            reason: reason::FAILED,
            deadline: Some(now + timeout),
        }
    }

    /// A session for a host on a TLS admin queue that sends a Negotiate.
    /// Its PSK has authenticated the host, so the controller stays usable
    /// during the exchange, as in a re-authentication, and no deadline
    /// runs until an AUTH_SEND arms one.
    fn on_tls(host: Arc<HostAuth>) -> Session {
        let now = Instant::now();
        Session {
            authenticated: true,
            tls: true,
            deadline: None,
            ..Session::new(host, now, Duration::ZERO)
        }
    }

    /// The exchange under way asked for a TLS PSK (secure channel
    /// concatenation).
    fn concat(&self) -> bool {
        self.sc_c != sc_c::NOSC
    }

    /// The TLS PSK of the exchange, once it has authenticated the host:
    /// after the Reply of a host that did not challenge the controller
    /// (S2 = 0, as the Linux host sends it), else after its Success2.
    /// Handed out once; the caller stores it in the port's table.
    fn take_psk(&mut self) -> Option<ConcatPsk> {
        let authenticated = !self.failed
            && !self.success2_due
            && matches!(self.step, Step::Success1 | Step::Success2);
        if authenticated {
            self.generated.take()
        } else {
            None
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

    /// Takes the table's current settings for the host, at a Negotiate:
    /// the exchange then uses them, so a changed key, hash or group applies
    /// to re-authentication. Settings without a key leave the old ones,
    /// since a host cleared from the table keeps its live controller
    /// (research §1.11).
    fn reload(&mut self, current: Option<Arc<HostAuth>>) {
        if let Some(current) = current.filter(|c| c.key.is_some()) {
            self.host = current;
        }
    }

    /// True while the controller must refuse the host: before it
    /// authenticates, and again once the exchange has failed.
    pub(crate) fn pending(&self) -> bool {
        !self.authenticated || self.failed
    }

    /// Starts a DH job: the step becomes [`Step::Busy`] with its number,
    /// which is returned.
    fn start_job(&mut self) -> u32 {
        self.jobs = self.jobs.wrapping_add(1);
        self.step = Step::Busy(self.jobs);
        self.jobs
    }

    /// Whether `job` is still the session's: the step has not left
    /// [`Step::Busy`] for it. A handler checks this after awaiting the job,
    /// and drops the result when it is false.
    fn owns_job(&self, job: u32) -> bool {
        self.step == Step::Busy(job)
    }

    /// Forgets the exchange's values: C1, the key pair, the host's
    /// challenge with its Ca2, and a generated PSK not handed out.
    fn clear_exchange(&mut self) {
        self.challenge.clear();
        self.dh = None;
        self.host_challenge = None;
        self.generated = None;
    }

    /// Takes one AUTH_SEND message. A Reply in an FFDHE group that passes
    /// the checks made without DH work returns the job that computes the
    /// shared secret: the caller runs it off the admin thread, and hands
    /// the result to [`Session::finish_reply`].
    fn accept<'m>(
        &mut self,
        cntlid: u16,
        msg: &'m [u8],
        hostnqn: &str,
        subsysnqn: &str,
        current: Option<Arc<HostAuth>>,
    ) -> Option<SecretJob<'m>> {
        let Ok((prefix, _)) = MsgPrefix::ref_from_prefix(msg) else {
            // Not reached: `send` refuses a TL under 8 bytes.
            self.refuse(cntlid, reason::INCORRECT_PAYLOAD, "message under 6 bytes");
            return None;
        };
        let t_id = prefix.t_id.get();
        if self.failed || matches!(self.step, Step::Busy(_)) {
            // Even a Negotiate: a failed session never restarts the
            // exchange, and a session has at most one job in flight.
            self.out_of_turn(cntlid, prefix.auth_type, prefix.auth_id);
            return None;
        }
        match (prefix.auth_type, prefix.auth_id) {
            (auth_type::COMMON, auth_id::NEGOTIATE) => {
                // Restarts the exchange at any step. `authenticated` stays,
                // so re-authentication does not gate the controller.
                self.t_id = t_id;
                self.clear_exchange();
                self.reload(current);
                match self.negotiate(msg) {
                    Ok((hash, group, sc_c)) => {
                        self.hash = hash;
                        self.group = group;
                        self.sc_c = sc_c;
                        self.step = Step::Challenge;
                    }
                    Err(code) => self.refuse(cntlid, code, "negotiate refused"),
                }
            }
            (auth_type::DHCHAP, auth_id::REPLY) if self.step == Step::Reply => {
                if t_id != self.t_id {
                    self.refuse(cntlid, reason::INCORRECT_PAYLOAD, "reply t_id mismatch");
                    return None;
                }
                let reply = match self.check_reply(msg) {
                    Ok(reply) => reply,
                    Err(code) => {
                        self.refuse(cntlid, code, "reply refused");
                        return None;
                    }
                };
                if self.group == DhGroup::Null {
                    // Ca1 is C1 itself, and Ca2 is C2.
                    let verdict = self
                        .check_response(&reply, &self.challenge, hostnqn, subsysnqn)
                        .map(|()| {
                            reply
                                .host_challenge
                                .map(|(s2, c2)| (s2, Zeroizing::new(c2.to_vec())))
                        });
                    self.conclude_reply(cntlid, verdict);
                    return None;
                }
                let Some(dh) = self.dh.take() else {
                    // Not reached: the Challenge left a key pair.
                    self.refuse(cntlid, reason::FAILED, "no key pair");
                    return None;
                };
                let job = self.start_job();
                return Some(SecretJob { job, dh, reply });
            }
            (auth_type::DHCHAP, auth_id::SUCCESS2) if self.step == Step::Success2 => {
                if t_id != self.t_id {
                    self.refuse(cntlid, reason::INCORRECT_PAYLOAD, "success2 t_id mismatch");
                } else if self.success2_due {
                    // The host took R2: the exchange is done.
                    self.success2_due = false;
                    self.authenticated = true;
                    self.deadline = None;
                    info!(
                        cntlid,
                        hash = self.hash.name(),
                        dhgroup = self.group.name(),
                        "host and controller authenticated"
                    );
                }
            }
            (auth_type::COMMON, auth_id::FAILURE2) => self.host_failure2(cntlid, msg),
            (kind, id) => self.out_of_turn(cntlid, kind, id),
        }
        None
    }

    /// Checks a Negotiate in nvmet's order; the hash and DH group it
    /// settles on with its SC_C, or the failure reason.
    ///
    /// Secure channel concatenation (a non-zero SC_C) needs a build that
    /// does TLS, as nvmet needs `CONFIG_NVME_TARGET_TCP_TLS`. A host
    /// without a TLS PSK asks for a new one on a plaintext queue, a host
    /// with one for its replacement on a TLS queue; any other SC_C is a
    /// mismatch. So is the NULL group, which gives no session key to
    /// derive a PSK from; that check comes after the group's, as in
    /// nvmet.
    fn negotiate(&self, msg: &[u8]) -> Result<(HashId, DhGroup, u8), u8> {
        let (neg, _) = Negotiate::ref_from_prefix(msg).map_err(|_| reason::INCORRECT_PAYLOAD)?;
        let concat = neg.sc_c != sc_c::NOSC;
        if concat {
            let allowed = match neg.sc_c {
                sc_c::NEWTLSPSK => !self.tls,
                sc_c::REPLACETLSPSK => self.tls,
                _ => false,
            };
            if !cfg!(feature = "tls") || !allowed {
                return Err(reason::CONCAT_MISMATCH);
            }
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
        // The configured group, only if offered.
        let group = self.host.dhgroup;
        if !desc.dh_ids().contains(&group.id()) {
            return Err(reason::DHGROUP_UNUSABLE);
        }
        if concat && group == DhGroup::Null {
            return Err(reason::CONCAT_MISMATCH);
        }
        Ok((hash, group, neg.sc_c))
    }

    /// The checks of a Reply whose t_id matched that need no DH work, in
    /// order: the lengths; a DH value in the NULL group; in an FFDHE group,
    /// a missing, wrongly sized or out-of-range DH value; then `hl`.
    fn check_reply<'m>(&self, msg: &'m [u8]) -> Result<Reply<'m>, u8> {
        let (hdr, values) =
            ReplyHeader::ref_from_prefix(msg).map_err(|_| reason::INCORRECT_PAYLOAD)?;
        let hl = usize::from(hdr.hl);
        let dhvlen = usize::from(hdr.dhvlen.get());
        // R1 and C2 (`hl` bytes each), then the DH value.
        let (response_and_c2, rest) = values
            .split_at_checked(2 * hl)
            .ok_or(reason::INCORRECT_PAYLOAD)?;
        let dh_value = rest.get(..dhvlen).ok_or(reason::INCORRECT_PAYLOAD)?;
        if self.group == DhGroup::Null {
            if dhvlen != 0 {
                return Err(reason::INCORRECT_PAYLOAD);
            }
        } else if self.group.check_peer(dh_value).is_err() {
            return Err(reason::DHGROUP_UNUSABLE);
        }
        if hl != self.hash.digest_len() {
            return Err(reason::FAILED);
        }
        let (response, c2) = response_and_c2
            .split_at_checked(hl)
            .ok_or(reason::INCORRECT_PAYLOAD)?;
        let s2 = hdr.seqnum.get();
        // Any non-zero value, as nvmet reads it.
        let cvalid = hdr.cvalid != 0;
        Ok(Reply {
            response,
            dh_value,
            c2,
            cvalid,
            host_challenge: (cvalid && s2 != 0).then_some((s2, c2)),
        })
    }

    /// The rest of a Reply's checks, given Ca1 (C1 in the NULL group): the
    /// response, then a concatenation Reply without C2, then a host
    /// challenge without a controller key.
    fn check_response(
        &self,
        reply: &Reply<'_>,
        ca1: &[u8],
        hostnqn: &str,
        subsysnqn: &str,
    ) -> Result<(), u8> {
        let transcript = Transcript {
            challenge: ca1,
            seqnum: self.seqnum,
            t_id: self.t_id,
            sc_c: self.sc_c,
            hostnqn,
            subsysnqn,
        };
        // A session only starts for a host with a key.
        let Some(host_key) = &self.host.key else {
            return Err(reason::FAILED);
        };
        let key = dhchap::transform_key(host_key, hostnqn);
        if !dhchap::verify_host_response(self.hash, &key, &transcript, reply.response) {
            return Err(reason::FAILED);
        }
        // The generated PSK covers C2 (nvmet: "invalid challenge").
        if self.concat() && !reply.cvalid {
            return Err(reason::FAILED);
        }
        // A host challenge asks the controller to authenticate too, which
        // needs a controller key.
        if reply.host_challenge.is_some() && self.host.ctrl_key.is_none() {
            return Err(reason::FAILED);
        }
        Ok(())
    }

    /// Ends a Reply, given its verdict: the failure reason, or the host's
    /// challenge as S2 and Ca2 if it sent one. Without a challenge the host
    /// is authenticated now. With one, Success1 answers it, and the host
    /// is authenticated at its Success2; an already authenticated host
    /// (re-authentication) stays so meanwhile.
    fn conclude_reply(&mut self, cntlid: u16, verdict: Result<Option<HostChallenge>, u8>) {
        match verdict {
            Ok(host_challenge) => {
                self.success2_due = host_challenge.is_some();
                self.host_challenge = host_challenge;
                self.step = Step::Success1;
                if self.success2_due {
                    debug!(cntlid, "host response verified, controller challenged");
                } else {
                    self.authenticated = true;
                    info!(
                        cntlid,
                        hash = self.hash.name(),
                        dhgroup = self.group.name(),
                        "host authenticated"
                    );
                }
            }
            Err(code) => self.refuse(cntlid, code, "reply refused"),
        }
    }

    /// Ends a Reply in an FFDHE group with its job's shared secret: Ks is
    /// its hash, Ca1 is C1 under Ks, and R1 is checked over Ca1. A host
    /// challenge's Ca2 is C2 under Ks. The caller has checked that the
    /// session still owns the job.
    fn finish_reply(
        &mut self,
        cntlid: u16,
        secret: JobResult<Zeroizing<Vec<u8>>>,
        reply: &Reply<'_>,
        hostnqn: &str,
        subsysnqn: &str,
    ) -> Result<(), u16> {
        let secret = match secret {
            Ok(Ok(secret)) => secret,
            // `check_reply` already checked the value, as nvmet's failed
            // shared secret would have.
            Ok(Err(_)) => {
                self.refuse(cntlid, reason::DHGROUP_UNUSABLE, "no shared secret");
                return Ok(());
            }
            // The job did not run (the pool is gone, say), which says
            // nothing of the host's key: INTERNAL for the AUTH_SEND, which
            // a host retries by reconnecting. A Failure1 reads as a rejected
            // key, and Linux 6.10 and later never reconnect after one. The
            // key pair went with the job, so the session fails too.
            Err(err) => {
                warn!(cntlid, %err, "DH work failed");
                self.refuse(cntlid, reason::FAILED, "no shared secret");
                return Err(status::INTERNAL);
            }
        };
        let ks = dhchap::session_key(self.hash, &secret);
        let ca1 = dhchap::augmented_challenge(self.hash, &ks, &self.challenge);
        let verdict = self
            .check_response(reply, &ca1, hostnqn, subsysnqn)
            .map(|()| {
                reply
                    .host_challenge
                    .map(|(s2, c2)| (s2, dhchap::augmented_challenge(self.hash, &ks, c2)))
            });
        if verdict.is_ok() && self.concat() {
            // From Ks and the challenges as sent, C1 and C2.
            let c1 = &self.challenge;
            self.generated = dhchap::concat_psk(self.hash, &ks, c1, reply.c2, hostnqn, subsysnqn);
            if self.generated.is_none() {
                // As nvmet: the exchange goes on, and the host finds out
                // when it derives its own.
                warn!(
                    cntlid,
                    hash = self.hash.name(),
                    "secure concatenation: no TLS PSK is defined for this hash, none generated"
                );
            }
        }
        self.conclude_reply(cntlid, verdict);
        Ok(())
    }

    /// The exchange failed with `code`; the next AUTH_RECEIVE reports it.
    fn refuse(&mut self, cntlid: u16, code: u8, what: &str) {
        self.step = Step::Failure1;
        self.reason = code;
        self.clear_exchange();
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
        self.fail_for_good();
    }

    /// The host sent a Failure2: after a Success1 with R2, it rejected the
    /// controller's response (the two sides hold different controller
    /// keys, say); before, it gave up on the exchange. The log line carries
    /// the host's reason. The session fails as for a message out of turn,
    /// as in nvmet, which takes no common message but a Negotiate.
    fn host_failure2(&mut self, cntlid: u16, msg: &[u8]) {
        // `send` takes no message shorter than a Failure2.
        let rescode_exp = Failure::ref_from_prefix(msg).map_or(0, |(f, _)| f.rescode_exp);
        let what = if self.step == Step::Success2 && self.success2_due {
            "host rejected the controller's response"
        } else {
            "host rejected the exchange"
        };
        warn!(cntlid, rescode_exp, step = ?self.step, "authentication failed: {what}");
        self.fail_for_good();
    }

    /// Fails the session for good, at Failure2: any later Failure1 carries
    /// INCORRECT_MESSAGE.
    fn fail_for_good(&mut self) {
        self.step = Step::Failure2;
        self.reason = reason::INCORRECT_MESSAGE;
        self.failed = true;
        self.deadline = None;
        self.clear_exchange();
    }

    /// The AUTH_RECEIVE answer for the current step: the message at offset
    /// 0 of `min(al, ADMIN_DATA_MAX)` zero-filled bytes, or the NVMe status
    /// that refuses the command (the step then stays). An FFDHE Challenge
    /// needs a key pair first: the caller runs that job off the admin
    /// thread and hands the result to [`Session::finish_challenge`].
    /// Success1 answers a host challenge with R2, which covers the NQNs. A
    /// failed session answers a Failure1 at any step.
    fn respond(
        &mut self,
        cntlid: u16,
        al: usize,
        hostnqn: &str,
        subsysnqn: &str,
    ) -> Result<Answer, u16> {
        let msg = match self.step {
            Step::Challenge if !self.failed => {
                // Refused before any DH work.
                let hl = self.hash.digest_len();
                if al < size_of::<ChallengeHeader>() + hl + self.group.prime_len() {
                    warn!(cntlid, al, "AUTH_RECEIVE too short for the challenge");
                    return Err(status::INTERNAL);
                }
                if self.group != DhGroup::Null {
                    let group = self.group;
                    return Ok(Answer::KeyPair {
                        job: self.start_job(),
                        group,
                    });
                }
                self.challenge_msg(cntlid, None)?
            }
            Step::Success1 if !self.failed => {
                let hl = self.hash.digest_len();
                let r2 = match &self.host_challenge {
                    Some((s2, ca2)) => {
                        if al < size_of::<Success1Header>() + hl {
                            return Err(INVALID);
                        }
                        Some(self.controller_response(*s2, ca2, hostnqn, subsysnqn)?)
                    }
                    None if al < size_of::<Success1Header>() => return Err(INVALID),
                    None => None,
                };
                let mut hdr = Success1Header::new_zeroed();
                hdr.auth_type = auth_type::DHCHAP;
                hdr.auth_id = auth_id::SUCCESS1;
                hdr.t_id.set(self.t_id);
                hdr.hl = u8::try_from(hl).map_err(|_| status::INTERNAL)?;
                // rvalid 0 and no R2 without a host challenge.
                hdr.rvalid = u8::from(r2.is_some());
                let mut msg = hdr.as_bytes().to_vec();
                if let Some(r2) = &r2 {
                    msg.extend_from_slice(r2);
                }
                // Ca2 goes with the rest of the exchange's values. A
                // Success2 still due keeps the deadline, and a generated
                // PSK that waits for it.
                let waiting = self.generated.take().filter(|_| self.success2_due);
                self.clear_exchange();
                self.generated = waiting;
                if !self.success2_due {
                    self.deadline = None;
                }
                self.step = Step::Success2;
                msg
            }
            step => {
                if al < size_of::<Failure>() {
                    return Err(INVALID);
                }
                if step != Step::Failure1 {
                    // An AUTH_RECEIVE out of turn, while a job runs too.
                    self.step = Step::Failure1;
                    self.reason = reason::FAILED;
                }
                self.authenticated = false;
                self.failed = true;
                self.deadline = None;
                self.clear_exchange();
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
        Ok(Answer::Message(fit(msg, al)))
    }

    /// R2: the controller's response to the host challenge S2 and Ca2,
    /// with the controller key transformed for the subsystem. The Reply
    /// checked the key, so its absence is INTERNAL, never reached.
    fn controller_response(
        &self,
        s2: u32,
        ca2: &[u8],
        hostnqn: &str,
        subsysnqn: &str,
    ) -> Result<Vec<u8>, u16> {
        let ctrl_key = self.host.ctrl_key.as_ref().ok_or(status::INTERNAL)?;
        let key = dhchap::transform_key(ctrl_key, subsysnqn);
        let transcript = Transcript {
            challenge: ca2,
            seqnum: s2,
            t_id: self.t_id,
            sc_c: self.sc_c,
            hostnqn,
            subsysnqn,
        };
        Ok(dhchap::controller_response(self.hash, &key, &transcript))
    }

    /// Ends an FFDHE Challenge with its job's key pair: the Challenge, or
    /// INTERNAL with the step back at Challenge. The caller has checked
    /// that the session still owns the job, and `respond` checked `al`.
    fn finish_challenge(
        &mut self,
        cntlid: u16,
        al: usize,
        pair: JobResult<DhKeyPair>,
    ) -> Result<Vec<u8>, u16> {
        self.step = Step::Challenge;
        let pair = match pair {
            Ok(Ok(pair)) => pair,
            Ok(Err(err)) => {
                warn!(cntlid, %err, "no key pair for the challenge");
                return Err(status::INTERNAL);
            }
            Err(err) => {
                warn!(cntlid, %err, "DH work failed");
                return Err(status::INTERNAL);
            }
        };
        Ok(fit(self.challenge_msg(cntlid, Some(pair))?, al))
    }

    /// The Challenge for the negotiated hash and group, with a fresh S1
    /// and C1, and `pair`'s public value in an FFDHE group.
    fn challenge_msg(&mut self, cntlid: u16, pair: Option<DhKeyPair>) -> Result<Vec<u8>, u16> {
        let hl = self.hash.digest_len();
        let dh_value = pair.as_ref().map_or(&[][..], DhKeyPair::public_value);
        let mut hdr = ChallengeHeader::new_zeroed();
        hdr.hl = u8::try_from(hl).map_err(|_| status::INTERNAL)?;
        hdr.dhvlen
            .set(u16::try_from(dh_value.len()).map_err(|_| status::INTERNAL)?);
        let (seqnum, challenge) = fresh_challenge(hl).map_err(|err| {
            warn!(cntlid, %err, "no random bytes for the challenge");
            status::INTERNAL
        })?;
        hdr.auth_type = auth_type::DHCHAP;
        hdr.auth_id = auth_id::CHALLENGE;
        hdr.t_id.set(self.t_id);
        hdr.hashid = self.hash.id();
        hdr.dhgid = self.group.id();
        hdr.seqnum.set(seqnum);
        let mut msg = hdr.as_bytes().to_vec();
        msg.extend_from_slice(&challenge);
        msg.extend_from_slice(dh_value);
        self.seqnum = seqnum;
        self.challenge = challenge;
        self.dh = pair;
        self.step = Step::Reply;
        Ok(msg)
    }
}

/// `msg` zero-filled to `min(al, ADMIN_DATA_MAX)` bytes. Every message
/// fits: the caller checked `al`, and none is longer than
/// [`LONGEST_CHALLENGE`].
fn fit(mut msg: Vec<u8>, al: usize) -> Vec<u8> {
    const { assert!(LONGEST_CHALLENGE <= ADMIN_DATA_MAX) };
    msg.resize(al.min(ADMIN_DATA_MAX), 0);
    msg
}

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
/// nothing; any other completes SUCCESS, its outcome going in-band, except
/// a Reply whose DH job could not run: INTERNAL.
pub(crate) async fn send<B: Backend>(ctx: &Rc<ConnCtx<B>>, tag: u16, sqe: &Sqe) -> Outcome {
    let cmd = AuthCommand::ref_from_bytes(sqe.as_bytes()).expect("64B, align 1");
    let code = match take_host_message(ctx, tag, cmd).await {
        Ok(()) => status::SUCCESS,
        Err(code) => {
            warn!(qid = ctx.queue.qid(), status = code, "AUTH_SEND refused");
            code
        }
    };
    Outcome::status(ctx.cqe(0, cmd.cid.get(), code))
}

/// AUTH_SEND's command checks, in order, then the message, and the shared
/// secret's job when the Reply needs one.
async fn take_host_message<B: Backend>(
    ctx: &ConnCtx<B>,
    tag: u16,
    cmd: &AuthCommand,
) -> Result<(), u16> {
    let admin = admin_queue(ctx, cmd)?;
    let slot = ctx.queue.slots().slot(tag);
    let tl = cmd.tl.get();
    if tl == 0 {
        return Err(INVALID);
    }
    if tl != slot.data_len() {
        return Err(status::DATA_SGL_LEN_INVALID | status::DNR);
    }
    let tl = usize::try_from(tl).map_err(|_| INVALID)?;
    // Under 8 bytes is not even a Failure2. Every Reply is under the limit.
    const { assert!(LONGEST_REPLY <= ADMIN_DATA_MAX) };
    if tl < size_of::<Failure>() || tl > ADMIN_DATA_MAX {
        return Err(INVALID);
    }
    // The transport gathered the host data into the slot before dispatch.
    let mut msg = Vec::with_capacity(tl);
    slot.data()
        .for_each_seg(0, tl, |chunk| msg.extend_from_slice(chunk));
    // Owned, not borrowed: the borrows below must not span the await.
    let subsys = admin.subsys.borrow().clone();
    let subsysnqn = subsys.as_deref().map_or("", |s| s.nqn.as_str());
    let hostnqn = nqn_str(&ctx.connect_data.hostnqn);
    let cntlid = admin.cntlid.get();
    // The table's settings now; a Negotiate takes them ([`Session::reload`]).
    let current = ctx.port.hosts.get(hostnqn);
    let job = {
        let mut auth = admin.auth.borrow_mut();
        if auth.is_none() {
            *auth = session_for_negotiate(ctx, admin, &msg, current.clone()).map(Box::new);
        }
        let session = auth.as_mut().ok_or(INVALID)?;
        let was_pending = session.pending();
        let job = session.accept(cntlid, &msg, hostnqn, subsysnqn, current);
        if job.is_none() {
            session.arm(Instant::now(), auth_timeout(admin));
            mirror_gate(&ctx.registry, cntlid, was_pending, session.pending());
            store_psk(ctx, cntlid, session);
        }
        job
    };
    let Some(SecretJob { job, dh, reply }) = job else {
        return Ok(());
    };
    let peer = reply.dh_value.to_vec();
    let job_run = offload::run(move || dh.shared_secret(&peer));
    let secret = await_job(admin, job, job_run).await;
    if !serving(admin) {
        return Err(INVALID);
    }
    let mut auth = admin.auth.borrow_mut();
    let (Some(secret), Some(session)) = (secret, auth.as_mut().filter(|s| s.owns_job(job))) else {
        // A message during the job, or the deadline, moved the session
        // on; the command still completes SUCCESS.
        debug!(cntlid, job, "late shared secret dropped");
        return Ok(());
    };
    let was_pending = session.pending();
    let done = session.finish_reply(cntlid, secret, &reply, hostnqn, subsysnqn);
    session.arm(Instant::now(), auth_timeout(admin));
    mirror_gate(&ctx.registry, cntlid, was_pending, session.pending());
    store_psk(ctx, cntlid, session);
    done
}

/// A session for an admin queue that has none, when `msg` is a Negotiate
/// and Connect would have started one but for TLS: nvmet loads the host's
/// key at a Negotiate on a TLS queue too (`nvmet_setup_auth` with
/// `reset`), which a host with a generated PSK sends to replace it. As
/// at Connect, that is a host with a key at a subsystem that checks its
/// access list. Every other AUTH_SEND without a session stays refused.
fn session_for_negotiate<B: Backend>(
    ctx: &ConnCtx<B>,
    admin: &AdminState<B>,
    msg: &[u8],
    current: Option<Arc<HostAuth>>,
) -> Option<Session> {
    ctx.tls_peer()?;
    let (prefix, _) = MsgPrefix::ref_from_prefix(msg).ok()?;
    if (prefix.auth_type, prefix.auth_id) != (auth_type::COMMON, auth_id::NEGOTIATE) {
        return None;
    }
    let asks = admin
        .subsys
        .borrow()
        .as_ref()
        .is_some_and(|subsys| !subsys.allow_any_host);
    if admin.discovery.get() || !asks {
        return None;
    }
    current
        .filter(|host| host.key.is_some())
        .map(Session::on_tls)
}

/// Puts the TLS PSK that the session's exchange generated, if it has one
/// to hand out ([`Session::take_psk`]), into the port's table, where the
/// TLS handshake of the host's next connection finds it. On a TLS queue
/// (REPLACETLSPSK) it replaces the PSK that the queue's last exchange
/// stored, or at the first one the queue's own, if that was a generated
/// one: the host revokes its copy of the old key too. Stores nothing when
/// the host's DH-HMAC-CHAP key is no longer the one of the exchange: that
/// key may have leaked, and its change withdraws the PSKs made with it.
fn store_psk<B: Backend>(ctx: &ConnCtx<B>, cntlid: u16, session: &mut Session) {
    let Some(ConcatPsk { identity, key }) = session.take_psk() else {
        return;
    };
    let table = &ctx.port.generated_psks;
    if let Some(peer) = ctx.tls_peer() {
        let last = session.stored.replace(identity.clone());
        if let Some(old) = last.as_ref().or(peer.generated_identity.as_ref()) {
            table.remove(old);
        }
    }
    let hosts = &ctx.port.hosts;
    let hostnqn = nqn_str(&ctx.connect_data.hostnqn);
    let stored = table.insert_if(identity.clone(), key, Instant::now(), || {
        hosts
            .get(hostnqn)
            .is_some_and(|host| host.key == session.host.key)
    });
    info!(
        cntlid,
        identity = %crate::tls_psk::logged(identity.as_bytes()),
        "secure concatenation: {}",
        if stored {
            "TLS PSK generated"
        } else {
            "TLS PSK not stored, the host's DH-HMAC-CHAP key has changed"
        }
    );
}

/// AUTH_RECEIVE (fabrics `0x06`): the controller's next message, by step,
/// for the host's buffer of AL bytes.
pub(crate) async fn receive<B: Backend>(ctx: &Rc<ConnCtx<B>>, tag: u16, sqe: &Sqe) -> Outcome {
    let cmd = AuthCommand::ref_from_bytes(sqe.as_bytes()).expect("64B, align 1");
    let cid = cmd.cid.get();
    match controller_message(ctx, cmd).await {
        Ok(msg) => {
            let len = crate::admin::fill_slot(ctx, tag, &msg);
            Outcome::with_data(ctx.cqe(0, cid, status::SUCCESS), len)
        }
        Err(code) => {
            warn!(qid = ctx.queue.qid(), status = code, "AUTH_RECEIVE refused");
            Outcome::status(ctx.cqe(0, cid, code))
        }
    }
}

/// AUTH_RECEIVE's command checks, in order, then the message, after the
/// key pair's job when an FFDHE Challenge needs one.
async fn controller_message<B: Backend>(
    ctx: &ConnCtx<B>,
    cmd: &AuthCommand,
) -> Result<Vec<u8>, u16> {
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
    let al = usize::try_from(al).unwrap_or(usize::MAX);
    let cntlid = admin.cntlid.get();
    let subsys = admin.subsys.borrow().clone();
    let subsysnqn = subsys.as_deref().map_or("", |s| s.nqn.as_str());
    let hostnqn = nqn_str(&ctx.connect_data.hostnqn);
    let (job, group) = {
        let mut auth = admin.auth.borrow_mut();
        let session = auth.as_mut().ok_or(INVALID)?;
        let was_pending = session.pending();
        match session.respond(cntlid, al, hostnqn, subsysnqn)? {
            Answer::Message(msg) => {
                mirror_gate(&ctx.registry, cntlid, was_pending, session.pending());
                return Ok(msg);
            }
            Answer::KeyPair { job, group } => (job, group),
        }
    };
    let job_run = offload::run(move || DhKeyPair::generate(group));
    let pair = await_job(admin, job, job_run).await;
    if !serving(admin) {
        return Err(INVALID);
    }
    let mut auth = admin.auth.borrow_mut();
    let (Some(pair), Some(session)) = (pair, auth.as_mut().filter(|s| s.owns_job(job))) else {
        debug!(cntlid, job, "late key pair dropped");
        return Err(INVALID);
    };
    // A Challenge leaves the gate as it was.
    session.finish_challenge(cntlid, al, pair)
}

/// The length of the host buffer an SGL descriptor describes. A keyed SGL
/// data block (RDMA, type 4) has a 24-bit length: the byte after it is the
/// first byte of the key, not part of the length.
pub(crate) fn host_buffer_len(sgl: &crate::spec::SglDescriptor) -> u32 {
    const KEYED_DATA_BLOCK: u8 = 0x4;
    let len = sgl.length.get();
    if sgl.sgl_type >> 4 == KEYED_DATA_BLOCK {
        len & 0x00FF_FFFF
    } else {
        len
    }
}

/// The checks both commands open with: an admin queue still serving its
/// controller, and DH-HMAC-CHAP's security protocol. The Linux host never
/// sends either on an IO queue (since 6.16; older hosts do during
/// re-authentication); dispatch refuses those first
/// ([`refuse_on_io_queue`]).
fn admin_queue<'a, B>(ctx: &'a ConnCtx<B>, cmd: &AuthCommand) -> Result<&'a AdminState<B>, u16> {
    let Role::Admin(admin) = &ctx.role else {
        return Err(INVALID);
    };
    if !serving(admin) {
        return Err(INVALID);
    }
    if (cmd.secp, cmd.spsp0, cmd.spsp1) != (auth::SECP, auth::SPSP, auth::SPSP) {
        return Err(INVALID);
    }
    Ok(admin)
}

/// AUTH_SEND or AUTH_RECEIVE on an IO queue: refused as [`admin_queue`]
/// refuses it, without the handlers' boxed futures, so the IO thread does
/// not allocate for it.
pub(crate) fn refuse_on_io_queue<B: Backend>(ctx: &ConnCtx<B>, sqe: &Sqe) -> Outcome {
    let what = if sqe.as_bytes()[4] == crate::fabrics::fctype::AUTH_SEND {
        "AUTH_SEND"
    } else {
        "AUTH_RECEIVE"
    };
    warn!(
        qid = ctx.queue.qid(),
        status = INVALID,
        "{what} refused on an IO queue"
    );
    Outcome::status(ctx.cqe(0, sqe.cid.get(), INVALID))
}

/// Whether the admin queue still serves its controller. As Connect: a
/// slot task running after `close` or the controller's retirement, or
/// one whose DH job ended after them, must not write registry state by a
/// cntlid that may already belong to another controller.
fn serving<B>(admin: &AdminState<B>) -> bool {
    !admin.closing.get() && !admin.retired.get()
}

/// The output of `run`, the session's DH job `job`, or `None` once the
/// queue is closing or the session no longer owns the job (the deadline
/// rewound it, or it failed). `run` is then dropped, which abandons the
/// job ([`offload::run`]): a teardown waits for no DH work, and a session
/// that moves on leaves no job behind, so the pool holds at most one job
/// per controller. Woken with the parked AERs, at close and at a rewind.
async fn await_job<B, T>(
    admin: &AdminState<B>,
    job: u32,
    run: impl std::future::Future<Output = T>,
) -> Option<T> {
    use std::task::Poll;
    let mut run = std::pin::pin!(run);
    let mut parked: Option<std::task::Waker> = None;
    let out = std::future::poll_fn(|cx| {
        let owned = admin
            .auth
            .borrow()
            .as_ref()
            .is_some_and(|s| s.owns_job(job));
        if admin.closing.get() || !owned {
            return Poll::Ready(None);
        }
        if let Poll::Ready(out) = run.as_mut().poll(cx) {
            return Poll::Ready(Some(out));
        }
        let mut wakers = admin.aer_wakers.borrow_mut();
        if !wakers.iter().any(|w| w.will_wake(cx.waker())) {
            wakers.push(cx.waker().clone());
        }
        parked = Some(cx.waker().clone());
        Poll::Pending
    })
    .await;
    // A long-lived controller re-authenticates again and again: leave no
    // waker behind.
    if let Some(parked) = parked {
        admin
            .aer_wakers
            .borrow_mut()
            .retain(|w| !w.will_wake(&parked));
    }
    out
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
    /// ran out of time before it ever authenticated, a Success2 still due
    /// included (the session is then marked failed), `None` otherwise. The
    /// caller shuts the registry's gate on a timeout, which no AUTH command
    /// mirrors.
    ///
    /// An authenticated host that runs out of time is not ended: the
    /// exchange is rewound to Negotiate, as nvmet's `auth_expired_work`
    /// does, and the controller and its IO queues stay. That covers a
    /// stalled re-authentication, a refused Success1 fetch, and a
    /// re-authentication whose Success2 never comes.
    ///
    /// Either way a DH job in flight is no longer the session's, and its
    /// result is dropped.
    pub(crate) fn auth_ended(&self, now: Instant) -> Option<bool> {
        let mut auth = self.auth.borrow_mut();
        let session = auth.as_mut()?;
        if session.failed {
            return Some(false);
        }
        if session.deadline.is_some_and(|deadline| now >= deadline) {
            session.deadline = None;
            session.clear_exchange();
            if session.authenticated {
                session.step = Step::Negotiate;
                // nvmet sets dhchap_tid to -1.
                session.t_id = u16::MAX;
                // A command awaiting a DH job drops it ([`await_job`]).
                drop(auth);
                for waker in self.aer_wakers.borrow_mut().drain(..) {
                    waker.wake();
                }
                debug!(
                    cntlid = self.cntlid.get(),
                    "authentication exchange timed out, rewound to negotiate"
                );
                return None;
            }
            warn!(
                cntlid = self.cntlid.get(),
                step = ?session.step,
                "authentication failed: timed out"
            );
            session.failed = true;
            session.step = Step::Failure2;
            return Some(true);
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::task::{Context, Poll, Waker};

    use super::*;
    use crate::auth;
    use crate::testutil::{connect_sqe, discovery_admin, logged};

    /// Polls `f` once with a waker that does nothing. A handler that never
    /// awaits (the NULL group, a refused command) is then ready.
    fn poll_once<F: Future>(f: F) -> Poll<F::Output> {
        pin!(f).poll(&mut Context::from_waker(Waker::noop()))
    }

    const KEY: &str = "DHHC-1:00:1WuZUdJlD4LK9Or8ax3HVbP0QE04UiJWTcovhEj7Wtibs87F:";

    /// A closing admin queue's controller, authenticated, whose session
    /// would fail on the next AUTH_RECEIVE and so shut the registry's gate.
    fn closing_admin_with_pending_failure()
    -> (Arc<Registry>, Rc<ConnCtx<crate::testutil::NoBackend>>) {
        let registry = Registry::new(1, 0xffef);
        let ctx = discovery_admin(&registry);
        let outcome = crate::fabrics_exec::execute(&ctx, &connect_sqe(0));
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
        *admin.auth.borrow_mut() = Some(Box::new(session));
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
        assert_eq!(
            poll_once(controller_message(&ctx, &cmd)),
            Poll::Ready(Err(INVALID))
        );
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
        let outcome = crate::fabrics_exec::execute(&ctx, &connect_sqe(0));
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
        *admin.auth.borrow_mut() = Some(Box::new(s));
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
        *admin.auth.borrow_mut() = Some(Box::new(session(t0, Duration::from_secs(60))));
        assert_eq!(admin.auth_ended(late), Some(true));
        let auth = admin.auth.borrow();
        let s = auth.as_ref().unwrap();
        assert!(s.failed && s.pending());
    }

    /// A Negotiate offering every hash and group, in transaction `t_id`.
    fn negotiate_msg(t_id: u16) -> Vec<u8> {
        let mut neg = Negotiate::new_zeroed();
        neg.auth_type = auth_type::COMMON;
        neg.auth_id = auth_id::NEGOTIATE;
        neg.t_id.set(t_id);
        neg.napd = 1;
        neg.desc.authid = auth::AUTHID_DHCHAP;
        (neg.desc.halen, neg.desc.dhlen) = (3, 6);
        neg.desc.idlist[..3].copy_from_slice(&[1, 2, 3]);
        neg.desc.idlist[auth::MAX_IDS..auth::MAX_IDS + 6].copy_from_slice(&[0, 1, 2, 3, 4, 5]);
        neg.as_bytes().to_vec()
    }

    #[test]
    fn messages_during_dh_work_fail_the_session() {
        let mut reply = ReplyHeader::new_zeroed();
        reply.auth_type = auth_type::DHCHAP;
        reply.auth_id = auth_id::REPLY;
        reply.t_id.set(7);
        reply.hl = 32;
        let mut reply = reply.as_bytes().to_vec();
        reply.resize(reply.len() + 64, 0);
        for (what, msg) in [("negotiate", negotiate_msg(7)), ("reply", reply)] {
            let mut s = session(Instant::now(), Duration::from_secs(60));
            s.t_id = 7;
            s.step = Step::Busy(1);
            assert!(
                s.accept(1, &msg, "h", "s", None).is_none(),
                "{what}: no job"
            );
            assert!(s.failed && s.pending(), "{what}");
            assert_eq!(s.reason, reason::INCORRECT_MESSAGE, "{what}");
            assert!(!s.owns_job(1), "{what}");
        }
        // An AUTH_RECEIVE: answered with a Failure1.
        let mut s = session(Instant::now(), Duration::from_secs(60));
        s.t_id = 7;
        s.step = Step::Busy(1);
        let Ok(Answer::Message(msg)) = s.respond(1, 4096, "h", "s") else {
            panic!("a Failure1 is answered at once");
        };
        let (failure, _) = Failure::ref_from_prefix(&msg).unwrap();
        assert_eq!(
            (failure.auth_id, failure.rescode_exp),
            (auth_id::FAILURE1, reason::FAILED)
        );
        assert!(s.failed && s.pending());
        assert!(!s.owns_job(1));
    }

    /// A session for `KEY` in ffdhe8192, deadline 60 s after `t0`.
    fn ffdhe_session(t0: Instant) -> Session {
        let mut host = HostAuth::new(KEY, HashId::Sha256).expect("test key");
        host.dhgroup = DhGroup::Ffdhe8192;
        Session::new(Arc::new(host), t0, Duration::from_secs(60))
    }

    /// Whether `answer` is a Failure1, the one answer a failed session
    /// gives.
    fn is_failure1(answer: Result<Answer, u16>) -> bool {
        let Ok(Answer::Message(msg)) = answer else {
            return false;
        };
        Failure::ref_from_prefix(&msg).is_ok_and(|(f, _)| f.auth_id == auth_id::FAILURE1)
    }

    #[test]
    fn failed_session_starts_no_dh_job() {
        let t0 = Instant::now();
        // A session that works: the Negotiate leads to a job.
        let mut s = ffdhe_session(t0);
        assert!(s.accept(1, &negotiate_msg(7), "h", "s", None).is_none());
        assert!(matches!(
            s.respond(1, 4096, "h", "s"),
            Ok(Answer::KeyPair { job: 1, .. })
        ));

        // Failed by a message during the job, by a delivered Failure1, and
        // by the deadline before the first authentication.
        let during_job = |s: &mut Session| {
            assert!(matches!(
                s.respond(1, 4096, "h", "s"),
                Ok(Answer::KeyPair { .. })
            ));
            let mut reply = ReplyHeader::new_zeroed();
            (reply.auth_type, reply.auth_id) = (auth_type::DHCHAP, auth_id::REPLY);
            assert!(s.accept(1, reply.as_bytes(), "h", "s", None).is_none());
        };
        let failure1_delivered = |s: &mut Session| {
            s.accept(1, &negotiate_msg(7)[..40], "h", "s", None);
            assert!(is_failure1(s.respond(1, 4096, "h", "s")));
        };
        let deadline = |s: &mut Session| {
            let ctx = admin_ctx();
            let Role::Admin(admin) = &ctx.role else {
                unreachable!("admin queue")
            };
            *admin.auth.borrow_mut() = Some(Box::new(std::mem::replace(s, ffdhe_session(t0))));
            assert_eq!(admin.auth_ended(t0 + Duration::from_secs(61)), Some(true));
            *s = *admin.auth.borrow_mut().take().unwrap();
        };
        /// A way to fail a session, by name.
        type Fail<'f> = (&'static str, &'f dyn Fn(&mut Session));
        let ways: [Fail<'_>; 3] = [
            ("message during a job", &during_job),
            ("Failure1 delivered", &failure1_delivered),
            ("deadline", &deadline),
        ];
        for (what, fail) in ways {
            let mut s = ffdhe_session(t0);
            s.accept(1, &negotiate_msg(7), "h", "s", None);
            fail(&mut s);
            assert!(s.failed, "{what}");
            let jobs = s.jobs;
            // A Negotiate does not bring the failed session back...
            assert!(
                s.accept(1, &negotiate_msg(8), "h", "s", None).is_none(),
                "{what}"
            );
            assert!(s.failed, "{what}");
            // ...so the next AUTH_RECEIVE answers its Failure1, no job.
            assert!(is_failure1(s.respond(1, 4096, "h", "s")), "{what}");
            assert!(is_failure1(s.respond(1, 4096, "h", "s")), "{what}: again");
            assert_eq!(s.jobs, jobs, "{what}: no job started");
        }

        // Whatever the step, a failed session's AUTH_RECEIVE starts no job.
        for step in [Step::Challenge, Step::Success1] {
            let mut s = ffdhe_session(t0);
            s.failed = true;
            s.step = step;
            assert!(is_failure1(s.respond(1, 4096, "h", "s")), "{step:?}");
            assert_eq!(s.jobs, 0, "{step:?}");
        }
    }

    #[test]
    fn stale_dh_result_is_dropped() {
        let ctx = admin_ctx();
        let Role::Admin(admin) = &ctx.role else {
            unreachable!("admin queue")
        };
        let t0 = Instant::now();
        let late = t0 + Duration::from_secs(61);
        let mut s = session(t0, Duration::from_secs(60));
        s.authenticated = true;
        s.step = Step::Reply;
        *admin.auth.borrow_mut() = Some(Box::new(s));
        let job = admin.auth.borrow_mut().as_mut().unwrap().start_job();
        assert_eq!(job, 1);
        assert!(admin.auth.borrow().as_ref().unwrap().owns_job(1));
        // The deadline rewinds the authenticated session to Negotiate.
        assert_eq!(admin.auth_ended(late), None);
        let auth = admin.auth.borrow();
        let s = auth.as_ref().unwrap();
        assert_eq!(s.step, Step::Negotiate);
        assert!(!s.owns_job(1));
        drop(auth);
        // Not yet authenticated: the deadline fails the session, which
        // owns no job either.
        let mut s = session(t0, Duration::from_secs(60));
        let job = s.start_job();
        *admin.auth.borrow_mut() = Some(Box::new(s));
        assert_eq!(admin.auth_ended(late), Some(true));
        assert!(!admin.auth.borrow().as_ref().unwrap().owns_job(job));
    }

    #[test]
    fn dh_group_ids_are_the_wire_constants() {
        for (group, id) in [
            (DhGroup::Null, auth::DHGROUP_NULL),
            (DhGroup::Ffdhe2048, auth::DHGROUP_FFDHE2048),
            (DhGroup::Ffdhe3072, auth::DHGROUP_FFDHE3072),
            (DhGroup::Ffdhe4096, auth::DHGROUP_FFDHE4096),
            (DhGroup::Ffdhe6144, auth::DHGROUP_FFDHE6144),
            (DhGroup::Ffdhe8192, auth::DHGROUP_FFDHE8192),
        ] {
            assert_eq!((group.id(), DhGroup::from_id(id)), (id, Some(group)));
        }
    }

    #[test]
    fn longest_messages_are_the_largest_hash_and_group() {
        let (hl, p_size) = (HashId::Sha512.digest_len(), DhGroup::Ffdhe8192.prime_len());
        assert_eq!(
            LONGEST_CHALLENGE,
            size_of::<ChallengeHeader>() + hl + p_size
        );
        assert_eq!(LONGEST_REPLY, size_of::<ReplyHeader>() + 2 * hl + p_size);
        assert_eq!((LONGEST_CHALLENGE, LONGEST_REPLY), (1104, 1168));
    }

    /// The controller key the bidirectional tests give the session.
    const CTRL_KEY: &str = "DHHC-1:01:S05+q3gyOxfn44Dz8WS6C6zjMqqlG49a6qHOB3tz8pA+IePm:";

    /// Negotiate `t_id`, the Challenge, and a Reply with a correct R1 and
    /// a host challenge (C2 all 0xC2, S2 9), as host "h" to subsystem "s",
    /// through a NULL-group session for `KEY` that holds [`CTRL_KEY`].
    fn session_after_host_challenge(t0: Instant, t_id: u16, authenticated: bool) -> Session {
        let mut host = HostAuth::new(KEY, HashId::Sha256).expect("test key");
        host.ctrl_key = Some(dhchap::Secret::parse(CTRL_KEY).expect("test ctrl key"));
        let mut s = Session::new(Arc::new(host), t0, Duration::from_secs(60));
        s.authenticated = authenticated;
        assert!(s.accept(1, &negotiate_msg(t_id), "h", "s", None).is_none());
        let Ok(Answer::Message(challenge)) = s.respond(1, 4096, "h", "s") else {
            panic!("a Challenge");
        };
        let (ch, c1) = ChallengeHeader::ref_from_prefix(&challenge).unwrap();
        let secret = dhchap::Secret::parse(KEY).unwrap();
        let transcript = Transcript {
            challenge: &c1[..32],
            seqnum: ch.seqnum.get(),
            t_id,
            sc_c: 0,
            hostnqn: "h",
            subsysnqn: "s",
        };
        let r1 = dhchap::host_response(
            HashId::Sha256,
            &dhchap::transform_key(&secret, "h"),
            &transcript,
        );
        let mut hdr = ReplyHeader::new_zeroed();
        (hdr.auth_type, hdr.auth_id) = (auth_type::DHCHAP, auth_id::REPLY);
        hdr.t_id.set(t_id);
        (hdr.hl, hdr.cvalid) = (32, 1);
        hdr.seqnum.set(9);
        let mut reply = hdr.as_bytes().to_vec();
        reply.extend_from_slice(&r1);
        reply.extend_from_slice(&[0xC2; 32]);
        assert!(s.accept(1, &reply, "h", "s", None).is_none());
        s
    }

    #[test]
    fn host_challenge_is_answered_and_waits_for_success2() {
        let t0 = Instant::now();
        // The first exchange, and a re-authentication.
        for authenticated in [false, true] {
            let mut s = session_after_host_challenge(t0, 7, authenticated);
            assert_eq!((s.step, s.success2_due), (Step::Success1, true));
            assert_eq!(
                s.authenticated, authenticated,
                "only Success2 authenticates; re-authentication stays open"
            );
            let debug = format!("{s:?}");
            assert!(
                !debug.contains("host_challenge") && !debug.contains("194"),
                "no Ca2: {debug}"
            );
            // Success1 carries R2 over Ca2 (C2 in the NULL group) and S2.
            let Ok(Answer::Message(success1)) = s.respond(1, 4096, "h", "s") else {
                panic!("a Success1");
            };
            let (hdr, r2) = Success1Header::ref_from_prefix(&success1).unwrap();
            let ctrl_key = dhchap::Secret::parse(CTRL_KEY).unwrap();
            let transcript = Transcript {
                challenge: &[0xC2; 32],
                seqnum: 9,
                t_id: 7,
                sc_c: 0,
                hostnqn: "h",
                subsysnqn: "s",
            };
            let want = dhchap::controller_response(
                HashId::Sha256,
                &dhchap::transform_key(&ctrl_key, "s"),
                &transcript,
            );
            assert_eq!((hdr.rvalid, &r2[..32]), (1, &want[..]));
            assert_eq!(s.step, Step::Success2);
            assert!(s.host_challenge.is_none(), "Ca2 dropped");
            assert_eq!(s.deadline, Some(t0 + Duration::from_secs(60)), "kept");
            // A Success2 in another transaction is refused...
            let mut success2 = auth::Success2::new_zeroed();
            (success2.auth_type, success2.auth_id) = (auth_type::DHCHAP, auth_id::SUCCESS2);
            success2.t_id.set(8);
            let mut refused = session_after_host_challenge(t0, 7, authenticated);
            assert!(refused.respond(1, 4096, "h", "s").is_ok());
            refused.accept(1, success2.as_bytes(), "h", "s", None);
            assert_eq!(
                (refused.step, refused.reason, refused.authenticated),
                (Step::Failure1, reason::INCORRECT_PAYLOAD, authenticated)
            );
            // ...and the right one ends the exchange.
            success2.t_id.set(7);
            assert!(s.accept(1, success2.as_bytes(), "h", "s", None).is_none());
            assert!(s.authenticated && !s.success2_due && !s.pending());
            assert_eq!((s.step, s.deadline), (Step::Success2, None));
        }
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

    /// A host Failure2 in transaction 7, reason FAILED.
    fn host_failure2() -> Failure {
        let mut failure2 = Failure::new_zeroed();
        (failure2.auth_type, failure2.auth_id) = (auth_type::COMMON, auth_id::FAILURE2);
        failure2.t_id.set(7);
        (failure2.rescode, failure2.rescode_exp) = (auth::RESCODE_FAILED, reason::FAILED);
        failure2
    }

    #[test]
    fn host_failure2_is_logged_with_its_reason() {
        let t0 = Instant::now();
        // After Success1 with R2: the host rejected the controller's
        // response, as when the two sides hold different controller keys.
        let mut s = session_after_host_challenge(t0, 7, false);
        assert!(matches!(
            s.respond(1, 4096, "h", "s"),
            Ok(Answer::Message(_))
        ));
        let log = logged(|| {
            assert!(
                s.accept(1, host_failure2().as_bytes(), "h", "s", None)
                    .is_none()
            )
        });
        assert!(
            log.contains("host rejected the controller's response"),
            "{log}"
        );
        assert!(log.contains("rescode_exp=1"), "{log}");
        assert!(
            !log.contains("out of turn") && !log.contains("DHHC"),
            "{log}"
        );
        // The session fails as for a message out of turn.
        assert!(s.failed && s.pending());
        assert_eq!(
            (s.step, s.reason),
            (Step::Failure2, reason::INCORRECT_MESSAGE)
        );

        // After the Challenge: the host gave up on the exchange.
        let mut s = session(t0, Duration::from_secs(60));
        assert!(s.accept(1, &negotiate_msg(7), "h", "s", None).is_none());
        assert!(matches!(
            s.respond(1, 4096, "h", "s"),
            Ok(Answer::Message(_))
        ));
        let log = logged(|| {
            assert!(
                s.accept(1, host_failure2().as_bytes(), "h", "s", None)
                    .is_none()
            )
        });
        assert!(log.contains("host rejected the exchange"), "{log}");
        assert!(
            log.contains("rescode_exp=1") && log.contains("step=Reply"),
            "{log}"
        );
        assert!(s.failed && s.step == Step::Failure2);
    }

    #[test]
    fn short_al_is_refused_before_any_dh_work() {
        // Review Focus 3: an AL that cannot hold the Challenge's DH value
        // is refused before the key pair's job, and the step stays.
        let mut s = ffdhe_session(Instant::now());
        assert!(s.accept(1, &negotiate_msg(7), "h", "s", None).is_none());
        let full = size_of::<ChallengeHeader>() + 32 + DhGroup::Ffdhe8192.prime_len();
        for al in [16 + 32, full - 1] {
            assert!(
                matches!(s.respond(1, al, "h", "s"), Err(status::INTERNAL)),
                "al {al}"
            );
            assert_eq!((s.jobs, s.step), (0, Step::Challenge), "al {al}");
        }
        // An AL that holds it starts the job.
        assert!(matches!(
            s.respond(1, full, "h", "s"),
            Ok(Answer::KeyPair { job: 1, .. })
        ));
    }

    /// An ffdhe2048 session for `KEY` waiting for the Reply in transaction
    /// 7, its key pair drawn.
    fn ffdhe2048_session_at_reply() -> Session {
        let mut host = HostAuth::new(KEY, HashId::Sha256).expect("test key");
        host.dhgroup = DhGroup::Ffdhe2048;
        let mut s = Session::new(Arc::new(host), Instant::now(), Duration::from_secs(60));
        assert!(s.accept(1, &negotiate_msg(7), "h", "s", None).is_none());
        let Ok(Answer::KeyPair { job, group }) = s.respond(1, 4096, "h", "s") else {
            panic!("a key pair job");
        };
        assert!(s.owns_job(job));
        assert!(
            s.finish_challenge(1, 4096, Ok(DhKeyPair::generate(group)))
                .is_ok()
        );
        assert_eq!(s.step, Step::Reply);
        s
    }

    #[test]
    fn bad_dh_value_is_refused_before_hl_and_any_dh_work() {
        // Check order: the host's DH value (DHGROUP_UNUSABLE) before `hl`
        // (FAILED), both before the shared secret's job.
        let p_size = DhGroup::Ffdhe2048.prime_len();
        for hl in [48u8, 32] {
            let mut s = ffdhe2048_session_at_reply();
            let jobs = s.jobs;
            let mut hdr = ReplyHeader::new_zeroed();
            (hdr.auth_type, hdr.auth_id) = (auth_type::DHCHAP, auth_id::REPLY);
            hdr.t_id.set(7);
            hdr.hl = hl;
            hdr.dhvlen.set(u16::try_from(p_size).unwrap());
            let mut reply = hdr.as_bytes().to_vec();
            // R1 and C2, then a DH value of 0, outside 1 < g^x < p - 1.
            reply.resize(reply.len() + 2 * usize::from(hl) + p_size, 0);
            assert!(
                s.accept(1, &reply, "h", "s", None).is_none(),
                "hl {hl}: no job"
            );
            assert_eq!(
                (s.step, s.reason, s.jobs),
                (Step::Failure1, reason::DHGROUP_UNUSABLE, jobs),
                "hl {hl}"
            );
        }
    }

    /// The offload's answer when a job could not run.
    fn pool_gone<T>() -> JobResult<T> {
        Err(io::Error::other("offload pool is gone"))
    }

    #[test]
    fn job_that_could_not_run_is_internal_at_the_challenge_and_the_reply() {
        // AUTH_RECEIVE: INTERNAL, back at the Challenge, nothing failed.
        let mut s = ffdhe_session(Instant::now());
        assert!(s.accept(1, &negotiate_msg(7), "h", "s", None).is_none());
        let Ok(Answer::KeyPair { job, .. }) = s.respond(1, 4096, "h", "s") else {
            panic!("a key pair job");
        };
        assert!(s.owns_job(job));
        assert!(matches!(
            s.finish_challenge(1, 4096, pool_gone()),
            Err(status::INTERNAL)
        ));
        assert_eq!(s.step, Step::Challenge);
        assert!(!s.failed);
        // Reply: INTERNAL for the AUTH_SEND, which the host retries, not a
        // Failure1 it would take as a rejected key. The key pair went
        // with the job, so the session cannot go on.
        let mut s = ffdhe2048_session_at_reply();
        s.start_job();
        let reply = Reply {
            response: &[0; 32],
            dh_value: &[],
            c2: &[0; 32],
            cvalid: false,
            host_challenge: None,
        };
        assert_eq!(
            s.finish_reply(1, pool_gone(), &reply, "h", "s"),
            Err(status::INTERNAL)
        );
        assert_eq!(s.step, Step::Failure1);
    }

    // ---- secure channel concatenation --------------------------------

    /// A Negotiate with `sc_c` that offers every hash and the five FFDHE
    /// groups, as the Linux host's with `--concat`.
    fn concat_negotiate(t_id: u16, sc_c: u8) -> Vec<u8> {
        let mut neg = Negotiate::new_zeroed();
        neg.auth_type = auth_type::COMMON;
        neg.auth_id = auth_id::NEGOTIATE;
        neg.t_id.set(t_id);
        neg.sc_c = sc_c;
        neg.napd = 1;
        neg.desc.authid = auth::AUTHID_DHCHAP;
        (neg.desc.halen, neg.desc.dhlen) = (3, 5);
        neg.desc.idlist[..3].copy_from_slice(&[1, 2, 3]);
        neg.desc.idlist[auth::MAX_IDS..auth::MAX_IDS + 5].copy_from_slice(&[1, 2, 3, 4, 5]);
        neg.as_bytes().to_vec()
    }

    /// The host's settings for `KEY` with `hash` in ffdhe2048, and a
    /// controller key when `bidirectional`.
    fn concat_host(hash: HashId, bidirectional: bool) -> Arc<HostAuth> {
        let mut host = HostAuth::new(KEY, hash).expect("test key");
        host.dhgroup = DhGroup::Ffdhe2048;
        if bidirectional {
            host.ctrl_key = Some(dhchap::Secret::parse(CTRL_KEY).expect("test ctrl key"));
        }
        Arc::new(host)
    }

    /// A session on a plaintext queue, or on a TLS queue.
    fn concat_session(host: Arc<HostAuth>, tls: bool) -> Session {
        if tls {
            Session::on_tls(host)
        } else {
            Session::new(host, Instant::now(), Duration::from_secs(60))
        }
    }

    /// The shared secret the tests stand in for the DH job's.
    const SHARED: [u8; 256] = [0x5A; 256];
    const C2: [u8; 64] = [0xC2; 64];

    /// Runs transaction 7 of `s` with `sc_c` through the Reply, as a host
    /// that sends `cvalid` and S2 = `s2`. The PSK the host derives.
    fn concat_through_reply(s: &mut Session, sc_c: u8, cvalid: bool, s2: u32) -> Option<ConcatPsk> {
        assert!(
            s.accept(1, &concat_negotiate(7, sc_c), "h", "s", None)
                .is_none()
        );
        assert_eq!(s.step, Step::Challenge, "reason {}", s.reason);
        let Ok(Answer::KeyPair { job, group }) = s.respond(1, 4096, "h", "s") else {
            panic!("a key pair job");
        };
        assert!(s.owns_job(job));
        let challenge = s
            .finish_challenge(1, 4096, Ok(DhKeyPair::generate(group)))
            .expect("a Challenge");
        let hash = s.hash;
        let hl = hash.digest_len();
        let (ch, c1) = ChallengeHeader::ref_from_prefix(&challenge).unwrap();
        let c1 = &c1[..hl];
        let ks = dhchap::session_key(hash, &SHARED);
        let ca1 = dhchap::augmented_challenge(hash, &ks, c1);
        let transcript = Transcript {
            challenge: &ca1,
            seqnum: ch.seqnum.get(),
            t_id: 7,
            sc_c,
            hostnqn: "h",
            subsysnqn: "s",
        };
        let secret = dhchap::Secret::parse(KEY).unwrap();
        let r1 = dhchap::host_response(hash, &dhchap::transform_key(&secret, "h"), &transcript);
        let host_pair = DhKeyPair::generate(group).expect("a key pair");
        let mut hdr = ReplyHeader::new_zeroed();
        (hdr.auth_type, hdr.auth_id) = (auth_type::DHCHAP, auth_id::REPLY);
        hdr.t_id.set(7);
        (hdr.hl, hdr.cvalid) = (u8::try_from(hl).unwrap(), u8::from(cvalid));
        hdr.dhvlen
            .set(u16::try_from(host_pair.public_value().len()).unwrap());
        hdr.seqnum.set(s2);
        let mut msg = hdr.as_bytes().to_vec();
        msg.extend_from_slice(&r1);
        msg.extend_from_slice(&C2[..hl]);
        msg.extend_from_slice(host_pair.public_value());
        let SecretJob { job, reply, .. } = s
            .accept(1, &msg, "h", "s", None)
            .expect("a shared secret job");
        assert!(s.owns_job(job));
        let shared = Ok(Ok(Zeroizing::new(SHARED.to_vec())));
        assert_eq!(s.finish_reply(1, shared, &reply, "h", "s"), Ok(()));
        dhchap::concat_psk(hash, &ks, c1, &C2[..hl], "h", "s")
    }

    /// Whether the Negotiate with `sc_c` is refused with CONCAT_MISMATCH.
    fn mismatch(s: &mut Session, sc_c: u8) -> bool {
        assert!(
            s.accept(1, &concat_negotiate(7, sc_c), "h", "s", None)
                .is_none()
        );
        (s.step, s.reason) == (Step::Failure1, reason::CONCAT_MISMATCH)
    }

    #[cfg(feature = "tls")]
    #[test]
    fn concat_sc_c_must_fit_the_queue() {
        let host = concat_host(HashId::Sha256, false);
        // (SC_C, refused in plaintext, refused over TLS)
        for (sc_c, plain, tls) in [
            (1, true, true),
            (sc_c::NEWTLSPSK, false, true),
            (sc_c::REPLACETLSPSK, true, false),
            (4, true, true),
            (0xFF, true, true),
        ] {
            let mut s = concat_session(Arc::clone(&host), false);
            assert_eq!(mismatch(&mut s, sc_c), plain, "SC_C {sc_c} in plaintext");
            let mut s = concat_session(Arc::clone(&host), true);
            assert_eq!(mismatch(&mut s, sc_c), tls, "SC_C {sc_c} over TLS");
            assert!(!s.pending(), "the PSK authenticated the host");
        }
        // Without concatenation the queue does not matter.
        for tls in [false, true] {
            let mut s = concat_session(Arc::clone(&host), tls);
            assert!(!mismatch(&mut s, sc_c::NOSC));
            assert_eq!(s.step, Step::Challenge);
        }
    }

    /// A build without TLS generates no TLS PSK, as nvmet without
    /// `CONFIG_NVME_TARGET_TCP_TLS`.
    #[cfg(not(feature = "tls"))]
    #[test]
    fn concat_is_a_mismatch_in_a_build_without_tls() {
        let host = concat_host(HashId::Sha256, false);
        for sc_c in [1, sc_c::NEWTLSPSK, sc_c::REPLACETLSPSK, 4] {
            for tls in [false, true] {
                let mut s = concat_session(Arc::clone(&host), tls);
                assert!(mismatch(&mut s, sc_c), "SC_C {sc_c}");
            }
        }
        let mut s = concat_session(host, false);
        assert!(!mismatch(&mut s, sc_c::NOSC));
    }

    #[cfg(feature = "tls")]
    #[test]
    fn concat_psk_is_handed_out_once_the_host_is_authenticated() {
        // The Linux host: S2 = 0, so the Reply authenticates it.
        for (hash, tls, kind) in [
            (HashId::Sha256, false, sc_c::NEWTLSPSK),
            (HashId::Sha384, false, sc_c::NEWTLSPSK),
            (HashId::Sha256, true, sc_c::REPLACETLSPSK),
        ] {
            let mut s = concat_session(concat_host(hash, false), tls);
            let want = concat_through_reply(&mut s, kind, true, 0).expect("a PSK");
            assert!(s.authenticated);
            let debug = format!("{s:?}");
            let got = s.take_psk().expect("a PSK at the Reply");
            assert_eq!((&got.identity, &got.key), (&want.identity, &want.key));
            assert_eq!(got.key.len(), hash.digest_len());
            assert!(s.take_psk().is_none(), "handed out once");
            // Neither Debug shows key bytes: the session does not list
            // the field, and the PSK prints its identity only.
            let key = format!("{:?}", &got.key[..]);
            assert!(!debug.contains(&key[1..12]), "{debug}");
            assert!(!debug.contains("generated"), "{debug}");
            assert_eq!(
                format!("{got:?}"),
                format!("ConcatPsk {{ identity: {:?}, .. }}", got.identity)
            );
            // Success1 carries no R2, and nothing is left afterwards.
            let Ok(Answer::Message(success1)) = s.respond(1, 4096, "h", "s") else {
                panic!("a Success1");
            };
            let (hdr, _) = Success1Header::ref_from_prefix(&success1).unwrap();
            assert_eq!((hdr.auth_id, hdr.rvalid), (auth_id::SUCCESS1, 0));
            assert!(s.take_psk().is_none() && s.generated.is_none());
        }
    }

    #[cfg(feature = "tls")]
    #[test]
    fn concat_psk_waits_for_success2_when_the_host_challenges() {
        let host = concat_host(HashId::Sha256, true);
        let mut success2 = auth::Success2::new_zeroed();
        (success2.auth_type, success2.auth_id) = (auth_type::DHCHAP, auth_id::SUCCESS2);
        success2.t_id.set(7);

        let mut s = concat_session(Arc::clone(&host), false);
        let want = concat_through_reply(&mut s, sc_c::NEWTLSPSK, true, 9).expect("a PSK");
        assert!(s.success2_due && !s.authenticated);
        assert!(s.take_psk().is_none(), "not before Success2");
        assert!(s.respond(1, 4096, "h", "s").is_ok(), "Success1");
        assert!(s.take_psk().is_none(), "not before Success2");
        assert!(s.accept(1, success2.as_bytes(), "h", "s", None).is_none());
        assert!(s.authenticated);
        assert_eq!(s.take_psk().expect("a PSK").key, want.key);

        // A host that rejects R2 instead gets no PSK stored.
        let mut s = concat_session(Arc::clone(&host), false);
        concat_through_reply(&mut s, sc_c::NEWTLSPSK, true, 9);
        assert!(s.respond(1, 4096, "h", "s").is_ok(), "Success1");
        s.accept(1, host_failure2().as_bytes(), "h", "s", None);
        assert!(s.take_psk().is_none() && s.generated.is_none());

        // Nor does one whose next Negotiate restarts the exchange.
        let mut s = concat_session(host, false);
        concat_through_reply(&mut s, sc_c::NEWTLSPSK, true, 9);
        assert!(s.respond(1, 4096, "h", "s").is_ok(), "Success1");
        assert!(s.accept(1, &negotiate_msg(8), "h", "s", None).is_none());
        assert!(s.take_psk().is_none() && s.generated.is_none());
    }

    #[cfg(feature = "tls")]
    #[test]
    fn concat_reply_without_c2_fails_and_generates_nothing() {
        let mut s = concat_session(concat_host(HashId::Sha256, false), false);
        concat_through_reply(&mut s, sc_c::NEWTLSPSK, false, 0);
        assert_eq!((s.step, s.reason), (Step::Failure1, reason::FAILED));
        assert!(!s.authenticated);
        assert!(s.take_psk().is_none() && s.generated.is_none());
    }

    /// SHA-512 has no PSK digest: the exchange succeeds, as against
    /// nvmet, and no PSK is generated.
    #[cfg(feature = "tls")]
    #[test]
    fn concat_with_sha512_authenticates_and_generates_no_psk() {
        let mut s = concat_session(concat_host(HashId::Sha512, false), false);
        let want = concat_through_reply(&mut s, sc_c::NEWTLSPSK, true, 0);
        assert!(want.is_none());
        assert_eq!(s.step, Step::Success1);
        assert!(s.authenticated && s.take_psk().is_none());
    }

    /// `cvalid` is read one way, as nvmet reads it: any non-zero value
    /// says that the Reply carries C2.
    #[test]
    fn any_non_zero_cvalid_carries_c2() {
        let mut s = session(Instant::now(), Duration::from_secs(60));
        assert!(s.accept(1, &negotiate_msg(7), "h", "s", None).is_none());
        assert!(s.respond(1, 4096, "h", "s").is_ok(), "a Challenge");
        for (cvalid, s2, challenges) in [(0, 9, false), (1, 9, true), (2, 9, true), (2, 0, false)] {
            let mut hdr = ReplyHeader::new_zeroed();
            (hdr.auth_type, hdr.auth_id) = (auth_type::DHCHAP, auth_id::REPLY);
            (hdr.hl, hdr.cvalid) = (32, cvalid);
            hdr.seqnum.set(s2);
            let mut msg = hdr.as_bytes().to_vec();
            msg.resize(msg.len() + 64, 0);
            let reply = s.check_reply(&msg).expect("a well-formed Reply");
            assert_eq!(reply.cvalid, cvalid != 0, "cvalid {cvalid}");
            assert_eq!(
                reply.host_challenge.is_some(),
                challenges,
                "cvalid {cvalid}, S2 {s2}"
            );
        }
    }

    /// An exchange without concatenation derives nothing.
    #[test]
    fn no_psk_without_concat() {
        let mut s = concat_session(concat_host(HashId::Sha256, false), false);
        concat_through_reply(&mut s, sc_c::NOSC, true, 0);
        assert!(s.authenticated && s.take_psk().is_none());
    }
}
