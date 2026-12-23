//! The TLS 1.3 PSK handshake, through s2n-tls.
//!
//! The `s2n_connection` is owned through `s2n-tls-sys`: the safe crate
//! gives no access to the connection in a vendored build, so it can
//! neither be handed the socket's fd nor make the kTLS calls (spike
//! record 3.2). The safe crate is used for one thing, initializing the
//! library.
//!
//! What must stay true here, each from the spike record:
//!
//! - No certificate is ever loaded into the config. With no PSK chosen
//!   s2n goes on as a certificate handshake, which fails only because
//!   there is none (3.1).
//! - s2n does the socket I/O itself, on the fd: kTLS is refused for a
//!   connection with I/O callbacks (3.2).
//! - Blinding is self-service: by default s2n sleeps 10 to 30 s inside
//!   `s2n_negotiate()` after a failed handshake, on the control
//!   thread (3.7).
//! - `s2n_shutdown()` is never called, so no alert is ever sent: the
//!   host sees nvmet's result only when a failed handshake is closed
//!   at once and without one (4.4).

use std::ffi::{CStr, c_char, c_int, c_void};
use std::io;
use std::marker::PhantomData;
use std::os::fd::AsRawFd;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::ptr::NonNull;
use std::sync::Arc;

use s2n_tls_sys as sys;
use tokio::io::Interest;
use tokio::net::TcpStream;

use super::psk::{Psk, PskStore};
use crate::concat::GeneratedPsks;
use crate::tls_psk::{self, PskHash, PskIdentity};

/// TLS 1.3 only, with TLS_AES_128_GCM_SHA256 and
/// TLS_AES_256_GCM_SHA384 only. It has no ChaCha20 suite, which is what
/// makes a SHA-384 PSK pick AES-256-GCM, and its groups match the key
/// shares the Linux host's tlshd sends (spike record 3.6).
const POLICY: &CStr = c"ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09";

/// Identities of one ClientHello that are looked up. The Linux host
/// offers one.
const OFFERED_MAX: usize = 4;

/// The calling thread's last s2n error, as `NAME (source location)`.
/// Both are static strings of the library: no connection data.
fn last_error() -> String {
    fn text(s: *const c_char) -> String {
        if s.is_null() {
            return "?".into();
        }
        // SAFETY: s2n's error-string getters return NUL-terminated
        // static strings.
        unsafe { CStr::from_ptr(s) }.to_string_lossy().into_owned()
    }
    // SAFETY: s2n_errno_location returns the calling thread's error
    // slot, valid for the thread's life; the getters take any code.
    unsafe {
        let code = *sys::s2n_errno_location();
        format!(
            "{} ({})",
            text(sys::s2n_strerror_name(code)),
            text(sys::s2n_strerror_debug(code, c"EN".as_ptr())),
        )
    }
}

/// Turn an s2n return code into a result that names the failed call.
fn check(what: &str, rc: c_int) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::other(format!("{what}: s2n {}", last_error())))
    } else {
        Ok(())
    }
}

/// The server configuration every connection of an acceptor shares.
pub(super) struct Config(NonNull<sys::s2n_config>);

// SAFETY: an `s2n_config` is not tied to a thread, and after `new` it
// is only read: connections refer to it, nothing changes it.
unsafe impl Send for Config {}
// SAFETY: as above; s2n allows one config under connections on many
// threads.
unsafe impl Sync for Config {}

impl Config {
    /// TLS 1.3 server, PSK only, no session tickets, kTLS allowed.
    pub(super) fn new() -> io::Result<Self> {
        // s2n_init(), once per process.
        s2n_tls::init::init();
        // `_minimal` loads no trust store. No certificate is loaded
        // either, here or anywhere.
        // SAFETY: a plain constructor; the result is checked.
        let raw = NonNull::new(unsafe { sys::s2n_config_new_minimal() })
            .ok_or_else(|| io::Error::other(format!("s2n config: {}", last_error())))?;
        let config = Config(raw);
        let raw = raw.as_ptr();
        // SAFETY: `raw` is the live config just made; the policy name
        // is NUL-terminated; the callback is a plain function that
        // needs no context.
        unsafe {
            check(
                "security policy",
                sys::s2n_config_set_cipher_preferences(raw, POLICY.as_ptr()),
            )?;
            check(
                "PSK mode",
                sys::s2n_config_set_psk_mode(raw, sys::s2n_psk_mode::EXTERNAL),
            )?;
            check(
                "PSK selection callback",
                sys::s2n_config_set_psk_selection_callback(
                    raw,
                    Some(select_psk),
                    std::ptr::null_mut(),
                ),
            )?;
            check(
                "session tickets off",
                sys::s2n_config_set_session_tickets_onoff(raw, 0),
            )?;
            // "Unsafe" is s2n's name for the rekey limit: the kernel
            // cannot follow a KeyUpdate, which ends the connection
            // here as it does in nvmet.
            check(
                "kTLS for TLS 1.3",
                sys::s2n_config_ktls_enable_unsafe_tls13(raw),
            )?;
        }
        Ok(config)
    }
}

impl Drop for Config {
    fn drop(&mut self) {
        // SAFETY: the pointer came from s2n_config_new_minimal and is
        // freed once; every connection borrows the config, so none is
        // left.
        unsafe { sys::s2n_config_free(self.0.as_ptr()) };
    }
}

/// Where the PSK of an offered identity is looked up.
pub(super) struct Psks {
    /// The retained PSKs (`R` identities): the keyring.
    pub(super) store: Arc<dyn PskStore>,
    /// The generated PSKs (`G` identities) of the port.
    pub(super) generated: Arc<GeneratedPsks>,
}

impl Psks {
    /// The PSK of `identity`, which parsed as `parsed`. A generated
    /// identity is never looked up in the store: a key that something
    /// else put into the keyring under one (the host's kernel does, on
    /// a machine that is host and target) is not this target's.
    fn lookup(&self, parsed: &PskIdentity<'_>, identity: &str) -> io::Result<Option<Psk>> {
        if parsed.generated {
            let key = self.generated.lookup(identity, std::time::Instant::now());
            return Ok(key.map(Psk::from));
        }
        self.store.lookup(identity)
    }
}

/// What the PSK selection callback works with, and what it found.
struct Selection {
    psks: Psks,
    /// Why the offered identity got no PSK, for the error text.
    refused: Option<String>,
}

/// An `s2n_offered_psk`, freed on drop.
struct Offered(NonNull<sys::s2n_offered_psk>);

impl Offered {
    fn new() -> Option<Self> {
        // SAFETY: a plain constructor; null is no object.
        NonNull::new(unsafe { sys::s2n_offered_psk_new() }).map(Offered)
    }
}

impl Drop for Offered {
    fn drop(&mut self) {
        let mut raw = self.0.as_ptr();
        // SAFETY: `raw` is not null and came from s2n_offered_psk_new
        // ([`Offered::new`]); it is freed once, through a pointer to
        // it as the function wants.
        unsafe { sys::s2n_offered_psk_free(&raw mut raw) };
    }
}

/// An `s2n_psk`, freed on drop (s2n wipes the secret).
struct ExternalPsk(NonNull<sys::s2n_psk>);

impl ExternalPsk {
    fn new() -> Option<Self> {
        // SAFETY: a plain constructor; null is no object.
        NonNull::new(unsafe { sys::s2n_external_psk_new() }).map(ExternalPsk)
    }
}

impl Drop for ExternalPsk {
    fn drop(&mut self) {
        let mut raw = self.0.as_ptr();
        // SAFETY: `raw` is not null and came from s2n_external_psk_new
        // ([`ExternalPsk::new`]); it is freed once, through a pointer
        // to it as the function wants.
        unsafe { sys::s2n_psk_free(&raw mut raw) };
    }
}

/// Append `psk` to the connection as the external PSK of `identity`.
///
/// # Safety
/// `conn` must be a live `s2n_connection`.
unsafe fn append_psk(
    conn: *mut sys::s2n_connection,
    identity: &[u8],
    hash: PskHash,
    psk: &Psk,
) -> io::Result<()> {
    let hmac = match hash {
        PskHash::Sha256 => sys::s2n_psk_hmac::SHA256,
        PskHash::Sha384 => sys::s2n_psk_hmac::SHA384,
    };
    let too_long = |_| io::Error::other("too long for a TLS PSK");
    let identity_len = u16::try_from(identity.len()).map_err(too_long)?;
    let secret = psk.expose();
    let secret_len = u16::try_from(secret.len()).map_err(too_long)?;
    let external =
        ExternalPsk::new().ok_or_else(|| io::Error::other(format!("s2n PSK: {}", last_error())))?;
    // SAFETY: `external.0` is the live PSK just made and `conn` is
    // live (the caller's contract); the slices are valid for the
    // lengths passed; s2n copies what it is given, the connection
    // getting a copy of its own of the PSK.
    unsafe {
        check(
            "PSK identity",
            sys::s2n_psk_set_identity(external.0.as_ptr(), identity.as_ptr(), identity_len),
        )?;
        check(
            "PSK secret",
            sys::s2n_psk_set_secret(external.0.as_ptr(), secret.as_ptr(), secret_len),
        )?;
        check("PSK hash", sys::s2n_psk_set_hmac(external.0.as_ptr(), hmac))?;
        check(
            "append PSK",
            sys::s2n_connection_append_psk(conn, external.0.as_ptr()),
        )
    }
}

/// The body of [`select_psk`]: true when a PSK was chosen.
///
/// # Safety
/// As [`select_psk`].
unsafe fn choose_offered(
    conn: *mut sys::s2n_connection,
    list: *mut sys::s2n_offered_psk_list,
) -> bool {
    // SAFETY: `conn` is s2n's live connection; its context is null or
    // the `Selection` that `Connection::new` set, which outlives the
    // connection and which nothing else touches during
    // `s2n_negotiate()`, the only caller of this callback.
    let Some(selection) = (unsafe {
        sys::s2n_connection_get_ctx(conn)
            .cast::<Selection>()
            .as_mut()
    }) else {
        return false;
    };
    let Some(offered) = Offered::new() else {
        return false;
    };
    for _ in 0..OFFERED_MAX {
        // SAFETY: `list` is s2n's live list of this ClientHello and
        // `offered.0` a live offered PSK; on success s2n points the
        // identity at `len` bytes of the ClientHello, which stay valid
        // for this call.
        let identity = unsafe {
            if !sys::s2n_offered_psk_list_has_next(list)
                || sys::s2n_offered_psk_list_next(list, offered.0.as_ptr()) != 0
            {
                break;
            }
            let (mut bytes, mut len) = (std::ptr::null_mut::<u8>(), 0u16);
            if sys::s2n_offered_psk_get_identity(offered.0.as_ptr(), &raw mut bytes, &raw mut len)
                != 0
                || bytes.is_null()
            {
                break;
            }
            std::slice::from_raw_parts(bytes, usize::from(len))
        };
        // After a HelloRetryRequest s2n calls back for the second
        // ClientHello with the PSK of the first still appended, and
        // appending it again fails. So choosing comes first, and the
        // store only when the PSK is not there yet.
        // SAFETY: `list` and `offered.0` are live, as above.
        if unsafe { sys::s2n_offered_psk_list_choose_psk(list, offered.0.as_ptr()) } == 0 {
            selection.refused = None;
            return true;
        }
        let parsed = match PskIdentity::parse(identity) {
            Ok(parsed) => parsed,
            Err(e) => {
                selection.refused =
                    Some(format!("PSK identity '{}': {e}", tls_psk::logged(identity)));
                continue;
            }
        };
        // Parsed, so printable ASCII, and bounded; what goes into an
        // error text is cut all the same.
        let text = String::from_utf8_lossy(identity);
        let shown = tls_psk::logged(identity);
        let psk = match selection.psks.lookup(&parsed, &text) {
            Ok(Some(psk)) => psk,
            Ok(None) => {
                selection.refused = Some(format!("no PSK for identity '{shown}'"));
                continue;
            }
            Err(e) => {
                selection.refused = Some(format!("PSK lookup for identity '{shown}': {e}"));
                continue;
            }
        };
        // SAFETY: `conn`, `list` and `offered.0` are live, as above.
        let chosen = unsafe {
            append_psk(conn, identity, parsed.hash, &psk).and_then(|()| {
                check(
                    "choose PSK",
                    sys::s2n_offered_psk_list_choose_psk(list, offered.0.as_ptr()),
                )
            })
        };
        match chosen {
            Ok(()) => {
                selection.refused = None;
                return true;
            }
            Err(e) => selection.refused = Some(format!("PSK of identity '{shown}': {e}")),
        }
    }
    false
}

/// s2n's PSK selection callback: choose the PSK of the first offered
/// identity that the store has. A failure leaves no PSK chosen, and
/// the handshake then fails for want of a certificate.
///
/// # Safety
/// Called by s2n with its live connection and the offered-PSK list of
/// the ClientHello being processed.
unsafe extern "C" fn select_psk(
    conn: *mut sys::s2n_connection,
    _context: *mut c_void,
    list: *mut sys::s2n_offered_psk_list,
) -> c_int {
    // A panic (a store's, say) must not unwind into C.
    // SAFETY: the caller's contract is `choose_offered`'s.
    match catch_unwind(AssertUnwindSafe(|| unsafe { choose_offered(conn, list) })) {
        Ok(true) => 0,
        Ok(false) | Err(_) => -1,
    }
}

/// What one `s2n_negotiate()` call came to.
enum Step {
    Done,
    /// The socket would block in this direction.
    Blocked(Interest),
    Failed(String),
}

/// One server-side `s2n_connection` on an accepted socket. It borrows
/// the socket's fd: drop it before the socket.
pub(super) struct Connection<'a> {
    raw: NonNull<sys::s2n_connection>,
    /// Owned; raw because s2n holds the same pointer as the
    /// connection's context.
    selection: NonNull<Selection>,
    _borrows: PhantomData<(&'a Config, &'a TcpStream)>,
}

impl Drop for Connection<'_> {
    fn drop(&mut self) {
        // SAFETY: the connection came from s2n_connection_new and is
        // freed once; freeing sends nothing and leaves the fd open.
        // The selection came from Box::into_raw, and s2n, the other
        // holder of that pointer, is gone by then.
        unsafe {
            sys::s2n_connection_free(self.raw.as_ptr());
            drop(Box::from_raw(self.selection.as_ptr()));
        }
    }
}

impl<'a> Connection<'a> {
    /// A server connection that reads and writes `stream`'s fd itself
    /// and takes its PSK from `psks`.
    pub(super) fn new(config: &'a Config, psks: Psks, stream: &'a TcpStream) -> io::Result<Self> {
        // SAFETY: a plain constructor; the result is checked.
        let raw = NonNull::new(unsafe { sys::s2n_connection_new(sys::s2n_mode::SERVER) })
            .ok_or_else(|| io::Error::other(format!("s2n connection: {}", last_error())))?;
        let selection = NonNull::from(Box::leak(Box::new(Selection {
            psks,
            refused: None,
        })));
        // From here on `conn` frees both on every path.
        let conn = Connection {
            raw,
            selection,
            _borrows: PhantomData,
        };
        let raw = raw.as_ptr();
        // SAFETY: `raw` is the live connection just made; the config
        // and the fd outlive it (the borrows `'a`); the context
        // outlives it too (freed after it, in drop).
        unsafe {
            check(
                "config",
                sys::s2n_connection_set_config(raw, config.0.as_ptr()),
            )?;
            check(
                "blinding",
                sys::s2n_connection_set_blinding(raw, sys::s2n_blinding::SELF_SERVICE_BLINDING),
            )?;
            check("fd", sys::s2n_connection_set_fd(raw, stream.as_raw_fd()))?;
            check(
                "context",
                sys::s2n_connection_set_ctx(raw, selection.as_ptr().cast()),
            )?;
        }
        Ok(conn)
    }

    /// One `s2n_negotiate()` call.
    fn step(&mut self) -> Step {
        let mut blocked = sys::s2n_blocked_status::NOT_BLOCKED;
        // SAFETY: the connection is live; the error code is read on
        // the thread that made the failing call, right after it.
        unsafe {
            if sys::s2n_negotiate(self.raw.as_ptr(), &raw mut blocked) >= 0 {
                return Step::Done;
            }
            let code = *sys::s2n_errno_location();
            if sys::s2n_error_get_type(code) == sys::s2n_error_type::BLOCKED as c_int {
                return Step::Blocked(if blocked == sys::s2n_blocked_status::BLOCKED_ON_WRITE {
                    Interest::WRITABLE
                } else {
                    Interest::READABLE
                });
            }
        }
        // SAFETY: the selection is live and s2n is not running.
        let refused = unsafe { self.selection.as_mut() }.refused.take();
        Step::Failed(match refused {
            Some(why) => format!("{why} (s2n {})", last_error()),
            None => format!("s2n {}", last_error()),
        })
    }

    /// Run the handshake to its end. s2n does the I/O on the
    /// non-blocking socket itself, so each call is made inside
    /// `try_io()`, which clears Tokio's readiness when s2n reports
    /// that the socket would block in the direction waited for.
    /// There is no timeout here: the caller bounds the wait.
    pub(super) async fn negotiate(&mut self, stream: &TcpStream) -> io::Result<()> {
        let mut interest = Interest::READABLE;
        loop {
            stream.ready(interest).await?;
            let mut next = interest;
            let step = stream.try_io(interest, || match self.step() {
                Step::Done => Ok(Ok(())),
                Step::Failed(why) => Ok(Err(why)),
                Step::Blocked(direction) if direction == interest => {
                    Err(io::ErrorKind::WouldBlock.into())
                }
                // Blocked the other way: nothing to clear, wait there.
                Step::Blocked(direction) => {
                    next = direction;
                    Err(io::ErrorKind::Interrupted.into())
                }
            });
            interest = next;
            match step {
                Ok(Ok(())) => return Ok(()),
                Ok(Err(why)) => {
                    return Err(io::Error::new(
                        io::ErrorKind::PermissionDenied,
                        format!("TLS handshake failed: {why}"),
                    ));
                }
                Err(e)
                    if matches!(
                        e.kind(),
                        io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                    ) => {}
                Err(e) => return Err(e),
            }
        }
    }

    /// The PSK identity the finished handshake used.
    pub(super) fn identity(&self) -> io::Result<Vec<u8>> {
        let raw = self.raw.as_ptr();
        let mut len = 0u16;
        // SAFETY: the connection is live; the buffer is as long as the
        // length passed with it.
        unsafe {
            check(
                "negotiated PSK identity",
                sys::s2n_connection_get_negotiated_psk_identity_length(raw, &raw mut len),
            )?;
            let mut identity = vec![0u8; usize::from(len)];
            check(
                "negotiated PSK identity",
                sys::s2n_connection_get_negotiated_psk_identity(raw, identity.as_mut_ptr(), len),
            )?;
            Ok(identity)
        }
    }

    /// The negotiated cipher suite, for the log.
    pub(super) fn cipher(&self) -> String {
        // SAFETY: the connection is live; the getter returns null or a
        // NUL-terminated static string.
        let name = unsafe { sys::s2n_connection_get_cipher(self.raw.as_ptr()) };
        if name.is_null() {
            return "?".into();
        }
        // SAFETY: not null, so a NUL-terminated static string.
        unsafe { CStr::from_ptr(name) }
            .to_string_lossy()
            .into_owned()
    }

    /// Hand the record layer of the finished handshake to the kernel,
    /// for both directions, and free the connection. After this the fd
    /// is an ordinary socket to its user: plain reads and writes carry
    /// the application data.
    ///
    /// s2n has buffered nothing of the host's first record (it reads
    /// one record at a time), so there is no drain step; if it had,
    /// these calls would refuse (spike record 3.2).
    pub(super) fn into_ktls(self) -> io::Result<()> {
        let raw = self.raw.as_ptr();
        // SAFETY: the connection is live, its handshake is complete
        // and its handshake state not freed.
        unsafe {
            check("kTLS for send", sys::s2n_connection_ktls_enable_send(raw))?;
            check(
                "kTLS for receive",
                sys::s2n_connection_ktls_enable_recv(raw),
            )
        }
    }
}
