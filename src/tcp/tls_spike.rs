//! TLS spike (issue #5, ticket issue #17): a TLS 1.3 PSK handshake with the
//! Linux host's `tlshd` through s2n-tls, on the accept path, before the ICReq.
//! Throwaway code: options are hard-coded or come from environment variables.
//!
//! - `IOTGT_TLS_SPIKE=pskcb|chello|append|safe` turns the port TLS-only and
//!   picks how the PSK is selected by the identity the host offers:
//!   - `pskcb`: s2n's PSK selection callback, which looks the offered
//!     identity up in the keyring, appends that PSK and chooses it;
//!   - `chello`: s2n's client-hello callback, which reads the
//!     `pre_shared_key` extension and appends the one matching PSK;
//!   - `append`: every `psk` key of the keyring is appended before the
//!     handshake, and s2n's default selection picks the match;
//!   - `safe`: as `chello`, but through the safe `s2n-tls` crate only. That
//!     crate gives no access to the connection pointer in a vendored build
//!     (`unstable_as_ptr()` is `#[cfg(s2n_tls_external_build)]`), so s2n
//!     cannot be given the fd (IO callbacks instead) and the kTLS calls of
//!     issue #18 cannot be made on such a connection.
//!
//!   The first three run on `s2n-tls-sys` alone ([`RawConn`]).
//! - `IOTGT_TLS_SPIKE_POLICY=<s2n security policy>` overrides [`POLICY`].
//! - Issue #19, plaintext detection: before s2n sees the socket,
//!   [`first_bytes`] waits for the first 8 bytes and tells an NVMe/TCP ICReq
//!   from a TLS ClientHello.
//!   - `IOTGT_TLS_SPIKE_MODE=required` (default): TLS-only; an ICReq is
//!     refused at once. `IOTGT_TLS_SPIKE_REFUSE=rst` (default) closes with
//!     the ICReq unread, so the kernel sends an RST as nvmet's does; `fin`
//!     reads it first, so the close is a FIN.
//!   - `IOTGT_TLS_SPIKE_MODE=optional`: TLS or plaintext; an ICReq goes on
//!     in plaintext, anything else goes to s2n.
//!   - Fewer than 8 bytes within the deadline: the connection is closed.
//! - `IOTGT_TLS_SPIKE_FAIL_HOLD_MS=<n>` keeps the socket open for n ms after
//!   a failed handshake (to show what the host logs when the close is late).
//!
//! - Issue #20:
//!   - `IOTGT_TLS_SPIKE_KEYRING=<name>` names the keyring the PSKs are read
//!     from (default `.nvme`, which needs fsuid 0). A keyring found in the
//!     caller's user keyring (`@u`) works for an ordinary user, see
//!     [`keyring_serial`]. `IOTGT_TLS_SPIKE_NO_LINK=1` skips every link.
//!   - `IOTGT_TLS_SPIKE_ZC=tls-off` turns `--send-zc` off for the TLS
//!     connections of the port and leaves it on for the plaintext ones.
//!   - `IOTGT_TLS_SPIKE_RX_NO_PAD=1` sets `TLS_RX_EXPECT_NO_PAD` after the
//!     kTLS switch, which lets the kernel decrypt a TLS 1.3 record straight
//!     into the receive buffer.
//!
//! PSKs are read from a kernel keyring. No key material is logged; keys are
//! named by their identity only.

use std::ffi::{CStr, CString, c_char, c_int, c_long, c_void};
use std::io;
use std::os::fd::AsRawFd;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

use s2n_tls_sys as sys;
use tokio::io::Interest;
use tokio::net::TcpStream;
use zeroize::Zeroizing;

/// TLS 1.3 only; AES-128-GCM-SHA256 and AES-256-GCM-SHA384 only; groups
/// X25519MLKEM768, SecP256r1MLKEM768, SecP384r1MLKEM1024, then secp256r1,
/// secp384r1, secp521r1.
pub const POLICY: &str = "ELBSecurityPolicy-TLS13-1-3-FIPS-PQ-2025-09";
/// The keyring the PSKs are read from: `IOTGT_TLS_SPIKE_KEYRING`, default
/// `.nvme`.
fn keyring_name() -> &'static str {
    static NAME: OnceLock<String> = OnceLock::new();
    NAME.get_or_init(|| std::env::var("IOTGT_TLS_SPIKE_KEYRING").unwrap_or_else(|_| ".nvme".into()))
}
/// The host's own limit (`nvme_tcp.tls_handshake_timeout`) is 10 s.
const DEADLINE: Duration = Duration::from_secs(10);

/// How the PSK is selected by the offered identity.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[allow(missing_docs)]
pub enum Mechanism {
    PskCallback,
    ClientHello,
    Append,
    Safe,
}

/// The mechanism named by `IOTGT_TLS_SPIKE`, or `None` for a plaintext port.
pub fn mechanism() -> Option<Mechanism> {
    match std::env::var("IOTGT_TLS_SPIKE").ok()?.as_str() {
        "pskcb" => Some(Mechanism::PskCallback),
        "chello" => Some(Mechanism::ClientHello),
        "append" => Some(Mechanism::Append),
        "safe" => Some(Mechanism::Safe),
        other => panic!("IOTGT_TLS_SPIKE={other}: expected pskcb, chello, append or safe"),
    }
}

fn policy() -> String {
    std::env::var("IOTGT_TLS_SPIKE_POLICY").unwrap_or_else(|_| POLICY.into())
}

/// An `s2n_connection` owned through `s2n-tls-sys`. It reads and writes the
/// socket's fd itself, which is what `s2n_connection_ktls_enable_send/recv`
/// (issue #18) require; free it before the socket goes to a queue thread.
pub struct RawConn(pub *mut sys::s2n_connection);

impl Drop for RawConn {
    fn drop(&mut self) {
        // SAFETY: the pointer came from s2n_connection_new and is freed once.
        unsafe { sys::s2n_connection_free(self.0) };
    }
}

/// A finished handshake.
pub struct TlsSession {
    /// The s2n connection (`None` for the `safe` mechanism, which has no
    /// pointer to give).
    pub conn: Option<RawConn>,
    /// The PSK identity the handshake used.
    pub identity: String,
}

// ---- keyring -----------------------------------------------------------

const KEYCTL_DESCRIBE: c_int = 6;
const KEYCTL_LINK: c_int = 8;
const KEYCTL_UNLINK: c_int = 9;
const KEY_SPEC_PROCESS_KEYRING: c_long = -2;
const KEY_SPEC_USER_KEYRING: c_long = -4;
const KEYCTL_SEARCH: c_int = 10;
const KEYCTL_READ: c_int = 11;

fn keyctl(op: c_int, a: c_long, b: c_long, c: c_long, d: c_long) -> io::Result<c_long> {
    // SAFETY: keyctl(2) with pointer arguments that the callers keep alive
    // and sized for the lengths they pass.
    let r = unsafe { libc::syscall(libc::SYS_keyctl, op, a, b, c, d) };
    if r < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(r)
    }
}

/// Serial of the keyring called `name`, made reachable from this process's
/// keyring on first use.
///
/// The keys nvme-cli inserts carry no user-read permission (possessor:
/// view, read, search, link, setattr; user: view), so even their owner
/// reads one only when it possesses it, that is, when the key is reachable
/// from one of the process's own keyrings.
///
/// - A keyring of the caller's own, linked into its user keyring (`@u`):
///   found with a search of `@u`. The user keyring grants its owner the
///   link permission by uid, so it is linked into the process keyring; the
///   named keyring is then possessed and linked there itself, and `@u` is
///   unlinked again. This needs no privilege and does not depend on the
///   session keyring the process was started in.
/// - Otherwise the keyring is looked up by name in `/proc/keys` (`.nvme`)
///   and linked into the process keyring. `.nvme` grants uid 0 the link
///   permission, which is the reason that keyring needs root.
///
/// `IOTGT_TLS_SPIKE_NO_LINK=1` skips the links, to show what then fails.
fn keyring_serial(name: &str) -> io::Result<i32> {
    static RING: OnceLock<Result<i32, String>> = OnceLock::new();
    RING.get_or_init(|| {
        let link = std::env::var_os("IOTGT_TLS_SPIKE_NO_LINK").is_none();
        let desc = CString::new(name).map_err(|e| e.to_string())?;
        let in_user = keyctl(
            KEYCTL_SEARCH,
            KEY_SPEC_USER_KEYRING,
            c"keyring".as_ptr() as c_long,
            desc.as_ptr() as c_long,
            0,
        );
        #[allow(clippy::cast_possible_truncation)]
        let (ring, how) = match in_user {
            Ok(ring) => {
                let ring = ring as i32;
                if link {
                    keyctl(
                        KEYCTL_LINK,
                        KEY_SPEC_USER_KEYRING,
                        KEY_SPEC_PROCESS_KEYRING,
                        0,
                        0,
                    )
                    .map_err(|e| format!("link @u into the process keyring: {e}"))?;
                    let linked =
                        keyctl(KEYCTL_LINK, ring as c_long, KEY_SPEC_PROCESS_KEYRING, 0, 0)
                            .map_err(|e| format!("link {name} into the process keyring: {e}"));
                    let _ = keyctl(
                        KEYCTL_UNLINK,
                        KEY_SPEC_USER_KEYRING,
                        KEY_SPEC_PROCESS_KEYRING,
                        0,
                        0,
                    );
                    linked?;
                }
                (ring, "found in the user keyring (@u)")
            }
            Err(_) => {
                let ring = find_keyring(name).map_err(|e| e.to_string())?;
                if link {
                    keyctl(KEYCTL_LINK, ring as c_long, KEY_SPEC_PROCESS_KEYRING, 0, 0)
                        .map_err(|e| format!("link {name} into the process keyring: {e}"))?;
                }
                (ring, "found by name in /proc/keys")
            }
        };
        // "keyring;uid;gid;perm;name": owner and permissions, no payload.
        let mut d = [0u8; 256];
        let about = match keyctl(
            KEYCTL_DESCRIBE,
            ring as c_long,
            d.as_mut_ptr() as c_long,
            d.len() as c_long,
            0,
        ) {
            Ok(n) => String::from_utf8_lossy(
                &d[..usize::try_from(n)
                    .unwrap_or(0)
                    .min(d.len())
                    .saturating_sub(1)],
            )
            .into_owned(),
            Err(e) => format!("describe: {e}"),
        };
        // SAFETY: plain getters.
        let (uid, euid) = unsafe { (libc::getuid(), libc::geteuid()) };
        tracing::info!(
            keyring = name,
            serial = format_args!("{ring:08x}"),
            uid,
            euid,
            linked = link,
            "tls-spike: PSK keyring {how}: {about}",
        );
        Ok(ring)
    })
    .clone()
    .map_err(io::Error::other)
}

/// Serial of the keyring called `name`, from `/proc/keys` (the way
/// keyutils' `find_key_by_type_and_name()` does it).
fn find_keyring(name: &str) -> io::Result<i32> {
    for line in std::fs::read_to_string("/proc/keys")?.lines() {
        let f: Vec<&str> = line.split_whitespace().collect();
        if f.len() >= 9 && f[7] == "keyring" && f[8].trim_end_matches(':') == name {
            return i32::from_str_radix(f[0], 16)
                .map_err(|_| io::Error::other("bad serial in /proc/keys"));
        }
    }
    Err(io::Error::new(
        io::ErrorKind::NotFound,
        format!("no keyring {name} in /proc/keys"),
    ))
}

fn key_read(serial: i32) -> io::Result<Zeroizing<Vec<u8>>> {
    let mut buf = Zeroizing::new(vec![0u8; 256]);
    let n = keyctl(
        KEYCTL_READ,
        serial as c_long,
        buf.as_mut_ptr() as c_long,
        buf.len() as c_long,
        0,
    )?;
    let n = usize::try_from(n).unwrap_or(0);
    if n > buf.len() {
        return Err(io::Error::other("key payload over 256 bytes"));
    }
    buf.truncate(n);
    Ok(buf)
}

/// The payload of the `psk` key described `identity` in the keyring.
fn psk_by_identity(identity: &[u8]) -> io::Result<Zeroizing<Vec<u8>>> {
    let ring = keyring_serial(keyring_name())?;
    let desc = CString::new(identity).map_err(|_| io::Error::other("NUL in the identity"))?;
    let serial = keyctl(
        KEYCTL_SEARCH,
        ring as c_long,
        c"psk".as_ptr() as c_long,
        desc.as_ptr() as c_long,
        0,
    )?;
    #[allow(clippy::cast_possible_truncation)]
    key_read(serial as i32)
}

/// Every `psk` key of the keyring: (identity, payload).
fn all_psks() -> io::Result<Vec<(Vec<u8>, Zeroizing<Vec<u8>>)>> {
    let ring = keyring_serial(keyring_name())?;
    let mut ids = [0i32; 256];
    let n = keyctl(
        KEYCTL_READ,
        ring as c_long,
        ids.as_mut_ptr() as c_long,
        size_of_val(&ids) as c_long,
        0,
    )?;
    let n = (usize::try_from(n).unwrap_or(0) / 4).min(ids.len());
    let mut out = Vec::new();
    for &id in &ids[..n] {
        let mut desc = [0u8; 512];
        let len = match keyctl(
            KEYCTL_DESCRIBE,
            id as c_long,
            desc.as_mut_ptr() as c_long,
            desc.len() as c_long,
            0,
        ) {
            Ok(len) => len,
            Err(e) => {
                tracing::warn!(
                    "tls-spike: append: key {id:08x} of {}: describe: {e}",
                    keyring_name()
                );
                continue;
            }
        };
        // "type;uid;gid;perm;description\0"
        let len = usize::try_from(len).unwrap_or(0).min(desc.len());
        let text = &desc[..len.saturating_sub(1)];
        let mut parts = text.splitn(5, |&b| b == b';');
        if parts.next() != Some(b"psk") {
            continue;
        }
        let Some(identity) = parts.nth(3) else {
            continue;
        };
        match key_read(id) {
            Ok(secret) => out.push((identity.to_vec(), secret)),
            Err(e) => {
                tracing::warn!(identity = %show(identity), "tls-spike: append: key {id:08x} of {}: read: {e}", keyring_name());
            }
        }
    }
    Ok(out)
}

/// `NVMe<v><R|G><hh> ...`: hash 01 is SHA-256, 02 is SHA-384.
fn hmac_of(identity: &[u8]) -> Option<sys::s2n_psk_hmac::Type> {
    if identity.len() < 9 || !identity.starts_with(b"NVMe") || identity[8] != b' ' {
        return None;
    }
    match &identity[6..8] {
        b"01" => Some(sys::s2n_psk_hmac::SHA256),
        b"02" => Some(sys::s2n_psk_hmac::SHA384),
        _ => None,
    }
}

fn show(identity: &[u8]) -> String {
    String::from_utf8_lossy(identity).into_owned()
}

fn cstr(p: *const c_char) -> String {
    if p.is_null() {
        return "?".into();
    }
    // SAFETY: s2n returns NUL-terminated static strings from these getters.
    unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
}

/// The calling thread's last s2n error: name and source line. Static
/// strings of the library; nothing of a connection's secrets is in them.
fn s2n_last_error() -> String {
    // SAFETY: s2n_errno is a thread-local int; the strerror calls return
    // static strings.
    unsafe {
        let code = *sys::s2n_errno_location();
        format!(
            "{} at {}",
            cstr(sys::s2n_strerror_name(code)),
            cstr(sys::s2n_strerror_debug(code, c"EN".as_ptr()))
        )
    }
}

fn check(what: &str, rc: c_int) -> io::Result<()> {
    if rc < 0 {
        Err(io::Error::other(format!(
            "tls-spike: {what}: s2n {}",
            s2n_last_error()
        )))
    } else {
        Ok(())
    }
}

/// Append one external PSK to a connection.
///
/// # Safety
/// `conn` must be a live `s2n_connection`.
unsafe fn append_raw(
    conn: *mut sys::s2n_connection,
    identity: &[u8],
    secret: &[u8],
) -> io::Result<()> {
    let hmac = hmac_of(identity).ok_or_else(|| io::Error::other("identity without a hash id"))?;
    // SAFETY: `conn` is live (caller); the PSK is copied by append_psk and
    // freed here.
    unsafe {
        let mut psk = sys::s2n_external_psk_new();
        if psk.is_null() {
            return Err(io::Error::other("s2n_external_psk_new"));
        }
        let r = check(
            "psk identity",
            sys::s2n_psk_set_identity(psk, identity.as_ptr(), identity.len() as u16),
        )
        .and_then(|()| {
            check(
                "psk secret",
                sys::s2n_psk_set_secret(psk, secret.as_ptr(), secret.len() as u16),
            )
        })
        .and_then(|()| check("psk hmac", sys::s2n_psk_set_hmac(psk, hmac)))
        .and_then(|()| check("append_psk", sys::s2n_connection_append_psk(conn, psk)));
        sys::s2n_psk_free(&mut psk);
        r
    }
}

// ---- mechanism: PSK selection callback -------------------------------------

/// Called by s2n with the identities of the ClientHello. Looks each up in the
/// keyring; the first found is appended to the connection and chosen.
unsafe extern "C" fn psk_select(
    conn: *mut sys::s2n_connection,
    _ctx: *mut c_void,
    list: *mut sys::s2n_offered_psk_list,
) -> c_int {
    // SAFETY: s2n passes its live connection and offered-PSK list; every
    // pointer handed back to it below is valid for the call it is passed to.
    unsafe {
        let mut offered = sys::s2n_offered_psk_new();
        if offered.is_null() {
            return -1;
        }
        let mut rc = -1;
        while sys::s2n_offered_psk_list_has_next(list) {
            if sys::s2n_offered_psk_list_next(list, offered) != 0 {
                break;
            }
            let (mut p, mut n) = (std::ptr::null_mut::<u8>(), 0u16);
            if sys::s2n_offered_psk_get_identity(offered, &mut p, &mut n) != 0 || p.is_null() {
                break;
            }
            let identity = std::slice::from_raw_parts(p, usize::from(n));
            // After a HelloRetryRequest s2n calls this again for the second
            // ClientHello, with the PSK of the first round still appended
            // (appending it again fails: S2N_ERR_INVALID_STATE). So choosing
            // comes first, and the keyring only when the PSK is not there yet.
            if sys::s2n_offered_psk_list_choose_psk(list, offered) == 0 {
                tracing::info!(identity = %show(identity), "tls-spike: pskcb: chose the PSK appended for the first ClientHello");
                rc = 0;
                break;
            }
            let secret = match psk_by_identity(identity) {
                Ok(s) => s,
                Err(e) => {
                    tracing::warn!(identity = %show(identity), "tls-spike: pskcb: keyring lookup failed: {e}");
                    continue;
                }
            };
            match append_raw(conn, identity, &secret).and_then(|()| {
                check(
                    "choose_psk",
                    sys::s2n_offered_psk_list_choose_psk(list, offered),
                )
            }) {
                Ok(()) => {
                    tracing::info!(identity = %show(identity), "tls-spike: pskcb: chose the offered identity");
                    rc = 0;
                }
                Err(e) => {
                    tracing::warn!(identity = %show(identity), "tls-spike: pskcb: {e}");
                }
            }
            break;
        }
        sys::s2n_offered_psk_free(&mut offered);
        rc
    }
}

// ---- mechanism: client-hello callback ---------------------------------------

/// The identities of a `pre_shared_key` extension body (RFC 8446 4.2.11).
fn offered_identities(ext: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let Some(total) = ext
        .get(..2)
        .map(|b| usize::from(u16::from_be_bytes([b[0], b[1]])))
    else {
        return out;
    };
    let Some(mut rest) = ext.get(2..2 + total) else {
        return out;
    };
    while rest.len() >= 2 {
        let n = usize::from(u16::from_be_bytes([rest[0], rest[1]]));
        let Some(id) = rest.get(2..2 + n) else { break };
        out.push(id);
        // identity, then the 4-byte obfuscated ticket age
        rest = rest.get(2 + n + 4..).unwrap_or(&[]);
    }
    out
}

/// The `pre_shared_key` extension body of the connection's ClientHello.
///
/// # Safety
/// `conn` must be a live `s2n_connection` with a parsed ClientHello.
unsafe fn psk_extension(conn: *mut sys::s2n_connection) -> Vec<u8> {
    const PRE_SHARED_KEY: u32 = 41;
    let mut ext = vec![0u8; 2048];
    // SAFETY: `conn` is live (caller); `ext` is valid for its length.
    let n = unsafe {
        let ch = sys::s2n_connection_get_client_hello(conn);
        sys::s2n_client_hello_get_extension_by_id(
            ch,
            PRE_SHARED_KEY,
            ext.as_mut_ptr(),
            ext.len() as u32,
        )
    };
    ext.truncate(usize::try_from(n).unwrap_or(0));
    ext
}

/// s2n's client-hello callback (blocking mode: returning 0 lets the
/// handshake go on). Appends the PSK of the first offered identity the
/// keyring has. Nothing appended: s2n then fails the handshake by itself.
unsafe extern "C" fn on_client_hello(conn: *mut sys::s2n_connection, _ctx: *mut c_void) -> c_int {
    // SAFETY: s2n passes its live connection, after parsing the ClientHello.
    let ext = unsafe { psk_extension(conn) };
    for identity in offered_identities(&ext) {
        // SAFETY: as above.
        match psk_by_identity(identity).and_then(|s| unsafe { append_raw(conn, identity, &s) }) {
            Ok(()) => {
                tracing::info!(identity = %show(identity), "tls-spike: chello: appended the offered identity's PSK");
                break;
            }
            Err(e) => {
                tracing::warn!(identity = %show(identity), "tls-spike: chello: {e}");
            }
        }
    }
    0
}

// ---- the handshake, on s2n-tls-sys -------------------------------------------

/// One `s2n_config` for the process, built on first use and never freed.
fn raw_config(mech: Mechanism) -> io::Result<*mut sys::s2n_config> {
    static CONFIG: OnceLock<Result<usize, String>> = OnceLock::new();
    CONFIG
        .get_or_init(|| {
            // s2n_init(), once, with the Rust allocator (no mlock).
            s2n_tls::init::init();
            let policy = CString::new(policy()).map_err(|e| e.to_string())?;
            // SAFETY: plain constructor and setters on the new config; the
            // callbacks are plain functions without context.
            unsafe {
                // _minimal: no system trust store is loaded (no certificates here).
                let cfg = sys::s2n_config_new_minimal();
                if cfg.is_null() {
                    return Err(format!("s2n_config_new_minimal: {}", s2n_last_error()));
                }
                let rc = sys::s2n_config_set_cipher_preferences(cfg, policy.as_ptr());
                let rc = if rc < 0 {
                    rc
                } else {
                    match mech {
                        Mechanism::PskCallback => sys::s2n_config_set_psk_selection_callback(
                            cfg,
                            Some(psk_select),
                            std::ptr::null_mut(),
                        ),
                        Mechanism::ClientHello => sys::s2n_config_set_client_hello_cb(
                            cfg,
                            Some(on_client_hello),
                            std::ptr::null_mut(),
                        ),
                        Mechanism::Append | Mechanism::Safe => 0,
                    }
                };
                if rc < 0 {
                    return Err(format!("s2n config: {}", s2n_last_error()));
                }
                // Session tickets are off by default; nothing else to turn off.
                // For issue #18: without this flag s2n refuses the kTLS
                // switch on a TLS 1.3 connection. It changes nothing in the
                // handshake; set here so the `unstable-ktls` symbols are
                // known to link in the vendored build.
                if sys::s2n_config_ktls_enable_unsafe_tls13(cfg) < 0 {
                    return Err(format!("ktls_enable_unsafe_tls13: {}", s2n_last_error()));
                }
                Ok(cfg as usize)
            }
        })
        .clone()
        .map(|p| p as *mut sys::s2n_config)
        .map_err(io::Error::other)
}

enum Step {
    Done,
    /// s2n got EAGAIN in this direction.
    Blocked(Interest),
    Failed(String),
}

/// Run `step` (one `s2n_negotiate` call) until it is done, waiting on the
/// socket in between. The socket is non-blocking and s2n does the IO itself,
/// so the call is made inside `try_io()`, which clears Tokio's readiness
/// when s2n reports EAGAIN in the direction waited for.
///
/// Returns the number of calls, how many of them waited for writability,
/// and the time spent inside the calls (what the control thread is busy for).
async fn drive(
    stream: &TcpStream,
    mut step: impl FnMut() -> Step,
) -> io::Result<(u32, u32, Duration)> {
    let mut interest = Interest::READABLE;
    let (mut rounds, mut write_blocks) = (0u32, 0u32);
    let mut busy = Duration::ZERO;
    loop {
        stream.ready(interest).await?;
        rounds += 1;
        let mut next = interest;
        let t = Instant::now();
        let r = stream.try_io(interest, || match step() {
            Step::Done => Ok(Ok(())),
            Step::Failed(e) => Ok(Err(e)),
            Step::Blocked(dir) if dir == interest => Err(io::ErrorKind::WouldBlock.into()),
            Step::Blocked(dir) => {
                next = dir;
                Err(io::ErrorKind::Interrupted.into())
            }
        });
        busy += t.elapsed();
        if next.is_writable() {
            write_blocks += 1;
        }
        interest = next;
        match r {
            Ok(Ok(())) => return Ok((rounds, write_blocks, busy)),
            Ok(Err(e)) => return Err(io::Error::other(e)),
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(e),
        }
    }
}

async fn accept_raw(stream: &TcpStream, mech: Mechanism) -> io::Result<TlsSession> {
    let t0 = Instant::now();
    let cfg = raw_config(mech)?;
    // SAFETY: plain constructor; the pointer is checked and then owned by RawConn.
    let conn = unsafe { sys::s2n_connection_new(sys::s2n_mode::SERVER) };
    if conn.is_null() {
        return Err(io::Error::other("s2n_connection_new"));
    }
    let conn = RawConn(conn);
    // SAFETY: `conn.0` and `cfg` are live; the fd stays open for as long as
    // the connection lives (the caller keeps the stream).
    unsafe {
        check("set_config", sys::s2n_connection_set_config(conn.0, cfg))?;
        // Built-in blinding sleeps 10 to 30 s inside s2n_negotiate() on a
        // failed handshake, which would stall the control thread.
        check(
            "set_blinding",
            sys::s2n_connection_set_blinding(conn.0, sys::s2n_blinding::SELF_SERVICE_BLINDING),
        )?;
        check(
            "set_fd",
            sys::s2n_connection_set_fd(conn.0, stream.as_raw_fd()),
        )?;
    }
    if mech == Mechanism::Append {
        let psks = all_psks()?;
        for (identity, secret) in &psks {
            // SAFETY: `conn.0` is live.
            unsafe { append_raw(conn.0, identity, secret)? };
        }
        tracing::info!(
            "tls-spike: append: {} PSKs of {} appended",
            psks.len(),
            keyring_name()
        );
    }

    let ptr = conn.0;
    let negotiate = drive(stream, || {
        let mut blocked = sys::s2n_blocked_status::NOT_BLOCKED;
        // SAFETY: `ptr` is live for the whole handshake (`conn` outlives it).
        unsafe {
            if sys::s2n_negotiate(ptr, &mut blocked) >= 0 {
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
            Step::Failed(format!(
                "s2n {} (error type {}), alert received: {}",
                s2n_last_error(),
                sys::s2n_error_get_type(code),
                sys::s2n_connection_get_alert(ptr),
            ))
        }
    });
    let result = tokio::time::timeout(DEADLINE, negotiate).await;
    let took = t0.elapsed();
    // SAFETY: plain getters on the live connection.
    let hs_type = cstr(unsafe { sys::s2n_connection_get_handshake_type_name(ptr) });
    let (rounds, write_blocks, busy) = match result {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            tracing::warn!(?mech, took_us = took.as_micros(), handshake_type = %hs_type, "tls-spike: handshake FAILED: {e}");
            return Err(e);
        }
        Err(_) => {
            tracing::warn!(?mech, handshake_type = %hs_type, "tls-spike: handshake FAILED: deadline");
            return Err(io::ErrorKind::TimedOut.into());
        }
    };

    // SAFETY: plain getters on the live connection; `id` is sized by the
    // length s2n reported.
    let (identity, group) = unsafe {
        let mut len = 0u16;
        sys::s2n_connection_get_negotiated_psk_identity_length(ptr, &mut len);
        let mut id = vec![0u8; usize::from(len)];
        sys::s2n_connection_get_negotiated_psk_identity(ptr, id.as_mut_ptr(), len);
        let mut group = std::ptr::null();
        sys::s2n_connection_get_key_exchange_group(ptr, &mut group);
        (show(&id), cstr(group))
    };
    // SAFETY: plain getters on the live connection.
    unsafe {
        tracing::info!(
            ?mech,
            took_us = took.as_micros(),
            in_s2n_us = busy.as_micros(),
            rounds,
            write_blocks,
            version = sys::s2n_connection_get_actual_protocol_version(ptr),
            cipher = %cstr(sys::s2n_connection_get_cipher(ptr)),
            %group,
            handshake_type = %hs_type,
            hello_retry = hs_type.contains("HELLO_RETRY"),
            wire_in = sys::s2n_connection_get_wire_bytes_in(ptr),
            wire_out = sys::s2n_connection_get_wire_bytes_out(ptr),
            s2n_buffered_plaintext = sys::s2n_peek(ptr),
            s2n_buffered_wire = sys::s2n_peek_buffered(ptr),
            %identity,
            "tls-spike: handshake complete",
        );
    }
    Ok(TlsSession {
        conn: Some(conn),
        identity,
    })
}

// ---- the handshake, on the safe s2n-tls crate ---------------------------------

mod safe {
    use super::*;
    use s2n_tls::callbacks::{ClientHelloCallback, ConnectionFuture};
    use s2n_tls::connection::Connection;
    use s2n_tls::enums::{Blinding, PskHmac};
    use std::pin::Pin;
    use std::task::Poll;

    fn err(what: &str, e: &s2n_tls::error::Error) -> io::Error {
        io::Error::other(format!(
            "tls-spike: {what}: s2n {} at {}",
            e.name(),
            e.debug().unwrap_or("-")
        ))
    }

    struct OnClientHello;

    impl ClientHelloCallback for OnClientHello {
        fn on_client_hello(
            &self,
            conn: &mut Connection,
        ) -> Result<Option<Pin<Box<dyn ConnectionFuture>>>, s2n_tls::error::Error> {
            // The safe ClientHello type has no extension getter; the raw
            // message is copied out and parsed again to reach it.
            // raw_message() starts at the client version; the parser wants
            // the 4-byte handshake header (type 1, 24-bit length) before it.
            let body = conn.client_hello()?.raw_message()?;
            let mut raw = vec![1, 0, (body.len() >> 8) as u8, body.len() as u8];
            raw.extend_from_slice(&body);
            // SAFETY: `raw` is a whole ClientHello message; the parsed copy
            // is owned here and freed below.
            let ext = unsafe {
                let mut ch = sys::s2n_client_hello_parse_message(raw.as_ptr(), raw.len() as u32);
                if ch.is_null() {
                    tracing::warn!(
                        "tls-spike: safe: ClientHello not parsed: s2n {}",
                        s2n_last_error()
                    );
                    return Ok(None);
                }
                let mut ext = vec![0u8; 2048];
                let n = sys::s2n_client_hello_get_extension_by_id(ch, 41, ext.as_mut_ptr(), 2048);
                sys::s2n_client_hello_free(&mut ch);
                ext.truncate(usize::try_from(n).unwrap_or(0));
                ext
            };
            for identity in offered_identities(&ext) {
                let Ok(secret) = psk_by_identity(identity) else {
                    tracing::warn!(identity = %show(identity), "tls-spike: safe: keyring lookup failed");
                    continue;
                };
                let mut b = s2n_tls::psk::Psk::builder()?;
                b.set_identity(identity)?;
                b.set_secret(&secret)?;
                b.set_hmac(match hmac_of(identity) {
                    Some(sys::s2n_psk_hmac::SHA384) => PskHmac::SHA384,
                    _ => PskHmac::SHA256,
                })?;
                conn.append_psk(&b.build()?)?;
                tracing::info!(identity = %show(identity), "tls-spike: safe: appended the offered identity's PSK");
                break;
            }
            Ok(None)
        }
    }

    // The safe crate cannot give s2n the fd, so the IO goes through
    // callbacks whose context is the fd itself.
    unsafe extern "C" fn recv_cb(ctx: *mut c_void, buf: *mut u8, len: u32) -> c_int {
        // SAFETY: s2n passes a buffer of `len` bytes; `ctx` is the fd.
        unsafe { libc::read(ctx as c_int, buf.cast(), len as usize) as c_int }
    }
    unsafe extern "C" fn send_cb(ctx: *mut c_void, buf: *const u8, len: u32) -> c_int {
        // SAFETY: as recv_cb.
        unsafe { libc::write(ctx as c_int, buf.cast(), len as usize) as c_int }
    }

    pub(super) async fn accept(stream: &TcpStream) -> io::Result<TlsSession> {
        let t0 = Instant::now();
        let policy =
            s2n_tls::security::Policy::from_version(&policy()).map_err(|e| err("policy", &e))?;
        let mut b = s2n_tls::config::Config::builder();
        b.set_security_policy(&policy)
            .map_err(|e| err("set_security_policy", &e))?;
        b.set_client_hello_callback(OnClientHello)
            .map_err(|e| err("set_client_hello_callback", &e))?;
        let config = b.build().map_err(|e| err("config", &e))?;
        let mut conn = Connection::new_server();
        conn.set_config(config).map_err(|e| err("set_config", &e))?;
        conn.set_blinding(Blinding::SelfService)
            .map_err(|e| err("set_blinding", &e))?;
        conn.set_receive_callback(Some(recv_cb))
            .map_err(|e| err("recv cb", &e))?;
        conn.set_send_callback(Some(send_cb))
            .map_err(|e| err("send cb", &e))?;
        let fd = stream.as_raw_fd() as usize as *mut c_void;
        // SAFETY: the context is the fd number, not a pointer that is
        // dereferenced; the fd outlives the connection.
        unsafe {
            conn.set_receive_context(fd)
                .map_err(|e| err("recv ctx", &e))?;
            conn.set_send_context(fd).map_err(|e| err("send ctx", &e))?;
        }
        // poll_negotiate() fails with MissingWaker when a Rust callback is
        // set and the connection has no waker, even for a callback that
        // finishes at once. The callback here never waits, so any waker does.
        conn.set_waker(Some(std::task::Waker::noop()))
            .map_err(|e| err("set_waker", &e))?;
        // poll_negotiate() hides s2n's blocked direction: read is assumed.
        let negotiate = drive(stream, || match conn.poll_negotiate() {
            Poll::Pending => Step::Blocked(Interest::READABLE),
            Poll::Ready(Ok(_)) => Step::Done,
            Poll::Ready(Err(e)) => {
                Step::Failed(format!("s2n {} at {}", e.name(), e.debug().unwrap_or("-")))
            }
        });
        let result = tokio::time::timeout(DEADLINE, negotiate).await;
        let took = t0.elapsed();
        let (rounds, _, busy) = match result {
            Ok(Ok(r)) => r,
            Ok(Err(e)) => {
                tracing::warn!(
                    mech = "Safe",
                    took_us = took.as_micros(),
                    "tls-spike: handshake FAILED: {e}"
                );
                return Err(e);
            }
            Err(_) => return Err(io::ErrorKind::TimedOut.into()),
        };
        let mut id = vec![0u8; conn.negotiated_psk_identity_length().unwrap_or(0)];
        let _ = conn.negotiated_psk_identity(&mut id);
        let identity = show(&id);
        tracing::info!(
            mech = "Safe",
            took_us = took.as_micros(),
            in_s2n_us = busy.as_micros(),
            rounds,
            cipher = conn.cipher_suite().unwrap_or("?"),
            group = conn.selected_key_exchange_group().unwrap_or("?"),
            handshake_type = conn.handshake_type().unwrap_or("?"),
            hello_retry = conn.handshake_type().unwrap_or("").contains("HELLO_RETRY"),
            s2n_buffered_plaintext = conn.peek_len(),
            s2n_buffered_wire = conn.peek_buffered_len(),
            %identity,
            "tls-spike: handshake complete",
        );
        Ok(TlsSession {
            conn: None,
            identity,
        })
    }
}

/// Server side of the TLS 1.3 PSK handshake on a freshly accepted socket.
pub async fn accept(stream: &TcpStream, mech: Mechanism) -> io::Result<TlsSession> {
    let r = match mech {
        Mechanism::Safe => safe::accept(stream).await,
        _ => accept_raw(stream, mech).await,
    };
    if r.is_err()
        && let Some(ms) = std::env::var("IOTGT_TLS_SPIKE_FAIL_HOLD_MS")
            .ok()
            .and_then(|s| s.parse().ok())
    {
        tracing::info!("tls-spike: holding the socket open for {ms} ms after the failure");
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
    r
}

// ---- issue #19: plaintext detection by the first 8 bytes ---------------------

/// What the first 8 bytes of a connection are.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum First {
    /// An NVMe/TCP ICReq header: type 0, hlen 128, plen 128 (the three
    /// fields nvmet's `nvmet_tcp_try_peek_pdu` checks).
    Icreq,
    /// A TLS handshake record that starts a ClientHello: content type 22,
    /// record version 3.x, handshake type 1.
    ClientHello,
    /// Neither.
    Other,
}

/// Classify the 8-byte common header.
pub fn classify(b: &[u8; 8]) -> First {
    if b[0] == 0 && b[2] == 128 && u32::from_le_bytes([b[4], b[5], b[6], b[7]]) == 128 {
        First::Icreq
    } else if b[0] == 22 && b[1] == 3 && b[5] == 1 {
        First::ClientHello
    } else {
        First::Other
    }
}

/// True for a TLS-or-plaintext port (`IOTGT_TLS_SPIKE_MODE=optional`).
pub fn optional() -> bool {
    match std::env::var("IOTGT_TLS_SPIKE_MODE").as_deref() {
        Ok("optional") => true,
        Ok("required") | Err(_) => false,
        Ok(other) => panic!("IOTGT_TLS_SPIKE_MODE={other}: expected required or optional"),
    }
}

fn set_rcvlowat(stream: &TcpStream, n: c_int) -> io::Result<()> {
    // SAFETY: SO_RCVLOWAT takes one int.
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVLOWAT,
            (&raw const n).cast(),
            size_of::<c_int>() as libc::socklen_t,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// True when the peer has closed or reset (nothing more will arrive).
fn peer_closed(stream: &TcpStream) -> bool {
    let mut p = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLRDHUP,
        revents: 0,
    };
    // SAFETY: one pollfd, zero timeout.
    let rc = unsafe { libc::poll(&mut p, 1, 0) };
    rc > 0 && p.revents & (libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR) != 0
}

/// Wait for the first 8 bytes of the connection (the size of the NVMe/TCP
/// common header) without consuming them, and say what they are. With
/// `SO_RCVLOWAT` at 8 the socket only turns readable once 8 bytes are
/// there (or the peer closed), so a short first segment costs no wakeups.
/// Fewer than 8 bytes by the deadline, or a close before them, is an error:
/// the caller closes.
pub async fn first_bytes(stream: &TcpStream) -> io::Result<First> {
    let t0 = Instant::now();
    let fd = stream.as_raw_fd();
    let mut buf = [0u8; 8];
    set_rcvlowat(stream, 8)?;
    let peek = async {
        loop {
            stream.readable().await?;
            let r = stream.try_io(Interest::READABLE, || {
                // SAFETY: an 8-byte buffer and its length.
                let n = unsafe {
                    libc::recv(
                        fd,
                        buf.as_mut_ptr().cast(),
                        buf.len(),
                        libc::MSG_PEEK | libc::MSG_DONTWAIT,
                    )
                };
                if n < 0 {
                    return Err(io::Error::last_os_error());
                }
                if n == 8 || n == 0 || peer_closed(stream) {
                    return Ok(n as usize);
                }
                Err(io::ErrorKind::WouldBlock.into())
            });
            match r {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                r => return r,
            }
        }
    };
    let result = tokio::time::timeout(DEADLINE, peek).await;
    let waited_us = t0.elapsed().as_micros();
    set_rcvlowat(stream, 1)?;
    let n = match result {
        Ok(Ok(n)) => n,
        Ok(Err(e)) => {
            tracing::warn!(waited_us, "tls-spike: first bytes: peek failed: {e}");
            return Err(e);
        }
        Err(_) => {
            tracing::warn!(
                waited_us,
                socket_unread = fionread(stream),
                "tls-spike: first bytes: fewer than 8 by the deadline, closing"
            );
            return Err(io::ErrorKind::TimedOut.into());
        }
    };
    if n < 8 {
        tracing::warn!(
            waited_us,
            got = n,
            "tls-spike: first bytes: the peer closed before 8 bytes, closing"
        );
        return Err(io::ErrorKind::UnexpectedEof.into());
    }
    let first = classify(&buf);
    let hex: String = buf.iter().map(|b| format!("{b:02x}")).collect();
    tracing::info!(waited_us, first8 = %hex, optional = optional(), "tls-spike: first bytes: {first:?}");
    Ok(first)
}

/// Refuse a plaintext host on a TLS-only port, at once. Dropping the socket
/// with the ICReq still unread makes the kernel send an RST (what nvmet's
/// close does); with `IOTGT_TLS_SPIKE_REFUSE=fin` the pending bytes are read
/// first, so the close sends a FIN.
pub fn refuse_plaintext(stream: &TcpStream) -> io::Error {
    let fin = std::env::var("IOTGT_TLS_SPIKE_REFUSE").as_deref() == Ok("fin");
    let mut drained = 0;
    if fin {
        let mut buf = [0u8; 4096];
        while let Ok(n) = stream.try_read(&mut buf) {
            if n == 0 {
                break;
            }
            drained += n;
        }
    }
    tracing::warn!(
        close = if fin { "fin" } else { "rst" },
        drained,
        socket_unread = fionread(stream),
        "tls-spike: ICReq on a TLS-only port, refused"
    );
    io::Error::new(
        io::ErrorKind::ConnectionRefused,
        "tls-spike: plaintext ICReq on a TLS-only port",
    )
}

/// For the notes of issue #17: what the host sent after its Finished that
/// s2n has not read. Waits a little, then asks the socket (FIONREAD).
pub async fn unread_after_handshake(stream: &TcpStream, session: &TlsSession) {
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut n: c_int = 0;
    // SAFETY: FIONREAD writes one int.
    let rc = unsafe { libc::ioctl(stream.as_raw_fd(), libc::FIONREAD, &mut n) };
    let (plain, wire) = match &session.conn {
        // SAFETY: plain getters on the live connection.
        Some(c) => unsafe { (sys::s2n_peek(c.0), sys::s2n_peek_buffered(c.0)) },
        None => (0, 0),
    };
    tracing::info!(
        socket_unread = if rc == 0 { n } else { -1 },
        s2n_buffered_plaintext = plain,
        s2n_buffered_wire = wire,
        "tls-spike: 100 ms after the handshake (socket_unread is the host's first record, the ICReq, still in the socket)",
    );
}

// ---- issue #18: the kTLS switch ------------------------------------------

fn fionread(stream: &TcpStream) -> c_int {
    let mut n: c_int = 0;
    // SAFETY: FIONREAD writes one int.
    if unsafe { libc::ioctl(stream.as_raw_fd(), libc::FIONREAD, &mut n) } == 0 {
        n
    } else {
        -1
    }
}

/// `(version, cipher_type)` the kernel holds for one direction (`TLS_TX` 1,
/// `TLS_RX` 2). Asks for the 4-byte `struct tls_crypto_info` header only:
/// with that length the kernel copies no key, IV or sequence number
/// (`do_tls_getsockopt_conf`).
fn ktls_info(stream: &TcpStream, dir: c_int) -> String {
    let mut info = [0u16; 2];
    let mut len: libc::socklen_t = 4;
    // SAFETY: a 4-byte buffer and its length.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_TLS,
            dir,
            info.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return format!("getsockopt: {}", io::Error::last_os_error());
    }
    let cipher = match info[1] {
        51 => "AES_GCM_128",
        52 => "AES_GCM_256",
        _ => "other",
    };
    format!(
        "version={:#06x} cipher_type={} ({cipher})",
        info[0], info[1]
    )
}

fn ulp(stream: &TcpStream) -> String {
    let mut name = [0u8; 16];
    let mut len: libc::socklen_t = 16;
    // SAFETY: a 16-byte buffer and its length.
    let rc = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::IPPROTO_TCP,
            libc::TCP_ULP,
            name.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return format!("none ({})", io::Error::last_os_error());
    }
    String::from_utf8_lossy(&name[..len as usize])
        .trim_end_matches('\0')
        .to_owned()
}

/// Issue #20: `TLS_RX_EXPECT_NO_PAD`. For TLS 1.3 the kernel decrypts a
/// record into pages of its own and copies it to the receiver, because the
/// content type is the record's last byte and padding may precede it; with
/// this option it decrypts straight into the receive buffer and only
/// repeats the work for a record that does have padding. Set when
/// `IOTGT_TLS_SPIKE_RX_NO_PAD=1`; returns what the socket reads back.
fn rx_no_pad(stream: &TcpStream) -> String {
    const TLS_RX_EXPECT_NO_PAD: c_int = 4;
    let fd = stream.as_raw_fd();
    let mut val: c_int = 1;
    let mut set = String::new();
    if std::env::var_os("IOTGT_TLS_SPIKE_RX_NO_PAD").is_some() {
        // SAFETY: a 4-byte option value.
        let rc = unsafe {
            libc::setsockopt(
                fd,
                libc::SOL_TLS,
                TLS_RX_EXPECT_NO_PAD,
                (&raw const val).cast(),
                4,
            )
        };
        if rc != 0 {
            set = format!("setsockopt: {}; ", io::Error::last_os_error());
        }
    }
    let mut len: libc::socklen_t = 4;
    // SAFETY: a 4-byte buffer and its length.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_TLS,
            TLS_RX_EXPECT_NO_PAD,
            (&raw mut val).cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return format!("{set}getsockopt: {}", io::Error::last_os_error());
    }
    format!("{set}{val}")
}

/// Issue #20: `IOTGT_TLS_SPIKE_ZC=tls-off` turns zero-copy send off for
/// the TLS connections of a `--send-zc` port.
pub fn zc_off_for_tls() -> bool {
    std::env::var("IOTGT_TLS_SPIKE_ZC").as_deref() == Ok("tls-off")
}

/// Switch the socket to kTLS for send and receive with the two
/// `s2n-tls-sys` calls, then free the s2n connection. After this the fd is
/// an ordinary socket to its user: plain reads and writes carry the
/// application data, the kernel does the records.
///
/// `IOTGT_TLS_SPIKE_PRE_KTLS_MS=<n>` sleeps before the switch, so the host's
/// first record (the ICReq) is already in the socket when `TLS_RX` is set.
pub async fn ktls_switch(stream: &TcpStream, session: TlsSession) -> io::Result<()> {
    let conn = session.conn.ok_or_else(|| {
        io::Error::other("tls-spike: the safe crate gives no connection pointer for kTLS")
    })?;
    if let Some(ms) = std::env::var("IOTGT_TLS_SPIKE_PRE_KTLS_MS")
        .ok()
        .and_then(|s| s.parse().ok())
    {
        tokio::time::sleep(Duration::from_millis(ms)).await;
    }
    let unread_before = fionread(stream);
    // SAFETY: plain getters and the two kTLS calls on the live connection,
    // whose handshake is complete and not freed.
    let (plain, wire) = unsafe {
        let buffered = (sys::s2n_peek(conn.0), sys::s2n_peek_buffered(conn.0));
        check(
            "ktls_enable_send",
            sys::s2n_connection_ktls_enable_send(conn.0),
        )?;
        check(
            "ktls_enable_recv",
            sys::s2n_connection_ktls_enable_recv(conn.0),
        )?;
        buffered
    };
    let unread_after = fionread(stream);
    drop(conn);
    let no_pad = rx_no_pad(stream);
    tracing::info!(
        s2n_buffered_plaintext = plain,
        s2n_buffered_wire = wire,
        socket_unread_before = unread_before,
        socket_unread_after = unread_after,
        ulp = %ulp(stream),
        tx = %ktls_info(stream, 1),
        rx = %ktls_info(stream, 2),
        rx_expect_no_pad = %no_pad,
        "tls-spike: kTLS on for send and receive, s2n connection freed",
    );
    Ok(())
}

/// True when the spike is on: the queue thread then logs what its receive
/// and send paths did on each connection.
pub fn trace() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| std::env::var_os("IOTGT_TLS_SPIKE").is_some())
}
