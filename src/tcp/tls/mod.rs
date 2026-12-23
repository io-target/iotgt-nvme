//! TLS 1.3 with a PSK on an NVMe/TCP port: the accept path that runs on
//! the control thread before the ICReq exchange, and the startup checks
//! of a TLS port.
//!
//! A connection on a TLS port is told apart by its first 8 bytes
//! ([`first`]). A TLS ClientHello gets a handshake through s2n-tls
//! ([`s2n`]) with the PSK of the identity the host offers: a retained
//! PSK (`R`) is read from a [`PskStore`] ([`psk`]; the kernel keyring in
//! [`keyring`]), a generated one (`G`, secure channel concatenation)
//! from the port's [`GeneratedPsks`] and nowhere else. The
//! record layer then goes to the kernel ([`ktls`]), and the ICReq
//! exchange, the Connect and the queue thread run on the socket as on
//! plain TCP. The limit up to the ICReq (`NvmeConfig::icreq_timeout`)
//! covers this path: `TcpTransport::handshake` drops
//! [`Acceptor::accept`] wherever it waits.
//!
//! The parsers of what the peer sends before it has shown a key, the
//! first bytes and the PSK identity, are the codec module
//! [`crate::tls_psk`]: they are built, scanned and fuzzed without this
//! feature.
//!
//! Every failure before the ICReq exchange closes the connection at
//! once, with no TLS alert and no NVMe/TCP PDU, as kernel nvmet does,
//! and never falls back to plaintext.

use std::fmt;
use std::io;
use std::os::fd::AsRawFd;
use std::sync::Arc;

use tokio::net::TcpStream;

use crate::concat::GeneratedPsks;
use crate::config::NvmeConfig;
use crate::dispatch::TlsPeer;
use crate::subsystem::TlsMode;
use crate::tls_psk::{self, FirstBytes, PskIdentity};

pub mod first;
pub mod keyring;
pub mod ktls;
pub mod psk;
mod s2n;

use psk::PskStore;

/// Test hooks of a TLS port ([`NvmeConfig::tls_hooks`]): each one set
/// replaces a piece of the environment that a test cannot have or
/// cannot break. All unset, the default, is a production target.
#[doc(hidden)]
#[derive(Clone, Default)]
pub struct Hooks {
    /// Stands in for the kTLS probe of the startup check
    /// ([`ktls::probe`]).
    pub ktls_probe: Option<fn() -> io::Result<()>>,
    /// Stands in for the startup check's question whether the kernel
    /// has the `psk` key type (the `nvme-keyring` module).
    pub psk_type_probe: Option<fn() -> io::Result<bool>>,
    /// The PSK store, in place of the `--tls-keyring` keyring. With it
    /// neither the key type nor a keyring is looked for.
    pub psk_store: Option<Arc<dyn PskStore>>,
}

impl fmt::Debug for Hooks {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Hooks")
            .field("ktls_probe", &self.ktls_probe.is_some())
            .field("psk_type_probe", &self.psk_type_probe.is_some())
            .field("psk_store", &self.psk_store.is_some())
            .finish()
    }
}

/// The TLS state of a TLS port, in the port model
/// ([`NvmePort`](crate::target::NvmePort)): the s2n configuration, the
/// PSK store and the port's mode. Built once, in the process that
/// serves the port ([`Acceptor::new`]).
pub struct Acceptor {
    config: s2n::Config,
    store: Arc<dyn PskStore>,
    mode: TlsMode,
}

impl fmt::Debug for Acceptor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Acceptor")
            .field("mode", &self.mode)
            .finish_non_exhaustive()
    }
}

/// Startup check: kernel TLS. The refusal says what to fix.
fn check_ktls(hooks: &Hooks) -> io::Result<()> {
    (hooks.ktls_probe.unwrap_or(ktls::probe))().map_err(|e| {
        io::Error::other(format!(
            "tsas 'tls1.3' asks for TLS, but kernel TLS (kTLS) is not available: \
             switching a socket to the 'tls' protocol failed: {e}. \
             Load the kernel's `tls` module (as root: modprobe tls), \
             or set the port's tsas to 'none'"
        ))
    })
}

/// Startup check: the kernel has the `psk` key type, the type of every
/// TLS PSK in a keyring. Without it no handshake can find a key, and a
/// search of the keyring answers as if the key were just not there.
fn check_psk_type(cfg: &NvmeConfig) -> io::Result<()> {
    let probe = cfg
        .tls_hooks
        .psk_type_probe
        .unwrap_or(keyring::psk_type_registered);
    let refused = |why: &dyn fmt::Display| {
        io::Error::other(format!(
            "tsas 'tls1.3' asks for TLS, but the PSKs in the keyring '{name}' \
             (--tls-keyring) cannot be read: {why}. Load the `nvme-keyring` module \
             (as root: modprobe nvme-keyring), or set the port's tsas to 'none'",
            name = cfg.tls_keyring,
        ))
    };
    match probe() {
        Ok(true) => Ok(()),
        Ok(false) => Err(refused(
            &"the kernel has no `psk` key type, which the `nvme-keyring` module registers",
        )),
        Err(e) => Err(refused(&format_args!(
            "asking the kernel for the `psk` key type failed: {e}"
        ))),
    }
}

/// The refusal of a keyring that cannot be found or searched.
fn keyring_refused(cfg: &NvmeConfig, e: &io::Error) -> io::Error {
    io::Error::other(format!(
        "tsas 'tls1.3' asks for TLS, but the keyring '{name}' that holds the PSKs \
         cannot be found or searched: {e}. The default keyring, '.nvme', exists \
         once the `nvme-keyring` module is loaded and can be used by root only; \
         run as root, or name a keyring of this user with --tls-keyring \
         (one made with `keyctl newring <name> @u`; its `psk` keys also need \
         `nvme-keyring` loaded)",
        name = cfg.tls_keyring,
    ))
}

/// The startup checks of a TLS port, with nothing kept: kernel TLS,
/// the `psk` key type, and the keyring named by `--tls-keyring`. Each
/// refusal says what to fix. No PSK needs to exist yet: keys are
/// looked up at every handshake.
///
/// [`config::apply_file`](crate::config::apply_file) runs this before
/// it forks a process per port, so that one TLS port that cannot be
/// served stops the whole target before any port serves. It is a check
/// only: what a port serves with ([`Acceptor::new`]) is made in the
/// port's own process, since neither the link to the keyring (a
/// process keyring is not inherited across `fork()`: `copy_creds()` in
/// the kernel's `kernel/cred.c` drops it without `CLONE_THREAD`) nor
/// the TLS library's state is something to carry over a fork.
pub(crate) fn check(cfg: &NvmeConfig) -> io::Result<()> {
    check_ktls(&cfg.tls_hooks)?;
    if cfg.tls_hooks.psk_store.is_none() {
        check_psk_type(cfg)?;
        keyring::KeyringStore::check(&cfg.tls_keyring).map_err(|e| keyring_refused(cfg, &e))?;
    }
    Ok(())
}

impl Acceptor {
    /// The startup checks of a TLS port in mode `cfg.tls`, as
    /// [`check`] runs them, and the state the port serves with: called
    /// when the port model is built, in the process and on the thread
    /// that serve the port, before the first connection is accepted.
    pub(crate) fn new(cfg: &NvmeConfig) -> io::Result<Self> {
        let hooks = &cfg.tls_hooks;
        check_ktls(hooks)?;
        let store: Arc<dyn PskStore> = match &hooks.psk_store {
            Some(store) => Arc::clone(store),
            None => {
                check_psk_type(cfg)?;
                Arc::new(
                    keyring::KeyringStore::open(&cfg.tls_keyring)
                        .map_err(|e| keyring_refused(cfg, &e))?,
                )
            }
        };
        if cfg.send_zc {
            tracing::info!(
                "--send-zc does not apply to TLS connections: kernel TLS refuses zero-copy \
                 sends, so they use plain sends; plaintext connections keep zero-copy"
            );
        }
        Ok(Acceptor {
            config: s2n::Config::new()?,
            store,
            mode: cfg.tls,
        })
    }

    /// Serve the start of a connection accepted on the port, whose
    /// generated PSKs are `generated`. Safe to drop at any await point:
    /// the TLS state goes with the future.
    ///
    /// `Ok(None)`: an ICReq on a port that also takes plaintext; the
    /// bytes are still in the socket. `Ok(Some(..))`: a TLS handshake
    /// completed and the socket now does kTLS in both directions.
    /// `Err`: the caller closes the connection by dropping the stream;
    /// nothing was sent beyond the TLS handshake itself.
    pub(crate) async fn accept(
        &self,
        stream: &TcpStream,
        generated: &Arc<GeneratedPsks>,
    ) -> io::Result<Option<TlsPeer>> {
        let conn = match first::peek(stream).await? {
            FirstBytes::Icreq if self.mode == TlsMode::TlsOrPlain => return Ok(None),
            // Left unread, so the close is a reset, as nvmet's is.
            FirstBytes::Icreq => {
                return Err(io::Error::new(
                    io::ErrorKind::ConnectionRefused,
                    "a plaintext ICReq on a TLS-only port (treq 'required')",
                ));
            }
            // nvmet resets such a client too; the TLS library
            // would wait out the deadline on it.
            FirstBytes::Other => {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    "the first bytes are neither a TLS ClientHello nor an ICReq",
                ));
            }
            FirstBytes::ClientHello => {
                let psks = s2n::Psks {
                    store: Arc::clone(&self.store),
                    generated: Arc::clone(generated),
                };
                let mut conn = s2n::Connection::new(&self.config, psks, stream)?;
                conn.negotiate(stream).await?;
                conn
            }
        };
        let identity = conn.identity()?;
        // Only an identity that parsed was given a PSK.
        let parsed = PskIdentity::parse(&identity)
            .map_err(|e| io::Error::other(format!("negotiated PSK identity: {e}")))?;
        let peer = TlsPeer {
            hostnqn: parsed.hostnqn.to_owned(),
            // Parsed, so printable ASCII.
            generated_identity: parsed
                .generated
                .then(|| String::from_utf8_lossy(&identity).into_owned()),
        };
        let cipher = conn.cipher();
        conn.into_ktls()
            .map_err(|e| io::Error::other(format!("TLS handshake done, but no kTLS: {e}")))?;
        // An optimization only: without it the kernel copies each
        // record once more.
        if let Err(e) = ktls::expect_no_pad(stream.as_raw_fd()) {
            tracing::debug!("TLS_RX_EXPECT_NO_PAD not set: {e}");
        }
        tracing::debug!(
            identity = %tls_psk::logged(&identity),
            %cipher,
            "TLS handshake complete; kTLS on for send and receive",
        );
        Ok(Some(peer))
    }
}
