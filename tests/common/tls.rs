//! A TLS 1.3 PSK client for the wire tests: s2n-tls's safe client API
//! over a blocking socket. The record layer is s2n's, in user space,
//! so it checks the target's kernel TLS from the other side.

use std::ffi::{c_int, c_void};
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream};
use std::os::fd::{AsRawFd, RawFd};
use std::task::Poll;
use std::time::Duration;

use s2n_tls::config::Config;
use s2n_tls::connection::Connection;
use s2n_tls::enums::{Blinding, PskHmac};
use s2n_tls::error::{Error, ErrorType};
use s2n_tls::psk::Psk;
use s2n_tls::security::Policy;

/// The hash of a PSK: the `<hh>` of its identity.
#[derive(Clone, Copy, Debug)]
pub enum Hash {
    Sha256,
    Sha384,
}

/// The PSK a client offers.
#[derive(Clone, Copy)]
pub struct ClientPsk<'a> {
    pub identity: &'a str,
    pub key: &'a [u8],
    pub hash: Hash,
}

/// A client policy whose key shares include one the target's policy
/// takes: no HelloRetryRequest. It also offers a ChaCha20 suite and
/// TLS 1.2, neither of which the target has.
pub const POLICY: &str = "default_tls13";
/// A client policy whose only key share (x25519) the target's policy
/// does not take: the target answers with a HelloRetryRequest.
pub const POLICY_RETRY: &str = "AWS-CRT-SDK-TLSv1.3";

/// How long a read waits for the target before the test fails.
const READ_TIMEOUT: Duration = Duration::from_secs(60);

/// Why [`TlsStream::connect`] failed.
#[derive(Debug)]
pub enum ConnectError {
    /// The target closed or reset the connection without a TLS alert.
    Closed(String),
    /// Anything else, a TLS alert from the target included.
    Other(String),
}

/// A TLS session over a TCP socket.
pub struct TlsStream {
    // Dropped first: it holds a pointer to `fd`.
    conn: Connection,
    /// The socket's fd, boxed so that its address outlives a move of
    /// the `TlsStream`: it is the context of s2n's I/O callbacks.
    _fd: Box<RawFd>,
    socket: TcpStream,
}

// s2n reads and writes the socket through these. The context points
// at the socket's fd, which `TlsStream` keeps at a fixed address.
unsafe extern "C" fn recv_cb(ctx: *mut c_void, buf: *mut u8, len: u32) -> c_int {
    // SAFETY: `ctx` is the `RawFd` boxed in the `TlsStream` that owns
    // this connection; s2n passes a buffer of `len` bytes.
    let n = unsafe { libc::read(*ctx.cast::<RawFd>(), buf.cast(), len as usize) };
    // s2n asks for far less than `c_int::MAX` at a time.
    c_int::try_from(n).unwrap_or(-1)
}

unsafe extern "C" fn send_cb(ctx: *mut c_void, buf: *const u8, len: u32) -> c_int {
    // SAFETY: as recv_cb. MSG_NOSIGNAL: a closed peer is an error, not
    // a SIGPIPE.
    let n = unsafe {
        libc::send(
            *ctx.cast::<RawFd>(),
            buf.cast(),
            len as usize,
            libc::MSG_NOSIGNAL,
        )
    };
    c_int::try_from(n).unwrap_or(-1)
}

fn io_error(e: Error) -> io::Error {
    io::Error::other(format!("s2n {}: {e}", e.name()))
}

impl TlsStream {
    /// Connect to `addr` and do the TLS 1.3 handshake, offering `psk`
    /// under the s2n security policy `policy`.
    pub fn connect(
        addr: SocketAddr,
        psk: ClientPsk<'_>,
        policy: &str,
    ) -> Result<TlsStream, ConnectError> {
        let socket = TcpStream::connect(addr).unwrap();
        socket.set_nodelay(true).unwrap();
        TlsStream::connect_on(socket, psk, policy)
    }

    /// The handshake of [`TlsStream::connect`] on a connected socket.
    pub fn connect_on(
        socket: TcpStream,
        psk: ClientPsk<'_>,
        policy: &str,
    ) -> Result<TlsStream, ConnectError> {
        socket.set_read_timeout(Some(READ_TIMEOUT)).unwrap();
        let mut config = Config::builder();
        config
            .set_security_policy(&Policy::from_version(policy).unwrap())
            .unwrap();
        // Declared before the connection, so dropped after it on every
        // path out of this function.
        let mut fd = Box::new(socket.as_raw_fd());
        let mut conn = Connection::new_client();
        conn.set_config(config.build().unwrap()).unwrap();
        // The default sleeps 10 to 30 s after a failed handshake.
        conn.set_blinding(Blinding::SelfService).unwrap();
        let mut offered = Psk::builder().unwrap();
        offered.set_identity(psk.identity.as_bytes()).unwrap();
        offered.set_secret(psk.key).unwrap();
        offered
            .set_hmac(match psk.hash {
                Hash::Sha256 => PskHmac::SHA256,
                Hash::Sha384 => PskHmac::SHA384,
            })
            .unwrap();
        conn.append_psk(&offered.build().unwrap()).unwrap();
        conn.set_receive_callback(Some(recv_cb)).unwrap();
        conn.set_send_callback(Some(send_cb)).unwrap();
        let ctx: *mut RawFd = &raw mut *fd;
        // SAFETY: the context is the boxed fd, which lives at that
        // address for as long as the connection: both end up in the
        // `TlsStream`, whose fields drop the connection first, or both
        // are dropped here, in the same order.
        unsafe {
            conn.set_receive_context(ctx.cast()).unwrap();
            conn.set_send_context(ctx.cast()).unwrap();
        }
        match conn.poll_negotiate() {
            Poll::Ready(Ok(_)) => Ok(TlsStream {
                conn,
                _fd: fd,
                socket,
            }),
            Poll::Ready(Err(e)) => {
                let text = format!("{} ({e})", e.name());
                Err(match e.kind() {
                    ErrorType::ConnectionClosed | ErrorType::IOError => ConnectError::Closed(text),
                    _ => ConnectError::Other(text),
                })
            }
            Poll::Pending => Err(ConnectError::Other(format!(
                "no answer from the target in {READ_TIMEOUT:?}"
            ))),
        }
    }

    /// s2n's name of the handshake that ran, e.g.
    /// `NEGOTIATED|FULL_HANDSHAKE|HELLO_RETRY_REQUEST`.
    pub fn handshake_type(&self) -> String {
        self.conn.handshake_type().unwrap().to_owned()
    }

    /// The negotiated cipher suite, by its IANA name.
    pub fn cipher_suite(&self) -> String {
        self.conn.cipher_suite().unwrap().to_owned()
    }

    /// Send a close_notify alert, and nothing else.
    pub fn send_close_notify(&mut self) {
        match self.conn.poll_shutdown_send() {
            Poll::Ready(Ok(_)) => {}
            other => panic!("close_notify not sent: {:?}", other.map(|r| r.map(|_| ()))),
        }
    }

    /// The TCP socket under the session.
    pub fn socket(&mut self) -> &mut TcpStream {
        &mut self.socket
    }
}

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self.conn.poll_recv(buf) {
            Poll::Ready(Ok(n)) => Ok(n),
            // The target closes without a close_notify, as nvmet does.
            Poll::Ready(Err(e)) if e.kind() == ErrorType::ConnectionClosed => Ok(0),
            Poll::Ready(Err(e)) => Err(io_error(e)),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self.conn.poll_send(buf) {
            Poll::Ready(Ok(n)) => Ok(n),
            Poll::Ready(Err(e)) => Err(io_error(e)),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self.conn.poll_flush() {
            Poll::Ready(Ok(_)) => Ok(()),
            Poll::Ready(Err(e)) => Err(io_error(e)),
            Poll::Pending => Err(io::ErrorKind::WouldBlock.into()),
        }
    }
}
