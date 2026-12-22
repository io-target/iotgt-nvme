//! Kernel TLS: the startup probe, and the receive option set after the
//! switch. The switch itself is s2n's ([`super::s2n`]).

use std::ffi::c_int;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};

/// `TLS_RX_EXPECT_NO_PAD` of `linux/tls.h`.
const TLS_RX_EXPECT_NO_PAD: c_int = 4;

/// `setsockopt(2)` with the option value `value`.
pub(super) fn setsockopt(fd: RawFd, level: c_int, name: c_int, value: &[u8]) -> io::Result<()> {
    let len = libc::socklen_t::try_from(value.len()).expect("a short option value");
    // SAFETY: the value is valid for the length passed; a bad fd or
    // option is an error return.
    let rc = unsafe { libc::setsockopt(fd, level, name, value.as_ptr().cast(), len) };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// A TCP socket with no peer.
fn unconnected_socket() -> io::Result<OwnedFd> {
    let open = |family| {
        // SAFETY: socket(2) takes no pointer.
        let fd = unsafe { libc::socket(family, libc::SOCK_STREAM | libc::SOCK_CLOEXEC, 0) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: `fd` was just opened and nothing else owns it.
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    };
    open(libc::AF_INET).or_else(|_| open(libc::AF_INET6))
}

/// What the switch of a socket with no peer to the `tls` protocol says
/// about the protocol: the kernel looks it up first (`ENOENT` when it is
/// missing), and only then refuses the socket with `ENOTCONN`
/// (`tcp_set_ulp`, then `tls_init`).
fn available(switched: io::Result<()>) -> io::Result<()> {
    match switched {
        Err(e) if e.raw_os_error() == Some(libc::ENOTCONN) => Ok(()),
        other => other,
    }
}

/// Whether this kernel can do kTLS for this process: ask for the `tls`
/// upper-layer protocol on a socket with no peer, which needs no
/// network, not even a loopback interface that is up.
/// `ENOENT` means the `tls` module is not loaded; the kernel loads it
/// on demand only for a caller with `CAP_NET_ADMIN`, so run as root
/// this probe loads it.
pub fn probe() -> io::Result<()> {
    let socket = unconnected_socket()?;
    available(setsockopt(
        socket.as_raw_fd(),
        libc::SOL_TCP,
        libc::TCP_ULP,
        b"tls",
    ))
}

/// Tell the kernel that the host sends no TLS 1.3 record padding, so
/// it decrypts each record straight into the receiver's buffer instead
/// of into a buffer of its own that it then copies.
///
/// It is safe when the host does pad after all: the kernel then
/// decrypts that record a second time, the slow way
/// (`tls_decrypt_sw()` retries without zero-copy and counts
/// `TlsDecryptRetry`); it is not an error. The Linux host sends no
/// padding (spike record 3.5). `fd` must be a socket already switched
/// to kTLS for receive.
pub fn expect_no_pad(fd: RawFd) -> io::Result<()> {
    setsockopt(fd, libc::SOL_TLS, TLS_RX_EXPECT_NO_PAD, &1u32.to_ne_bytes())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The probe answers from a socket with no peer: whether the `tls`
    /// protocol is there, whatever the state of the loopback interface.
    #[test]
    fn the_probe_tells_a_missing_protocol_from_a_socket_without_a_peer() {
        assert!(available(Err(io::Error::from_raw_os_error(libc::ENOTCONN))).is_ok());
        assert!(available(Ok(())).is_ok());
        let missing = available(Err(io::Error::from_raw_os_error(libc::ENOENT)));
        assert_eq!(missing.unwrap_err().raw_os_error(), Some(libc::ENOENT));
        // On this machine, one of the two.
        if let Err(e) = probe() {
            assert_eq!(e.raw_os_error(), Some(libc::ENOENT), "{e}");
        }
    }
}
