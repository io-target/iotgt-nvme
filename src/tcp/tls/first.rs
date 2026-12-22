//! What a new connection on a TLS port starts with: an NVMe/TCP ICReq
//! or a TLS ClientHello, told apart by the first 8 bytes (the size of
//! the NVMe/TCP common header), which stay in the socket.

use std::io;
use std::os::fd::AsRawFd;

use tokio::io::Interest;
use tokio::net::TcpStream;

use crate::tls_psk::{FIRST_BYTES, FirstBytes, classify};

/// [`FIRST_BYTES`] as the `SO_RCVLOWAT` value.
const FIRST_BYTES_LOWAT: libc::c_int = 8;
const _: () = assert!(FIRST_BYTES_LOWAT as usize == FIRST_BYTES);

fn set_rcvlowat(stream: &TcpStream, bytes: libc::c_int) -> io::Result<()> {
    // SAFETY: the fd is the stream's open socket, and SO_RCVLOWAT takes
    // one int, passed with its size.
    let rc = unsafe {
        libc::setsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_RCVLOWAT,
            (&raw const bytes).cast(),
            libc::socklen_t::try_from(size_of::<libc::c_int>()).expect("an int's size"),
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

/// True when the peer has closed or reset: nothing more will arrive.
fn peer_closed(stream: &TcpStream) -> bool {
    let mut poll = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLRDHUP,
        revents: 0,
    };
    // SAFETY: one valid pollfd and a zero timeout.
    let ready = unsafe { libc::poll(&raw mut poll, 1, 0) };
    ready > 0 && poll.revents & (libc::POLLRDHUP | libc::POLLHUP | libc::POLLERR) != 0
}

/// Wait for the first 8 bytes of the connection and say what they are.
/// The bytes stay in the socket, for the ICReq exchange or the TLS
/// library to read.
///
/// With `SO_RCVLOWAT` at 8 the socket turns readable only once 8 bytes
/// are there or the peer has closed, so a short first segment costs no
/// wakeups. A peer that closes before 8 bytes is an error. There is no
/// timeout here: the caller bounds the wait.
pub async fn peek(stream: &TcpStream) -> io::Result<FirstBytes> {
    let mut first = [0u8; FIRST_BYTES];
    set_rcvlowat(stream, FIRST_BYTES_LOWAT)?;
    loop {
        stream.readable().await?;
        let got = stream.try_io(Interest::READABLE, || {
            // SAFETY: the fd is the stream's open socket; the buffer is
            // valid for the 8 bytes asked for.
            let n = unsafe {
                libc::recv(
                    stream.as_raw_fd(),
                    first.as_mut_ptr().cast(),
                    first.len(),
                    libc::MSG_PEEK | libc::MSG_DONTWAIT,
                )
            };
            match usize::try_from(n) {
                Err(_) => Err(io::Error::last_os_error()),
                Ok(n) if n == FIRST_BYTES || n == 0 || peer_closed(stream) => Ok(n),
                // Not there yet: clear the readiness and wait.
                Ok(_) => Err(io::ErrorKind::WouldBlock.into()),
            }
        });
        match got {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
            Ok(n) if n < FIRST_BYTES => {
                return Err(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    format!("the peer closed after {n} bytes"),
                ));
            }
            Ok(_) => break,
        }
    }
    set_rcvlowat(stream, 1)?;
    Ok(classify(&first))
}
