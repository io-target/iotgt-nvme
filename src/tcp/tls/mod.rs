//! TLS 1.3 with a PSK on an NVMe/TCP port: reading a connection's
//! first bytes ([`first`]), and where the key of the PSK identity a
//! host offers comes from ([`psk`]; the kernel keyring in
//! [`keyring`]). What the first bytes are, and the identity, is told
//! by the codec module [`crate::tls_psk`].

pub mod first;
pub mod keyring;
pub mod psk;
