//! TLS 1.3 with a PSK on an NVMe/TCP port: reading a connection's
//! first bytes ([`first`]). What they are, and the PSK identity a host
//! offers, is told by the codec module [`crate::tls_psk`].

pub mod first;
