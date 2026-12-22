//! NVMe/RDMA transport for the iotgt target (RoCE / InfiniBand via ibverbs):
//! discovery + connect + read/write over RC queue pairs, with the host's keyed
//! SGL driving target-issued RDMA READ (write data) / RDMA WRITE (read data),
//! running on the shared [`iotgt::harness`] queue-thread pool. The
//! protocol-neutral verbs/CM layer (CM channel, identifiers and listener,
//! reactor-driven CQ reaping, work-request helpers and stats) is
//! [`iotgt::rdma`]; this module owns the NVMe-specific pieces — the CM
//! private data (`cmproto`) and the admission rule over it (`admit`), the
//! keyed SGL (`sgl`), the command flow (`flow`), the per-queue verbs resources
//! and reap loop (`target`) — and plugs them into the harness (`transport`).

pub mod admit;
pub mod cmproto;
// The verbs-free command flow behind the reap loop (`target::RdmaQueue`).
mod flow;
pub mod sgl;
pub mod target;
pub mod transport;
// The NVMe-flavored RDMA-CM loopback gate for `iotgt::rdma::cm`.
#[cfg(test)]
mod cm_tests;

use std::io;
use std::net::SocketAddr;

use crate::TargetConfig;

/// Start an NVMe/RDMA target's control thread; returns the bound address.
/// Runs until the process exits.
///
/// RDMA has no receive ring, so `recv_buf_bytes` is forced to 0 (a nonzero
/// value would also flip file backends to O_DIRECT).
pub fn spawn_target(mut config: TargetConfig) -> io::Result<SocketAddr> {
    if config.proto.tls.is_tls() {
        return Err(io::Error::other(
            "TLS applies only to NVMe/TCP ports, not to RDMA",
        ));
    }
    config.proto.recv_buf_bytes = 0;
    iotgt::harness::spawn::<transport::RdmaTransport>(config)
}

#[cfg(test)]
mod tests {
    use crate::subsystem::TlsMode;

    /// TLS is an NVMe/TCP setting. A config that asks for it must not
    /// be served over RDMA as if nothing had been asked.
    #[test]
    fn a_tls_port_is_refused_on_rdma() {
        for mode in [TlsMode::TlsOnly, TlsMode::TlsOrPlain] {
            let mut config = crate::config::single_memory("nqn.2026-06.io.iotgt:test", 8);
            config.listen = "127.0.0.1:0".parse().unwrap();
            config.proto.tls = mode;
            let err = super::spawn_target(config).expect_err("started");
            assert!(err.to_string().contains("TLS"), "{err}");
        }
    }
}
