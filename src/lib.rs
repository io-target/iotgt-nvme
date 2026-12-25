//! The NVMe target on the `iotgt` library: the sans-IO protocol codec,
//! the target model, command execution, the NVMe/TCP and NVMe/RDMA
//! transports, and the modules the `iotgt-nvme` binary is built from.
//!
//! The codec modules — [`spec`], [`pdu`], [`identify`], [`fabrics`],
//! [`status`], [`digest`], [`auth`], [`tls_psk`], [`ana`] — are NVMe wire structures
//! as `repr(C)` zerocopy types, an incremental PDU decoder/encoder operating
//! purely on byte slices, CRC32C digest helpers, the ANA log builder, and the parsers of what a
//! TLS port reads before a handshake (the first bytes, the PSK identity).
//! **They perform no IO and own no sockets**: the target data path, the control-thread handshake,
//! the integration-test client, and the decoder fuzz test all share this
//! one codec. All wire integers are little-endian per the NVMe base
//! specification.
//!
//! The execution modules — [`dispatch`], [`fabrics_exec`], [`admin`],
//! [`io`], [`controller`], [`liveness`], [`concat`] — are the transport-independent
//! NVMe target: admin/IO command handling, the CC/CSTS register machine
//! and controller liveness (keep-alive, TBKAS, IO queues following their
//! controller), layered on the engine (`iotgt::engine`) and the
//! structural model ([`subsystem`] tables, controller [`registry`]). They
//! mirror the role of `core.c`/`nvmet.h` in the Linux kernel nvmet target.
//!
//! The target modules — [`config`], [`nvmet`], [`target`], [`client`] —
//! are the NVMe side of the protocol-neutral `iotgt::harness`: the
//! configuration ([`NvmeConfig`](config::NvmeConfig) in the harness's
//! [`TargetConfig`]) and its nvmetcli-format loader, the port model and
//! control ops both transports share, qid → queue-thread routing, and the
//! `list`/`stat` renderers. The transports themselves are [`tcp`] and
//! `rdma` (behind the `rdma` feature).

pub mod admin;
pub mod ana;
pub mod auth;
pub(crate) mod auth_exec;
pub mod client;
pub mod concat;
pub mod config;
pub mod controller;
mod ctl;
pub mod dhchap;
pub mod digest;
pub mod dispatch;
pub mod event;
pub mod fabrics;
pub mod fabrics_exec;
pub mod ffdhe;
pub mod identify;
pub mod io;
pub mod liveness;
pub mod nvmet;
pub(crate) mod offload;
pub mod pdu;
#[cfg(feature = "rdma")]
pub mod rdma;
pub mod registry;
pub mod spec;
pub mod sqhd;
pub mod status;
pub mod subsystem;
pub mod target;
pub mod tcp;
#[cfg(test)]
mod testutil;
pub mod tls_psk;

/// Hooks for this package's integration tests; not part of the API.
#[doc(hidden)]
pub mod testing {
    pub use crate::offload::{PoolBlock, block_pool};

    /// A TLS port without a kernel keyring: the hooks go into
    /// `NvmeConfig::tls_hooks` before the target is spawned.
    #[cfg(feature = "tls")]
    pub mod tls {
        pub use crate::tcp::tls::Hooks;
        pub use crate::tcp::tls::ktls::probe as ktls_probe;
        pub use crate::tcp::tls::psk::{MemoryPskStore, Psk, PskStore};
    }
}

pub use config::TargetConfig;

/// Maximum data transfer size (MDTS): 2^5 x 4 KiB pages = 128 KiB,
/// matching the `mdts = 5` we advertise. Read/write transfers are
/// validated against this.
pub const MDTS_BYTES: u32 = iotgt::engine::pool::MAX_TRANSFER_BYTES;

/// Cap on admin-command response data staged in a slot (identify/log
/// pages). The admin pool is sized `depth × ADMIN_DATA_MAX` so admin
/// leases never block.
pub const ADMIN_DATA_MAX: usize = 8 * 1024;

/// In-capsule data the RDMA transport advertises via IOCCSZ (one page,
/// matching nvmet-rdma's default `inline_data_size`): the host then embeds
/// write payloads up to this size in the command capsule itself, sparing the
/// target a per-write RDMA READ round trip. Must match the RDMA transport's
/// RECV capsule sizing.
pub const RDMA_INLINE_DATA_SIZE: u32 = 4096;

/// In-capsule data we advertise via IOCCSZ (16 KiB, nvmet's default).
pub const INLINE_DATA_SIZE: u32 = 16 * 1024;

/// AEC bit: namespace-attribute-changed notices.
pub const AEN_CFG_NS_ATTR: u32 = 1 << 8;

/// AEC bit: ANA change notices.
pub const AEN_CFG_ANA_CHANGE: u32 = 1 << 11;
