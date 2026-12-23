//! NVMe/TCP implementation of the harness [`Transport`] seam: a `TcpListener`,
//! the ICReq/ICResp + first-Connect handshake, and the TCP `run_queue`. The
//! NVMe port state, control ops and qid routing are shared with the RDMA
//! transport through [`crate::target`].

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::os::fd::OwnedFd;
use std::sync::Arc;

use crate::TargetConfig;
use crate::config::{NvmeConfig, setup_deadline};
use crate::dispatch::TlsPeer;
use crate::event::CtrlEvent;
use crate::subsystem::TransportType;
use crate::target::{self, NvmePort};
use crate::tcp::connection::{ConnPermit, QueueConn, run_queue as tcp_run_queue, setup_error};
use crate::tcp::handshake::{accept_handshake, read_connect};
use iotgt::backend::AnyBackend;
use iotgt::control::server::CtlOps;
use iotgt::harness::{ConnHandles, CtrlLink, OnCtx, Route, Transport};

use crate::tcp::{CONNECT_DISABLE_SQFLOW, sqsize_cap};

/// The start of a connection on a TLS port, before the ICReq exchange:
/// `Some` after a TLS handshake, with the socket switched to kTLS;
/// `None` for a connection that goes on in plaintext (any connection
/// on a plain port, and an ICReq on a TLS-or-plaintext port). An error
/// closes the connection, with no plaintext answer.
#[cfg(feature = "tls")]
async fn start_tls(stream: &tokio::net::TcpStream, port: &NvmePort) -> io::Result<Option<TlsPeer>> {
    // `build_port` gives every TLS port its acceptor, and no other
    // port one: a port without it is a plain port.
    debug_assert_eq!(port.tls.is_some(), port.tls_mode().is_tls());
    match &port.tls {
        Some(acceptor) => acceptor.accept(stream, &port.port.generated_psks).await,
        None => Ok(None),
    }
}

/// A build without the `tls` feature serves no TLS port: startup
/// refuses one (`config::check_tls_build`), and should a connection
/// reach such a port all the same, it is closed without a plaintext
/// answer.
#[cfg(not(feature = "tls"))]
async fn start_tls(
    _stream: &tokio::net::TcpStream,
    port: &NvmePort,
) -> io::Result<Option<TlsPeer>> {
    if port.tls_mode().is_tls() {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "this port asks for TLS (tsas 'tls1.3'), which this build cannot serve; \
             closing without a plaintext answer",
        ));
    }
    Ok(None)
}

/// NVMe/TCP transport: a `TcpListener`, the ICReq/ICResp + first-Connect
/// handshake, and the TCP `run_queue`.
pub struct TcpTransport;

impl Transport for TcpTransport {
    type Conn = QueueConn<AnyBackend>;
    type Raw = (tokio::net::TcpStream, SocketAddr);
    type Listener = tokio::net::TcpListener;
    type Config = NvmeConfig;
    type Port = NvmePort;
    type Event = CtrlEvent;
    const OWNER_KEY: &'static str = "cntlid";

    fn peer(raw: &Self::Raw) -> String {
        raw.1.to_string()
    }

    async fn bind(cfg: &TargetConfig) -> io::Result<(Self::Listener, SocketAddr)> {
        let listener = tokio::net::TcpListener::bind(cfg.listen).await?;
        let local = listener.local_addr()?;
        Ok((listener, local))
    }

    async fn accept(listener: &Self::Listener) -> io::Result<Self::Raw> {
        listener.accept().await
    }

    fn build_port(cfg: &TargetConfig, bound: SocketAddr) -> io::Result<Arc<NvmePort>> {
        // The startup checks of a TLS port, and what it serves TLS
        // with: before the namespaces are opened, and before the first
        // accept.
        #[cfg(feature = "tls")]
        let tls = cfg
            .proto
            .tls
            .is_tls()
            .then(|| crate::tcp::tls::Acceptor::new(&cfg.proto))
            .transpose()?;
        #[allow(unused_mut)]
        let mut port = target::build_port(cfg, bound, TransportType::Tcp)?;
        #[cfg(feature = "tls")]
        {
            port.tls = tls;
        }
        Ok(Arc::new(port))
    }

    fn ctl_ops(
        port: &Arc<NvmePort>,
        notify: Box<dyn Fn(CtrlEvent) + Send + Sync>,
        io_thread_groups: &[String],
    ) -> Box<dyn CtlOps> {
        target::ctl_ops(port, notify, io_thread_groups)
    }

    async fn handshake(
        raw: Self::Raw,
        cfg: Arc<TargetConfig>,
        port: Arc<NvmePort>,
        permit: ConnPermit,
    ) -> io::Result<(Route, Self::Conn)> {
        // Two limits, both from the accept: `icreq_timeout` for the TLS
        // handshake and the ICReq, below, and `cfg.handshake_timeout` for the
        // Connect too, where the harness drops this future. The
        // stream and the permit stay owned here, so both go with it.
        // Whether the Connect succeeds is known only on the queue thread,
        // which gets the same deadline for that.
        let connect_by = setup_deadline(cfg.handshake_timeout);
        let (mut stream, _peer) = raw;
        stream.set_nodelay(true)?;
        let limit = cfg.proto.icreq_timeout;
        let (tls, negotiated) = tokio::time::timeout(limit, async {
            let tls = start_tls(&stream, &port).await?;
            let negotiated = accept_handshake(
                &mut stream,
                cfg.proto.allow_hdgst,
                cfg.proto.allow_ddgst,
                crate::tcp::MAX_H2C_DATA,
            )
            .await
            // On a TLS connection an EIO of this read or the next is named.
            .map_err(|err| setup_error(tls.is_some(), err))?;
            io::Result::Ok((tls, negotiated))
        })
        .await
        .map_err(|_| {
            io::Error::new(
                io::ErrorKind::TimedOut,
                format!("no complete ICReq within {limit:?}"),
            )
        })??;
        // kTLS refuses zero-copy sends: a TLS connection uses plain
        // sends even under `--send-zc`, which the plaintext connections
        // of the same port keep.
        let send_zc = cfg.proto.send_zc && tls.is_none();
        let first = read_connect(&mut stream, negotiated)
            .await
            .map_err(|err| setup_error(tls.is_some(), err))?;
        let connect = first.connect();
        let qid = connect.qid.get();
        let entries = connect.sqsize.get() as u32 + 1;
        // Enforce the advertised queue-size limit: each slot preallocates a
        // data buffer, so an oversized queue is a memory-amplification vector a
        // hostile host could exploit by ignoring the advertised ceiling.
        let cap = sqsize_cap(qid, port.port.io_queue_size);
        if !(2..=u32::from(cap)).contains(&entries) {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "sqsize out of range",
            ));
        }
        let sqhd_disabled = connect.cattr & CONNECT_DISABLE_SQFLOW != 0;
        let std_stream = stream.into_std()?;
        let conn = QueueConn {
            fd: OwnedFd::from(std_stream),
            hdr_digest: negotiated.hdr_digest,
            data_digest: negotiated.data_digest,
            qid,
            #[allow(clippy::cast_possible_truncation)]
            sqsize: entries as u16,
            sqhd_disabled,
            send_zc,
            tls,
            connect_sqe: first.sqe,
            connect_data: first.data,
            port: Arc::clone(&port.port),
            registry: Arc::clone(&port.registry),
            connect_by,
            permit,
        };
        Ok((target::route_of(qid), conn))
    }

    fn run_queue(conn: Self::Conn, on_ctx: OnCtx<CtrlEvent>) -> impl Future<Output = ()> {
        // Adapt the harness callback: hand it the queue's stats and a
        // weak controller-event link instead of the dispatch context.
        tcp_run_queue(conn, |ctx| {
            let (alive, deliver) = ctx.ctrl_link();
            on_ctx(ConnHandles {
                stats: std::rc::Rc::clone(ctx.queue.stats()),
                events: CtrlLink { alive, deliver },
            });
        })
    }
}
