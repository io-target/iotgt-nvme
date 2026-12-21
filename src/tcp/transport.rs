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
use crate::config::NvmeConfig;
use crate::event::CtrlEvent;
use crate::subsystem::TransportType;
use crate::target::{self, NvmePort};
use crate::tcp::connection::{ConnPermit, QueueConn, run_queue as tcp_run_queue};
use crate::tcp::handshake::{accept_handshake, read_connect};
use iotgt::backend::AnyBackend;
use iotgt::control::server::CtlOps;
use iotgt::harness::{ConnHandles, CtrlLink, OnCtx, Route, Transport};

use crate::tcp::{CONNECT_DISABLE_SQFLOW, sqsize_cap};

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
        target::build_port(cfg, bound, TransportType::Tcp)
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
        let (mut stream, _peer) = raw;
        stream.set_nodelay(true)?;
        // TLS spike (issue #18): with IOTGT_TLS_SPIKE set the port is
        // TLS-only. After the handshake the socket is switched to kTLS and
        // the s2n connection freed; the ICReq exchange, the Connect and
        // the queue thread then run on the kTLS socket as on plain TCP.
        // Issue #19: the first 8 bytes decide, before s2n sees the socket.
        // An ICReq is refused at once on a TLS-only port and goes on in
        // plaintext on a TLS-or-plaintext port (IOTGT_TLS_SPIKE_MODE).
        // Issue #20: IOTGT_TLS_SPIKE_ZC=tls-off keeps `--send-zc` for the
        // plaintext connections of the port and turns it off for a TLS one.
        #[allow(unused_mut)]
        let mut send_zc = cfg.proto.send_zc;
        #[cfg(feature = "tls")]
        if let Some(mech) = crate::tcp::tls_spike::mechanism() {
            use crate::tcp::tls_spike::{self, First};
            match tls_spike::first_bytes(&stream).await? {
                First::Icreq if tls_spike::optional() => {}
                First::Icreq => return Err(tls_spike::refuse_plaintext(&stream)),
                First::ClientHello | First::Other => {
                    let session = tls_spike::accept(&stream, mech).await?;
                    tls_spike::ktls_switch(&stream, session).await?;
                    if tls_spike::zc_off_for_tls() {
                        send_zc = false;
                    }
                }
            }
        }
        let negotiated = accept_handshake(
            &mut stream,
            cfg.proto.allow_hdgst,
            cfg.proto.allow_ddgst,
            crate::tcp::MAX_H2C_DATA,
        )
        .await?;
        let first = read_connect(&mut stream, negotiated).await?;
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
            connect_sqe: first.sqe,
            connect_data: first.data,
            port: Arc::clone(&port.port),
            registry: Arc::clone(&port.registry),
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
                stats: std::rc::Rc::clone(&ctx.queue.stats),
                events: CtrlLink { alive, deliver },
            });
        })
    }
}
