//! Shared raw NVMe/TCP test client (sans-io codec underneath).
#![allow(dead_code)]

use std::io::{Read, Write};
use std::net::TcpStream;
use std::time::Duration;

use iotgt_nvme::fabrics::{AuthCommand, ConnectCommand, ConnectData, fctype};
use iotgt_nvme::ffdhe::{DhGroup, DhKeyPair};
use iotgt_nvme::pdu::{self, DecodedPdu, PduDecoder, PduKind};
use iotgt_nvme::{auth, dhchap, digest, spec, status};
use zerocopy::{FromBytes, FromZeros, IntoBytes};

pub const NQN: &str = "nqn.2026-06.io.iotgt:test";
pub const HOSTNQN: &str = "nqn.2014-08.org.nvmexpress:uuid:0a0a0a0a-1111-2222-3333-444444444444";

#[cfg(feature = "tls")]
pub mod tls;

/// One `read`, retried when interrupted. Starting a target probes io_uring
/// on the calling thread, and the kernel's cleanup of that ring can interrupt
/// the thread's next blocking read. A test that takes an error for a closed
/// connection would then pass on one that is open.
pub fn read_some(stream: &mut impl Read, buf: &mut [u8]) -> std::io::Result<usize> {
    loop {
        match stream.read(buf) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {}
            done => return done,
        }
    }
}

/// What a [`Client`] talks over: the TCP socket itself, or a TLS
/// session on it.
pub enum Wire {
    Plain(TcpStream),
    #[cfg(feature = "tls")]
    Tls(tls::TlsStream),
}

impl Wire {
    /// The TCP socket, under TLS or not.
    pub fn socket(&mut self) -> &mut TcpStream {
        match self {
            Wire::Plain(stream) => stream,
            #[cfg(feature = "tls")]
            Wire::Tls(tls) => tls.socket(),
        }
    }
}

impl Read for Wire {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        match self {
            Wire::Plain(stream) => stream.read(buf),
            #[cfg(feature = "tls")]
            Wire::Tls(tls) => tls.read(buf),
        }
    }
}

impl Write for Wire {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        match self {
            Wire::Plain(stream) => stream.write(buf),
            #[cfg(feature = "tls")]
            Wire::Tls(tls) => tls.write(buf),
        }
    }

    fn flush(&mut self) -> std::io::Result<()> {
        match self {
            Wire::Plain(stream) => stream.flush(),
            #[cfg(feature = "tls")]
            Wire::Tls(tls) => tls.flush(),
        }
    }
}

pub struct Client {
    stream: Wire,
    hdgst: bool,
    ddgst: bool,
}

impl Client {
    pub fn handshake(addr: std::net::SocketAddr, hdgst: bool, ddgst: bool) -> Client {
        let stream = TcpStream::connect(addr).unwrap();
        // Segmentation-sensitive tests rely on each write hitting the
        // wire immediately (the target side sets nodelay already).
        stream.set_nodelay(true).unwrap();
        Client::handshake_on(Wire::Plain(stream), hdgst, ddgst)
    }

    /// The ICReq exchange on a connection that is already set up: a
    /// TCP socket, or a TLS session after its handshake.
    pub fn handshake_on(mut stream: Wire, hdgst: bool, ddgst: bool) -> Client {
        let mut buf = [0u8; 128];
        let n = pdu::encode_icreq(&mut buf, hdgst, ddgst, 4);
        stream.write_all(&buf[..n]).unwrap();
        let mut resp = [0u8; 128];
        stream.read_exact(&mut resp).unwrap();
        let mut decoder = PduDecoder::new(false);
        decoder.feed(&resp).unwrap();
        let decoded = decoder.take().unwrap();
        let PduKind::IcResp(icresp) = decoded.kind else {
            panic!("expected ICResp")
        };
        assert_eq!(icresp.digest & pdu::DIGEST_HDGST != 0, hdgst);
        assert_eq!(icresp.digest & pdu::DIGEST_DDGST != 0, ddgst);
        Client {
            stream,
            hdgst,
            ddgst,
        }
    }

    pub fn send_capsule(&mut self, sqe: &spec::Sqe, data: &[u8]) {
        let mut frame = Vec::with_capacity(80 + data.len() + 4);
        let mut hdr = [0u8; 80];
        let n = pdu::encode_capsule_cmd(
            &mut hdr,
            sqe,
            self.hdgst,
            u32::try_from(data.len()).unwrap(),
            self.ddgst,
        );
        frame.extend_from_slice(&hdr[..n]);
        frame.extend_from_slice(data);
        if self.ddgst && !data.is_empty() {
            frame.extend_from_slice(&digest::crc32c(data).to_le_bytes());
        }
        self.stream.write_all(&frame).unwrap();
    }

    pub fn send_h2c_data(&mut self, cid: u16, ttag: u16, offset: u32, data: &[u8], last: bool) {
        let mut hdr = [0u8; 32];
        let n = pdu::encode_h2c_data(
            &mut hdr,
            cid,
            ttag,
            offset,
            u32::try_from(data.len()).unwrap(),
            last,
            self.hdgst,
            self.ddgst,
        );
        self.stream.write_all(&hdr[..n]).unwrap();
        self.stream.write_all(data).unwrap();
        if self.ddgst {
            self.stream
                .write_all(&digest::crc32c(data).to_le_bytes())
                .unwrap();
        }
    }

    /// Send an H2CData PDU with controlled wire segmentation: the
    /// header is written (and pushed — nodelay) alone, then the payload
    /// in `chunks`-sized pieces (any remainder as one final chunk),
    /// sleeping `inter_chunk_delay` before each payload write so the
    /// target observes the segmentation. The DDGST trailer (when the
    /// connection negotiated data digests) follows the last chunk.
    #[allow(clippy::too_many_arguments)]
    pub fn send_h2c_data_fragmented(
        &mut self,
        cid: u16,
        ttag: u16,
        offset: u32,
        data: &[u8],
        last: bool,
        chunks: &[usize],
        inter_chunk_delay: Duration,
    ) {
        self.send_h2c_data_chunked(
            cid,
            ttag,
            offset,
            data,
            last,
            chunks,
            inter_chunk_delay,
            false,
        );
    }

    /// [`Client::send_h2c_data_fragmented`] with the DDGST trailer
    /// bit-flipped (digest connections only): the payload bytes are
    /// intact, the digest is wrong.
    #[allow(clippy::too_many_arguments)]
    pub fn send_h2c_data_fragmented_bad_ddgst(
        &mut self,
        cid: u16,
        ttag: u16,
        offset: u32,
        data: &[u8],
        last: bool,
        chunks: &[usize],
        inter_chunk_delay: Duration,
    ) {
        assert!(self.ddgst, "corrupting a DDGST needs a ddgst connection");
        self.send_h2c_data_chunked(
            cid,
            ttag,
            offset,
            data,
            last,
            chunks,
            inter_chunk_delay,
            true,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn send_h2c_data_chunked(
        &mut self,
        cid: u16,
        ttag: u16,
        offset: u32,
        data: &[u8],
        last: bool,
        chunks: &[usize],
        inter_chunk_delay: Duration,
        corrupt_ddgst: bool,
    ) {
        let mut hdr = [0u8; 32];
        let n = pdu::encode_h2c_data(
            &mut hdr,
            cid,
            ttag,
            offset,
            u32::try_from(data.len()).unwrap(),
            last,
            self.hdgst,
            self.ddgst,
        );
        self.stream.write_all(&hdr[..n]).unwrap();
        let mut sent = 0;
        for &chunk in chunks {
            if sent >= data.len() {
                break;
            }
            std::thread::sleep(inter_chunk_delay);
            let end = (sent + chunk).min(data.len());
            self.stream.write_all(&data[sent..end]).unwrap();
            sent = end;
        }
        if sent < data.len() {
            std::thread::sleep(inter_chunk_delay);
            self.stream.write_all(&data[sent..]).unwrap();
        }
        if self.ddgst {
            let mut crc = digest::crc32c(data);
            if corrupt_ddgst {
                crc ^= 0xFFFF_FFFF;
            }
            self.stream.write_all(&crc.to_le_bytes()).unwrap();
        }
    }

    /// Send an H2CData PDU as one buffer in a single write (header +
    /// payload + digest), so the whole payload arrives in the target's
    /// connection buffer together with the header.
    pub fn send_h2c_data_one_write(
        &mut self,
        cid: u16,
        ttag: u16,
        offset: u32,
        data: &[u8],
        last: bool,
    ) {
        let mut frame = Vec::with_capacity(32 + data.len() + 4);
        let mut hdr = [0u8; 32];
        let n = pdu::encode_h2c_data(
            &mut hdr,
            cid,
            ttag,
            offset,
            u32::try_from(data.len()).unwrap(),
            last,
            self.hdgst,
            self.ddgst,
        );
        frame.extend_from_slice(&hdr[..n]);
        frame.extend_from_slice(data);
        if self.ddgst {
            frame.extend_from_slice(&digest::crc32c(data).to_le_bytes());
        }
        self.stream.write_all(&frame).unwrap();
    }

    /// Read one PDU (header + payload), verifying digests.
    pub fn recv_pdu(&mut self) -> (DecodedPdu, Vec<u8>) {
        let mut decoder = PduDecoder::new(self.hdgst);
        let mut byte = [0u8; 1];
        loop {
            self.stream.read_exact(&mut byte).unwrap();
            decoder.feed(&byte).unwrap();
            if decoder.is_complete() {
                break;
            }
        }
        let decoded = decoder.take().unwrap();
        let mut payload = vec![0u8; decoded.data_len as usize];
        self.stream.read_exact(&mut payload).unwrap();
        if decoded.ddgst {
            let mut crc = [0u8; 4];
            self.stream.read_exact(&mut crc).unwrap();
            assert_eq!(
                u32::from_le_bytes(crc),
                digest::crc32c(&payload),
                "C2H DDGST"
            );
        }
        (decoded, payload)
    }

    pub fn recv_response(&mut self) -> spec::Cqe {
        let (decoded, _) = self.recv_pdu();
        let PduKind::CapsuleResp(cqe) = decoded.kind else {
            panic!("expected response capsule, got {:?}", decoded.kind);
        };
        cqe
    }

    /// Reads until the target closes the connection (EOF or reset): true.
    /// False if it is still open after `limit`. Data that arrives meanwhile
    /// is discarded.
    pub fn closed_within(&mut self, limit: Duration) -> bool {
        let end = std::time::Instant::now() + limit;
        let mut buf = [0u8; 4096];
        loop {
            let left = end.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return false;
            }
            self.stream.socket().set_read_timeout(Some(left)).unwrap();
            match read_some(&mut self.stream, &mut buf) {
                Ok(0) => return true,
                Ok(_) => {}
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    return false;
                }
                Err(_) => return true,
            }
        }
    }

    /// Keep Alive on the admin queue; the completion's status without the
    /// phase bit.
    pub fn keep_alive(&mut self, cid: u16) -> u16 {
        let mut sqe = spec::Sqe::zeroed();
        sqe.opcode = spec::admin_opcode::KEEP_ALIVE;
        sqe.cid.set(cid);
        self.send_capsule(&sqe, &[]);
        self.recv_response().status.get() >> 1
    }

    /// The TLS session this client talks over. Panics on a plaintext
    /// client.
    #[cfg(feature = "tls")]
    pub fn tls(&mut self) -> &mut tls::TlsStream {
        match &mut self.stream {
            Wire::Tls(tls) => tls,
            Wire::Plain(_) => panic!("not a TLS client"),
        }
    }

    /// Raw stream access (abuse tests): the TCP socket, which under
    /// TLS carries records, not PDUs.
    pub fn stream(&mut self) -> &mut TcpStream {
        self.stream.socket()
    }

    pub fn connect(&mut self, qid: u16, sqsize: u16, cntlid: u16, cid: u16) -> u16 {
        let kato = if qid == 0 { 60_000 } else { 0 };
        self.connect_with_kato(qid, sqsize, cntlid, cid, kato)
    }

    pub fn connect_with_kato(
        &mut self,
        qid: u16,
        sqsize: u16,
        cntlid: u16,
        cid: u16,
        kato: u32,
    ) -> u16 {
        self.connect_nqn_with_kato(NQN, qid, sqsize, cntlid, cid, kato)
    }

    /// Connect to subsystem `nqn` with the default keep-alive.
    pub fn connect_nqn(&mut self, nqn: &str, qid: u16, sqsize: u16, cntlid: u16, cid: u16) -> u16 {
        let kato = if qid == 0 { 60_000 } else { 0 };
        self.connect_nqn_with_kato(nqn, qid, sqsize, cntlid, cid, kato)
    }

    fn connect_nqn_with_kato(
        &mut self,
        nqn: &str,
        qid: u16,
        sqsize: u16,
        cntlid: u16,
        cid: u16,
        kato: u32,
    ) -> u16 {
        let mut cmd: ConnectCommand = FromZeros::new_zeroed();
        cmd.opcode = spec::admin_opcode::FABRICS;
        cmd.fctype = fctype::CONNECT;
        cmd.cid.set(cid);
        cmd.qid.set(qid);
        cmd.sqsize.set(sqsize - 1);
        cmd.kato.set(kato);
        cmd.dptr.length.set(1024);
        cmd.dptr.sgl_type = spec::sgl::TYPE_DATA_BLOCK_OFFSET;
        let mut data = ConnectData::zeroed();
        data.cntlid.set(cntlid);
        data.subsysnqn[..nqn.len()].copy_from_slice(nqn.as_bytes());
        data.hostnqn[..HOSTNQN.len()].copy_from_slice(HOSTNQN.as_bytes());
        let sqe = spec::Sqe::read_from_bytes(cmd.as_bytes()).unwrap();
        self.send_capsule(&sqe, data.as_bytes());
        let cqe = self.recv_response();
        assert_eq!(cqe.status.get() >> 1, status::SUCCESS, "connect qid {qid}");
        u16::try_from(cqe.result.get() & 0xFFFF).unwrap()
    }

    /// Property Set CC and return the (unshifted) status code.
    pub fn set_property_cc(&mut self, value: u32, cid: u16) -> u16 {
        use iotgt_nvme::fabrics::{PropertyCommand, fctype as fct, prop};
        let mut cmd: PropertyCommand = FromZeros::new_zeroed();
        cmd.opcode = spec::admin_opcode::FABRICS;
        cmd.fctype = fct::PROPERTY_SET;
        cmd.cid.set(cid);
        cmd.offset.set(prop::CC);
        cmd.value.set(u64::from(value));
        let sqe = spec::Sqe::read_from_bytes(cmd.as_bytes()).unwrap();
        self.send_capsule(&sqe, &[]);
        self.recv_response().status.get() >> 1
    }
}

/// Admin-queue Connect to `nqn` as the fixed test HOSTNQN; returns the
/// full CQE (status, and the granted cntlid in the result dword on
/// success). The connection drops on return, tearing the controller
/// down.
pub fn connect_cqe(addr: std::net::SocketAddr, nqn: &str) -> spec::Cqe {
    let mut client = Client::handshake(addr, false, false);
    let (sqe, mut data) = connect_sqe(0, 32, 0xFFFF, 1);
    data.subsysnqn = [0; 256];
    data.subsysnqn[..nqn.len()].copy_from_slice(nqn.as_bytes());
    client.send_capsule(&sqe, data.as_bytes());
    client.recv_response()
}

/// Admin-queue Connect to `nqn`; the phase-stripped CQE status only.
pub fn connect_status(addr: std::net::SocketAddr, nqn: &str) -> u16 {
    connect_cqe(addr, nqn).status.get() >> 1
}

/// A 1 MiB backing file for file-backed namespace configs.
pub fn backing_file(dir: &std::path::Path, name: &str) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::File::create(&path)
        .unwrap()
        .set_len(1 << 20)
        .unwrap();
    path
}

/// Build a Connect SQE + data capsule (for hand-driven Connect tests).
pub fn connect_sqe(qid: u16, sqsize: u16, cntlid: u16, cid: u16) -> (spec::Sqe, ConnectData) {
    let mut cmd: ConnectCommand = FromZeros::new_zeroed();
    cmd.opcode = spec::admin_opcode::FABRICS;
    cmd.fctype = fctype::CONNECT;
    cmd.cid.set(cid);
    cmd.qid.set(qid);
    cmd.sqsize.set(sqsize - 1);
    cmd.kato.set(if qid == 0 { 60_000 } else { 0 });
    cmd.dptr.length.set(1024);
    cmd.dptr.sgl_type = spec::sgl::TYPE_DATA_BLOCK_OFFSET;
    let mut data = ConnectData::zeroed();
    data.cntlid.set(cntlid);
    data.subsysnqn[..NQN.len()].copy_from_slice(NQN.as_bytes());
    data.hostnqn[..HOSTNQN.len()].copy_from_slice(HOSTNQN.as_bytes());
    let sqe = spec::Sqe::read_from_bytes(cmd.as_bytes()).unwrap();
    (sqe, data)
}

pub fn rw_sqe(
    opcode: u8,
    cid: u16,
    slba: u64,
    nlb0: u16,
    len: u32,
    transport_sgl: bool,
) -> spec::Sqe {
    let mut sqe = spec::Sqe::zeroed();
    sqe.opcode = opcode;
    sqe.flags = spec::CMD_FLAGS_SGL_METABUF;
    sqe.cid.set(cid);
    sqe.nsid.set(1);
    #[allow(clippy::cast_possible_truncation)]
    sqe.cdw10.set(slba as u32);
    sqe.cdw11.set((slba >> 32) as u32);
    sqe.cdw12.set(u32::from(nlb0));
    sqe.dptr.length.set(len);
    sqe.dptr.sgl_type = if transport_sgl {
        spec::sgl::TYPE_TRANSPORT_DATA_BLOCK
    } else {
        spec::sgl::TYPE_DATA_BLOCK_OFFSET
    };
    sqe
}

/// Get Log Page for page `lid`, `len` bytes from `offset`.
pub fn log_sqe(lid: u8, cid: u16, offset: u64, len: u32) -> spec::Sqe {
    let mut sqe = spec::Sqe::zeroed();
    sqe.opcode = spec::admin_opcode::GET_LOG_PAGE;
    sqe.flags = spec::CMD_FLAGS_SGL_METABUF;
    sqe.cid.set(cid);
    let numd = len / 4 - 1;
    sqe.cdw10.set(u32::from(lid) | (numd << 16));
    #[allow(clippy::cast_possible_truncation)]
    sqe.cdw12.set(offset as u32);
    sqe.cdw13.set(u32::try_from(offset >> 32).unwrap());
    sqe.dptr.length.set(len);
    sqe.dptr.sgl_type = spec::sgl::TYPE_TRANSPORT_DATA_BLOCK;
    sqe
}

/// Assert nothing arrives on `client` within 500 ms.
pub fn assert_silent(client: &mut Client, what: &str) {
    client
        .stream()
        .set_read_timeout(Some(Duration::from_millis(500)))
        .unwrap();
    let mut byte = [0u8; 1];
    let err = read_some(client.stream(), &mut byte)
        .expect_err(&format!("{what} must not receive an AEN"));
    assert!(
        matches!(
            err.kind(),
            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
        ),
        "{what}: {err}"
    );
    client.stream().set_read_timeout(None).unwrap();
}

/// Deterministic test payload.
pub fn pattern(len: usize, seed: u8) -> Vec<u8> {
    #[allow(clippy::cast_possible_truncation)]
    (0..len)
        .map(|i| (i as u8).wrapping_mul(31).wrapping_add(seed))
        .collect()
}

impl Client {
    /// Identify: returns the 4096-byte payload after asserting success.
    pub fn identify(&mut self, cns: u8, nsid: u32, cid: u16) -> Vec<u8> {
        let mut sqe = spec::Sqe::zeroed();
        sqe.opcode = spec::admin_opcode::IDENTIFY;
        sqe.flags = spec::CMD_FLAGS_SGL_METABUF;
        sqe.cid.set(cid);
        sqe.nsid.set(nsid);
        sqe.cdw10.set(u32::from(cns));
        sqe.dptr.length.set(4096);
        sqe.dptr.sgl_type = spec::sgl::TYPE_TRANSPORT_DATA_BLOCK;
        self.send_capsule(&sqe, &[]);
        let (decoded, payload) = self.recv_pdu();
        assert!(
            matches!(decoded.kind, PduKind::C2HData { .. }),
            "identify expects data"
        );
        let cqe = self.recv_response();
        assert_eq!(cqe.status.get() >> 1, status::SUCCESS, "identify cns {cns}");
        payload
    }

    /// Get Log Page: returns the payload (data may arrive as C2HData with
    /// SUCCESS elision — no response capsule follows).
    pub fn get_log(&mut self, sqe: &spec::Sqe) -> Vec<u8> {
        self.send_capsule(sqe, &[]);
        let (decoded, payload) = self.recv_pdu();
        let PduKind::C2HData { success, last, .. } = decoded.kind else {
            panic!("expected C2HData, got {:?}", decoded.kind);
        };
        assert!(last);
        if !success {
            let cqe = self.recv_response();
            assert_eq!(cqe.status.get() >> 1, status::SUCCESS, "get log page");
        }
        payload
    }

    /// Enable the controller (Property Set CC.EN, as the host driver
    /// does before any admin command).
    pub fn enable_controller(&mut self, cid: u16) {
        use iotgt_nvme::fabrics::{PropertyCommand, cc, prop};
        let mut cmd: PropertyCommand = FromZeros::new_zeroed();
        cmd.opcode = spec::admin_opcode::FABRICS;
        cmd.fctype = fctype::PROPERTY_SET;
        cmd.cid.set(cid);
        cmd.attrib = 0; // 4-byte property
        cmd.offset.set(prop::CC);
        cmd.value.set(u64::from(
            cc::EN | (6 << cc::IOSQES_SHIFT) | (4 << cc::IOCQES_SHIFT),
        ));
        let sqe = spec::Sqe::read_from_bytes(cmd.as_bytes()).unwrap();
        self.send_capsule(&sqe, &[]);
        let cqe = self.recv_response();
        assert_eq!(cqe.status.get() >> 1, status::SUCCESS, "enable controller");
    }

    /// Get Features for `fid` (no data phase); returns the completion.
    pub fn get_features(&mut self, fid: u8, cid: u16) -> spec::Cqe {
        let mut sqe = spec::Sqe::zeroed();
        sqe.opcode = spec::admin_opcode::GET_FEATURES;
        sqe.cid.set(cid);
        sqe.cdw10.set(u32::from(fid));
        self.send_capsule(&sqe, &[]);
        self.recv_response()
    }

    /// Set Features for `fid` with `cdw11` (no data phase); returns the
    /// completion.
    pub fn set_features(&mut self, fid: u8, cdw11: u32, cid: u16) -> spec::Cqe {
        let mut sqe = spec::Sqe::zeroed();
        sqe.opcode = spec::admin_opcode::SET_FEATURES;
        sqe.cid.set(cid);
        sqe.cdw10.set(u32::from(fid));
        sqe.cdw11.set(cdw11);
        self.send_capsule(&sqe, &[]);
        self.recv_response()
    }

    /// Post an Async Event Request (no response until an event fires).
    pub fn post_aer(&mut self, cid: u16) {
        let mut sqe = spec::Sqe::zeroed();
        sqe.opcode = spec::admin_opcode::ASYNC_EVENT;
        sqe.cid.set(cid);
        self.send_capsule(&sqe, &[]);
    }
}

/// The Task 1 DH-HMAC-CHAP test keys (`DHHC-1`, transform ids 0 to 3).
pub const KEY_XX00: &str = "DHHC-1:00:1WuZUdJlD4LK9Or8ax3HVbP0QE04UiJWTcovhEj7Wtibs87F:";
pub const KEY_XX01: &str = "DHHC-1:01:S05+q3gyOxfn44Dz8WS6C6zjMqqlG49a6qHOB3tz8pA+IePm:";
pub const KEY_XX02: &str =
    "DHHC-1:02:P4byn1Df/qngQFGBY1gDgid8wVA1Q3BvLNWgTckorBExl2duhKxVzvORGK5XMVCnDNr60w==:";
pub const KEY_XX03: &str = "DHHC-1:03:13bSioicOGVROYDC/AXiFBL9Q1ByfILWzdISP+5e6khDNzAF7Kn+/HbxDxokMODgO2by3CnnvQFrkEvTjWvhpgZAQRY=:";

/// A single-memory target whose host table is `hosts`. With `restricted`,
/// the subsystem admits only [`HOSTNQN`] and the hosts in `hosts`;
/// otherwise it admits any host.
fn table_target(
    hosts: std::collections::BTreeMap<String, std::sync::Arc<iotgt_nvme::dhchap::HostAuth>>,
    restricted: bool,
) -> std::net::SocketAddr {
    table_target_ctl(hosts, restricted, None)
}

/// [`table_target`] with a control socket at `socket`, when given.
fn table_target_ctl(
    hosts: std::collections::BTreeMap<String, std::sync::Arc<iotgt_nvme::dhchap::HostAuth>>,
    restricted: bool,
    socket: Option<std::path::PathBuf>,
) -> std::net::SocketAddr {
    let mut config = iotgt_nvme::config::single_memory(NQN, 8);
    config.listen = "127.0.0.1:0".parse().unwrap();
    config.io_threads = 1;
    let subsys = &mut config.proto.subsystems[0];
    subsys.allow_any_host = !restricted;
    if restricted {
        subsys.allowed_hosts = std::iter::once(HOSTNQN)
            .chain(hosts.keys().map(String::as_str).filter(|&h| h != HOSTNQN))
            .map(str::to_owned)
            .collect();
    }
    config.proto.hosts = std::sync::Arc::new(iotgt_nvme::subsystem::HostTable::new(hosts));
    config.control_socket = socket;
    iotgt_nvme::tcp::spawn_target(config).expect("target start")
}

/// A target where [`HOSTNQN`] must authenticate with `key` and `hash`.
pub fn auth_target(key: &str, hash: iotgt_nvme::dhchap::HashId) -> std::net::SocketAddr {
    let auth = iotgt_nvme::dhchap::HostAuth::new(key, hash).expect("test key");
    table_target(
        [(HOSTNQN.to_owned(), std::sync::Arc::new(auth))].into(),
        true,
    )
}

/// A target where [`HOSTNQN`] must authenticate with `key`, `hash` and the
/// DH group `group`.
pub fn group_target(
    key: &str,
    hash: iotgt_nvme::dhchap::HashId,
    group: DhGroup,
) -> std::net::SocketAddr {
    let mut auth = iotgt_nvme::dhchap::HostAuth::new(key, hash).expect("test key");
    auth.dhgroup = group;
    table_target(
        [(HOSTNQN.to_owned(), std::sync::Arc::new(auth))].into(),
        true,
    )
}

/// A target where [`HOSTNQN`] must authenticate with `key`, `hash` and the
/// DH group `group`, and the controller holds `ctrl_key` to answer a host
/// challenge.
pub fn ctrl_key_target(
    key: &str,
    ctrl_key: &str,
    hash: iotgt_nvme::dhchap::HashId,
    group: DhGroup,
) -> std::net::SocketAddr {
    let mut auth = iotgt_nvme::dhchap::HostAuth::new(key, hash).expect("test key");
    auth.dhgroup = group;
    auth.ctrl_key = Some(dhchap::Secret::parse(ctrl_key).expect("test ctrl key"));
    table_target(
        [(HOSTNQN.to_owned(), std::sync::Arc::new(auth))].into(),
        true,
    )
}

/// A target whose subsystem admits any host, with a key for [`HOSTNQN`] in
/// the host table: nvmet asks no host to authenticate there.
pub fn open_keyed_target(key: &str, hash: iotgt_nvme::dhchap::HashId) -> std::net::SocketAddr {
    let auth = iotgt_nvme::dhchap::HostAuth::new(key, hash).expect("test key");
    table_target(
        [(HOSTNQN.to_owned(), std::sync::Arc::new(auth))].into(),
        false,
    )
}

/// A path for a target's control socket that no other test uses.
pub fn ctl_socket() -> std::path::PathBuf {
    static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
    let socket = std::env::temp_dir().join(format!(
        "iotgt-auth-ctl-{}-{}.sock",
        std::process::id(),
        NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
    ));
    let _ = std::fs::remove_file(&socket);
    socket
}

/// A target whose subsystem admits [`HOSTNQN`] and the hosts in `hosts`
/// (ACL on), with a control socket: the address and the socket's path.
pub fn auth_target_with_ctl(
    hosts: std::collections::BTreeMap<String, std::sync::Arc<iotgt_nvme::dhchap::HostAuth>>,
) -> (std::net::SocketAddr, std::path::PathBuf) {
    let socket = ctl_socket();
    let addr = table_target_ctl(hosts, true, Some(socket.clone()));
    (addr, socket)
}

/// Sends one JSON request line to the control socket at `socket`; the
/// parsed reply.
pub fn ctl(socket: &std::path::Path, request: &str) -> serde_json::Value {
    use std::io::BufRead;
    let mut stream = std::os::unix::net::UnixStream::connect(socket).expect("control socket");
    stream.write_all(request.as_bytes()).unwrap();
    stream.write_all(b"\n").unwrap();
    let mut line = String::new();
    std::io::BufReader::new(&stream)
        .read_line(&mut line)
        .unwrap();
    serde_json::from_str(&line).expect("json response")
}

/// The same target with no host keys: [`HOSTNQN`] is admitted unauthenticated.
pub fn acl_target() -> std::net::SocketAddr {
    table_target(Default::default(), true)
}

impl Client {
    /// Admin Connect (qid 0, dynamic cntlid) to `nqn`; the full CQE.
    pub fn connect_admin(&mut self, nqn: &str, kato_ms: u32, cid: u16) -> spec::Cqe {
        let (mut sqe, mut data) = connect_sqe(0, 32, 0xFFFF, cid);
        ConnectCommand::mut_from_bytes(sqe.as_mut_bytes())
            .unwrap()
            .kato
            .set(kato_ms);
        data.subsysnqn = [0; 256];
        data.subsysnqn[..nqn.len()].copy_from_slice(nqn.as_bytes());
        self.send_capsule(&sqe, data.as_bytes());
        self.recv_response()
    }

    /// Admin Connect (qid 0, dynamic cntlid) to [`NQN`] as `hostnqn`; the
    /// full CQE.
    pub fn connect_admin_as(&mut self, hostnqn: &str, cid: u16) -> spec::Cqe {
        let (sqe, mut data) = connect_sqe(0, 32, 0xFFFF, cid);
        data.hostnqn = [0; 256];
        data.hostnqn[..hostnqn.len()].copy_from_slice(hostnqn.as_bytes());
        self.send_capsule(&sqe, data.as_bytes());
        self.recv_response()
    }

    /// IO-queue Connect (queue `qid`, controller `cntlid`); the full CQE.
    pub fn connect_io(&mut self, qid: u16, cntlid: u16, cid: u16) -> spec::Cqe {
        let (sqe, data) = connect_sqe(qid, 32, cntlid, cid);
        self.send_capsule(&sqe, data.as_bytes());
        self.recv_response()
    }

    /// Property Get at `offset`; the full CQE.
    pub fn property_get(&mut self, offset: u32, cid: u16) -> spec::Cqe {
        use iotgt_nvme::fabrics::PropertyCommand;
        let mut cmd: PropertyCommand = FromZeros::new_zeroed();
        cmd.opcode = spec::admin_opcode::FABRICS;
        cmd.fctype = fctype::PROPERTY_GET;
        cmd.cid.set(cid);
        cmd.offset.set(offset);
        let sqe = spec::Sqe::read_from_bytes(cmd.as_bytes()).unwrap();
        self.send_capsule(&sqe, &[]);
        self.recv_response()
    }
}

/// An AUTH_SEND or AUTH_RECEIVE command with DH-HMAC-CHAP's SECP and SPSP,
/// and `tl` as its TL (Send) or AL (Receive). An AUTH_RECEIVE's SGL is a
/// host buffer of AL bytes, as the Linux host sends it.
pub fn auth_cmd(fct: u8, tl: u32, cid: u16) -> AuthCommand {
    let mut cmd = AuthCommand::new_zeroed();
    cmd.opcode = spec::admin_opcode::FABRICS;
    cmd.resv1 = spec::CMD_FLAGS_SGL_METABUF;
    cmd.fctype = fct;
    cmd.cid.set(cid);
    cmd.secp = auth::SECP;
    cmd.spsp0 = auth::SPSP;
    cmd.spsp1 = auth::SPSP;
    cmd.tl.set(tl);
    if fct == fctype::AUTH_RECEIVE {
        cmd.dptr.length.set(tl);
        cmd.dptr.sgl_type = spec::sgl::TYPE_TRANSPORT_DATA_BLOCK;
    }
    cmd
}

/// A Negotiate as the Linux host builds it (72 bytes, one DH-HMAC-CHAP
/// descriptor) offering `hashes` and `groups`.
pub fn negotiate_msg(t_id: u16, sc_c: u8, hashes: &[u8], groups: &[u8]) -> Vec<u8> {
    let mut msg = auth::Negotiate::new_zeroed();
    msg.auth_type = auth::auth_type::COMMON;
    msg.auth_id = auth::auth_id::NEGOTIATE;
    msg.t_id.set(t_id);
    msg.sc_c = sc_c;
    msg.napd = 1;
    msg.desc.authid = auth::AUTHID_DHCHAP;
    msg.desc.halen = u8::try_from(hashes.len()).unwrap();
    msg.desc.dhlen = u8::try_from(groups.len()).unwrap();
    msg.desc.idlist[..hashes.len()].copy_from_slice(hashes);
    msg.desc.idlist[auth::MAX_IDS..auth::MAX_IDS + groups.len()].copy_from_slice(groups);
    msg.as_bytes().to_vec()
}

/// A Reply carrying `r1`, then `r1.len()` zero bytes of C2, and no DH
/// value; `hl` is only the header field, so a test can make it lie.
pub fn reply_msg(t_id: u16, hl: u8, r1: &[u8], cvalid: u8, seqnum: u32) -> Vec<u8> {
    let mut hdr = auth::ReplyHeader::new_zeroed();
    hdr.auth_type = auth::auth_type::DHCHAP;
    hdr.auth_id = auth::auth_id::REPLY;
    hdr.t_id.set(t_id);
    hdr.hl = hl;
    hdr.cvalid = cvalid;
    hdr.seqnum.set(seqnum);
    let mut msg = hdr.as_bytes().to_vec();
    msg.extend_from_slice(r1);
    msg.resize(msg.len() + r1.len(), 0);
    msg
}

/// A Reply with `hl` = `r1.len()`: R1, then `c2`, then `dh_value` (its
/// length is `dhvlen`). The values are taken as given, for hostile ones.
pub fn reply_msg_dh(
    t_id: u16,
    r1: &[u8],
    c2: &[u8],
    cvalid: u8,
    seqnum: u32,
    dh_value: &[u8],
) -> Vec<u8> {
    let mut hdr = auth::ReplyHeader::new_zeroed();
    hdr.auth_type = auth::auth_type::DHCHAP;
    hdr.auth_id = auth::auth_id::REPLY;
    hdr.t_id.set(t_id);
    hdr.hl = u8::try_from(r1.len()).unwrap();
    hdr.cvalid = cvalid;
    hdr.dhvlen.set(u16::try_from(dh_value.len()).unwrap());
    hdr.seqnum.set(seqnum);
    let mut msg = hdr.as_bytes().to_vec();
    msg.extend_from_slice(r1);
    msg.extend_from_slice(c2);
    msg.extend_from_slice(dh_value);
    msg
}

/// The rescode, rescode_exp and t_id of `msg`, asserting it is a Failure1.
pub fn failure_of(msg: &[u8]) -> (u8, u8, u16) {
    let (f, _) = auth::Failure::ref_from_prefix(msg).expect("a Failure1 is 8 bytes");
    assert_eq!(
        (f.auth_type, f.auth_id),
        (auth::auth_type::COMMON, auth::auth_id::FAILURE1),
        "expected a Failure1"
    );
    (f.rescode, f.rescode_exp, f.t_id.get())
}

/// The host's response R1 to `challenge` (a whole Challenge message) with
/// `key`, as [`HOSTNQN`] to [`NQN`] in transaction `t_id`, `sc_c` 0.
pub fn host_r1(key: &str, challenge: &[u8], t_id: u16) -> Vec<u8> {
    let (ch, rest) = auth::ChallengeHeader::ref_from_prefix(challenge).unwrap();
    assert_eq!(ch.auth_id, auth::auth_id::CHALLENGE, "expected a Challenge");
    let hash = dhchap::HashId::from_id(ch.hashid).expect("a known hash");
    let secret = dhchap::Secret::parse(key).unwrap();
    let transcript = dhchap::Transcript {
        challenge: &rest[..usize::from(ch.hl)],
        seqnum: ch.seqnum.get(),
        t_id,
        sc_c: 0,
        hostnqn: HOSTNQN,
        subsysnqn: NQN,
    };
    dhchap::host_response(hash, &dhchap::transform_key(&secret, HOSTNQN), &transcript)
}

/// The Linux host's one-way Reply to `challenge`: R1 from `key`, C2 zero,
/// `cvalid` 0 and a non-zero S2. In an FFDHE group it draws a key pair,
/// computes R1 over the augmented challenge, and sends its public value.
pub fn reply_to(key: &str, challenge: &[u8], t_id: u16) -> Vec<u8> {
    host_reply(key, challenge, t_id, false, HOST_S2).msg
}

/// The S2 the test host sends, as the Linux host sends a random non-zero one.
pub const HOST_S2: u32 = 0x5EED;

/// A Reply as [`host_reply`] built it.
pub struct HostReply {
    /// The message.
    pub msg: Vec<u8>,
    /// The negotiated hash, from the Challenge.
    pub hash: dhchap::HashId,
    /// Ca2, when the Reply carries a host challenge: C2 itself in the NULL
    /// group, else C2 under the session key.
    pub ca2: Option<Vec<u8>>,
    /// The TLS PSK and identity that secure concatenation derives from
    /// this exchange, as the host computes them: in an FFDHE group with
    /// SHA-256 or SHA-384.
    pub psk: Option<dhchap::ConcatPsk>,
}

/// The host's Reply to `challenge` with `key`, as [`HOSTNQN`] to [`NQN`]
/// in transaction `t_id`: R1 over Ca1, then C2 (random with `cvalid`, else
/// zero), S2 = `s2`, and the host's public value in an FFDHE group.
pub fn host_reply(key: &str, challenge: &[u8], t_id: u16, cvalid: bool, s2: u32) -> HostReply {
    host_reply_sc(key, challenge, t_id, cvalid, s2, 0)
}

/// [`host_reply`] in an exchange whose Negotiate carried `sc_c`, which R1
/// covers.
pub fn host_reply_sc(
    key: &str,
    challenge: &[u8],
    t_id: u16,
    cvalid: bool,
    s2: u32,
    sc_c: u8,
) -> HostReply {
    let (ch, rest) = auth::ChallengeHeader::ref_from_prefix(challenge).unwrap();
    assert_eq!(ch.auth_id, auth::auth_id::CHALLENGE, "expected a Challenge");
    let hash = dhchap::HashId::from_id(ch.hashid).expect("a known hash");
    let group = DhGroup::from_id(ch.dhgid).expect("a known DH group");
    let hl = usize::from(ch.hl);
    let c1 = &rest[..hl];
    let mut c2 = vec![0; hl];
    if cvalid {
        dhchap::fill_random(&mut c2).unwrap();
    }
    let mut psk = None;
    let (ca1, ca2, dh_value) = if group == DhGroup::Null {
        (c1.to_vec(), c2.clone(), Vec::new())
    } else {
        let ctrl_value = &rest[hl..hl + usize::from(ch.dhvlen.get())];
        let pair = DhKeyPair::generate(group).unwrap();
        let shared = pair
            .shared_secret(ctrl_value)
            .expect("a valid controller DH value");
        let ks = dhchap::session_key(hash, &shared);
        psk = dhchap::concat_psk(hash, &ks, c1, &c2, HOSTNQN, NQN);
        (
            dhchap::augmented_challenge(hash, &ks, c1).to_vec(),
            dhchap::augmented_challenge(hash, &ks, &c2).to_vec(),
            pair.public_value().to_vec(),
        )
    };
    let secret = dhchap::Secret::parse(key).unwrap();
    let transcript = dhchap::Transcript {
        challenge: &ca1,
        seqnum: ch.seqnum.get(),
        t_id,
        sc_c,
        hostnqn: HOSTNQN,
        subsysnqn: NQN,
    };
    let r1 = dhchap::host_response(hash, &dhchap::transform_key(&secret, HOSTNQN), &transcript);
    HostReply {
        msg: reply_msg_dh(t_id, &r1, &c2, u8::from(cvalid), s2, &dh_value),
        hash,
        ca2: cvalid.then_some(ca2),
        psk,
    }
}

/// The SC_C of a host that asks secure concatenation for a new TLS PSK.
pub const NEWTLSPSK: u8 = auth::sc_c::NEWTLSPSK;
/// The SC_C of a host that asks for the replacement of its generated PSK.
pub const REPLACETLSPSK: u8 = auth::sc_c::REPLACETLSPSK;

/// The controller's response R2 that `ctrl_key` gives over `ca2` and
/// `s2`, from [`NQN`] to [`HOSTNQN`] in transaction `t_id`.
pub fn controller_r2(
    ctrl_key: &str,
    hash: dhchap::HashId,
    ca2: &[u8],
    s2: u32,
    t_id: u16,
) -> Vec<u8> {
    let secret = dhchap::Secret::parse(ctrl_key).unwrap();
    let transcript = dhchap::Transcript {
        challenge: ca2,
        seqnum: s2,
        t_id,
        sc_c: 0,
        hostnqn: HOSTNQN,
        subsysnqn: NQN,
    };
    dhchap::controller_response(hash, &dhchap::transform_key(&secret, NQN), &transcript)
}

/// R2 in `success1`, if it is a Success1 with `rvalid` set.
pub fn r2_of(success1: &[u8]) -> Option<&[u8]> {
    let (s1, rest) = auth::Success1Header::ref_from_prefix(success1).ok()?;
    if s1.rvalid != 1 {
        return None;
    }
    rest.get(..usize::from(s1.hl))
}

/// A Success2 in transaction `t_id`.
pub fn success2_msg(t_id: u16) -> Vec<u8> {
    let mut msg = auth::Success2::new_zeroed();
    msg.auth_type = auth::auth_type::DHCHAP;
    msg.auth_id = auth::auth_id::SUCCESS2;
    msg.t_id.set(t_id);
    msg.as_bytes().to_vec()
}

/// A host Failure2 in transaction `t_id` with reason `reason`.
pub fn failure2_msg(t_id: u16, reason: u8) -> Vec<u8> {
    let mut msg = auth::Failure::new_zeroed();
    msg.auth_type = auth::auth_type::COMMON;
    msg.auth_id = auth::auth_id::FAILURE2;
    msg.t_id.set(t_id);
    msg.rescode = auth::RESCODE_FAILED;
    msg.rescode_exp = reason;
    msg.as_bytes().to_vec()
}

/// `msg`'s rescode_exp if it is a Failure1 for `t_id`.
fn failure1_reason(msg: &[u8], t_id: u16) -> Option<u8> {
    let (f, _) = auth::Failure::ref_from_prefix(msg).ok()?;
    if (f.auth_type, f.auth_id) != (auth::auth_type::COMMON, auth::auth_id::FAILURE1) {
        return None;
    }
    assert_eq!(
        (f.rescode, f.t_id.get()),
        (auth::RESCODE_FAILED, t_id),
        "Failure1"
    );
    Some(f.rescode_exp)
}

/// One exchange as [`Client::run_exchange`] runs it for the host.
pub struct HostExchange<'a> {
    /// The host's secret.
    pub key: &'a str,
    /// The controller's secret, to authenticate the controller: the host
    /// sends a challenge (`cvalid` 1, a random C2, S2 [`HOST_S2`]) and
    /// checks R2 with it.
    pub ctrl_key: Option<&'a str>,
    /// The transaction id.
    pub t_id: u16,
    /// The hash ids the Negotiate offers.
    pub hashes: &'a [u8],
    /// The DH group ids the Negotiate offers.
    pub groups: &'a [u8],
}

/// How an exchange ended for the host.
#[derive(Debug)]
pub enum ExchangeResult {
    /// The controller sent Success1: the Challenge and Success1 payloads.
    Authenticated {
        challenge: Vec<u8>,
        success1: Vec<u8>,
    },
    /// The controller sent Failure1 with this reason.
    Failure1 { reason: u8 },
    /// The host refused the controller's response R2 (wrong, or missing)
    /// and sent a Failure2.
    ControllerRejected,
}

impl Client {
    /// AUTH_SEND `msg` in-capsule, with TL = `msg.len()`; the completion.
    pub fn auth_send(&mut self, msg: &[u8], cid: u16) -> spec::Cqe {
        let cmd = auth_cmd(fctype::AUTH_SEND, u32::try_from(msg.len()).unwrap(), cid);
        self.auth_send_cmd(&cmd, msg)
    }

    /// Send `cmd` with `data` in-capsule (its SGL describes the capsule
    /// data; TL stays as given); the completion.
    pub fn auth_send_cmd(&mut self, cmd: &AuthCommand, data: &[u8]) -> spec::Cqe {
        let mut sqe = spec::Sqe::read_from_bytes(cmd.as_bytes()).unwrap();
        sqe.dptr.length.set(u32::try_from(data.len()).unwrap());
        sqe.dptr.sgl_type = spec::sgl::TYPE_DATA_BLOCK_OFFSET;
        self.send_capsule(&sqe, data);
        self.recv_response()
    }

    /// AUTH_RECEIVE with allocation length `al`: the completion and the
    /// data returned (empty when the command failed).
    pub fn auth_receive(&mut self, al: u32, cid: u16) -> (spec::Cqe, Vec<u8>) {
        self.auth_receive_cmd(&auth_cmd(fctype::AUTH_RECEIVE, al, cid))
    }

    /// Send AUTH_RECEIVE `cmd` as given (its SGL is the host buffer); the
    /// completion and the data returned.
    pub fn auth_receive_cmd(&mut self, cmd: &AuthCommand) -> (spec::Cqe, Vec<u8>) {
        let sqe = spec::Sqe::read_from_bytes(cmd.as_bytes()).unwrap();
        self.send_capsule(&sqe, &[]);
        self.recv_data_and_response()
    }

    /// Read C2HData PDUs until a response capsule: the completion and the
    /// data, as for a command already sent.
    pub fn recv_data_and_response(&mut self) -> (spec::Cqe, Vec<u8>) {
        let mut data = Vec::new();
        loop {
            let (decoded, payload) = self.recv_pdu();
            match decoded.kind {
                PduKind::C2HData { .. } => data.extend_from_slice(&payload),
                PduKind::CapsuleResp(cqe) => return (cqe, data),
                other => panic!("unexpected PDU {other:?}"),
            }
        }
    }

    /// Run one exchange as the Linux host does: Negotiate (`sc_c` 0), the
    /// Challenge (AL 4096), the Reply ([`host_reply`], with a host
    /// challenge when `ex.ctrl_key` is set), then Success1 (AL 4096). With
    /// a controller key, the host checks R2 and sends Success2 when it is
    /// right, or Failure2 (FAILED) when it is wrong or missing. Every
    /// command must complete SUCCESS; the outcome is in-band.
    pub fn run_exchange(&mut self, ex: &HostExchange<'_>) -> ExchangeResult {
        let negotiate = negotiate_msg(ex.t_id, 0, ex.hashes, ex.groups);
        let cqe = self.auth_send(&negotiate, 0x7001);
        assert_eq!(cqe.status.get() >> 1, status::SUCCESS, "negotiate");
        let (cqe, challenge) = self.auth_receive(4096, 0x7002);
        assert_eq!(cqe.status.get() >> 1, status::SUCCESS, "challenge");
        if let Some(reason) = failure1_reason(&challenge, ex.t_id) {
            return ExchangeResult::Failure1 { reason };
        }
        let reply = host_reply(ex.key, &challenge, ex.t_id, ex.ctrl_key.is_some(), HOST_S2);
        let cqe = self.auth_send(&reply.msg, 0x7003);
        assert_eq!(cqe.status.get() >> 1, status::SUCCESS, "reply");
        let (cqe, success1) = self.auth_receive(4096, 0x7004);
        assert_eq!(cqe.status.get() >> 1, status::SUCCESS, "success1");
        if let Some(reason) = failure1_reason(&success1, ex.t_id) {
            return ExchangeResult::Failure1 { reason };
        }
        let (s1, _) = auth::Success1Header::ref_from_prefix(&success1).unwrap();
        assert_eq!(
            (s1.auth_type, s1.auth_id, s1.t_id.get()),
            (auth::auth_type::DHCHAP, auth::auth_id::SUCCESS1, ex.t_id),
            "expected Success1"
        );
        if let (Some(ctrl_key), Some(ca2)) = (ex.ctrl_key, &reply.ca2) {
            let want = controller_r2(ctrl_key, reply.hash, ca2, HOST_S2, ex.t_id);
            if r2_of(&success1) != Some(&want[..]) {
                let failure2 = failure2_msg(ex.t_id, auth::reason::FAILED);
                let cqe = self.auth_send(&failure2, 0x7005);
                assert_eq!(cqe.status.get() >> 1, status::SUCCESS, "failure2");
                return ExchangeResult::ControllerRejected;
            }
            let cqe = self.auth_send(&success2_msg(ex.t_id), 0x7005);
            assert_eq!(cqe.status.get() >> 1, status::SUCCESS, "success2");
        }
        ExchangeResult::Authenticated {
            challenge,
            success1,
        }
    }

    /// Run one secure-concatenation exchange as the Linux host does with
    /// `nvme connect --concat`: a Negotiate with `sc_c` that offers
    /// hashes 1 to 3 and the five FFDHE groups (no NULL), a Reply with
    /// `cvalid` 1, a random C2 and S2 = 0, and Success1, which must carry
    /// no R2; the host sends no Success2. `Ok`: the TLS PSK and identity
    /// the host derives (none with SHA-512). `Err`: the reason of the
    /// Failure1 the controller sent.
    pub fn concat_exchange(
        &mut self,
        key: &str,
        t_id: u16,
        sc_c: u8,
    ) -> Result<Option<dhchap::ConcatPsk>, u8> {
        let negotiate = negotiate_msg(t_id, sc_c, &[1, 2, 3], &[1, 2, 3, 4, 5]);
        let cqe = self.auth_send(&negotiate, 0x7001);
        assert_eq!(cqe.status.get() >> 1, status::SUCCESS, "negotiate");
        let (cqe, challenge) = self.auth_receive(4096, 0x7002);
        assert_eq!(cqe.status.get() >> 1, status::SUCCESS, "challenge");
        if let Some(reason) = failure1_reason(&challenge, t_id) {
            return Err(reason);
        }
        let reply = host_reply_sc(key, &challenge, t_id, true, 0, sc_c);
        let cqe = self.auth_send(&reply.msg, 0x7003);
        assert_eq!(cqe.status.get() >> 1, status::SUCCESS, "reply");
        let (cqe, success1) = self.auth_receive(4096, 0x7004);
        assert_eq!(cqe.status.get() >> 1, status::SUCCESS, "success1");
        if let Some(reason) = failure1_reason(&success1, t_id) {
            return Err(reason);
        }
        let (s1, _) = auth::Success1Header::ref_from_prefix(&success1).unwrap();
        assert_eq!(
            (s1.auth_type, s1.auth_id, s1.t_id.get(), s1.rvalid),
            (auth::auth_type::DHCHAP, auth::auth_id::SUCCESS1, t_id, 0),
            "expected Success1 without R2"
        );
        Ok(reply.psk)
    }

    /// Authenticate as the Linux host does with `key`, offering hashes 1
    /// to 3 and the groups NULL and the five FFDHE. Asserts it succeeds;
    /// returns the Challenge and Success1 payloads.
    pub fn authenticate(&mut self, key: &str, t_id: u16) -> (Vec<u8>, Vec<u8>) {
        let ex = HostExchange {
            key,
            ctrl_key: None,
            t_id,
            hashes: &[1, 2, 3],
            groups: &[0, 1, 2, 3, 4, 5],
        };
        match self.run_exchange(&ex) {
            ExchangeResult::Authenticated {
                challenge,
                success1,
            } => (challenge, success1),
            other => panic!("authentication failed: {other:?}"),
        }
    }
}
