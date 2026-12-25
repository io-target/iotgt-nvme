//! Test scaffolding: a backend that stores nothing, dispatch contexts
//! built over it without a transport, and a count of each thread's heap
//! allocations.

use std::alloc::{GlobalAlloc, Layout, System};
use std::cell::Cell;
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::dhchap::{HashId, HostAuth};
use crate::registry::Registry;
use crate::subsystem::{HostTable, PortConfig, Subsystem, TlsMode, TransportType};
use iotgt::engine::backend::{Backend, BackendError, LbaRange};
use iotgt::engine::queue::QueueCore;
use zerocopy::FromZeros;

use crate::dispatch::{ConnCtx, TlsPeer};
use crate::fabrics::{ConnectCommand, ConnectData, DISCOVERY_NQN, fctype};
use crate::spec::Sqe;
use crate::sqhd::SqHead;
use zerocopy::{FromBytes, IntoBytes};

/// A backend with no storage; the contexts below never reach it.
pub struct NoBackend;

impl Backend for NoBackend {
    fn block_shift(&self) -> u8 {
        9
    }

    fn nr_blocks(&self) -> u64 {
        0
    }

    async fn read(&self, _slba: u64, _buf: &mut [u8]) -> Result<(), BackendError> {
        Err(BackendError::Unsupported)
    }

    async fn write(&self, _slba: u64, _buf: &[u8]) -> Result<(), BackendError> {
        Err(BackendError::Unsupported)
    }

    async fn flush(&self) -> Result<(), BackendError> {
        Ok(())
    }

    async fn write_zeroes(&self, _range: LbaRange) -> Result<(), BackendError> {
        Err(BackendError::Unsupported)
    }
}

/// A port on `trtype` with no subsystems.
pub fn port(trtype: TransportType) -> Arc<PortConfig<NoBackend>> {
    Arc::new(PortConfig {
        traddr: String::new(),
        trsvcid: String::new(),
        trtype,
        tls: TlsMode::Plain,
        max_qid: 1,
        io_queue_size: 4,
        queue_buf_bytes: 16 * iotgt::engine::pool::PAGE,
        recv_buf_bytes: 0,
        poll: false,
        subsystems: BTreeMap::new(),
        hosts: Arc::default(),
        generated_psks: Arc::default(),
        ana_chgcnt: Default::default(),
        ana: Default::default(),
    })
}

/// The subsystem [`SUBSYS`] with no namespaces, which admits any host
/// or only `allowed_hosts`.
fn subsystem(allow_any_host: bool, allowed_hosts: Vec<String>) -> Subsystem<NoBackend> {
    Subsystem::new(
        SUBSYS.to_owned(),
        "SERIAL".to_owned(),
        "model".to_owned(),
        allow_any_host,
        allowed_hosts,
        BTreeMap::new(),
    )
}

/// A port on `trtype` in TLS mode `tls` that exports `subsystem`.
fn port_exporting(
    trtype: TransportType,
    tls: TlsMode,
    subsystem: Subsystem<NoBackend>,
) -> PortConfig<NoBackend> {
    PortConfig {
        traddr: "127.0.0.1".to_owned(),
        trsvcid: "4420".to_owned(),
        trtype,
        tls,
        max_qid: 1,
        io_queue_size: 4,
        queue_buf_bytes: 16 * iotgt::engine::pool::PAGE,
        recv_buf_bytes: 0,
        poll: false,
        subsystems: BTreeMap::from([(subsystem.nqn.clone(), Arc::new(subsystem))]),
        hosts: Arc::default(),
        generated_psks: Arc::default(),
        ana_chgcnt: Default::default(),
        ana: Default::default(),
    }
}

/// A port on `trtype` in TLS mode `tls` that exports one subsystem,
/// [`SUBSYS`], with no namespaces and open to any host, so its
/// discovery log has one entry.
pub fn exporting_port(trtype: TransportType, tls: TlsMode) -> PortConfig<NoBackend> {
    port_exporting(trtype, tls, subsystem(true, Vec::new()))
}

/// A setup deadline no test reaches.
fn far() -> Instant {
    Instant::now() + Duration::from_secs(3600)
}

/// An admin-queue context on `trtype`, not yet connected.
pub fn admin_ctx(registry: &Arc<Registry>, trtype: TransportType) -> Rc<ConnCtx<NoBackend>> {
    ConnCtx::new_admin(
        QueueCore::new(0, 4, 4 * crate::ADMIN_DATA_MAX, Sqe::zeroed()),
        SqHead::new(4, false),
        port(trtype),
        Arc::clone(registry),
        Box::new(ConnectData::new_zeroed()),
        "test".to_owned(),
        far(),
    )
}

/// An admin queue whose Connect data asks the discovery controller for
/// a new (dynamic) controller.
pub fn discovery_admin(registry: &Arc<Registry>) -> Rc<ConnCtx<NoBackend>> {
    let data = connect_data(DISCOVERY_NQN, 0xFFFF);
    ConnCtx::new_admin(
        QueueCore::new(0, 4, 4 * crate::ADMIN_DATA_MAX, Sqe::zeroed()),
        SqHead::new(4, false),
        port(TransportType::Tcp),
        Arc::clone(registry),
        Box::new(data),
        "test".to_owned(),
        far(),
    )
}

/// A Connect command asking for `kato_ms`; the queue's context supplies
/// the Connect data.
pub fn connect_sqe(kato_ms: u32) -> Sqe {
    let mut cmd = ConnectCommand::new_zeroed();
    cmd.opcode = crate::spec::admin_opcode::FABRICS;
    cmd.fctype = fctype::CONNECT;
    cmd.cid.set(7);
    cmd.sqsize.set(3);
    cmd.kato.set(kato_ms);
    Sqe::read_from_bytes(cmd.as_bytes()).expect("64-byte command")
}

/// An IO-queue (qid 1) context, not yet connected.
pub fn io_ctx(registry: &Arc<Registry>) -> Rc<ConnCtx<NoBackend>> {
    io_ctx_of(registry, ConnectData::new_zeroed())
}

/// An IO-queue (qid 1) context with the Connect data `data`, not yet
/// connected.
pub fn io_ctx_of(registry: &Arc<Registry>, data: ConnectData) -> Rc<ConnCtx<NoBackend>> {
    io_ctx_on(registry, port(TransportType::Tcp), data)
}

/// [`io_ctx_of`] on `port`.
pub fn io_ctx_on(
    registry: &Arc<Registry>,
    port: Arc<PortConfig<NoBackend>>,
    data: ConnectData,
) -> Rc<ConnCtx<NoBackend>> {
    ConnCtx::new_io(
        QueueCore::new(1, 4, 16 * iotgt::engine::pool::PAGE, Sqe::zeroed()),
        SqHead::new(4, false),
        port,
        Arc::clone(registry),
        Box::new(data),
        "test".to_owned(),
        far(),
    )
}

/// The host NQN of the Connect data these contexts carry.
pub const HOST: &str = "nqn.2014-08.org.nvmexpress:uuid:test-host";
/// The subsystem of [`keyed_admin`].
pub const SUBSYS: &str = "nqn.2026-06.io.iotgt:test";
/// The DH-HMAC-CHAP key of [`HOST`] on [`keyed_admin`]'s port.
pub const HOST_KEY: &str = "DHHC-1:00:1WuZUdJlD4LK9Or8ax3HVbP0QE04UiJWTcovhEj7Wtibs87F:";

/// Connect data from [`HOST`] for `subsysnqn` and `cntlid`.
pub fn connect_data(subsysnqn: &str, cntlid: u16) -> ConnectData {
    let mut data = ConnectData::new_zeroed();
    data.cntlid.set(cntlid);
    data.subsysnqn[..subsysnqn.len()].copy_from_slice(subsysnqn.as_bytes());
    data.hostnqn[..HOST.len()].copy_from_slice(HOST.as_bytes());
    data
}

/// What a TLS handshake with a PSK made for `hostnqn` establishes.
pub fn tls_peer(hostnqn: &str) -> TlsPeer {
    TlsPeer {
        hostnqn: hostnqn.to_owned(),
        generated_identity: None,
    }
}

/// An admin queue, not yet connected, whose Connect data asks [`SUBSYS`]
/// for a new controller. The subsystem admits only [`HOST`], which has
/// the key [`HOST_KEY`]: on a plaintext queue it is asked to
/// authenticate.
pub fn keyed_admin(registry: &Arc<Registry>) -> Rc<ConnCtx<NoBackend>> {
    let auth = HostAuth::new(HOST_KEY, HashId::Sha256).expect("test key");
    let mut port = port_exporting(
        TransportType::Tcp,
        TlsMode::TlsOrPlain,
        subsystem(false, vec![HOST.to_owned()]),
    );
    port.hosts = Arc::new(HostTable::new(BTreeMap::from([(
        HOST.to_owned(),
        Arc::new(auth),
    )])));
    ConnCtx::new_admin(
        QueueCore::new(0, 4, 4 * crate::ADMIN_DATA_MAX, Sqe::zeroed()),
        SqHead::new(4, false),
        Arc::new(port),
        Arc::clone(registry),
        Box::new(connect_data(SUBSYS, 0xFFFF)),
        "test".to_owned(),
        far(),
    )
}

/// What `f` logs on this thread, as the fmt subscriber prints it.
pub fn logged(f: impl FnOnce()) -> String {
    /// A writer into a shared buffer.
    #[derive(Clone, Default)]
    struct Buf(Arc<std::sync::Mutex<Vec<u8>>>);
    impl std::io::Write for Buf {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let buf = Buf::default();
    let writer = buf.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .without_time()
        .finish();
    tracing::subscriber::with_default(subscriber, f);
    String::from_utf8(buf.0.lock().unwrap().clone()).unwrap()
}

thread_local! {
    /// This thread's heap allocations so far ([`CountingAlloc`]).
    static ALLOCATIONS: Cell<u64> = const { Cell::new(0) };
}

/// The system allocator, counting each thread's allocations, so a test
/// can check that a path does not allocate ([`allocations`]).
struct CountingAlloc;

impl CountingAlloc {
    /// Counts one allocation on this thread.
    fn count() {
        // A const-initialized thread local without a destructor is never
        // gone; `try_with` keeps the allocator panic-free regardless.
        let _ = ALLOCATIONS.try_with(|n| n.set(n.get() + 1));
    }
}

// SAFETY: every method forwards to `System` with the caller's arguments;
// counting touches only a thread local and never allocates.
unsafe impl GlobalAlloc for CountingAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        Self::count();
        // SAFETY: the caller upholds `GlobalAlloc::alloc`'s contract.
        unsafe { System.alloc(layout) }
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        Self::count();
        // SAFETY: the caller upholds `GlobalAlloc::alloc_zeroed`'s contract.
        unsafe { System.alloc_zeroed(layout) }
    }

    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        Self::count();
        // SAFETY: the caller upholds `GlobalAlloc::realloc`'s contract.
        unsafe { System.realloc(ptr, layout, new_size) }
    }

    unsafe fn dealloc(&self, ptr: *mut u8, layout: Layout) {
        // SAFETY: the caller upholds `GlobalAlloc::dealloc`'s contract.
        unsafe { System.dealloc(ptr, layout) }
    }
}

#[global_allocator]
static ALLOCATOR: CountingAlloc = CountingAlloc;

/// The heap allocations (and reallocations) this thread has made so far.
pub fn allocations() -> u64 {
    ALLOCATIONS.with(Cell::get)
}
