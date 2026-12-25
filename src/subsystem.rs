//! Subsystems, namespaces, and the port configuration shared with queue
//! threads.
//!
//! The namespace table supports runtime add/remove while IO queues stay
//! lock-free: readers cache an `Arc` snapshot and revalidate it with one
//! relaxed atomic generation load per command, refreshing only when the
//! control plane changed something (the userspace analog of nvmet's
//! xarray + RCU table).

use std::cell::{Cell, RefCell};
use std::collections::BTreeMap;
use std::rc::Rc;
use std::sync::atomic::{AtomicU8, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use iotgt::engine::backend::Backend;

use crate::ana;
use crate::dhchap::HostAuth;

/// Fabric transport serving a port. Protocol wire encodings (e.g. the
/// NVMe-oF discovery-log TRTYPE byte) are the protocol layer's concern.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportType {
    /// NVMe/TCP.
    Tcp,
    /// NVMe/RDMA (the `rdma` transport in this crate).
    Rdma,
}

/// One namespace: an NSID bound to a backend.
#[allow(missing_docs)]
pub struct Namespace<B> {
    pub nsid: u32,
    pub backend: Arc<B>,
    /// Namespace UUID (Identify CNS 0x03 descriptor).
    pub uuid: [u8; 16],
    /// ANA group, 1 to [`ana::MAX_GROUPS`].
    pub anagrpid: u32,
}

/// Derive a namespace's 16-byte UUID (Identify CNS 03h descriptor) from its
/// owning subsystem NQN and its NSID.
///
/// The NVMe host dedups namespaces by this identifier across the *whole host*,
/// not per subsystem — so it must be unique per `(subsystem, nsid)`, otherwise
/// two iotgt subsystems serving the same NSID collide and the host keeps only
/// one block device (`ignoring nsid N because of duplicate IDs`). This is how
/// nvmet behaves too (each namespace gets its own `device_uuid`).
///
/// Deterministic — stable across restarts so persistent naming and multipath
/// stay consistent: an FNV-1a hash of the NQN fills the high 8 bytes, a marker
/// byte follows, and the NSID occupies the low 4 bytes.
pub fn namespace_uuid(nqn: &str, nsid: u32) -> [u8; 16] {
    // FNV-1a, 64-bit: deterministic and dependency-free.
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in nqn.as_bytes() {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    let mut uuid = [0u8; 16];
    uuid[0..8].copy_from_slice(&hash.to_be_bytes());
    uuid[8] = 0x80;
    uuid[12..16].copy_from_slice(&nsid.to_be_bytes());
    uuid
}

/// Parse a hyphenated UUID string (8-4-4-4-12 hex) into its 16 bytes.
pub fn parse_uuid(text: &str) -> Option<[u8; 16]> {
    let b = text.as_bytes();
    if b.len() != 36 || [8, 13, 18, 23].iter().any(|&i| b[i] != b'-') {
        return None;
    }
    let hex: String = text.split('-').collect();
    // The ascii guard also rejects the leading `+` from_str_radix allows;
    // 32 hex digits fit u128 exactly, so the parse cannot fail.
    hex.bytes().all(|c| c.is_ascii_hexdigit()).then(|| {
        u128::from_str_radix(&hex, 16)
            .expect("checked hex")
            .to_be_bytes()
    })
}

/// Format 16 UUID bytes as the hyphenated string form.
pub fn format_uuid(bytes: &[u8; 16]) -> String {
    let v = u128::from_be_bytes(*bytes);
    format!(
        "{:08x}-{:04x}-{:04x}-{:04x}-{:012x}",
        v >> 96,
        (v >> 80) & 0xffff,
        (v >> 64) & 0xffff,
        (v >> 48) & 0xffff,
        v & 0xffff_ffff_ffff
    )
}

/// Highest NSID a namespace may have, and the `nn` and `mnan` of Identify
/// Controller. nvmet has the same constant (`NVMET_MAX_NAMESPACES`), but
/// limits only the number of namespaces.
pub const MAX_NSID: u32 = 1024;

/// Refuse an NSID that no namespace may have.
pub fn check_nsid(nsid: u32) -> Result<(), String> {
    match nsid {
        0 => Err("nsid 0 is reserved".into()),
        1..=MAX_NSID => Ok(()),
        _ => Err(format!("nsid {nsid} is above the limit of {MAX_NSID}")),
    }
}

/// Immutable namespace-table snapshot.
pub type NsMap<B> = Arc<BTreeMap<u32, Arc<Namespace<B>>>>;

/// An NVM subsystem. Identity is immutable; the namespace table is
/// versioned (see module docs).
pub struct Subsystem<B> {
    /// Subsystem NQN.
    pub nqn: String,
    /// Serial number (Identify Controller `sn`, ≤ 20 ASCII chars).
    pub serial: String,
    /// Model number (`mn`, ≤ 40 ASCII chars).
    pub model: String,
    /// Accept any hostnqn, ignoring `allowed_hosts`.
    pub allow_any_host: bool,
    /// Hostnqns admitted when `allow_any_host` is off (nvmet-style ACL).
    pub allowed_hosts: Vec<String>,
    namespaces: RwLock<NsMap<B>>,
    generation: AtomicU64,
}

impl<B: Backend> Subsystem<B> {
    /// Build with an initial namespace table.
    pub fn new(
        nqn: String,
        serial: String,
        model: String,
        allow_any_host: bool,
        allowed_hosts: Vec<String>,
        namespaces: BTreeMap<u32, Arc<Namespace<B>>>,
    ) -> Self {
        Subsystem {
            nqn,
            serial,
            model,
            allow_any_host,
            allowed_hosts,
            namespaces: RwLock::new(Arc::new(namespaces)),
            generation: AtomicU64::new(1),
        }
    }

    /// Host admission (nvmet semantics): any host, or membership in
    /// `allowed_hosts`.
    pub fn admits(&self, hostnqn: &str) -> bool {
        self.allow_any_host || self.allowed_hosts.iter().any(|h| h == hostnqn)
    }

    /// Current table snapshot (control plane and admin/cold paths).
    pub fn snapshot(&self) -> NsMap<B> {
        Arc::clone(&self.namespaces.read().expect("ns table poisoned"))
    }

    /// Table version; bumped on every change.
    pub fn generation(&self) -> u64 {
        self.generation.load(Ordering::Acquire)
    }

    /// Add a namespace. Errors if the NSID is taken.
    pub fn add_namespace(&self, ns: Namespace<B>) -> Result<(), String> {
        let mut guard = self.namespaces.write().expect("ns table poisoned");
        if guard.contains_key(&ns.nsid) {
            return Err(format!("nsid {} already exists", ns.nsid));
        }
        let mut table = BTreeMap::clone(guard.as_ref());
        table.insert(ns.nsid, Arc::new(ns));
        *guard = Arc::new(table);
        self.generation.fetch_add(1, Ordering::Release);
        Ok(())
    }

    /// Remove a namespace; in-flight IO holding the old snapshot
    /// completes against the still-alive backend Arc.
    pub fn remove_namespace(&self, nsid: u32) -> Result<(), String> {
        let mut guard = self.namespaces.write().expect("ns table poisoned");
        if !guard.contains_key(&nsid) {
            return Err(format!("nsid {nsid} not found"));
        }
        let mut table = BTreeMap::clone(guard.as_ref());
        table.remove(&nsid);
        *guard = Arc::new(table);
        self.generation.fetch_add(1, Ordering::Release);
        Ok(())
    }
}

/// Per-connection generation-validated cache of a subsystem's table:
/// one atomic generation load per command, an `Arc` refresh only when
/// the control plane changed the table. Commands share the cached `Arc`
/// through an `Rc`: its count is not atomic, while the `Arc`'s is shared
/// by all IO threads of the subsystem.
pub struct NsCache<B> {
    generation: Cell<u64>,
    map: RefCell<Option<Rc<NsMap<B>>>>,
}

impl<B: Backend> Default for NsCache<B> {
    fn default() -> Self {
        NsCache {
            generation: Cell::new(0),
            map: RefCell::new(None),
        }
    }
}

impl<B: Backend> NsCache<B> {
    /// Current table for `subsys`, refreshed if stale.
    pub fn get(&self, subsys: &Subsystem<B>) -> Rc<NsMap<B>> {
        let generation = subsys.generation();
        if self.generation.get() != generation || self.map.borrow().is_none() {
            *self.map.borrow_mut() = Some(Rc::new(subsys.snapshot()));
            self.generation.set(generation);
        }
        self.map.borrow().as_ref().expect("filled above").clone()
    }
}

/// The DH-HMAC-CHAP settings of every configured host on a port, by
/// hostnqn. Hosts are global in nvmet, not per subsystem. Copy-on-write
/// like the namespace table: readers clone the `Arc` of an immutable map,
/// [`update`](HostTable::update) swaps in a changed copy.
#[derive(Default)]
pub struct HostTable {
    hosts: RwLock<Arc<BTreeMap<String, Arc<HostAuth>>>>,
}

impl std::fmt::Debug for HostTable {
    /// The entry count only: no hostnqn, no key.
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let n = self.hosts.read().map(|h| h.len()).unwrap_or(0);
        write!(f, "HostTable {{ hosts: {n} }}")
    }
}

impl HostTable {
    /// A table holding `hosts`.
    pub fn new(hosts: BTreeMap<String, Arc<HostAuth>>) -> HostTable {
        HostTable {
            hosts: RwLock::new(Arc::new(hosts)),
        }
    }

    /// The current settings of `hostnqn`, if it has an entry.
    pub fn get(&self, hostnqn: &str) -> Option<Arc<HostAuth>> {
        self.hosts
            .read()
            .expect("host table poisoned")
            .get(hostnqn)
            .cloned()
    }

    /// Replaces the entry of `hostnqn` with `change` applied to its current
    /// settings, and returns the new settings. Refuses a hostnqn with no
    /// entry; a failed `change` leaves the table as it was.
    pub fn update(
        &self,
        hostnqn: &str,
        change: impl FnOnce(&HostAuth) -> Result<HostAuth, String>,
    ) -> Result<Arc<HostAuth>, String> {
        let mut guard = self.hosts.write().expect("host table poisoned");
        let current = guard
            .get(hostnqn)
            .ok_or_else(|| "no host entry for this hostnqn".to_owned())?;
        let new = Arc::new(change(current)?);
        let mut map = BTreeMap::clone(&guard);
        map.insert(hostnqn.to_owned(), Arc::clone(&new));
        *guard = Arc::new(map);
        Ok(new)
    }
}

/// What a port accepts on a new connection, set by the port's `treq`
/// and `tsas` (`crate::nvmet`). Only a TCP port can be anything but
/// [`TlsMode::Plain`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum TlsMode {
    /// Plaintext NVMe/TCP only: `tsas` is `none`.
    #[default]
    Plain,
    /// TLS 1.3 only, never plaintext: `tsas` is `tls1.3` and `treq` is
    /// `required`.
    TlsOnly,
    /// TLS 1.3, or plaintext for a host that opens with an ICReq:
    /// `tsas` is `tls1.3` and `treq` is `not required`.
    TlsOrPlain,
}

impl TlsMode {
    /// Whether the port does TLS at all: either mode but
    /// [`TlsMode::Plain`].
    pub fn is_tls(self) -> bool {
        self != TlsMode::Plain
    }
}

/// The ANA state of each group on a port. An IO thread loads one for every
/// command, so they have a cache line of their own: a log read locks
/// [`PortConfig::ana_chgcnt`] and must not take the line away.
#[repr(align(64))]
pub struct AnaStates {
    /// Indexed by group id.
    states: [AtomicU8; ana::MAX_GROUPS as usize + 1],
    /// Bit `n`: the port lists group `n`, from the start or since
    /// [`set`](Self::set) named it.
    listed: AtomicU64,
}

const _: () = assert!(size_of::<AnaStates>() == 64);

impl AnaStates {
    /// As in nvmet, a group that the port does not list is `inaccessible`.
    pub fn new(port: &ana::PortStates) -> AnaStates {
        let mut listed = 0;
        for (grpid, state) in port.iter().enumerate() {
            listed |= u64::from(*state != 0) << grpid;
        }
        AnaStates {
            states: port.map(|state| {
                AtomicU8::new(if state == 0 {
                    ana::state::INACCESSIBLE
                } else {
                    state
                })
            }),
            listed: AtomicU64::new(listed),
        }
    }

    /// The state of group `grpid`, which [`ana::check_grpid`] has accepted.
    pub fn state(&self, grpid: u32) -> u8 {
        self.states[grpid as usize].load(Ordering::Relaxed)
    }

    /// Change the state of group `grpid`, which [`ana::check_grpid`] has
    /// accepted, and list the group. The caller holds
    /// [`PortConfig::ana_chgcnt`] and raises it.
    pub fn set(&self, grpid: u32, state: u8) {
        self.states[grpid as usize].store(state, Ordering::Relaxed);
        self.listed.fetch_or(1 << grpid, Ordering::Relaxed);
    }

    /// Whether the port lists group `grpid`.
    pub fn listed(&self, grpid: u32) -> bool {
        self.listed.load(Ordering::Relaxed) >> grpid & 1 != 0
    }
}

impl Default for AnaStates {
    fn default() -> Self {
        AnaStates::new(&ana::DEFAULT_STATES)
    }
}

/// Everything a queue thread needs to serve one port: the subsystems
/// reachable through it. Shared read-only across threads.
pub struct PortConfig<B> {
    /// Listen address, as advertised in the discovery log.
    pub traddr: String,
    /// Port number as a string (`trsvcid`).
    pub trsvcid: String,
    /// Transport serving this port (TRTYPE in discovery entries).
    pub trtype: TransportType,
    /// What the port accepts on a new connection: plaintext, TLS 1.3,
    /// or both.
    pub tls: TlsMode,
    /// Highest IO queue id offered to controllers (= the port's
    /// IO-thread count; every subsystem on the port shares it).
    pub max_qid: u16,
    /// Advertised IO MAXCMD ceiling (Identify Controller): the maximum
    /// IO queue depth in entries the host may use. The host clamps each
    /// IO queue to `min(its queue-size, this)`; the admin queue is
    /// unaffected. Bounded by `MAX_QUEUE_ENTRIES`.
    pub io_queue_size: u16,
    /// Per-IO-queue data-buffer pool size in bytes. Slots lease their
    /// read/write buffers from this shared arena on demand.
    pub queue_buf_bytes: usize,
    /// Per-CONNECTION receive-ring size in bytes (`0` = ring off, the classic
    /// per-recv scratch buffer). When non-zero and the kernel supports
    /// provided-buffer rings, each IO connection owns a ring of this size and
    /// recv draws chunks from it, retaining write payloads zero-copy; memory
    /// scales as (connections × this).
    pub recv_buf_bytes: usize,
    /// Poll mode: the transport busy-polls its completion sources on the
    /// queue thread instead of sleeping on events (one core per IO thread,
    /// SPDK-style; latency over CPU). Wired from the binary's `--poll`.
    pub poll: bool,
    /// NQN → subsystem.
    pub subsystems: BTreeMap<String, Arc<Subsystem<B>>>,
    /// DH-HMAC-CHAP settings of every configured host.
    pub hosts: Arc<HostTable>,
    /// The TLS PSKs that secure channel concatenation generated on this
    /// port: stored by the admin thread at the end of an exchange, read
    /// at the TLS handshake that offers a generated identity and at the
    /// Connect that follows, withdrawn
    /// when `hosts` gets another key for the host.
    pub generated_psks: Arc<crate::concat::GeneratedPsks>,
    /// Change count of the ANA log. A namespace op or a state change holds
    /// the lock over the change and the count, and a log read over all it
    /// reads, so no log has the change with the old count. Taken before a
    /// subsystem's table lock, and never on an IO thread.
    pub ana_chgcnt: Mutex<u64>,
    /// ANA state of each group on this port.
    pub ana: AnaStates,
}

impl<B: Backend> PortConfig<B> {
    /// Look up a subsystem by NQN.
    pub fn subsystem(&self, nqn: &str) -> Option<&Arc<Subsystem<B>>> {
        self.subsystems.get(nqn)
    }
}

#[cfg(test)]
mod tests {
    use super::{
        HostTable, Namespace, NsCache, Subsystem, format_uuid, namespace_uuid, parse_uuid,
    };
    use crate::dhchap::{HashId, HostAuth};
    use crate::testutil::NoBackend;
    use std::collections::BTreeMap;
    use std::sync::Arc;

    #[test]
    fn ns_cache_shares_one_arc_among_commands() {
        let subsys = Subsystem::<NoBackend>::new(
            "nqn.s".to_owned(),
            String::new(),
            String::new(),
            true,
            Vec::new(),
            BTreeMap::new(),
        );
        let cache = NsCache::default();
        let first = cache.get(&subsys);
        let second = cache.get(&subsys);
        assert_eq!(
            Arc::strong_count(&first),
            2,
            "one reference in the subsystem, one in the cache, none per command"
        );
        drop(second);

        // A change reaches the next command; one in flight keeps its table.
        subsys
            .add_namespace(Namespace {
                nsid: 1,
                backend: Arc::new(NoBackend),
                uuid: [0; 16],
                anagrpid: 1,
            })
            .unwrap();
        assert!(cache.get(&subsys).contains_key(&1));
        assert!(!first.contains_key(&1));
        assert_eq!(Arc::strong_count(&first), 1);
    }

    #[test]
    fn replaced_entry_has_no_other_owner() {
        let table = HostTable::new(BTreeMap::from([(
            "nqn.h".to_owned(),
            Arc::new(HostAuth::default()),
        )]));
        let weak = Arc::downgrade(&table.get("nqn.h").unwrap());
        assert!(weak.upgrade().is_some());
        table
            .update("nqn.h", |h| {
                Ok(HostAuth {
                    hash: HashId::Sha384,
                    ..h.clone()
                })
            })
            .unwrap();
        assert!(weak.upgrade().is_none(), "the old entry must be freed");
    }

    #[test]
    fn host_table_update_is_copy_on_write() {
        let table = HostTable::new(BTreeMap::from([(
            "nqn.h".to_owned(),
            Arc::new(HostAuth::default()),
        )]));
        let before = table.get("nqn.h").unwrap();
        let new = table
            .update("nqn.h", |h| {
                Ok(HostAuth {
                    hash: HashId::Sha512,
                    ..h.clone()
                })
            })
            .unwrap();
        assert_eq!(new.hash, HashId::Sha512);
        assert_eq!(table.get("nqn.h").unwrap().hash, HashId::Sha512);
        assert_eq!(before.hash, HashId::Sha256, "readers keep their snapshot");
        // A failed change and a missing entry leave the table alone.
        assert!(table.update("nqn.h", |_| Err("no".into())).is_err());
        assert_eq!(table.get("nqn.h").unwrap().hash, HashId::Sha512);
        let err = table.update("nqn.x", |h| Ok(h.clone())).unwrap_err();
        assert_eq!(err, "no host entry for this hostnqn");
        assert!(table.get("nqn.x").is_none());
    }

    #[test]
    fn parse_uuid_accepts_hyphenated_and_rejects_malformed() {
        const TEXT: &str = "00112233-4455-6677-8899-aabbccddeeff";
        const BYTES: [u8; 16] = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        assert_eq!(parse_uuid(TEXT), Some(BYTES));
        assert_eq!(format_uuid(&BYTES), TEXT);
        for bad in [
            "",
            "00112233-4455-6677-8899-aabbccddeef",   // short
            "001122334455-6677-8899-aabbccddeeffaa", // hyphen misplaced
            "0011223g-4455-6677-8899-aabbccddeeff",  // non-hex
            "+0112233-4455-6677-8899-aabbccddeeff",  // sign accepted by from_str_radix
        ] {
            assert_eq!(parse_uuid(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn namespace_uuid_is_deterministic() {
        assert_eq!(
            namespace_uuid("nqn.2026-06.io.iotgt:a", 1),
            namespace_uuid("nqn.2026-06.io.iotgt:a", 1),
        );
    }

    #[test]
    fn namespace_uuid_differs_by_subsystem_and_nsid() {
        let a1 = namespace_uuid("nqn.2026-06.io.iotgt:a", 1);
        let b1 = namespace_uuid("nqn.2026-06.io.iotgt:b", 1);
        let a2 = namespace_uuid("nqn.2026-06.io.iotgt:a", 2);
        // Same nsid, different subsystem must not collide (the host dedups by
        // this identifier across the whole host — the two-iotgt-target case).
        assert_ne!(a1, b1);
        // Same subsystem, different nsid also distinct.
        assert_ne!(a1, a2);
        // Never the all-zero UUID (which the host treats as "no identifier").
        assert_ne!(a1, [0u8; 16]);
    }

    #[test]
    fn namespace_uuid_encodes_nsid_in_low_bytes() {
        let u = namespace_uuid("nqn.2026-06.io.iotgt:a", 0x0102_0304);
        assert_eq!(&u[12..16], &[0x01, 0x02, 0x03, 0x04]);
        assert_eq!(u[8], 0x80);
    }
}
