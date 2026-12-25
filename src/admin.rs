//! Admin command handlers: Identify, Features, Log pages, Keep Alive,
//! Async Event Requests. Values mirror kernel nvmet where interop
//! depends on them.

use std::collections::BTreeMap;
use std::rc::Rc;

use crate::ana;
use crate::fabrics::{self, DiscoveryLogEntry, DiscoveryLogHeader};
use crate::identify::{
    IdentifyController, IdentifyNamespace, SGLS_BYTE_ALIGNED, SGLS_KEYED, SGLS_SAOS, cmic, ctratt,
    nmic, nsfeat, oncs, vwc,
};
use crate::spec::{Sqe, admin_opcode, cns, feat, log_page};
use crate::status;
use tracing::{debug, warn};
use zerocopy::IntoBytes;

use crate::auth_exec::host_buffer_len;
use crate::dispatch::{AdminState, ConnCtx, Outcome};
use crate::subsystem::{MAX_NSID, Namespace, PortConfig, Subsystem, TlsMode, TransportType};
use iotgt::engine::backend::{Backend, Topology};

/// KAS granularity: 10 seconds in 100ms units. (Kernel nvmet uses
/// `NVMET_KAS` = 10, i.e. 1 second.)
const KAS_UNITS: u16 = 100;

fn ascii_pad(dst: &mut [u8], src: &str) {
    dst.fill(b' ');
    let n = src.len().min(dst.len());
    dst[..n].copy_from_slice(&src.as_bytes()[..n]);
}

/// Route one admin-queue command to its handler.
pub async fn execute<B: Backend>(
    ctx: &Rc<ConnCtx<B>>,
    admin: &AdminState<B>,
    tag: u16,
    sqe: &Sqe,
) -> Outcome {
    match sqe.opcode {
        admin_opcode::IDENTIFY => identify(ctx, admin, tag, sqe),
        admin_opcode::GET_FEATURES => get_features(ctx, admin, sqe),
        admin_opcode::SET_FEATURES => set_features(ctx, admin, sqe),
        admin_opcode::GET_LOG_PAGE => get_log_page(ctx, admin, tag, sqe),
        admin_opcode::KEEP_ALIVE => Outcome::status(ctx.cqe(0, sqe.cid.get(), status::SUCCESS)),
        admin_opcode::ASYNC_EVENT => {
            // Task-per-tag parking: this future resolves only when an
            // event fires, so the AER occupies its slot until then.
            let result = std::future::poll_fn(|cx| {
                if admin.closing.get() {
                    // Teardown: resolve with a dummy event; the response
                    // is never sent (the connection is gone).
                    return std::task::Poll::Ready(0);
                }
                if let Some(event) = admin.events.borrow_mut().pop_front() {
                    return std::task::Poll::Ready(event);
                }
                admin.aer_wakers.borrow_mut().push(cx.waker().clone());
                std::task::Poll::Pending
            })
            .await;
            Outcome::status(ctx.cqe(result, sqe.cid.get(), status::SUCCESS))
        }
        _ => {
            debug!(opcode = sqe.opcode, "unsupported admin command");
            Outcome::status(ctx.cqe(0, sqe.cid.get(), status::INVALID_OPCODE | status::DNR))
        }
    }
}

/// Copy `data` into a freshly leased slot buffer, capped at the admin
/// data limit (the admin pool is sized so this lease never blocks).
pub(crate) fn fill_slot<B: Backend>(ctx: &Rc<ConnCtx<B>>, tag: u16, data: &[u8]) -> u32 {
    let n = data.len().min(crate::ADMIN_DATA_MAX);
    ctx.queue.slots().lease_or_owned(tag, n.max(1));
    let slot = ctx.queue.slots().slot(tag);
    slot.data().write_at(0, &data[..n]);
    u32::try_from(n).expect("slot buffers < 4G")
}

fn identify<B: Backend>(
    ctx: &Rc<ConnCtx<B>>,
    admin: &AdminState<B>,
    tag: u16,
    sqe: &Sqe,
) -> Outcome {
    let cid = sqe.cid.get();
    // The transport sends all 4096 bytes into the buffer the SGL describes.
    if host_buffer_len(&sqe.dptr) != 4096 {
        return Outcome::status(ctx.cqe(0, cid, status::DATA_SGL_LEN_INVALID | status::DNR));
    }
    let which = (sqe.cdw10.get() & 0xFF) as u8;
    match which {
        cns::CONTROLLER => {
            let id = build_id_ctrl(ctx, admin);
            let len = fill_slot(ctx, tag, id.as_bytes());
            Outcome::with_data(ctx.cqe(0, cid, status::SUCCESS), len)
        }
        cns::NAMESPACE => {
            let subsys = admin.subsys.borrow();
            let Some(subsys) = subsys.as_ref() else {
                return Outcome::status(ctx.cqe(0, cid, status::INVALID_NS | status::DNR));
            };
            let table = subsys.snapshot();
            match table.get(&sqe.nsid.get()) {
                Some(ns) => {
                    let id = build_id_ns(ns, ctx.port.ana.state(ns.anagrpid));
                    let len = fill_slot(ctx, tag, id.as_bytes());
                    Outcome::with_data(ctx.cqe(0, cid, status::SUCCESS), len)
                }
                // Inactive NSID: all-zero structure, per spec.
                None if sqe.nsid.get() <= MAX_NSID => {
                    let id = IdentifyNamespace::zeroed();
                    let len = fill_slot(ctx, tag, id.as_bytes());
                    Outcome::with_data(ctx.cqe(0, cid, status::SUCCESS), len)
                }
                None => Outcome::status(ctx.cqe(0, cid, status::INVALID_NS | status::DNR)),
            }
        }
        cns::ACTIVE_NS_LIST => {
            let mut list = [0u8; 4096];
            if let Some(subsys) = admin.subsys.borrow().as_ref() {
                let start = sqe.nsid.get();
                let table = subsys.snapshot();
                for (i, nsid) in table.keys().filter(|&&n| n > start).take(1024).enumerate() {
                    list[i * 4..i * 4 + 4].copy_from_slice(&nsid.to_le_bytes());
                }
            }
            let len = fill_slot(ctx, tag, &list);
            Outcome::with_data(ctx.cqe(0, cid, status::SUCCESS), len)
        }
        cns::NS_DESC_LIST => {
            let mut desc = [0u8; 4096];
            let nsid = sqe.nsid.get();
            let uuid = admin
                .subsys
                .borrow()
                .as_ref()
                .and_then(|s| s.snapshot().get(&nsid).map(|ns| ns.uuid));
            match uuid {
                Some(uuid) => {
                    desc[0] = 3; // NIDT: UUID
                    desc[1] = 16; // NIDL
                    desc[4..20].copy_from_slice(&uuid);
                    let len = fill_slot(ctx, tag, &desc);
                    Outcome::with_data(ctx.cqe(0, cid, status::SUCCESS), len)
                }
                None => Outcome::status(ctx.cqe(0, cid, status::INVALID_NS | status::DNR)),
            }
        }
        _ => Outcome::status(ctx.cqe(0, cid, status::INVALID_FIELD | status::DNR)),
    }
}

fn build_id_ctrl<B: Backend>(
    ctx: &Rc<ConnCtx<B>>,
    admin: &AdminState<B>,
) -> Box<IdentifyController> {
    let mut id = Box::new(IdentifyController::zeroed());
    let discovery = admin.discovery.get();
    let subsys = admin.subsys.borrow();

    id.vid.set(0);
    id.ssvid.set(0);
    ascii_pad(&mut id.fr, "1.0");
    ascii_pad(&mut id.mn, "iotgt");
    match subsys.as_ref() {
        Some(s) => {
            ascii_pad(&mut id.sn, &s.serial);
            // subnqn is NUL-terminated, not space-padded.
            nul_terminate(&mut id.subnqn, &s.nqn);
        }
        None => {
            ascii_pad(&mut id.sn, "iotgt-disc");
            nul_terminate(&mut id.subnqn, fabrics::DISCOVERY_NQN);
        }
    }
    id.cntlid.set(admin.cntlid.get());
    id.ver.set(0x0001_0300);
    // OAES: the host masks its AEC against this; without the NS_ATTR
    // bit it never enables namespace-change notices.
    id.oaes.set(crate::AEN_CFG_NS_ATTR);
    id.cntrltype = if discovery { 2 } else { 1 };
    if !discovery {
        // Advertise multi-controller capability so the host's NVMe-multipath
        // layer builds a namespace head plus a per-controller path device
        // (/dev/nvmeXcYnZ), as it does for kernel nvmet, and ANA, whose log
        // tells it the state of each path. Discovery controllers have no
        // namespaces, so (like nvmet) they advertise neither.
        id.cmic = cmic::MULTI_CTRL | cmic::ANA;
        id.oaes
            .set(crate::AEN_CFG_NS_ATTR | crate::AEN_CFG_ANA_CHANGE);
        id.anacap = ana::ANACAP;
        id.anatt = ana::ANATT;
        id.anagrpmax.set(ana::MAX_GROUPS);
        id.nanagrpid.set(ana::MAX_GROUPS);
    }
    id.kas.set(KAS_UNITS);
    // TBKAS: IO traffic keeps the controller alive, so a busy host stops
    // sending Keep Alive commands entirely. Every transport runs the
    // liveness tick on every queue, which publishes the IO queues' traffic
    // to the admin queue's keep-alive check (`crate::liveness`), so every
    // NVM controller claims it, as nvmet does unconditionally. Discovery
    // controllers have no IO queues and follow nvmet, which leaves their
    // CTRATT at zero.
    if !discovery {
        id.ctratt.set(ctratt::TBKAS);
    }
    id.sqes = 0x66;
    id.cqes = 0x44;
    // Advertise the configured IO queue-depth ceiling, not the admin
    // queue's size: the host clamps every IO queue down to MAXCMD, so
    // pinning it to the admin depth (NVME_AQ_DEPTH = 32) would cap IO
    // queues there too.
    id.maxcmd.set(ctx.port.io_queue_size);
    id.acl = 3;
    id.aerl = 3;
    // MDTS: slot buffer / CAP.MPSMIN(4K) pages: 128K = 2^5 * 4K.
    id.mdts = 5;
    // RDMA hosts require keyed SGL support (the command capsule carries the
    // host's addr+rkey+len) plus the address-as-offset bit — nvme-rdma's
    // use_inline_data is gated on SAOS, so without it the host ignores
    // IOCCSZ and never sends in-capsule write data. TCP uses byte-aligned
    // in-capsule SGLs only.
    let mut sgls = SGLS_BYTE_ALIGNED;
    if matches!(ctx.port.trtype, crate::subsystem::TransportType::Rdma) {
        sgls |= SGLS_KEYED | SGLS_SAOS;
    }
    id.sgls.set(sgls);

    if discovery {
        // Discovery controllers: no namespaces, no IO command set.
        id.nn.set(0);
    } else {
        // Constant, like nvmet: Linux sizes its ANA log buffer from MNAN, and
        // refuses a controller with ANA whose MNAN is 0 or above NN.
        id.nn.set(MAX_NSID);
        id.mnan.set(MAX_NSID);
        id.oncs.set(oncs::DSM | oncs::WRITE_ZEROES);
        // VWC: always advertised, like nvmet (see `identify::vwc`).
        id.vwc = vwc::PRESENT;
        // IOCCSZ: (64B SQE + in-capsule data) / 16; IORCSZ: one CQE. RDMA
        // advertises one page of in-capsule data (nvmet parity): small write
        // payloads then arrive inside the command capsule and skip the
        // per-write RDMA READ round trip; larger IO stays on keyed SGLs.
        let inline = if matches!(ctx.port.trtype, crate::subsystem::TransportType::Rdma) {
            crate::RDMA_INLINE_DATA_SIZE
        } else {
            crate::INLINE_DATA_SIZE
        };
        id.ioccsz.set((64 + inline) / 16);
        id.iorcsz.set(1);
        id.icdoff.set(0);
    }
    id
}

fn nul_terminate(dst: &mut [u8; 256], s: &str) {
    dst.fill(0);
    let n = s.len().min(255);
    dst[..n].copy_from_slice(&s.as_bytes()[..n]);
}

/// The Identify Namespace topology hints derived from a store's
/// [`Topology`], as `nvmet_bdev_set_limits` computes them: each is the
/// unit expressed in logical blocks, 0-based.
#[derive(Debug, Default, PartialEq, Eq)]
struct NsLimits {
    nsfeat: u8,
    /// NAWUN = NAWUPF = NACWU: logical blocks per physical block.
    nawun: u16,
    /// NPWG = NPWA: preferred write granularity (`io_min`).
    npwg: u16,
    /// NPDG = NPDA: preferred deallocate granularity.
    npdg: u16,
    /// NOWS: optimal write size (`io_opt`).
    nows: u16,
}

fn ns_limits(topo: Topology, block_shift: u8) -> NsLimits {
    if topo == Topology::default() {
        // No topology (files, memory): advertise nothing, like nvmet's file
        // backend.
        return NsLimits::default();
    }
    // Bytes -> logical blocks, 0-based, clamped to one block..2^16 blocks
    // (nvmet's to0based).
    let lbs = 1u64 << block_shift;
    let to0based = |bytes: u32| -> u16 {
        let blocks = (u64::from(bytes) / lbs).clamp(1, 0x1_0000);
        #[allow(clippy::cast_possible_truncation)]
        let v = (blocks - 1) as u16;
        v
    };
    NsLimits {
        nsfeat: nsfeat::ATOMICS | nsfeat::OPTPERF,
        nawun: to0based(topo.physical_block),
        npwg: to0based(topo.io_min),
        npdg: to0based(topo.discard_granularity),
        nows: to0based(topo.io_opt),
    }
}

/// Identify Namespace of `ns`, whose ANA group is in `ana_state`.
fn build_id_ns<B: Backend>(ns: &Namespace<B>, ana_state: u8) -> Box<IdentifyNamespace> {
    let backend = ns.backend.as_ref();
    let mut id = Box::new(IdentifyNamespace::zeroed());
    let blocks = backend.nr_blocks();
    id.nsze.set(blocks);
    id.ncap.set(blocks);
    id.nuse.set(match ana_state {
        ana::state::INACCESSIBLE | ana::state::PERSISTENT_LOSS => 0,
        _ => blocks,
    });
    id.nlbaf = 0;
    id.flbas = 0;
    // Shared namespace: it may be attached to multiple controllers at once
    // (every iotgt connection is its own controller serving this backend),
    // so the host folds the paths into one multipath head.
    id.nmic = nmic::SHARED;
    id.dlfeat = 0x01; // deallocated blocks read zeroes
    id.lbaf[0].lbads = backend.block_shift();
    id.lbaf[0].ms.set(0);
    id.anagrpid.set(ns.anagrpid);
    // Block devices: forward the IO topology beneath the LBA so a 512e
    // drive's 4 KiB physical block reaches the host's queue limits.
    let limits = ns_limits(backend.topology(), backend.block_shift());
    id.nsfeat = limits.nsfeat;
    id.nawun.set(limits.nawun);
    id.nawupf.set(limits.nawun);
    id.nacwu.set(limits.nawun);
    id.npwg.set(limits.npwg);
    id.npwa.set(limits.npwg);
    id.npdg.set(limits.npdg);
    id.npda.set(limits.npdg);
    id.nows.set(limits.nows);
    id
}

fn get_features<B: Backend>(ctx: &Rc<ConnCtx<B>>, admin: &AdminState<B>, sqe: &Sqe) -> Outcome {
    let cid = sqe.cid.get();
    let fid = (sqe.cdw10.get() & 0xFF) as u8;
    match fid {
        feat::NUM_QUEUES => {
            let queues = u32::from(io_queue_count(ctx, admin)) - 1;
            Outcome::status(ctx.cqe(queues | (queues << 16), cid, status::SUCCESS))
        }
        feat::KATO => Outcome::status(ctx.cqe(admin.kato_ms(), cid, status::SUCCESS)),
        feat::ASYNC_EVENT_CONFIG => Outcome::status(ctx.cqe(admin.aec.get(), cid, status::SUCCESS)),
        // Mirrors Identify Controller VWC (IO controllers only): the cache
        // is always reported present and enabled, as nvmet does.
        feat::VOLATILE_WC if !admin.discovery.get() => {
            Outcome::status(ctx.cqe(1, cid, status::SUCCESS))
        }
        _ => Outcome::status(ctx.cqe(0, cid, status::INVALID_FIELD | status::DNR)),
    }
}

fn set_features<B: Backend>(ctx: &Rc<ConnCtx<B>>, admin: &AdminState<B>, sqe: &Sqe) -> Outcome {
    let cid = sqe.cid.get();
    let fid = (sqe.cdw10.get() & 0xFF) as u8;
    match fid {
        feat::NUM_QUEUES => {
            // Grant min(requested, offered); 0-based in both directions.
            let offered = u32::from(io_queue_count(ctx, admin)) - 1;
            let requested = sqe.cdw11.get() & 0xFFFF;
            let granted = requested.min(offered);
            debug!(requested, granted, "set features NUM_QUEUES");
            Outcome::status(ctx.cqe(granted | (granted << 16), cid, status::SUCCESS))
        }
        feat::KATO => {
            // Every queue of the controller reads the new value. Admin
            // commands past Connect run on an enabled controller, which
            // Connect bound, so the liveness is always there.
            if !admin.set_kato_ms(sqe.cdw11.get()) {
                debug_assert!(false, "Set Features KATO on a controller without liveness");
                warn!(cid, "set features KATO before Connect; ignored");
            }
            Outcome::status(ctx.cqe(0, cid, status::SUCCESS))
        }
        feat::ASYNC_EVENT_CONFIG => {
            admin.aec.set(sqe.cdw11.get());
            Outcome::status(ctx.cqe(0, cid, status::SUCCESS))
        }
        feat::HOST_ID => Outcome::status(ctx.cqe(0, cid, status::SUCCESS)),
        _ => Outcome::status(ctx.cqe(0, cid, status::FEATURE_NOT_CHANGEABLE | status::DNR)),
    }
}

/// IO queues this controller may use (the port's max_qid; the
/// discovery subsystem has none but hosts never ask).
fn io_queue_count<B: Backend>(ctx: &ConnCtx<B>, admin: &AdminState<B>) -> u16 {
    if admin.subsys.borrow().is_some() {
        ctx.port.max_qid.max(1)
    } else {
        1
    }
}

/// "Retain Asynchronous Event", in CDW10 of Get Log Page.
const LOG_RAE: u32 = 1 << 15;

fn get_log_page<B: Backend>(
    ctx: &Rc<ConnCtx<B>>,
    admin: &AdminState<B>,
    tag: u16,
    sqe: &Sqe,
) -> Outcome {
    let cid = sqe.cid.get();
    let lid = (sqe.cdw10.get() & 0xFF) as u8;
    // NUMD (0-based dwords, split across cdw10/11) and LPO.
    let numdl = sqe.cdw10.get() >> 16;
    let numdu = sqe.cdw11.get() & 0xFFFF;
    let len = ((u64::from(numdu) << 16 | u64::from(numdl)) + 1) * 4;
    let offset = u64::from(sqe.cdw13.get()) << 32 | u64::from(sqe.cdw12.get());
    let refuse = |code| Outcome::status(ctx.cqe(0, cid, code | status::DNR));

    // The host cannot see a short transfer that completes with SUCCESS, so
    // it gets all it asked for, zeros past the end of the log, or an error.
    if len > crate::ADMIN_DATA_MAX as u64 {
        return refuse(status::INVALID_FIELD);
    }
    // The transport sends all of it into the buffer the SGL describes.
    if len != u64::from(host_buffer_len(&sqe.dptr)) {
        return refuse(status::DATA_SGL_LEN_INVALID);
    }
    let mut page = vec![0u8; usize::try_from(len).expect("<= ADMIN_DATA_MAX")];

    match lid {
        log_page::DISCOVERY if admin.discovery.get() => {
            let log = build_discovery_log(&ctx.port);
            if !copy_window(&mut page, &log, offset) {
                return refuse(status::INVALID_FIELD);
            }
        }
        log_page::CHANGED_NS => {
            // 0xFFFFFFFF in the first entry: "more changed than fits";
            // the Linux host rescans everything. Reading clears it.
            if admin.ns_changed.replace(false) {
                page[..4].copy_from_slice(&u32::MAX.to_le_bytes());
            }
        }
        log_page::ANA => {
            let subsys = admin.subsys.borrow();
            // A discovery controller has no subsystem, and no ANA.
            let Some(subsys) = subsys.as_ref() else {
                return refuse(status::INVALID_LOG_PAGE);
            };
            let rgo = sqe.cdw10.get() & ana::LSP_RGO != 0;
            // Unlike nvmet, which ignores LPO and starts every read at byte 0.
            if !copy_window(&mut page, &build_ana_log(&ctx.port, subsys, rgo), offset) {
                return refuse(status::INVALID_FIELD);
            }
            if sqe.cdw10.get() & LOG_RAE == 0 {
                admin.ana_masked.set(false);
            }
        }
        // Zero-filled pages: nothing to report yet.
        log_page::ERROR | log_page::SMART | log_page::FW_SLOT => {}
        _ => return refuse(status::INVALID_LOG_PAGE),
    }
    let n = fill_slot(ctx, tag, &page);
    Outcome::with_data(ctx.cqe(0, cid, status::SUCCESS), n)
}

/// Copy the part of `log` that starts at `offset` (LPO) to the start of
/// `page`. False if `offset` is past the end of the log.
fn copy_window(page: &mut [u8], log: &[u8], offset: u64) -> bool {
    let Some(rest) = usize::try_from(offset).ok().and_then(|at| log.get(at..)) else {
        return false;
    };
    let n = page.len().min(rest.len());
    page[..n].copy_from_slice(&rest[..n]);
    true
}

/// ANA log of a controller of `subsys`: the groups that the port lists and
/// those of the subsystem's namespaces.
fn build_ana_log<B: Backend>(port: &PortConfig<B>, subsys: &Subsystem<B>, rgo: bool) -> Vec<u8> {
    let chgcnt = port.ana_chgcnt.lock().expect("ANA lock poisoned");
    let mut nsids: BTreeMap<u32, Vec<u32>> = (1..=ana::MAX_GROUPS)
        .filter(|grpid| port.ana.listed(*grpid))
        .map(|grpid| (grpid, Vec::new()))
        .collect();
    for ns in subsys.snapshot().values() {
        nsids.entry(ns.anagrpid).or_default().push(ns.nsid);
    }
    let groups: Vec<ana::Group<'_>> = nsids
        .iter()
        .map(|(&grpid, nsids)| ana::Group {
            grpid,
            state: port.ana.state(grpid),
            nsids,
        })
        .collect();
    let mut log = vec![0; ana::log_len(&groups, rgo)];
    ana::write_log(&mut log, *chgcnt, &groups, rgo);
    log
}

/// Discovery log: header + one entry per NVM subsystem on this port.
fn build_discovery_log<B: Backend>(port: &PortConfig<B>) -> Vec<u8> {
    let subsystems = &port.subsystems;
    let mut log = Vec::with_capacity(1024 * (1 + subsystems.len()));

    let header = DiscoveryLogHeader {
        genctr: 1.into(),
        numrec: (subsystems.len() as u64).into(),
        recfmt: 0.into(),
        resv: [0; 1006],
    };
    log.extend_from_slice(header.as_bytes());

    for (index, (nqn, _subsys)) in subsystems.iter().enumerate() {
        let mut entry = DiscoveryLogEntry::zeroed();
        // The model's transport enum is protocol-neutral; the NVMe-oF
        // TRTYPE byte it maps to is this crate's concern.
        entry.trtype = match port.trtype {
            TransportType::Tcp => fabrics::trtype::TCP,
            TransportType::Rdma => fabrics::trtype::RDMA,
        };
        entry.adrfam = 1; // IPv4
        entry.subtype = fabrics::subtype::NVM;
        // As nvmet formats them (`nvmet_format_discovery_entry` copies
        // the port's `disc_addr.treq` and tsas, which configfs builds):
        // a TCP entry says the secure channel is required on a
        // TLS-only port and not required on one that takes plaintext
        // too, with TLS 1.3 as the security type of both, and says
        // nothing on a plain port. The SQ flow control bit goes with
        // what Connect honors: the TCP transport does, RDMA does not.
        if port.trtype == TransportType::Tcp {
            let (secure_channel, sectype) = match port.tls {
                TlsMode::Plain => (fabrics::treq::NOT_SPECIFIED, fabrics::tcp_sectype::NONE),
                TlsMode::TlsOnly => (fabrics::treq::REQUIRED, fabrics::tcp_sectype::TLS13),
                TlsMode::TlsOrPlain => (fabrics::treq::NOT_REQUIRED, fabrics::tcp_sectype::TLS13),
            };
            entry.treq = fabrics::treq::DISABLE_SQFLOW | secure_channel;
            entry.tsas[0] = sectype;
        }
        entry.portid.set(u16::try_from(index).unwrap_or(0));
        entry.cntlid.set(0xFFFF); // dynamic controllers
        entry.asqsz.set(32);
        ascii_pad(&mut entry.trsvcid, &port.trsvcid);
        ascii_pad(&mut entry.traddr, &port.traddr);
        entry.subnqn.fill(0);
        let n = nqn.len().min(255);
        entry.subnqn[..n].copy_from_slice(&nqn.as_bytes()[..n]);
        log.extend_from_slice(entry.as_bytes());
    }
    log
}

#[cfg(test)]
mod tests {
    use super::{build_discovery_log, build_id_ctrl, ns_limits};
    use crate::identify::{cmic, ctratt, nsfeat};
    use crate::registry::Registry;
    use crate::subsystem::{TlsMode, TransportType};
    use crate::testutil::{admin_ctx, exporting_port};
    use iotgt::engine::backend::Topology;

    /// The one entry of a discovery log for a port exporting one
    /// subsystem.
    fn discovery_entry(trtype: TransportType, tls: TlsMode) -> Vec<u8> {
        let log = build_discovery_log(&exporting_port(trtype, tls));
        assert_eq!(log.len(), 2048, "header and one entry");
        log[1024..].to_vec()
    }

    /// The bytes kernel nvmet writes for each TCP port mode.
    /// `nvmet_format_discovery_entry` (discovery.c) copies the port's
    /// `disc_addr.treq` to byte 3 and its 256 tsas bytes to offset 768.
    /// configfs.c builds them: `nvmet_ports_make` starts every port at
    /// NVMF_TREQ_DISABLE_SQFLOW (1 << 2); `nvmet_addr_tsas_store` sets
    /// `tsas.tcp.sectype` to NVMF_TCP_SECTYPE_TLS13 (2) and the
    /// secure-channel bits to NVMF_TREQ_REQUIRED (1) unless they were
    /// set already; `nvmet_addr_treq_store` sets NVMF_TREQ_NOT_REQUIRED
    /// (2). The rest of tsas stays zero (`nvmet_addr_trtype_store`).
    #[test]
    fn tcp_discovery_entry_carries_the_port_tls_mode_as_nvmet() {
        let cases = [
            (TlsMode::Plain, 0x04, 0),
            (TlsMode::TlsOnly, 0x05, 2),
            (TlsMode::TlsOrPlain, 0x06, 2),
        ];
        for (mode, treq, sectype) in cases {
            let entry = discovery_entry(TransportType::Tcp, mode);
            assert_eq!(entry[3], treq, "{mode:?}: treq");
            assert_eq!(entry[768], sectype, "{mode:?}: tsas.tcp.sectype");
            assert!(entry[769..].iter().all(|&b| b == 0), "{mode:?}: tsas");
        }
    }

    /// The RDMA transport does not honor a Connect that turns SQ flow
    /// control off, so its entries must not claim the opt-out; and its
    /// tsas is not a security type.
    #[test]
    fn rdma_discovery_entry_claims_no_sq_flow_opt_out() {
        let entry = discovery_entry(TransportType::Rdma, TlsMode::Plain);
        assert_eq!(entry[3], 0, "treq");
        assert_eq!(entry[768], 0, "tsas byte 0 is not a TCP sectype");
    }

    /// Every IO transport publishes its queues' traffic to the controller's
    /// liveness, so every NVM controller advertises TBKAS; a discovery
    /// controller has no IO queues and, as in nvmet, does not.
    #[test]
    fn tbkas_advertised_on_every_transport_but_not_by_discovery() {
        let registry = Registry::new(1, 0xffef);
        for trtype in [TransportType::Tcp, TransportType::Rdma] {
            let ctx = admin_ctx(&registry, trtype);
            let admin = ctx.admin().expect("admin");
            let id = build_id_ctrl(&ctx, admin);
            assert_ne!(id.ctratt.get() & ctratt::TBKAS, 0, "{trtype:?}");
            admin.discovery.set(true);
            let id = build_id_ctrl(&ctx, admin);
            assert_eq!(id.ctratt.get() & ctratt::TBKAS, 0, "{trtype:?} discovery");
        }
    }

    /// As in nvmet, ANA is for controllers with namespaces only.
    #[test]
    fn ana_advertised_on_every_transport_but_not_by_discovery() {
        let registry = Registry::new(1, 0xffef);
        for trtype in [TransportType::Tcp, TransportType::Rdma] {
            let ctx = admin_ctx(&registry, trtype);
            let admin = ctx.admin().expect("admin");
            for (discovery, want) in [
                (false, (0x08, 1 << 11, 0x1F, 10, 32, 32)),
                (true, (0, 0, 0, 0, 0, 0)),
            ] {
                admin.discovery.set(discovery);
                let id = build_id_ctrl(&ctx, admin);
                let got = (
                    id.cmic & cmic::ANA,
                    id.oaes.get() & crate::AEN_CFG_ANA_CHANGE,
                    id.anacap,
                    id.anatt,
                    id.anagrpmax.get(),
                    id.nanagrpid.get(),
                );
                assert_eq!(got, want, "{trtype:?}, discovery {discovery}");
            }
        }
    }

    #[test]
    fn ns_limits_follow_the_device_topology() {
        // 512e disk: 512 B LBAs in 4 KiB physical blocks, 4 KiB discard
        // granularity, 512 KiB optimal transfer — nvmet_bdev_set_limits'
        // 0-based logical-blocks-per-unit fields.
        let topo = Topology {
            physical_block: 4096,
            io_min: 4096,
            io_opt: 512 * 1024,
            discard_granularity: 4096,
        };
        let l = ns_limits(topo, 9);
        assert_eq!(l.nsfeat, nsfeat::ATOMICS | nsfeat::OPTPERF);
        assert_eq!(l.nawun, 7, "atomic unit: 8 LBAs per physical block");
        assert_eq!(l.npwg, 7, "preferred write granularity: io_min");
        assert_eq!(l.npdg, 7, "preferred deallocate granularity");
        assert_eq!(l.nows, 1023, "optimal write size");

        // The same disk with 4 KiB LBAs: everything collapses to one LBA.
        let l = ns_limits(topo, 12);
        assert_eq!((l.nawun, l.npwg, l.npdg, l.nows), (0, 0, 0, 127));

        // A store with no topology (files, memory) advertises none of it,
        // as nvmet's file backend does.
        let l = ns_limits(Topology::default(), 9);
        assert_eq!(l.nsfeat, 0);
        assert_eq!((l.nawun, l.npwg, l.npdg, l.nows), (0, 0, 0, 0));

        // Unknown optional members stay 0 (= one LBA); a unit smaller than
        // the LBA cannot go below one LBA either.
        let l = ns_limits(
            Topology {
                physical_block: 4096,
                ..Topology::default()
            },
            9,
        );
        assert_eq!(l.nsfeat, nsfeat::ATOMICS | nsfeat::OPTPERF);
        assert_eq!((l.nawun, l.npwg, l.npdg, l.nows), (7, 0, 0, 0));
        let l = ns_limits(
            Topology {
                physical_block: 512,
                io_min: 512,
                ..Topology::default()
            },
            12,
        );
        assert_eq!((l.nawun, l.npwg), (0, 0));
    }
}
