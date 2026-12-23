//! The NVMe/TCP per-connection rendezvous: the core's
//! [`QueueCore<Sqe>`][QueueCore] plus this transport's ordered send
//! list, both owned by the connection's `iotgt::queue::Queue`. The recv
//! loop and the send loop share one `Rc<NvmeTcpQueue>`; the queue's slot
//! tasks share the same core and send list. None of them call each
//! other. The send-work types are owned here (an NVMe/RDMA transport has
//! no R2T; an NBD transport has no CQE — the work type is transport
//! property).

use std::cell::{Cell, RefCell};
use std::future::{Future, poll_fn};
use std::pin::pin;
use std::rc::Rc;
use std::task::{Poll, Waker};

use crate::spec::{Cqe, Sqe};
use crate::sqhd::SqHead;
use iotgt::engine::queue::QueueCore;
use iotgt::engine::slotq::{SendList, SlotState, Violation};

/// A completed command waiting for the send path.
#[derive(Debug, Clone, Copy)]
#[allow(missing_docs)]
pub struct Completion {
    pub tag: u16,
    pub cqe: Cqe,
    /// Bytes of read data in the slot buffer to send as C2HData
    /// before (or instead of, with the success flag) the response
    /// capsule.
    pub data_len: u32,
}

/// One unit of work for the send path. R2Ts originate from the
/// receive path (solicit write data) but must serialize with
/// responses on the wire, so they travel through the same list.
#[derive(Debug, Clone, Copy)]
#[allow(missing_docs)]
pub enum SendWork {
    Response(Completion),
    R2t {
        tag: u16,
        cid: u16,
        offset: u32,
        length: u32,
    },
}

/// The connection's shared queue state: the transport's view of an
/// `iotgt::queue::Queue<Sqe, SendWork>`. The core is reached through
/// `Deref` (`slots()`, `stats()`, `qid()`, ...); the methods
/// here are the ones that also push this transport's send work.
pub struct NvmeTcpQueue {
    /// Core-side NVMe queue context (slots, stats).
    nvme: Rc<QueueCore<Sqe>>,
    /// This transport's send list, which the slot tasks also push to.
    pub send: Rc<SendList<SendWork>>,
    /// SQ-head counter stamped into this queue's CQEs; shared with the
    /// dispatch context.
    pub sqhd: Rc<SqHead>,
    /// The liveness tick has closed the connection; see [`Self::end_recv`].
    recv_ended: Cell<bool>,
    /// The receive loop's waker, for [`Self::end_recv`]. Kept once set: a full
    /// queue waits for tags all the time, and this need not cost it a clone.
    recv_waker: RefCell<Option<Waker>>,
}

impl std::ops::Deref for NvmeTcpQueue {
    type Target = QueueCore<Sqe>;

    fn deref(&self) -> &Self::Target {
        &self.nvme
    }
}

impl NvmeTcpQueue {
    /// Wrap a queue's slot engine and send list (`Queue::core` /
    /// `Queue::send`) for the recv and send paths.
    pub fn new(
        nvme: Rc<QueueCore<Sqe>>,
        send: Rc<SendList<SendWork>>,
        sqhd: Rc<SqHead>,
    ) -> Rc<NvmeTcpQueue> {
        Rc::new(NvmeTcpQueue {
            nvme,
            send,
            sqhd,
            recv_ended: Cell::new(false),
            recv_waker: RefCell::new(None),
        })
    }

    /// End a receive loop that waits for a free tag or ring buffer, now or
    /// later. Shutting the socket down ends one that waits for the host, but
    /// not this one: what it waits for can depend on the host, which will not
    /// act now.
    pub fn end_recv(&self) {
        self.recv_ended.set(true);
        if let Some(waker) = self.recv_waker.take() {
            waker.wake();
        }
    }

    /// Claim a tag, waiting until one is free. `None` once the slot array is
    /// poisoned, or [`end_recv`](Self::end_recv) was called and no tag is
    /// free.
    pub async fn await_tag(&self) -> Option<u16> {
        self.until_ended(self.nvme.slots().await_tag())
            .await
            .flatten()
    }

    /// Run `wait`, a wait of the receive loop, to its end; `None` if it is
    /// not done once [`end_recv`](Self::end_recv) was called.
    pub async fn until_ended<T>(&self, wait: impl Future<Output = T>) -> Option<T> {
        let mut wait = pin!(wait);
        poll_fn(|cx| {
            if let Poll::Ready(out) = wait.as_mut().poll(cx) {
                return Poll::Ready(Some(out));
            }
            if self.recv_ended.get() {
                return Poll::Ready(None);
            }
            let mut waker = self.recv_waker.borrow_mut();
            if !waker.as_ref().is_some_and(|w| w.will_wake(cx.waker())) {
                *waker = Some(cx.waker().clone());
            }
            Poll::Pending
        })
        .await
    }

    /// Fail a command still in the receive phase (payload/digest)
    /// without dispatching it — e.g. a data-digest mismatch, where
    /// executing the write would persist corrupt data.
    pub fn complete_receiving(&self, tag: u16, cqe: Cqe) {
        if !self.nvme.slots().respond_receiving(tag) {
            return;
        }
        self.send.push(SendWork::Response(Completion {
            tag,
            cqe,
            data_len: 0,
        }));
    }

    /// Queue an R2T soliciting write data for `tag` (recv path side;
    /// the slot stays `Receiving`).
    pub fn solicit(&self, tag: u16, cid: u16, offset: u32, length: u32) {
        let found = self.nvme.slots().slot(tag).state();
        if found != SlotState::Receiving {
            self.nvme.slots().poison(Violation {
                tag,
                op: "solicit",
                found,
            });
            return;
        }
        self.send.push(SendWork::R2t {
            tag,
            cid,
            offset,
            length,
        });
    }
}
