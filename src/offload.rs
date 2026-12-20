//! Running blocking work off a queue thread.
//!
//! The admin thread serves every controller's admin queue, so a job that
//! takes milliseconds (an FFDHE exponentiation) must not run on it. [`run`]
//! hands the job to a small pool of helper threads and awaits the result on
//! the caller's io_uring through a mailbox. The pool holds a bounded number
//! of jobs; past it, [`run`] refuses the job at once.

use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use iotgt::uring::mailbox::mailbox;

type Task = Box<dyn FnOnce() + Send>;

/// The most jobs the pool holds per worker, queued or running.
const JOBS_PER_WORKER: usize = 4;

/// The process's pool, created on first use so no thread exists before
/// the per-port fork.
static POOL: OnceLock<Pool> = OnceLock::new();

fn pool() -> io::Result<&'static Pool> {
    if let Some(pool) = POOL.get() {
        return Ok(pool);
    }
    let workers = thread::available_parallelism()
        .map_or(1, |n| n.get())
        .min(4);
    let pool = Pool::new(workers)?;
    // If another caller won the race, `pool` drops and its workers exit.
    Ok(POOL.get_or_init(|| pool))
}

/// Helper threads, and the count of the jobs they hold.
struct Pool {
    /// The submit side of the workers' job queue.
    tx: Sender<Task>,
    /// Jobs queued or running: one per live [`Slot`], at most `cap`.
    held: Arc<AtomicUsize>,
    /// [`JOBS_PER_WORKER`] per worker.
    cap: usize,
}

impl Pool {
    /// A pool of `workers` threads named `iotgt-offload`.
    fn new(workers: usize) -> io::Result<Pool> {
        let (tx, rx) = mpsc::channel::<Task>();
        let rx = Arc::new(Mutex::new(rx));
        // A failed spawn returns the error: `tx` drops, the workers already
        // started see a closed channel and exit, and a later call retries.
        for _ in 0..workers {
            let rx = rx.clone();
            thread::Builder::new()
                .name("iotgt-offload".into())
                .spawn(move || {
                    loop {
                        // The guard is released before the task runs.
                        let task = rx.lock().unwrap_or_else(|e| e.into_inner()).recv();
                        match task {
                            Ok(task) => task(),
                            Err(_) => break,
                        }
                    }
                })?;
        }
        Ok(Pool {
            tx,
            held: Arc::default(),
            cap: JOBS_PER_WORKER * workers,
        })
    }

    /// [`run`] on this pool.
    async fn run<T, F>(&self, job: F) -> io::Result<T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let slot = Slot::take(&self.held, self.cap)
            .ok_or_else(|| io::Error::new(io::ErrorKind::WouldBlock, "offload pool busy"))?;
        let (tx, mut rx) = mailbox::<thread::Result<T>>()?;
        let task: Task = Box::new(move || {
            let r = catch_unwind(AssertUnwindSafe(job));
            // The job has finished, panicking or not: its place is given
            // back before the caller can see the result, and whether or not
            // the caller's mailbox is still there.
            drop(slot);
            let _ = tx.send(r);
        });
        // A job that never reaches a worker gives its place back here.
        self.tx
            .send(task)
            .map_err(|_| io::Error::other("offload pool is gone"))?;
        rx.recv()
            .await?
            .map_err(|_| io::Error::other("offloaded job panicked"))
    }
}

/// A job's place in its pool: taken by [`Pool::run`], given back on the
/// worker once the job has finished, or wherever the job is dropped if it
/// never reaches one.
struct Slot(Arc<AtomicUsize>);

impl Slot {
    /// A place in a pool that holds `held` jobs, if that is fewer than
    /// `cap`.
    fn take(held: &Arc<AtomicUsize>, cap: usize) -> Option<Slot> {
        // The count orders no other memory. A caller that has seen a job's
        // result sees its place given back: the worker gives it back
        // before it sends the result through the mailbox's lock. A plain
        // compare-exchange loop: `fetch_update` is deprecated from Rust
        // 1.99, and its replacement, `try_update`, is newer than the MSRV.
        let mut n = held.load(Ordering::Relaxed);
        loop {
            if n >= cap {
                return None;
            }
            match held.compare_exchange_weak(n, n + 1, Ordering::Relaxed, Ordering::Relaxed) {
                Ok(_) => return Some(Slot(Arc::clone(held))),
                Err(now) => n = now,
            }
        }
    }
}

impl Drop for Slot {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

/// Run `job` on a pool thread and await its result on the caller's ring.
///
/// The process's pool holds at most [`JOBS_PER_WORKER`] jobs per worker,
/// queued or running. Past that, `run` refuses the job at once, with
/// [`io::ErrorKind::WouldBlock`] ("offload pool busy"). A job takes its
/// place at the first poll and gives it back once it has finished, a
/// panicking one too.
///
/// The cap bounds how long a closing connection waits for its job. A
/// queue that closes does not drop the future awaiting the job: its slot
/// task stays, the job runs to completion, and the caller drops the result
/// after the await (`auth_exec` finds the queue no longer serving). An
/// admin session has at most one job, so the wait is for at most the
/// cap's jobs, spread over the workers.
///
/// A panicking job yields an error. Dropping the future early drops the
/// mailbox, so the worker's send fails and the result is dropped there.
#[cfg_attr(not(test), allow(dead_code))]
pub(crate) async fn run<T, F>(job: F) -> io::Result<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    pool()?.run(job).await
}

#[cfg(test)]
mod tests {
    use std::pin::pin;
    use std::task::Poll;

    use super::*;
    use iotgt::uring::{QueueRuntime, RingConfig};

    fn block_on<F: std::future::Future>(f: F) -> F::Output {
        QueueRuntime::new(RingConfig::default())
            .unwrap()
            .block_on(f)
    }

    #[test]
    fn job_runs_on_another_thread_and_returns() {
        let here = std::thread::current().id();
        let (v, there) = block_on(run(|| (41 + 1, std::thread::current().id()))).unwrap();
        assert_eq!(v, 42);
        assert_ne!(here, there);
    }

    #[test]
    fn panicking_job_is_an_error() {
        let r = block_on(run(|| -> u32 { panic!("boom") }));
        assert!(r.is_err());
    }

    #[test]
    fn many_jobs_all_complete() {
        block_on(async {
            for i in 0..16usize {
                assert_eq!(run(move || i).await.unwrap(), i);
            }
        });
    }

    #[test]
    fn full_pool_refuses_jobs_until_they_finish() {
        // A pool of its own: the process's is shared with other tests.
        let pool = Pool::new(1).unwrap();
        let cap = pool.cap;
        assert_eq!(cap, JOBS_PER_WORKER);
        // Each job waits for this lock while the test holds it.
        let gate = Arc::new(Mutex::new(()));
        let closed = gate.lock().unwrap();
        block_on(async {
            // A panicking job gives its place back...
            assert!(pool.run(|| -> usize { panic!("boom") }).await.is_err());
            // ...so `cap` jobs fit: one runs and waits, the others queue.
            let mut jobs: Vec<_> = (0..cap)
                .map(|i| {
                    let gate = Arc::clone(&gate);
                    Box::pin(pool.run(move || {
                        drop(gate.lock());
                        i
                    }))
                })
                .collect();
            std::future::poll_fn(|cx| {
                for job in &mut jobs {
                    assert!(job.as_mut().poll(cx).is_pending(), "a job was refused");
                }
                Poll::Ready(())
            })
            .await;
            assert_eq!(pool.held.load(Ordering::Relaxed), cap);
            // The pool is full: the next job is refused at its first poll.
            let next =
                std::future::poll_fn(|cx| Poll::Ready(pin!(pool.run(move || cap)).poll(cx))).await;
            let Poll::Ready(Err(err)) = next else {
                panic!("a job past the cap was taken");
            };
            assert_eq!(
                (err.kind(), err.to_string().as_str()),
                (io::ErrorKind::WouldBlock, "offload pool busy")
            );
            // Let the jobs run: each gives its place back as it finishes.
            drop(closed);
            for (i, job) in jobs.into_iter().enumerate() {
                assert_eq!(job.await.unwrap(), i);
            }
            assert_eq!(pool.held.load(Ordering::Relaxed), 0);
            assert_eq!(pool.run(|| 7).await.unwrap(), 7);
        });
    }
}
