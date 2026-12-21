//! Running blocking work off a queue thread.
//!
//! The admin thread serves every controller's admin queue, so a job that
//! takes milliseconds (an FFDHE exponentiation) must not run on it. [`run`]
//! hands the job to a small pool of helper threads and awaits the result on
//! the caller's io_uring through a mailbox. Jobs past the helper threads
//! queue, first in, first out: the pool never refuses one, as kernel nvmet
//! never fails an authentication for load.

use std::io;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Sender};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;

use iotgt::uring::mailbox::mailbox;

type Task = Box<dyn FnOnce() + Send>;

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

/// Helper threads and their job queue.
struct Pool {
    /// The submit side of the workers' job queue.
    tx: Sender<Task>,
    /// The number of helper threads.
    workers: usize,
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
        Ok(Pool { tx, workers })
    }

    /// [`run`] on this pool.
    async fn run<T, F>(&self, job: F) -> io::Result<T>
    where
        F: FnOnce() -> T + Send + 'static,
        T: Send + 'static,
    {
        let (tx, mut rx) = mailbox::<thread::Result<T>>()?;
        let abandoned = Abandon::default();
        let flag = Arc::clone(&abandoned.0);
        let task: Task = Box::new(move || {
            // Nobody awaits the result any more: skip the work.
            if flag.load(Ordering::Relaxed) {
                return;
            }
            let _ = tx.send(catch_unwind(AssertUnwindSafe(job)));
        });
        self.tx
            .send(task)
            .map_err(|_| io::Error::other("offload pool is gone"))?;
        rx.recv()
            .await?
            .map_err(|_| io::Error::other("offloaded job panicked"))
    }
}

/// Keeps every helper thread of the process's pool busy until it is
/// dropped; see [`block_pool`].
#[doc(hidden)]
pub struct PoolBlock(#[allow(dead_code)] Vec<Sender<()>>);

/// Test support: queues one job per helper thread that ends only when the
/// returned guard is dropped, so every job submitted after this call
/// stays queued until then. Integration tests run the target in their own process and
/// cannot see `cfg(test)` items, hence a public, undocumented function.
#[doc(hidden)]
pub fn block_pool() -> io::Result<PoolBlock> {
    let pool = pool()?;
    let mut gates = Vec::with_capacity(pool.workers);
    for _ in 0..pool.workers {
        let (gate, wait) = mpsc::channel::<()>();
        // `recv` returns once the guard drops the sender.
        pool.tx
            .send(Box::new(move || {
                let _ = wait.recv();
            }))
            .map_err(|_| io::Error::other("offload pool is gone"))?;
        gates.push(gate);
    }
    Ok(PoolBlock(gates))
}

/// Marks a job abandoned when its caller's future is dropped, so a worker
/// that has not started the job skips it. The flag orders no other memory.
#[derive(Default)]
struct Abandon(Arc<AtomicBool>);

impl Drop for Abandon {
    fn drop(&mut self) {
        self.0.store(true, Ordering::Relaxed);
    }
}

/// Run `job` on a pool thread and await its result on the caller's ring.
///
/// Jobs run in the order they arrive, and none is refused: past the
/// helper threads they queue. An admin session has at most one job, so
/// the queue holds at most one job per controller.
///
/// Dropping the future abandons the job. One still queued is skipped when
/// a worker reaches it; one already running finishes, and its result is
/// dropped on the worker, where the send into the dropped mailbox fails.
/// `auth_exec` drops the future when its queue closes or its session
/// moves on, so a teardown waits for no job.
///
/// A panicking job yields an error.
pub(crate) async fn run<T, F>(job: F) -> io::Result<T>
where
    F: FnOnce() -> T + Send + 'static,
    T: Send + 'static,
{
    pool()?.run(job).await
}

#[cfg(test)]
mod tests {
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
    fn jobs_past_the_helper_threads_queue_and_run_in_order() {
        // A pool of its own: the process's is shared with other tests.
        let pool = Pool::new(1).unwrap();
        // Each job waits for this lock while the test holds it.
        let gate = Arc::new(Mutex::new(()));
        let closed = gate.lock().unwrap();
        let ran = Arc::new(Mutex::new(Vec::new()));
        block_on(async {
            // One job runs and waits; the others queue behind it.
            let mut jobs: Vec<_> = (0..20usize)
                .map(|i| {
                    let (gate, ran) = (Arc::clone(&gate), Arc::clone(&ran));
                    Box::pin(pool.run(move || {
                        drop(gate.lock());
                        ran.lock().unwrap().push(i);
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
            drop(closed);
            for (i, job) in jobs.into_iter().enumerate() {
                assert_eq!(job.await.unwrap(), i);
            }
        });
        assert_eq!(*ran.lock().unwrap(), (0..20).collect::<Vec<_>>());
    }

    #[test]
    fn job_abandoned_in_the_queue_never_runs() {
        let pool = Pool::new(1).unwrap();
        let gate = Arc::new(Mutex::new(()));
        let closed = gate.lock().unwrap();
        let ran = Arc::new(Mutex::new(Vec::new()));
        let job = |name: &'static str, gated: bool| {
            let (gate, ran) = (Arc::clone(&gate), Arc::clone(&ran));
            Box::pin(pool.run(move || {
                if gated {
                    drop(gate.lock());
                }
                ran.lock().unwrap().push(name);
            }))
        };
        block_on(async {
            let mut running = job("running", true);
            let mut abandoned = job("abandoned", false);
            std::future::poll_fn(|cx| {
                assert!(running.as_mut().poll(cx).is_pending());
                assert!(abandoned.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            // Its caller goes away while it is queued behind `running`.
            drop(abandoned);
            drop(closed);
            running.await.unwrap();
            // Queued after the abandoned job, so the worker has passed it.
            job("next", false).await.unwrap();
        });
        assert_eq!(*ran.lock().unwrap(), ["running", "next"]);
    }

    #[test]
    fn job_abandoned_while_running_finishes_and_the_pool_carries_on() {
        let pool = Pool::new(1).unwrap();
        let gate = Arc::new(Mutex::new(()));
        let closed = gate.lock().unwrap();
        let ran = Arc::new(Mutex::new(false));
        block_on(async {
            let (g, r) = (Arc::clone(&gate), Arc::clone(&ran));
            let (started, wait_started) = mpsc::channel();
            let mut running = Box::pin(pool.run(move || {
                started.send(()).unwrap();
                drop(g.lock());
                *r.lock().unwrap() = true;
            }));
            std::future::poll_fn(|cx| {
                assert!(running.as_mut().poll(cx).is_pending());
                Poll::Ready(())
            })
            .await;
            // The worker has taken the job before its caller goes away.
            wait_started.recv().unwrap();
            drop(running);
            drop(closed);
            assert_eq!(pool.run(|| 7).await.unwrap(), 7);
        });
        assert!(*ran.lock().unwrap());
    }

    #[test]
    fn pool_carries_on_after_a_panicking_job() {
        let pool = Pool::new(1).unwrap();
        block_on(async {
            assert!(pool.run(|| -> usize { panic!("boom") }).await.is_err());
            assert_eq!(pool.run(|| 7).await.unwrap(), 7);
        });
    }
}
