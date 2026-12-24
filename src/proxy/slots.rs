//! Decrypt slots: how many connections are decrypted at once.
//!
//! An idle decrypted connection keeps its memory until it closes, so the number decrypted
//! at once is bounded (`Thresholds::max_decrypts`). A connection that finds every slot
//! taken, or memory low, waits for that to change, up to `Options::slot_wait`, and
//! meanwhile asks the decrypted connection that has been quiet longest, with no exchange
//! in progress, to close, the way a server ends an idle keep-alive connection. Only a
//! connection that has finished an exchange qualifies: an app that opens connections ahead
//! of its requests sends the first request on each, and one closed before it would fail.
//! Connections that close on their own free slots too: an app that closes one connection
//! and opens the next at once finds the first still waiting for its server to close.

use std::collections::HashMap;
use std::future::pending;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::sync::{Notify, OwnedSemaphorePermit, Semaphore};

/// How often a waiting connection looks for another idle one to ask, while the ones it
/// asked are still closing or turned out busy.
const ASK_AGAIN: Duration = Duration::from_millis(200);

/// A decrypted connection that can be asked to close while idle.
pub(crate) struct Evictable {
    /// An exchange finished and no other is in progress, as the connection last saw it.
    idle: AtomicBool,
    asked: AtomicBool,
    /// The host of a connection relayed byte for byte, which rewriting rules cannot reach.
    relayed_host: Option<String>,
    /// Rules cover that host now: the connection is to close once it is idle.
    retired: AtomicBool,
    notify: Notify,
}

impl Evictable {
    pub fn set_idle(&self, idle: bool) {
        self.idle.store(idle, Ordering::Release);
    }

    /// Has the connection close once idle.
    pub fn retire(&self) {
        self.retired.store(true, Ordering::Release);
        self.notify.notify_one();
    }

    pub fn is_retired(&self) -> bool {
        self.retired.load(Ordering::Acquire)
    }

    /// Returns once the connection is asked to close, for a waiting one or as retired.
    pub async fn asked(&self) {
        self.notify.notified().await;
    }

    /// An exchange began after all: the connection stays, and can be asked again later.
    pub fn decline(&self) {
        self.asked.store(false, Ordering::Release);
    }
}

/// Waits until `evictable` is asked to close; never returns without one.
pub(crate) async fn asked(evictable: Option<&Evictable>) {
    match evictable {
        Some(e) => e.asked().await,
        None => pending().await,
    }
}

pub(crate) struct Slots {
    semaphore: Arc<Semaphore>,
    connections: Mutex<HashMap<u64, Arc<Evictable>>>,
    waiting: AtomicUsize,
    wait: Duration,
    min_idle: Duration,
}

/// A decrypt slot, given back when dropped.
pub(crate) struct Permit(#[allow(dead_code)] OwnedSemaphorePermit);

pub(crate) enum Acquired {
    /// With how long it waited, if it did.
    Slot(Permit, Option<Duration>),
    TimedOut(Duration),
    /// A slot was free, but memory stayed low.
    LowMemory(Duration),
}

/// Takes the connection off the list of those that can be asked to close.
pub(crate) struct Registration<'a> {
    slots: &'a Slots,
    id: u64,
    pub evictable: Arc<Evictable>,
}

impl Drop for Registration<'_> {
    fn drop(&mut self) {
        self.slots.lock().remove(&self.id);
    }
}

impl Slots {
    pub fn new(count: usize, wait: Duration, min_idle: Duration) -> Slots {
        Slots {
            semaphore: Arc::new(Semaphore::new(count.max(1))),
            connections: Mutex::new(HashMap::new()),
            waiting: AtomicUsize::new(0),
            wait,
            min_idle,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, HashMap<u64, Arc<Evictable>>> {
        self.connections.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// An established decrypted connection, not idle until its first exchange finishes.
    /// `relayed_host` for one relayed byte for byte.
    pub fn register(&self, id: u64, relayed_host: Option<String>) -> Registration<'_> {
        let evictable = Arc::new(Evictable {
            idle: AtomicBool::new(false),
            asked: AtomicBool::new(false),
            relayed_host,
            retired: AtomicBool::new(false),
            notify: Notify::new(),
        });
        self.lock().insert(id, evictable.clone());
        Registration { slots: self, id, evictable }
    }

    /// Has the connections relayed byte for byte whose host is `covered` close once idle.
    pub fn retire(&self, covered: impl Fn(&str) -> bool) {
        for evictable in self.lock().values() {
            if evictable.relayed_host.as_deref().is_some_and(&covered) {
                evictable.retire();
            }
        }
    }

    /// `quiet` says how long a flow has carried no data, `low_on_memory` whether another
    /// decrypted connection has to wait for memory.
    pub async fn acquire(
        &self,
        quiet: impl Fn(u64) -> Option<Duration>,
        low_on_memory: impl Fn() -> bool,
    ) -> Acquired {
        let mut permit = self.semaphore.clone().try_acquire_owned().ok();
        if !low_on_memory() {
            if let Some(permit) = permit {
                return Acquired::Slot(Permit(permit), None);
            }
        }
        let started = Instant::now();
        let deadline = tokio::time::Instant::now() + self.wait;
        self.waiting.fetch_add(1, Ordering::AcqRel);
        let acquire = self.semaphore.clone().acquire_owned();
        tokio::pin!(acquire);
        let ready = loop {
            self.ask_one(&quiet);
            let next = (tokio::time::Instant::now() + ASK_AGAIN).min(deadline);
            tokio::select! {
                granted = &mut acquire, if permit.is_none() => permit = granted.ok(),
                () = tokio::time::sleep_until(next) => {}
            }
            if permit.is_some() && !low_on_memory() {
                break true;
            }
            if tokio::time::Instant::now() >= deadline {
                break false;
            }
        };
        self.waiting.fetch_sub(1, Ordering::AcqRel);
        match permit {
            Some(permit) if ready => Acquired::Slot(Permit(permit), Some(started.elapsed())),
            Some(_) => Acquired::LowMemory(started.elapsed()),
            None => Acquired::TimedOut(started.elapsed()),
        }
    }

    /// Asks the idle connection quiet longest to close, unless enough are closing for
    /// the connections waiting already. True when it asked one.
    fn ask_one(&self, quiet: &impl Fn(u64) -> Option<Duration>) -> bool {
        let connections: Vec<(u64, Arc<Evictable>)> = self.lock().iter().map(|(id, e)| (*id, e.clone())).collect();
        let asked = connections.iter().filter(|(_, e)| e.asked.load(Ordering::Acquire)).count();
        if asked >= self.waiting.load(Ordering::Acquire) {
            return false;
        }
        let candidate = connections
            .into_iter()
            .filter(|(_, e)| e.idle.load(Ordering::Acquire) && !e.asked.load(Ordering::Acquire))
            .filter_map(|(id, e)| quiet(id).filter(|q| *q >= self.min_idle).map(|q| (q, e)))
            .max_by_key(|(q, _)| *q);
        let Some((_, evictable)) = candidate else { return false };
        if evictable.asked.swap(true, Ordering::AcqRel) {
            return false;
        }
        evictable.notify.notify_one();
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap()
    }

    #[test]
    fn a_free_slot_is_taken_at_once() {
        let slots = Slots::new(1, Duration::from_millis(50), Duration::ZERO);
        runtime().block_on(async {
            assert!(matches!(slots.acquire(|_| None, || false).await, Acquired::Slot(_, None)));
        });
    }

    #[test]
    fn a_full_set_times_out_and_asks_nobody_busy() {
        let slots = Slots::new(1, Duration::from_millis(50), Duration::ZERO);
        runtime().block_on(async {
            let Acquired::Slot(_held, _) = slots.acquire(|_| None, || false).await else { panic!() };
            let registration = slots.register(1, None);
            let Acquired::TimedOut(waited) = slots.acquire(|_| Some(Duration::from_secs(5)), || false).await else { panic!() };
            assert!(waited >= Duration::from_millis(50));
            assert!(!registration.evictable.asked.load(Ordering::Acquire), "a busy connection is not asked");
        });
    }

    #[test]
    fn the_idle_connection_quiet_longest_is_asked_and_its_slot_taken() {
        let slots = Arc::new(Slots::new(2, Duration::from_secs(5), Duration::from_millis(100)));
        runtime().block_on(async {
            let Acquired::Slot(first, _) = slots.acquire(|_| None, || false).await else { panic!() };
            let Acquired::Slot(second, _) = slots.acquire(|_| None, || false).await else { panic!() };
            let older = slots.register(1, None);
            let newer = slots.register(2, None);
            let recent = slots.register(3, None);
            let fresh = slots.register(4, None);
            for registration in [&older, &newer, &recent] {
                registration.evictable.set_idle(true);
            }
            // The fresh one, quiet longest, has not finished an exchange yet.
            let quiet = |id: u64| Some(Duration::from_millis([0, 900, 500, 50, 2000][id as usize]));
            let closing = older.evictable.clone();
            let (acquired, ()) = tokio::join!(slots.acquire(quiet, || false), async move {
                closing.asked().await;
                drop(first);
            });
            assert!(matches!(acquired, Acquired::Slot(_, Some(_))));
            assert!(!newer.evictable.asked.load(Ordering::Acquire), "one closing connection was enough");
            assert!(!recent.evictable.asked.load(Ordering::Acquire));
            assert!(!fresh.evictable.asked.load(Ordering::Acquire), "a connection is asked only after an exchange");
            drop(second);
        });
    }

    #[test]
    fn only_connections_relayed_byte_for_byte_are_retired() {
        let slots = Slots::new(4, Duration::ZERO, Duration::ZERO);
        runtime().block_on(async {
            let covered = slots.register(1, Some("a.test".into()));
            let other = slots.register(2, Some("b.test".into()));
            let by_exchange = slots.register(3, None);
            slots.retire(|host| host == "a.test");
            covered.evictable.asked().await;
            assert!(covered.evictable.is_retired());
            assert!(!other.evictable.is_retired() && !by_exchange.evictable.is_retired());
        });
    }

    #[test]
    fn low_memory_makes_a_connection_wait_though_slots_are_free() {
        let slots = Slots::new(8, Duration::from_secs(5), Duration::ZERO);
        runtime().block_on(async {
            let idle = slots.register(1, None);
            idle.evictable.set_idle(true);
            let closing = idle.evictable.clone();
            let low = AtomicBool::new(true);
            let (acquired, ()) = tokio::join!(
                slots.acquire(|_| Some(Duration::from_secs(1)), || low.load(Ordering::Acquire)),
                async {
                    closing.asked().await;
                    low.store(false, Ordering::Release);
                }
            );
            assert!(matches!(acquired, Acquired::Slot(_, Some(_))));
        });
    }

    #[test]
    fn a_connection_that_only_lacks_memory_says_so_and_gives_its_slot_back() {
        let slots = Slots::new(1, Duration::from_millis(50), Duration::ZERO);
        runtime().block_on(async {
            assert!(matches!(slots.acquire(|_| None, || true).await, Acquired::LowMemory(_)));
            assert!(matches!(slots.acquire(|_| None, || false).await, Acquired::Slot(_, None)));
        });
    }

    #[test]
    fn a_connection_that_declines_is_passed_over_for_the_next() {
        let slots = Arc::new(Slots::new(1, Duration::from_secs(5), Duration::ZERO));
        runtime().block_on(async {
            let Acquired::Slot(held, _) = slots.acquire(|_| None, || false).await else { panic!() };
            let busy = slots.register(1, None);
            let idle = slots.register(2, None);
            busy.evictable.set_idle(true);
            idle.evictable.set_idle(true);
            let quiet = |id: u64| Some(Duration::from_millis(if id == 1 { 900 } else { 100 }));
            let (declining, closing) = (busy.evictable.clone(), idle.evictable.clone());
            let (acquired, (), ()) = tokio::join!(
                slots.acquire(quiet, || false),
                async move {
                    declining.asked().await;
                    declining.set_idle(false);
                    declining.decline();
                },
                async move {
                    closing.asked().await;
                    drop(held);
                }
            );
            assert!(matches!(acquired, Acquired::Slot(_, Some(_))));
        });
    }
}
