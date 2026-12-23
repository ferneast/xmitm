//! A process-wide cap on the bytes the proxy holds in memory on their way through.
//!
//! A flow read hands over whatever the system has queued, from 1.5 KiB up to 256 KiB
//! (iOS 27.3), so the cap counts bytes rather than chunks. A connection takes bytes
//! before a read it cannot size ([`Budget::acquire`]), accounts for what it did not
//! reserve once the data is in memory ([`Held::set`], [`Budget::charge`]), and gives it
//! back by dropping the [`Held`] once the data has left the process. Bytes are counted
//! where they really are: a chunk fed to TLS is given back at once, and the TLS output
//! it produced is charged until it is written, which for the app side means until the
//! host releases the buffer.
//!
//! Waiters are served in arrival order: a large request at the head holds back smaller
//! ones behind it, so a busy upload cannot be starved by a stream of small reads.

use std::collections::VecDeque;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::sync::oneshot;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct BudgetSnapshot {
    pub limit: usize,
    pub in_use: usize,
    /// Highest `in_use` since the last reset.
    pub peak: usize,
    /// Acquisitions queued right now.
    pub waiting: usize,
    /// Acquisitions that had to queue, since the budget was created.
    pub waits: u64,
    /// Largest amount by which `in_use` went past `limit`, since the last reset.
    pub overdraft_peak: usize,
}

struct Waiter {
    id: u64,
    bytes: usize,
    grant: oneshot::Sender<()>,
}

struct State {
    limit: usize,
    in_use: usize,
    peak: usize,
    waits: u64,
    overdraft_peak: usize,
    queue: VecDeque<Waiter>,
    next_id: u64,
}

impl State {
    /// A request larger than the whole limit is granted once nothing else is in use, so
    /// it cannot wait forever.
    fn fits(&self, bytes: usize) -> bool {
        self.in_use + bytes <= self.limit || self.in_use == 0
    }

    fn grant(&mut self, bytes: usize) {
        self.in_use += bytes;
        self.peak = self.peak.max(self.in_use);
        self.overdraft_peak = self.overdraft_peak.max(self.in_use.saturating_sub(self.limit));
    }

    fn drain(&mut self) {
        while self.queue.front().is_some_and(|w| self.fits(w.bytes)) {
            let Some(waiter) = self.queue.pop_front() else { break };
            self.grant(waiter.bytes);
            // A receiver dropped meanwhile gives the bytes back in its guard.
            let _ = waiter.grant.send(());
        }
    }
}

/// Thread-safe: bytes are given back from whatever thread releases a buffer.
pub struct Budget {
    state: Mutex<State>,
}

impl Budget {
    pub fn new(limit: usize) -> Arc<Budget> {
        Arc::new(Budget {
            state: Mutex::new(State {
                limit: limit.max(1),
                in_use: 0,
                peak: 0,
                waits: 0,
                overdraft_peak: 0,
                queue: VecDeque::new(),
                next_id: 0,
            }),
        })
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, State> {
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Waits until `bytes` fit under the limit. Dropping the future before it completes
    /// leaves nothing counted.
    pub async fn acquire(self: &Arc<Self>, bytes: usize) -> Held {
        if bytes == 0 {
            return Held { budget: self.clone(), bytes: 0 };
        }
        let receiver = {
            let mut state = self.lock();
            if state.queue.is_empty() && state.fits(bytes) {
                state.grant(bytes);
                return Held { budget: self.clone(), bytes };
            }
            state.waits += 1;
            state.next_id += 1;
            let id = state.next_id;
            let (grant, receiver) = oneshot::channel();
            state.queue.push_back(Waiter { id, bytes, grant });
            Pending { budget: self.clone(), id, bytes, receiver, done: false }
        };
        receiver.wait().await
    }

    /// Counts bytes that are already in memory, without waiting.
    pub fn charge(self: &Arc<Self>, bytes: usize) -> Held {
        if bytes > 0 {
            self.lock().grant(bytes);
        }
        Held { budget: self.clone(), bytes }
    }

    /// Counts bytes already in memory if they fit under the limit; None when they do not.
    /// Ignores the queue: what it grants is small and given back at once, and waiting
    /// readers are not held up by it for long.
    pub fn try_charge(self: &Arc<Self>, bytes: usize) -> Option<Held> {
        let mut state = self.lock();
        if state.in_use + bytes > state.limit {
            return None;
        }
        state.grant(bytes);
        Some(Held { budget: self.clone(), bytes })
    }

    fn release(&self, bytes: usize) {
        if bytes == 0 {
            return;
        }
        let mut state = self.lock();
        state.in_use = state.in_use.saturating_sub(bytes);
        state.drain();
    }

    /// Changes the cap; waiters that now fit are let through. In-use bytes above a lower
    /// limit stay counted and only hold back new requests.
    #[allow(dead_code)]
    pub fn set_limit(&self, limit: usize) {
        let mut state = self.lock();
        state.limit = limit.max(1);
        state.drain();
    }

    pub fn snapshot(&self) -> BudgetSnapshot {
        let state = self.lock();
        BudgetSnapshot {
            limit: state.limit,
            in_use: state.in_use,
            peak: state.peak,
            waiting: state.queue.len(),
            waits: state.waits,
            overdraft_peak: state.overdraft_peak,
        }
    }

    pub fn reset_peak(&self) {
        let mut state = self.lock();
        state.peak = state.in_use;
        state.overdraft_peak = state.in_use.saturating_sub(state.limit);
    }
}

/// An acquisition waiting in the queue. Dropped before its grant was observed, it takes
/// itself out of the queue, or gives the bytes back if the grant raced the drop.
struct Pending {
    budget: Arc<Budget>,
    id: u64,
    bytes: usize,
    receiver: oneshot::Receiver<()>,
    done: bool,
}

impl Pending {
    async fn wait(mut self) -> Held {
        // The sender lives in the queue until it is granted, and is only dropped unsent
        // when this guard removes it, so the receive always succeeds.
        let _ = (&mut self.receiver).await;
        self.done = true;
        Held { budget: self.budget.clone(), bytes: self.bytes }
    }
}

impl Drop for Pending {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let mut state = self.budget.lock();
        if let Some(index) = state.queue.iter().position(|w| w.id == self.id) {
            state.queue.remove(index);
            // It may have been holding back smaller requests behind it.
            state.drain();
        } else {
            state.in_use = state.in_use.saturating_sub(self.bytes);
            state.drain();
        }
    }
}

/// Bytes counted in the budget, given back when dropped.
pub struct Held {
    budget: Arc<Budget>,
    bytes: usize,
}

impl Held {
    /// Settles what is counted to `bytes`: charges the difference without waiting, or
    /// gives the excess back.
    pub fn set(&mut self, bytes: usize) {
        if bytes > self.bytes {
            self.budget.lock().grant(bytes - self.bytes);
        } else {
            self.budget.release(self.bytes - bytes);
        }
        self.bytes = bytes;
    }
}

impl Drop for Held {
    fn drop(&mut self) {
        self.budget.release(self.bytes);
    }
}

/// How much a direction reserves before its next flow read.
///
/// The size of a flow read is only known once it returns, so the reservation follows
/// the last read: a direction that is uploading reserves a full chunk and queues behind
/// other uploads before it reads, one that only carries requests reserves little.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReadPacer {
    reservation: usize,
}

impl ReadPacer {
    pub const FLOOR: usize = 4 * 1024;
    /// The largest flow read seen on iOS 27.3. A larger read is charged, not refused.
    pub const CEILING: usize = 256 * 1024;
    /// Reservations up to this are held through the whole read. A larger one is held
    /// only for `GRACE`: an upload's data is already queued and returns at once, while a
    /// connection that went idle after an upload must not sit on a full chunk of budget.
    pub const HOLD_LIMIT: usize = 16 * 1024;
    pub const GRACE: Duration = Duration::from_millis(25);

    pub fn new() -> ReadPacer {
        ReadPacer { reservation: Self::HOLD_LIMIT }
    }

    /// For the reads that bring a new connection's first request. The app sends it, with
    /// as much of its body as fits, right behind the end of its TLS handshake, so these can
    /// be full chunks: connections that start uploading together then queue for the budget
    /// before they read rather than all exceed it at once.
    pub fn first_request() -> ReadPacer {
        ReadPacer { reservation: Self::CEILING }
    }

    pub fn reservation(&self) -> usize {
        self.reservation
    }

    pub fn record(&mut self, bytes: usize) {
        self.reservation = bytes.clamp(Self::FLOOR, Self::CEILING);
    }

    /// The app is known to have this much more to send: the next read can bring all of it,
    /// however little the last one did.
    pub fn expect(&mut self, bytes: u64) {
        self.reservation = self.reservation.max(bytes.min(Self::CEILING as u64) as usize);
    }

    /// None: hold the reservation until the read returns.
    pub fn hold_time(&self) -> Option<Duration> {
        (self.reservation > Self::HOLD_LIMIT).then_some(Self::GRACE)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn runtime() -> tokio::runtime::Runtime {
        tokio::runtime::Builder::new_current_thread().enable_time().build().unwrap()
    }

    #[test]
    fn a_first_request_reserves_a_full_chunk_only_briefly() {
        let mut pacer = ReadPacer::first_request();
        assert_eq!((pacer.reservation(), pacer.hold_time()), (ReadPacer::CEILING, Some(ReadPacer::GRACE)));
        pacer.record(700);
        assert_eq!((pacer.reservation(), pacer.hold_time()), (ReadPacer::FLOOR, None));
    }

    #[test]
    fn a_body_still_to_come_raises_the_reservation() {
        let mut pacer = ReadPacer::new();
        pacer.record(1500);
        pacer.expect(0);
        assert_eq!(pacer.reservation(), ReadPacer::FLOOR);
        pacer.expect(100_000);
        assert_eq!((pacer.reservation(), pacer.hold_time()), (100_000, Some(ReadPacer::GRACE)));
        pacer.expect(u64::MAX);
        assert_eq!(pacer.reservation(), ReadPacer::CEILING);
        pacer.record(1500);
        assert_eq!(pacer.reservation(), ReadPacer::FLOOR);
    }

    #[test]
    fn grants_within_the_limit_and_queues_beyond_it() {
        runtime().block_on(async {
            let budget = Budget::new(100);
            let a = budget.acquire(60).await;
            let mut waiting = Box::pin(budget.acquire(60));
            assert!(futures_poll(&mut waiting).is_none(), "60 + 60 does not fit");
            assert_eq!(budget.snapshot().waiting, 1);
            drop(a);
            let b = futures_poll(&mut waiting).expect("granted once the first is released");
            assert_eq!(budget.snapshot().in_use, 60);
            drop(b);
            assert_eq!(budget.snapshot().in_use, 0);
            assert_eq!(budget.snapshot().waits, 1);
        });
    }

    #[test]
    fn an_oversized_request_is_granted_when_nothing_else_is_in_use() {
        runtime().block_on(async {
            let budget = Budget::new(100);
            let held = budget.acquire(500).await;
            let s = budget.snapshot();
            assert_eq!((s.in_use, s.overdraft_peak), (500, 400));
            drop(held);
        });
    }

    #[test]
    fn waiters_are_served_in_arrival_order() {
        runtime().block_on(async {
            let budget = Budget::new(100);
            let first = budget.acquire(90).await;
            let mut large = Box::pin(budget.acquire(80));
            let mut small = Box::pin(budget.acquire(5));
            assert!(futures_poll(&mut large).is_none());
            assert!(futures_poll(&mut small).is_none(), "small waits behind large though it would fit");
            drop(first);
            assert!(futures_poll(&mut large).is_some());
            assert!(futures_poll(&mut small).is_some());
        });
    }

    #[test]
    fn a_dropped_waiter_counts_nothing_and_lets_the_next_through() {
        runtime().block_on(async {
            let budget = Budget::new(100);
            let first = budget.acquire(90).await;
            let mut large = Box::pin(budget.acquire(80));
            let mut small = Box::pin(budget.acquire(5));
            assert!(futures_poll(&mut large).is_none());
            assert!(futures_poll(&mut small).is_none());
            drop(large);
            let s = futures_poll(&mut small).expect("no longer held back");
            assert_eq!(budget.snapshot().in_use, 95);
            drop((first, s));
            assert_eq!(budget.snapshot().in_use, 0);
        });
    }

    #[test]
    fn a_grant_that_races_the_drop_is_given_back() {
        runtime().block_on(async {
            let budget = Budget::new(100);
            let first = budget.acquire(90).await;
            let mut waiting = Box::pin(budget.acquire(50));
            assert!(futures_poll(&mut waiting).is_none());
            drop(first); // grants the waiter
            drop(waiting); // before it observed the grant
            assert_eq!(budget.snapshot().in_use, 0);
        });
    }

    #[test]
    fn held_bytes_settle_up_and_down() {
        runtime().block_on(async {
            let budget = Budget::new(100);
            let mut held = budget.acquire(10).await;
            held.set(150);
            assert_eq!(budget.snapshot().in_use, 150);
            held.set(4);
            assert_eq!(budget.snapshot().in_use, 4);
            let charged = budget.charge(20);
            assert_eq!(budget.snapshot().in_use, 24);
            drop((held, charged));
            assert_eq!(budget.snapshot().in_use, 0);
        });
    }

    #[test]
    fn the_pacer_follows_the_last_read_within_its_bounds() {
        let mut pacer = ReadPacer::new();
        assert_eq!(pacer.reservation(), ReadPacer::HOLD_LIMIT);
        assert_eq!(pacer.hold_time(), None);
        pacer.record(1);
        assert_eq!(pacer.reservation(), ReadPacer::FLOOR);
        pacer.record(10 << 20);
        assert_eq!(pacer.reservation(), ReadPacer::CEILING);
        assert_eq!(pacer.hold_time(), Some(ReadPacer::GRACE));
    }

    /// Polls once with a no-op waker.
    fn futures_poll<F: std::future::Future + Unpin>(future: &mut F) -> Option<F::Output> {
        use std::task::{Context, Poll, Waker};
        let mut cx = Context::from_waker(Waker::noop());
        match std::pin::Pin::new(future).poll(&mut cx) {
            Poll::Ready(v) => Some(v),
            Poll::Pending => None,
        }
    }
}
