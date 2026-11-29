//! Structured zero-allocation pipelines (`Record<N>` over SPSC rings with intrusive wait stack).

use crate::qasync_ring::{PinGuard, SpscRing};

/// Compile-time-sized structured pipeline message (always `Copy`, never heap-allocated).
#[repr(C, align(64))]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct Record<const N: usize> {
    pub seq: u64,
    pub tag: u32,
    pub len: u32,
    pub payload: [u8; N],
}

impl<const N: usize> Record<N> {
    pub const fn zeroed() -> Self {
        Self {
            seq: 0,
            tag: 0,
            len: 0,
            payload: [0u8; N],
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Backpressure {
    Sent,
    FullParked,
    WaitQueueFull,
}

/// Typed SPSC pipeline stage connector with structural intrusive wait-stack backpressure.
pub struct PipelineChannel<T: Copy, const CAP: usize, const MAX_WAITERS: usize> {
    ring: SpscRing<T, CAP>,
    waiters: [Option<usize>; MAX_WAITERS],
    wait_len: usize,
}

impl<T: Copy, const CAP: usize, const MAX_WAITERS: usize> Default
    for PipelineChannel<T, CAP, MAX_WAITERS>
{
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Copy, const CAP: usize, const MAX_WAITERS: usize> PipelineChannel<T, CAP, MAX_WAITERS> {
    pub const fn new() -> Self {
        Self {
            ring: SpscRing::new(),
            waiters: [None; MAX_WAITERS],
            wait_len: 0,
        }
    }

    /// Sends a `Copy` record; if full, parks `producer_fiber_id` on the fixed intrusive wait stack.
    pub fn send_or_park(&mut self, producer_fiber_id: usize, val: T) -> Backpressure {
        let pin = PinGuard::pin();
        if self.ring.push(&pin, val).is_ok() {
            return Backpressure::Sent;
        }
        if self.wait_len < MAX_WAITERS {
            self.waiters[self.wait_len] = Some(producer_fiber_id);
            self.wait_len += 1;
            Backpressure::FullParked
        } else {
            Backpressure::WaitQueueFull
        }
    }

    /// Drains one record and returns `(record, woken_producer_fiber_id)` for structural backpressure wakeup.
    pub fn recv_and_wake(&mut self) -> Option<(T, Option<usize>)> {
        let val = self.ring.pop()?;
        let woken = if self.wait_len > 0 {
            self.wait_len -= 1;
            self.waiters[self.wait_len].take()
        } else {
            None
        };
        Some((val, woken))
    }

    pub fn is_empty(&self) -> bool {
        self.ring.is_empty()
    }

    pub fn waiters_len(&self) -> usize {
        self.wait_len
    }
}
