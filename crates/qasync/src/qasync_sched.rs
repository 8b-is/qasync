//! Per-CPU scheduler loop owning its `local_ring`, fixed-capacity `SleepTree`,
//! pluggable `IoBackend`, and slow-path work stealer.

use crate::qasync_fiber::{qasync_switch, Context, Fiber, FiberState};
use crate::qasync_ring::{PinGuard, SpscRing};

/// Pluggable I/O backend decoupled from OS-specific APIs (`io_uring`, kqueue, bare-metal MMIO).
pub trait IoBackend {
    /// Non-blocking poll for ready I/O completions; returns number of woken fibers.
    fn poll_io(&mut self) -> usize;
    /// Park the CPU core cheaply when the local ring is empty (`WFE`, `UMWAIT`, or pause).
    fn park_idle(&mut self);
}

/// Zero-cost bare-metal no-op I/O backend using architecture hardware pause/wait.
#[derive(Copy, Clone, Default)]
pub struct NoopIoBackend;

impl IoBackend for NoopIoBackend {
    #[inline(always)]
    fn poll_io(&mut self) -> usize {
        0
    }

    #[inline(always)]
    fn park_idle(&mut self) {
        crate::arch::cpu_relax();
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SleepEntry {
    pub wake_tick: u64,
    pub fiber_id: usize,
}

/// Error returned when inserting into a full [`SleepTree`].
#[derive(Copy, Clone, Debug, Eq, PartialEq)]
pub struct SleepTreeFull;

/// Zero-allocation fixed-capacity sleep queue (min-sorted on `wake_tick`).
pub struct SleepTree<const MAX_SLEEP: usize> {
    entries: [Option<SleepEntry>; MAX_SLEEP],
    len: usize,
}

impl<const MAX_SLEEP: usize> Default for SleepTree<MAX_SLEEP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_SLEEP: usize> SleepTree<MAX_SLEEP> {
    pub const fn new() -> Self {
        Self {
            entries: [None; MAX_SLEEP],
            len: 0,
        }
    }

    pub fn len(&self) -> usize {
        self.len
    }

    pub fn is_empty(&self) -> bool {
        self.len == 0
    }

    pub fn insert(&mut self, wake_tick: u64, fiber_id: usize) -> Result<(), SleepTreeFull> {
        if self.len >= MAX_SLEEP {
            return Err(SleepTreeFull);
        }
        let mut idx = self.len;
        self.entries[idx] = Some(SleepEntry {
            wake_tick,
            fiber_id,
        });
        self.len += 1;

        while idx > 0 {
            let prev = self.entries[idx - 1].unwrap();
            let curr = self.entries[idx].unwrap();
            if curr.wake_tick < prev.wake_tick {
                self.entries.swap(idx, idx - 1);
                idx -= 1;
            } else {
                break;
            }
        }
        Ok(())
    }

    /// Pops the earliest expired entry if `wake_tick <= now`.
    pub fn pop_expired(&mut self, now: u64) -> Option<usize> {
        if self.len == 0 {
            return None;
        }
        let first = self.entries[0]?;
        if first.wake_tick > now {
            return None;
        }

        for i in 1..self.len {
            self.entries[i - 1] = self.entries[i];
        }
        self.len -= 1;
        self.entries[self.len] = None;
        Some(first.fiber_id)
    }
}

/// Per-CPU scheduler owning its local SPSC ring and sleep tree.
pub struct Scheduler<const RING_CAP: usize, const MAX_SLEEP: usize> {
    pub cpu_id: usize,
    pub local_ring: SpscRing<usize, RING_CAP>,
    pub sleep_tree: SleepTree<MAX_SLEEP>,
    pub sched_ctx: Context,
    pub default_quantum: u64,
    pub current_fiber: Option<usize>,
    pub dispatches_total: u64,
    steal_cursor: usize,
}

impl<const RING_CAP: usize, const MAX_SLEEP: usize> Scheduler<RING_CAP, MAX_SLEEP> {
    pub const fn new(cpu_id: usize, default_quantum: u64) -> Self {
        Self {
            cpu_id,
            local_ring: SpscRing::new(),
            sleep_tree: SleepTree::new(),
            sched_ctx: Context {
                sp: 0,
                bp: 0,
                pc: 0,
                #[cfg(target_arch = "x86_64")]
                callee: [0; 5],
                #[cfg(target_arch = "aarch64")]
                callee: [0; 10],
            },
            default_quantum,
            current_fiber: None,
            dispatches_total: 0,
            steal_cursor: 0,
        }
    }

    /// Enqueues a ready fiber onto this CPU's local ring.
    #[inline(always)]
    pub fn enqueue(&self, fiber_id: usize) -> Result<(), usize> {
        let pin = PinGuard::pin();
        self.local_ring.push(&pin, fiber_id)
    }

    /// Slow-path work stealing from peer CPU rings using a private per-worker cursor.
    #[inline(never)]
    pub fn steal_from_peers(&mut self, peers: &[&SpscRing<usize, RING_CAP>]) -> Option<usize> {
        if peers.is_empty() {
            return None;
        }
        for _ in 0..peers.len() {
            let idx = self.steal_cursor % peers.len();
            self.steal_cursor = self.steal_cursor.wrapping_add(1);
            if let Some(id) = peers[idx].pop() {
                return Some(id);
            }
        }
        None
    }

    /// Executes one full scheduler iteration with optional peer work stealing.
    pub fn poll_once<const N: usize>(
        &mut self,
        fibers: &mut [Option<Fiber<N>>],
        now_ticks: u64,
    ) -> bool {
        self.poll_once_with_peers(fibers, &[], now_ticks)
    }

    /// Executes one full scheduler iteration:
    /// 1. Wake expired sleepers.
    /// 2. Pop from local SPSC ring (or slow-path steal from peers).
    /// 3. Context-switch into the fiber until it yields or exits.
    pub fn poll_once_with_peers<const N: usize>(
        &mut self,
        fibers: &mut [Option<Fiber<N>>],
        peers: &[&SpscRing<usize, RING_CAP>],
        now_ticks: u64,
    ) -> bool {
        // 1. Drain expired timers into the local ring.
        while let Some(fiber_id) = self.sleep_tree.pop_expired(now_ticks) {
            if let Some(Some(f)) = fibers.get_mut(fiber_id) {
                f.state = FiberState::Ready;
                let _ = self.enqueue(fiber_id);
            }
        }

        // 2. Fast path: local SPSC pop. Slow path: work steal.
        let next_id = match self.local_ring.pop() {
            Some(id) => id,
            None => match self.steal_from_peers(peers) {
                Some(id) => id,
                None => return false,
            },
        };

        // 3. Dispatch fiber.
        if let Some(Some(fiber)) = fibers.get_mut(next_id) {
            fiber.state = FiberState::Running;
            fiber.budget = self.default_quantum;
            self.current_fiber = Some(next_id);
            self.dispatches_total = self.dispatches_total.saturating_add(1);

            // SAFETY: Both `sched_ctx` and `fiber.ctx` are valid and initialized.
            unsafe {
                qasync_switch(
                    &mut self.sched_ctx as *mut Context,
                    &fiber.ctx as *const Context,
                );
            }

            self.current_fiber = None;

            // Re-queue if the fiber yielded cooperatively or exhausted its quantum.
            match fiber.state {
                FiberState::Ready | FiberState::SuspendRequested => {
                    fiber.state = FiberState::Ready;
                    let _ = self.enqueue(next_id);
                }
                FiberState::Exited(_) => {
                    fiber.arena.zeroize();
                }
                FiberState::Blocked | FiberState::Running => {}
            }
        }

        true
    }
}
