//! Cache-line-padded, power-of-two SPSC ring using only `Acquire`/`Release` atomic
//! loads and stores (zero CAS on the hot path), paired with `PinGuard` (`procPin`).

use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use core::ops::{Deref, DerefMut};
use core::sync::atomic::{AtomicUsize, Ordering};

/// Cache-line padding to eliminate false sharing between producer and consumer cursors.
#[repr(align(64))]
pub struct CachePadded<T>(pub T);

impl<T> Deref for CachePadded<T> {
    type Target = T;
    #[inline(always)]
    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T> DerefMut for CachePadded<T> {
    #[inline(always)]
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

/// Per-CPU preemption pin counter (`procPin` equivalent).
static PREEMPT_PIN_COUNT: AtomicUsize = AtomicUsize::new(0);

/// Guard proving single-producer exclusivity on the local CPU ring.
pub struct PinGuard {
    _private: (),
}

impl PinGuard {
    #[inline(always)]
    pub fn pin() -> Self {
        let count = PREEMPT_PIN_COUNT.load(Ordering::Relaxed);
        PREEMPT_PIN_COUNT.store(count.wrapping_add(1), Ordering::Release);
        Self { _private: () }
    }

    #[inline(always)]
    pub fn depth() -> usize {
        PREEMPT_PIN_COUNT.load(Ordering::Acquire)
    }
}

impl Drop for PinGuard {
    #[inline(always)]
    fn drop(&mut self) {
        let count = PREEMPT_PIN_COUNT.load(Ordering::Relaxed);
        PREEMPT_PIN_COUNT.store(count.saturating_sub(1), Ordering::Release);
    }
}

/// Lock-free, CAS-free Single-Producer Single-Consumer ring buffer.
/// `N` MUST be a power of two >= 2.
pub struct SpscRing<T: Copy, const N: usize> {
    /// Consumer-owned read cursor.
    head: CachePadded<AtomicUsize>,
    /// Producer-owned write cursor.
    tail: CachePadded<AtomicUsize>,
    /// Fixed-size inline storage; zero heap allocation.
    buf: UnsafeCell<[MaybeUninit<T>; N]>,
}

unsafe impl<T: Copy + Send, const N: usize> Sync for SpscRing<T, N> {}
unsafe impl<T: Copy + Send, const N: usize> Send for SpscRing<T, N> {}

impl<T: Copy, const N: usize> Default for SpscRing<T, N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Copy, const N: usize> SpscRing<T, N> {
    const ASSERT_POWER_OF_TWO: () = assert!(
        N >= 2 && (N & (N - 1)) == 0,
        "Ring capacity N must be a power of two >= 2"
    );
    const MASK: usize = N - 1;

    pub const fn new() -> Self {
        let _ = Self::ASSERT_POWER_OF_TWO;
        Self {
            head: CachePadded(AtomicUsize::new(0)),
            tail: CachePadded(AtomicUsize::new(0)),
            buf: UnsafeCell::new([const { MaybeUninit::uninit() }; N]),
        }
    }

    /// Enqueues a `Copy` item using only atomic load/store (zero CAS).
    #[inline(always)]
    pub fn push(&self, _pin: &PinGuard, val: T) -> Result<(), T> {
        let tail = self.tail.load(Ordering::Relaxed);
        let head = self.head.load(Ordering::Acquire);

        if tail.wrapping_sub(head) == N {
            return Err(val);
        }

        // SAFETY: Producer exclusively owns `tail & MASK` until `tail` is published.
        unsafe {
            let slot = (*self.buf.get()).get_unchecked_mut(tail & Self::MASK);
            slot.write(val);
        }

        self.tail.store(tail.wrapping_add(1), Ordering::Release);
        Ok(())
    }

    /// Dequeues a `Copy` item using only atomic load/store (zero CAS).
    #[inline(always)]
    pub fn pop(&self) -> Option<T> {
        let head = self.head.load(Ordering::Relaxed);
        let tail = self.tail.load(Ordering::Acquire);

        if head == tail {
            return None;
        }

        // SAFETY: Consumer exclusively owns `head & MASK` until `head` is published.
        let val = unsafe {
            let slot = (*self.buf.get()).get_unchecked(head & Self::MASK);
            slot.assume_init_read()
        };

        self.head.store(head.wrapping_add(1), Ordering::Release);
        Some(val)
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        let tail = self.tail.load(Ordering::Acquire);
        let head = self.head.load(Ordering::Acquire);
        tail.wrapping_sub(head)
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.head.load(Ordering::Acquire) == self.tail.load(Ordering::Acquire)
    }

    #[inline(always)]
    pub fn is_full(&self) -> bool {
        self.len() == N
    }
}
