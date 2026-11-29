#![no_std]
#![deny(clippy::float_arithmetic)]

//! `qasync` — Zero-allocation `#![no_std]` stackful cooperative fiber runtime.
//!
//! Core invariants:
//! - Zero heap allocations (`#![no_std]`, no `alloc` crate).
//! - Zero floating-point instructions (`FP_OPS = 0`).
//! - CAS-free per-CPU SPSC rings (Acquire/Release load/store only on local fast path).
//! - Deterministic instruction-budget preemption (`qasync_tick`) + hardware counter fallback.
//! - Fixed-size `Arena<N>` per fiber with volatile `zeroize()` on exit/restart.
//! - Supervision trees (`SupervisorId`, `FiberExit`) and zero-alloc `Record<N>` pipelines.

pub mod arch;
pub mod pipeline;
pub mod qasync_fiber;
pub mod qasync_ring;
pub mod qasync_sched;
pub mod supervisor;

pub use pipeline::{Backpressure, PipelineChannel, Record};
pub use qasync_fiber::{
    qasync_switch, Arena, BudgetSource, Context, Fiber, FiberExit, FiberState, SupervisorId,
    DEFAULT_ARENA_SIZE,
};
pub use qasync_ring::{CachePadded, PinGuard, SpscRing};
pub use qasync_sched::{IoBackend, NoopIoBackend, Scheduler, SleepEntry, SleepTree};
pub use supervisor::{RestartAction, Supervisor, SupervisorPolicy};
