use core::sync::atomic::{AtomicU64, Ordering};
use qasync::{
    Arena, Backpressure, Fiber, FiberExit, FiberState, PinGuard, PipelineChannel, Record,
    RestartAction, Scheduler, SpscRing, Supervisor, SupervisorId, SupervisorPolicy,
    DEFAULT_ARENA_SIZE,
};

struct SyncCell<T>(core::cell::UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}

static RING_A: SpscRing<u64, 64> = SpscRing::new();
static RING_B: SpscRing<u64, 64> = SpscRing::new();
static LIVE_SCHED: SyncCell<Scheduler<16, 16>> =
    SyncCell(core::cell::UnsafeCell::new(Scheduler::new(0, 10_000)));
static LIVE_FIBERS: SyncCell<[Option<Fiber<DEFAULT_ARENA_SIZE>>; 2]> =
    SyncCell(core::cell::UnsafeCell::new([None, None]));
static COMPLETED_MSGS: AtomicU64 = AtomicU64::new(0);

const LIVE_MSG_TARGET: u64 = 100_000;

fn live_yield() {
    unsafe {
        let sched = &mut *LIVE_SCHED.0.get();
        let id = sched.current_fiber.expect("active fiber");
        let fiber = (&mut *LIVE_FIBERS.0.get())[id].as_mut().unwrap();
        if fiber.state == FiberState::Running {
            fiber.state = FiberState::Ready;
        }
        qasync::qasync_switch(&mut fiber.ctx, &sched.sched_ctx);
    }
}

fn live_exit(reason: FiberExit) -> ! {
    unsafe {
        let sched = &mut *LIVE_SCHED.0.get();
        let id = sched.current_fiber.expect("active fiber");
        let fiber = (&mut *LIVE_FIBERS.0.get())[id].as_mut().unwrap();
        fiber.state = FiberState::Exited(reason);
        qasync::qasync_switch(&mut fiber.ctx, &sched.sched_ctx);
    }
    unreachable!()
}

extern "C" fn ping_entry() -> ! {
    let mut sent = 0u64;
    let mut recvd = 0u64;
    while recvd < LIVE_MSG_TARGET {
        let pin = PinGuard::pin();
        while sent < LIVE_MSG_TARGET && RING_A.push(&pin, sent).is_ok() {
            sent += 1;
        }
        drop(pin);

        while let Some(v) = RING_B.pop() {
            assert_eq!(v, recvd + 1);
            recvd += 1;
        }
        if recvd < LIVE_MSG_TARGET {
            live_yield();
        }
    }
    COMPLETED_MSGS.store(recvd, Ordering::Release);
    live_exit(FiberExit::Completed);
}

extern "C" fn pong_entry() -> ! {
    let mut processed = 0u64;
    while processed < LIVE_MSG_TARGET {
        if let Some(v) = RING_A.pop() {
            loop {
                let pin = PinGuard::pin();
                if RING_B.push(&pin, v + 1).is_ok() {
                    drop(pin);
                    break;
                }
                drop(pin);
                live_yield();
            }
            processed += 1;
        } else {
            live_yield();
        }
    }
    live_exit(FiberExit::Completed);
}

#[test]
fn test_spsc_one_million_copy_messages_zero_alloc() {
    let ring: SpscRing<u64, 128> = SpscRing::new();
    let mut sent = 0u64;
    let mut recvd = 0u64;
    const TARGET: u64 = 1_000_000;

    while recvd < TARGET {
        let pin = PinGuard::pin();
        while sent < TARGET && ring.push(&pin, sent).is_ok() {
            sent += 1;
        }
        drop(pin);
        while let Some(v) = ring.pop() {
            assert_eq!(v, recvd);
            recvd += 1;
        }
    }
    assert_eq!(recvd, TARGET);
    assert!(ring.is_empty());
}

#[test]
fn test_live_cooperative_fiber_switch_ping_pong_and_zeroize() {
    unsafe {
        let fibers = &mut *LIVE_FIBERS.0.get();
        let sched = &mut *LIVE_SCHED.0.get();
        fibers[0] = Some(Fiber::new(0, SupervisorId(1), 10_000, ping_entry));
        fibers[1] = Some(Fiber::new(1, SupervisorId(1), 10_000, pong_entry));
        // Re-anchor SP/BP to final static addresses!
        fibers[0].as_mut().unwrap().reset_context();
        fibers[1].as_mut().unwrap().reset_context();
        sched.enqueue(0).unwrap();
        sched.enqueue(1).unwrap();

        while sched.poll_once(fibers, qasync::arch::read_hw_counter()) {}

        assert_eq!(COMPLETED_MSGS.load(Ordering::Acquire), LIVE_MSG_TARGET);
        // Both arenas must be scrubbed to all zeroes on exit!
        assert!(fibers[0]
            .as_ref()
            .unwrap()
            .arena
            .mem
            .iter()
            .all(|&b| b == 0));
        assert!(fibers[1]
            .as_ref()
            .unwrap()
            .arena
            .mem
            .iter()
            .all(|&b| b == 0));
    }
}

#[test]
fn test_arena_bump_zeroize_supervisor_and_pipeline_backpressure() {
    let mut arena: Arena<4096> = Arena::new();
    let p = arena.alloc_bytes(64, 64, 1024).expect("64B alloc");
    unsafe {
        core::ptr::write_bytes(p, 0xA5, 64);
    }
    assert_eq!(arena.high_water_mark(), 64);
    // Reject allocation colliding with stack reserve
    assert!(arena.alloc_bytes(4000, 16, 1024).is_none());
    arena.zeroize();
    assert!(arena.mem.iter().all(|&b| b == 0));

    let mut sup: Supervisor<4> =
        Supervisor::new(SupervisorId(7), SupervisorPolicy { max_restarts: 2 });
    assert_eq!(
        sup.evaluate_exit(0, FiberExit::IsolationViolation),
        RestartAction::RestartClean
    );
    assert_eq!(
        sup.evaluate_exit(0, FiberExit::ArenaExhausted),
        RestartAction::RestartClean
    );
    assert_eq!(
        sup.evaluate_exit(0, FiberExit::Panicked),
        RestartAction::TeardownPipeline
    );
    assert!(sup.is_aborted());

    let mut sup2: Supervisor<4> = Supervisor::new(SupervisorId(8), SupervisorPolicy::default());
    assert_eq!(
        sup2.evaluate_exit(1, FiberExit::Refused),
        RestartAction::TeardownPipeline
    );

    let mut ch: PipelineChannel<Record<64>, 2, 4> = PipelineChannel::new();
    let r = Record::<64>::zeroed();
    assert_eq!(ch.send_or_park(10, r), Backpressure::Sent);
    assert_eq!(ch.send_or_park(10, r), Backpressure::Sent);
    assert_eq!(ch.send_or_park(10, r), Backpressure::FullParked);
    assert_eq!(ch.waiters_len(), 1);
    let (_, woken) = ch.recv_and_wake().expect("record");
    assert_eq!(woken, Some(10));
    assert_eq!(ch.waiters_len(), 0);
}
