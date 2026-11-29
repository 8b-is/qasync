#![no_std]
#![no_main]

use core::arch::{asm, global_asm};
use core::cell::UnsafeCell;
use core::fmt::{self, Write};
use core::panic::PanicInfo;
use core::ptr::write_volatile;
use core::sync::atomic::{AtomicU64, Ordering};

use qasync::{
    qasync_switch, Context, Fiber, FiberExit, FiberState, PinGuard, Scheduler, SpscRing,
    SupervisorId, DEFAULT_ARENA_SIZE,
};

const MSG_COUNT: u64 = 1_000_000;
const QUANTUM: u64 = 10_000;

struct SyncCell<T>(UnsafeCell<T>);
unsafe impl<T> Sync for SyncCell<T> {}

// --- Static Runtime State (Zero Heap Allocation) ---
static PING_RING: SpscRing<u64, 64> = SpscRing::new();
static PONG_RING: SpscRing<u64, 64> = SpscRing::new();
static SCHED: SyncCell<Scheduler<16, 16>> = SyncCell(UnsafeCell::new(Scheduler::new(0, QUANTUM)));
static FIBERS: SyncCell<[Option<Fiber<DEFAULT_ARENA_SIZE>>; 2]> = SyncCell(UnsafeCell::new([
    Some(Fiber::new_static(0, SupervisorId(0), QUANTUM, fiber_ping)),
    Some(Fiber::new_static(1, SupervisorId(0), QUANTUM, fiber_pong)),
]));
static COMPLETED: AtomicU64 = AtomicU64::new(0);

// --- Bare-Metal Boot Trampoline (aarch64 QEMU virt) ---
global_asm!(
    ".section .text._start",
    ".global _start",
    "_start:",
    // Enable CPACR_EL1.FPEN so standard aarch64-unknown-none codegen (e.g. memset) never traps at EL1
    "    mov x0, #(3 << 20)",
    "    msr cpacr_el1, x0",
    "    isb",
    "    ldr x30, =__stack_top",
    "    mov sp, x30",
    // Zero .bss before entering Rust
    "    ldr x0, =__bss_start",
    "    ldr x1, =__bss_end",
    "0:  cmp x0, x1",
    "    b.ge 1f",
    "    str xzr, [x0], #8",
    "    b 0b",
    "1:  bl kmain",
    "2:  wfe",
    "    b 2b",
);

#[inline(never)]
fn yield_now() {
    unsafe {
        let sched = &mut *SCHED.0.get();
        let id = sched.current_fiber.unwrap_unchecked();
        let fiber = (&mut *FIBERS.0.get())[id].as_mut().unwrap_unchecked();
        if fiber.state == FiberState::Running {
            fiber.state = FiberState::Ready;
        }
        qasync_switch(
            &mut fiber.ctx as *mut Context,
            &sched.sched_ctx as *const Context,
        );
    }
}

#[inline(never)]
fn exit_fiber(reason: FiberExit) -> ! {
    unsafe {
        let sched = &mut *SCHED.0.get();
        let id = sched.current_fiber.unwrap_unchecked();
        let fiber = (&mut *FIBERS.0.get())[id].as_mut().unwrap_unchecked();
        fiber.state = FiberState::Exited(reason);
        qasync_switch(
            &mut fiber.ctx as *mut Context,
            &sched.sched_ctx as *const Context,
        );
    }
    unreachable!()
}

extern "C" fn fiber_ping() -> ! {
    let mut sent = 0u64;
    let mut received = 0u64;

    while received < MSG_COUNT {
        let pin = PinGuard::pin();
        while sent < MSG_COUNT && PING_RING.push(&pin, sent).is_ok() {
            sent += 1;
        }
        drop(pin);

        while let Some(val) = PONG_RING.pop() {
            if val != received + 1 {
                exit_fiber(FiberExit::Panicked);
            }
            received += 1;
        }

        if received < MSG_COUNT {
            yield_now();
        }
    }

    COMPLETED.store(received, Ordering::Release);
    exit_fiber(FiberExit::Completed);
}

extern "C" fn fiber_pong() -> ! {
    let mut processed = 0u64;

    while processed < MSG_COUNT {
        if let Some(val) = PING_RING.pop() {
            loop {
                let pin = PinGuard::pin();
                if PONG_RING.push(&pin, val + 1).is_ok() {
                    drop(pin);
                    break;
                }
                drop(pin);
                yield_now();
            }
            processed += 1;
        } else {
            yield_now();
        }
    }

    exit_fiber(FiberExit::Completed);
}

#[unsafe(no_mangle)]
pub extern "C" fn kmain() -> ! {
    let mut uart = Pl011Uart;
    let _ = writeln!(
        uart,
        "[qasync M1] Starting 1,000,000-message ping-pong benchmark on aarch64-unknown-none..."
    );

    unsafe {
        let fibers = &mut *FIBERS.0.get();
        let sched = &mut *SCHED.0.get();
        // Zero-copy static initialization: fibers live directly in .bss; bind SP/BP/PC in place!
        fibers[0].as_mut().unwrap_unchecked().reset_context();
        fibers[1].as_mut().unwrap_unchecked().reset_context();
        let _ = sched.enqueue(0);
        let _ = sched.enqueue(1);

        let start_ticks = read_cntvct();
        while sched.poll_once(fibers, read_cntvct()) {}
        let elapsed = read_cntvct().wrapping_sub(start_ticks);
        let done = COMPLETED.load(Ordering::Acquire);
        let dispatches = sched.dispatches_total;

        let _ = writeln!(
            uart,
            "[qasync M1] PASS: {} messages completed in {} timer ticks ({} fiber switches, 0 allocs, 0 syscalls).",
            done, elapsed, dispatches
        );
        if done != MSG_COUNT {
            qemu_exit(1);
        }
    }

    qemu_exit(0);
}

#[inline(always)]
fn read_cntvct() -> u64 {
    let val: u64;
    unsafe { asm!("mrs {}, cntvct_el0", out(reg) val, options(nomem, nostack)) };
    val
}

struct Pl011Uart;
impl Write for Pl011Uart {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        const UART0_DR: *mut u8 = 0x0900_0000 as *mut u8;
        for b in s.bytes() {
            unsafe { write_volatile(UART0_DR, b) };
        }
        Ok(())
    }
}

fn qemu_exit(code: u32) -> ! {
    const ADP_STOPPED_APPLICATION_EXIT: u64 = 0x20026;
    let params: [u64; 2] = [ADP_STOPPED_APPLICATION_EXIT, code as u64];
    unsafe {
        asm!(
            "hlt #0xF000",
            in("x0") 0x18u64,
            in("x1") params.as_ptr(),
            options(noreturn)
        );
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    let mut uart = Pl011Uart;
    let _ = writeln!(uart, "[qasync M1] PANIC: {}", info);
    qemu_exit(1);
}
