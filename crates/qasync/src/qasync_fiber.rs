//! Fixed-size page-aligned `Arena<N>`, fiber state machine, deterministic quantum
//! budgets, and bare-metal ABI-sound context switching (`x86_64` & `aarch64`, zero XMM/NEON spills).

use core::arch::naked_asm;

pub const DEFAULT_ARENA_SIZE: usize = 64 * 1024; // 64 KiB

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SupervisorId(pub u32);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FiberExit {
    Completed,
    Panicked,
    ArenaExhausted,
    Refused,            // Do not restart; tear down pipeline
    IsolationViolation, // Unowned block write; restart clean
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum FiberState {
    Ready,
    Running,
    SuspendRequested,
    Blocked,
    Exited(FiberExit),
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum BudgetSource {
    Deterministic(u64),   // Instruction count via qasync_tick
    HardwareCounter(u64), // TSC / cntvct_el0 ticks
}

/// Minimal execution context saved across cooperative yield points.
/// Saves only ABI callee-saved integer GPRs + `sp`/`bp`/`pc` (zero XMM/NEON spills).
#[cfg(target_arch = "x86_64")]
#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct Context {
    pub sp: usize,          // +0
    pub bp: usize,          // +8
    pub pc: usize,          // +16
    pub callee: [usize; 5], // +24..+64: rbx, r12, r13, r14, r15
}

#[cfg(target_arch = "aarch64")]
#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct Context {
    pub sp: usize,           // +0
    pub bp: usize,           // +8  (x29 / fp)
    pub pc: usize,           // +16 (x30 / lr)
    pub callee: [usize; 10], // +24..+104: x19..x28
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[repr(C)]
#[derive(Copy, Clone, Default)]
pub struct Context {
    pub sp: usize,
    pub bp: usize,
    pub pc: usize,
}

/// Fixed-size, page-aligned per-fiber arena.
/// Stack grows downward from the top; bump-allocated working memory grows upward from the bottom.
#[repr(C, align(4096))]
pub struct Arena<const N: usize = DEFAULT_ARENA_SIZE> {
    pub mem: [u8; N],
    bump_offset: usize,
    high_water_mark: usize,
}

impl<const N: usize> Default for Arena<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> Arena<N> {
    pub const fn new() -> Self {
        Self {
            mem: [0; N],
            bump_offset: 0,
            high_water_mark: 0,
        }
    }

    /// Returns the 16-byte aligned top of stack for this arena.
    #[inline(always)]
    pub fn stack_top(&self) -> usize {
        let top = self.mem.as_ptr() as usize + N;
        top & !0xF
    }

    #[inline(always)]
    pub fn high_water_mark(&self) -> usize {
        self.high_water_mark
    }

    /// Bump-allocates working memory from the bottom of the arena.
    /// Returns `None` if it would collide with the reserved stack headroom.
    pub fn alloc_bytes(
        &mut self,
        size: usize,
        align: usize,
        stack_reserve: usize,
    ) -> Option<*mut u8> {
        if align == 0 || (align & (align - 1)) != 0 {
            return None;
        }
        let aligned = self.bump_offset.checked_add(align - 1)? & !(align - 1);
        let end = aligned.checked_add(size)?;
        if end.checked_add(stack_reserve)? > N {
            return None;
        }
        self.bump_offset = end;
        if end > self.high_water_mark {
            self.high_water_mark = end;
        }
        // SAFETY: `aligned..end` is strictly within `self.mem`.
        Some(unsafe { self.mem.as_mut_ptr().add(aligned) })
    }

    /// Scrubs every byte in the arena via volatile writes before returning it to the pool
    /// (OTP "restart clean" + epoch-bounded forward secrecy).
    pub fn zeroize(&mut self) {
        for b in self.mem.iter_mut() {
            // SAFETY: Valid mutable reference to byte inside `self.mem`.
            unsafe { core::ptr::write_volatile(b, 0) };
        }
        self.bump_offset = 0;
    }
}

pub struct Fiber<const N: usize = DEFAULT_ARENA_SIZE> {
    pub id: usize,
    pub supervisor: SupervisorId,
    pub state: FiberState,
    pub budget: u64,
    pub budget_source: BudgetSource,
    pub entry: extern "C" fn() -> !,
    pub ctx: Context,
    pub arena: Arena<N>,
}

impl<const N: usize> Fiber<N> {
    /// Const-constructs a fiber directly in `.bss` with ZERO stack copy of `Arena<N>`.
    /// Call `reset_context()` once at startup before enqueueing to bind `sp`/`bp` to its static address.
    pub const fn new_static(
        id: usize,
        supervisor: SupervisorId,
        budget: u64,
        entry: extern "C" fn() -> !,
    ) -> Self {
        Self {
            id,
            supervisor,
            state: FiberState::Ready,
            budget,
            budget_source: BudgetSource::Deterministic(budget),
            entry,
            ctx: Context {
                sp: 0,
                bp: 0,
                pc: 0,
                #[cfg(target_arch = "x86_64")]
                callee: [0; 5],
                #[cfg(target_arch = "aarch64")]
                callee: [0; 10],
            },
            arena: Arena::new(),
        }
    }

    pub fn new(
        id: usize,
        supervisor: SupervisorId,
        budget: u64,
        entry: extern "C" fn() -> !,
    ) -> Self {
        let mut fiber = Self::new_static(id, supervisor, budget, entry);
        fiber.reset_context();
        fiber
    }

    /// Re-initializes the stack pointer and entry PC for the fiber's current address in memory.
    #[inline(always)]
    pub fn reset_context(&mut self) {
        let sp = self.arena.stack_top();
        self.ctx = Context::default();
        self.ctx.sp = sp;
        self.ctx.bp = sp;
        self.ctx.pc = self.entry as usize;
    }

    /// Zeroizes arena and resets fiber state for clean supervisor restart.
    pub fn restart_clean(&mut self, fresh_budget: u64) {
        self.arena.zeroize();
        self.state = FiberState::Ready;
        self.budget = fresh_budget;
        self.reset_context();
    }

    /// Decrements the deterministic quantum budget at a safe point (`qasync_tick`).
    /// Returns `true` if the fiber must yield back to the scheduler.
    #[inline(always)]
    pub fn tick(&mut self, cost: u64) -> bool {
        self.budget = self.budget.saturating_sub(cost);
        if self.budget == 0 {
            self.state = FiberState::SuspendRequested;
            return true;
        }
        false
    }
}

/// Bare-metal `jmp`-based context switch (`x86_64`, zero XMM spills, zero stack leak).
///
/// # Safety
/// `from` and `to` must point to valid, aligned `Context` structs; `to.sp` must point
/// to a valid 16-byte aligned stack and `to.pc` to a valid resume or entry address.
#[cfg(target_arch = "x86_64")]
#[unsafe(naked)]
pub unsafe extern "C" fn qasync_switch(from: *mut Context, to: *const Context) {
    naked_asm!(
        // Save post-return RSP (skipping the 8-byte return address pushed by `call`), RBP, RIP
        "lea rax, [rsp + 8]",
        "mov [rdi + 0], rax",
        "mov [rdi + 8], rbp",
        "mov rax, [rsp]",
        "mov [rdi + 16], rax",
        // Save SysV callee-saved integer GPRs
        "mov [rdi + 24], rbx",
        "mov [rdi + 32], r12",
        "mov [rdi + 40], r13",
        "mov [rdi + 48], r14",
        "mov [rdi + 56], r15",
        // Restore target callee-saved GPRs, RSP, RBP, and jump to target PC
        "mov rbx, [rsi + 24]",
        "mov r12, [rsi + 32]",
        "mov r13, [rsi + 40]",
        "mov r14, [rsi + 48]",
        "mov r15, [rsi + 56]",
        "mov rsp, [rsi + 0]",
        "mov rbp, [rsi + 8]",
        "mov rax, [rsi + 16]",
        "jmp rax",
    );
}

/// Bare-metal `br`-based context switch (`aarch64`, zero NEON spills, full AAPCS64 integer preservation).
///
/// # Safety
/// `from` and `to` must point to valid, aligned `Context` structs; `to.sp` must point
/// to a valid 16-byte aligned stack and `to.pc` to a valid resume or entry address.
#[cfg(target_arch = "aarch64")]
#[unsafe(naked)]
pub unsafe extern "C" fn qasync_switch(from: *mut Context, to: *const Context) {
    naked_asm!(
        // Save SP (via x9), FP (x29), LR (x30), and callee-saved integer GPRs x19..x28
        "mov x9, sp",
        "str x9, [x0, #0]",
        "stp x29, x30, [x0, #8]",
        "stp x19, x20, [x0, #24]",
        "stp x21, x22, [x0, #40]",
        "stp x23, x24, [x0, #56]",
        "stp x25, x26, [x0, #72]",
        "stp x27, x28, [x0, #88]",
        // Restore target callee-saved integer GPRs, SP, FP, LR, and branch to target PC
        "ldp x19, x20, [x1, #24]",
        "ldp x21, x22, [x1, #40]",
        "ldp x23, x24, [x1, #56]",
        "ldp x25, x26, [x1, #72]",
        "ldp x27, x28, [x1, #88]",
        "ldr x9, [x1, #0]",
        "mov sp, x9",
        "ldp x29, x30, [x1, #8]",
        "br x30",
    );
}
