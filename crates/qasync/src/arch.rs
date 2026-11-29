//! Architecture-specific hardware counters (`RDTSC` / `cntvct_el0`) and low-power parking (`WFE` / `pause`).

#[cfg(target_arch = "x86_64")]
#[inline(always)]
pub fn read_hw_counter() -> u64 {
    let lo: u32;
    let hi: u32;
    // SAFETY: `rdtsc` is always safe on x86_64.
    unsafe {
        core::arch::asm!(
            "rdtsc",
            out("eax") lo,
            out("edx") hi,
            options(nomem, nostack, preserves_flags)
        );
    }
    ((hi as u64) << 32) | (lo as u64)
}

#[cfg(target_arch = "aarch64")]
#[inline(always)]
pub fn read_hw_counter() -> u64 {
    let val: u64;
    // SAFETY: `cntvct_el0` virtual counter is readable from EL0/EL1 on aarch64.
    unsafe {
        core::arch::asm!(
            "mrs {}, cntvct_el0",
            out(reg) val,
            options(nomem, nostack, preserves_flags)
        );
    }
    val
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "aarch64")))]
#[inline(always)]
pub fn read_hw_counter() -> u64 {
    0
}

#[inline(always)]
pub fn cpu_relax() {
    core::hint::spin_loop();
}
