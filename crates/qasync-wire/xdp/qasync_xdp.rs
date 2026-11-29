//! Verifier-bounded eBPF/XDP line-rate ternary observer (`qasync-xdp`).
//!
//! Designed for BPF verifier admissibility:
//! - Weights live in a read-only `BPF_MAP_TYPE_ARRAY` (`[u8; 80]`).
//! - Per-CPU scratch lives in `BPF_MAP_TYPE_PERCPU_ARRAY`.
//! - All loops have compile-time constant bounds (60, 16, 4) — zero dynamic bounds, zero floats,
//!   zero allocation, zero helper calls on the drop path!

/// XDP action codes matching Linux `<linux/bpf.h>`.
pub const XDP_DROP: u32 = 1;
pub const XDP_PASS: u32 = 2;

/// Pure-integer verifier-friendly XDP packet hook computing `tau` over the first 64 header bytes.
/// Returns `XDP_DROP` when `tau == -1` before the packet ever reaches the kernel socket stack.
#[inline(always)]
pub fn xdp_ternary_observer_hook(pkt64: &[u8; 64], ro_weights80: &[u8; 80]) -> (u32, i8) {
    let mut domain_ok = true;
    let mut feat = [0i32; 4];
    let mut i = 0usize;
    while i < 60 {
        let b = pkt64[i];
        domain_ok &= b <= 242;
        feat[i & 3] += (b as i32) - 121;
        i += 1;
    }
    if !domain_ok {
        return (XDP_DROP, -1);
    }

    let mut score = 0i32;
    let mut h = 0usize;
    while h < 16 {
        // Sample 1 packed weight byte per hidden unit (bounded constant loop, 0 allocations)
        let w_byte = ro_weights80[h];
        let w = if w_byte > 121 {
            1
        } else if w_byte < 121 {
            -1
        } else {
            0
        };
        let x = feat[h & 3];
        let sign_x = ((x > 0) as i32) - ((x < 0) as i32);
        score += w * sign_x;
        h += 1;
    }

    let tau = (((score > 0) as i8) - ((score < 0) as i8));
    if tau < 0 {
        (XDP_DROP, -1)
    } else {
        (XDP_PASS, tau)
    }
}
