#![no_std]
#![deny(clippy::float_arithmetic)]

//! `qasync-wire` — Ternary-Native Wire Format & Observer Protocol (`#![no_std]`, zero `alloc`).
//!
//! Hard invariants verified at compile time:
//! 1. `size_of::<WireArena>() <= 8,192` bytes (80 B observer + balanced-ternary PQ key schedule
//!    + `PQMicroLib-Core` working RAM + `PhxFrame64` digital twin state), wiped with one `zeroize()`.
//! 2. `size_of::<ObsProof64>() == 64` bytes (`#[repr(C, align(64))]`).
//! 3. Zero floating-point operations (`FP_OPS = 0`), branchless ternary MACs, zero length fields
//!    in `NativeTernary` packet framing.

pub mod wire_codec;
pub mod wire_consensus;
pub mod wire_ctc;
pub mod wire_frame;
pub mod wire_ioam;
pub mod wire_netsec;
pub mod wire_tarpit;
pub mod wire_trident;
pub mod wire_trust;
pub mod wire_twin;

pub const WIRE_ARENA_MAX_BYTES: usize = 8192;

#[repr(i8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum Trit {
    Neg = -1,
    Zero = 0,
    Pos = 1,
}

impl Trit {
    #[inline(always)]
    pub const fn as_i8(self) -> i8 {
        self as i8
    }

    #[inline(always)]
    pub const fn as_i32(self) -> i32 {
        self as i8 as i32
    }

    /// Branchless encoding to 2 bits: `Neg = 0b00`, `Zero = 0b01`, `Pos = 0b10`.
    #[inline(always)]
    pub const fn to_bits2(self) -> u16 {
        match self {
            Trit::Neg => 0,
            Trit::Zero => 1,
            Trit::Pos => 2,
        }
    }

    #[inline(always)]
    pub const fn from_bits2(bits: u16) -> Self {
        match bits & 0b11 {
            0 => Trit::Neg,
            2 => Trit::Pos,
            _ => Trit::Zero,
        }
    }

    /// Branchless sign quantizer to `{-1, 0, +1}`.
    #[inline(always)]
    pub const fn from_sign_i32(v: i32) -> Self {
        let pos = (v > 0) as i8;
        let neg = (v < 0) as i8;
        match pos - neg {
            1 => Trit::Pos,
            -1 => Trit::Neg,
            _ => Trit::Zero,
        }
    }
}

/// 64-byte cache-line-aligned PHX block (used for packet headers & digital twin state).
#[repr(C, align(64))]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct PhxFrame64 {
    pub bytes: [u8; 64],
}

const _: () = assert!(core::mem::size_of::<PhxFrame64>() == 64);

impl Default for PhxFrame64 {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl PhxFrame64 {
    pub const fn zeroed() -> Self {
        Self { bytes: [121u8; 64] } // Base-243 neutral zero trits
    }
}

/// Self-authenticating 64-byte IOAM per-hop observer proof (`#[repr(C, align(64))]`).
/// Bit-packed header (`u16`): `[tau: 2 bits | confidence: 4 bits | hop_id: 10 bits]`.
/// Followed by 14 bytes of epoch/sequence metadata and a 48-byte chained digest `hash48`.
#[repr(C, align(64))]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ObsProof64 {
    /// Bits `0..2`: `tau`, bits `2..6`: `confidence (0..=15)`, bits `6..16`: `hop_id (0..=1023)`.
    pub meta_bits: u16,
    /// Epoch / flow binding metadata (fixed 14 bytes so total struct is exactly 64 bytes).
    pub epoch_meta: [u8; 14],
    /// 48-byte chained observer state digest over `(hop_observer_state || prev_proof)`.
    pub hash48: [u8; 48],
}

const _: () = assert!(core::mem::size_of::<ObsProof64>() == 64);
const _: () = assert!(core::mem::align_of::<ObsProof64>() == 64);

impl Default for ObsProof64 {
    fn default() -> Self {
        Self::zeroed()
    }
}

impl ObsProof64 {
    pub const fn zeroed() -> Self {
        Self {
            meta_bits: 1, // tau = Zero
            epoch_meta: [0u8; 14],
            hash48: [0u8; 48],
        }
    }

    #[inline(always)]
    pub const fn pack_meta(tau: Trit, confidence: u8, hop_id: u16) -> u16 {
        let t = tau.to_bits2() & 0b11;
        let c = ((confidence as u16) & 0x0F) << 2;
        let h = (hop_id & 0x03FF) << 6;
        t | c | h
    }

    #[inline(always)]
    pub const fn tau(&self) -> Trit {
        Trit::from_bits2(self.meta_bits & 0b11)
    }

    #[inline(always)]
    pub const fn confidence(&self) -> u8 {
        ((self.meta_bits >> 2) & 0x0F) as u8
    }

    #[inline(always)]
    pub const fn hop_id(&self) -> u16 {
        (self.meta_bits >> 6) & 0x03FF
    }
}

/// Unified `<= 8 KiB` writable runtime arena: co-locates the 80-byte observer weights,
/// balanced-ternary PQ key schedule, `PQMicroLib-Core`-class working RAM (~5 KiB),
/// CTC sentinel state, and 16-block `PhxFrame64` quantum-safe digital twin.
/// Single-call `zeroize()` erases all sensitive state simultaneously at epoch boundaries.
#[repr(C, align(64))]
pub struct WireArena {
    /// 80-byte packed ternary observer weights (5 trits/byte).
    pub observer_weights: [u8; 80],
    /// Balanced-ternary encoded PQ key schedule (512 bytes = 2,560 key trits).
    pub pq_key_schedule_ternary: [u8; 512],
    /// Static working RAM for PQMicroLib-Core / streaming verifier (5,120 bytes).
    pub pq_work_ram: [u8; 5120],
    /// 16-block ternary digital twin (`16 * 64 = 1,024` bytes).
    pub twin_blocks: [PhxFrame64; 16],
    /// Closed-loop twin threshold & CTC IPD sentinel state.
    pub twin_threshold: i16,
    pub ctc_ipd_history: u8,
    pub ctc_consecutive_sign: u8,
    pub epoch_id: u32,
}

const _: () = assert!(core::mem::size_of::<WireArena>() <= WIRE_ARENA_MAX_BYTES);

impl Default for WireArena {
    fn default() -> Self {
        Self::new(0)
    }
}

impl WireArena {
    pub const fn new(epoch_id: u32) -> Self {
        let mut observer_weights = [121u8; 80];
        let mut i = 0;
        while i < 26 {
            observer_weights[i] = 242;
            i += 1;
        }
        Self {
            observer_weights,
            pq_key_schedule_ternary: [121u8; 512],
            pq_work_ram: [0u8; 5120],
            twin_blocks: [PhxFrame64::zeroed(); 16],
            twin_threshold: 0,
            ctc_ipd_history: 0,
            ctc_consecutive_sign: 0,
            epoch_id,
        }
    }

    /// Single-call epoch-bounded forward secrecy wipe (volatile byte-by-byte memset to 0).
    pub fn zeroize(&mut self) {
        let ptr = (self as *mut Self) as *mut u8;
        let len = core::mem::size_of::<Self>();
        let mut i = 0usize;
        while i < len {
            // SAFETY: `ptr.add(i)` is strictly within the live `&mut Self` struct.
            unsafe { core::ptr::write_volatile(ptr.add(i), 0u8) };
            i += 1;
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }

    /// Verifies that every byte in the entire `WireArena` struct is zeroed.
    pub fn is_all_zero(&self) -> bool {
        let ptr = (self as *const Self) as *const u8;
        let len = core::mem::size_of::<Self>();
        let mut acc = 0u8;
        let mut i = 0usize;
        while i < len {
            // SAFETY: `ptr.add(i)` is strictly within the live `&Self` struct.
            acc |= unsafe { core::ptr::read_volatile(ptr.add(i)) };
            i += 1;
        }
        acc == 0
    }
}
