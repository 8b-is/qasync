#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

//! `qasync-toc` — Ternary Observer Capsule & Observer-Gated Streaming PQC (`#![no_std]`, zero `alloc`).
//!
//! Security invariants enforced at the type level:
//! 1. **Header weights cannot self-authorize:** `VerifiedTau` can ONLY be constructed after
//!    authenticating `(epoch_id, weights_packed, trust_trit)` under the current epoch's session key
//!    or evaluating the receiver's local epoch-pinned STE observer.
//! 2. **Branchless ternary math:** All ternary MACs execute without data-dependent branches.
//! 3. **Co-located 32 KiB arena:** Observer weights, STE accumulators, residual codec state,
//!    and static PQ verifier context live in `TocArena` (`<= 32,768 B`) with single-call `zeroize()`.

pub mod toc_codec;
pub mod toc_ctrl;
pub mod toc_gate;
pub mod toc_mlp;

pub const TOC_ARENA_MAX_BYTES: usize = 32 * 1024;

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

    /// Branchless ternary multiply `a * b` in `{-1, 0, +1}`.
    #[inline(always)]
    pub const fn mul(self, other: Self) -> i32 {
        self.as_i32() * other.as_i32()
    }
}

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum PqLevel {
    Level1 = 1, // ML-KEM-512 / ML-DSA-44
    Level3 = 3, // ML-KEM-768 / ML-DSA-65
    Level5 = 5, // ML-KEM-1024 / ML-DSA-87
}

/// Wire header carried in every `TocPacket` (`Copy`, fixed layout).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct TocHeader {
    pub epoch_id: u32,
    pub pq_level: PqLevel,
    pub trust_trit: Trit,
    pub flags: u16,
    /// Packed 4->16->4 ternary MLP weights (5 trits/byte, 80 bytes = 400 trits capacity).
    pub weights_packed: [u8; 80],
    /// Epoch-keyed authentication tag binding `(epoch_id, pq_level, trust_trit, flags, weights_packed)`.
    pub header_auth_tag: [u8; 16],
}

/// Type-level proof token that `tau` was authenticated under the active epoch key
/// (unauthenticated packet header weights can NEVER produce a `VerifiedTau`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VerifiedTau {
    epoch_id: u32,
    tau: Trit,
}

impl VerifiedTau {
    #[inline(always)]
    pub const fn tau(self) -> Trit {
        self.tau
    }

    #[inline(always)]
    pub const fn epoch_id(self) -> u32 {
        self.epoch_id
    }

    pub(crate) const fn new_authenticated(epoch_id: u32, tau: Trit) -> Self {
        Self { epoch_id, tau }
    }
}

/// Co-located 32 KiB static arena holding observer, predictor, PQ session context, and controller.
#[repr(C, align(64))]
pub struct TocArena {
    pub epoch_id: u32,
    pub pq_level: PqLevel,
    pub session_key: [u8; 32],
    pub observer: toc_mlp::TernaryObserverMlp,
    pub predictor: toc_mlp::TernaryPredictorMlp,
    pub controller: toc_ctrl::EscalationController,
    /// Static scratch buffer for streaming PQ context (wolfSPDM / wolfCOSE class).
    pub pq_ctx_scratch: [u8; 16 * 1024],
}

const _: () = assert!(core::mem::size_of::<TocArena>() <= TOC_ARENA_MAX_BYTES);

impl TocArena {
    pub const fn new(epoch_id: u32, pq_level: PqLevel, session_key: [u8; 32]) -> Self {
        Self {
            epoch_id,
            pq_level,
            session_key,
            observer: toc_mlp::TernaryObserverMlp::new(),
            predictor: toc_mlp::TernaryPredictorMlp::new(),
            controller: toc_ctrl::EscalationController::new(pq_level, 3),
            pq_ctx_scratch: [0u8; 16 * 1024],
        }
    }

    /// Epoch-bounded forward secrecy: scrubs keys, observer weights, STE accumulators, and PQ scratch.
    pub fn zeroize(&mut self) {
        self.epoch_id = 0;
        for b in self.session_key.iter_mut() {
            *b = 0;
        }
        self.observer.zeroize();
        self.predictor.zeroize();
        for b in self.pq_ctx_scratch.iter_mut() {
            *b = 0;
        }
        core::sync::atomic::compiler_fence(core::sync::atomic::Ordering::SeqCst);
    }
}
