//! Lock-free Assembly Ring-eBPF <-> `qasync` SPSC event bridge (`RingEbpfEvent64 == 64 B`).

use qasync::{PinGuard, SpscRing};
use qasync_wire::wire_tarpit::TarpitCursor;
use qasync_wire::{ObsProof64, Trit};

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum AttackVector {
    Benign = 0,
    DnsPoison = 1,
    ArpSpoof = 2,
    VpnReplayOrLeak = 3,
    VlanDoubleTag = 4,
    IpFragTeardrop = 5,
    PortScanOrKnockFail = 6,
    CovertTimingChannel = 7,
    SentinelSmuggling = 8,
}

/// Exact 64-byte cache-line event emitted by Tier-0 Assembly Ring-eBPF / FASM XDP fast path
/// into the `qasync` Tier-2 Protector Squad ring (zero alloc, `Copy`).
#[repr(C, align(64))]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct RingEbpfEvent64 {
    pub flow_seed: u64,
    pub epoch_id: u32,
    pub hop_id: u16,
    pub cursor: TarpitCursor,
    pub tau: Trit,
    pub vector: AttackVector,
    pub probe_byte: u8,
    pub flags: u8,
    pub reserved: [u8; 4],
    /// First 32 bytes of `ObsProof64::hash48` binding this event to the wire proof chain.
    pub proof_hash32: [u8; 32],
    pub seq: u64,
}

const _: () = assert!(core::mem::size_of::<RingEbpfEvent64>() == 64);
const _: () = assert!(core::mem::align_of::<RingEbpfEvent64>() == 64);

impl RingEbpfEvent64 {
    pub fn from_obs_proof(
        flow_seed: u64,
        epoch_id: u32,
        cursor: TarpitCursor,
        vector: AttackVector,
        probe_byte: u8,
        seq: u64,
        proof: &ObsProof64,
    ) -> Self {
        let mut proof_hash32 = [0u8; 32];
        proof_hash32.copy_from_slice(&proof.hash48[..32]);
        Self {
            flow_seed,
            epoch_id,
            hop_id: proof.hop_id(),
            cursor,
            tau: proof.tau(),
            vector,
            probe_byte,
            flags: 0,
            reserved: [0u8; 4],
            proof_hash32,
            seq,
        }
    }
}

/// Lock-free, CAS-free per-CPU Ring-eBPF consumer ring (`N` must be a power of two).
pub struct RingEbpfBridge<const N: usize> {
    ring: SpscRing<RingEbpfEvent64, N>,
    dropped_overflow: u64,
}

impl<const N: usize> Default for RingEbpfBridge<N> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const N: usize> RingEbpfBridge<N> {
    pub const fn new() -> Self {
        Self {
            ring: SpscRing::new(),
            dropped_overflow: 0,
        }
    }

    /// Producer side (XDP / FASM RX tap): publishes a 64B event without blocking or allocating.
    #[inline(always)]
    pub fn emit_from_wire(&mut self, ev: RingEbpfEvent64) -> bool {
        let pin = PinGuard::pin();
        if self.ring.push(&pin, ev).is_ok() {
            true
        } else {
            self.dropped_overflow = self.dropped_overflow.saturating_add(1);
            false
        }
    }

    /// Consumer side (`ScoutAgent` fiber): drains one 64B event with zero CAS.
    #[inline(always)]
    pub fn poll_event(&self) -> Option<RingEbpfEvent64> {
        self.ring.pop()
    }

    pub const fn dropped_overflow(&self) -> u64 {
        self.dropped_overflow
    }
}
