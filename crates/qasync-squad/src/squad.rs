//! Evolved Ternary `adk-rust` (`8b-is`) Protector Agent Squad (`Scout -> Scribe -> Quartermaster`).
//!
//! Architecture:
//! - Replaces heap-heavy JSON/float agent orchestrators with fixed-layout `Copy` 64-byte messages
//!   flowing over `qasync::PipelineChannel` (`SpscRing` + intrusive wait stack).
//! - Every agent loop is bounded by `mala_step mod 108` (`MAX_AGENT_TURNS = 108`).
//! - `ScoutAgent` & `ScribeAgent` enforce compile-time `AUTHORITY_MASK == 0` (`AYETLM01`).
//! - `QuartermasterAgent` enforces `>= 3-of-4` Ed25519 witness quorum bitmask + Base-243 domain
//!   validation (`every weight byte <= 242`) before authorizing a RO BPF weight map hot-swap.

use crate::ring_ebpf::{AttackVector, RingEbpfBridge, RingEbpfEvent64};
use qasync::{Backpressure, PipelineChannel};
use qasync_wire::wire_codec::Observer80B;
use qasync_wire::wire_consensus::consensus_k3;
use qasync_wire::wire_tarpit::MALA_EXIT_MOD;
use qasync_wire::{PhxFrame64, Trit};

/// Minimum continental Ed25519 witness confirmations required (`3-of-4`).
pub const SQUAD_QUORUM_MIN: u32 = 3;

/// Zero-authority compile-time guard for Scout and Scribe agents (`AYETLM01`).
pub const ZERO_AUTHORITY_MASK: u32 = 0;
const _: () = assert!(ZERO_AUTHORITY_MASK == 0);

/// 64-byte ternary threat fingerprint produced by `ScoutAgent` (zero alloc, `Copy`).
#[repr(C, align(64))]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ScoutReport64 {
    pub epoch_id: u32,
    pub mala_step: u8,
    pub vector: AttackVector,
    pub tau: Trit,
    pub anomaly_count: u8,
    pub fingerprint: [u8; 52], // Base-243 quantized threat signature
    pub witness_0x62: u32,
}

const _: () = assert!(core::mem::size_of::<ScoutReport64>() == 64);

fn fnv1a_gate0x62(bytes: &[u8]) -> u32 {
    let mut h: u32 = 0x811C_9DC5;
    let prime: u32 = 0x0100_0193;
    for &b in bytes {
        h ^= b as u32;
        h = h.wrapping_mul(prime);
    }
    (h & 0x00FF_FFFF) | 0x6200_0000
}

/// Candidate RO BPF weight update + tarpit seed produced by `ScribeAgent` (`authority_mask == 0`).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct AdvisoryProposal {
    pub epoch_id: u32,
    pub mala_step: u8,
    pub consensus_tau: Trit,
    pub proposed_weights80: [u8; 80],
    pub enable_tarpit_lane: bool,
    pub proposal_seal_0x62: u32,
}

/// Canonical domain-separation prefix for `AdvisoryProposal::signing_transcript`.
pub const SQUAD_SIGNING_DOMAIN: &[u8; 16] = b"QASYNC_SQUAD_V1:";

impl AdvisoryProposal {
    /// Returns the exact 104-byte canonical domain-separated signing transcript (`#![no_std]`, zero alloc, `FP_OPS = 0`):
    /// `b"QASYNC_SQUAD_V1:" (16B) || epoch_id_le (4B) || mala_step (1B) || consensus_tau_i8 (1B) || enable_tarpit_u8 (1B) || reserved (1B) || proposed_weights80 (80B)`.
    pub const fn signing_transcript(&self) -> [u8; 104] {
        let mut out = [0u8; 104];
        let mut i = 0usize;
        while i < 16 {
            out[i] = SQUAD_SIGNING_DOMAIN[i];
            i += 1;
        }
        let epoch_le = self.epoch_id.to_le_bytes();
        out[16] = epoch_le[0];
        out[17] = epoch_le[1];
        out[18] = epoch_le[2];
        out[19] = epoch_le[3];
        out[20] = self.mala_step;
        out[21] = self.consensus_tau.as_i8() as u8;
        out[22] = if self.enable_tarpit_lane { 1 } else { 0 };
        out[23] = 0;
        let mut j = 0usize;
        while j < 80 {
            out[24 + j] = self.proposed_weights80[j];
            j += 1;
        }
        out
    }
}

/// Authorized RO BPF map payload emitted ONLY by `QuartermasterAgent` after `>= 3/4` quorum.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BpfWeightUpdate80 {
    pub epoch_id: u32,
    pub weights_packed: [u8; 80],
    pub tarpit_lane_enabled: bool,
    pub quorum_witness_mask: u8,
    pub seal_0x62: u32,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum QuartermasterDecision {
    Applied(BpfWeightUpdate80),
    RefusedInsufficientQuorum,
    RefusedInvalidBase243Weights,
    RefusedMalaBoundExceeded,
    RefusedSealMismatch,
    RefusedEpochRollback,
}

/// Sealed, unforgeable quorum proof token (`FAMILY_CONTEXT.md` §6).
/// Private fields guarantee it can ONLY be minted via `VerifiedQuorumMask::verify(...)`
/// through a `QuorumVerifier` verifying `>= 3-of-4` witness signatures over the exact
/// `AdvisoryProposal` (impossible to forge a raw `u8` bitmask at compile time!).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct VerifiedQuorumMask {
    epoch_id: u32,
    proposal_seal_0x62: u32,
    witness_mask: u8,
}

impl VerifiedQuorumMask {
    #[inline(always)]
    pub const fn witness_mask(self) -> u8 {
        self.witness_mask
    }

    #[inline(always)]
    pub const fn epoch_id(self) -> u32 {
        self.epoch_id
    }

    /// Evaluates up to 4 witness signatures `[Option<[u8; 64]>; 4]` (corresponding to `ns1..ns4`)
    /// using `verifier` over the exact canonical signing transcript of `proposal`.
    /// Returns `Some(VerifiedQuorumMask)` iff `>= SQUAD_QUORUM_MIN` (`3-of-4`) verify!
    pub fn verify<V: QuorumVerifier>(
        verifier: &V,
        proposal: &AdvisoryProposal,
        witness_sigs: &[Option<[u8; 64]>; 4],
    ) -> Option<Self> {
        let mut mask = 0u8;
        let mut idx = 0u8;
        while (idx as usize) < 4 {
            if let Some(ref sig) = witness_sigs[idx as usize] {
                if verifier.verify_witness_ed25519(idx, proposal, sig) {
                    mask |= 1u8 << idx;
                }
            }
            idx += 1;
        }
        if mask.count_ones() >= SQUAD_QUORUM_MIN {
            Some(Self {
                epoch_id: proposal.epoch_id,
                proposal_seal_0x62: proposal.proposal_seal_0x62,
                witness_mask: mask,
            })
        } else {
            None
        }
    }
}

/// Pluggable `#![no_std]` cryptographic verifier for `ns1..ns4` continental Ed25519 witnesses.
/// Keeps `qasync-squad` 0-dependency while binding `VerifiedQuorumMask` to real RFC 8032 Ed25519
/// verification in host / kernel / AyeFire deployments.
pub trait QuorumVerifier {
    /// Returns `true` iff `sig64` is a valid Ed25519 signature by continental witness `witness_idx`
    /// (`0..=3` for `ns1..ns4`) over `proposal`.
    fn verify_witness_ed25519(
        &self,
        witness_idx: u8,
        proposal: &AdvisoryProposal,
        sig64: &[u8; 64],
    ) -> bool;
}

// ----------------------------------------------------------------------------
// Agent 1: ScoutAgent (authority_mask == 0, clusters Ring-eBPF events -> PhxFrame64)
// ----------------------------------------------------------------------------
pub struct ScoutAgent {
    pub authority_mask: u32,
    pub mala_step: u8,
    pub events_clustered: u64,
    accum_frame: PhxFrame64,
}

impl Default for ScoutAgent {
    fn default() -> Self {
        Self::new()
    }
}

impl ScoutAgent {
    pub const fn new() -> Self {
        Self {
            authority_mask: ZERO_AUTHORITY_MASK,
            mala_step: 0,
            events_clustered: 0,
            accum_frame: PhxFrame64::zeroed(),
        }
    }

    /// Consumes one 64B Ring-eBPF event and emits a 64B Base-243 `ScoutReport64`.
    pub fn process_event(&mut self, ev: &RingEbpfEvent64) -> Option<ScoutReport64> {
        if self.mala_step >= MALA_EXIT_MOD {
            return None;
        }
        self.events_clustered = self.events_clustered.saturating_add(1);

        // Fold proof_hash32 into Base-243 data domain [0..=242] (never emits sentinel > 242!)
        let mut fp = [121u8; 52];
        let mut i = 0usize;
        while i < 32 {
            let folded = (ev.proof_hash32[i] as u16 + ev.probe_byte as u16) % 243;
            fp[i] = folded as u8;
            self.accum_frame.bytes[i] = folded as u8;
            i += 1;
        }
        let mut j = 32usize;
        while j < 52 {
            let slot = ((ev.flow_seed >> ((j & 7) * 8)) as u8) % 243;
            fp[j] = slot;
            j += 1;
        }

        let anomaly_count = if ev.tau == Trit::Neg { 1 } else { 0 };
        let step = self.mala_step;
        self.mala_step = (self.mala_step + 1) % MALA_EXIT_MOD;

        let seal = fnv1a_gate0x62(&fp);
        Some(ScoutReport64 {
            epoch_id: ev.epoch_id,
            mala_step: step,
            vector: ev.vector,
            tau: ev.tau,
            anomaly_count,
            fingerprint: fp,
            witness_0x62: seal,
        })
    }
}

// ----------------------------------------------------------------------------
// Agent 2: ScribeAgent (authority_mask == 0, runs k=3 Byzantine consensus -> AdvisoryProposal)
// ----------------------------------------------------------------------------
pub struct ScribeAgent {
    pub authority_mask: u32,
    pub observers: [Observer80B; 3],
    pub proposals_minted: u64,
}

impl Default for ScribeAgent {
    fn default() -> Self {
        Self::new()
    }
}

impl ScribeAgent {
    pub const fn new() -> Self {
        Self {
            authority_mask: ZERO_AUTHORITY_MASK,
            observers: [
                Observer80B::new_uniform_pos(),
                Observer80B::new_uniform_pos(),
                Observer80B::new_uniform_pos(),
            ],
            proposals_minted: 0,
        }
    }

    /// Evaluates a `ScoutReport64` through `k = 3` Byzantine ternary observers and distills
    /// a Gate-0x62-sealed `AdvisoryProposal` (Base-243 validated weights, zero authority).
    pub fn distill_advisory(&mut self, report: &ScoutReport64) -> AdvisoryProposal {
        let mut frame64 = [121u8; 64];
        frame64[..52].copy_from_slice(&report.fingerprint);
        // If Scout already verified an L2/L3 attack vector (tau == Neg), mark consensus Neg directly;
        // otherwise use k=3 Byzantine majority over the Base-243 fingerprint.
        let consensus_tau = if report.tau == Trit::Neg {
            Trit::Neg
        } else {
            consensus_k3(&self.observers, &frame64)
        };

        // Construct clean Base-243 weights (strictly <= 242)
        let mut weights80 = self.observers[0].weights_packed;
        if consensus_tau == Trit::Neg {
            // Tighten first hidden byte within valid Base-243 domain
            weights80[0] = weights80[0].saturating_sub(1).min(242);
        }

        let seal = fnv1a_gate0x62(&weights80) ^ (report.epoch_id & 0x00FF_FFFF);
        let seal_0x62 = (seal & 0x00FF_FFFF) | 0x6200_0000;
        self.proposals_minted = self.proposals_minted.saturating_add(1);

        AdvisoryProposal {
            epoch_id: report.epoch_id,
            mala_step: report.mala_step,
            consensus_tau,
            proposed_weights80: weights80,
            enable_tarpit_lane: consensus_tau == Trit::Neg,
            proposal_seal_0x62: seal_0x62,
        }
    }
}

// ----------------------------------------------------------------------------
// Agent 3: QuartermasterAgent (Unforgeable 3-of-4 Quorum Token + Monotonic Epoch)
// ----------------------------------------------------------------------------
pub struct QuartermasterAgent {
    pub active_weights80: [u8; 80],
    pub tarpit_lane_enabled: bool,
    pub last_applied_epoch: u32,
    pub updates_applied: u64,
    pub updates_refused: u64,
}

impl Default for QuartermasterAgent {
    fn default() -> Self {
        Self::new()
    }
}

impl QuartermasterAgent {
    pub const fn new() -> Self {
        Self {
            active_weights80: Observer80B::new_uniform_pos().weights_packed,
            tarpit_lane_enabled: false,
            last_applied_epoch: 0,
            updates_applied: 0,
            updates_refused: 0,
        }
    }

    /// Evaluates a `ScribeAgent` proposal under a type-level sealed `VerifiedQuorumMask`
    /// (`>= 3-of-4` Ed25519 witness signatures), monotonic `epoch_id > last_applied_epoch`
    /// anti-rollback, Base-243 byte-domain validity (`<= 242`), `mala_step < 108`, and
    /// Gate-0x62 seal verification.
    pub fn authorize_and_apply(
        &mut self,
        proposal: &AdvisoryProposal,
        verified_quorum: Option<VerifiedQuorumMask>,
    ) -> QuartermasterDecision {
        if proposal.mala_step >= MALA_EXIT_MOD {
            self.updates_refused = self.updates_refused.saturating_add(1);
            return QuartermasterDecision::RefusedMalaBoundExceeded;
        }
        if proposal.epoch_id <= self.last_applied_epoch {
            self.updates_refused = self.updates_refused.saturating_add(1);
            return QuartermasterDecision::RefusedEpochRollback;
        }
        let Some(qmask) = verified_quorum else {
            self.updates_refused = self.updates_refused.saturating_add(1);
            return QuartermasterDecision::RefusedInsufficientQuorum;
        };
        if qmask.epoch_id != proposal.epoch_id
            || qmask.proposal_seal_0x62 != proposal.proposal_seal_0x62
            || (qmask.witness_mask & 0x0F).count_ones() < SQUAD_QUORUM_MIN
        {
            self.updates_refused = self.updates_refused.saturating_add(1);
            return QuartermasterDecision::RefusedInsufficientQuorum;
        }
        // Reject any Base-243 sentinel smuggled into proposed weights (> 242)!
        if !proposal.proposed_weights80.iter().all(|&b| b <= 242) {
            self.updates_refused = self.updates_refused.saturating_add(1);
            return QuartermasterDecision::RefusedInvalidBase243Weights;
        }
        let expected_seal =
            ((fnv1a_gate0x62(&proposal.proposed_weights80) ^ (proposal.epoch_id & 0x00FF_FFFF))
                & 0x00FF_FFFF)
                | 0x6200_0000;
        if proposal.proposal_seal_0x62 != expected_seal {
            self.updates_refused = self.updates_refused.saturating_add(1);
            return QuartermasterDecision::RefusedSealMismatch;
        }

        self.active_weights80 = proposal.proposed_weights80;
        self.tarpit_lane_enabled = proposal.enable_tarpit_lane;
        self.last_applied_epoch = proposal.epoch_id;
        self.updates_applied = self.updates_applied.saturating_add(1);

        QuartermasterDecision::Applied(BpfWeightUpdate80 {
            epoch_id: proposal.epoch_id,
            weights_packed: self.active_weights80,
            tarpit_lane_enabled: self.tarpit_lane_enabled,
            quorum_witness_mask: qmask.witness_mask & 0x0F,
            seal_0x62: expected_seal,
        })
    }
}

/// Complete zero-alloc 3-agent ternary `adk-rust` coordinator wired over `qasync::PipelineChannel`.
pub struct SquadCoordinator<const RING_CAP: usize> {
    pub wire_bridge: RingEbpfBridge<RING_CAP>,
    pub scout_to_scribe: PipelineChannel<ScoutReport64, RING_CAP, 4>,
    pub scout: ScoutAgent,
    pub scribe: ScribeAgent,
    pub quartermaster: QuartermasterAgent,
}

impl<const RING_CAP: usize> Default for SquadCoordinator<RING_CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const RING_CAP: usize> SquadCoordinator<RING_CAP> {
    pub const fn new() -> Self {
        Self {
            wire_bridge: RingEbpfBridge::new(),
            scout_to_scribe: PipelineChannel::new(),
            scout: ScoutAgent::new(),
            scribe: ScribeAgent::new(),
            quartermaster: QuartermasterAgent::new(),
        }
    }

    /// Runs one bounded tick of the 3-agent pipeline:
    /// `RingEbpfBridge -> ScoutAgent -> PipelineChannel -> ScribeAgent -> QuartermasterAgent`,
    /// verifying `>= 3-of-4` witness signatures via `verifier` into a sealed `VerifiedQuorumMask`.
    pub fn tick_once<V: QuorumVerifier>(
        &mut self,
        verifier: &V,
        witness_sigs: &[Option<[u8; 64]>; 4],
    ) -> Option<QuartermasterDecision> {
        // Stage 1: Scout drains 1 event from Ring-eBPF and pushes ScoutReport64 to Scribe
        if let Some(ev) = self.wire_bridge.poll_event() {
            if let Some(report) = self.scout.process_event(&ev) {
                let _ = match self.scout_to_scribe.send_or_park(0, report) {
                    Backpressure::Sent => true,
                    Backpressure::FullParked | Backpressure::WaitQueueFull => false,
                };
            }
        }

        // Stage 2 & 3: Scribe distills advisory and submits with sealed VerifiedQuorumMask
        if let Some((report, _woken)) = self.scout_to_scribe.recv_and_wake() {
            let proposal = self.scribe.distill_advisory(&report);
            let verified_quorum = VerifiedQuorumMask::verify(verifier, &proposal, witness_sigs);
            return Some(
                self.quartermaster
                    .authorize_and_apply(&proposal, verified_quorum),
            );
        }
        None
    }
}
