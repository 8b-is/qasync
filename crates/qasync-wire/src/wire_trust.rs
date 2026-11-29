//! Tri-lane dual-trust execution (`-1` Drop, `0` Classical-Trust, `+1` Full-PQ),
//! hop-level authenticated `tau` upgrade (`0 -> +1`), and `HqcLethe × tau` CRT remainder admission.

use crate::wire_ioam::build_hop_proof;
use crate::{ObsProof64, Trit};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TrustLane {
    /// `tau = -1`: Drop before any PQ cryptographic work.
    Drop,
    /// `tau = 0`: Ed25519 tag fast-path; queue async SPHINCS+ settlement.
    ClassicalTrust,
    /// `tau = +1`: Full PQ settlement required (Ed25519 + streamed SPHINCS+ chunk).
    FullPq,
}

#[inline(always)]
pub const fn route_trust_lane(tau: Trit) -> TrustLane {
    match tau {
        Trit::Neg => TrustLane::Drop,
        Trit::Zero => TrustLane::ClassicalTrust,
        Trit::Pos => TrustLane::FullPq,
    }
}

/// Hop-level trust upgrade (`0 -> +1`) bound cryptographically into a new `ObsProof64`.
/// Never downgrades an already-dropped (`Neg`) packet into an executable lane!
pub fn hop_upgrade_lane(
    prev_proof: &ObsProof64,
    hop_id: u16,
    hop_confidence: u8,
    hop_observer_state: &[u8; 80],
    local_tau: Trit,
) -> (TrustLane, ObsProof64) {
    let effective_tau = match (prev_proof.tau(), local_tau) {
        (Trit::Neg, _) | (_, Trit::Neg) => Trit::Neg,
        (Trit::Pos, _) => Trit::Pos,
        (Trit::Zero, Trit::Pos) if hop_confidence >= 12 => Trit::Pos,
        (Trit::Zero, _) => Trit::Zero,
    };
    let proof = build_hop_proof(
        effective_tau,
        hop_confidence,
        hop_id,
        &prev_proof.epoch_meta,
        hop_observer_state,
        prev_proof,
    );
    (route_trust_lane(effective_tau), proof)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum HqcAdmission {
    Admit,
    DropBeforeAlloc,
}

/// `HqcLethe × tau` stateless KEM fragment admission:
/// Runs a single branchless ternary dot product over the 64-byte fragment header against
/// `predictor_weights64` (each weight in `{-1, 0, +1}`) to predict the fragment's CRT remainder
/// residue class mod 3 (`expected_residue_trit`). Drops unpredicted fragments BEFORE allocating
/// any HQC assembly buffer!
pub fn hqc_lethe_admit_fragment(
    fragment_header64: &[u8; 64],
    predictor_weights64: &[i8; 64],
    expected_residue_trit: Trit,
) -> HqcAdmission {
    let mut dot = 0i32;
    let mut i = 0usize;
    while i < 64 {
        let h_trit = Trit::from_sign_i32((fragment_header64[i] as i32) - 121).as_i32();
        let w = predictor_weights64[i].clamp(-1, 1) as i32;
        dot += h_trit * w;
        i += 1;
    }
    let predicted = Trit::from_sign_i32(dot);
    if predicted == expected_residue_trit {
        HqcAdmission::Admit
    } else {
        HqcAdmission::DropBeforeAlloc
    }
}
