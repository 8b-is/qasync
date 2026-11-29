//! Authenticated `tau`-gated verification routing & streaming PQ verifier trait.

use crate::{TocArena, TocHeader, Trit, VerifiedTau};
use qasync::{PinGuard, SpscRing};

/// Zero-alloc 2-ring `qasync` router for `tau`-gated packets (bounded inspection ring for `tau = 0`,
/// fast-path PQ ring for `tau = +1`; `tau = -1` drops in O(1) without enqueueing).
pub struct TocPipelineRouter<const CAP: usize> {
    pub inspect_ring: SpscRing<VerifiedTau, CAP>,
    pub fast_pq_ring: SpscRing<VerifiedTau, CAP>,
    pub dropped_before_pq: u64,
}

impl<const CAP: usize> Default for TocPipelineRouter<CAP> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const CAP: usize> TocPipelineRouter<CAP> {
    pub const fn new() -> Self {
        Self {
            inspect_ring: SpscRing::new(),
            fast_pq_ring: SpscRing::new(),
            dropped_before_pq: 0,
        }
    }

    /// Routes an authenticated `VerifiedTau` onto the appropriate zero-alloc `qasync` SPSC ring.
    pub fn route(&mut self, vtau: VerifiedTau) -> GateDecision {
        let pin = PinGuard::pin();
        match vtau.tau() {
            Trit::Neg => {
                self.dropped_before_pq = self.dropped_before_pq.saturating_add(1);
                GateDecision::DropBeforePq
            }
            Trit::Zero => {
                if self.inspect_ring.push(&pin, vtau).is_ok() {
                    GateDecision::InspectTagOnly
                } else {
                    GateDecision::DropBeforePq
                }
            }
            Trit::Pos => {
                if self.fast_pq_ring.push(&pin, vtau).is_ok() {
                    GateDecision::FastPathFullPq
                } else {
                    GateDecision::DropBeforePq
                }
            }
        }
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum GateDecision {
    /// `tau = -1`: dropped in O(1) without touching the PQ verifier!
    DropBeforePq,
    /// `tau = 0`: verified AEAD tag only; chunked PQ verification deferred/lazy.
    InspectTagOnly,
    /// `tau = +1`: verified AEAD tag + eager streaming PQ chunk verification.
    FastPathFullPq,
    /// Cryptographic tag or chunk verification failed.
    AuthFailed,
}

/// Pluggable zero-alloc streaming PQ verifier (wolfSPDM / wolfCOSE / SPHINCS+ / ML-DSA chunked).
pub trait StreamingPqVerifier {
    /// Constant-time keyed tag verification over `(epoch_key, obs_proof || payload_res)`.
    fn verify_aead_tag(
        &mut self,
        session_key: &[u8; 32],
        compressed_wire: &[u8],
        tag: &[u8; 16],
    ) -> bool;
    /// Incremental streaming PQ signature chunk verification (only invoked on `tau = +1`).
    fn verify_pq_chunk(
        &mut self,
        session_key: &[u8; 32],
        compressed_wire: &[u8],
        pq_chunk: &[u8],
    ) -> bool;
}

/// Deterministic keyed FNV-1a-128 MAC for Milestone 1 zero-alloc header/seal testing
/// (replaced at deployment by AES-256-GCM / BLAKE3-keyed / ML-DSA streaming chunk backend).
pub fn compute_header_auth_tag(session_key: &[u8; 32], hdr: &TocHeader) -> [u8; 16] {
    let mut h1: u64 = 0xcbf2_9ce4_8422_2325;
    let mut h2: u64 = 0x8422_2325_cbf2_9ce4;
    let prime: u64 = 0x0000_0100_0000_01b3;

    let mut feed = |b: u8| {
        h1 ^= b as u64;
        h1 = h1.wrapping_mul(prime);
        h2 ^= (b.rotate_left(3)) as u64;
        h2 = h2.wrapping_mul(prime);
    };

    for &k in session_key {
        feed(k);
    }
    for b in hdr.epoch_id.to_le_bytes() {
        feed(b);
    }
    feed(hdr.pq_level as u8);
    feed(hdr.trust_trit as i8 as u8);
    for b in hdr.flags.to_le_bytes() {
        feed(b);
    }
    for &w in &hdr.weights_packed {
        feed(w);
    }

    let mut tag = [0u8; 16];
    tag[..8].copy_from_slice(&h1.to_le_bytes());
    tag[8..].copy_from_slice(&h2.to_le_bytes());
    tag
}

/// Constant-time 16-byte slice comparison.
#[inline(always)]
fn ct_eq16(a: &[u8; 16], b: &[u8; 16]) -> bool {
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < 16 {
        diff |= a[i] ^ b[i];
        i += 1;
    }
    diff == 0
}

/// Authenticates `TocHeader` under the arena's current epoch key before minting a `VerifiedTau`.
/// If the header is unauthenticated, epoch-mismatched, or contains any Base-243 sentinel (`> 242`)
/// inside `weights_packed`, returns `None` (cannot self-authorize or smuggle sentinels!).
pub fn authenticate_header_tau(arena: &TocArena, hdr: &TocHeader) -> Option<VerifiedTau> {
    if hdr.epoch_id != arena.epoch_id {
        return None;
    }
    let mut has_sentinel = false;
    let mut i = 0usize;
    while i < hdr.weights_packed.len() {
        has_sentinel |= hdr.weights_packed[i] > 242;
        i += 1;
    }
    let expected = compute_header_auth_tag(&arena.session_key, hdr);
    if has_sentinel || !ct_eq16(&expected, &hdr.header_auth_tag) {
        return None;
    }
    Some(VerifiedTau::new_authenticated(hdr.epoch_id, hdr.trust_trit))
}

/// Computes a receiver-local `VerifiedTau` directly from the arena's pinned observer over `frame64`
/// (never trusting untrusted wire header weights to authorize PQ bypass!).
pub fn evaluate_local_verified_tau(arena: &TocArena, frame64: &[u8; 64]) -> VerifiedTau {
    let tau = arena.observer.evaluate_frame64(frame64);
    VerifiedTau::new_authenticated(arena.epoch_id, tau)
}

/// Executes `tau`-gated compression-aware PQ verification directly over `(obs_proof || payload_res)`.
/// Guarantees `tau = -1` drops in O(1) WITHOUT calling `verifier` at all!
pub fn gate_verify<V: StreamingPqVerifier>(
    arena: &mut TocArena,
    vtau: VerifiedTau,
    compressed_wire: &[u8],
    aead_tag: &[u8; 16],
    pq_chunk: &[u8],
    verifier: &mut V,
) -> GateDecision {
    if vtau.epoch_id() != arena.epoch_id {
        return GateDecision::AuthFailed;
    }
    let _ = arena.controller.record(vtau.tau(), vtau.tau() == Trit::Neg);
    match vtau.tau() {
        Trit::Neg => GateDecision::DropBeforePq,
        Trit::Zero => {
            if verifier.verify_aead_tag(&arena.session_key, compressed_wire, aead_tag) {
                GateDecision::InspectTagOnly
            } else {
                GateDecision::AuthFailed
            }
        }
        Trit::Pos => {
            if verifier.verify_aead_tag(&arena.session_key, compressed_wire, aead_tag)
                && verifier.verify_pq_chunk(&arena.session_key, compressed_wire, pq_chunk)
            {
                GateDecision::FastPathFullPq
            } else {
                GateDecision::AuthFailed
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::toc_codec::{decode_residuals, encode_residuals, CodecMode};
    use crate::PqLevel;

    struct CountingVerifier {
        aead_calls: usize,
        pq_calls: usize,
    }

    impl StreamingPqVerifier for CountingVerifier {
        fn verify_aead_tag(&mut self, _k: &[u8; 32], _w: &[u8], tag: &[u8; 16]) -> bool {
            self.aead_calls += 1;
            tag[0] == 0x62
        }
        fn verify_pq_chunk(&mut self, _k: &[u8; 32], _w: &[u8], chunk: &[u8]) -> bool {
            self.pq_calls += 1;
            !chunk.is_empty() && chunk[0] == 0x62
        }
    }

    #[test]
    fn test_tau_neg_drops_without_touching_pq_verifier_and_forged_header_rejected() {
        let mut arena = TocArena::new(7, PqLevel::Level1, [0x42u8; 32]);
        let mut v = CountingVerifier {
            aead_calls: 0,
            pq_calls: 0,
        };

        // 1. Forged header claiming tau=+1 with wrong tag MUST be rejected!
        let forged = TocHeader {
            epoch_id: 7,
            pq_level: PqLevel::Level1,
            trust_trit: Trit::Pos,
            flags: 0,
            weights_packed: [242u8; 80],
            header_auth_tag: [0u8; 16],
        };
        assert!(authenticate_header_tau(&arena, &forged).is_none());

        // 2. Corrupted frame64 with sentinel 250 in data slot -> local tau = Neg -> O(1) drop!
        let mut bad_frame = [121u8; 64];
        bad_frame[10] = 250;
        let vtau_bad = evaluate_local_verified_tau(&arena, &bad_frame);
        assert_eq!(vtau_bad.tau(), Trit::Neg);
        let dec = gate_verify(
            &mut arena,
            vtau_bad,
            b"res",
            &[0x62; 16],
            &[0x62; 8],
            &mut v,
        );
        assert_eq!(dec, GateDecision::DropBeforePq);
        assert_eq!(v.aead_calls, 0);
        assert_eq!(v.pq_calls, 0);

        // 3. Authenticated tau=+1 header -> full PQ path
        let mut good = forged;
        good.header_auth_tag = compute_header_auth_tag(&arena.session_key, &good);
        let vtau_good = authenticate_header_tau(&arena, &good).expect("valid auth tag");
        let dec2 = gate_verify(
            &mut arena,
            vtau_good,
            b"res",
            &[0x62; 16],
            &[0x62; 8],
            &mut v,
        );
        assert_eq!(dec2, GateDecision::FastPathFullPq);
        assert_eq!(v.aead_calls, 1);
        assert_eq!(v.pq_calls, 1);

        // 4. Residual codec round-trip beats static packing on predictable stream
        let stream = [Trit::Pos; 100];
        let mut enc = [0u8; 128];
        let (mode, len) = encode_residuals(&arena.predictor, &stream, &mut enc).unwrap();
        assert_eq!(mode, CodecMode::RleZero);
        assert!(
            len < 20,
            "predictable stream must compress far below 1.585 bits/trit"
        );
        let mut dec_trits = [Trit::Zero; 100];
        let n = decode_residuals(&arena.predictor, mode, &enc[..len], 100, &mut dec_trits).unwrap();
        assert_eq!(n, 100);
        assert_eq!(dec_trits, stream);

        // 5. Adaptive PQC escalation after 3 consecutive non-Pos packets
        assert_eq!(arena.controller.current_level(), PqLevel::Level1);
        let _ = arena.controller.record(Trit::Zero, false);
        let _ = arena.controller.record(Trit::Zero, false);
        assert_eq!(
            arena.controller.record(Trit::Neg, false),
            Some(PqLevel::Level3)
        );

        // 6. Single-call epoch zeroize
        arena.zeroize();
        assert!(arena.session_key.iter().all(|&b| b == 0));
    }

    #[test]
    fn test_authenticate_header_tau_rejects_base243_sentinel_weights() {
        let arena = TocArena::new(7, PqLevel::Level1, [0x42u8; 32]);

        // Valid max Base-243 data byte (242) with valid auth tag MUST succeed
        let mut valid_hdr = TocHeader {
            epoch_id: 7,
            pq_level: PqLevel::Level1,
            trust_trit: Trit::Pos,
            flags: 0,
            weights_packed: [242u8; 80],
            header_auth_tag: [0u8; 16],
        };
        valid_hdr.header_auth_tag = compute_header_auth_tag(&arena.session_key, &valid_hdr);
        assert_eq!(
            authenticate_header_tau(&arena, &valid_hdr).map(|v| v.tau()),
            Some(Trit::Pos)
        );

        // Even with a validly computed auth tag from a stale/buggy signer, ANY sentinel (> 242)
        // in `weights_packed` MUST be rejected!
        for &(slot, sentinel) in &[(0usize, 243u8), (39, 250), (79, 255)] {
            let mut smuggled = valid_hdr;
            smuggled.weights_packed[slot] = sentinel;
            smuggled.header_auth_tag = compute_header_auth_tag(&arena.session_key, &smuggled);
            assert!(
                authenticate_header_tau(&arena, &smuggled).is_none(),
                "sentinel {sentinel} at weights_packed[{slot}] must be rejected"
            );
        }
    }
}
