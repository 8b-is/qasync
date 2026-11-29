//! End-to-End Tests for Tier-0 Assembly Ring-eBPF -> Tier-1 L7 asciiQuantTernary Maze Guardian
//! -> Tier-2 Evolved Ternary `adk-rust` 3-Agent Protector Squad (`Scout -> Scribe -> Quartermaster`),
//! enforcing unforgeable `VerifiedQuorumMask` + monotonic `last_applied_epoch` anti-rollback!

use qasync_squad::{
    render_l7_maze_html, render_l7_maze_markdown, AdvisoryProposal, AttackVector,
    QuartermasterDecision, QuorumVerifier, RingEbpfEvent64, ScoutAgent, ScoutReport64, ScribeAgent,
    SquadCoordinator, VerifiedQuorumMask,
};
use qasync_wire::wire_ioam::build_hop_proof;
use qasync_wire::wire_tarpit::{TarpitCursor, MALA_EXIT_MOD};
use qasync_wire::{ObsProof64, Trit};

/// Deterministic test `QuorumVerifier` modeling continental witnesses `ns1..ns4`,
/// cryptographically binding every signature to the exact 104-byte canonical
/// `AdvisoryProposal::signing_transcript()`.
struct MockEd25519QuorumVerifier;

impl MockEd25519QuorumVerifier {
    fn sign_witness(witness_idx: u8, proposal: &AdvisoryProposal) -> [u8; 64] {
        let transcript = proposal.signing_transcript();
        let mut sig = [0u8; 64];
        for lane in 0usize..8 {
            let mut h: u64 =
                0xcbf2_9ce4_8422_2325u64 ^ ((lane as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
            let prime: u64 = 0x0000_0100_0000_01b3;
            h ^= witness_idx as u64;
            h = h.wrapping_mul(prime);
            for (pos, &b) in transcript.iter().enumerate() {
                h ^= (b.rotate_left((lane & 7) as u32) as u64) ^ ((pos as u64) << 8);
                h = h.wrapping_mul(prime);
            }
            sig[lane * 8..(lane + 1) * 8].copy_from_slice(&h.to_le_bytes());
        }
        sig[0] = 0x62;
        sig[1] = witness_idx;
        sig
    }

    fn sign_quorum_3of4(proposal: &AdvisoryProposal) -> [Option<[u8; 64]>; 4] {
        [
            Some(Self::sign_witness(0, proposal)),
            Some(Self::sign_witness(1, proposal)),
            Some(Self::sign_witness(2, proposal)),
            None,
        ]
    }

    fn sign_quorum_4of4(proposal: &AdvisoryProposal) -> [Option<[u8; 64]>; 4] {
        [
            Some(Self::sign_witness(0, proposal)),
            Some(Self::sign_witness(1, proposal)),
            Some(Self::sign_witness(2, proposal)),
            Some(Self::sign_witness(3, proposal)),
        ]
    }
}

impl QuorumVerifier for MockEd25519QuorumVerifier {
    fn verify_witness_ed25519(
        &self,
        witness_idx: u8,
        proposal: &AdvisoryProposal,
        sig64: &[u8; 64],
    ) -> bool {
        let expected = Self::sign_witness(witness_idx, proposal);
        sig64 == &expected
    }
}

/// Deterministically derives the exact `AdvisoryProposal` that `ScoutAgent -> ScribeAgent`
/// will emit for `(ev, expected_mala_step)` so continental witnesses can sign its transcript.
fn preview_proposal(ev: &RingEbpfEvent64, expected_mala_step: u8) -> AdvisoryProposal {
    let mut scout = ScoutAgent::new();
    scout.mala_step = expected_mala_step;
    let report = scout.process_event(ev).expect("valid scout report");
    let mut scribe = ScribeAgent::new();
    scribe.distill_advisory(&report)
}

#[test]
fn e2e_ring_ebpf_to_three_agent_squad_quorum_anti_rollback_and_l7_maze() {
    assert_eq!(core::mem::size_of::<RingEbpfEvent64>(), 64);
    assert_eq!(core::mem::size_of::<ScoutReport64>(), 64);

    let verifier = MockEd25519QuorumVerifier;
    let mut coord: SquadCoordinator<16> = SquadCoordinator::new();
    // Scout & Scribe MUST carry zero authority (`AYETLM01`)
    assert_eq!(coord.scout.authority_mask, 0);
    assert_eq!(coord.scribe.authority_mask, 0);
    // Tarpit lane starts OFF by default (zero household impact!)
    assert!(!coord.quartermaster.tarpit_lane_enabled);
    assert_eq!(coord.quartermaster.last_applied_epoch, 0);

    // 1. Tier-0 wire observer detects an ARP spoof (`tau = Neg`) and emits a 64B RingEbpfEvent64
    let genesis = ObsProof64::zeroed();
    let proof = build_hop_proof(Trit::Neg, 15, 1, &[7u8; 14], &[200u8; 80], &genesis);
    let ev = RingEbpfEvent64::from_obs_proof(
        0x8B15_6262_1122_3344,
        7,
        TarpitCursor::default(),
        AttackVector::ArpSpoof,
        0x41,
        1,
        &proof,
    );
    assert!(coord.wire_bridge.emit_from_wire(ev));

    // 2. Insufficient quorum (only 2-of-4 valid witness sigs) MUST be refused!
    let p_step0 = preview_proposal(&ev, 0);
    let sigs_2of4 = [
        Some(MockEd25519QuorumVerifier::sign_witness(0, &p_step0)),
        Some(MockEd25519QuorumVerifier::sign_witness(1, &p_step0)),
        None,
        None,
    ];
    let dec_low = coord.tick_once(&verifier, &sigs_2of4).expect("decision");
    assert_eq!(dec_low, QuartermasterDecision::RefusedInsufficientQuorum);
    assert!(!coord.quartermaster.tarpit_lane_enabled);
    assert_eq!(coord.quartermaster.last_applied_epoch, 0);

    // 3. Valid 3-of-4 continental Ed25519 quorum authorizes RO BPF weight update + opt-in tarpit!
    let p_step1 = preview_proposal(&ev, 1);
    let sigs_3of4 = MockEd25519QuorumVerifier::sign_quorum_3of4(&p_step1);
    assert!(coord.wire_bridge.emit_from_wire(ev));
    let dec_ok = coord.tick_once(&verifier, &sigs_3of4).expect("decision");
    match dec_ok {
        QuartermasterDecision::Applied(upd) => {
            assert_eq!(upd.epoch_id, 7);
            assert!(upd.tarpit_lane_enabled);
            assert_eq!(upd.quorum_witness_mask, 0b0111);
            assert_eq!(upd.seal_0x62 >> 24, 0x62);
            assert!(upd.weights_packed.iter().all(|&b| b <= 242));
        }
        other => panic!("expected Applied with 3-of-4 quorum, got {other:?}"),
    }
    assert!(coord.quartermaster.tarpit_lane_enabled);
    assert_eq!(coord.quartermaster.last_applied_epoch, 7);

    // 4. Monotonic epoch anti-rollback: replaying epoch 7 or older epoch 6 MUST be refused!
    let p_step2 = preview_proposal(&ev, 2);
    let sigs_replay = MockEd25519QuorumVerifier::sign_quorum_3of4(&p_step2);
    assert!(coord.wire_bridge.emit_from_wire(ev));
    let dec_replay = coord.tick_once(&verifier, &sigs_replay).expect("decision");
    assert_eq!(dec_replay, QuartermasterDecision::RefusedEpochRollback);

    let mut ev_old = ev;
    ev_old.epoch_id = 6;
    let p_old = preview_proposal(&ev_old, 3);
    let sigs_old = MockEd25519QuorumVerifier::sign_quorum_3of4(&p_old);
    assert!(coord.wire_bridge.emit_from_wire(ev_old));
    let dec_old = coord.tick_once(&verifier, &sigs_old).expect("decision");
    assert_eq!(dec_old, QuartermasterDecision::RefusedEpochRollback);

    // 5. Tier-1 L7 asciiQuantTernary Maze Responder:
    assert!(render_l7_maze_html(
        coord.quartermaster.tarpit_lane_enabled,
        Trit::Pos,
        ev.flow_seed,
        TarpitCursor::default(),
        0x41
    )
    .is_none());
    assert!(render_l7_maze_markdown(
        coord.quartermaster.tarpit_lane_enabled,
        Trit::Zero,
        ev.flow_seed,
        TarpitCursor::default(),
        0x41
    )
    .is_none());

    let html_resp = render_l7_maze_html(
        coord.quartermaster.tarpit_lane_enabled,
        Trit::Neg,
        ev.flow_seed,
        TarpitCursor::default(),
        0x41,
    )
    .expect("HTML maze response");
    assert!(!html_resp.hard_exit);
    let html_str = html_resp.as_str();
    assert!(html_str.contains("asciiQuantTernary Room #"));
    assert!(html_str.contains("/maze/"));
    assert!(html_str.contains("#4ecdc4"));
    assert!(!html_str.to_ascii_lowercase().contains("purple"));

    let md_resp = render_l7_maze_markdown(
        coord.quartermaster.tarpit_lane_enabled,
        Trit::Neg,
        ev.flow_seed,
        html_resp.next_cursor,
        0x42,
    )
    .expect("Markdown maze response");
    assert_eq!(md_resp.next_cursor.mala_step, 2);
    assert!(md_resp.as_str().contains("# TQMG Sector "));

    let exit_resp = render_l7_maze_html(
        true,
        Trit::Neg,
        ev.flow_seed,
        TarpitCursor {
            room_id: 42,
            mala_step: MALA_EXIT_MOD - 1,
        },
        0x43,
    )
    .expect("hard exit response");
    assert!(exit_resp.hard_exit);
    assert_eq!(exit_resp.len, 0);
}

#[test]
fn quartermaster_refuses_sentinel_weights_forged_seal_and_mala_overflow() {
    let verifier = MockEd25519QuorumVerifier;
    let mut coord: SquadCoordinator<8> = SquadCoordinator::new();

    // 1. Sentinel 250 smuggled into proposed_weights80 -> RefusedInvalidBase243Weights
    let mut bad_w = [121u8; 80];
    bad_w[17] = 250;
    let p_sentinel = AdvisoryProposal {
        epoch_id: 1,
        mala_step: 0,
        consensus_tau: Trit::Neg,
        proposed_weights80: bad_w,
        enable_tarpit_lane: true,
        proposal_seal_0x62: 0x6200_0001,
    };
    let sigs_sentinel = MockEd25519QuorumVerifier::sign_quorum_4of4(&p_sentinel);
    let q_sentinel = VerifiedQuorumMask::verify(&verifier, &p_sentinel, &sigs_sentinel);
    assert_eq!(
        coord
            .quartermaster
            .authorize_and_apply(&p_sentinel, q_sentinel),
        QuartermasterDecision::RefusedInvalidBase243Weights
    );

    // 2. mala_step >= 108 -> RefusedMalaBoundExceeded
    let p_mala = AdvisoryProposal {
        epoch_id: 1,
        mala_step: MALA_EXIT_MOD,
        consensus_tau: Trit::Neg,
        proposed_weights80: [121u8; 80],
        enable_tarpit_lane: true,
        proposal_seal_0x62: 0x6200_0001,
    };
    let sigs_mala = MockEd25519QuorumVerifier::sign_quorum_4of4(&p_mala);
    let q_mala = VerifiedQuorumMask::verify(&verifier, &p_mala, &sigs_mala);
    assert_eq!(
        coord.quartermaster.authorize_and_apply(&p_mala, q_mala),
        QuartermasterDecision::RefusedMalaBoundExceeded
    );

    // 3. Forged Gate-0x62 seal -> RefusedSealMismatch
    let p_seal = AdvisoryProposal {
        epoch_id: 1,
        mala_step: 5,
        consensus_tau: Trit::Neg,
        proposed_weights80: [121u8; 80],
        enable_tarpit_lane: true,
        proposal_seal_0x62: 0x62DE_AD00,
    };
    let sigs_seal = MockEd25519QuorumVerifier::sign_quorum_4of4(&p_seal);
    let q_seal = VerifiedQuorumMask::verify(&verifier, &p_seal, &sigs_seal);
    assert_eq!(
        coord.quartermaster.authorize_and_apply(&p_seal, q_seal),
        QuartermasterDecision::RefusedSealMismatch
    );
}

#[test]
fn signing_transcript_binds_every_field_and_rejects_tampering() {
    let verifier = MockEd25519QuorumVerifier;
    let mut weights = [0u8; 80];
    for (i, slot) in weights.iter_mut().enumerate() {
        *slot = ((i * 3) % 243) as u8;
    }

    let base = AdvisoryProposal {
        epoch_id: 0x0403_0201,
        mala_step: 42,
        consensus_tau: Trit::Neg,
        proposed_weights80: weights,
        enable_tarpit_lane: true,
        proposal_seal_0x62: 0x6212_3456,
    };

    // 1. Verify exact 104-byte canonical domain-separated transcript layout
    let base_tx = base.signing_transcript();
    assert_eq!(base_tx.len(), 104);
    assert_eq!(&base_tx[0..16], b"QASYNC_SQUAD_V1:");
    assert_eq!(&base_tx[16..20], &0x0403_0201u32.to_le_bytes());
    assert_eq!(base_tx[20], 42);
    assert_eq!(base_tx[21], (-1i8) as u8);
    assert_eq!(base_tx[22], 1);
    assert_eq!(base_tx[23], 0);
    assert_eq!(&base_tx[24..104], &weights);

    // Valid 3-of-4 quorum over `base` verifies cleanly
    let sigs = MockEd25519QuorumVerifier::sign_quorum_3of4(&base);
    let sig0 = sigs[0].expect("witness 0 sig");
    assert!(verifier.verify_witness_ed25519(0, &base, &sig0));
    assert!(VerifiedQuorumMask::verify(&verifier, &base, &sigs).is_some());

    // 2. Flipping `epoch_id` changes transcript and fails verifier + quorum
    let mut bad_epoch = base;
    bad_epoch.epoch_id ^= 1;
    assert_ne!(bad_epoch.signing_transcript(), base_tx);
    assert!(!verifier.verify_witness_ed25519(0, &bad_epoch, &sig0));
    assert!(VerifiedQuorumMask::verify(&verifier, &bad_epoch, &sigs).is_none());

    // 3. Flipping `mala_step` changes transcript and fails verifier + quorum
    let mut bad_mala = base;
    bad_mala.mala_step = 43;
    assert_ne!(bad_mala.signing_transcript(), base_tx);
    assert!(!verifier.verify_witness_ed25519(0, &bad_mala, &sig0));
    assert!(VerifiedQuorumMask::verify(&verifier, &bad_mala, &sigs).is_none());

    // 4. Flipping `consensus_tau` changes transcript and fails verifier + quorum
    let mut bad_tau = base;
    bad_tau.consensus_tau = Trit::Pos;
    assert_ne!(bad_tau.signing_transcript(), base_tx);
    assert!(!verifier.verify_witness_ed25519(0, &bad_tau, &sig0));
    assert!(VerifiedQuorumMask::verify(&verifier, &bad_tau, &sigs).is_none());

    // 5. Flipping `enable_tarpit_lane` changes transcript and fails verifier + quorum
    let mut bad_tarpit = base;
    bad_tarpit.enable_tarpit_lane = false;
    assert_eq!(bad_tarpit.signing_transcript()[22], 0);
    assert_ne!(bad_tarpit.signing_transcript(), base_tx);
    assert!(!verifier.verify_witness_ed25519(0, &bad_tarpit, &sig0));
    assert!(VerifiedQuorumMask::verify(&verifier, &bad_tarpit, &sigs).is_none());

    // 6. Flipping ANY byte in `proposed_weights80` (all 80 positions) changes transcript and fails verifier
    for idx in 0..80 {
        let mut bad_w = base;
        bad_w.proposed_weights80[idx] = (bad_w.proposed_weights80[idx] + 1) % 243;
        assert_ne!(
            bad_w.signing_transcript(),
            base_tx,
            "flipping proposed_weights80[{idx}] must alter transcript"
        );
        assert!(
            !verifier.verify_witness_ed25519(0, &bad_w, &sig0),
            "flipping proposed_weights80[{idx}] must fail MockEd25519QuorumVerifier"
        );
        assert!(
            VerifiedQuorumMask::verify(&verifier, &bad_w, &sigs).is_none(),
            "flipping proposed_weights80[{idx}] must fail quorum verification"
        );
    }
}
