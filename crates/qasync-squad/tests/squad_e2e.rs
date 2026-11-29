//! End-to-End Tests for Tier-0 Assembly Ring-eBPF -> Tier-1 L7 asciiQuantTernary Maze Guardian
//! -> Tier-2 Evolved Ternary `adk-rust` 3-Agent Protector Squad (`Scout -> Scribe -> Quartermaster`),
//! enforcing unforgeable `VerifiedQuorumMask` + monotonic `last_applied_epoch` anti-rollback!

use qasync_squad::{
    render_l7_maze_html, render_l7_maze_markdown, AdvisoryProposal, AttackVector,
    QuartermasterDecision, QuorumVerifier, RingEbpfEvent64, ScoutReport64, SquadCoordinator,
    VerifiedQuorumMask,
};
use qasync_wire::wire_ioam::build_hop_proof;
use qasync_wire::wire_tarpit::{TarpitCursor, MALA_EXIT_MOD};
use qasync_wire::{ObsProof64, Trit};

/// Deterministic test `QuorumVerifier` modeling continental witnesses `ns1..ns4`.
struct MockEd25519QuorumVerifier;

impl MockEd25519QuorumVerifier {
    fn sign_witness(witness_idx: u8, epoch_id: u32) -> [u8; 64] {
        let mut sig = [0u8; 64];
        sig[0] = 0x62;
        sig[1] = witness_idx;
        sig[2..6].copy_from_slice(&epoch_id.to_le_bytes());
        sig
    }
}

impl QuorumVerifier for MockEd25519QuorumVerifier {
    fn verify_witness_ed25519(
        &self,
        witness_idx: u8,
        proposal: &AdvisoryProposal,
        sig64: &[u8; 64],
    ) -> bool {
        let expected = Self::sign_witness(witness_idx, proposal.epoch_id);
        sig64 == &expected
    }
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
    let sigs_2of4 = [
        Some(MockEd25519QuorumVerifier::sign_witness(0, 7)),
        Some(MockEd25519QuorumVerifier::sign_witness(1, 7)),
        None,
        None,
    ];
    let dec_low = coord.tick_once(&verifier, &sigs_2of4).expect("decision");
    assert_eq!(dec_low, QuartermasterDecision::RefusedInsufficientQuorum);
    assert!(!coord.quartermaster.tarpit_lane_enabled);
    assert_eq!(coord.quartermaster.last_applied_epoch, 0);

    // 3. Valid 3-of-4 continental Ed25519 quorum authorizes RO BPF weight update + opt-in tarpit!
    let sigs_3of4 = [
        Some(MockEd25519QuorumVerifier::sign_witness(0, 7)),
        Some(MockEd25519QuorumVerifier::sign_witness(1, 7)),
        Some(MockEd25519QuorumVerifier::sign_witness(2, 7)),
        None,
    ];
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
    assert!(coord.wire_bridge.emit_from_wire(ev));
    let dec_replay = coord.tick_once(&verifier, &sigs_3of4).expect("decision");
    assert_eq!(dec_replay, QuartermasterDecision::RefusedEpochRollback);

    let mut ev_old = ev;
    ev_old.epoch_id = 6;
    let sigs_old = [
        Some(MockEd25519QuorumVerifier::sign_witness(0, 6)),
        Some(MockEd25519QuorumVerifier::sign_witness(1, 6)),
        Some(MockEd25519QuorumVerifier::sign_witness(2, 6)),
        None,
    ];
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
    let sigs_e1 = [
        Some(MockEd25519QuorumVerifier::sign_witness(0, 1)),
        Some(MockEd25519QuorumVerifier::sign_witness(1, 1)),
        Some(MockEd25519QuorumVerifier::sign_witness(2, 1)),
        Some(MockEd25519QuorumVerifier::sign_witness(3, 1)),
    ];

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
    let q_sentinel = VerifiedQuorumMask::verify(&verifier, &p_sentinel, &sigs_e1);
    assert_eq!(
        coord.quartermaster.authorize_and_apply(&p_sentinel, q_sentinel),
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
    let q_mala = VerifiedQuorumMask::verify(&verifier, &p_mala, &sigs_e1);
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
    let q_seal = VerifiedQuorumMask::verify(&verifier, &p_seal, &sigs_e1);
    assert_eq!(
        coord.quartermaster.authorize_and_apply(&p_seal, q_seal),
        QuartermasterDecision::RefusedSealMismatch
    );
}
