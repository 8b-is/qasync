//! End-to-End Tests for Tier-0 Assembly Ring-eBPF -> Tier-1 L7 asciiQuantTernary Maze Guardian
//! -> Tier-2 Evolved Ternary `adk-rust` 3-Agent Protector Squad (`Scout -> Scribe -> Quartermaster`).

use qasync_squad::{
    render_l7_maze_html, render_l7_maze_markdown, AdvisoryProposal, AttackVector,
    QuartermasterDecision, RingEbpfEvent64, ScoutReport64, SquadCoordinator,
};
use qasync_wire::wire_ioam::build_hop_proof;
use qasync_wire::wire_tarpit::{TarpitCursor, MALA_EXIT_MOD};
use qasync_wire::{ObsProof64, Trit};

#[test]
fn e2e_ring_ebpf_to_three_agent_squad_quorum_and_l7_maze() {
    assert_eq!(core::mem::size_of::<RingEbpfEvent64>(), 64);
    assert_eq!(core::mem::size_of::<ScoutReport64>(), 64);

    let mut coord: SquadCoordinator<16> = SquadCoordinator::new();
    // Scout & Scribe MUST carry zero authority (`AYETLM01`)
    assert_eq!(coord.scout.authority_mask, 0);
    assert_eq!(coord.scribe.authority_mask, 0);
    // Tarpit lane starts OFF by default (zero household impact!)
    assert!(!coord.quartermaster.tarpit_lane_enabled);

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

    // 2. Insufficient quorum (only 2-of-4 witnesses = 0b0011) MUST be refused!
    let dec_low = coord.tick_once(0b0011).expect("decision");
    assert_eq!(dec_low, QuartermasterDecision::RefusedInsufficientQuorum);
    assert!(!coord.quartermaster.tarpit_lane_enabled);
    assert_eq!(coord.quartermaster.updates_applied, 0);

    // 3. Valid 3-of-4 continental Ed25519 quorum (0b0111) authorizes RO BPF weight update + opt-in tarpit!
    assert!(coord.wire_bridge.emit_from_wire(ev));
    let dec_ok = coord.tick_once(0b0111).expect("decision");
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

    // 4. Tier-1 L7 asciiQuantTernary Maze Responder:
    //    (a) Benign traffic (tau = Pos / Zero) ALWAYS bypasses even when tarpit is enabled!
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

    //    (b) Confirmed attacker (tau = Neg) receives deterministic zero-alloc HTML & Markdown maze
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

    //    (c) Hard exit bound at mala_step == 107 (mod 108 exit guarantee!)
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
    assert_eq!(
        coord.quartermaster.authorize_and_apply(&p_sentinel, 0b1111),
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
    assert_eq!(
        coord.quartermaster.authorize_and_apply(&p_mala, 0b1111),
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
    assert_eq!(
        coord.quartermaster.authorize_and_apply(&p_seal, 0b1111),
        QuartermasterDecision::RefusedSealMismatch
    );
}
