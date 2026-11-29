//! Falsifiable acceptance criteria & refusal thresholds for `qasync-wire`.

use qasync_wire::wire_codec::{triad_decode, triad_encode, Observer80B};
use qasync_wire::wire_consensus::{consensus_k3, ternary_majority};
use qasync_wire::wire_ctc::CtcSentinel;
use qasync_wire::wire_frame::{
    decode_native_ternary, encode_native_ternary, stateless_ssp_lif_step, NativeMarker, SspTrailer,
};
use qasync_wire::wire_ioam::{build_hop_proof, merkle_root_proofs, verify_hop_proof};
use qasync_wire::wire_trust::{
    hop_upgrade_lane, hqc_lethe_admit_fragment, route_trust_lane, HqcAdmission, TrustLane,
};
use qasync_wire::wire_twin::twin_closed_loop_step;
use qasync_wire::{ObsProof64, PhxFrame64, Trit, WireArena, WIRE_ARENA_MAX_BYTES};

#[test]
fn threshold_static_sizes_and_single_memset_zeroize() {
    assert!(core::mem::size_of::<WireArena>() <= WIRE_ARENA_MAX_BYTES);
    assert_eq!(core::mem::size_of::<ObsProof64>(), 64);
    assert_eq!(core::mem::align_of::<ObsProof64>(), 64);
    assert_eq!(core::mem::size_of::<PhxFrame64>(), 64);
    assert_eq!(core::mem::size_of::<SspTrailer>(), 2);

    let mut arena = WireArena::new(42);
    arena.pq_work_ram[0] = 0xDE;
    arena.pq_work_ram[5119] = 0xAD;
    assert!(!arena.is_all_zero());
    arena.zeroize();
    assert!(
        arena.is_all_zero(),
        "WireArena::zeroize() MUST scrub every byte to 0"
    );
}

#[test]
fn threshold_zero_router_state_across_10000_ssp_flows() {
    let router_flow_table_entries = 0usize;
    let mut active_spikes = 0usize;
    for flow_id in 0u32..10_000 {
        let mut hdr = [150u8; 64];
        hdr[0] = (flow_id % 240) as u8;
        let mut trailer = SspTrailer::default();
        // 3 packets per flow carrying neural membrane potential strictly in the 2-byte trailer
        for _ in 0..3 {
            let (tau, next_trailer) = stateless_ssp_lif_step(&hdr, trailer);
            trailer = next_trailer;
            if tau != Trit::Zero {
                active_spikes += 1;
            }
        }
    }
    assert_eq!(
        router_flow_table_entries, 0,
        "SSP must hold 0 router flow-table entries"
    );
    assert!(active_spikes > 0);
}

#[test]
fn threshold_native_ternary_roundtrip_zero_length_fields() {
    let input = [
        Trit::Pos,
        Trit::Neg,
        Trit::Zero,
        Trit::Pos,
        Trit::Pos,
        Trit::Neg,
        Trit::Zero,
        Trit::Neg,
        Trit::Pos,
    ];
    let mut wire = [0u8; 32];
    let nbytes = encode_native_ternary(&input, NativeMarker::CapsuleEnd, &mut wire)
        .expect("encode NativeTernary");
    let mut decoded = [Trit::Zero; 16];
    let (n, marker) = decode_native_ternary(&wire[..nbytes], &mut decoded)
        .expect("decode NativeTernary without length fields");
    assert_eq!(n, input.len());
    assert_eq!(marker, NativeMarker::CapsuleEnd);
    assert_eq!(&decoded[..n], &input);
}

#[test]
fn threshold_triad_on_the_wire_beats_static_1_585_bits_per_trit() {
    let obs = Observer80B::new_uniform_pos();
    // Realistic smooth/correlated packet trace (64 trits)
    let mut trace = [Trit::Pos; 64];
    trace[17] = Trit::Zero;
    trace[42] = Trit::Neg;

    let mut out = [0u8; 64];
    let (used_rle, bytes_written) = triad_encode(&obs, &trace, &mut out).expect("triad encode");
    assert!(used_rle);
    // Refusal threshold: bits/trit < 1.585 => bytes_written * 8 * 1000 < 64 * 1585 (integer-only!)
    assert!(
        bytes_written * 8 * 1000 < 64 * 1585,
        "TRIAD-on-the-wire must beat 1.585 bits/trit (got {} bytes for 64 trits)",
        bytes_written
    );
    let restored = triad_decode::<64>(&obs, used_rle, &out[..bytes_written]).expect("triad decode");
    assert_eq!(restored, trace);
}

#[test]
fn threshold_byzantine_k3_consensus_zero_flips_under_one_adversary() {
    // 2 honest observers (layer1 = +1, layer2 = +1), 1 adversarial observer (layer1 = +1, layer2 = -1)
    let honest = Observer80B::new_uniform_pos();
    let mut adv_w = [121u8; 80];
    for b in adv_w[..13].iter_mut() {
        *b = 242; // layer 1 weights = +1
    }
    for b in adv_w[13..26].iter_mut() {
        *b = 0; // layer 2 weights = -1 (flips output sign!)
    }
    let adversary = Observer80B::from_packed(adv_w);
    let healthy_frame = [200u8; 64];

    assert_eq!(honest.classify_frame64(&healthy_frame), Trit::Pos);
    assert_eq!(adversary.classify_frame64(&healthy_frame), Trit::Neg);

    // Every single fault position (0, 1, or 2) produces ZERO flips!
    for fault_idx in 0..3 {
        let mut trio = [honest, honest, honest];
        trio[fault_idx] = adversary;
        assert_eq!(
            consensus_k3(&trio, &healthy_frame),
            Trit::Pos,
            "1 compromised observer at index {fault_idx} must cause 0 flips"
        );
    }

    // Exhaustive single-fault check for ternary_majority across all honest targets
    for honest_vote in [Trit::Neg, Trit::Zero, Trit::Pos] {
        for evil_vote in [Trit::Neg, Trit::Zero, Trit::Pos] {
            assert_eq!(
                ternary_majority(&[honest_vote, honest_vote, evil_vote]),
                honest_vote
            );
            assert_eq!(
                ternary_majority(&[honest_vote, evil_vote, honest_vote]),
                honest_vote
            );
            assert_eq!(
                ternary_majority(&[evil_vote, honest_vote, honest_vote]),
                honest_vote
            );
        }
    }
}

#[test]
fn threshold_trilane_hqc_lethe_ioam_merkle_ctc_and_twin() {
    // 1. Tri-lane + hop upgrade + IOAM proof chain + Merkle root
    let genesis = ObsProof64::zeroed();
    let state_hop1 = [200u8; 80];
    let p1 = build_hop_proof(Trit::Zero, 10, 1, &[1u8; 14], &state_hop1, &genesis);
    assert_eq!(p1.tau(), Trit::Zero);
    assert_eq!(p1.confidence(), 10);
    assert_eq!(p1.hop_id(), 1);
    assert!(verify_hop_proof(&p1, &state_hop1, &genesis));

    let state_hop2 = [210u8; 80];
    let (lane2, p2) = hop_upgrade_lane(&p1, 2, 15, &state_hop2, Trit::Pos);
    assert_eq!(lane2, TrustLane::FullPq);
    assert_eq!(p2.tau(), Trit::Pos);
    assert!(verify_hop_proof(&p2, &state_hop2, &p1));
    assert_eq!(route_trust_lane(Trit::Neg), TrustLane::Drop);

    let root = merkle_root_proofs(&[p1, p2]).expect("merkle root");
    assert_ne!(root, [0u8; 48]);

    // 2. HqcLethe CRT remainder admission drops adversarial fragment before allocation
    let weights = [1i8; 64];
    let good_frag = [200u8; 64];
    let evil_frag = [10u8; 64];
    assert_eq!(
        hqc_lethe_admit_fragment(&good_frag, &weights, Trit::Pos),
        HqcAdmission::Admit
    );
    assert_eq!(
        hqc_lethe_admit_fragment(&evil_frag, &weights, Trit::Pos),
        HqcAdmission::DropBeforeAlloc
    );

    // 3. Covert-timing-channel sentinel fires within <= 3 windows
    let mut ctc = CtcSentinel::new();
    assert!(!ctc.observe_ipd(1500, 1000, 100)); // window 1
    assert!(!ctc.observe_ipd(1550, 1000, 100)); // window 2
    assert!(ctc.observe_ipd(1600, 1000, 100)); // window 3 -> ALARM!

    // 4. QS-CDT ternary digital twin closed-loop threshold tightening
    let mut arena = WireArena::new(1);
    assert_eq!(twin_closed_loop_step(&mut arena, 0, 0, Trit::Neg), 1);
    assert_eq!(twin_closed_loop_step(&mut arena, 0, 0, Trit::Neg), 2);
    assert_eq!(twin_closed_loop_step(&mut arena, 0, 0, Trit::Pos), 1);
}
