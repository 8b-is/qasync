//! Comprehensive Network Attack & Sovereign Defense Test Suite for `qasync-wire`:
//!  1. DNS Cache Poisoning, Out-of-Bailiwick Glue Injection, DNSSEC Downgrade & Kaminsky TXID Spray
//!  2. ARP Spoofing, Gratuitous ARP Poisoning, Gateway Hijack, MAC Flapping & Multicast/Broadcast MAC
//!  3. VPN Tunnel Replay (RFC 6479 64-Packet Window), Nonce Reuse, Peer/SPI Session Hijack & Split-Tunnel Leak
//!  4. Deterministic Port/Channel Hopping (Epoch-Keyed Schedule + Clock-Skew Window + Out-of-Schedule Drops)
//!  5. Multi-Hop Mesh / Onion Route Tampering (Hop Skipping, Reordering, Route Loops, Forged IOAM & `-1` Resurrection)
//!  6. Port Knocking / Single-Packet Authorization (Ordered Sequence, Port-Scan Noise Reset, Window Expiry & Anti-Replay)
//!  7. VLAN Double-Tagging Hopping (`802.1Q` / `802.1ad` QinQ) & IPv4 Fragment Overlap / Teardrop / RFC 1858 Split
//!  8. Stateless SYN / HqcLethe Fragment Flood Admission (Zero Allocation Under Adversarial Spray)
//!  9. Covert Timing Channel (CTC) Exfiltration vs Benign Network Jitter
//! 10. End-to-End Closed-Loop Attack Response: Attack `tau = -1` Tightens Digital Twin + Byzantine Consensus + Epoch Zeroize

use qasync_wire::wire_codec::Observer80B;
use qasync_wire::wire_consensus::consensus_k3;
use qasync_wire::wire_ctc::CtcSentinel;
use qasync_wire::wire_ioam::{build_hop_proof, merkle_root_proofs};
use qasync_wire::wire_netsec::{
    check_ip_fragment, check_port_hop, check_vlan_double_tag, expected_hop_port,
    verify_mesh_hop_chain, ArpGuard, ArpPacket, ArpVerdict, DnsPendingQuery, DnsPoisonGuard,
    DnsResponseMeta, DnsVerdict, KnockVerdict, L2L3AttackVerdict, MeshHopVerdict, PortKnockGuard,
    VpnTunnelGuard, VpnVerdict,
};
use qasync_wire::wire_trust::{
    hop_upgrade_lane, hqc_lethe_admit_fragment, route_trust_lane, HqcAdmission, TrustLane,
};
use qasync_wire::wire_twin::twin_closed_loop_step;
use qasync_wire::{ObsProof64, Trit, WireArena};

// ============================================================================
// 1. DNS Cache Poisoning, Bailiwick Injection & Kaminsky Spray
// ============================================================================
#[test]
fn attack_dns_cache_poisoning_kaminsky_and_bailiwick() {
    let mut guard: DnsPoisonGuard<8> = DnsPoisonGuard::new(4);
    let resolver = [5, 78, 220, 57]; // ns3.i1.is
    let qname_hash = 0x8B15_AA00_1122_3344;
    let zone_8b = 0x008B_0000_0000_0001;
    let evil_zone = 0xDEAD_BEEF_0000_0099;

    assert!(guard.register_query(DnsPendingQuery {
        txid: 0x4A2F,
        src_port: 51337,
        resolver_ip: resolver,
        qname_hash,
        bailiwick_zone_hash: zone_8b,
        active: true,
    }));

    // (a) Off-path spoofed responder IP MUST be dropped
    let spoof_ip = DnsResponseMeta {
        txid: 0x4A2F,
        dst_port: 51337,
        responder_ip: [198, 51, 100, 99],
        qname_hash,
        answer_zone_hash: zone_8b,
        dnssec_valid: true,
    };
    assert_eq!(
        guard.validate_response(&spoof_ip, true),
        (Trit::Neg, DnsVerdict::DropResponderSpoof)
    );

    // (b) Out-of-bailiwick glue record injection MUST be dropped
    let bailiwick_poison = DnsResponseMeta {
        txid: 0x4A2F,
        dst_port: 51337,
        responder_ip: resolver,
        qname_hash,
        answer_zone_hash: evil_zone,
        dnssec_valid: true,
    };
    assert_eq!(
        guard.validate_response(&bailiwick_poison, true),
        (Trit::Neg, DnsVerdict::DropBailiwickPoison)
    );

    // (c) Unsigned / DNSSEC-stripped response MUST be dropped when DNSSEC required
    let dnssec_strip = DnsResponseMeta {
        txid: 0x4A2F,
        dst_port: 51337,
        responder_ip: resolver,
        qname_hash,
        answer_zone_hash: zone_8b,
        dnssec_valid: false,
    };
    assert_eq!(
        guard.validate_response(&dnssec_strip, true),
        (Trit::Neg, DnsVerdict::DropDnssecInvalid)
    );

    // (d) Kaminsky birthday TXID spray: rapid mismatched TXIDs escalate to DropKaminskySpray!
    for guess in 0u16..5 {
        let spray = DnsResponseMeta {
            txid: 0x1000 + guess,
            dst_port: 51337,
            responder_ip: resolver,
            qname_hash,
            answer_zone_hash: zone_8b,
            dnssec_valid: true,
        };
        let (tau, verdict) = guard.validate_response(&spray, true);
        assert_eq!(tau, Trit::Neg);
        if guess >= 2 {
            // Streak hit threshold 4 (1 earlier spoof + 3 spray guesses)
            assert_eq!(verdict, DnsVerdict::DropKaminskySpray);
        }
    }

    // (e) Genuine resolver response with exact TXID + port + bailiwick + DNSSEC succeeds
    let legit = DnsResponseMeta {
        txid: 0x4A2F,
        dst_port: 51337,
        responder_ip: resolver,
        qname_hash,
        answer_zone_hash: zone_8b,
        dnssec_valid: true,
    };
    assert_eq!(
        guard.validate_response(&legit, true),
        (Trit::Pos, DnsVerdict::Accept)
    );

    // (f) Late duplicate replay of the already-satisfied query MUST drop
    assert_eq!(
        guard.validate_response(&legit, true),
        (Trit::Neg, DnsVerdict::DropTxidOrPortMismatch)
    );
}

// ============================================================================
// 2. ARP Spoofing, Gratuitous ARP Poisoning, Gateway Hijack & Invalid MACs
// ============================================================================
#[test]
fn attack_arp_spoofing_gateway_hijack_and_mac_flapping() {
    let mut arp: ArpGuard<16> = ArpGuard::new();
    let gw_ip = [192, 168, 1, 1];
    let gw_mac = [0x02, 0x8B, 0x15, 0x00, 0x00, 0x01];
    let evil_mac = [0xDE, 0xAD, 0xBE, 0xEF, 0x66, 0x66];
    let host_ip = [192, 168, 1, 42];
    let host_mac = [0x02, 0x8B, 0x15, 0x00, 0x00, 0x42];

    assert!(arp.pin_gateway(gw_ip, gw_mac));

    // (a) Multicast / broadcast / all-zero sender MAC MUST be dropped immediately
    for bad_mac in [
        [0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF],
        [0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
        [0x01, 0x00, 0x5E, 0x00, 0x00, 0x01], // IPv4 multicast bit set
    ] {
        let pkt = ArpPacket {
            sender_ip: host_ip,
            sender_mac: bad_mac,
            target_ip: gw_ip,
            is_reply: true,
            is_gratuitous: false,
        };
        assert_eq!(
            arp.inspect(&pkt),
            (Trit::Neg, ArpVerdict::DropInvalidSenderMac)
        );
    }

    // (b) MITM attempting to hijack pinned default gateway MAC -> DropGatewayHijack!
    let hijack = ArpPacket {
        sender_ip: gw_ip,
        sender_mac: evil_mac,
        target_ip: host_ip,
        is_reply: true,
        is_gratuitous: false,
    };
    assert_eq!(
        arp.inspect(&hijack),
        (Trit::Neg, ArpVerdict::DropGatewayHijack)
    );

    // (c) Legitimate host learns binding cleanly
    let learn = ArpPacket {
        sender_ip: host_ip,
        sender_mac: host_mac,
        target_ip: gw_ip,
        is_reply: false,
        is_gratuitous: false,
    };
    assert_eq!(arp.inspect(&learn), (Trit::Zero, ArpVerdict::Allow));

    // (d) Unsolicited Gratuitous ARP attempting to poison existing host binding -> DropGratuitousOverwrite!
    let grat = ArpPacket {
        sender_ip: host_ip,
        sender_mac: evil_mac,
        target_ip: host_ip,
        is_reply: true,
        is_gratuitous: true,
    };
    assert_eq!(
        arp.inspect(&grat),
        (Trit::Neg, ArpVerdict::DropGratuitousOverwrite)
    );

    // (e) Non-gratuitous ARP reply with mismatched MAC -> DropMacFlap!
    let flap = ArpPacket {
        sender_ip: host_ip,
        sender_mac: evil_mac,
        target_ip: gw_ip,
        is_reply: true,
        is_gratuitous: false,
    };
    assert_eq!(arp.inspect(&flap), (Trit::Neg, ArpVerdict::DropMacFlap));

    // (f) Legitimate host refresh matches binding -> Pos Allow
    assert_eq!(arp.inspect(&learn), (Trit::Pos, ArpVerdict::Allow));
}

// ============================================================================
// 3. VPN Tunnel Replay Window (RFC 6479), Session Hijack & Split-Tunnel Leak
// ============================================================================
#[test]
fn attack_vpn_replay_session_hijack_and_split_tunnel_leak() {
    let peer = [10, 88, 0, 2];
    let spi = 0x8B15_C0DE;
    let mut vpn = VpnTunnelGuard::new(spi, peer, true);

    // (a) Cleartext split-tunnel egress leak MUST drop
    assert_eq!(
        vpn.check_packet(spi, peer, 1, false),
        (Trit::Neg, VpnVerdict::DropSplitTunnelCleartextLeak)
    );

    // (b) Wrong SPI or spoofed peer IP session hijack MUST drop
    assert_eq!(
        vpn.check_packet(0xBAD0_0001, peer, 1, true),
        (Trit::Neg, VpnVerdict::DropSessionHijack)
    );
    assert_eq!(
        vpn.check_packet(spi, [203, 0, 113, 7], 1, true),
        (Trit::Neg, VpnVerdict::DropSessionHijack)
    );

    // (c) Normal + out-of-order within 64-packet window succeed
    assert_eq!(
        vpn.check_packet(spi, peer, 10, true),
        (Trit::Pos, VpnVerdict::Admit)
    );
    assert_eq!(
        vpn.check_packet(spi, peer, 15, true),
        (Trit::Pos, VpnVerdict::Admit)
    );
    assert_eq!(
        vpn.check_packet(spi, peer, 12, true),
        (Trit::Pos, VpnVerdict::Admit)
    );

    // (d) Exact duplicate replay (seq 12 or 15) MUST drop!
    assert_eq!(
        vpn.check_packet(spi, peer, 12, true),
        (Trit::Neg, VpnVerdict::DropReplayDuplicate)
    );
    assert_eq!(
        vpn.check_packet(spi, peer, 15, true),
        (Trit::Neg, VpnVerdict::DropReplayDuplicate)
    );

    // (e) Advance sequence to 100, then replay ancient seq 30 (delta = 70 >= 64) -> DropReplayTooOld!
    assert_eq!(
        vpn.check_packet(spi, peer, 100, true),
        (Trit::Pos, VpnVerdict::Admit)
    );
    assert_eq!(
        vpn.check_packet(spi, peer, 30, true),
        (Trit::Neg, VpnVerdict::DropReplayTooOld)
    );
}

// ============================================================================
// 4. Deterministic Port/Channel Hopping & Multi-Hop Mesh Tampering
// ============================================================================
#[test]
fn attack_port_hopping_and_multihop_mesh_tampering() {
    // Part A: Epoch-keyed deterministic port hopping
    let epoch_key = 0x6262_8B15_4242_1337;
    let slot = 4096u64;
    let p_cur = expected_hop_port(epoch_key, slot);
    let p_prev = expected_hop_port(epoch_key, slot - 1);
    let p_next = expected_hop_port(epoch_key, slot + 1);
    let p_stale = expected_hop_port(epoch_key, slot - 10);

    assert_eq!(check_port_hop(epoch_key, slot, p_cur), Trit::Pos);
    assert_eq!(check_port_hop(epoch_key, slot, p_prev), Trit::Pos);
    assert_eq!(check_port_hop(epoch_key, slot, p_next), Trit::Pos);
    // Out-of-schedule / stale port drops in O(1) before PQ work
    assert_ne!(p_stale, p_cur);
    assert_eq!(check_port_hop(epoch_key, slot, p_stale), Trit::Neg);
    assert_eq!(check_port_hop(epoch_key, slot, 443), Trit::Neg);

    // Part B: 4-hop sovereign mesh chain (ns1 -> ns2 -> ns3 -> ns4)
    let genesis = ObsProof64::zeroed();
    let s1 = [180u8; 80];
    let s2 = [190u8; 80];
    let s3 = [200u8; 80];
    let s4 = [210u8; 80];
    let meta = [0x01u8; 14];

    let p1 = build_hop_proof(Trit::Zero, 10, 1, &meta, &s1, &genesis);
    let (lane2, p2) = hop_upgrade_lane(&p1, 2, 14, &s2, Trit::Pos);
    assert_eq!(lane2, TrustLane::FullPq);
    let p3 = build_hop_proof(Trit::Pos, 15, 3, &meta, &s3, &p2);
    let p4 = build_hop_proof(Trit::Pos, 15, 4, &meta, &s4, &p3);

    // Valid 4-hop chain passes
    assert_eq!(
        verify_mesh_hop_chain(
            &genesis,
            &[p1, p2, p3, p4],
            &[1, 2, 3, 4],
            &[s1, s2, s3, s4]
        ),
        (Trit::Pos, MeshHopVerdict::ValidChain)
    );

    // Tamper 1: Hop skipped (missing hop 2) -> DropHopSkippedOrReordered
    assert_eq!(
        verify_mesh_hop_chain(&genesis, &[p1, p3, p4], &[1, 2, 3, 4], &[s1, s2, s3, s4]),
        (Trit::Neg, MeshHopVerdict::DropHopSkippedOrReordered)
    );

    // Tamper 2: Reordered hops (p3 before p2) -> DropHopSkippedOrReordered
    assert_eq!(
        verify_mesh_hop_chain(
            &genesis,
            &[p1, p3, p2, p4],
            &[1, 2, 3, 4],
            &[s1, s2, s3, s4]
        ),
        (Trit::Neg, MeshHopVerdict::DropHopSkippedOrReordered)
    );

    // Tamper 3: Route loop (hop 1 repeated at position 2) -> DropLoopDetected
    let p_loop = build_hop_proof(Trit::Zero, 10, 1, &meta, &s2, &p1);
    assert_eq!(
        verify_mesh_hop_chain(&genesis, &[p1, p_loop], &[1, 1], &[s1, s2]),
        (Trit::Neg, MeshHopVerdict::DropLoopDetected)
    );

    // Tamper 4: 1-bit flip in hop 2 proof breaks both chain verification AND Merkle root!
    let root_ok = merkle_root_proofs(&[p1, p2, p3, p4]).unwrap();
    let mut p2_forged = p2;
    p2_forged.hash48[0] ^= 0x01;
    let root_bad = merkle_root_proofs(&[p1, p2_forged, p3, p4]).unwrap();
    assert_ne!(root_ok, root_bad);
    assert_eq!(
        verify_mesh_hop_chain(
            &genesis,
            &[p1, p2_forged, p3, p4],
            &[1, 2, 3, 4],
            &[s1, s2, s3, s4]
        ),
        (Trit::Neg, MeshHopVerdict::DropBrokenProof)
    );

    // Tamper 5: Malicious hop tries to resurrect a `tau = -1` dropped packet back to `tau = +1`!
    let p1_drop = build_hop_proof(Trit::Neg, 15, 1, &meta, &s1, &genesis);
    let (lane_after_drop, p2_safe) = hop_upgrade_lane(&p1_drop, 2, 15, &s2, Trit::Pos);
    assert_eq!(lane_after_drop, TrustLane::Drop);
    assert_eq!(p2_safe.tau(), Trit::Neg);
    let p2_illegal_resurrect = build_hop_proof(Trit::Pos, 15, 2, &meta, &s2, &p1_drop);
    assert_eq!(
        verify_mesh_hop_chain(
            &genesis,
            &[p1_drop, p2_illegal_resurrect],
            &[1, 2],
            &[s1, s2]
        ),
        (Trit::Neg, MeshHopVerdict::DropUnauthorizedResurrection)
    );
}

// ============================================================================
// 5. Port Knocking & Single-Packet Authorization (SPA)
// ============================================================================
#[test]
fn attack_port_knocking_sequence_scan_noise_expiry_and_replay() {
    let mut pk: PortKnockGuard<16> = PortKnockGuard::new([7001, 8815, 9443, 6262], 500);
    let client = [198, 51, 100, 10];
    let scanner = [203, 0, 113, 55];

    // (a) Port scanner hitting random ports + interleaved noise resets state every time
    assert_eq!(
        pk.knock(scanner, 7001, 10, 1),
        (Trit::Zero, KnockVerdict::Progress(1))
    );
    assert_eq!(
        pk.knock(scanner, 22, 11, 1),
        (Trit::Neg, KnockVerdict::ResetInvalidOrScan)
    );
    // Trying step 2 after scan noise MUST fail because state reset to 0!
    assert_eq!(
        pk.knock(scanner, 8815, 12, 1),
        (Trit::Neg, KnockVerdict::ResetInvalidOrScan)
    );

    // (b) Expired time window resets knock sequence
    assert_eq!(
        pk.knock(client, 7001, 100, 1),
        (Trit::Zero, KnockVerdict::Progress(1))
    );
    assert_eq!(
        pk.knock(client, 8815, 700, 1),
        (Trit::Neg, KnockVerdict::ExpiredWindow)
    );

    // (c) Valid exact 4-port knock sequence within 500-tick window unlocks SPA!
    assert_eq!(
        pk.knock(client, 7001, 1000, 1),
        (Trit::Zero, KnockVerdict::Progress(1))
    );
    assert_eq!(
        pk.knock(client, 8815, 1050, 1),
        (Trit::Zero, KnockVerdict::Progress(2))
    );
    assert_eq!(
        pk.knock(client, 9443, 1100, 1),
        (Trit::Zero, KnockVerdict::Progress(3))
    );
    assert_eq!(
        pk.knock(client, 6262, 1150, 1),
        (Trit::Pos, KnockVerdict::Unlocked)
    );

    // (d) Replaying the exact same captured knock sequence with epoch 1 MUST be dropped!
    assert_eq!(
        pk.knock(client, 7001, 1200, 1),
        (Trit::Neg, KnockVerdict::DropReplayEpoch)
    );

    // (e) Fresh monotonic epoch 2 unlocks cleanly again
    assert_eq!(
        pk.knock(client, 7001, 2000, 2),
        (Trit::Zero, KnockVerdict::Progress(1))
    );
    assert_eq!(
        pk.knock(client, 8815, 2010, 2),
        (Trit::Zero, KnockVerdict::Progress(2))
    );
    assert_eq!(
        pk.knock(client, 9443, 2020, 2),
        (Trit::Zero, KnockVerdict::Progress(3))
    );
    assert_eq!(
        pk.knock(client, 6262, 2030, 2),
        (Trit::Pos, KnockVerdict::Unlocked)
    );
}

// ============================================================================
// 6. VLAN Double-Tagging Hopping & IPv4 Fragment Overlap / Teardrop / RFC 1858
// ============================================================================
#[test]
fn attack_vlan_double_tag_hopping_and_ip_fragment_teardrop() {
    // VLAN hopping: stacked 0x8100 -> 0x8100 or 0x88A8 -> 0x8100 on access port MUST drop!
    assert_eq!(
        check_vlan_double_tag(0x8100, 0x8100, false),
        (Trit::Neg, L2L3AttackVerdict::DropVlanDoubleTagHop)
    );
    assert_eq!(
        check_vlan_double_tag(0x88A8, 0x8100, false),
        (Trit::Neg, L2L3AttackVerdict::DropVlanDoubleTagHop)
    );
    // Normal single VLAN tag carrying IPv4 (0x0800) or MEMNET (0x8B15) passes
    assert_eq!(
        check_vlan_double_tag(0x8100, 0x0800, false),
        (Trit::Pos, L2L3AttackVerdict::Clean)
    );
    assert_eq!(
        check_vlan_double_tag(0x8100, 0x8B15, false),
        (Trit::Pos, L2L3AttackVerdict::Clean)
    );
    // Explicit QinQ trunk allows stacked tags
    assert_eq!(
        check_vlan_double_tag(0x88A8, 0x8100, true),
        (Trit::Pos, L2L3AttackVerdict::Clean)
    );

    // RFC 1858 tiny-fragment TCP header split (offset == 1)
    assert_eq!(
        check_ip_fragment(0, 8, 1, 20),
        (Trit::Neg, L2L3AttackVerdict::DropTinyFragmentSplit)
    );
    // Teardrop overlapping fragment ([0..40) overlapped by offset 4 => [32..64))
    assert_eq!(
        check_ip_fragment(0, 40, 4, 32),
        (Trit::Neg, L2L3AttackVerdict::DropFragmentOverlapOrOverflow)
    );
    // 64 KiB IPv4 offset+len overflow attack (ping of death)
    assert_eq!(
        check_ip_fragment(0, 0, 8190, 64),
        (Trit::Neg, L2L3AttackVerdict::DropFragmentOverlapOrOverflow)
    );
    // Clean contiguous non-overlapping fragments pass
    assert_eq!(
        check_ip_fragment(0, 1480, 185, 512),
        (Trit::Pos, L2L3AttackVerdict::Clean)
    );
}

// ============================================================================
// 7. Stateless SYN / HqcLethe Flood, CTC Exfiltration & Closed-Loop Defense
// ============================================================================
#[test]
fn attack_syn_fragment_flood_ctc_exfil_and_closed_loop_byzantine_response() {
    // 1. 1,000 adversarial HQC/SYN flood headers dropped BEFORE any buffer allocation!
    let weights = [1i8; 64];
    let mut dropped_flood = 0usize;
    for i in 0u32..1_000 {
        let mut flood_hdr = [20u8; 64];
        flood_hdr[0] = (i & 0x3F) as u8;
        if hqc_lethe_admit_fragment(&flood_hdr, &weights, Trit::Pos)
            == HqcAdmission::DropBeforeAlloc
        {
            dropped_flood += 1;
        }
    }
    assert_eq!(dropped_flood, 1_000);

    // 2. Covert timing channel: benign +/- jitter does NOT alarm; sustained exfil alarms in 3 windows
    let mut ctc = CtcSentinel::new();
    for &ipd in &[980u64, 1020, 995, 1050, 950, 1010] {
        assert!(
            !ctc.observe_ipd(ipd, 1000, 100),
            "benign jitter must not false-alarm"
        );
    }
    assert!(!ctc.observe_ipd(1400, 1000, 100)); // window 1
    assert!(!ctc.observe_ipd(1450, 1000, 100)); // window 2
    assert!(ctc.observe_ipd(1500, 1000, 100)); // window 3 -> IN-BAND ALARM

    // 3. Closed-loop defense: poisoned frame with sentinel 255 -> Byzantine k=3 consensus emits Neg ->
    //    TrustLane::Drop -> tightens WireArena twin threshold -> epoch zeroize wipes all 8 KiB cleanly!
    let honest = Observer80B::new_uniform_pos();
    let mut adv_w = [121u8; 80];
    for b in adv_w[..13].iter_mut() {
        *b = 242;
    }
    for b in adv_w[13..26].iter_mut() {
        *b = 0;
    }
    let adversary = Observer80B::from_packed(adv_w);
    let mut poisoned_pkt = [200u8; 64];
    poisoned_pkt[7] = 255; // Base-243 sentinel smuggled into data!

    let verdict = consensus_k3(&[honest, adversary, honest], &poisoned_pkt);
    assert_eq!(verdict, Trit::Neg);
    assert_eq!(route_trust_lane(verdict), TrustLane::Drop);

    let mut arena = WireArena::new(99);
    let tightened = twin_closed_loop_step(&mut arena, 0, 7, verdict);
    assert_eq!(tightened, 1);
    arena.zeroize();
    assert!(arena.is_all_zero());
}
