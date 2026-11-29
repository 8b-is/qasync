//! Zero-allocation, `#![no_std]`, zero-float (`FP_OPS = 0`) network attack defense primitives
//! for `qasync-wire`: DNS poisoning, ARP spoofing, VPN replay/hijack/leak, frequency & mesh
//! hopping, port knocking / SPA, VLAN double-tag hopping, and IP fragmentation overlap.

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

use crate::{ObsProof64, Trit};

// ============================================================================
// 1. DNS Cache Poisoning / Kaminsky Spray / Bailiwick Guard
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DnsPendingQuery {
    pub txid: u16,
    pub src_port: u16,
    pub resolver_ip: [u8; 4],
    pub qname_hash: u64,
    pub bailiwick_zone_hash: u64,
    pub active: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct DnsResponseMeta {
    pub txid: u16,
    pub dst_port: u16,
    pub responder_ip: [u8; 4],
    pub qname_hash: u64,
    pub answer_zone_hash: u64,
    pub dnssec_valid: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DnsVerdict {
    Accept,
    DropTxidOrPortMismatch,
    DropResponderSpoof,
    DropBailiwickPoison,
    DropDnssecInvalid,
    DropKaminskySpray,
}

/// Fixed-capacity zero-alloc DNS pending query validator + Kaminsky spray detector.
pub struct DnsPoisonGuard<const MAX_PENDING: usize> {
    pending: [DnsPendingQuery; MAX_PENDING],
    mismatch_streak: u32,
    spray_threshold: u32,
}

impl<const MAX_PENDING: usize> DnsPoisonGuard<MAX_PENDING> {
    pub const fn new(spray_threshold: u32) -> Self {
        Self {
            pending: [DnsPendingQuery {
                txid: 0,
                src_port: 0,
                resolver_ip: [0; 4],
                qname_hash: 0,
                bailiwick_zone_hash: 0,
                active: false,
            }; MAX_PENDING],
            mismatch_streak: 0,
            spray_threshold: if spray_threshold == 0 {
                1
            } else {
                spray_threshold
            },
        }
    }

    pub fn register_query(&mut self, mut q: DnsPendingQuery) -> bool {
        q.active = true;
        let mut i = 0usize;
        while i < MAX_PENDING {
            if !self.pending[i].active {
                self.pending[i] = q;
                return true;
            }
            i += 1;
        }
        false
    }

    /// Validates an incoming DNS response against outstanding queries (exact TXID, ephemeral
    /// port, resolver IP, qname, bailiwick zone, DNSSEC) and detects Kaminsky TXID spray floods.
    pub fn validate_response(
        &mut self,
        resp: &DnsResponseMeta,
        require_dnssec: bool,
    ) -> (Trit, DnsVerdict) {
        let mut matched_idx = None;
        let mut i = 0usize;
        while i < MAX_PENDING {
            let p = &self.pending[i];
            if p.active && p.qname_hash == resp.qname_hash {
                if p.resolver_ip != resp.responder_ip {
                    self.mismatch_streak = self.mismatch_streak.saturating_add(1);
                    if self.mismatch_streak >= self.spray_threshold {
                        return (Trit::Neg, DnsVerdict::DropKaminskySpray);
                    }
                    return (Trit::Neg, DnsVerdict::DropResponderSpoof);
                }
                if p.txid != resp.txid || p.src_port != resp.dst_port {
                    self.mismatch_streak = self.mismatch_streak.saturating_add(1);
                    if self.mismatch_streak >= self.spray_threshold {
                        return (Trit::Neg, DnsVerdict::DropKaminskySpray);
                    }
                    return (Trit::Neg, DnsVerdict::DropTxidOrPortMismatch);
                }
                if p.bailiwick_zone_hash != resp.answer_zone_hash {
                    return (Trit::Neg, DnsVerdict::DropBailiwickPoison);
                }
                if require_dnssec && !resp.dnssec_valid {
                    return (Trit::Neg, DnsVerdict::DropDnssecInvalid);
                }
                matched_idx = Some(i);
                break;
            }
            i += 1;
        }

        if let Some(idx) = matched_idx {
            self.pending[idx].active = false;
            self.mismatch_streak = 0;
            (Trit::Pos, DnsVerdict::Accept)
        } else {
            self.mismatch_streak = self.mismatch_streak.saturating_add(1);
            if self.mismatch_streak >= self.spray_threshold {
                (Trit::Neg, DnsVerdict::DropKaminskySpray)
            } else {
                (Trit::Neg, DnsVerdict::DropTxidOrPortMismatch)
            }
        }
    }
}

// ============================================================================
// 2. ARP Spoofing / Gratuitous Poisoning / Gateway Hijack Guard
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct ArpPacket {
    pub sender_ip: [u8; 4],
    pub sender_mac: [u8; 6],
    pub target_ip: [u8; 4],
    pub is_reply: bool,
    pub is_gratuitous: bool,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum ArpVerdict {
    Allow,
    DropInvalidSenderMac,
    DropGatewayHijack,
    DropGratuitousOverwrite,
    DropMacFlap,
}

#[derive(Copy, Clone)]
struct ArpBinding {
    ip: [u8; 4],
    mac: [u8; 6],
    pinned_gateway: bool,
    occupied: bool,
}

/// Fixed-capacity zero-alloc ARP table with pinned-gateway protection and spoof detection.
pub struct ArpGuard<const MAX_ENTRIES: usize> {
    table: [ArpBinding; MAX_ENTRIES],
}

impl<const MAX_ENTRIES: usize> Default for ArpGuard<MAX_ENTRIES> {
    fn default() -> Self {
        Self::new()
    }
}

impl<const MAX_ENTRIES: usize> ArpGuard<MAX_ENTRIES> {
    pub const fn new() -> Self {
        Self {
            table: [ArpBinding {
                ip: [0; 4],
                mac: [0; 6],
                pinned_gateway: false,
                occupied: false,
            }; MAX_ENTRIES],
        }
    }

    pub fn is_valid_unicast_mac(mac: &[u8; 6]) -> bool {
        let all_zero = mac.iter().all(|&b| b == 0);
        let all_ff = mac.iter().all(|&b| b == 0xFF);
        let multicast = (mac[0] & 1) != 0;
        !all_zero && !all_ff && !multicast
    }

    pub fn pin_gateway(&mut self, ip: [u8; 4], mac: [u8; 6]) -> bool {
        if !Self::is_valid_unicast_mac(&mac) {
            return false;
        }
        let mut i = 0usize;
        while i < MAX_ENTRIES {
            if !self.table[i].occupied || self.table[i].ip == ip {
                self.table[i] = ArpBinding {
                    ip,
                    mac,
                    pinned_gateway: true,
                    occupied: true,
                };
                return true;
            }
            i += 1;
        }
        false
    }

    pub fn inspect(&mut self, pkt: &ArpPacket) -> (Trit, ArpVerdict) {
        if !Self::is_valid_unicast_mac(&pkt.sender_mac) {
            return (Trit::Neg, ArpVerdict::DropInvalidSenderMac);
        }
        let mut free_slot = None;
        let mut i = 0usize;
        while i < MAX_ENTRIES {
            if self.table[i].occupied {
                if self.table[i].ip == pkt.sender_ip {
                    if self.table[i].mac == pkt.sender_mac {
                        return (Trit::Pos, ArpVerdict::Allow);
                    }
                    if self.table[i].pinned_gateway {
                        return (Trit::Neg, ArpVerdict::DropGatewayHijack);
                    }
                    if pkt.is_gratuitous || (pkt.sender_ip == pkt.target_ip && pkt.is_reply) {
                        return (Trit::Neg, ArpVerdict::DropGratuitousOverwrite);
                    }
                    return (Trit::Neg, ArpVerdict::DropMacFlap);
                }
            } else if free_slot.is_none() {
                free_slot = Some(i);
            }
            i += 1;
        }

        if let Some(slot) = free_slot {
            self.table[slot] = ArpBinding {
                ip: pkt.sender_ip,
                mac: pkt.sender_mac,
                pinned_gateway: false,
                occupied: true,
            };
        }
        (Trit::Zero, ArpVerdict::Allow)
    }
}

// ============================================================================
// 3. VPN Tunnel Guard (RFC 6479 Replay Window, Session Hijack, Split-Tunnel Leak)
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum VpnVerdict {
    Admit,
    DropReplayDuplicate,
    DropReplayTooOld,
    DropSessionHijack,
    DropSplitTunnelCleartextLeak,
}

/// Zero-alloc RFC 6479 64-packet sliding anti-replay window + peer SPI & tunnel-leak enforcer.
#[derive(Copy, Clone, Debug)]
pub struct VpnTunnelGuard {
    pub expected_spi: u32,
    pub peer_ip: [u8; 4],
    pub require_encrypted: bool,
    last_seq: u64,
    window_bits: u64,
    initialized: bool,
}

impl VpnTunnelGuard {
    pub const fn new(expected_spi: u32, peer_ip: [u8; 4], require_encrypted: bool) -> Self {
        Self {
            expected_spi,
            peer_ip,
            require_encrypted,
            last_seq: 0,
            window_bits: 0,
            initialized: false,
        }
    }

    pub fn check_packet(
        &mut self,
        spi: u32,
        src_ip: [u8; 4],
        seq: u64,
        is_encrypted: bool,
    ) -> (Trit, VpnVerdict) {
        if self.require_encrypted && !is_encrypted {
            return (Trit::Neg, VpnVerdict::DropSplitTunnelCleartextLeak);
        }
        if spi != self.expected_spi || src_ip != self.peer_ip {
            return (Trit::Neg, VpnVerdict::DropSessionHijack);
        }
        if !self.initialized {
            self.initialized = true;
            self.last_seq = seq;
            self.window_bits = 1;
            return (Trit::Pos, VpnVerdict::Admit);
        }
        if seq > self.last_seq {
            let shift = seq - self.last_seq;
            if shift >= 64 {
                self.window_bits = 1;
            } else {
                self.window_bits = (self.window_bits << shift) | 1;
            }
            self.last_seq = seq;
            return (Trit::Pos, VpnVerdict::Admit);
        }
        let delta = self.last_seq - seq;
        if delta >= 64 {
            return (Trit::Neg, VpnVerdict::DropReplayTooOld);
        }
        let mask = 1u64 << delta;
        if (self.window_bits & mask) != 0 {
            return (Trit::Neg, VpnVerdict::DropReplayDuplicate);
        }
        self.window_bits |= mask;
        (Trit::Pos, VpnVerdict::Admit)
    }
}

// ============================================================================
// 4. Deterministic Port/Channel Hopping & Multi-Hop Chain Loop/Skip Guard
// ============================================================================

/// Pure-integer epoch-keyed deterministic port-hopping schedule (`port in 1024..=65535`).
/// Rejects out-of-schedule packets in O(1) before cryptographic verification!
pub const fn expected_hop_port(epoch_key: u64, time_slot: u64) -> u16 {
    let mut x = epoch_key ^ time_slot.wrapping_mul(0x9E37_79B9_7F4A_7C15);
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^= x >> 31;
    1024 + ((x as u16) % (65535 - 1024))
}

/// Checks if `dst_port` matches the current slot or `+/- 1` clock-skew tolerance window.
pub const fn check_port_hop(epoch_key: u64, current_slot: u64, dst_port: u16) -> Trit {
    let p_cur = expected_hop_port(epoch_key, current_slot);
    let p_prev = expected_hop_port(epoch_key, current_slot.saturating_sub(1));
    let p_next = expected_hop_port(epoch_key, current_slot.saturating_add(1));
    if dst_port == p_cur || dst_port == p_prev || dst_port == p_next {
        Trit::Pos
    } else {
        Trit::Neg
    }
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum MeshHopVerdict {
    ValidChain,
    DropLoopDetected,
    DropHopSkippedOrReordered,
    DropBrokenProof,
    DropUnauthorizedResurrection,
}

/// Validates a multi-hop `ObsProof64` chain against the expected hop path and observer states:
/// catches route loops, skipped/reordered hops, forged proofs, and `-1` -> `+1` resurrections!
pub fn verify_mesh_hop_chain(
    genesis: &ObsProof64,
    proofs: &[ObsProof64],
    expected_hops: &[u16],
    hop_states: &[[u8; 80]],
) -> (Trit, MeshHopVerdict) {
    if proofs.len() != expected_hops.len() || proofs.len() != hop_states.len() {
        return (Trit::Neg, MeshHopVerdict::DropHopSkippedOrReordered);
    }
    let mut seen_hops = [u16::MAX; 16];
    let mut seen_len = 0usize;
    let mut prev = genesis;
    let mut ever_neg = prev.tau() == Trit::Neg;

    let mut i = 0usize;
    while i < proofs.len() {
        let p = &proofs[i];
        let hid = p.hop_id();
        // Loop detection (bounded fixed array, zero alloc)
        let mut s = 0usize;
        while s < seen_len {
            if seen_hops[s] == hid {
                return (Trit::Neg, MeshHopVerdict::DropLoopDetected);
            }
            s += 1;
        }
        if seen_len < seen_hops.len() {
            seen_hops[seen_len] = hid;
            seen_len += 1;
        }
        if hid != expected_hops[i] {
            return (Trit::Neg, MeshHopVerdict::DropHopSkippedOrReordered);
        }
        if !crate::wire_ioam::verify_hop_proof(p, &hop_states[i], prev) {
            return (Trit::Neg, MeshHopVerdict::DropBrokenProof);
        }
        if ever_neg && p.tau() != Trit::Neg {
            return (Trit::Neg, MeshHopVerdict::DropUnauthorizedResurrection);
        }
        if p.tau() == Trit::Neg {
            ever_neg = true;
        }
        prev = p;
        i += 1;
    }

    (Trit::Pos, MeshHopVerdict::ValidChain)
}

// ============================================================================
// 5. Port Knocking & Single-Packet Authorization (SPA) State Machine
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum KnockVerdict {
    Progress(u8),
    Unlocked,
    ResetInvalidOrScan,
    ExpiredWindow,
    DropReplayEpoch,
}

#[derive(Copy, Clone)]
struct KnockClient {
    src_ip: [u8; 4],
    step: u8,
    start_tick: u64,
    last_unlocked_epoch: u64,
    occupied: bool,
}

/// Zero-alloc fixed-table port-knocking state machine (4-port sequence, time window, anti-replay).
pub struct PortKnockGuard<const MAX_CLIENTS: usize> {
    sequence: [u16; 4],
    max_window_ticks: u64,
    clients: [KnockClient; MAX_CLIENTS],
}

impl<const MAX_CLIENTS: usize> PortKnockGuard<MAX_CLIENTS> {
    pub const fn new(sequence: [u16; 4], max_window_ticks: u64) -> Self {
        Self {
            sequence,
            max_window_ticks,
            clients: [KnockClient {
                src_ip: [0; 4],
                step: 0,
                start_tick: 0,
                last_unlocked_epoch: 0,
                occupied: false,
            }; MAX_CLIENTS],
        }
    }

    pub fn knock(
        &mut self,
        src_ip: [u8; 4],
        dst_port: u16,
        now_tick: u64,
        knock_epoch: u64,
    ) -> (Trit, KnockVerdict) {
        let mut slot = None;
        let mut i = 0usize;
        while i < MAX_CLIENTS {
            if self.clients[i].occupied && self.clients[i].src_ip == src_ip {
                slot = Some(i);
                break;
            }
            if !self.clients[i].occupied && slot.is_none() {
                slot = Some(i);
            }
            i += 1;
        }
        let idx = match slot {
            Some(idx) => idx,
            None => return (Trit::Neg, KnockVerdict::ResetInvalidOrScan),
        };

        let c = &mut self.clients[idx];
        if !c.occupied {
            c.occupied = true;
            c.src_ip = src_ip;
            c.step = 0;
            c.start_tick = now_tick;
            c.last_unlocked_epoch = 0;
        }

        if knock_epoch <= c.last_unlocked_epoch && c.last_unlocked_epoch != 0 {
            c.step = 0;
            return (Trit::Neg, KnockVerdict::DropReplayEpoch);
        }

        if c.step > 0 && now_tick.saturating_sub(c.start_tick) > self.max_window_ticks {
            c.step = 0;
            // Allow restarting cleanly if this knock is step 0, else report ExpiredWindow
            if dst_port != self.sequence[0] {
                return (Trit::Neg, KnockVerdict::ExpiredWindow);
            }
        }

        let expected = self.sequence[c.step as usize];
        if dst_port != expected {
            c.step = 0;
            return (Trit::Neg, KnockVerdict::ResetInvalidOrScan);
        }

        if c.step == 0 {
            c.start_tick = now_tick;
        }
        c.step += 1;
        if c.step == 4 {
            c.step = 0;
            c.last_unlocked_epoch = knock_epoch;
            return (Trit::Pos, KnockVerdict::Unlocked);
        }
        (Trit::Zero, KnockVerdict::Progress(c.step))
    }
}

// ============================================================================
// 6. VLAN Double-Tag Hopping (802.1Q / QinQ) & IP Fragment Overlap / Teardrop
// ============================================================================

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum L2L3AttackVerdict {
    Clean,
    DropVlanDoubleTagHop,
    DropTinyFragmentSplit,
    DropFragmentOverlapOrOverflow,
}

#[inline(always)]
const fn is_vlan_ethertype(et: u16) -> bool {
    et == 0x8100 || et == 0x88A8
}

/// Detects 802.1Q / 802.1ad VLAN double-tagging hopping attacks on access ports where
/// stacked VLAN tags (`0x8100` / `0x88A8`) are disallowed.
pub const fn check_vlan_double_tag(
    ethertype_outer: u16,
    ethertype_inner: u16,
    allow_qinq: bool,
) -> (Trit, L2L3AttackVerdict) {
    if !allow_qinq && is_vlan_ethertype(ethertype_outer) && is_vlan_ethertype(ethertype_inner) {
        (Trit::Neg, L2L3AttackVerdict::DropVlanDoubleTagHop)
    } else {
        (Trit::Pos, L2L3AttackVerdict::Clean)
    }
}

/// Detects IPv4 Teardrop / overlapping fragments and RFC 1858 tiny-fragment header-split attacks
/// (zero allocation, pure integer arithmetic).
pub const fn check_ip_fragment(
    prev_start: u16,
    prev_len: u16,
    cur_offset_units8: u16,
    cur_payload_len: u16,
) -> (Trit, L2L3AttackVerdict) {
    // RFC 1858: Fragment offset == 1 (8 bytes) splits TCP flags across fragments
    if cur_offset_units8 == 1 {
        return (Trit::Neg, L2L3AttackVerdict::DropTinyFragmentSplit);
    }
    let cur_start = (cur_offset_units8 as u32) * 8;
    let cur_end = cur_start + (cur_payload_len as u32);
    if cur_payload_len == 0 || cur_end > 65_535 {
        return (Trit::Neg, L2L3AttackVerdict::DropFragmentOverlapOrOverflow);
    }
    let prev_s = prev_start as u32;
    let prev_e = prev_s + (prev_len as u32);
    // Strict overlap check between [prev_s, prev_e) and [cur_start, cur_end)
    if prev_len > 0 && cur_start < prev_e && prev_s < cur_end {
        return (Trit::Neg, L2L3AttackVerdict::DropFragmentOverlapOrOverflow);
    }
    (Trit::Pos, L2L3AttackVerdict::Clean)
}
