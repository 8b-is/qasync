//! Self-authenticating 64-byte IOAM per-hop observer proof chain (`ObsProof64`)
//! and Proof-Carrying Flow Merkle `tau` root anchor (`O(log n)` forensic audit).

use crate::{ObsProof64, Trit};

/// Deterministic 48-byte zero-alloc sponge hash over `(meta_bits, epoch_meta, state80, prev_proof)`
/// using 6 independent FNV-1a-64 lanes with distinct domain IVs (zero floats, zero alloc).
pub fn hash48_chained(
    meta_bits: u16,
    epoch_meta: &[u8; 14],
    observer_state: &[u8; 80],
    prev_hash48: &[u8; 48],
) -> [u8; 48] {
    const IVS: [u64; 6] = [
        0xcbf2_9ce4_8422_2325,
        0xaf63_dc4c_8601_ec8c,
        0x1000_0000_01b3_6262,
        0x9e37_79b9_7f4a_7c15,
        0x6262_6262_6262_6262,
        0x517c_c1b7_2722_0a95,
    ];
    const PRIME: u64 = 0x0000_0100_0000_01b3;

    let mut lanes = IVS;
    let mut absorb = |b: u8| {
        let mut l = 0usize;
        while l < 6 {
            lanes[l] ^= (b.rotate_left(l as u32)) as u64;
            lanes[l] = lanes[l].wrapping_mul(PRIME);
            l += 1;
        }
    };

    for b in meta_bits.to_le_bytes() {
        absorb(b);
    }
    for &b in epoch_meta {
        absorb(b);
    }
    for &b in observer_state {
        absorb(b);
    }
    for &b in prev_hash48 {
        absorb(b);
    }

    let mut out = [0u8; 48];
    let mut l = 0usize;
    while l < 6 {
        let bytes = lanes[l].to_le_bytes();
        out[l * 8..(l + 1) * 8].copy_from_slice(&bytes);
        l += 1;
    }
    out
}

/// Builds a 64-byte per-hop `ObsProof64` chained to the previous hop's proof.
pub fn build_hop_proof(
    tau: Trit,
    confidence: u8,
    hop_id: u16,
    epoch_meta: &[u8; 14],
    observer_state: &[u8; 80],
    prev_proof: &ObsProof64,
) -> ObsProof64 {
    let meta_bits = ObsProof64::pack_meta(tau, confidence, hop_id);
    let hash48 = hash48_chained(meta_bits, epoch_meta, observer_state, &prev_proof.hash48);
    ObsProof64 {
        meta_bits,
        epoch_meta: *epoch_meta,
        hash48,
    }
}

/// Verifies a hop proof in constant time given the expected hop observer state and prior proof.
pub fn verify_hop_proof(
    proof: &ObsProof64,
    observer_state: &[u8; 80],
    prev_proof: &ObsProof64,
) -> bool {
    let expected = hash48_chained(
        proof.meta_bits,
        &proof.epoch_meta,
        observer_state,
        &prev_proof.hash48,
    );
    let mut diff = 0u8;
    let mut i = 0usize;
    while i < 48 {
        diff |= expected[i] ^ proof.hash48[i];
        i += 1;
    }
    diff == 0
}

/// Combines two 48-byte Merkle nodes deterministically (zero alloc).
pub fn merkle_combine(left: &[u8; 48], right: &[u8; 48]) -> [u8; 48] {
    let mut state = [0u8; 80];
    state[..48].copy_from_slice(left);
    state[48..80].copy_from_slice(&right[..32]);
    hash48_chained(0x4D4B, &[0x62; 14], &state, right)
}

/// Computes the 48-byte Merkle root over up to 16 `ObsProof64` leaves for forensic audit.
pub fn merkle_root_proofs(leaves: &[ObsProof64]) -> Option<[u8; 48]> {
    if leaves.is_empty() || leaves.len() > 16 {
        return None;
    }
    let mut level = [[0u8; 48]; 16];
    let mut count = leaves.len();
    let mut i = 0usize;
    while i < count {
        level[i] = leaves[i].hash48;
        i += 1;
    }
    while count > 1 {
        let mut next_count = 0usize;
        let mut j = 0usize;
        while j < count {
            let l = level[j];
            let r = if j + 1 < count { level[j + 1] } else { l };
            level[next_count] = merkle_combine(&l, &r);
            next_count += 1;
            j += 2;
        }
        count = next_count;
    }
    Some(level[0])
}
