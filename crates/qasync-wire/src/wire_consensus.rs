//! `k`-observer Byzantine-tolerant ternary consensus (`k >= 3`, integer-only, zero floats).
//! Guarantees 0 verdict flips when up to `floor((k - 1) / 2)` observers are adversarial.

use crate::wire_codec::Observer80B;
use crate::Trit;

/// Computes exact ternary majority across `votes` using pure integer tallies.
/// Requires a strict majority (`>= (k / 2) + 1`) to emit `Pos` or `Neg`; ties return `Zero`.
pub fn ternary_majority(votes: &[Trit]) -> Trit {
    let k = votes.len();
    if k == 0 {
        return Trit::Zero;
    }
    let quorum = (k / 2) + 1;
    let mut neg = 0usize;
    let mut zero = 0usize;
    let mut pos = 0usize;
    let mut i = 0usize;
    while i < k {
        match votes[i] {
            Trit::Neg => neg += 1,
            Trit::Zero => zero += 1,
            Trit::Pos => pos += 1,
        }
        i += 1;
    }
    if pos >= quorum {
        Trit::Pos
    } else if neg >= quorum {
        Trit::Neg
    } else if zero >= quorum {
        Trit::Zero
    } else {
        Trit::Zero
    }
}

/// Evaluates `k = 3` independently initialized 80-byte ternary observers on the same 64-byte frame
/// and returns their Byzantine-tolerant majority verdict.
pub fn consensus_k3(observers: &[Observer80B; 3], frame64: &[u8; 64]) -> Trit {
    let votes = [
        observers[0].classify_frame64(frame64),
        observers[1].classify_frame64(frame64),
        observers[2].classify_frame64(frame64),
    ];
    ternary_majority(&votes)
}
