//! Ternary-native Quantum-Safe Digital Twin (`QS-CDT × tau`) closed-loop threshold controller
//! running inside `WireArena` (at most 1 trit flip per block per packet).

use crate::{Trit, WireArena};

/// Applies a bounded 1-trit update to the digital twin block `block_idx` inside `WireArena`
/// and adjusts `arena.twin_threshold` in a closed control loop:
/// - Anomaly (`tau = -1`) tightens threshold (+1, capped at +8)
/// - Calm (`tau = +1`) relaxes threshold (-1, floored at -4)
pub fn twin_closed_loop_step(
    arena: &mut WireArena,
    block_idx: usize,
    byte_slot: usize,
    tau: Trit,
) -> i16 {
    let bi = block_idx & 15;
    let si = byte_slot & 63;
    let cur = arena.twin_blocks[bi].bytes[si];
    let next = match tau {
        Trit::Pos => cur.saturating_add(1).min(242),
        Trit::Neg => cur.saturating_sub(1),
        Trit::Zero => cur,
    };
    arena.twin_blocks[bi].bytes[si] = next;

    arena.twin_threshold = match tau {
        Trit::Neg => (arena.twin_threshold + 1).min(8),
        Trit::Pos => (arena.twin_threshold - 1).max(-4),
        Trit::Zero => arena.twin_threshold,
    };
    arena.twin_threshold
}
