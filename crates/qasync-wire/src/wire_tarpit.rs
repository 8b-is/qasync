//! Layered Recursive Tarpit `asciiQuantTernary` Maze Guardians (`TQMG`)
//!
//! Stateless, zero-alloc (`#![no_std]`, `#![forbid(unsafe_code)]`, `FP_OPS = 0`) on-the-wire
//! maze guardian for confirmed adversarial flows (`tau == Trit::Neg` + explicit opt-in tarpit lane).
//!
//! Security & Ontological Invariants:
//! 1. **Zero per-flow router RAM:** The attacker's current `(room_id, mala_step)` lives strictly
//!    in a 2-byte DPS cursor token (`TarpitCursor`) — 0 flow-table entries under 1M bot flows!
//! 2. **Bounded recurrence (`mala_step mod 108`):** Every recursive layer carries an explicit
//!    exit bound (`MAX_MAZE_DEPTH = 108`), guaranteeing deterministic termination & BPF-verifier safety.
//! 3. **64-Byte Quantized ASCII-Ternary Tile (`MazeTile64`):** Each step renders an 8x8 ASCII
//!    ternary room (`#` = `-1` wall, `.` = `0` fog/corridor, `+` = `+1` decoy portal) directly
//!    into a single 64-byte cache line (`size_of::<MazeTile64>() == 64`), slowing automated
//!    scanners/scrapers without ever touching legitimate `tau >= 0` traffic!

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

use crate::Trit;

pub const MALA_EXIT_MOD: u8 = 108;

/// 2-byte stateless DPS cursor carried in the tarpit token (0 router flow-table state).
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct TarpitCursor {
    pub room_id: u8,
    pub mala_step: u8,
}

const _: () = assert!(core::mem::size_of::<TarpitCursor>() == 2);

/// Single 64-byte cache-line ASCII-quantized ternary maze room (`8x8` cells, printable ASCII).
/// Legend: `b'#'` (`-1` wall), `b'.'` (`0` corridor), `b'+'` (`+1` decoy portal), `b'@'` (exit gate at 107).
#[repr(C, align(64))]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct MazeTile64 {
    pub ascii_grid: [u8; 64],
}

const _: () = assert!(core::mem::size_of::<MazeTile64>() == 64);
const _: () = assert!(core::mem::align_of::<MazeTile64>() == 64);

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TarpitAction {
    /// Never tarpit benign (`tau >= 0`) flows! Pass directly to normal lane.
    BypassBenign,
    /// Emit deterministic 64-byte ASCII-ternary maze tile + next stateless cursor + delay ticks.
    ServeMazeTile {
        tile: MazeTile64,
        next_cursor: TarpitCursor,
        backoff_ticks: u32,
    },
    /// Bounded exit reached (`mala_step == 107`): drop/close cleanly (enforces `mod 108` exit!).
    HardDropExitReached,
}

/// Deterministic integer SplitMix64 mixer generating ternary wall/corridor/portal cells.
#[inline(always)]
const fn mix_u64(mut x: u64) -> u64 {
    x ^= x >> 30;
    x = x.wrapping_mul(0xBF58_476D_1CE4_E5B9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94D0_49BB_1331_11EB);
    x ^ (x >> 31)
}

/// Pure-integer stateless guardian step:
/// - If `tau != Trit::Neg` OR `!tarpit_enabled`: ALWAYS returns `TarpitAction::BypassBenign`.
/// - If `cursor.mala_step >= 107`: returns `TarpitAction::HardDropExitReached` (loop has an exit!).
/// - Otherwise deterministically synthesizes an 8x8 ASCII-ternary room (`MazeTile64`) and
///   bounded quadratic backoff (`(step + 1)^2 * 16` ticks, integer-only, zero floats).
pub fn step_maze_guardian(
    tarpit_enabled: bool,
    tau: Trit,
    flow_seed: u64,
    cursor: TarpitCursor,
    probe_byte: u8,
) -> TarpitAction {
    if !tarpit_enabled || tau != Trit::Neg {
        return TarpitAction::BypassBenign;
    }
    if cursor.mala_step >= MALA_EXIT_MOD - 1 {
        return TarpitAction::HardDropExitReached;
    }

    let mut grid = [b'.'; 64];
    let state_seed = mix_u64(
        flow_seed
            ^ ((cursor.room_id as u64) << 16)
            ^ ((cursor.mala_step as u64) << 8)
            ^ (probe_byte as u64),
    );

    let mut idx = 0usize;
    while idx < 64 {
        let row = idx >> 3;
        let col = idx & 7;
        // Outer perimeter walls (`-1` = '#'), interior cells quantized to balanced ternary {-1, 0, +1}
        if row == 0 || row == 7 || col == 0 || col == 7 {
            grid[idx] = b'#';
        } else {
            let h = mix_u64(state_seed ^ (idx as u64));
            let cell = match (h % 3) as u8 {
                0 => b'#', // -1 wall
                1 => b'.', //  0 corridor
                _ => b'+', // +1 decoy recursive portal
            };
            grid[idx] = cell;
        }
        idx += 1;
    }

    // Deterministic next room transition (recursive layer shift mod 243)
    let next_room = (mix_u64(state_seed ^ 0x6262) % 243) as u8;
    let next_step = cursor.mala_step + 1;
    // Bounded integer quadratic tarpit backoff: capped cleanly by mala_step < 108
    let s = (next_step as u32) + 1;
    let backoff_ticks = s.saturating_mul(s).saturating_mul(16);

    TarpitAction::ServeMazeTile {
        tile: MazeTile64 { ascii_grid: grid },
        next_cursor: TarpitCursor {
            room_id: next_room,
            mala_step: next_step,
        },
        backoff_ticks,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn maze_guardian_bypasses_benign_and_exits_deterministically_at_108() {
        let seed = 0x8B15_6262_DEAD_BEEF;
        let start = TarpitCursor::default();

        // 1. Benign flows (tau = 0 or +1) NEVER enter the tarpit!
        assert_eq!(
            step_maze_guardian(true, Trit::Pos, seed, start, 0x41),
            TarpitAction::BypassBenign
        );
        assert_eq!(
            step_maze_guardian(true, Trit::Zero, seed, start, 0x41),
            TarpitAction::BypassBenign
        );
        // 2. Disabled tarpit ALWAYS bypasses even on tau = -1
        assert_eq!(
            step_maze_guardian(false, Trit::Neg, seed, start, 0x41),
            TarpitAction::BypassBenign
        );

        // 3. Confirmed bot (tau = -1) traverses 107 recursive ASCII-ternary rooms then hits bounded exit!
        let mut cur = start;
        let mut prev_backoff = 0u32;
        for expected_step in 1..MALA_EXIT_MOD {
            match step_maze_guardian(true, Trit::Neg, seed, cur, expected_step) {
                TarpitAction::ServeMazeTile {
                    tile,
                    next_cursor,
                    backoff_ticks,
                } => {
                    assert_eq!(next_cursor.mala_step, expected_step);
                    assert!(next_cursor.room_id <= 242);
                    assert!(backoff_ticks > prev_backoff);
                    assert!(tile
                        .ascii_grid
                        .iter()
                        .all(|&b| matches!(b, b'#' | b'.' | b'+')));
                    prev_backoff = backoff_ticks;
                    cur = next_cursor;
                }
                other => panic!("expected ServeMazeTile at step {expected_step}, got {other:?}"),
            }
        }

        // Step 107 -> bounded exit (mod 108 guarantee!)
        assert_eq!(
            step_maze_guardian(true, Trit::Neg, seed, cur, 0),
            TarpitAction::HardDropExitReached
        );
    }
}
