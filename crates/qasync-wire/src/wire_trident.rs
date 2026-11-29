//! TRIDENT-D × Cascading Ternary FASM Stylesheets (`TCSS` / BITCOS) — `#![no_std]` Reference Kernel
//!
//! Bit-identical Rust DDC twin of `asm/trident_tcss_x86_64.fasm` (`#![forbid(unsafe_code)]`, `FP_OPS = 0`):
//!   - **Plane 1 (HRP):** In-place 8-lane integer Walsh-Hadamard butterfly (`hrp_wht8`, `WHT(WHT(x)) == 8 * x`).
//!   - **Plane 2 (TPCP + BITCOS):** Presence bitmap + compacted sign vector (`2 - z` bits/weight,
//!     breaking the `1.585` bit barrier when zero density `z > 0.375`), branchless zero-multiply dot
//!     product, and instant all-zero tile skip.
//!   - **Plane 3 (DEGP):** Fail-closed integer Frobenius-squared DWMIP evidence gate falling back
//!     to the unpatched base tile whenever `residual_sq > max_residual_sq`.
//!   - **TCSS Cascade (`@layer base` + `@layer evolved`):** Compile/deploy-time trit override merge
//!     with zero runtime merge overhead.

#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

use crate::Trit;

/// Plane 1 (HRP): 8-lane in-place integer Walsh-Hadamard Transform (pure add/sub, 0 mul, 0 float).
/// Exact orthogonal integer self-inverse: `hrp_wht8(&hrp_wht8(x)) == 8 * x`.
pub fn hrp_wht8(mut x: [i32; 8]) -> [i32; 8] {
    // Stage 1 (stride 1)
    let mut i = 0usize;
    while i < 8 {
        let a = x[i];
        let b = x[i + 1];
        x[i] = a.wrapping_add(b);
        x[i + 1] = a.wrapping_sub(b);
        i += 2;
    }
    // Stage 2 (stride 2)
    let mut g = 0usize;
    while g < 8 {
        let mut j = 0usize;
        while j < 2 {
            let a = x[g + j];
            let b = x[g + j + 2];
            x[g + j] = a.wrapping_add(b);
            x[g + j + 2] = a.wrapping_sub(b);
            j += 1;
        }
        g += 4;
    }
    // Stage 3 (stride 4)
    let mut j = 0usize;
    while j < 4 {
        let a = x[j];
        let b = x[j + 4];
        x[j] = a.wrapping_add(b);
        x[j + 4] = a.wrapping_sub(b);
        j += 1;
    }
    x
}

/// BITCOS 8-weight block: 1-bit presence bitmap + compacted sign bits (`1 = -1`, `0 = +1`).
/// Effective bit cost across a stream is `8 + popcount(presence)` bits per 8 weights = `2 - z` bits/weight,
/// breaking the static `1.585 bits/weight` ternary bound whenever zero density `z > 0.375`!
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct BitcosBlock8 {
    pub presence: u8,
    pub compacted_signs: u8,
}

impl BitcosBlock8 {
    pub const fn pack(trits: [Trit; 8]) -> Self {
        let mut presence = 0u8;
        let mut signs = 0u8;
        let mut sbit = 0u8;
        let mut i = 0u8;
        while i < 8 {
            match trits[i as usize] {
                Trit::Zero => {}
                Trit::Pos => {
                    presence |= 1u8 << i;
                    sbit += 1;
                }
                Trit::Neg => {
                    presence |= 1u8 << i;
                    signs |= 1u8 << sbit;
                    sbit += 1;
                }
            }
            i += 1;
        }
        Self {
            presence,
            compacted_signs: signs,
        }
    }

    /// Exact integer bit cost of this BITCOS block (`8` presence bits + `popcount(presence)` sign bits).
    #[inline(always)]
    pub const fn effective_bits(self) -> u32 {
        8 + self.presence.count_ones()
    }

    /// True iff the entire 8-weight tile is all zeros (TPCP instant skip path!).
    #[inline(always)]
    pub const fn is_all_zero(self) -> bool {
        self.presence == 0
    }

    /// Software `pdep` scatter of `compacted_signs` across `presence` lanes (bit-identical to x86 BMI2 `pdep`).
    pub const fn scatter_neg_mask(self) -> u8 {
        let mut neg_mask = 0u8;
        let mut sbit = 0u8;
        let mut i = 0u8;
        while i < 8 {
            if (self.presence & (1u8 << i)) != 0 {
                if (self.compacted_signs & (1u8 << sbit)) != 0 {
                    neg_mask |= 1u8 << i;
                }
                sbit += 1;
            }
            i += 1;
        }
        neg_mask
    }

    /// Plane 2 (TPCP): Zero-multiply branchless ternary dot product over 8 `i8` activations.
    /// Returns `(dot_product, skipped_all_zero)`.
    pub const fn tpcp_dot8(self, acts: [i8; 8]) -> (i32, bool) {
        self.tpcp_dot8_i32([
            acts[0] as i32,
            acts[1] as i32,
            acts[2] as i32,
            acts[3] as i32,
            acts[4] as i32,
            acts[5] as i32,
            acts[6] as i32,
            acts[7] as i32,
        ])
    }

    /// Plane 2 (TPCP): Zero-multiply branchless ternary dot product over 8 `i32` activations
    /// (e.g. direct Plane 1 `hrp_wht8` butterfly outputs). Returns `(dot_product, skipped_all_zero)`.
    pub const fn tpcp_dot8_i32(self, acts: [i32; 8]) -> (i32, bool) {
        if self.presence == 0 {
            return (0, true);
        }
        let neg_mask = self.scatter_neg_mask();
        let pos_mask = self.presence & !neg_mask;
        let mut acc = 0i32;
        let mut i = 0u8;
        while i < 8 {
            let a = acts[i as usize];
            let pos_m = 0i32.wrapping_sub(((pos_mask >> i) & 1) as i32);
            let neg_m = 0i32.wrapping_sub(((neg_mask >> i) & 1) as i32);
            acc = acc.wrapping_add(a & pos_m).wrapping_sub(a & neg_m);
            i += 1;
        }
        (acc, false)
    }
}

/// TCSS Cascade (`@layer base` + `@layer evolved` sparse overrides -> single resolved `BitcosBlock8`).
/// `None` in `evolved` inherits the corresponding trit from `base` (exact CSS specificity cascade!).
pub const fn tcss_cascade_block8(base: [Trit; 8], evolved: [Option<Trit>; 8]) -> BitcosBlock8 {
    let mut resolved = base;
    let mut i = 0usize;
    while i < 8 {
        if let Some(t) = evolved[i] {
            resolved[i] = t;
        }
        i += 1;
    }
    BitcosBlock8::pack(resolved)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TcssGuardError {
    /// `@layer evolved` attempted to flip a lane locked by `@layer guard !important`.
    LockedLaneViolation { lane: usize },
}

/// 3-layer guarded cascade: `@layer base` -> `@layer evolved` -> `@layer guard !important`.
/// Mirrors `tcss_cascade_guarded8` in `asm/trident_tcss_x86_64.fasm`!
pub const fn tcss_cascade_guarded_block8(
    base: [Trit; 8],
    evolved: [Option<Trit>; 8],
    guard_important: [Option<Trit>; 8],
) -> Result<BitcosBlock8, TcssGuardError> {
    let mut resolved = base;
    let mut i = 0usize;
    while i < 8 {
        if let Some(g) = guard_important[i] {
            if let Some(e) = evolved[i] {
                if (e as i8) != (g as i8) {
                    return Err(TcssGuardError::LockedLaneViolation { lane: i });
                }
            }
            resolved[i] = g;
        } else if let Some(e) = evolved[i] {
            resolved[i] = e;
        }
        i += 1;
    }
    Ok(BitcosBlock8::pack(resolved))
}

/// Zero-alloc `#![no_std]` emitter generating a diffable FASM `.inc` TCSS cascade line
/// (`tcss_cascade8 <label>, b0..b7, e0..e7`) directly into a caller-provided stack buffer.
pub fn tcss_emit_inc_rule(
    label: &str,
    base: [Trit; 8],
    evolved: [Option<Trit>; 8],
    out: &mut [u8],
) -> Option<usize> {
    let mut pos = 0usize;
    let mut write_bytes = |src: &[u8]| -> bool {
        if pos + src.len() > out.len() {
            return false;
        }
        out[pos..pos + src.len()].copy_from_slice(src);
        pos += src.len();
        true
    };

    if !write_bytes(b"tcss_cascade8 ") || !write_bytes(label.as_bytes()) {
        return None;
    }
    for t in base {
        let tok: &[u8] = match t {
            Trit::Neg => b", -1",
            Trit::Zero => b", 0",
            Trit::Pos => b", 1",
        };
        if !write_bytes(tok) {
            return None;
        }
    }
    for ev in evolved {
        let tok: &[u8] = match ev {
            None => b", T_KEEP",
            Some(Trit::Neg) => b", -1",
            Some(Trit::Zero) => b", 0",
            Some(Trit::Pos) => b", 1",
        };
        if !write_bytes(tok) {
            return None;
        }
    }
    if !write_bytes(b"\n") {
        return None;
    }
    Some(pos)
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum DegpOutcome {
    PatchedActive(BitcosBlock8),
    FallbackBaseFault(BitcosBlock8),
}

/// Plane 3 (DEGP): Fail-closed hardware-style DWMIP Evidence Gate comparator.
/// Computes integer squared Frobenius residual between candidate patch output and evidence target;
/// if `residual_sq <= max_residual_sq`, dispatches the patched tile; otherwise faults & falls back
/// to the unpatched base tile!
pub const fn degp_evidence_gate(
    base_tile: BitcosBlock8,
    patched_tile: BitcosBlock8,
    residual_sq: u64,
    max_residual_sq: u64,
) -> DegpOutcome {
    if residual_sq <= max_residual_sq {
        DegpOutcome::PatchedActive(patched_tile)
    } else {
        DegpOutcome::FallbackBaseFault(base_tile)
    }
}

/// Number of AIE2 spatial compute tiles in the Phoenix NPU 4x6 XDNA array.
pub const XDNA24_TILE_COUNT: usize = 24;
/// Number of 8-weight BITCOS blocks per tile (`16 * 8 = 128` weights = 1 Omnispherepop group).
pub const XDNA24_BLOCKS_PER_TILE: usize = 16;

/// Single Phoenix NPU AIE2 spatial tile slot holding one 128-weight Omnispherepop group
/// packed as 16 BITCOS blocks, optional DWMIP patch slot, DEGP residual ceiling, and a
/// compile-time `skip_tile` bit for instant 0-op execution on all-zero tiles.
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct XdnaTileSlot {
    pub tile_id: u8,
    pub bitcos_weights: [BitcosBlock8; 16],
    pub active_dwmip_patch: Option<u8>,
    pub max_residual_sq: u64,
    pub skip_tile: bool,
}

impl XdnaTileSlot {
    pub const fn empty(tile_id: u8, max_residual_sq: u64) -> Self {
        Self {
            tile_id,
            bitcos_weights: [BitcosBlock8 {
                presence: 0,
                compacted_signs: 0,
            }; 16],
            active_dwmip_patch: None,
            max_residual_sq,
            skip_tile: true,
        }
    }

    /// Exact BITCOS bit cost across all 16 blocks of this tile (`128 + total_nonzeros`).
    pub const fn effective_bits(&self) -> u32 {
        let mut bits = 0u32;
        let mut b = 0usize;
        while b < 16 {
            bits += self.bitcos_weights[b].effective_bits();
            b += 1;
        }
        bits
    }
}

/// Compiled Phoenix NPU 4x6 (`24`-tile) AIE2 spatial array image (`<= 2048` bytes, zero alloc).
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct XdnaArrayImage24 {
    pub tiles: [XdnaTileSlot; 24],
}

const _: () = assert!(core::mem::size_of::<XdnaArrayImage24>() <= 2048);

impl XdnaArrayImage24 {
    /// Total effective BITCOS bit count across all `24 * 128 = 3,072` ternary weights.
    pub const fn total_effective_bits(&self) -> u32 {
        let mut total = 0u32;
        let mut t = 0usize;
        while t < 24 {
            total += self.tiles[t].effective_bits();
            t += 1;
        }
        total
    }

    /// Number of tiles statically marked `skip_tile == true` (all 16 blocks have `presence == 0`).
    pub const fn skipped_tiles_count(&self) -> u32 {
        let mut skipped = 0u32;
        let mut t = 0usize;
        while t < 24 {
            if self.tiles[t].skip_tile {
                skipped += 1;
            }
            t += 1;
        }
        skipped
    }
}

/// Compiles 24 Omnispherepop 128-trit weight groups (`3,072` ternary weights) into a
/// static Phoenix NPU 4x6 (`XdnaArrayImage24`) BITCOS array image, precomputing `skip_tile`
/// whenever all 16 BITCOS blocks of a tile have `presence == 0`.
pub const fn compile_xdna24_image(
    groups: &[[Trit; 128]; 24],
    max_residual_sq: u64,
) -> XdnaArrayImage24 {
    let mut tiles = [XdnaTileSlot::empty(0, max_residual_sq); 24];
    let mut t = 0usize;
    while t < 24 {
        let mut blocks = [BitcosBlock8 {
            presence: 0,
            compacted_signs: 0,
        }; 16];
        let mut any_presence = 0u8;
        let mut b = 0usize;
        while b < 16 {
            let base = b * 8;
            let slice = [
                groups[t][base],
                groups[t][base + 1],
                groups[t][base + 2],
                groups[t][base + 3],
                groups[t][base + 4],
                groups[t][base + 5],
                groups[t][base + 6],
                groups[t][base + 7],
            ];
            let blk = BitcosBlock8::pack(slice);
            any_presence |= blk.presence;
            blocks[b] = blk;
            b += 1;
        }
        tiles[t] = XdnaTileSlot {
            tile_id: t as u8,
            bitcos_weights: blocks,
            active_dwmip_patch: None,
            max_residual_sq,
            skip_tile: any_presence == 0,
        };
        t += 1;
    }
    XdnaArrayImage24 { tiles }
}

/// Executes one compiled `XdnaTileSlot` against a 128-lane `i8` activation vector:
/// - If `tile.skip_tile` is set, returns `(0, 16)` immediately with 0 arithmetic ops.
/// - Otherwise skips any all-zero BITCOS block with 0 ops, and for active blocks runs
///   Plane 1 HRP (`hrp_wht8`) over the 8-lane activation slice followed by Plane 2 TPCP
///   branchless zero-multiply BITCOS dot product (`tpcp_dot8_i32`).
///
/// Returns `(dot_sum, skipped_blocks_count)`.
pub fn execute_xdna24_tile(tile: &XdnaTileSlot, acts_128: &[i8; 128]) -> (i32, u32) {
    if tile.skip_tile {
        return (0, 16);
    }
    let mut dot_sum = 0i32;
    let mut skipped_blocks = 0u32;
    let mut b = 0usize;
    while b < 16 {
        let blk = tile.bitcos_weights[b];
        if blk.is_all_zero() {
            skipped_blocks += 1;
            b += 1;
            continue;
        }
        let base = b * 8;
        let wht = hrp_wht8([
            acts_128[base] as i32,
            acts_128[base + 1] as i32,
            acts_128[base + 2] as i32,
            acts_128[base + 3] as i32,
            acts_128[base + 4] as i32,
            acts_128[base + 5] as i32,
            acts_128[base + 6] as i32,
            acts_128[base + 7] as i32,
        ]);
        let (partial, skipped) = blk.tpcp_dot8_i32(wht);
        if skipped {
            skipped_blocks += 1;
        } else {
            dot_sum = dot_sum.wrapping_add(partial);
        }
        b += 1;
    }
    (dot_sum, skipped_blocks)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn trident_d_three_planes_and_tcss_bitcos_parity() {
        // 1. Plane 1 (HRP): exact self-inverse WHT8(WHT8(x)) == 8 * x
        let x = [3, -1, 7, 0, -4, 2, 5, -2];
        let h = hrp_wht8(x);
        let hh = hrp_wht8(h);
        for i in 0..8 {
            assert_eq!(hh[i], x[i] * 8);
        }

        // 2. TCSS Cascade matches `trident_tcss_x86_64.fasm` exact bytes!
        //    @layer base:    [+1,  0, -1,  0,  0, +1, -1,  0]
        //    @layer evolved: [ _,  _,  0, +1,  _,  _,  _,  _]
        //    Resolved:       [+1,  0,  0, +1,  0, +1, -1,  0] -> presence = 0x69, signs = 0x08
        let base = [
            Trit::Pos,
            Trit::Zero,
            Trit::Neg,
            Trit::Zero,
            Trit::Zero,
            Trit::Pos,
            Trit::Neg,
            Trit::Zero,
        ];
        let evolved = [
            None,
            None,
            Some(Trit::Zero),
            Some(Trit::Pos),
            None,
            None,
            None,
            None,
        ];
        let resolved = tcss_cascade_block8(base, evolved);
        assert_eq!(resolved.presence, 0x69);
        assert_eq!(resolved.compacted_signs, 0x08);
        // 50% zeros => 12 bits / 8 weights = 1.50 bits/weight (< 1.585 Shannon bound!)
        assert_eq!(resolved.effective_bits(), 12);
        assert!(resolved.effective_bits() * 1000 < 8 * 1585);

        // 3. Plane 2 (TPCP): exact zero-multiply dot product + all-zero instant skip
        let acts = [10i8, 20, 30, 40, 50, 60, 70, 80];
        let (dot, skipped) = resolved.tpcp_dot8(acts);
        // +1*10 + 1*40 + 1*60 - 1*70 = 40
        assert!(!skipped);
        assert_eq!(dot, 40);

        let zero_tile = BitcosBlock8::pack([Trit::Zero; 8]);
        assert!(zero_tile.is_all_zero());
        assert_eq!(zero_tile.tpcp_dot8(acts), (0, true));

        // 4. Plane 3 (DEGP): fail-closed residual comparator
        let base_blk = BitcosBlock8::pack(base);
        assert_eq!(
            degp_evidence_gate(base_blk, resolved, 12, 16),
            DegpOutcome::PatchedActive(resolved)
        );
        assert_eq!(
            degp_evidence_gate(base_blk, resolved, 17, 16),
            DegpOutcome::FallbackBaseFault(base_blk)
        );

        // 5. `@layer guard !important` lock: allows matching/kept lanes, rejects illegal override!
        let guard_lock = [
            Some(Trit::Pos),
            None,
            None,
            None,
            None,
            None,
            Some(Trit::Neg),
            None,
        ];
        assert_eq!(
            tcss_cascade_guarded_block8(base, evolved, guard_lock),
            Ok(resolved)
        );
        let mut illegal_evolved = evolved;
        illegal_evolved[0] = Some(Trit::Neg); // tries to flip !important lane 0!
        assert_eq!(
            tcss_cascade_guarded_block8(base, illegal_evolved, guard_lock),
            Err(TcssGuardError::LockedLaneViolation { lane: 0 })
        );

        // 6. Zero-alloc `.inc` TCSS stylesheet emission
        let mut inc_buf = [0u8; 256];
        let n = tcss_emit_inc_rule("layer0_diff", base, evolved, &mut inc_buf).unwrap();
        let line = core::str::from_utf8(&inc_buf[..n]).unwrap();
        assert_eq!(
            line,
            "tcss_cascade8 layer0_diff, 1, 0, -1, 0, 0, 1, -1, 0, T_KEEP, T_KEEP, 0, 1, T_KEEP, T_KEEP, T_KEEP, T_KEEP\n"
        );
    }

    #[test]
    fn xdna24_spatial_array_breaks_1585_and_skips_zero_tiles() {
        assert!(core::mem::size_of::<XdnaArrayImage24>() <= 2048);

        // Build a 24-tile (4x6 Phoenix NPU) sparse ternary model (3,072 weights) with z >= 0.50:
        // - Tiles 0..6 (6 tiles): completely all-zero -> compile-time `skip_tile == true`
        // - Tiles 6..24 (18 active tiles): 4 of 16 blocks all-zero, remaining 12 blocks 50% sparse
        //   (4 non-zeros per 8 weights -> 48 non-zeros / 128 weights per active tile)
        // Total non-zeros = 18 * 48 = 864 / 3,072 => z = 71.875% (>= 50%!)
        let mut groups = [[Trit::Zero; 128]; 24];
        for tile_weights in groups.iter_mut().skip(6) {
            for b in 0..12 {
                let off = b * 8;
                tile_weights[off] = Trit::Pos;
                tile_weights[off + 3] = Trit::Pos;
                tile_weights[off + 5] = Trit::Pos;
                tile_weights[off + 6] = Trit::Neg;
            }
        }

        let img = compile_xdna24_image(&groups, 64);

        // Verify compile-time metadata and sub-1.585 bits/weight compression bound
        assert_eq!(img.skipped_tiles_count(), 6);
        // 3,072 presence bits + 864 sign bits = 3,936 bits (~1.281 bits/weight < 1.585!)
        assert_eq!(img.total_effective_bits(), 3072 + 18 * 48);
        assert!(img.total_effective_bits() * 1000 < 24 * 128 * 1585);

        // Verify even a tighter 50% zero density model (no all-zero tiles) beats 1.585 bits/weight
        let mut groups_z50 = [[Trit::Zero; 128]; 24];
        for tile in &mut groups_z50 {
            for b in 0..16 {
                let off = b * 8;
                tile[off] = Trit::Pos;
                tile[off + 2] = Trit::Neg;
                tile[off + 5] = Trit::Pos;
                tile[off + 7] = Trit::Neg;
            }
        }
        let img_z50 = compile_xdna24_image(&groups_z50, 32);
        assert_eq!(img_z50.skipped_tiles_count(), 0);
        // Exactly 1.500 bits/weight (4,608 bits / 3,072 weights < 1.585)
        assert_eq!(img_z50.total_effective_bits(), 4608);
        assert!(img_z50.total_effective_bits() * 1000 < 24 * 128 * 1585);

        // Prepare deterministic 128-lane activation vector
        let mut acts = [0i8; 128];
        for (i, a) in acts.iter_mut().enumerate() {
            *a = ((i as i32 % 15) - 7) as i8;
        }

        // All-zero tiles skip immediately with 0 ops (all 16 blocks skipped, dot = 0)
        for (t, tile) in img.tiles.iter().enumerate().take(6) {
            assert_eq!(tile.tile_id, t as u8);
            assert!(tile.skip_tile);
            assert_eq!(tile.max_residual_sq, 64);
            assert_eq!(tile.active_dwmip_patch, None);
            assert_eq!(execute_xdna24_tile(tile, &acts), (0, 16));
        }

        // Active tile: 4 zero blocks skipped, 12 active blocks match exact manual HRP WHT8 + ternary dot
        assert!(!img.tiles[6].skip_tile);
        let (dot_sum, skipped_blocks) = execute_xdna24_tile(&img.tiles[6], &acts);
        assert_eq!(skipped_blocks, 4);

        let mut expected_dot = 0i32;
        for b in 0..12 {
            let off = b * 8;
            let wht = hrp_wht8([
                acts[off] as i32,
                acts[off + 1] as i32,
                acts[off + 2] as i32,
                acts[off + 3] as i32,
                acts[off + 4] as i32,
                acts[off + 5] as i32,
                acts[off + 6] as i32,
                acts[off + 7] as i32,
            ]);
            // Weights in active block: +1 at lanes 0, 3, 5; -1 at lane 6
            expected_dot += wht[0] + wht[3] + wht[5] - wht[6];
        }
        assert_eq!(dot_sum, expected_dot);
    }
}
