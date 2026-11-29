#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

//! Zero-float integer throughput benchmark harness for `qasync-wire` kernels.
//! Run with: `cargo run --release -p qasync-wire --example trident_bench`

use std::hint::black_box;
use std::time::Instant;

use qasync_wire::wire_codec::{triad_decode, triad_encode, Observer80B};
use qasync_wire::wire_frame::{
    decode_native_ternary, encode_native_ternary, stateless_ssp_lif_step, NativeMarker, SspTrailer,
};
use qasync_wire::wire_tarpit::{step_maze_guardian, TarpitAction, TarpitCursor};
use qasync_wire::wire_trident::{compile_xdna24_image, execute_xdna24_tile, XdnaArrayImage24};
use qasync_wire::Trit;

const fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a
}

fn ops_per_sec(ops: u128, elapsed_ns: u128) -> u128 {
    let ns = elapsed_ns.max(1);
    ops.saturating_mul(1_000_000_000) / ns
}

/// Returns `(whole_ns, hundredths_ns)` using pure integer arithmetic.
fn ns_per_op_x100(ops: u128, elapsed_ns: u128) -> (u128, u128) {
    let ops = ops.max(1);
    let scaled = elapsed_ns.saturating_mul(100) / ops;
    (scaled / 100, scaled % 100)
}

fn main() {
    println!("=== qasync-wire TRIDENT-D / Wire Kernel Benchmark (FP_OPS = 0, --release) ===");

    // -------------------------------------------------------------------------
    // 1. NativeTernary self-delimiting encode/decode (64 trits, zero length field)
    // -------------------------------------------------------------------------
    {
        const N: usize = 64;
        const ITERS: u64 = 500_000;
        let mut src = [Trit::Zero; N];
        for (i, slot) in src.iter_mut().enumerate() {
            *slot = match i % 3 {
                0 => Trit::Pos,
                1 => Trit::Zero,
                _ => Trit::Neg,
            };
        }
        let mut wire = [0u8; 32];
        let mut decoded = [Trit::Zero; N];

        let t0 = Instant::now();
        let mut acc = 0usize;
        for _ in 0..ITERS {
            let n = encode_native_ternary(black_box(&src), NativeMarker::CapsuleEnd, &mut wire)
                .unwrap();
            let (cnt, _marker) =
                decode_native_ternary(black_box(&wire[..n]), &mut decoded).unwrap();
            acc = acc.wrapping_add(cnt);
        }
        let elapsed_ns = t0.elapsed().as_nanos();
        black_box(acc);

        let rate = ops_per_sec(ITERS as u128, elapsed_ns);
        let (ns_w, ns_f) = ns_per_op_x100(ITERS as u128, elapsed_ns);
        println!(
            "[1] NativeTernary encode+decode (64 trits): {:>12} ops/sec | {}.{:02} ns/op",
            rate, ns_w, ns_f
        );
    }

    // -------------------------------------------------------------------------
    // 2. SspTrailer stateless LIF step (flows/sec, 0 per-flow router state)
    // -------------------------------------------------------------------------
    {
        const ITERS: u64 = 2_000_000;
        let mut header64 = [121u8; 64];
        for (i, b) in header64.iter_mut().enumerate() {
            *b = ((i * 7 + 40) % 243) as u8;
        }
        let mut trailer = SspTrailer::pack([1, -2, 3, -1]);

        let t0 = Instant::now();
        let mut spike_acc = 0i32;
        for i in 0..ITERS {
            header64[(i as usize) & 63] = (((i as usize) * 13) % 243) as u8;
            let (tau, next) = stateless_ssp_lif_step(black_box(&header64), black_box(trailer));
            trailer = next;
            spike_acc = spike_acc.wrapping_add(tau.as_i32());
        }
        let elapsed_ns = t0.elapsed().as_nanos();
        black_box((spike_acc, trailer));

        let rate = ops_per_sec(ITERS as u128, elapsed_ns);
        let (ns_w, ns_f) = ns_per_op_x100(ITERS as u128, elapsed_ns);
        println!(
            "[2] SspTrailer stateless LIF step         : {:>12} flows/sec | {}.{:02} ns/flow",
            rate, ns_w, ns_f
        );
    }

    // -------------------------------------------------------------------------
    // 3. TRIAD-on-the-wire encode/decode (`bits/trit` as exact integer `num/den`)
    // -------------------------------------------------------------------------
    {
        const N: usize = 128;
        const ITERS: u64 = 200_000;
        let obs = Observer80B::new_uniform_pos();
        // Realistic smooth/correlated 128-trit packet trace (piecewise-constant regimes + anomalies)
        let mut signal = [Trit::Pos; N];
        for t in signal.iter_mut().skip(64) {
            *t = Trit::Zero;
        }
        signal[17] = Trit::Zero;
        signal[42] = Trit::Neg;
        signal[91] = Trit::Pos;
        signal[115] = Trit::Neg;

        let mut encoded = [0u8; N];
        let (used_rle, enc_bytes) = triad_encode(&obs, &signal, &mut encoded).unwrap();
        let check: [Trit; N] = triad_decode(&obs, used_rle, &encoded[..enc_bytes]).unwrap();
        assert_eq!(check, signal);
        let bits_num = (enc_bytes as u128) * 8;
        let bits_den = N as u128;
        let g = gcd_u128(bits_num, bits_den);
        let red_num = bits_num / g;
        let red_den = bits_den / g;
        let mbt = (bits_num * 1000) / bits_den;

        let t0 = Instant::now();
        let mut acc = 0usize;
        for _ in 0..ITERS {
            let (rle, n) = triad_encode(black_box(&obs), black_box(&signal), &mut encoded).unwrap();
            let dec: [Trit; N] =
                triad_decode(black_box(&obs), rle, black_box(&encoded[..n])).unwrap();
            acc = acc.wrapping_add(dec[0].as_i8() as usize);
        }
        let elapsed_ns = t0.elapsed().as_nanos();
        black_box(acc);

        let rate = ops_per_sec(ITERS as u128, elapsed_ns);
        let (ns_w, ns_f) = ns_per_op_x100(ITERS as u128, elapsed_ns);
        println!(
            "[3] TRIAD-on-the-wire encode+decode (128t): {:>12} ops/sec | {}.{:02} ns/op | bits/trit = {}/{} ({}.{:03}, rle={})",
            rate,
            ns_w,
            ns_f,
            red_num,
            red_den,
            mbt / 1000,
            mbt % 1000,
            used_rle
        );
    }

    // -------------------------------------------------------------------------
    // 4. TRIDENT-D 24-tile XdnaArrayImage24 (HRP wht8 + TPCP BITCOS + zero-skip)
    // -------------------------------------------------------------------------
    {
        const ITERS: u64 = 500_000;
        const TRITS_PER_IMAGE: u128 = 24 * 128; // 3,072 trits per 4x6 Phoenix NPU pass

        // Sparse 24-tile model (z >= 0.50): 6 all-zero tiles (0-op skip) + 18 sparse active tiles
        let mut groups = [[Trit::Zero; 128]; 24];
        for tile in groups.iter_mut().skip(6) {
            for b in 0..12 {
                let off = b * 8;
                tile[off] = Trit::Pos;
                tile[off + 3] = Trit::Pos;
                tile[off + 5] = Trit::Pos;
                tile[off + 6] = Trit::Neg;
            }
        }
        let img = compile_xdna24_image(&groups, 64);
        let eff_bits = img.total_effective_bits() as u128;
        let mbw = (eff_bits * 1000) / TRITS_PER_IMAGE;

        let mut acts = [0i8; 128];
        for (i, a) in acts.iter_mut().enumerate() {
            *a = ((i as i32 * 5) % 25 - 12) as i8;
        }

        let t0 = Instant::now();
        let mut dot_acc = 0i32;
        let mut skipped_blocks_last = 0u32;
        for _ in 0..ITERS {
            let mut skipped_pass = 0u32;
            for tile in &img.tiles {
                let (dot, sk) = execute_xdna24_tile(black_box(tile), black_box(&acts));
                dot_acc = dot_acc.wrapping_add(dot);
                skipped_pass += sk;
            }
            skipped_blocks_last = skipped_pass;
        }
        let elapsed_ns = t0.elapsed().as_nanos().max(1);
        black_box(dot_acc);

        let passes_per_sec = ops_per_sec(ITERS as u128, elapsed_ns);
        let (ns_w, ns_f) = ns_per_op_x100(ITERS as u128, elapsed_ns);
        // Mtrits/sec = (ITERS * 3072 trits) / (elapsed_ns * 1e-9 s) / 1e6 = ITERS * 3072 * 1000 / elapsed_ns
        let mtrits_per_sec = (ITERS as u128)
            .saturating_mul(TRITS_PER_IMAGE)
            .saturating_mul(1_000)
            / elapsed_ns;
        println!(
            "[4] TRIDENT-D 24-tile XdnaArrayImage24    : {:>12} Mtrits/sec | {:>9} passes/sec | {}.{:02} ns/pass | {}/{} ({}.{:03} b/w, {}B, skipped_blks={}/384, skipped_tiles={}/24)",
            mtrits_per_sec,
            passes_per_sec,
            ns_w,
            ns_f,
            eff_bits,
            TRITS_PER_IMAGE,
            mbw / 1000,
            mbw % 1000,
            core::mem::size_of::<XdnaArrayImage24>(),
            skipped_blocks_last,
            img.skipped_tiles_count()
        );
    }

    // -------------------------------------------------------------------------
    // 5. TQMG step_maze_guardian (`rooms/sec`, bounded `mod 108` exit)
    // -------------------------------------------------------------------------
    {
        const ITERS: u64 = 1_000_000;
        let flow_seed = 0x8B15_6262_DEAD_BEEFu64;
        let mut cursor = TarpitCursor::default();
        let mut checksum = 0u64;

        let t0 = Instant::now();
        for i in 0..ITERS {
            match step_maze_guardian(
                true,
                Trit::Neg,
                black_box(flow_seed),
                black_box(cursor),
                (i & 0xFF) as u8,
            ) {
                TarpitAction::ServeMazeTile {
                    tile,
                    next_cursor,
                    backoff_ticks,
                } => {
                    checksum = checksum
                        .wrapping_add(tile.ascii_grid[9] as u64)
                        .wrapping_add(backoff_ticks as u64);
                    cursor = next_cursor;
                }
                TarpitAction::HardDropExitReached | TarpitAction::BypassBenign => {
                    cursor = TarpitCursor::default();
                }
            }
        }
        let elapsed_ns = t0.elapsed().as_nanos();
        black_box(checksum);

        let rate = ops_per_sec(ITERS as u128, elapsed_ns);
        let (ns_w, ns_f) = ns_per_op_x100(ITERS as u128, elapsed_ns);
        println!(
            "[5] TQMG step_maze_guardian (mod 108)     : {:>12} rooms/sec | {}.{:02} ns/room",
            rate, ns_w, ns_f
        );
    }
}
