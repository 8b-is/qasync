use qasync_wire::wire_codec::{pack5_base243, triad_decode, unpack5_base243, Observer80B};
use qasync_wire::wire_frame::{
    decode_native_ternary, encode_native_ternary, stateless_ssp_lif_step, NativeMarker, SspTrailer,
};
use qasync_wire::wire_trident::{compile_xdna24_image, execute_xdna24_tile};
use qasync_wire::Trit;

#[test]
fn native_ternary_malformed_truncated_and_fuzz_negative() {
    let mut out = [Trit::Zero; 16];

    // 1. Empty and truncated frames without a terminating unary escape must fail closed.
    assert_eq!(decode_native_ternary(&[], &mut out), None);
    assert_eq!(decode_native_ternary(&[0xFF], &mut out), None);
    assert_eq!(decode_native_ternary(&[0x55, 0xAA, 0xFF], &mut out), None);

    // 2. Truncated unary escape (`00` followed by 1s until EOF, never seeing terminating `0`).
    assert_eq!(decode_native_ternary(&[0x3F], &mut out), None);
    assert_eq!(decode_native_ternary(&[0x3F, 0xFF], &mut out), None);

    // 3. Invalid / overlong unary hierarchy depths (k = 3, 4, >4):
    //    `00 1110 00` = 0x38 (k=3), `00 1111 00` = 0x3C (k=4), `00 1111 10` = 0x3E (k=5).
    assert_eq!(decode_native_ternary(&[0x38], &mut out), None);
    assert_eq!(decode_native_ternary(&[0x3C], &mut out), None);
    assert_eq!(decode_native_ternary(&[0x3E], &mut out), None);

    // 4. Undersized decode/encode buffers must return None without panicking.
    let payload = [Trit::Pos, Trit::Neg, Trit::Zero, Trit::Pos];
    let mut tiny_enc = [0u8; 1];
    assert_eq!(
        encode_native_ternary(&payload, NativeMarker::BurstEnd, &mut tiny_enc),
        None
    );
    let mut enc = [0u8; 8];
    let enc_len = encode_native_ternary(&payload, NativeMarker::BurstEnd, &mut enc)
        .expect("encode into sufficient buffer");
    let mut tiny_dec = [Trit::Zero; 3];
    assert_eq!(decode_native_ternary(&enc[..enc_len], &mut tiny_dec), None);

    // 5. Deterministic fuzz sweep over all 256 single-byte frames and 128 xorshift64 4-byte frames:
    //    decoder must never panic and every accepted frame must round-trip cleanly.
    for b in 0u8..=255 {
        if let Some((n, marker)) = decode_native_ternary(&[b], &mut out) {
            assert!(n <= 4);
            let mut re_enc = [0u8; 8];
            let re_len = encode_native_ternary(&out[..n], marker, &mut re_enc)
                .expect("re-encode accepted frame");
            let mut re_dec = [Trit::Zero; 16];
            let (n2, m2) =
                decode_native_ternary(&re_enc[..re_len], &mut re_dec).expect("re-decode");
            assert_eq!((n2, m2), (n, marker));
            assert_eq!(&re_dec[..n2], &out[..n]);
        }
    }

    let mut state = 0x9E37_79B9_7F4A_7C15u64;
    for _ in 0..128 {
        state ^= state << 13;
        state ^= state >> 7;
        state ^= state << 17;
        let frame = [
            (state & 0xFF) as u8,
            ((state >> 8) & 0xFF) as u8,
            ((state >> 16) & 0xFF) as u8,
            ((state >> 24) & 0xFF) as u8,
        ];
        if let Some((n, marker)) = decode_native_ternary(&frame, &mut out) {
            let mut re_enc = [0u8; 16];
            let re_len = encode_native_ternary(&out[..n], marker, &mut re_enc)
                .expect("re-encode fuzzed frame");
            let mut re_dec = [Trit::Zero; 16];
            let (n2, m2) =
                decode_native_ternary(&re_enc[..re_len], &mut re_dec).expect("re-decode fuzzed");
            assert_eq!((n2, m2), (n, marker));
            assert_eq!(&re_dec[..n2], &out[..n]);
        }
    }
}

#[test]
fn ssp_trailer_and_base243_sentinel_negative_bounds() {
    // 1. SspTrailer::pack must clamp out-of-range i8 potentials into signed 4-bit [-8, +7].
    let clamped = SspTrailer::pack([i8::MIN, -9, 8, i8::MAX]);
    assert_eq!(clamped.unpack(), [-8, -8, 7, 7]);

    // 2. Extreme raw trailer nibbles (`-8`, `+7`, `-1`, `0`) under saturated headers must stay bounded.
    let extreme_trailers = [
        SspTrailer {
            bytes: [0x00, 0x00],
        },
        SspTrailer {
            bytes: [0x88, 0x88],
        }, // [-8, -8, -8, -8]
        SspTrailer {
            bytes: [0x77, 0x77],
        }, // [+7, +7, +7, +7]
        SspTrailer {
            bytes: [0xFF, 0xFF],
        }, // [-1, -1, -1, -1]
    ];
    for &hdr in &[&[0u8; 64], &[0xFFu8; 64], &[121u8; 64]] {
        for &tr in &extreme_trailers {
            let mut cur = tr;
            for _ in 0..8 {
                let (_tau, next) = stateless_ssp_lif_step(hdr, cur);
                for v in next.unpack() {
                    assert!((-8..=7).contains(&v));
                }
                cur = next;
            }
        }
    }

    // 3. Base-243 exhaustive valid range (0..=242) vs invalid sentinel bytes (243..=255).
    for b in 0u8..=242 {
        let trits = unpack5_base243(b).expect("valid Base-243 byte");
        assert_eq!(pack5_base243(trits), b);
    }
    for sentinel in 243u8..=255 {
        assert_eq!(unpack5_base243(sentinel), None);
    }

    // 4. triad_decode must reject Base-243 sentinels, malformed RLE tags, overflows, and truncations.
    let obs = Observer80B::new_uniform_pos();
    for sentinel in 243u8..=255 {
        let bad_pack5 = [0u8, sentinel];
        assert_eq!(triad_decode::<10>(&obs, false, &bad_pack5), None);
    }
    // Truncated Pack5 (1 byte = 5 trits < 10)
    assert_eq!(triad_decode::<10>(&obs, false, &[121u8]), None);
    // Invalid RLE event tag 0b11
    assert_eq!(triad_decode::<10>(&obs, true, &[0x03]), None);
    // RLE run overflow (run = 16 > N = 10)
    assert_eq!(triad_decode::<10>(&obs, true, &[16u8 << 2]), None);
    // Truncated RLE (only 4 zeros produced < 10)
    assert_eq!(triad_decode::<10>(&obs, true, &[4u8 << 2]), None);
}

#[test]
fn xdna24_all_zero_vs_saturation_edge_cases() {
    let acts_min = [i8::MIN; 128];
    let acts_max = [i8::MAX; 128];
    let mut acts_alt = [0i8; 128];
    for (i, a) in acts_alt.iter_mut().enumerate() {
        *a = if (i & 1) == 0 { i8::MAX } else { i8::MIN };
    }

    // 1. All-zero 24-tile image: 24/24 tiles skipped, 1.000 bits/weight, 0 ops on extreme inputs.
    let zero_groups = [[Trit::Zero; 128]; 24];
    let zero_img = compile_xdna24_image(&zero_groups, 0);
    assert_eq!(zero_img.skipped_tiles_count(), 24);
    assert_eq!(zero_img.total_effective_bits(), 24 * 128);
    for tile in &zero_img.tiles {
        assert!(tile.skip_tile);
        assert_eq!(execute_xdna24_tile(tile, &acts_min), (0, 16));
        assert_eq!(execute_xdna24_tile(tile, &acts_max), (0, 16));
        assert_eq!(execute_xdna24_tile(tile, &acts_alt), (0, 16));
    }

    // 2. Dense all-Pos and all-Neg saturation: 0/24 tiles skipped, 2.000 bits/weight,
    //    exact WHT8 dot sums without overflow (`WHT8([c; 8]) = [8*c, 0, ..., 0]` => 16 * ±8*c = ±128*c).
    let pos_groups = [[Trit::Pos; 128]; 24];
    let pos_img = compile_xdna24_image(&pos_groups, u64::MAX);
    assert_eq!(pos_img.skipped_tiles_count(), 0);
    assert_eq!(pos_img.total_effective_bits(), 24 * 128 * 2);
    for tile in &pos_img.tiles {
        assert!(!tile.skip_tile);
        assert_eq!(execute_xdna24_tile(tile, &acts_min), (128 * (-128), 0));
        assert_eq!(execute_xdna24_tile(tile, &acts_max), (128 * 127, 0));
        // Alternating [127, -128, ...]: WHT8 = [-4, 1020, 0, 0, 0, 0, 0, 0] => sum = 1016 per block
        assert_eq!(execute_xdna24_tile(tile, &acts_alt), (16 * 1016, 0));
    }

    let neg_groups = [[Trit::Neg; 128]; 24];
    let neg_img = compile_xdna24_image(&neg_groups, u64::MAX);
    assert_eq!(neg_img.skipped_tiles_count(), 0);
    assert_eq!(neg_img.total_effective_bits(), 24 * 128 * 2);
    for tile in &neg_img.tiles {
        assert!(!tile.skip_tile);
        assert_eq!(execute_xdna24_tile(tile, &acts_min), (-128 * (-128), 0));
        assert_eq!(execute_xdna24_tile(tile, &acts_max), (-128 * 127, 0));
        assert_eq!(execute_xdna24_tile(tile, &acts_alt), (-16 * 1016, 0));
    }
}
