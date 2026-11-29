//! Observer-conditioned ternary residual codec: RLE + 5-trits/byte Base-243 fallback (zero alloc).

use crate::toc_mlp::{pack5_base243, unpack5_base243, TernaryPredictorMlp};
use crate::Trit;

#[repr(u8)]
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum CodecMode {
    Pack5 = 0,
    RleZero = 1,
}

/// Computes balanced ternary residual `(t - p_hat) mod 3` mapped back into `{-1, 0, +1}`.
#[inline(always)]
pub const fn residual_sub(t: Trit, pred: Trit) -> Trit {
    let diff = t.as_i8() - pred.as_i8();
    match diff {
        0 => Trit::Zero,
        1 | -2 => Trit::Pos,
        -1 | 2 => Trit::Neg,
        _ => Trit::Zero,
    }
}

/// Reconstructs original trit `(r + p_hat) mod 3` in `{-1, 0, +1}` (exact inverse of `residual_sub`).
#[inline(always)]
pub const fn residual_add(res: Trit, pred: Trit) -> Trit {
    let sum = res.as_i8() + pred.as_i8();
    match sum {
        0 => Trit::Zero,
        1 | -2 => Trit::Pos,
        -1 | 2 => Trit::Neg,
        _ => Trit::Zero,
    }
}

/// Encodes `input` trits into `out` using observer-conditioned residuals, choosing RLE or Pack5
/// whichever produces fewer bytes. Returns `(mode, bytes_written)`.
pub fn encode_residuals(
    predictor: &TernaryPredictorMlp,
    input: &[Trit],
    out: &mut [u8],
) -> Option<(CodecMode, usize)> {
    // 1. Compute residuals into a fixed stack buffer (capped at 512 trits per frame).
    if input.len() > 512 {
        return None;
    }
    let mut res = [Trit::Zero; 512];
    let mut ctx = [Trit::Zero; 4];
    let mut i = 0usize;
    while i < input.len() {
        let p_hat = predictor.predict(ctx);
        res[i] = residual_sub(input[i], p_hat);
        ctx[0] = ctx[1];
        ctx[1] = ctx[2];
        ctx[2] = ctx[3];
        ctx[3] = input[i];
        i += 1;
    }

    // 2. Try RLE for zero-residual runs:
    //    - byte 0..=127 => run of (b + 1) Zero residuals
    //    - byte 0x80 => single Neg residual
    //    - byte 0x81 => single Pos residual
    let mut rle_buf = [0u8; 512];
    let mut rle_len = 0usize;
    let mut idx = 0usize;
    while idx < input.len() {
        if res[idx] == Trit::Zero {
            let mut run = 0usize;
            while idx + run < input.len() && res[idx + run] == Trit::Zero && run < 128 {
                run += 1;
            }
            if rle_len < rle_buf.len() {
                rle_buf[rle_len] = (run - 1) as u8;
                rle_len += 1;
            } else {
                rle_len = usize::MAX;
                break;
            }
            idx += run;
        } else {
            if rle_len < rle_buf.len() {
                rle_buf[rle_len] = if res[idx] == Trit::Neg { 0x80 } else { 0x81 };
                rle_len += 1;
            } else {
                rle_len = usize::MAX;
                break;
            }
            idx += 1;
        }
    }

    let pack5_len = input.len().div_ceil(5);
    if rle_len < pack5_len && rle_len <= out.len() {
        out[..rle_len].copy_from_slice(&rle_buf[..rle_len]);
        return Some((CodecMode::RleZero, rle_len));
    }

    if pack5_len > out.len() {
        return None;
    }
    let mut b_i = 0usize;
    while b_i < pack5_len {
        let mut g = [Trit::Zero; 5];
        let mut k = 0usize;
        while k < 5 {
            let pos = b_i * 5 + k;
            if pos < input.len() {
                g[k] = res[pos];
            }
            k += 1;
        }
        out[b_i] = pack5_base243(g);
        b_i += 1;
    }
    Some((CodecMode::Pack5, pack5_len))
}

/// Decodes `expected_trits` from `encoded` using the same predictor, restoring exact trits.
pub fn decode_residuals(
    predictor: &TernaryPredictorMlp,
    mode: CodecMode,
    encoded: &[u8],
    expected_trits: usize,
    out: &mut [Trit],
) -> Option<usize> {
    if expected_trits > out.len() || expected_trits > 512 {
        return None;
    }
    let mut res = [Trit::Zero; 512];
    let mut produced = 0usize;

    match mode {
        CodecMode::RleZero => {
            for &b in encoded {
                if b <= 127 {
                    let run = (b as usize) + 1;
                    let mut r = 0;
                    while r < run && produced < expected_trits {
                        res[produced] = Trit::Zero;
                        produced += 1;
                        r += 1;
                    }
                } else if b == 0x80 {
                    if produced >= expected_trits {
                        return None;
                    }
                    res[produced] = Trit::Neg;
                    produced += 1;
                } else if b == 0x81 {
                    if produced >= expected_trits {
                        return None;
                    }
                    res[produced] = Trit::Pos;
                    produced += 1;
                } else {
                    return None;
                }
            }
        }
        CodecMode::Pack5 => {
            for &b in encoded {
                let g = unpack5_base243(b)?;
                let mut k = 0usize;
                while k < 5 && produced < expected_trits {
                    res[produced] = g[k];
                    produced += 1;
                    k += 1;
                }
            }
        }
    }

    if produced != expected_trits {
        return None;
    }

    let mut ctx = [Trit::Zero; 4];
    let mut i = 0usize;
    while i < expected_trits {
        let p_hat = predictor.predict(ctx);
        let t = residual_add(res[i], p_hat);
        out[i] = t;
        ctx[0] = ctx[1];
        ctx[1] = ctx[2];
        ctx[2] = ctx[3];
        ctx[3] = t;
        i += 1;
    }
    Some(expected_trits)
}
