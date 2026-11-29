//! TRIAD-on-the-wire: FROZEN balanced-ternary lifting transform + 80-byte branchless ternary
//! observer entropy predictor + RLE / Pack5 residual coder (zero floats, zero alloc).

use crate::Trit;

#[inline(always)]
pub const fn pack5_base243(trits: [Trit; 5]) -> u8 {
    let d0 = (trits[0].as_i8() + 1) as u8;
    let d1 = (trits[1].as_i8() + 1) as u8;
    let d2 = (trits[2].as_i8() + 1) as u8;
    let d3 = (trits[3].as_i8() + 1) as u8;
    let d4 = (trits[4].as_i8() + 1) as u8;
    d0 + 3 * d1 + 9 * d2 + 27 * d3 + 81 * d4
}

#[inline(always)]
pub const fn unpack5_base243(byte: u8) -> Option<[Trit; 5]> {
    if byte > 242 {
        return None;
    }
    let mut v = byte as i32;
    let mut out = [Trit::Zero; 5];
    let mut i = 0;
    while i < 5 {
        out[i] = match (v % 3) - 1 {
            -1 => Trit::Neg,
            1 => Trit::Pos,
            _ => Trit::Zero,
        };
        v /= 3;
        i += 1;
    }
    Some(out)
}

#[inline(always)]
const fn trit_sub_mod3(a: Trit, b: Trit) -> Trit {
    match a.as_i8() - b.as_i8() {
        0 => Trit::Zero,
        1 | -2 => Trit::Pos,
        -1 | 2 => Trit::Neg,
        _ => Trit::Zero,
    }
}

#[inline(always)]
const fn trit_add_mod3(a: Trit, b: Trit) -> Trit {
    match a.as_i8() + b.as_i8() {
        0 => Trit::Zero,
        1 | -2 => Trit::Pos,
        -1 | 2 => Trit::Neg,
        _ => Trit::Zero,
    }
}

/// Fixed classical balanced-ternary Haar-like lifting transform (TRIAD frozen transform):
/// Splits even/odd pairs into `(approx = even, detail = (odd - even) mod 3)`.
/// Perfectly reversible in integer arithmetic with ZERO learned transform parameters.
pub fn triad_lifting_forward<const N: usize>(input: &[Trit; N]) -> [Trit; N] {
    let mut out = [Trit::Zero; N];
    let pairs = N / 2;
    let mut i = 0usize;
    while i < pairs {
        let even = input[2 * i];
        let odd = input[2 * i + 1];
        out[i] = even;
        out[pairs + i] = trit_sub_mod3(odd, even);
        i += 1;
    }
    if N % 2 == 1 {
        out[N - 1] = input[N - 1];
    }
    out
}

/// Exact inverse of `triad_lifting_forward`.
pub fn triad_lifting_inverse<const N: usize>(coeffs: &[Trit; N]) -> [Trit; N] {
    let mut out = [Trit::Zero; N];
    let pairs = N / 2;
    let mut i = 0usize;
    while i < pairs {
        let even = coeffs[i];
        let detail = coeffs[pairs + i];
        out[2 * i] = even;
        out[2 * i + 1] = trit_add_mod3(detail, even);
        i += 1;
    }
    if N % 2 == 1 {
        out[N - 1] = coeffs[N - 1];
    }
    out
}

/// Branchless 80-byte ternary observer (`4->16->4` / `4->16->1` packed at 5 trits/byte).
#[derive(Copy, Clone, Debug)]
pub struct Observer80B {
    pub weights_packed: [u8; 80],
}

impl Observer80B {
    pub const fn new_uniform_pos() -> Self {
        let mut w = [121u8; 80];
        let mut i = 0;
        while i < 26 {
            w[i] = 242;
            i += 1;
        }
        Self { weights_packed: w }
    }

    pub const fn from_packed(weights_packed: [u8; 80]) -> Self {
        Self { weights_packed }
    }

    /// Branchless ternary MAC over 4-trit input -> `4->16->4` trust trit `tau`.
    pub fn classify_frame64(&self, frame: &[u8; 64]) -> Trit {
        let mut domain_ok = true;
        let mut feat = [0i32; 4];
        let mut i = 0usize;
        while i < 60 {
            let b = frame[i];
            domain_ok &= b <= 242;
            feat[i & 3] += (b as i32) - 121;
            i += 1;
        }
        let x = [
            Trit::from_sign_i32(feat[0]).as_i32(),
            Trit::from_sign_i32(feat[1]).as_i32(),
            Trit::from_sign_i32(feat[2]).as_i32(),
            Trit::from_sign_i32(feat[3]).as_i32(),
        ];

        let mut w = [0i8; 128];
        let mut idx = 0usize;
        let mut bi = 0usize;
        while bi < 26 {
            let byte = if self.weights_packed[bi] <= 242 {
                self.weights_packed[bi]
            } else {
                121
            };
            let mut v = byte as i32;
            let mut k = 0usize;
            while k < 5 && idx < 128 {
                w[idx] = ((v % 3) - 1) as i8;
                v /= 3;
                idx += 1;
                k += 1;
            }
            bi += 1;
        }

        let mut hidden = [0i32; 16];
        let mut h = 0usize;
        while h < 16 {
            let mut acc = 0i32;
            let mut j = 0usize;
            while j < 4 {
                acc += (w[h * 4 + j] as i32) * x[j];
                j += 1;
            }
            hidden[h] = Trit::from_sign_i32(acc).as_i32();
            h += 1;
        }

        let mut score = 0i32;
        let mut o = 0usize;
        while o < 4 {
            let mut acc = 0i32;
            let mut h2 = 0usize;
            while h2 < 16 {
                acc += (w[64 + o * 16 + h2] as i32) * hidden[h2];
                h2 += 1;
            }
            score += Trit::from_sign_i32(acc).as_i32();
            o += 1;
        }

        if !domain_ok {
            return Trit::Neg;
        }
        Trit::from_sign_i32(score)
    }

    /// `4->16->1` residual predictor used strictly as the learned entropy model on TRIAD coefficients.
    pub fn predict_next_trit(&self, ctx: [Trit; 4]) -> Trit {
        // Use bytes 26..42 (80 trits = 64 + 16) for the predictor weights; fallback to persistence if neutral.
        let mut w = [0i8; 80];
        let mut non_zero = false;
        let mut idx = 0usize;
        let mut bi = 0usize;
        while bi < 16 {
            let raw = self.weights_packed[26 + bi];
            let byte = if raw <= 242 { raw } else { 121 };
            let mut v = byte as i32;
            let mut k = 0usize;
            while k < 5 && idx < 80 {
                let t = ((v % 3) - 1) as i8;
                non_zero |= t != 0;
                w[idx] = t;
                v /= 3;
                idx += 1;
                k += 1;
            }
            bi += 1;
        }
        if !non_zero {
            return ctx[3];
        }
        let mut acc_out = 0i32;
        let mut h = 0usize;
        while h < 16 {
            let mut acc_h = 0i32;
            let mut j = 0usize;
            while j < 4 {
                acc_h += (w[h * 4 + j] as i32) * ctx[j].as_i32();
                j += 1;
            }
            acc_out += (w[64 + h] as i32) * Trit::from_sign_i32(acc_h).as_i32();
            h += 1;
        }
        Trit::from_sign_i32(acc_out)
    }
}

/// Encodes TRIAD-lifted coefficients via observer-predicted residuals + RLE (with Pack5 fallback).
/// Returns `(used_rle, bytes_written)`.
pub fn triad_encode<const N: usize>(
    obs: &Observer80B,
    input: &[Trit; N],
    out: &mut [u8],
) -> Option<(bool, usize)> {
    let lifted = triad_lifting_forward(input);
    let mut res = [Trit::Zero; N];
    let mut ctx = [Trit::Zero; 4];
    let mut i = 0usize;
    while i < N {
        let p = obs.predict_next_trit(ctx);
        res[i] = trit_sub_mod3(lifted[i], p);
        ctx[0] = ctx[1];
        ctx[1] = ctx[2];
        ctx[2] = ctx[3];
        ctx[3] = lifted[i];
        i += 1;
    }

    // Compact zero-run + residual-event RLE:
    // Each byte packs `(zero_run: 6 bits in 0..=63) << 2 | event(00=zero_only, 01=Neg, 10=Pos)`.
    let mut rle = [0u8; N];
    let mut rle_len = 0usize;
    let mut idx = 0usize;
    while idx < N {
        let mut run = 0usize;
        while idx + run < N && res[idx + run] == Trit::Zero && run < 63 {
            run += 1;
        }
        idx += run;
        let ev: u8 = if idx < N && res[idx] != Trit::Zero {
            let tag = if res[idx] == Trit::Neg { 1 } else { 2 };
            idx += 1;
            tag
        } else {
            0
        };
        if rle_len < N {
            rle[rle_len] = ((run as u8) << 2) | ev;
            rle_len += 1;
        } else {
            rle_len = usize::MAX;
            break;
        }
    }

    let pack5_len = N.div_ceil(5);
    if rle_len < pack5_len && rle_len <= out.len() {
        out[..rle_len].copy_from_slice(&rle[..rle_len]);
        return Some((true, rle_len));
    }
    if pack5_len > out.len() {
        return None;
    }
    let mut bi = 0usize;
    while bi < pack5_len {
        let mut g = [Trit::Zero; 5];
        let mut k = 0usize;
        while k < 5 {
            if bi * 5 + k < N {
                g[k] = res[bi * 5 + k];
            }
            k += 1;
        }
        out[bi] = pack5_base243(g);
        bi += 1;
    }
    Some((false, pack5_len))
}

/// Exact inverse of `triad_encode`.
pub fn triad_decode<const N: usize>(
    obs: &Observer80B,
    used_rle: bool,
    encoded: &[u8],
) -> Option<[Trit; N]> {
    let mut res = [Trit::Zero; N];
    let mut produced = 0usize;
    if used_rle {
        for &b in encoded {
            let run = (b >> 2) as usize;
            let ev = b & 0b11;
            let mut r = 0usize;
            while r < run {
                if produced >= N {
                    return None;
                }
                res[produced] = Trit::Zero;
                produced += 1;
                r += 1;
            }
            match ev {
                0 => {}
                1 => {
                    if produced >= N {
                        return None;
                    }
                    res[produced] = Trit::Neg;
                    produced += 1;
                }
                2 => {
                    if produced >= N {
                        return None;
                    }
                    res[produced] = Trit::Pos;
                    produced += 1;
                }
                _ => return None,
            }
        }
    } else {
        for &b in encoded {
            let g = unpack5_base243(b)?;
            let mut k = 0usize;
            while k < 5 && produced < N {
                res[produced] = g[k];
                produced += 1;
                k += 1;
            }
        }
    }
    if produced != N {
        return None;
    }
    let mut lifted = [Trit::Zero; N];
    let mut ctx = [Trit::Zero; 4];
    let mut i = 0usize;
    while i < N {
        let p = obs.predict_next_trit(ctx);
        let c = trit_add_mod3(res[i], p);
        lifted[i] = c;
        ctx[0] = ctx[1];
        ctx[1] = ctx[2];
        ctx[2] = ctx[3];
        ctx[3] = c;
        i += 1;
    }
    Some(triad_lifting_inverse(&lifted))
}
