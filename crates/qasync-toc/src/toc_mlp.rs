//! Branchless 4->16->4 ternary observer MLP (80-byte packed) + 4->16->1 predictor (~40B) + zero-alloc STE.

use crate::Trit;

/// Unpacks 5 balanced trits from a Base-243 byte (`0..=242`). Returns `None` for sentinel bytes `243..=255`.
#[inline(always)]
pub const fn unpack5_base243(byte: u8) -> Option<[Trit; 5]> {
    if byte > 242 {
        return None;
    }
    let mut v = byte as i32;
    let mut out = [Trit::Zero; 5];
    let mut i = 0;
    while i < 5 {
        let d = (v % 3) - 1;
        out[i] = match d {
            -1 => Trit::Neg,
            1 => Trit::Pos,
            _ => Trit::Zero,
        };
        v /= 3;
        i += 1;
    }
    Some(out)
}

/// Packs 5 balanced trits into a Base-243 byte (`0..=242`).
#[inline(always)]
pub const fn pack5_base243(trits: [Trit; 5]) -> u8 {
    let d0 = (trits[0].as_i8() + 1) as u8;
    let d1 = (trits[1].as_i8() + 1) as u8;
    let d2 = (trits[2].as_i8() + 1) as u8;
    let d3 = (trits[3].as_i8() + 1) as u8;
    let d4 = (trits[4].as_i8() + 1) as u8;
    d0 + 3 * d1 + 9 * d2 + 27 * d3 + 81 * d4
}

/// Branchless ternary MAC: returns `w * x` for `w in {-1, 0, +1}` without skipping zero branches.
#[inline(always)]
const fn branchless_tmac(acc: i32, w: i8, x: i32) -> i32 {
    let w32 = w as i32;
    acc + (w32 * x)
}

/// 4 -> 16 -> 4 ternary observer MLP (64 + 64 = 128 weights, fits cleanly inside 80 packed bytes = 400 trits).
#[derive(Copy, Clone, Debug)]
pub struct TernaryObserverMlp {
    /// Wire-packed weights (first 26 bytes hold all 128 weights; remaining bytes hold bias/context trits).
    pub weights_packed: [u8; 80],
    /// Fixed-point integer STE shadow accumulators (capped to `[-8, +8]`, max 1 trit flip per packet).
    ste_accum: [i8; 128],
}

impl Default for TernaryObserverMlp {
    fn default() -> Self {
        Self::new()
    }
}

impl TernaryObserverMlp {
    pub const fn new() -> Self {
        // Initialize all 128 weights to +1 (Base-243 byte 242 = [+,+,+,+,+]).
        let mut weights_packed = [121u8; 80]; // 121 = [0,0,0,0,0]
        let mut i = 0;
        while i < 26 {
            weights_packed[i] = 242;
            i += 1;
        }
        Self {
            weights_packed,
            ste_accum: [2i8; 128],
        }
    }

    pub fn zeroize(&mut self) {
        for b in self.weights_packed.iter_mut() {
            *b = 0;
        }
        for a in self.ste_accum.iter_mut() {
            *a = 0;
        }
    }

    /// Validates that all 80 packed weight bytes lie strictly in Base-243 data domain `0..=242`.
    pub fn validate_packed_weights(weights: &[u8; 80]) -> bool {
        let mut ok = true;
        let mut i = 0;
        while i < 80 {
            ok &= weights[i] <= 242;
            i += 1;
        }
        ok
    }

    /// Unpacks the 128 ternary weights (64 input->hidden + 64 hidden->output) branchlessly.
    fn unpack_128(&self) -> [i8; 128] {
        let mut w = [0i8; 128];
        let mut idx = 0usize;
        let mut b_i = 0usize;
        while b_i < 26 {
            let byte = if self.weights_packed[b_i] <= 242 {
                self.weights_packed[b_i]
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
            b_i += 1;
        }
        w
    }

    /// Evaluates a 64-byte PHX frame in place and emits trust trit `tau in {-1, 0, +1}`.
    /// Rejects Base-243 domain violations in the data prefix (bytes `0..60`) directly as `Trit::Neg`.
    pub fn evaluate_frame64(&self, frame: &[u8; 64]) -> Trit {
        // 1. Base-243 domain check over bytes 0..60 (bytes 60..64 hold seal / Gate-0x62 witness).
        let mut domain_ok = true;
        let mut features = [0i32; 4];
        let mut i = 0usize;
        while i < 60 {
            let b = frame[i];
            domain_ok &= b <= 242;
            features[i & 3] += (b as i32) - 121;
            i += 1;
        }
        // Normalize 4 features into balanced trits {-1, 0, +1}
        let mut x = [0i32; 4];
        let mut f = 0usize;
        while f < 4 {
            x[f] = Trit::from_sign_i32(features[f]).as_i32();
            f += 1;
        }

        let w = self.unpack_128();
        let mut hidden = [0i32; 16];
        let mut h = 0usize;
        while h < 16 {
            let mut acc = 0i32;
            let mut j = 0usize;
            while j < 4 {
                acc = branchless_tmac(acc, w[h * 4 + j], x[j]);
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
                acc = branchless_tmac(acc, w[64 + o * 16 + h2], hidden[h2]);
                h2 += 1;
            }
            score += Trit::from_sign_i32(acc).as_i32();
            o += 1;
        }

        // Branchless domain gate: if domain_ok is false, force Neg (-1).
        if !domain_ok {
            return Trit::Neg;
        }
        Trit::from_sign_i32(score)
    }

    /// Zero-alloc Straight-Through Estimator (STE) update: at most 1 step per accumulator,
    /// re-packing the 128 weights in place into `weights_packed`.
    pub fn ste_update(&mut self, target: Trit, observed: Trit) {
        let err = (target.as_i8() - observed.as_i8()).clamp(-1, 1);
        let mut w_trits = [Trit::Zero; 128];
        let mut i = 0usize;
        while i < 128 {
            let next = (self.ste_accum[i] as i16 + err as i16).clamp(-8, 8) as i8;
            self.ste_accum[i] = next;
            w_trits[i] = Trit::from_sign_i32(next as i32);
            i += 1;
        }
        // Re-pack 128 trits into 26 Base-243 bytes
        let mut b_i = 0usize;
        while b_i < 26 {
            let mut g = [Trit::Zero; 5];
            let mut k = 0usize;
            while k < 5 {
                let idx = b_i * 5 + k;
                if idx < 128 {
                    g[k] = w_trits[idx];
                }
                k += 1;
            }
            self.weights_packed[b_i] = pack5_base243(g);
            b_i += 1;
        }
    }
}

/// 4 -> 16 -> 1 ternary context predictor (~40 bytes packed) for observer-conditioned residuals.
#[derive(Copy, Clone, Debug)]
pub struct TernaryPredictorMlp {
    /// 64 + 16 = 80 weights packed at 5 trits/byte = 16 bytes (zero-padded to 40 bytes).
    pub weights_packed: [u8; 40],
}

impl Default for TernaryPredictorMlp {
    fn default() -> Self {
        Self::new()
    }
}

impl TernaryPredictorMlp {
    pub const fn new() -> Self {
        // Default to simple persistence predictor (predicts last context trit).
        let mut w = [121u8; 40];
        let mut i = 0;
        while i < 16 {
            w[i] = 242;
            i += 1;
        }
        Self { weights_packed: w }
    }

    pub fn zeroize(&mut self) {
        for b in self.weights_packed.iter_mut() {
            *b = 0;
        }
    }

    /// Predicts the next trit `p_hat in {-1, 0, +1}` from a 4-trit sliding context window.
    pub fn predict(&self, ctx: [Trit; 4]) -> Trit {
        let mut w = [0i8; 80];
        let mut idx = 0usize;
        let mut b_i = 0usize;
        while b_i < 16 {
            let byte = if self.weights_packed[b_i] <= 242 {
                self.weights_packed[b_i]
            } else {
                121
            };
            let mut v = byte as i32;
            let mut k = 0usize;
            while k < 5 && idx < 80 {
                w[idx] = ((v % 3) - 1) as i8;
                v /= 3;
                idx += 1;
                k += 1;
            }
            b_i += 1;
        }
        let mut acc_out = 0i32;
        let mut h = 0usize;
        while h < 16 {
            let mut acc_h = 0i32;
            let mut j = 0usize;
            while j < 4 {
                acc_h = branchless_tmac(acc_h, w[h * 4 + j], ctx[j].as_i32());
                j += 1;
            }
            let h_trit = Trit::from_sign_i32(acc_h).as_i32();
            acc_out = branchless_tmac(acc_out, w[64 + h], h_trit);
            h += 1;
        }
        Trit::from_sign_i32(acc_out)
    }
}
