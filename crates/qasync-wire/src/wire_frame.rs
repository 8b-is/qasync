//! `NativeTernary` self-delimiting unary framing (ZERO length fields) + 2-byte `SspTrailer`
//! (Stateful Spike Packet: 4 bits × 4 layers LIF membrane potential carried in-band).

use crate::Trit;

/// NativeTernary self-delimiting stream tokens (zero length fields anywhere on the wire!):
/// - Data trits are encoded in 2-bit symbols (`01 = Neg`, `10 = Zero`, `11 = Pos`).
/// - Symbol `00` is the **unary hierarchy escape**: followed by `k` consecutive `1` bits
///   and a terminating `0` bit denoting hierarchy level `k`:
///   - `k = 0` (`00 0`): end of field (section boundary: weights | residual | trailer)
///   - `k = 1` (`00 10`): end of capsule (packet boundary)
///   - `k = 2` (`00 110`): end of flow burst
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum NativeMarker {
    FieldEnd,   // k = 0
    CapsuleEnd, // k = 1
    BurstEnd,   // k = 2
}

struct BitWriter<'a> {
    buf: &'a mut [u8],
    bit_pos: usize,
}

impl<'a> BitWriter<'a> {
    fn new(buf: &'a mut [u8]) -> Self {
        for b in buf.iter_mut() {
            *b = 0;
        }
        Self { buf, bit_pos: 0 }
    }

    fn push_bit(&mut self, bit: u8) -> bool {
        let byte_idx = self.bit_pos >> 3;
        if byte_idx >= self.buf.len() {
            return false;
        }
        let bit_idx = 7 - (self.bit_pos & 7);
        if (bit & 1) != 0 {
            self.buf[byte_idx] |= 1u8 << bit_idx;
        }
        self.bit_pos += 1;
        true
    }

    fn push_trit(&mut self, t: Trit) -> bool {
        let (b1, b0) = match t {
            Trit::Neg => (0, 1),
            Trit::Zero => (1, 0),
            Trit::Pos => (1, 1),
        };
        self.push_bit(b1) && self.push_bit(b0)
    }

    fn push_marker(&mut self, marker: NativeMarker) -> bool {
        // Escape `00` + k ones + terminating `0`
        if !(self.push_bit(0) && self.push_bit(0)) {
            return false;
        }
        let k = match marker {
            NativeMarker::FieldEnd => 0,
            NativeMarker::CapsuleEnd => 1,
            NativeMarker::BurstEnd => 2,
        };
        let mut i = 0;
        while i < k {
            if !self.push_bit(1) {
                return false;
            }
            i += 1;
        }
        self.push_bit(0)
    }

    fn bytes_written(&self) -> usize {
        (self.bit_pos + 7) >> 3
    }
}

struct BitReader<'a> {
    buf: &'a [u8],
    bit_pos: usize,
    total_bits: usize,
}

impl<'a> BitReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self {
            buf,
            bit_pos: 0,
            total_bits: buf.len() * 8,
        }
    }

    fn read_bit(&mut self) -> Option<u8> {
        if self.bit_pos >= self.total_bits {
            return None;
        }
        let byte_idx = self.bit_pos >> 3;
        let bit_idx = 7 - (self.bit_pos & 7);
        self.bit_pos += 1;
        Some((self.buf[byte_idx] >> bit_idx) & 1)
    }
}

/// Encodes a slice of trits terminated by a unary hierarchy `NativeMarker` (zero length fields!).
pub fn encode_native_ternary(
    trits: &[Trit],
    end_marker: NativeMarker,
    out: &mut [u8],
) -> Option<usize> {
    let mut w = BitWriter::new(out);
    for &t in trits {
        if !w.push_trit(t) {
            return None;
        }
    }
    if !w.push_marker(end_marker) {
        return None;
    }
    Some(w.bytes_written())
}

/// Decodes a self-delimiting `NativeTernary` field until its unary hierarchy marker is reached.
/// Returns `(trits_decoded, marker)` without reading any length field!
pub fn decode_native_ternary(input: &[u8], out: &mut [Trit]) -> Option<(usize, NativeMarker)> {
    let mut r = BitReader::new(input);
    let mut count = 0usize;
    loop {
        let b1 = r.read_bit()?;
        let b0 = r.read_bit()?;
        match (b1, b0) {
            (0, 1) => {
                if count >= out.len() {
                    return None;
                }
                out[count] = Trit::Neg;
                count += 1;
            }
            (1, 0) => {
                if count >= out.len() {
                    return None;
                }
                out[count] = Trit::Zero;
                count += 1;
            }
            (1, 1) => {
                if count >= out.len() {
                    return None;
                }
                out[count] = Trit::Pos;
                count += 1;
            }
            (0, 0) => {
                // Unary run-length hierarchy marker: count consecutive 1s until terminating 0.
                let mut k = 0u8;
                loop {
                    let b = r.read_bit()?;
                    if b == 0 {
                        break;
                    }
                    k = k.saturating_add(1);
                    if k > 4 {
                        return None; // Bounded unary depth prevents malformed bit-run abuse.
                    }
                }
                let marker = match k {
                    0 => NativeMarker::FieldEnd,
                    1 => NativeMarker::CapsuleEnd,
                    2 => NativeMarker::BurstEnd,
                    _ => return None,
                };
                return Some((count, marker));
            }
            _ => return None,
        }
    }
}

/// 2-byte Stateful Spike Packet (`SSP`) trailer: `4 bits × 4 layers` signed LIF membrane potentials
/// (range `-8..=+7` per layer). Carried in-band so routers maintain ZERO per-flow observer state!
#[repr(C)]
#[derive(Copy, Clone, Debug, PartialEq, Eq, Default)]
pub struct SspTrailer {
    pub bytes: [u8; 2],
}

const _: () = assert!(core::mem::size_of::<SspTrailer>() == 2);

impl SspTrailer {
    #[inline(always)]
    pub const fn pack(potentials: [i8; 4]) -> Self {
        let mut nibs = [0u8; 4];
        let mut i = 0;
        while i < 4 {
            let clamped = if potentials[i] < -8 {
                -8
            } else if potentials[i] > 7 {
                7
            } else {
                potentials[i]
            };
            nibs[i] = (clamped as u8) & 0x0F;
            i += 1;
        }
        Self {
            bytes: [(nibs[0] << 4) | nibs[1], (nibs[2] << 4) | nibs[3]],
        }
    }

    #[inline(always)]
    const fn sign_ext_nibble(n: u8) -> i8 {
        let v = (n & 0x0F) as i8;
        if v >= 8 {
            v - 16
        } else {
            v
        }
    }

    #[inline(always)]
    pub const fn unpack(self) -> [i8; 4] {
        [
            Self::sign_ext_nibble(self.bytes[0] >> 4),
            Self::sign_ext_nibble(self.bytes[0]),
            Self::sign_ext_nibble(self.bytes[1] >> 4),
            Self::sign_ext_nibble(self.bytes[1]),
        ]
    }
}

/// Stateless LIF (Leaky Integrate-and-Fire) observer step over a 64-byte header + in-band `SspTrailer`.
/// Reads prior flow membrane potential from the packet, integrates the header currents with
/// integer leak (`v >> 1`), emits spike trust trit `tau`, and returns the updated 2-byte trailer.
/// Router flow-table entries required: **0**!
pub fn stateless_ssp_lif_step(
    header64: &[u8; 64],
    incoming_trailer: SspTrailer,
) -> (Trit, SspTrailer) {
    let prev = incoming_trailer.unpack();
    let mut next = [0i8; 4];
    let mut spikes = 0i32;

    let mut layer = 0usize;
    while layer < 4 {
        // Compute integer input current for this layer from 16 header bytes
        let mut current = 0i32;
        let mut j = 0usize;
        while j < 16 {
            let b = header64[layer * 16 + j];
            // Base-243 centered sign contribution
            let centered = (b as i32) - 121;
            current += Trit::from_sign_i32(centered).as_i32();
            j += 1;
        }
        // Integer leaky integration: V_next = (V_prev * 3) / 4 + sign(current) * 2
        let leaked = ((prev[layer] as i32) * 3) / 4;
        let integrated = leaked + (Trit::from_sign_i32(current).as_i32() * 2);
        // Fire threshold at +/- 4 with soft reset
        let (spike, reset_v) = if integrated >= 4 {
            (1, integrated - 4)
        } else if integrated <= -4 {
            (-1, integrated + 4)
        } else {
            (0, integrated)
        };
        spikes += spike;
        next[layer] = reset_v.clamp(-8, 7) as i8;
        layer += 1;
    }

    (Trit::from_sign_i32(spikes), SspTrailer::pack(next))
}
