//! Covert-Timing-Channel (CTC) in-band sentinel: 4-bit IPD trit history firing within <= 3 windows.

use crate::Trit;

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct CtcSentinel {
    /// Packing of last 2 signed 2-bit IPD trits (4 bits total) + consecutive run counter.
    history_bits4: u8,
    last_sign: i8,
    consecutive: u8,
}

impl Default for CtcSentinel {
    fn default() -> Self {
        Self::new()
    }
}

impl CtcSentinel {
    pub const fn new() -> Self {
        Self {
            history_bits4: 0b0101,
            last_sign: 0,
            consecutive: 0,
        }
    }

    /// Observes one inter-packet delay (`ipd_ticks`) against the integer baseline (`baseline_ticks`)
    /// and tolerance (`band_ticks`). Returns `true` (in-band jitter alarm) on 3 consecutive
    /// same-sign non-zero IPD trit deviations (firing within <= 3 windows!).
    pub fn observe_ipd(&mut self, ipd_ticks: u64, baseline_ticks: u64, band_ticks: u64) -> bool {
        let ipd_trit = if ipd_ticks > baseline_ticks.saturating_add(band_ticks) {
            Trit::Pos
        } else if ipd_ticks.saturating_add(band_ticks) < baseline_ticks {
            Trit::Neg
        } else {
            Trit::Zero
        };

        self.history_bits4 = ((self.history_bits4 << 2) | (ipd_trit.to_bits2() as u8)) & 0x0F;

        let s = ipd_trit.as_i8();
        if s != 0 && s == self.last_sign {
            self.consecutive = self.consecutive.saturating_add(1);
        } else if s != 0 {
            self.last_sign = s;
            self.consecutive = 1;
        } else {
            self.last_sign = 0;
            self.consecutive = 0;
        }

        self.consecutive >= 3
    }

    #[inline(always)]
    pub const fn history_nibble(&self) -> u8 {
        self.history_bits4
    }
}
