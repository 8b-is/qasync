//! Integer-only adaptive PQC parameter escalation controller (zero floats, zero alloc).

use crate::{PqLevel, Trit};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct EscalationController {
    current_level: PqLevel,
    threshold_k: u32,
    consecutive_deviations: u32,
    sentinel_anomalies: u32,
    escalations_total: u32,
}

impl EscalationController {
    pub const fn new(initial: PqLevel, threshold_k: u32) -> Self {
        Self {
            current_level: initial,
            threshold_k: if threshold_k == 0 { 1 } else { threshold_k },
            consecutive_deviations: 0,
            sentinel_anomalies: 0,
            escalations_total: 0,
        }
    }

    #[inline(always)]
    pub const fn current_level(&self) -> PqLevel {
        self.current_level
    }

    #[inline(always)]
    pub const fn escalations_total(&self) -> u32 {
        self.escalations_total
    }

    /// Observes one packet's authenticated `tau` and optional Base-243 sentinel anomaly flag.
    /// Returns `Some(new_level)` when an epoch-boundary PQC escalation is triggered.
    pub fn record(&mut self, tau: Trit, sentinel_anomaly: bool) -> Option<PqLevel> {
        if sentinel_anomaly {
            self.sentinel_anomalies = self.sentinel_anomalies.saturating_add(1);
        }
        if tau != Trit::Pos || sentinel_anomaly {
            self.consecutive_deviations = self.consecutive_deviations.saturating_add(1);
        } else {
            self.consecutive_deviations = 0;
        }

        if self.consecutive_deviations >= self.threshold_k {
            self.consecutive_deviations = 0;
            let next = match self.current_level {
                PqLevel::Level1 => PqLevel::Level3,
                PqLevel::Level3 => PqLevel::Level5,
                PqLevel::Level5 => PqLevel::Level5,
            };
            if next != self.current_level {
                self.current_level = next;
                self.escalations_total = self.escalations_total.saturating_add(1);
                return Some(next);
            }
        }
        None
    }
}
