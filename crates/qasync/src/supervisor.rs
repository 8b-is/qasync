//! Erlang/OTP-style zero-allocation supervision ("fail fast, restart clean").

use crate::qasync_fiber::{Fiber, FiberExit, SupervisorId};

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum RestartAction {
    Done,
    RestartClean,
    TeardownPipeline,
}

#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub struct SupervisorPolicy {
    pub max_restarts: u32,
}

impl Default for SupervisorPolicy {
    fn default() -> Self {
        Self { max_restarts: 3 }
    }
}

/// Fixed-capacity supervision tracker (zero heap, runs inside a fiber's arena).
pub struct Supervisor<const MAX_CHILDREN: usize> {
    pub id: SupervisorId,
    pub policy: SupervisorPolicy,
    restarts: [u32; MAX_CHILDREN],
    pipeline_aborted: bool,
}

impl<const MAX_CHILDREN: usize> Supervisor<MAX_CHILDREN> {
    pub const fn new(id: SupervisorId, policy: SupervisorPolicy) -> Self {
        Self {
            id,
            policy,
            restarts: [0; MAX_CHILDREN],
            pipeline_aborted: false,
        }
    }

    pub fn is_aborted(&self) -> bool {
        self.pipeline_aborted
    }

    pub fn restart_count(&self, child_idx: usize) -> u32 {
        self.restarts.get(child_idx).copied().unwrap_or(0)
    }

    /// Evaluates a `FiberExit` according to OTP + evidence-first rules:
    /// - `Completed` -> `Done`
    /// - `Refused` -> `TeardownPipeline` (never restart malformed input!)
    /// - `Panicked` / `ArenaExhausted` / `IsolationViolation` -> `RestartClean` up to `max_restarts`
    pub fn evaluate_exit(&mut self, child_idx: usize, exit: FiberExit) -> RestartAction {
        match exit {
            FiberExit::Completed => RestartAction::Done,
            FiberExit::Refused => {
                self.pipeline_aborted = true;
                RestartAction::TeardownPipeline
            }
            FiberExit::Panicked | FiberExit::ArenaExhausted | FiberExit::IsolationViolation => {
                if child_idx >= MAX_CHILDREN {
                    self.pipeline_aborted = true;
                    return RestartAction::TeardownPipeline;
                }
                if self.restarts[child_idx] < self.policy.max_restarts {
                    self.restarts[child_idx] = self.restarts[child_idx].saturating_add(1);
                    RestartAction::RestartClean
                } else {
                    self.pipeline_aborted = true;
                    RestartAction::TeardownPipeline
                }
            }
        }
    }

    /// Applies the supervision decision directly to a child fiber (zeroizing arena on restart/teardown).
    pub fn handle_child_exit<const N: usize>(
        &mut self,
        child_idx: usize,
        fiber: &mut Fiber<N>,
        exit: FiberExit,
        fresh_budget: u64,
    ) -> RestartAction {
        let action = self.evaluate_exit(child_idx, exit);
        match action {
            RestartAction::RestartClean => fiber.restart_clean(fresh_budget),
            RestartAction::Done | RestartAction::TeardownPipeline => fiber.arena.zeroize(),
        }
        action
    }
}
