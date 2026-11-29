#![no_std]
#![forbid(unsafe_code)]
#![deny(clippy::float_arithmetic)]

//! `qasync-squad` — Layered Recursive Tarpit `asciiQuantTernary` Maze Guardians (`TQMG`),
//! Assembly Ring-eBPF Event Bridge, and Evolved Ternary `adk-rust` (`8b-is`) Protector Squad.
//!
//! Hard invariants:
//! 1. `#![no_std]`, `#![forbid(unsafe_code)]`, `#![deny(clippy::float_arithmetic)]`, zero heap.
//! 2. `ScoutAgent` & `ScribeAgent` have `AUTHORITY_MASK == 0` (compile-time asserted).
//! 3. `QuartermasterAgent` requires `>= 3-of-4` Ed25519 witness quorum bitmask + strict Base-243
//!    weight validation (`<= 242`) before authorizing any `BpfWeightUpdate80` hot-swap.
//! 4. All agent loops and recursive L7 ASCII-ternary maze layers obey `mala_step mod 108`.

pub mod l7_maze;
pub mod ring_ebpf;
pub mod squad;

pub use l7_maze::{
    render_l7_maze_html, render_l7_maze_markdown, L7MazeResponse, MAX_L7_MAZE_BYTES,
};
pub use ring_ebpf::{AttackVector, RingEbpfBridge, RingEbpfEvent64};
pub use squad::{
    AdvisoryProposal, BpfWeightUpdate80, QuartermasterAgent, QuartermasterDecision, QuorumVerifier,
    ScoutAgent, ScoutReport64, ScribeAgent, SquadCoordinator, VerifiedQuorumMask, SQUAD_QUORUM_MIN,
};
