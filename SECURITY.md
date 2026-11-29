# Security Policy (`qasync`)

## 1. Threat Model

`qasync` is designed for bare-metal, kernel-edge (XDP/eBPF), and constrained `#![no_std]` environments defending against active L2/L3/L4/L7 network adversaries and compromised telemetry/agent pipelines.

### In-Scope Adversaries & Attack Vectors

- **Packet-Level & Wire Forgery:** Forged `tau = +1` trust headers attempting to self-authorize into fast-path execution, Base-243 sentinel smuggling (`bytes 243..=255` injected into ternary data payloads or proposed weights), and multi-hop IOAM mesh tampering (hop skip, reorder, loop, 1-bit Merkle flip, `-1 → +1` trust resurrection).
- **L2 / L3 / L4 Network Attacks:** DNS cache poisoning, Kaminsky TXID spray, out-of-bailiwick glue injection, DNSSEC downgrade; ARP spoofing, gratuitous ARP overwrite, pinned gateway hijack, MAC flapping; VPN RFC 6479 replay, SPI/peer hijack, split-tunnel cleartext leaks; `802.1Q` / `802.1ad` VLAN double-tagging; IPv4 Teardrop, RFC 1858 tiny-fragment split, 64 KiB overflow; SYN / `HqcLethe` floods; covert timing channels (CTC).
- **Control-Plane & Agent Compromise:** Compromised read-only observer agents attempting to mutate BPF maps, quorum bitmask forgery, replaying previously signed weight updates (epoch rollback), Byzantine corruption of `1` of `k = 3` observers, and automated weight evolution attempting to override safety-critical trits.
- **Automated L7 Scanners & Scrapers:** Volumetric crawl/probe traffic targeting stateful router tables or unbounded recursion traps.

### Trust Boundaries & Out-of-Scope Assumptions

- **Cryptographic Backends:** Milestone-1 unit/integration harnesses use deterministic keyed MACs and mock `QuorumVerifier` implementations to keep the workspace zero-dependency. Production deployments **must** bind `StreamingPqVerifier` (`qasync-toc`) to vetted AEAD + streaming PQ verifiers (e.g., AES-256-GCM / BLAKE3 + ML-DSA / SPHINCS+) and `QuorumVerifier` (`qasync-squad`) to constant-time RFC 8032 Ed25519 verification over the `ns1..ns4` continental witness keys.
- **Out of Scope:** Physical host compromise, compromised `>= 3-of-4` continental Ed25519 witness private keys, firmware/microcode attacks outside branchless integer execution, and unauthenticated host OS misconfiguration.

---

## 2. Compile-Time & Type-Level Security Invariants

Every core invariant is enforced by the Rust type system, `const` assertions, crate-level lints, or FASM compile-time `err` directives rather than runtime convention alone:

| Invariant | Enforcement Mechanism | Security Guarantee |
| :--- | :--- | :--- |
| **`#![no_std]` & Zero `alloc`** | Crate roots + CI `cargo tree` + `scripts/zero_alloc_audit.sh` | Eliminates heap spraying, allocator metadata corruption, and OOM denial-of-service across all 5 crates |
| **`#![forbid(unsafe_code)]`** | Crate/module attributes on `qasync-toc`, `qasync-squad`, `wire_tarpit`, `wire_trident` | Guarantees memory safety across all observer, consensus, tarpit, and evolution control logic; audited `unsafe` is strictly isolated to context switch, volatile `zeroize()`, and bare-metal MMIO |
| **`FP_OPS = 0`** | `#![deny(clippy::float_arithmetic)]` + integer-only FASM/AArch64 (zero XMM/FP/NEON) | Bit-exact determinism across x86-64 and AArch64, zero floating-point rounding drift, zero FPU register state leakage across fibers |
| **`OBSERVER_AUTHORITY_MASK == 0`** | `const _: () = assert!(ZERO_AUTHORITY_MASK == 0)` on `ScoutAgent` & `ScribeAgent` (`AYETLM01`) | Enforces the Two-Column Ontological Boundary (`pocoo.8b.is`): sensing/advisory agents hold zero actuation authority and cannot directly mutate BPF weight maps |
| **`VerifiedTau`** | Sealed struct with private fields in `qasync-toc` | Unauthenticated packet headers can never mint `VerifiedTau`; forged `tau = +1` headers are rejected before PQ execution, and `tau = -1` drops in O(1) (`DropBeforePq`) |
| **`VerifiedQuorumMask`** | Sealed struct with private fields in `qasync-squad` | Eliminates raw `u8` bitmask forgery; can only be constructed by `VerifiedQuorumMask::verify` after `>= 3-of-4` continental witness Ed25519 signatures verify over the exact `AdvisoryProposal` |
| **Monotonic Epoch Anti-Rollback** | `proposal.epoch_id <= self.last_applied_epoch` → `RefusedEpochRollback` | Prevents attackers from replaying previously valid, quorum-signed historical weight updates |
| **`@layer guard !important`** | FASM `tcss_assert_guard_lane` (`err 'TCSS_GUARD_VIOLATION...'`) & Rust `tcss_cascade_guarded_block8` (`TcssGuardError::LockedLaneViolation`) | Prevents `@layer evolved` rules from flipping safety-locked trits at both assembly time and Rust verification time |
| **Base-243 Sentinel Rejection** | Strict `0..=242` check in `qwire_base243_valid64_{x64,aa64}`, `xdp_ternary_observer_hook`, `toc_mlp`, and `QuartermasterAgent` | Rejects smuggled out-of-domain bytes (`243..=255`) as `XDP_DROP` / `Trit::Neg` / `RefusedInvalidBase243Weights` |
| **`mala_step mod 108` Exit Bound** | `MALA_EXIT_MOD = 108`; hard exit at `mala_step >= 107` in `wire_tarpit`, `qasync_tarpit_{x86_64,aarch64}`, `ScoutAgent`, and `QuartermasterAgent` | Guarantees deterministic termination of recursive tarpit layers and agent turns, bounded quadratic backoff, and eBPF verifier admissibility |
| **Volatile Arena `zeroize()`** | `WireArena::zeroize()`, `TocArena`, and `qasync::Arena::zeroize()` with `SeqCst` compiler fence | Single-call epoch-bounded forward secrecy wipe preventing dead-store elimination of key schedules and observer state |
| **Fail-Closed `DEGP` Gate** | `trident_degp_gate_{x64,aa64}` (`cmovbe` / `csel`) & `degp_evidence_gate` | Any evolved tile exceeding `max_residual_sq` falls back branchlessly to the verified unpatched base tile |

---

## 3. Responsible Vulnerability Disclosure

If you discover a security vulnerability, invariant bypass, soundness bug in `unsafe` code, or cryptographic/protocol flaw in `qasync`, please report it privately before public disclosure:

- **Contact:** `security@8b.is`
- **Include:** Affected crate/file path, minimal reproduction or failing test case, threat model impact, and (optional) suggested remediation.
- **Response Targets:**
  - Acknowledgement within **48 hours**.
  - Triage and severity assessment within **5 business days**.
  - Coordinated remediation and advisory publication once a verified fix and regression test are merged.

Please do not open public GitHub issues for unpatched security vulnerabilities.
