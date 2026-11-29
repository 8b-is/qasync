# `qasync`

**Zero-alloc `#![no_std]` cooperative fiber runtime, ternary observer capsule, ternary-native wire protocol, `TRIDENT-D × TCSS` bare-metal evolution kernels, and 3-agent protector squad.**

> `#![no_std]` · Zero `alloc` · Zero floating-point (`FP_OPS = 0`) · Zero external crates · Zero syscalls on the hot path · Bare-metal FASM x86-64 + ARMv8-A AArch64 + QEMU verified

---

## Live Bare-Metal M1 Benchmark (`aarch64-unknown-none`)

Measured on `qemu-system-aarch64` (`-machine virt -cpu cortex-a57`) running standalone crate `qasync-qemu-m1` with PL011 UART, `cntvct_el0` cycle counter, and semihosting exit:

| Metric | Measured Value |
| :--- | :--- |
| Messages transferred (`Copy`, CAS-free SPSC) | **`1,000,000`** |
| Elapsed `cntvct_el0` timer ticks | **`2,008,125`** |
| Cooperative fiber switches | **`31,251`** |
| Heap allocations | **`0`** |
| Syscalls | **`0`** |
| Compiler warnings | **`0`** |

### Host `--release` Wire & `TRIDENT-D` Kernel Benchmark (`FP_OPS = 0`)

Measured via `cargo run --release -p qasync-wire --example trident_bench` (pure integer throughput math):

| Kernel | Throughput | Latency / Density |
| :--- | :--- | :--- |
| **`NativeTernary` encode+decode (64 trits)** | **`4.47M ops/sec`** | `223.56 ns/op` |
| **`SspTrailer` stateless LIF step** | **`33.34M flows/sec`** | `29.99 ns/flow` |
| **`TRIAD-on-the-wire` encode+decode (128 trits)** | **`47.98K ops/sec`** | `0.812 bits/trit` (`rle=true`) |
| **`TRIDENT-D` 24-tile `XdnaArrayImage24`** | **`1,729 Mtrits/sec`** | `1,775.84 ns/pass` · `1.281 b/w` · `1,152 B` image (`6/24` zero-tile skip) |
| **`TQMG` `step_maze_guardian` (`mod 108`)** | **`12.98M rooms/sec`** | `77.04 ns/room` |

---

## Workspace Crates

| Crate | Path | Safety & Constraints | Role |
| :--- | :--- | :--- | :--- |
| **`qasync`** | `crates/qasync` | `#![no_std]`, `FP_OPS = 0`, 0 deps | CAS-free per-CPU `SpscRing`, `Arena<64KiB>` with volatile `zeroize()`, stackful `Fiber`, `Scheduler`, OTP `Supervisor`, `Record<N>` `PipelineChannel`, FASM switch |
| **`qasync-toc`** | `crates/qasync-toc` | `#![no_std]`, `#![forbid(unsafe_code)]`, `FP_OPS = 0` | Ternary Observer Capsule: `80 B` MLP + STE, RLE/Base-243 Pack5 residual codec, sealed `VerifiedTau`, streaming PQC escalation (`Level1 → Level3 → Level5`), `TocArena <= 32 KiB` |
| **`qasync-wire`** | `crates/qasync-wire` | `#![no_std]`, `FP_OPS = 0`, 0 external deps | `WireArena <= 8 KiB`, `NativeTernary` zero-length framing, 2B SSP trailer, frozen TRIAD codec, `HqcLethe`, IOAM/Merkle `ObsProof64`, CTC sentinel, QS-CDT twin, `k=3` Byzantine consensus, `wire_netsec`, `TQMG` (`wire_tarpit`), `TRIDENT-D × TCSS` (`wire_trident`), XDP hook |
| **`qasync-squad`** | `crates/qasync-squad` | `#![no_std]`, `#![forbid(unsafe_code)]`, `FP_OPS = 0` | Assembly Ring-eBPF bridge (`RingEbpfEvent64 == 64 B`), 3-agent ternary `adk-rust` Protector Squad (`Scout → Scribe → Quartermaster`), sealed `VerifiedQuorumMask` + monotonic epoch anti-rollback, zero-alloc L7 HTML/Markdown `asciiQuantTernary` maze |
| **`qasync-qemu-m1`** | `crates/qasync-qemu-m1` | `#![no_std]`, `#![no_main]`, standalone (`exclude`) | Bare-metal `aarch64-unknown-none` QEMU `virt` Milestone 1 verification harness (PL011 UART + `cntvct_el0` + semihosting) |

---

## Bare-Metal Assembly Capsules

All assembly capsules are pure integer (`FP_OPS = 0`, zero XMM/FP/NEON register spills, zero syscalls) and maintain bit-identical parity with their Rust reference kernels. Combined x86-64 FASM flat-binary footprint across all 4 capsules: **`1,286 / 2,048 B`** (Pass-1 == Pass-2 verified).

| Capsule | Path | Target / Assembler | Footprint | Kernels |
| :--- | :--- | :--- | :--- | :--- |
| **`qasync_switch_x86_64.fasm`** | `crates/qasync/asm/qasync_switch_x86_64.fasm` | x86-64 / FASM 1.73 (`format binary`, `use64`) | **`120 B`** flat binary | SysV integer-only cooperative fiber switch + branchless `qasync_tick` |
| **`qasync_wire_netsec_x86_64.fasm`** | `crates/qasync-wire/asm/qasync_wire_netsec_x86_64.fasm` | x86-64 / FASM 1.73 (Pass-1 == Pass-2) | **`426 B`** flat binary | Base-243 gate, 802.1Q VLAN hop check, RFC 1858/Teardrop fragment check, SplitMix64 port hopper, RFC 6479 64-bit VPN replay bitmap, `k=3` Byzantine majority |
| **`qasync_wire_netsec_aarch64.S`** | `crates/qasync-wire/asm/qasync_wire_netsec_aarch64.S` | AArch64 / ARMv8-A `clang -c` | **`1,184 B`** `.o` | Bit-identical ARMv8-A integer-only twin of all 6 netsec kernels |
| **`qasync_tarpit_x86_64.fasm`** | `crates/qasync-squad/asm/qasync_tarpit_x86_64.fasm` | x86-64 / FASM 1.73 (`format binary`, `use64`) | **`292 B`** flat binary | `64 B` `8×8` `asciiQuantTernary` `MazeTile64` + `mala_step mod 108` exit + quadratic backoff |
| **`qasync_tarpit_aarch64.S`** | `crates/qasync-squad/asm/qasync_tarpit_aarch64.S` | AArch64 / ARMv8-A `clang -c` | **`728 B`** `.o` | Bit-identical ARMv8-A integer-only twin of `MazeTile64`, `mod 108` exit, and quadratic backoff |
| **`trident_tcss_x86_64.fasm`** | `crates/qasync-wire/asm/trident_tcss_x86_64.fasm` | x86-64 / FASM 1.73 (Pass-1 == Pass-2) | **`448 B`** flat binary | `TRIDENT-D` 3 planes (HRP `wht8`, TPCP `@media BMI2` BITCOS + skip, DEGP DWMIP gate) + `@layer base/evolved/guard !important` TCSS cascade (`[0x69, 0x08]`) + `64 B` zero-purple UEFI GOP box |
| **`trident_tcss_aarch64.S`** | `crates/qasync-wire/asm/trident_tcss_aarch64.S` | AArch64 / ARMv8-A `clang -c` | **`792 B`** `.o` | Bit-identical ARMv8-A integer-only twin of all 3 `TRIDENT-D` planes |

---

## Core Architectural Pillars

### 1. `fasm-css-ternary-evolution` (`TRIDENT-D × TCSS`)

Compile-time cascading ternary stylesheets (`TCSS`) fuse directly into bare-metal executable weight images with zero runtime merge overhead:

- **Three Vertically Integrated Planes (`TRIDENT-D`):**
  - **Plane 1 — HRP (`hrp_wht8`):** In-place 8-lane integer Walsh-Hadamard butterfly (`WHT(WHT(x)) == 8 * x`, pure add/sub, 0 multiplies, 0 floats).
  - **Plane 2 — TPCP (`BitcosBlock8` + `tpcp_dot8`):** BITCOS presence bitmap + compacted sign vector with instant all-zero tile skip and zero-multiply branchless dot product. Effective density is `2 - z` bits/weight, breaking the static **`1.585 bits/weight`** Shannon ternary bound whenever zero density `z > 0.375` (e.g., `12 bits / 8 = 1.50 bits/weight` at `z = 0.50`).
  - **Plane 3 — DEGP (`degp_evidence_gate`):** Fail-closed integer Frobenius-squared DWMIP comparator (`cmovbe` / `csel`). Falls back immediately to the unpatched base tile whenever `residual_sq > max_residual_sq`.
- **Compile-Time Cascade Layers (`@layer base` → `@layer evolved` → `@layer guard !important`):** Sparse trit overrides resolve at assembly/compile time into `[presence, compacted_signs]` (verified bit-identical `[0x69, 0x08]` across FASM and Rust). Any `@layer evolved` attempt to flip a `!important` lane aborts assembly (`err 'TCSS_GUARD_VIOLATION...'`) and fails `tcss_cascade_guarded_block8` with `TcssGuardError::LockedLaneViolation`.
- **`@media BMI2` ISA Switch:** Selects hardware `pdep` + `andn` bit-scatter on BMI2 targets (`MEDIA_BMI2 = 1`) or bit-identical scalar integer scatter on portable targets (`MEDIA_BMI2 = 0`).
- **Compile-Time Zero-Purple RGB Gate (`tcss_assert_no_purple`):** Dual-use `64 B` UEFI GOP render boxes (`tcss_ui_box64`) enforce the Swiss-editorial palette (`#050811` deep navy, `#4ECDC4` cyan, `#2ECC71` emerald, `#F39C12` warm amber) and fail assembly on any purple RGB token (`R > 0x60 && B > 0x60 && G < 0x50`).

### 2. `TQMG` — Layered Recursive Tarpit `asciiQuantTernary` Maze Guardians

- **Zero per-flow router RAM:** Flow state lives exclusively in a 2-byte stateless `TarpitCursor { room_id, mala_step }`.
- **Strict benign bypass:** Benign traffic (`tau >= 0`) or disabled tarpit mode always returns `TarpitAction::BypassBenign` / `None` with zero latency penalty.
- **Deterministic bounded maze:** Confirmed adversarial flows (`tarpit_enabled && tau == Trit::Neg`) receive cache-line-aligned `64 B` `8×8` `MazeTile64` rooms (`#` wall, `.` corridor, `+` decoy portal) or stack-rendered L7 HTML/Markdown responses (`<= 2,048 B`), with quadratic integer backoff `(step + 1)^2 * 16` ticks and a hard exit bound at `mala_step mod 108` (`MALA_EXIT_MOD = 108`).

### 3. `qasync-squad` — Evolved Ternary `adk-rust` Protector Squad

- **Lock-free Tier-0 → Tier-2 handoff:** Fixed `64 B` cache-line `RingEbpfEvent64` events traverse `RingEbpfBridge<N>` (`SpscRing`, zero CAS, zero heap).
- **Strict Authority Separation:** `ScoutAgent` (clusters events into Base-243 `ScoutReport64`) and `ScribeAgent` (`k=3` Byzantine consensus → Gate-0x62-sealed `AdvisoryProposal`) both assert `ZERO_AUTHORITY_MASK == 0` (`OBSERVER_AUTHORITY_MASK == 0`).
- **Unforgeable `QuartermasterAgent` Gate:** Applying a `BpfWeightUpdate80` RO map hot-swap requires:
  1. A sealed `VerifiedQuorumMask` minted exclusively via `VerifiedQuorumMask::verify` over `>= 3-of-4` continental witness (`ns1..ns4`) Ed25519 signatures.
  2. Monotonic epoch anti-rollback (`proposal.epoch_id > last_applied_epoch`).
  3. Strict Base-243 byte-domain validity (`every weight byte <= 242`, rejecting sentinels `243..=255`).
  4. Bounded execution (`mala_step < 108`) and valid Gate-0x62 proposal seal.

---

## Verification Matrix

| Suite | Location | Coverage |
| :--- | :--- | :--- |
| **Runtime M1** | `crates/qasync/tests/m1_runtime.rs` | `1,000,000` `Copy` SPSC messages, live cooperative fiber ping-pong, arena volatile `zeroize()`, OTP supervisor restart/refuse, `PipelineChannel` backpressure |
| **Observer Gate** | `crates/qasync-toc/src/toc_gate.rs` | Forged `tau = +1` header rejection (`VerifiedTau`), Base-243 sentinel weight rejection, O(1) `DropBeforePq` without touching PQ verifier, RLE `< 1.585 bits/trit`, PQC escalation |
| **Wire Thresholds** | `crates/qasync-wire/tests/thresholds.rs` | Static `const` size assertions (`WireArena <= 8,192 B`, `ObsProof64 == 64 B`), 0 router flow-table entries across 10,000 SSP flows, `NativeTernary` zero-length round-trip, TRIAD `< 1.585 bits/trit`, `k=3` Byzantine majority, `HqcLethe`, IOAM Merkle, CTC, QS-CDT |
| **Network Attacks** | `crates/qasync-wire/tests/network_attacks.rs` | 7 multi-vector suites: DNS Kaminsky/bailiwick, ARP hijack/flapping, VPN RFC 6479 replay/split-tunnel, port hopping + 4-hop mesh tampering, SPA port knocking, 802.1Q/1ad VLAN double-tag + IPv4 Teardrop/RFC 1858, SYN/`HqcLethe` flood + CTC exfiltration |
| **TRIDENT & TQMG** | `crates/qasync-wire/src/wire_trident.rs`, `wire_tarpit.rs` | `WHT8` self-inverse, BITCOS `< 1.585` + FASM `[0x69, 0x08]` parity, XDNA24 spatial array zero-skip, `@layer guard !important` rejection, `.inc` emission, `DEGP` fallback, `TQMG` benign bypass + `mod 108` exit |
| **Protector Squad** | `crates/qasync-squad/tests/squad_e2e.rs` | End-to-end Tier-0 `RingEbpfEvent64` → `Scout` → `Scribe` → 3-of-4 `Quartermaster`, full-field signing transcript tamper rejection, epoch rollback refusal, Base-243 sentinel/seal/`mala_step` refusal, L7 HTML/Markdown maze |

---

## Quick Verification

```bash
# 1. Host unit, threshold, network-attack & squad E2E tests
cargo test --workspace

# 2. Bare-metal #![no_std] cross-target compilation
cargo check --workspace --target aarch64-unknown-none
cargo check --workspace --target x86_64-unknown-none

# 3. Full 6-gate zero-alloc, zero-float, zero-purple, FASM & AArch64 audit
bash scripts/zero_alloc_audit.sh

# 4. Live ARM64 QEMU Milestone 1 (1,000,000 msgs, 2,008,125 ticks, 0 allocs, 0 syscalls)
cd crates/qasync-qemu-m1 && cargo run --release

# 5. Assemble bare-metal FASM capsules (Pass-1 == Pass-2)
fasm crates/qasync/asm/qasync_switch_x86_64.fasm /tmp/qasync_switch.bin
fasm crates/qasync-wire/asm/qasync_wire_netsec_x86_64.fasm /tmp/qasync_wire_netsec.bin
fasm crates/qasync-squad/asm/qasync_tarpit_x86_64.fasm /tmp/qasync_tarpit.bin
fasm crates/qasync-wire/asm/trident_tcss_x86_64.fasm /tmp/trident_tcss.bin
```

---

## Documentation & Security

- **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)** — 3-tier Wire-to-Agent topology, `TRIDENT-D × TCSS` pipeline, Two-Column Ontological Boundary (`pocoo.8b.is`), and static memory budgets.
- **[SECURITY.md](SECURITY.md)** — Threat model, compile-time security invariants, and vulnerability disclosure (`security@8b.is`).

---

## License

Dual-licensed under **MIT OR Apache-2.0**. Built by **8b-is** (`Peter Lodri Sec`, `Hue / 8b-Wraith`, `Antigravity`, `Gemini`).
