# `qasync` — Zero-Alloc `#![no_std]` Cooperative Fiber Runtime, Ternary Observer Capsule & Ternary-Native Wire Protocol

> **Zero heap allocations (`#![no_std]`, no `alloc`) · Zero floating-point (`FP_OPS = 0`) · Zero syscalls on the hot path · Zero external crate dependencies · Bare-metal FASM + AArch64 QEMU verified**

`qasync` collapses four proven systems-engineering primitives — per-core CAS-free SPSC rings, zero-alloc stackful fibers with deterministic quantum budgets, arena-partitioned OTP supervision, and a ternary-native self-observing wire protocol — into a single bare-metal Rust + FASM workspace.

---

## Live Bare-Metal Benchmarks & Binary Footprints

| Artifact | Target / Tool | Measured Result |
| :--- | :--- | :--- |
| **`qasync-qemu-m1`** | `aarch64-unknown-none` on `qemu-system-aarch64` (`cortex-a57`, `virt`) | **1,000,000 `Copy` messages** in **2,008,125 timer ticks** (**31,251 cooperative fiber switches**, **0 allocs**, **0 syscalls**, **0 warnings**) |
| **`qasync_switch_x86_64.fasm`** | FASM 1.73 (`format binary`, `use64`) | **120 bytes** flat binary (SysV integer-only fiber switch + branchless `qasync_tick`, 0 XMM spills) |
| **`qasync_wire_netsec_x86_64.fasm`** | FASM 1.73 (`format binary`, `use64`) | **426 bytes** flat binary (Pass-1 == Pass-2: Base-243 gate, 802.1Q VLAN hop check, RFC 1858/Teardrop fragment check, SplitMix64 port hopper, RFC 6479 64-bit VPN replay bitmap, `k=3` Byzantine majority) |
| **`qasync_wire_netsec_aarch64.S`** | ARMv8-A `clang -c` (zero FP/NEON) | **1,184 bytes** `.o` (bit-identical AArch64 integer-only twin of all 6 netsec kernels) |
| **`qasync_tarpit_x86_64.fasm`** | FASM 1.73 (`format binary`, `use64`) | **292 bytes** flat binary (renders `64 B` `8×8` `asciiQuantTernary` `MazeTile64` + `mod 108` exit + quadratic backoff) |
| **`trident_tcss_x86_64.fasm`** | FASM 1.73 (`format binary`, `use64`) | **448 bytes** flat binary (Pass-1 == Pass-2: TRIDENT-D 3 planes — HRP `wht8`, TPCP BMI2 `pdep` BITCOS + zero-skip, DEGP DWMIP gate — + compile-time `@layer base`/`@layer evolved` TCSS cascade emitting bit-identical `[0x69, 0x08]` + 64B UEFI GOP box) |
| **`WireArena`** (`qasync-wire`) | Compile-time `const` assertion | **`<= 8,192 bytes`** total writable state (80 B observer + balanced-ternary PQ key schedule + 5 KiB PQ work RAM + 16-block `PhxFrame64` digital twin), single-call volatile `zeroize()` |
| **`ObsProof64`** (`qasync-wire`) | `#[repr(C, align(64))]` `const` assertion | **Exact `64 bytes`** cache-line-aligned per-hop IOAM observer proof (`[τ:2b \| conf:4b \| hop_id:10b \| epoch:14B \| hash48:48B]`) |
| **`TocArena`** (`qasync-toc`) | `#![forbid(unsafe_code)]`, `const` assertion | **`<= 32,768 bytes`** co-located observer + STE + residual codec + streaming PQ verifier scratch |

---

## Workspace Crates

```text
qasync/
├── crates/
│   ├── qasync/             # #![no_std] CAS-free SpscRing, Arena<64KiB>, Fiber, Scheduler, Supervisor, Record<N> PipelineChannel + FASM switch
│   ├── qasync-toc/         # #![no_std] #![forbid(unsafe_code)] Ternary Observer Capsule (80B MLP + STE, RLE/Pack5 residuals, type-level VerifiedTau, PQC escalation)
│   ├── qasync-wire/        # #![no_std] 8 KiB WireArena, NativeTernary zero-length framing, 2B SSP trailer, frozen TRIAD codec, HqcLethe, IOAM/Merkle, CTC, QS-CDT twin, k=3 Byzantine consensus, wire_netsec, wire_tarpit + XDP hook + x86_64/aarch64 capsules
│   ├── qasync-squad/       # #![no_std] #![forbid(unsafe_code)] Assembly Ring-eBPF Bridge (RingEbpfEvent64), 3-agent ternary adk-rust Protector Squad (Scout -> Scribe -> 3-of-4 Quartermaster), zero-alloc L7 HTML/Markdown asciiQuantTernary maze + 292B FASM capsule
│   └── qasync-qemu-m1/     # Standalone aarch64-unknown-none QEMU virt Milestone 1 harness (PL011 UART + cntvct_el0 + semihosting)
```

---

## Falsifiable Thresholds & Network Attack Coverage (`17/17` Tests PASS)

- **`crates/qasync/tests/m1_runtime.rs` (3 tests):** 1,000,000 `Copy` SPSC messages (zero alloc), live cooperative fiber ping-pong + arena volatile `zeroize()`, OTP supervisor restart/refuse policy, `PipelineChannel` intrusive wait-stack backpressure.
- **`crates/qasync-toc/src/toc_gate.rs` (1 test):** Forged `τ = +1` header rejection (type-level `VerifiedTau`), O(1) `DropBeforePq` without touching PQ verifier on `τ = -1`, RLE residual compression below `1.585 bits/trit`, integer PQC escalation (`Level1 → Level3`).
- **`crates/qasync-wire/tests/thresholds.rs` (6 tests):** Static size assertions (`WireArena <= 8,192 B`, `ObsProof64 == 64 B`), 0 router flow-table entries across 10,000 SSP flows, `NativeTernary` round-trip with zero length fields, TRIAD-on-the-wire `< 1.585 bits/trit`, `k = 3` Byzantine consensus (`0` flips under 1 adversarial observer), tri-lane + `HqcLethe` + IOAM Merkle + CTC (`≤ 3` windows) + QS-CDT twin.
- **`crates/qasync-wire/tests/network_attacks.rs` (7 multi-vector suites):**
  1. DNS Cache Poisoning, Out-of-Bailiwick Glue Injection, DNSSEC Downgrade & Kaminsky TXID Spray
  2. ARP Spoofing, Gratuitous ARP Overwrite, Pinned Gateway Hijack, MAC Flapping & Multicast/Broadcast MAC
  3. VPN Tunnel RFC 6479 64-Packet Sliding Replay Window, Peer/SPI Session Hijack & Split-Tunnel Cleartext Leak
  4. Deterministic Epoch-Keyed Port Hopping (`±1` slot skew) & 4-Hop Mesh Tampering (skip, reorder, loop, 1-bit Merkle flip, `-1 → +1` resurrection)
  5. Port Knocking / Single-Packet Authorization (SPA) with scan-noise reset, window expiry & monotonic anti-replay
  6. `802.1Q` / `802.1ad` VLAN Double-Tagging Hopping & IPv4 Teardrop / RFC 1858 Tiny-Fragment Split / 64 KiB Overflow
  7. 1,000-Packet Stateless SYN/HqcLethe Flood, CTC Exfiltration vs Benign Jitter, and Closed-Loop Byzantine Defense

---

## Quick Verification

```bash
# 1. Host unit, threshold & network-attack tests (17/17 PASS)
cargo test --workspace

# 2. Bare-metal #![no_std] cross-target verification (zero deps, zero alloc)
cargo check --workspace --target aarch64-unknown-none
cargo check --workspace --target x86_64-unknown-none

# 3. Live ARM64 QEMU Milestone 1 (1,000,000 messages, 0 allocs, 0 syscalls)
cd crates/qasync-qemu-m1 && cargo run --release

# 4. Assemble FASM flat binaries (Pass-1 == Pass-2)
fasm crates/qasync/asm/qasync_switch_x86_64.fasm /tmp/qasync_switch.bin
fasm crates/qasync-wire/asm/qasync_wire_netsec_x86_64.fasm /tmp/qasync_wire_netsec.bin
```

---

## License

Dual-licensed under **MIT OR Apache-2.0**. Built by the **8b-is** quad-programming team (`Peter Lodri Sec`, `Hue / 8b-Wraith`, `Antigravity`, `Gemini`).
