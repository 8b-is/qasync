# `qasync` Architecture

> Bare-metal, zero-allocation (`#![no_std]`, zero `alloc`, `FP_OPS = 0`) Wire-to-Agent defensive architecture combining line-rate FASM/AArch64 XDP packet gating, `TRIDENT-D × TCSS` ternary evolution kernels, stateless `TQMG` maze guardians, and a quorum-gated 3-agent protector squad.

---

## 1. Three-Tier Wire-to-Agent Protector Architecture

```mermaid
flowchart TD
    NIC["Wire / NIC Ingress (64B PhxFrame64)"]

    subgraph T0["Tier 0: Assembly Ring-eBPF / FASM XDP"]
        XDP["xdp_ternary_observer_hook + qasync_wire_netsec (x86_64 FASM 426B / AArch64 1,184B)"]
        GATE["Base-243 Gate (0..=242), 802.1Q VLAN, RFC 1858 Frag, RFC 6479 Replay, k=3 Majority"]
        PROOF["ObsProof64 (64B IOAM Merkle) + RingEbpfEvent64 (64B Lock-Free Event)"]
        XDP --> GATE --> PROOF
    end

    subgraph T1["Tier 1: qasync Supervised Tarpit & WireArena"]
        RING["CAS-Free SpscRing + qasync Fiber Scheduler & OTP Supervisor (FASM Switch 120B)"]
        ARENA["WireArena (<= 8 KiB) & TocArena (<= 32 KiB) — Single-Call Volatile zeroize()"]
        TRID["TRIDENT-D x TCSS Kernel (FASM 448B / AArch64 792B) + VerifiedTau Gate"]
        TQMG["TQMG Stateless Tarpit (MazeTile64 64B / L7 HTML & Markdown <= 2 KiB, mod 108 Exit)"]
        RING --> ARENA
        ARENA --> TRID
        TRID -->|"tau == -1 & tarpit_enabled"| TQMG
    end

    subgraph T2["Tier 2: Evolved Ternary adk-rust Squad"]
        SCOUT["ScoutAgent (AUTHORITY_MASK == 0) -> ScoutReport64 (64B Base-243 Fingerprint)"]
        SCRIBE["ScribeAgent (AUTHORITY_MASK == 0, k=3 Byzantine) -> Gate-0x62 AdvisoryProposal"]
        QM["QuartermasterAgent (VerifiedQuorumMask >= 3-of-4 Ed25519 + Monotonic Epoch + Base-243 Check)"]
        SCOUT -->|"PipelineChannel"| SCRIBE -->|"AdvisoryProposal"| QM
    end

    BENIGN["Normal Host / PQC Fast Path (tau >= 0, Zero Tarpit Latency)"]
    DROP["O(1) DropBeforePq / XDP_DROP"]

    NIC --> XDP
    GATE -->|"Benign (tau >= 0)"| BENIGN
    GATE -->|"Malicious Sentinel / Replay (tau == -1)"| DROP
    PROOF -->|"RingEbpfBridge<N> (Zero CAS)"| RING
    PROOF -->|"RingEbpfEvent64"| SCOUT
    QM -->|"BpfWeightUpdate80 (RO BPF Map Hot-Swap)"| XDP
    QM -->|"tarpit_lane_enabled Toggle"| TQMG
```

### Tier Responsibilities

| Tier | Execution Plane | Data Structures | Hot-Path Guarantees |
| :--- | :--- | :--- | :--- |
| **Tier 0** | Kernel XDP / bare-metal FASM & AArch64 capsules | `PhxFrame64`, `ObsProof64`, `RingEbpfEvent64`, RO `[u8; 80]` BPF weight map | Constant-bound loops (BPF-verifier admissible), `0` heap, `0` syscalls, `0` floats, O(1) drop before socket allocation |
| **Tier 1** | `qasync` cooperative fibers + OTP `Supervisor` | `WireArena`, `TocArena`, `SpscRing`, `TarpitCursor`, `MazeTile64`, `L7MazeResponse` | `0` router flow-table entries across 10,000+ flows, benign `tau >= 0` bypass, hard `mala_step mod 108` exit bound |
| **Tier 2** | `qasync-squad` 3-agent pipeline (`#![forbid(unsafe_code)]`) | `ScoutReport64`, `AdvisoryProposal`, `VerifiedQuorumMask`, `BpfWeightUpdate80` | Compile-time `OBSERVER_AUTHORITY_MASK == 0` on Scout/Scribe, sealed 3-of-4 witness quorum + monotonic epoch anti-rollback |

---

## 2. `TRIDENT-D × TCSS` Ternary Execution Pipeline

`fasm-css-ternary-evolution` resolves cascading ternary weight layers at compile/assembly time into packed BITCOS blocks and executes three vertically integrated integer-only planes:

```mermaid
flowchart LR
    subgraph CASCADE["Compile-Time TCSS Cascade (0 Runtime Merge Cost)"]
        L1["@layer base (8-trit baseline)"]
        L2["@layer evolved (sparse T_KEEP / trit diff)"]
        L3["@layer guard !important (compile-time lock; err on violation)"]
        PACK["BitcosBlock8 [presence: u8, compacted_signs: u8] (< 1.585 bits/wt when z > 0.375)"]
        L1 --> L2 --> L3 --> PACK
    end

    subgraph P1["Plane 1: HRP (Hadamard Rotation)"]
        WHT["HRP WHT8 (hrp_wht8: 8-lane integer butterfly, WHT(WHT(x)) == 8x, 0 mul, 0 FP)"]
    end

    subgraph P2["Plane 2: TPCP (Ternary Compute)"]
        ZERO{"presence == 0?"}
        SKIP["Instant All-Zero Tile Skip (Return 0)"]
        DOT["@media BMI2 (pdep + andn) / Portable Scalar Branchless 0-Mul Dot Product"]
        ZERO -->|"Yes"| SKIP
        ZERO -->|"No"| DOT
    end

    subgraph P3["Plane 3: DEGP (Fail-Closed Evidence Gate)"]
        CMP{"residual_sq <= max_residual_sq?"}
        PATCH["Dispatch Patched Tile (cmovbe / csel)"]
        BASE["Fault Fallback to Unpatched Base Tile"]
        CMP -->|"Pass"| PATCH
        CMP -->|"Fault"| BASE
    end

    ACT["8-Lane i8 Activations"] --> WHT --> ZERO
    PACK --> ZERO
    SKIP --> CMP
    DOT --> CMP
```

### Dual-Use Compile-Time Palette Law

`trident_tcss_x86_64.fasm` also exports `tcss_ui_box64`, a 64-byte aligned UEFI GOP render primitive guarded by `tcss_assert_no_purple`. Any RGB token matching `R > 0x60 && B > 0x60 && G < 0x50` halts assembly at compile time (`err 'TCSS_UI_VIOLATION...'`), enforcing the Swiss-editorial palette (`#050811`, `#4ECDC4`, `#2ECC71`, `#F39C12`).

---

## 3. Two-Column Ontological Boundary (`pocoo.8b.is`)

Every component in `qasync` belongs strictly to **Column A (Observation & Advisory)** or **Column B (Authorization & Actuation)**. No signal from Column A may mutate routing state, kernel BPF maps, or cryptographic trust lanes without crossing an explicit type-level and cryptographic gate into Column B.

| Dimension | Column A — Observation / Advisory (Zero Authority) | Column B — Authorization / Actuation (Cryptographically Gated) |
| :--- | :--- | :--- |
| **Authority Mask** | `OBSERVER_AUTHORITY_MASK == 0` (`ZERO_AUTHORITY_MASK == 0`, compile-time asserted) | Authenticated capability tokens only (`VerifiedTau`, `VerifiedQuorumMask`) |
| **Workspace Components** | `ScoutAgent`, `ScribeAgent`, `ObsProof64`, `RingEbpfEvent64`, `ScoutReport64`, `AdvisoryProposal`, `@layer evolved` diffs | `QuartermasterAgent`, `TocPipelineRouter`, `degp_evidence_gate`, `@layer guard !important`, `BpfWeightUpdate80`, `xdp_ternary_observer_hook` drop/pass |
| **State Mutation Rights** | Read-only sensing, threat clustering, `k=3` Byzantine distillation, candidate weight emission | RO BPF weight map hot-swap, PQC lane escalation (`Level1 → Level3 → Level5`), opt-in tarpit toggle |
| **Boundary Crossing Gate** | Cannot self-authorize; unauthenticated headers or raw `u8` quorum masks are unconstructible as proof tokens | `VerifiedTau` (epoch-keyed MAC + Base-243 validation), `VerifiedQuorumMask::verify` (`>= 3-of-4` Ed25519 `ns1..ns4` witnesses), monotonic `epoch_id > last_applied_epoch`, Gate-0x62 seal |
| **Failure Mode** | Drop on ring overflow (`dropped_overflow` counter); advisory ignored | Fail-closed: `DropBeforePq`, `FallbackBaseFault`, `RefusedInsufficientQuorum`, `RefusedEpochRollback`, `RefusedInvalidBase243Weights`, `RefusedMalaBoundExceeded`, `TCSS_GUARD_VIOLATION` |

---

## 4. Static Memory Budget

All core runtime, wire, observer, and squad structures enforce exact compile-time size and alignment bounds via `const _: () = assert!(...)`. Zero dynamic heap allocations occur anywhere in the workspace.

| Structure | Crate | Compile-Time Budget | Alignment | Notes |
| :--- | :--- | :--- | :--- | :--- |
| **`WireArena`** | `qasync-wire` | `<= 8,192 B` (`<= 8 KiB`) | `64 B` | 80 B observer weights + 512 B balanced-ternary PQ key schedule + 5,120 B PQ work RAM + 1,024 B 16-block `PhxFrame64` twin + CTC/twin state; wiped via single-call volatile `zeroize()` |
| **`TocArena`** | `qasync-toc` | `<= 32,768 B` (`<= 32 KiB`) | static | `#![forbid(unsafe_code)]`; co-locates 80 B MLP observer, STE accumulators, residual codec buffers, and streaming PQ verifier scratch |
| **`ObsProof64`** | `qasync-wire` | `== 64 B` | `64 B` | Single cache line: `meta_bits: u16` (`[tau:2b \| conf:4b \| hop_id:10b]`), `epoch_meta: [u8; 14]`, `hash48: [u8; 48]` |
| **`RingEbpfEvent64`** | `qasync-squad` | `== 64 B` | `64 B` | Single cache line Tier-0 → Tier-2 lock-free event carrying `flow_seed`, `epoch_id`, `hop_id`, `TarpitCursor`, `tau`, `AttackVector`, `proof_hash32`, `seq` |
| **`MazeTile64`** | `qasync-wire` | `== 64 B` | `64 B` | Single cache line `8×8` printable ASCII-ternary room (`#` wall, `.` corridor, `+` decoy portal) |
| **`PhxFrame64`** | `qasync-wire` | `== 64 B` | `64 B` | Single cache line Base-243 neutral-initialized (`121u8`) packet/twin block |
| **`ScoutReport64`** | `qasync-squad` | `== 64 B` | `64 B` | Single cache line `ScoutAgent` → `ScribeAgent` Base-243 threat fingerprint (`[u8; 52]`) + Gate-0x62 witness |
| **`TarpitCursor`** | `qasync-wire` | `== 2 B` | `1 B` | Stateless DPS cursor `{ room_id: u8, mala_step: u8 }` (`0` per-flow router RAM) |
| **`BitcosBlock8`** | `qasync-wire` | `== 2 B` | `1 B` | `[presence: u8, compacted_signs: u8]`; effective `8 + popcount(presence)` bits per 8 weights (`< 1.585 bits/wt` when `z > 0.375`) |
| **`L7MazeResponse`** | `qasync-squad` | `<= 2,048 B` payload | stack | Fixed-buffer zero-alloc HTTP HTML or Markdown `llms.txt` tarpit output |
| **`Arena<DEFAULT_ARENA_SIZE>`** | `qasync` | `65,536 B` (`64 KiB`) | `64 B` | Per-fiber bump arena with volatile `zeroize()` on exit or OTP supervisor restart |
