// ============================================================================
// TRIDENT-D × TCSS (`TRID64A2`) — Bare-Metal AArch64 Integer-Only Twin
// Zero-Alloc · Zero-Float (`FP_OPS = 0`) · Zero NEON · Zero Multiply · Zero Syscalls
// Bit-identical ARMv8-A twin of `trident_tcss_x86_64.fasm`:
//   1. trident_hrp_wht8_aa64(x0 = *mut i32 x8) — 8-lane integer WHT butterfly
//   2. trident_tpcp_bitcos_dot8_aa64(x0 = *const u8 bitcos2, x1 = *const i8 act8) -> w0
//   3. trident_degp_gate_aa64(x0 = base, x1 = patch, x2 = res_sq, x3 = max_sq) -> x0
// ============================================================================

.text
.balign 8

#ifndef __APPLE__
.ascii "TRID64A2"
.word 2
.word 0
.word 0
.word 0
#endif

// Plane 1 (HRP): 8-lane in-place integer Walsh-Hadamard butterfly (pure add/sub)
.globl trident_hrp_wht8_aa64
.globl _trident_hrp_wht8_aa64
.balign 4
trident_hrp_wht8_aa64:
_trident_hrp_wht8_aa64:
    ldp     w1, w2, [x0, #0]
    ldp     w3, w4, [x0, #8]
    ldp     w5, w6, [x0, #16]
    ldp     w7, w8, [x0, #24]

    // Stage 1 (stride 1)
    add     w9,  w1, w2
    sub     w2,  w1, w2
    mov     w1,  w9
    add     w9,  w3, w4
    sub     w4,  w3, w4
    mov     w3,  w9
    add     w9,  w5, w6
    sub     w6,  w5, w6
    mov     w5,  w9
    add     w9,  w7, w8
    sub     w8,  w7, w8
    mov     w7,  w9

    // Stage 2 (stride 2)
    add     w9,  w1, w3
    sub     w3,  w1, w3
    mov     w1,  w9
    add     w9,  w2, w4
    sub     w4,  w2, w4
    mov     w2,  w9
    add     w9,  w5, w7
    sub     w7,  w5, w7
    mov     w5,  w9
    add     w9,  w6, w8
    sub     w8,  w6, w8
    mov     w6,  w9

    // Stage 3 (stride 4)
    add     w9,  w1, w5
    sub     w5,  w1, w5
    mov     w1,  w9
    add     w9,  w2, w6
    sub     w6,  w2, w6
    mov     w2,  w9
    add     w9,  w3, w7
    sub     w7,  w3, w7
    mov     w3,  w9
    add     w9,  w4, w8
    sub     w8,  w4, w8
    mov     w4,  w9

    stp     w1, w2, [x0, #0]
    stp     w3, w4, [x0, #8]
    stp     w5, w6, [x0, #16]
    stp     w7, w8, [x0, #24]
    ret

// Plane 2 (TPCP): BITCOS branchless zero-multiply dot product + all-zero instant skip
.globl trident_tpcp_bitcos_dot8_aa64
.globl _trident_tpcp_bitcos_dot8_aa64
.balign 4
trident_tpcp_bitcos_dot8_aa64:
_trident_tpcp_bitcos_dot8_aa64:
    ldrb    w2, [x0, #0]            // w2 = presence mask
    mov     w9, #0                  // accumulator = 0
    cbz     w2, 3f                  // instant all-zero tile skip!
    ldrb    w3, [x0, #1]            // w3 = compacted signs
    mov     w4, #0                  // lane i = 0..7
    mov     w5, #0                  // compacted sign bit index
1:
    ldrsb   w6, [x1, x4]            // activation i8
    lsr     w7, w2, w4
    tst     w7, #1
    b.eq    2f
    // Active lane: sign bit at w5 determines -1 (1) vs +1 (0)
    lsr     w8, w3, w5
    neg     w10, w6
    tst     w8, #1
    csel    w11, w10, w6, ne
    add     w9, w9, w11
    add     w5, w5, #1
2:
    add     w4, w4, #1
    cmp     w4, #8
    b.lo    1b
3:
    mov     w0, w9
    ret

// Plane 3 (DEGP): Fail-closed integer Frobenius-squared DWMIP comparator
.globl trident_degp_gate_aa64
.globl _trident_degp_gate_aa64
.balign 4
trident_degp_gate_aa64:
_trident_degp_gate_aa64:
    cmp     x2, x3
    csel    x0, x1, x0, ls          // if residual_sq <= max_sq => patch (x1), else base (x0)
    ret
