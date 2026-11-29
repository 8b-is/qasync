// ============================================================================
// qasync-squad (`QTARP64A`) — Bare-Metal AArch64 Integer-Only Tarpit Maze Capsule
// Zero-Alloc · Zero-Float (`FP_OPS = 0`) · Zero NEON · Zero `svc`/`hvc`/`smc` · Bounded `mod 108` Exit
// Bit-identical ARMv8-A twin of `qasync_tarpit_x86_64.fasm`
//
// Entrypoints (AAPCS64, exported with both ELF and macOS Mach-O `_` symbols):
//   1. qtarpit_backoff_aa64(w0 = u32 next_step) -> w0 = (next_step + 1)^2 * 16
//   2. qtarpit_step_tile64_aa64(x0 = u64 flow_seed, w1 = u8 room_id, w2 = u8 mala_step,
//        w3 = u8 probe_byte, x4 = *mut u8 tile64) -> w0
//        Returns (next_room << 8) | next_step, or 0xFFFF if mala_step >= 107 (exit bound!)
// ============================================================================

.text
.balign 8

#ifndef __APPLE__
.ascii "QTARP64A"
.word 1
.word 0
.word 0
.word 0
#endif

// ----------------------------------------------------------------------------
// 1. qtarpit_backoff_aa64(w0 = next_step) -> w0 = (next_step + 1)^2 * 16
// ----------------------------------------------------------------------------
.globl qtarpit_backoff_aa64
.globl _qtarpit_backoff_aa64
.balign 4
qtarpit_backoff_aa64:
_qtarpit_backoff_aa64:
    add     w0, w0, #1
    mul     w0, w0, w0
    lsl     w0, w0, #4
    ret

// ----------------------------------------------------------------------------
// 2. qtarpit_step_tile64_aa64: renders 8x8 ASCII-ternary MazeTile64 (`#`/`.`/`+`)
//    directly into `[x4..x4+64]` with 0 heap, 0 stack, and strict `mala_step < 107` exit!
// ----------------------------------------------------------------------------
.globl qtarpit_step_tile64_aa64
.globl _qtarpit_step_tile64_aa64
.balign 4
qtarpit_step_tile64_aa64:
_qtarpit_step_tile64_aa64:
    uxtb    w1, w1                  // room_id
    uxtb    w2, w2                  // mala_step
    uxtb    w3, w3                  // probe_byte
    cmp     w2, #107
    b.hs    5f                      // HardDropExitReached (mod 108 bound)

    // Preload SplitMix64 constants into caller-saved x11, x12
    // c1 = 0xBF58_476D_1CE4_E5B9
    movz    x11, #0xE5B9
    movk    x11, #0x1CE4, lsl #16
    movk    x11, #0x476D, lsl #32
    movk    x11, #0xBF58, lsl #48
    // c2 = 0x94D0_49BB_1331_11EB
    movz    x12, #0x11EB
    movk    x12, #0x1331, lsl #16
    movk    x12, #0x49BB, lsl #32
    movk    x12, #0x94D0, lsl #48

    // state_seed = mix_u64(flow_seed ^ (room_id << 16) ^ (mala_step << 8) ^ probe_byte)
    orr     w8, w3, w2, lsl #8
    orr     w8, w8, w1, lsl #16     // zero-extends w8 into x8
    eor     x8, x0, x8
    eor     x8, x8, x8, lsr #30
    mul     x8, x8, x11
    eor     x8, x8, x8, lsr #27
    mul     x8, x8, x12
    eor     x5, x8, x8, lsr #31     // x5 = state_seed

    mov     x6, #0                  // idx = 0..63
    mov     x10, #3                 // divisor 3

1:
    lsr     w7, w6, #3              // row = idx >> 3
    and     w9, w6, #7              // col = idx & 7
    cbz     w7, 2f                  // row == 0 -> '#'
    cmp     w7, #7
    b.eq    2f                      // row == 7 -> '#'
    cbz     w9, 2f                  // col == 0 -> '#'
    cmp     w9, #7
    b.eq    2f                      // col == 7 -> '#'

    // Interior cell: h = mix_u64(state_seed ^ idx) % 3 -> '#', '.', '+'
    eor     x8, x5, x6
    eor     x8, x8, x8, lsr #30
    mul     x8, x8, x11
    eor     x8, x8, x8, lsr #27
    mul     x8, x8, x12
    eor     x8, x8, x8, lsr #31
    udiv    x7, x8, x10             // x7 = h / 3
    msub    x8, x7, x10, x8         // x8 = h % 3
    cbz     w8, 2f                  // 0 -> '#' (-1 wall)
    cmp     w8, #1
    b.eq    3f                      // 1 -> '.' (0 fog corridor)
    mov     w13, #43                // '+' (+1 decoy recursive portal)
    b       4f
3:
    mov     w13, #46                // '.' (0 fog corridor)
    b       4f
2:
    mov     w13, #35                // '#' (-1 wall)
4:
    strb    w13, [x4, x6]
    add     x6, x6, #1
    cmp     x6, #64
    b.lo    1b

    // next_room = mix_u64(state_seed ^ 0x6262) % 243
    movz    x7, #0x6262
    eor     x8, x5, x7
    eor     x8, x8, x8, lsr #30
    mul     x8, x8, x11
    eor     x8, x8, x8, lsr #27
    mul     x8, x8, x12
    eor     x8, x8, x8, lsr #31
    mov     x10, #243
    udiv    x7, x8, x10
    msub    x8, x7, x10, x8         // w8 = next_room (0..242)
    add     w9, w2, #1              // next_step = mala_step + 1
    orr     w0, w9, w8, lsl #8      // (next_room << 8) | next_step
    ret

5:
    movz    w0, #0xFFFF             // HardDropExitReached (mod 108 bound)
    ret
