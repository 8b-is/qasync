// ============================================================================
// qasync-wire (`QWIRE64A`) — Bare-Metal AArch64 Integer-Only NetSec Capsule
// Zero-Alloc · Zero-Float (`FP_OPS = 0`) · Zero NEON · Zero `svc`/`hvc`/`smc`
// Bit-identical ARMv8-A twin of `qasync_wire_netsec_x86_64.fasm`
//
// Exports (both bare-metal ELF and macOS Mach-O `_` aliases):
//   1. qwire_base243_valid64_aa64(x0 = *const u8 line64) -> w0 (1 valid, 0 sentinel)
//   2. qwire_vlan_check_aa64(w0 = u16 outer_et, w1 = u16 inner_et, w2 = u32 allow_qinq) -> w0
//   3. qwire_ip_frag_check_aa64(w0 = prev_s, w1 = prev_len, w2 = cur_off8, w3 = cur_len) -> w0
//   4. qwire_port_hop_aa64(x0 = epoch_key, x1 = time_slot) -> w0 (port 1024..65534)
//   5. qwire_vpn_replay_aa64(x0 = *mut ReplayState, x1 = seq) -> w0 (1 admit, 0 replay/old)
//   6. qwire_ternary_majority3_aa64(w0 = i8 v0, w1 = i8 v1, w2 = i8 v2) -> w0 (Byzantine k=3)
// ============================================================================

.text
.balign 8

#ifndef __APPLE__
.ascii "QWIRE64A"
.word 1
.word 0
.word 0
.word 0
#endif

// 1. Branchless Base-243 domain gate (returns 1 iff all 64 bytes <= 242)
.globl qwire_base243_valid64_aa64
.globl _qwire_base243_valid64_aa64
.balign 4
qwire_base243_valid64_aa64:
_qwire_base243_valid64_aa64:
    mov     w1, #1
    mov     w2, #64
1:
    ldrb    w3, [x0], #1
    cmp     w3, #242
    csel    w1, wzr, w1, hi
    subs    w2, w2, #1
    b.ne    1b
    mov     w0, w1
    ret

// 2. 802.1Q (0x8100) / 802.1ad (0x88A8) double-tag VLAN hop detector
.globl qwire_vlan_check_aa64
.globl _qwire_vlan_check_aa64
.balign 4
qwire_vlan_check_aa64:
_qwire_vlan_check_aa64:
    cbnz    w2, 2f
    uxth    w0, w0
    uxth    w1, w1
    movz    w3, #0x8100
    movz    w4, #0x88A8
    cmp     w0, w3
    b.eq    1f
    cmp     w0, w4
    b.ne    2f
1:
    cmp     w1, w3
    b.eq    3f
    cmp     w1, w4
    b.eq    3f
2:
    mov     w0, #1
    ret
3:
    mov     w0, #0
    ret

// 3. IPv4 RFC 1858 tiny-fragment split + Teardrop overlap + 64 KiB overflow
.globl qwire_ip_frag_check_aa64
.globl _qwire_ip_frag_check_aa64
.balign 4
qwire_ip_frag_check_aa64:
_qwire_ip_frag_check_aa64:
    uxth    w0, w0                  // prev_start
    uxth    w1, w1                  // prev_len
    uxth    w2, w2                  // cur_off8
    uxth    w3, w3                  // cur_len
    cmp     w2, #1
    b.eq    2f
    cbz     w3, 2f
    lsl     w4, w2, #3              // cur_start = cur_off8 * 8
    add     w5, w4, w3              // cur_end = cur_start + cur_len
    movz    w6, #0xFFFF
    cmp     w5, w6
    b.hi    2f
    cbz     w1, 1f
    add     w7, w0, w1              // prev_end = prev_start + prev_len
    cmp     w4, w7
    b.hs    1f
    cmp     w0, w5
    b.hs    1f
2:
    mov     w0, #0
    ret
1:
    mov     w0, #1
    ret

// 4. Deterministic SplitMix64 port hopper (bit-identical to Rust & x86_64 FASM)
.globl qwire_port_hop_aa64
.globl _qwire_port_hop_aa64
.balign 4
qwire_port_hop_aa64:
_qwire_port_hop_aa64:
    // golden = 0x9E37_79B9_7F4A_7C15
    movz    x2, #0x7C15
    movk    x2, #0x7F4A, lsl #16
    movk    x2, #0x79B9, lsl #32
    movk    x2, #0x9E37, lsl #48
    mul     x1, x1, x2
    eor     x0, x0, x1
    eor     x0, x0, x0, lsr #30
    // c1 = 0xBF58_476D_1CE4_E5B9
    movz    x2, #0xE5B9
    movk    x2, #0x1CE4, lsl #16
    movk    x2, #0x476D, lsl #32
    movk    x2, #0xBF58, lsl #48
    mul     x0, x0, x2
    eor     x0, x0, x0, lsr #27
    // c2 = 0x94D0_49BB_1331_11EB
    movz    x2, #0x11EB
    movk    x2, #0x1331, lsl #16
    movk    x2, #0x49BB, lsl #32
    movk    x2, #0x94D0, lsl #48
    mul     x0, x0, x2
    eor     x0, x0, x0, lsr #31
    uxth    w0, w0
    movz    w3, #64511              // 65535 - 1024
    udiv    w4, w0, w3
    msub    w0, w4, w3, w0          // w0 = w0 % 64511
    add     w0, w0, #1024
    ret

// 5. RFC 6479 64-bit sliding VPN replay window (State: [0]=last_seq, [8]=bitmap, [16]=init)
.globl qwire_vpn_replay_aa64
.globl _qwire_vpn_replay_aa64
.balign 4
qwire_vpn_replay_aa64:
_qwire_vpn_replay_aa64:
    ldr     x2, [x0, #16]
    cbnz    x2, 1f
    mov     x3, #1
    str     x3, [x0, #16]
    str     x1, [x0, #0]
    str     x3, [x0, #8]
    mov     w0, #1
    ret
1:
    ldr     x2, [x0, #0]            // last_seq
    cmp     x1, x2
    b.hi    2f
    sub     x3, x2, x1              // delta = last_seq - seq
    cmp     x3, #64
    b.hs    4f
    ldr     x4, [x0, #8]            // bitmap
    mov     x5, #1
    lsl     x5, x5, x3
    tst     x4, x5
    b.ne    4f                      // duplicate replay!
    orr     x4, x4, x5
    str     x4, [x0, #8]
    mov     w0, #1
    ret
2:
    sub     x3, x1, x2              // shift = seq - last_seq
    str     x1, [x0, #0]
    cmp     x3, #64
    b.hs    3f
    ldr     x4, [x0, #8]
    lsl     x4, x4, x3
    orr     x4, x4, #1
    str     x4, [x0, #8]
    mov     w0, #1
    ret
3:
    mov     x4, #1
    str     x4, [x0, #8]
    mov     w0, #1
    ret
4:
    mov     w0, #0
    ret

// 6. Byzantine k=3 ternary majority (integer-only, branchless-safe)
.globl qwire_ternary_majority3_aa64
.globl _qwire_ternary_majority3_aa64
.balign 4
qwire_ternary_majority3_aa64:
_qwire_ternary_majority3_aa64:
    sxtb    w0, w0
    sxtb    w1, w1
    sxtb    w2, w2
    cmp     w0, w1
    b.eq    1f
    cmp     w0, w2
    b.eq    1f
    cmp     w1, w2
    b.eq    2f
    mov     w0, #0
    ret
2:
    mov     w0, w1
1:
    ret
