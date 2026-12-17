# SPDX-License-Identifier: Apache-2.0
# M-mode direct trap vector; `mscratch` holds this hart's `TrapFrame` address.

.equ HART_TRAP_OFFSET, 72       # offset_of!(Hart, trap) checked in hart.rs

.section .text
.align 4
.global atfield_trap_vector
atfield_trap_vector:
    csrrw sp, mscratch, sp
    csrrw t0, mscratch, t0
    sd    t0, 16(sp)
    csrr  t0, mscratch
    sd    t0, 40(sp)
    csrw  mscratch, sp

    sd ra, 8(sp)
    sd gp, 24(sp)
    sd tp, 32(sp)
    sd t1, 48(sp)
    sd t2, 56(sp)
    sd s0, 64(sp)
    sd s1, 72(sp)
    sd a0, 80(sp)
    sd a1, 88(sp)
    sd a2, 96(sp)
    sd a3, 104(sp)
    sd a4, 112(sp)
    sd a5, 120(sp)
    sd a6, 128(sp)
    sd a7, 136(sp)
    sd s2, 144(sp)
    sd s3, 152(sp)
    sd s4, 160(sp)
    sd s5, 168(sp)
    sd s6, 176(sp)
    sd s7, 184(sp)
    sd s8, 192(sp)
    sd s9, 200(sp)
    sd s10, 208(sp)
    sd s11, 216(sp)
    sd t3, 224(sp)
    sd t4, 232(sp)
    sd t5, 240(sp)
    sd t6, 248(sp)

    csrr t0, mepc
    sd   t0, 256(sp)
    csrr t0, mcause
    sd   t0, 264(sp)
    csrr t0, mtval
    sd   t0, 272(sp)
    csrr t0, mstatus
    sd   t0, 280(sp)

    ld   t0, 288(sp)
    bnez t0, .Ltrap_nested
    li   t0, 1
    sd   t0, 288(sp)

    # Switch to this hart's M-mode stack (slot_state = frame - HART_TRAP_OFFSET), tp, and gp.
    mv   a0, sp
    addi sp, sp, -HART_TRAP_OFFSET
    mv   tp, sp
    .option push
    .option norelax
    la   gp, __global_pointer$
    .option pop
    call atfield_trap_dispatch
    li   t0, 1
    beq  a0, t0, .Ltrap_halt

    csrr sp, mscratch
    li   t0, 0
    sd   t0, 288(sp)

    ld   t0, 280(sp)
    csrw mstatus, t0
    ld   t0, 256(sp)
    csrw mepc, t0

    ld ra, 8(sp)
    ld gp, 24(sp)
    ld tp, 32(sp)
    ld t1, 48(sp)
    ld t2, 56(sp)
    ld s0, 64(sp)
    ld s1, 72(sp)
    ld a0, 80(sp)
    ld a1, 88(sp)
    ld a2, 96(sp)
    ld a3, 104(sp)
    ld a4, 112(sp)
    ld a5, 120(sp)
    ld a6, 128(sp)
    ld a7, 136(sp)
    ld s2, 144(sp)
    ld s3, 152(sp)
    ld s4, 160(sp)
    ld s5, 168(sp)
    ld s6, 176(sp)
    ld s7, 184(sp)
    ld s8, 192(sp)
    ld s9, 200(sp)
    ld s10, 208(sp)
    ld s11, 216(sp)
    ld t3, 224(sp)
    ld t4, 232(sp)
    ld t5, 240(sp)
    ld t6, 248(sp)

    mv   t0, sp
    ld   sp, 16(t0)
    ld   t0, 40(t0)
    mret

.Ltrap_nested:
    mv   a0, sp
    addi sp, sp, -HART_TRAP_OFFSET
    mv   tp, sp
    .option push
    .option norelax
    la   gp, __global_pointer$
    .option pop
    call atfield_trap_nested

.Ltrap_halt:
    wfi
    j    .Ltrap_halt
