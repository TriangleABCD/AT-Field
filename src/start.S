# SPDX-License-Identifier: Apache-2.0
# Entry called by host firmware: a0=hartid, a1=role(0=primary,1=secondary), a2=fdt, a3=foreign_trap.

.attribute arch, "rv64gc"
.option norvc

# Must match linker.ld ASSERTs.
.equ HART_CAPACITY,  8
.equ HART_STRIDE,    0x9000
.equ STACK_PER_HART, 0x8000

.section .text.entry
.global _start
_start:
    li   t0, HART_CAPACITY
    bgeu a0, t0, .Lhalt

    la   t1, _hart_area_start
    li   t2, HART_STRIDE
    mul  t3, a0, t2
    add  t1, t1, t3
    li   t2, STACK_PER_HART
    add  t1, t1, t2

    # Save caller ra/sp/gp/s0/tp into the first 5 words of this hart's slot.
    mv   t4, tp
    sd   ra, 0(t1)
    sd   sp, 8(t1)
    sd   gp, 16(t1)
    sd   s0, 24(t1)
    sd   t4, 32(t1)
    mv   tp, t1

    .option push
    .option norelax
    la   gp, __global_pointer$
    .option pop
    mv   sp, tp

    mv   t0, a3
    bnez a1, .Lsecondary_entry
.Lprimary_entry:
    mv   a1, a2
    mv   a2, t0
    call _primary_main
    j    .Lepilogue
.Lsecondary_entry:
    mv   a1, a2
    mv   a2, t0
    call _secondary_main

.Lepilogue:
    ld   ra, 0(tp)
    ld   sp, 8(tp)
    ld   gp, 16(tp)
    ld   s0, 24(tp)
    ld   t0, 32(tp)
    mv   tp, t0
    ret

.Lhalt:
    wfi
    j    .Lhalt
