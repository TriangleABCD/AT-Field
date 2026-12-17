# SPDX-License-Identifier: Apache-2.0

.attribute arch, "rv64gc"
.option norvc

.equ STACK_PER_HART, 0x4000

.section .text.start
.global _start
_start:
.option push
.option norelax
    la   gp, __global_pointer$
.option pop

    csrw sstatus, zero
    csrw sie, zero

    bnez a0, .Lskip_bss
    la   t0, _bss_start
    la   t1, _bss_end
    bgeu t0, t1, .Lskip_bss
.Lbss_loop:
    sd   zero, 0(t0)
    addi t0, t0, 8
    bltu t0, t1, .Lbss_loop

.Lskip_bss:
    la   sp, _stack_end
    li   t2, STACK_PER_HART
    andi t3, a0, 7
    mul  t3, t3, t2
    sub  sp, sp, t3

    call rust_main

.Lhalt:
    wfi
    j    .Lhalt
