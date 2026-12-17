# SPDX-License-Identifier: Apache-2.0
#
# Longinus — S 态入口。
#
# 由固件 `mret` 进来：a0 = hartid，a1 = opaque（我们这一版传的是下一阶段 FDT 地址，
# 见固件的 `boot::enter_stage`）。**不假设 M 态替我们准备好任何东西**——gp、sp、
# .bss、sstatus/sie 都在这里自己弄，这一点照抄 Salus 的 TELLUS。
#
# 注：本文件由 global_asm!(include_str!(...)) 引入，不经 C 预处理器，注释用 `#`。

.attribute arch, "rv64gc"
.option norvc

.equ STACK_PER_HART, 0x4000   # 16 KiB；与 linker script 的 ASSERT 绑定

.section .text.start
.global _start
_start:
    # 1. gp：Rust 靠它取 .sdata/.data，必须在任何 Rust 代码之前设好。
.option push
.option norelax
    la   gp, __global_pointer$
.option pop

    # 2. 清 S 态自己的 CSR：M 态可能把上一次运行的值留着。
    csrw sstatus, zero
    csrw sie, zero

    # 3. 清 .bss：**只有 boot hart（hartid 0）做**。
    #    .bss 是整份镜像共享的；后到的 hart 再清一次，会把前一个 hart 正在用的
    #    静态量（例如 trap 判据）一并抹掉。
    bnez a0, .Lskip_bss
    la   t0, _bss_start
    la   t1, _bss_end
    bgeu t0, t1, .Lskip_bss
.Lbss_loop:
    sd   zero, 0(t0)
    addi t0, t0, 8
    bltu t0, t1, .Lbss_loop

    # 4. 栈：每 hart 一段，避免并发踩踏（栈区总大小由 linker script 的 ASSERT 绑定）。
.Lskip_bss:
    la   sp, _stack_end
    li   t2, STACK_PER_HART
    andi t3, a0, 7
    mul  t3, t3, t2
    sub  sp, sp, t3

    # 5. 进 Rust。a0/a1 原样传下去（hartid / FDT 地址）。
    call rust_main

    # rust_main 是 `-> !`，正常不会回到这里；万一回来了就停下，别跑野。
.Lhalt:
    wfi
    j    .Lhalt
