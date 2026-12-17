# SPDX-License-Identifier: Apache-2.0
#
# Cassius — TVM 侧测试负载的入口。
#
# 将来它由 AT Field 在 VS-mode 里开始执行（`run_tvm_vcpu` 恢复 vCPU 状态后 `mret`）：
# a0 = hartid（由 TSM 填），a1 = 保留。**不假设任何人替我们准备好环境**——gp、sp、
# .bss、sstatus/sie 都在这里自己弄（与 longinus 同一套做法，但它是宿主、我们是 guest）。
#
# 注意：这里清的是 **VS 视角**的 CSR。`sstatus`/`sie` 在 V=1 时是虚拟化的
# （`vsstatus`/`vsie`），所以这段代码在 VS 里执行时改的是 guest 自己的那份。
#
# 注：本文件由 global_asm!(include_str!(...)) 引入，不经 C 预处理器，注释用 `#`。

.attribute arch, "rv64gc"
.option norvc

.equ STACK_PER_HART, 0x4000   # 16 KiB；与链接脚本的 ASSERT 绑定

.section .text.start
.global _start
_start:
    # 1. gp：Rust 靠它取 .sdata/.data。
.option push
.option norelax
    la   gp, __global_pointer$
.option pop

    # 2. 清虚拟化后的 S 态 CSR（V=1 时写的是 vsstatus/vsie）。
    csrw sstatus, zero
    csrw sie, zero

    # 3. 清 .bss：只有 hart 0 做（.bss 是整份镜像共享的）。
    bnez a0, .Lskip_bss
    la   t0, _bss_start
    la   t1, _bss_end
    bgeu t0, t1, .Lskip_bss
.Lbss_loop:
    sd   zero, 0(t0)
    addi t0, t0, 8
    bltu t0, t1, .Lbss_loop

    # 4. 栈：每 hart 一段。
.Lskip_bss:
    la   sp, _stack_end
    li   t2, STACK_PER_HART
    andi t3, a0, 7
    mul  t3, t3, t2
    sub  sp, sp, t3

    # 5. 进 Rust。
    call rust_main

.Lhalt:
    wfi
    j    .Lhalt
