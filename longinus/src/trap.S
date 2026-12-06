# SPDX-License-Identifier: Apache-2.0
#
# Longinus — S 模式 trap 向量（stvec，direct 模式）。
#
# 只为一件事存在：让"PMP 拒绝访问"这件事**留下证据**。不装它的话，S 模式的违例
# 会被固件反射回 `stvec`（=0），于是变成反复在 PC=0 取指的 trap 循环——实测 20 秒
# 刷了 870 万次，什么都看不出来。
#
# 进来时不做寄存器保存、直接跳 Rust：Rust 侧打印完就停机，不返回。
#
# 注：本文件由 global_asm!(include_str!(...)) 引入，注释用 `#`。

.section .text
.align 4
.global longinus_trap_vector
longinus_trap_vector:
    csrr a0, scause
    csrr a1, sepc
    csrr a2, stval
    j    longinus_trap_report

# VS-mode 的 trap 向量（vstvec）。进来说明 VS 里出了意外（或者在 VS 里装了向量却
# 被别的东西截获），只为一件事：把 vscause/vsepc/vstval 打出来。
.section .text
.align 4
.global longinus_vs_trap
longinus_vs_trap:
    csrr a0, vscause
    csrr a1, vsepc
    csrr a2, vstval
    j    longinus_vs_trap_report
