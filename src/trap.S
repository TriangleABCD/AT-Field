# SPDX-License-Identifier: Apache-2.0
#
# AT Field — M 模式 trap 向量（mtvec，direct 模式）。
#
# 语义见 src/trap.rs 与 decisions/2026-12-04-trap-takeover-v0.md：
#
#   1. `mscratch` 由 `trap::take_over()` 写成"本 hart 的 TrapFrame 地址"。
#      这是唯一能在**不破坏任何 GPR** 的前提下拿到内存地址的办法：
#      trap 进来时 sp/tp/gp 全都属于出事上下文，一个都不能先牺牲。
#   2. 换栈 = `csrrw sp, mscratch, sp`：sp 变 frame，mscratch 暂时存出事时的 sp。
#   3. t0 的旧值借 mscratch 周转一下（mscratch 里正好空出一个槽）。
#   4. 现场存进 frame，然后把 frame 地址还给 mscratch —— 这样重入时仍能找到现场。
#   5. 重入（depth != 0）不停机在汇编里，交给 Rust 打印后停。
#   6. 恢复顺序：mstatus → mepc → GPR → sp/t0（sp 必须最后换，否则没地方读现场）。
#
# 注：本文件由 global_asm!(include_str!(...)) 引入，不经 C 预处理器，注释用 `#`。

.equ HART_TRAP_OFFSET, 72       # offset_of!(Hart, trap)，hart.rs 有 const assert 绑死

.section .text
.align 4                       # mtvec.MODE=0（direct）要求 BASE 4 字节对齐
.global atfield_trap_vector
atfield_trap_vector:
    csrrw sp, mscratch, sp     # sp = frame; mscratch = 出事时的 sp
    csrrw t0, mscratch, t0     # t0 = 出事时的 sp; mscratch = t0 的旧值
    sd    t0, 16(sp)           # regs[2] = 出事时的 sp
    csrr  t0, mscratch         # t0 取回旧值
    sd    t0, 40(sp)           # regs[5] = t0
    csrw  mscratch, sp         # frame 归位（重入也能找到）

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

    ld   t0, 288(sp)           # depth
    bnez t0, .Ltrap_nested
    li   t0, 1
    sd   t0, 288(sp)

    # 切回 AT Field 本 hart 的栈顶（slot_state = frame - HART_TRAP_OFFSET，4 KiB 对齐）
    # 以及 tp / gp；直接拿 frame 当 sp 会向下踩坏 Hart 头部且破坏 16 字节栈对齐。
    mv   a0, sp
    addi sp, sp, -HART_TRAP_OFFSET
    mv   tp, sp
    .option push
    .option norelax
    la   gp, __global_pointer$
    .option pop
    call atfield_trap_dispatch # -> 0 = 恢复并 mret，1 = 停机
    li   t0, 1
    beq  a0, t0, .Ltrap_halt

    csrr sp, mscratch          # 取回 frame 指针（mscratch 始终保存 TrapFrame 地址）
    li   t0, 0
    sd   t0, 288(sp)           # depth 归零

    # mstatus / mepc 用 handler 可能改过的值（把 fault 注入回 S 就靠这个）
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

    # sp 与 t0 最后恢复：先把 frame 地址挪到 t0，再从 frame 里读真正的 sp/t0。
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
    call atfield_trap_nested   # 打印后停机，不返回

.Ltrap_halt:
    wfi
    j    .Ltrap_halt
