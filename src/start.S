# SPDX-License-Identifier: Apache-2.0
#
# AT Field — 被宿主固件调用的入口（**不是**冷启动入口）。
#
# 调用约定（宿主固件侧遵守）：
#   a0 = hartid
#   a1 = 角色：0 = boot hart（primary），1 = 其它 hart（secondary）
#   a2 = 下一阶段 FDT 的物理地址（0 = 固件没给）
#   ra = 返回地址
#   sp / gp / tp = 调用者的，AT Field 必须原样还回去
#
# 本入口**不碰 trap 相关的 CSR**（mtvec / 委派 / mstatus / mie 都归固件）；
# trap 接管是后续步骤，等能转发陌生 trap 了再谈。
#
# 每次进来做三件事：
#   1. 算出本 hart 在 ② 段（每-hart 区）的那一格，
#      tp = 该格栈顶 = 状态结构地址（布局见 linker.ld 与 src/hart.rs）
#   2. 把调用者的 ra/sp/gp/s0/tp 存进该格最前面 5 个字
#   3. gp 指向自己的 .sdata、sp 用自己的栈
#
# 注：本文件由 global_asm!(include_str!(...)) 引入，不经 C 预处理器，注释用 `#`。

.attribute arch, "rv64gc"
.option norvc

# ② 段的几何参数。**必须与 linker.ld 一致**：脚本里有 ASSERT 绑死这三个值，
# 任何一边改动而另一边没跟上，链接阶段就会报错（`li` 吃不了符号，所以只能在这儿
# 写常量）。
.equ HART_CAPACITY,  8
.equ HART_STRIDE,    0x9000      # 32 KiB 栈 + 4 KiB 状态
.equ STACK_PER_HART, 0x8000

.section .text.entry
.global _start
_start:
    # 0. hartid 越界就停机。**先检查再算地址**：否则会算到别人那一格并写坏它。
    #    （论文项目不做恢复：越界说明配置错了，停下来比继续安全。）
    li   t0, HART_CAPACITY
    bgeu a0, t0, .Lhalt

    # 1. 槽位计算：t1 = _hart_area_start + hartid * _hart_stride + _stack_per_hart
    la   t1, _hart_area_start
    li   t2, HART_STRIDE
    mul  t3, a0, t2
    add  t1, t1, t3
    li   t2, STACK_PER_HART
    add  t1, t1, t2

    # 2. 保存调用者上下文。tp 的旧值先挪到 t4 —— 下一步马上就要覆盖 tp。
    mv   t4, tp
    sd   ra, 0(t1)
    sd   sp, 8(t1)
    sd   gp, 16(t1)
    sd   s0, 24(t1)
    sd   t4, 32(t1)
    mv   tp, t1                 # tp 从此指向本 hart 的状态结构

    # 3. 切到 AT Field 自己的运行环境（栈就在 tp 处，向下生长）。
    .option push
    .option norelax
    la   gp, __global_pointer$
    .option pop
    mv   sp, tp

    # 4. 按角色分派。Rust 侧签名是 (_hartid, fdt, hooks)：角色只在汇编里看，
    #    FDT 搬到 a1、固件的 trap 转发入口（a3）搬到 a2。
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

    # 5. 原样还回调用者环境（含 tp）。
.Lepilogue:
    ld   ra, 0(tp)
    ld   sp, 8(tp)
    ld   gp, 16(tp)
    ld   s0, 24(tp)
    ld   t0, 32(tp)             # 调用者的旧 tp 先读出来，再覆盖 tp
    mv   tp, t0
    ret

.Lhalt:
    wfi
    j    .Lhalt
