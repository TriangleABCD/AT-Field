/* SPDX-License-Identifier: Apache-2.0 */
/* AT Field — linker script.
 *
 * 装载地址固定在**机密半区的起点**：QEMU `virt` 用 -m 4G 时 RAM 为
 * 0x8000_0000..0x1_8000_0000，取后半段 0x1_0000_0000 起。
 * 这个地址是编译期常量，宿主固件按它跳转（见 src/start.S 的调用约定）。
 *
 * Symbols consumed by src/start.S:
 *   __global_pointer$  gp, 0x800 past the start of .sdata/.data
 *   _bss_start/_bss_end  区域必须 8 字节对齐（main.rs 的 clear_bss_once() 按
 *                        8 字节写零）
 *   _stack_top        初始 sp（栈向下生长）
 *
 * Symbols consumed by src/pmp.rs（PMP 条目的唯一真值源，改容量只改这里）:
 *   _conf_start        机密区起点（= 镜像起点 = 4G RAM 的上半区起点）
 *   _code_region_end   代码区终点（RX）；必须 ≥ _text_end 且 ≥ .rodata 末
 *   _tsm_data_end      TSM 自有数据区终点（RW），其后是 TVM 机密页池
 *   _conf_end          机密区终点（= RAM 顶；本配置要求 -m 4G）
 */

ENTRY(_start)

SECTIONS
{
    /* 机密区（AT Field 的总地盘）。
     *
     * 布局前提：`qemu -m 8G`，RAM = [0x8000_0000, 0x2_8000_0000)。
     *   宿主 RAM  [0x8000_0000, 0x1_8000_0000)  4 GiB
     *   DTB       [0x1_7ff8_0000, 0x1_8000_0000)  512 KiB（紧贴机密区下方）
     *   机密区    [0x1_8000_0000, 0x2_8000_0000)  4 GiB（= RAM 顶）
     *
     * 四个边界是**编译期常量**（要写进 PMP 条目，而 `L=1` 条目一写就锁死），
     * 且**只能在本文档里定义一次**：pmp.rs 从 `.conf_limits` 读，不自己写一份。
     * 改容量只改这里，然后两侧重新构建（QEMU 内存大小必须跟着改）。 */
    PROVIDE(_conf_start = 0x180000000);                   /* = 镜像起点 */
    /* 代码区（RX）64 KiB。16 KiB → 32 KiB → 40 KiB → 64 KiB，每次都是被 .rodata
     * （自检提示字符串）顶出去。64 KiB 之后给数据区也留了 64 KiB：
     * 三段现在是 [+0, +0x1_0000) 代码 RX / [+0x1_0000, +0x2_0000) 数据 RW /
     * 从 +0x2_0000 起是每-hart 区。 */
    PROVIDE(_code_region_end = _conf_start + 0x10000);    /* 64 KiB：代码区（RX） */
    PROVIDE(_tsm_data_end = _conf_start + 0x4000000);     /* 64 MiB：数据/栈/堆（RW） */
    PROVIDE(_conf_end = 0x280000000);                     /* RAM 顶（-m 8G） */

    /* ② 每-hart 区的几何参数：链接期定死，启动期只做一次乘法（start.S 里）。
     * 每格 = 栈（在下，向下生长）+ 状态结构（在上，tp 指向它）。 */
    PROVIDE(_stack_per_hart = 0x8000);                    /* 32 KiB */
    PROVIDE(_hart_state_size = 0x1000);                   /* 4 KiB */
    PROVIDE(_hart_stride = _stack_per_hart + _hart_state_size);   /* 0x9000 */
    PROVIDE(_hart_capacity = 8);
    PROVIDE(_hart_area_start = _conf_start + 0x20000);
    PROVIDE(_hart_area_end = _hart_area_start + _hart_capacity * _hart_stride);
    /* ③ 运行期区起点（堆从这里往上长，到 _tsm_data_end 为止）。 */
    PROVIDE(_heap_start = _hart_area_end);

    /* ORAM 受保护窗口：32 MiB，落在页池的地址区间里，但由设备接管、**不进页账本**。
     * 所以池起点上移一个窗口；池页数 = 0xFA000 = 1,024,000。
     * 与 layout.rs 的 oram_win_start()/oram_win_size() 必须一致（有 ASSERT 兜底）。 */
    PROVIDE(_oram_win_size = 0x2000000);
    PROVIDE(_pool_start = _tsm_data_end + _oram_win_size);

    . = _conf_start;

    .text : {
        *(.text.entry)
        *(.text .text.*)
        . = ALIGN(8);
        PROVIDE(_text_end = .);
    }

    .rodata : {
        *(.rodata .rodata.*)
        . = ALIGN(8);
    }

    /* 把四个边界当**数据**放在镜像里：pmp.rs 直接用符号**地址**取不到它们
     * （边界离镜像 4 GiB，超出 PC 相对重定位的 ±512 KiB）。这个段必须落在
     * 镜像内部、且在 RX 区（只读），所以放在 .rodata 后面。 */
    .conf_limits : {
        . = ALIGN(8);
        PROVIDE(_conf_limits = ABSOLUTE(.));
        QUAD(_conf_start)          /* 必须是 QUAD：LONG 只有 4 字节，且会截断 >4 GiB 的地址 */
        QUAD(_code_region_end)
        QUAD(_tsm_data_end)
        QUAD(_conf_end)
        QUAD(_hart_area_start)
        QUAD(_hart_stride)
        QUAD(_heap_start)
        QUAD(_pool_start)
        . = ALIGN(8);
    }

    /* 把可写段推到代码区之外：PMP 的代码区是 RX（不可写），而 .rodata 还在里面；
     * 从 .data 开始必须越过 `_code_region_end`，否则写 .data 会被自己的 PMP 拦住。
     * 直接钉到 `_code_region_end`（而不是 ALIGN(0x4000)）：代码区一涨，
     * ALIGN 可能落在 RX 区内部，.data 会变成不可写。 */
    . = _code_region_end;

    .data : {
        *(.sdata .sdata.*)
        *(.data .data.*)
        . = ALIGN(8);
        PROVIDE(__global_pointer$ = . + 0x800);
    }

    .bss : {
        . = ALIGN(8);
        PROVIDE(_bss_start = .);
        *(.sbss .sbss.*)
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(8);
        PROVIDE(_bss_end = .);
    }

    /* ② 每-hart 区：8 格 × (32 KiB 栈 + 4 KiB 状态)，NOLOAD。
     *
     * 布局（每格，见 start.S 与 hart.rs）：
     *   slot_base + 0x0000 .. +0x8000   栈（向下生长，sp 初值 = +0x8000）
     *   slot_base + 0x8000 .. +0x9000   状态结构（tp 指向这里；
     *                                   最前面 5 个字是调用者上下文，start.S 写）
     *
     * 为什么独立成段、不放进 .bss：①primary 会清 .bss，而这里存着当前 hart 正在用的
     * ra/sp/gp/s0/tp；②它必须按固定步长排布，靠 hartid 乘法定位，不能跟着 .bss 涨缩。 */
    . = _hart_area_start;
    .hart_area (NOLOAD) : {
        . = . + (_hart_area_end - _hart_area_start);
    }

    /* 编译期护栏：入口必须是机密区的第一个字节，宿主固件才敢按常量跳。 */
    ASSERT(_start == _conf_start, "AT Field entry must sit at the confidential region base")

    /* 代码区必须装得下 .text + .rodata + .conf_limits（8 个 QUAD = 64 字节）。 */
    ASSERT(_conf_limits + 64 <= _code_region_end,
           "AT Field .conf_limits escaped the RX region (_code_region_end)")

    /* 镜像（.data/.bss）不能越过每-hart 区的起点，否则清 .bss 会打到栈/状态。 */
    ASSERT(_bss_end <= _hart_area_start,
           "AT Field image data overlapped the per-hart area (_hart_area_start)")

    /* 分段必须相接且都在机密区内。 */
    ASSERT(_hart_area_end == _heap_start, "per-hart area must end where the heap starts")
    ASSERT(_heap_start < _tsm_data_end, "runtime heap must be non-empty")
    ASSERT(_conf_start + 0x20000 == _hart_area_start, "per-hart area must follow the image")
    /* 这三个值在 start.S 里以 `.equ` 重复了一遍（`li` 不能吃符号），这里绑死。 */
    ASSERT(_hart_capacity == 8, "hart capacity must match start.S (HART_CAPACITY)")
    ASSERT(_hart_stride == 0x9000, "hart stride must match start.S (HART_STRIDE)")
    ASSERT(_stack_per_hart == 0x8000, "stack size must match start.S (STACK_PER_HART)")

    /* 分区顺序必须严格递增，TOR 链才成立。 */
    ASSERT(_conf_start < _code_region_end, "code region must be non-empty")
    ASSERT(_code_region_end < _tsm_data_end, "TSM data region must be non-empty")
    ASSERT(_tsm_data_end < _pool_start, "the ORAM window must sit above the TSM data region")
    ASSERT(_pool_start < _conf_end, "TVM pool must be non-empty")
    ASSERT(_pool_start == _tsm_data_end + 0x2000000,
           "pool start must skip the 32 MiB ORAM window (layout.rs oram_win_size)")

    /* 账本预算（链接期就失败，不要等启动到一半）：
     *   台账 = 每页 2 B；位图 = 每 64 页 8 B。
     * 两者都要从启动期堆里切出来。改 PageInfo 大小 / 池范围 / _tsm_data_end 时先撞这里。 */
    ASSERT(((_conf_end - _pool_start) / 0x1000) * 2
           + (((_conf_end - _pool_start) / 0x1000 + 63) / 64) * 8
           <= _tsm_data_end - _heap_start,
           "page ledger + bitmap must fit in the TSM heap")

}
