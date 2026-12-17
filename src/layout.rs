// SPDX-License-Identifier: Apache-2.0

//! AT Field 的地址空间：**三段**，几何参数来自 `linker.ld`。
//!
//! ```text
//! conf_start ┌───────────────────────────────────────────────┐
//!            │ ① 镜像区（链接期定）                          │
//!            │    代码 RX：[conf_start, +0x4_0000)（256 KiB）│  PMP 7
//!            │    数据 RW：.data/.bss，到 +0x5_0000 为止     │  PMP 8 从这里起
//! +0x5_0000  ├───────────────────────────────────────────────┤
//!            │ ② 每-hart 区（启动期定）                      │
//!            │    8 格 × (32 KiB 栈 + 4 KiB 状态)            │
//! +0x9_8000  ├───────────────────────────────────────────────┤
//!            │ ③ 运行期区                                    │
//!            │    TSM 启动期堆 → 到 +64 MiB 为止             │
//! +0x0400_0000│   ORAM 窗口 32 MiB（设备接管，不进账本）      │  PMP 9
//! +0x0600_0000│   TVM 机密页池                                │  PMP 10
//! conf_end   └───────────────────────────────────────────────┘
//! ```
//!
//! **唯一定义处是 `linker.ld`**：这里不重复写常量，而是通过 `.conf_limits` 数据段
//! 把它们读进来（不能直接取符号地址——边界离镜像 4 GiB，PC 相对重定位会溢出；
//! 也不能用 `LONG()`——只有 4 字节且会截断）。

/// `linker.ld` `.conf_limits` 段的内容，顺序必须与脚本一致。
#[derive(Clone, Copy)]
#[repr(C)]
struct Limits {
    conf_start: usize,
    code_region_end: usize,
    tsm_data_end: usize,
    conf_end: usize,
    hart_area_start: usize,
    hart_stride: usize,
    heap_start: usize,
    pool_start: usize,
}

unsafe extern "C" {
    /// `linker.ld` 的 `.conf_limits`：上面八个 `usize` 的快照。
    static _conf_limits: Limits;
}

fn limits() -> Limits {
    // SAFETY: `_conf_limits` 是链接脚本放进镜像的只读数据（7×usize，8 字节对齐），
    // 生命周期与镜像相同；`Copy` 读出来的是一份快照。
    unsafe { core::ptr::read(core::ptr::addr_of!(_conf_limits)) }
}

/// 机密区起点（= 镜像起点 = ① 段的开头）。
pub fn conf_start() -> usize {
    limits().conf_start
}

/// 代码区终点；也是"镜像数据 + 每-hart 区 + 运行期区"这段 RW 的起点。
pub fn code_region_end() -> usize {
    limits().code_region_end
}

/// TSM 自有内存的上限（= TVM 页池起点）。
pub fn tsm_data_end() -> usize {
    limits().tsm_data_end
}

/// 机密区终点（= RAM 顶，要求 `-m 8G`）。
pub fn conf_end() -> usize {
    limits().conf_end
}

/// ② 每-hart 区的起点。
pub fn hart_area_start() -> usize {
    limits().hart_area_start
}

/// 每-hart 格的步长（栈 + 状态结构）。
pub fn hart_stride() -> usize {
    limits().hart_stride
}

/// ③ 运行期堆的起点；堆向上生长到 [`tsm_data_end`]。
pub fn heap_start() -> usize {
    limits().heap_start
}

/// TVM 页池的起点（= [`tsm_data_end`] + ORAM 窗口）。
///
/// 窗口那 32 MiB 落在页池的地址区间里，但由设备接管、**不进页账本**——
/// 所以池从这里开始，`pool_pages()` 也就比"整段"少 8,192 页。
pub fn pool_start() -> usize {
    limits().pool_start
}

/// ORAM 单元配置页的基址（QEMU `virt` 的 MMIO，**不属于**上面的机密区布局）。
///
/// 必须与 `hw/riscv/virt.c` 的 `VIRT_ORAM` 一致。它落在低端 MMIO 里，默认被
/// “共享数据”条目覆盖；`pmp.rs` 会把它从那条里切出来、单独给一条 M-only 条目——
/// 否则宿主（S/U）写得了 ORAM 的使能位。
pub fn oram_cfg_start() -> usize {
    0x0302_0000
}

/// ORAM 配置页的终点（一页）。
pub fn oram_cfg_end() -> usize {
    oram_cfg_start() + 0x1000
}

/// ORAM 受保护窗口的基址：TSM 数据区的末端、TVM 页池的起点。
///
/// 必须与 `hw/riscv/virt.c` 里 `oram_win = dram_base + ram_size/2 + 64 MiB`
/// 一致。**不能放在 RAM 末尾**：QEMU 把 DTB 放在那里，窗口会把它吞掉。
///
/// 窗口落在 TVM 页池里：M 态因为“无匹配条目 + MMWP=0”可以访问，S/U 默认拒绝。
pub fn oram_win_start() -> usize {
    conf_start() + 0x0400_0000
}

/// ORAM 受保护窗口的大小。
pub fn oram_win_size() -> usize {
    32 * 1024 * 1024
}

/// 打印一次地址空间的三段划分（启动期用，便于和 PMP 表对照）。
pub fn report() {
    crate::println!(
        "MEM: ① 镜像 [{:#x}, {:#x})  代码 RX 到 {:#x}",
        conf_start(),
        hart_area_start(),
        code_region_end()
    );
    crate::println!(
        "MEM: ② 每-hart [{:#x}, {:#x})  步长 {:#x}",
        hart_area_start(),
        heap_start(),
        hart_stride()
    );
    crate::println!(
        "MEM: ③ 启动期堆 [{:#x}, {:#x})（seal 后不再增长）",
        heap_start(),
        tsm_data_end()
    );
    crate::println!(
        "MEM: ORAM 窗口 [{:#x}, {:#x})  32 MiB，设备接管，不进页账本",
        oram_win_start(),
        oram_win_start() + oram_win_size()
    );
    crate::println!(
        "MEM: TVM 页池 [{:#x}, {:#x})  机密区止于 {:#x}",
        pool_start(),
        conf_end(),
        conf_end()
    );
}
