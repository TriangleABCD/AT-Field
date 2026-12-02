// SPDX-License-Identifier: Apache-2.0

//! ORAM 单元的寄存器访问与冒烟自检。
//!
//! 设备在 QEMU `virt` 的 `0x0302_0000`（一页 MMIO），受保护窗口由设备自己叠加在
//! RAM 最高 32 MiB。寄存器语义见 `docs/oram-interface-design.md`。
//!
//! 冒烟自检只在 `oram-smoke` feature 下编译：测试代码不进被测镜像（TCB / 度量）。
//!
//! 这里只做**最小验证**：身份寄存器、几何、数据通路、跨块不串、放大倍数。
//! "同 seed 两次轨迹一致"这类需要跨进程比较的检查由宿主脚本做。

use core::ptr::{read_volatile, write_volatile};

use crate::layout;

// 配置寄存器偏移（32 位），与 hw/misc/atfield-oram.c 保持一致。
const MAGIC: usize = 0x000;
const VERSION: usize = 0x004;
const WIN_BASE: usize = 0x010;
const WIN_SIZE: usize = 0x018;
const MAX_BLOCK: usize = 0x020;
const STATE: usize = 0x028;
const BLOCK_SIZE: usize = 0x100;
const MODE: usize = 0x118;
const ENABLE: usize = 0x208;
const STAT_ACCESS: usize = 0x300;
const STAT_STORE: usize = 0x308;

const MAGIC_VALUE: u32 = 0x4f52_414d;
const VERSION_VALUE: u32 = 1;

#[cfg(feature = "oram-smoke")]
fn cfg_write(offset: usize, value: u32) {
    // SAFETY: 配置页是一页 MMIO；偏移由本模块的常量给出。
    unsafe { write_volatile((layout::oram_cfg_start() + offset) as *mut u32, value) }
}

fn cfg_read(offset: usize) -> u32 {
    // SAFETY: 配置页是一页 MMIO，偏移由本模块的常量给出；volatile 防止被优化掉。
    unsafe { read_volatile((layout::oram_cfg_start() + offset) as *const u32) }
}

/// 读窗口内某偏移的 32 位字。M 态对页池无匹配条目（MMWP=0）→ 允许。
fn win_read32(offset: usize) -> u32 {
    // SAFETY: 偏移由调用方限制在窗口内；窗口是设备接管的物理区间。
    unsafe { read_volatile((layout::oram_win_start() + offset) as *const u32) }
}

#[cfg(feature = "oram-smoke")]
fn win_write32(offset: usize, value: u32) {
    // SAFETY: 同上。
    unsafe { write_volatile((layout::oram_win_start() + offset) as *mut u32, value) }
}

/// 冒烟自检：任何一项失败就打印原因并停机（与项目"失败即停机"的约定一致）。
#[cfg(feature = "oram-smoke")]
pub fn smoke_test() {
    let mut failed = 0usize;

    macro_rules! check {
        ($name:expr, $cond:expr, $detail:expr) => {
            if $cond {
                crate::println!("ORAM: PASS {}", $name);
            } else {
                crate::println!("\x1b[31mORAM: FAIL {}（{}）\x1b[0m", $name, $detail);
                failed += 1;
            }
        };
    }

    crate::println!("--- ORAM: 冒烟自检 ---");

    let magic = cfg_read(MAGIC);
    check!("设备在位（MAGIC）", magic == MAGIC_VALUE, magic);
    let version = cfg_read(VERSION);
    check!("接口版本（VERSION）", version == VERSION_VALUE, version);

    let base_lo = cfg_read(WIN_BASE) as usize;
    let base_hi = cfg_read(WIN_BASE + 4) as usize;
    let base = base_lo | (base_hi << 32);
    check!("窗口基址与设备一致", base == layout::oram_win_start(), base);
    let size = cfg_read(WIN_SIZE) as usize;
    check!("窗口大小与设备一致", size == layout::oram_win_size(), size);

    let block_size = cfg_read(BLOCK_SIZE) as usize;
    check!(
        "块大小合法（2 的幂、8..=4096）",
        block_size.is_power_of_two() && (8..=4096).contains(&block_size),
        block_size
    );
    let max_block = cfg_read(MAX_BLOCK) as usize;
    check!("块大小不超过 MAX_BLOCK", block_size <= max_block, max_block);
    if failed > 0 {
        crate::halt();
    }

    // 状态机：auto-enable 启动后应当是 ACTIVE；绕一圈 CONFIGURED 再回来。
    let state = cfg_read(STATE);
    check!("初始状态 ACTIVE（auto-enable）", state == 2, state);
    cfg_write(ENABLE, 0);
    let state = cfg_read(STATE);
    check!("ENABLE=0 → CONFIGURED", state == 1, state);
    cfg_write(ENABLE, 1);
    let state = cfg_read(STATE);
    check!("ENABLE=1 → ACTIVE", state == 2, state);

    let mode = cfg_read(MODE);
    crate::println!(
        "ORAM: 当前 mode={} block_size={} win=[{:#x}, {:#x})",
        mode,
        block_size,
        base,
        base + size
    );

    // 数据通路：写块 0、写块 5，互不干扰；再写块 5 的最后一个字。
    let block5 = 5 * block_size;
    win_write32(0, 0x1122_3344);
    check!("写块 0 后读回", win_read32(0) == 0x1122_3344, win_read32(0));

    win_write32(block5, 0x5566_7788);
    check!(
        "写块 5 后读回",
        win_read32(block5) == 0x5566_7788,
        win_read32(block5)
    );
    check!(
        "访问块 5 不影响块 0",
        win_read32(0) == 0x1122_3344,
        win_read32(0)
    );

    win_write32(block5 + block_size - 4, 0x99aa_bbcc);
    check!(
        "块尾字可读回",
        win_read32(block5 + block_size - 4) == 0x99aa_bbcc,
        win_read32(block5 + block_size - 4)
    );
    check!(
        "写块尾不影响块 0",
        win_read32(0) == 0x1122_3344,
        win_read32(0)
    );

    // 放大倍数：同样 3 次逻辑访问，path 模式应显著放大，其它模式 1:1。
    let accesses_before = cfg_read(STAT_ACCESS);
    let stores_before = cfg_read(STAT_STORE);
    let _ = win_read32(0);
    let _ = win_read32(block5);
    let _ = win_read32(block5 + block_size - 4);
    let delta_access = cfg_read(STAT_ACCESS).wrapping_sub(accesses_before);
    let delta_store = cfg_read(STAT_STORE).wrapping_sub(stores_before);
    check!("计量：3 次逻辑访问", delta_access == 3, delta_access);
    let amplified = delta_store > delta_access;
    check!(
        if mode == 3 {
            "放大：path 模式下 store 访问数 > 逻辑访问数"
        } else {
            "放大：非 path 模式下 1:1"
        },
        if mode == 3 { amplified } else { !amplified },
        delta_store
    );

    if failed > 0 {
        crate::println!("\x1b[31mORAM: FAIL，共 {} 项\x1b[0m", failed);
        crate::halt();
    }
    crate::println!("ORAM: PASS");
}
