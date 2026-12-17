// SPDX-License-Identifier: Apache-2.0

use core::ptr::{read_volatile, write_volatile};

use crate::layout;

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
    // SAFETY: `oram_cfg_start() + offset` points to a 32-bit aligned ORAM MMIO register.
    unsafe { write_volatile((layout::oram_cfg_start() + offset) as *mut u32, value) }
}

fn cfg_read(offset: usize) -> u32 {
    // SAFETY: `oram_cfg_start() + offset` points to a 32-bit aligned ORAM MMIO register.
    unsafe { read_volatile((layout::oram_cfg_start() + offset) as *const u32) }
}

fn win_read32(offset: usize) -> u32 {
    // SAFETY: Caller bounds `offset` within the 32 MiB ORAM window (M-mode accessible via MMWP=0).
    unsafe { read_volatile((layout::oram_win_start() + offset) as *const u32) }
}

#[cfg(feature = "oram-smoke")]
fn win_write32(offset: usize, value: u32) {
    // SAFETY: Caller bounds `offset` within the 32 MiB ORAM window (M-mode accessible via MMWP=0).
    unsafe { write_volatile((layout::oram_win_start() + offset) as *mut u32, value) }
}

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
