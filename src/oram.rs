// SPDX-License-Identifier: Apache-2.0

use core::ptr::{read_volatile, write_volatile};

use spin::Mutex;

use crate::layout;
use crate::page_info::TvmId;

const MAGIC: usize = 0x000;
const VERSION: usize = 0x004;
const CAPS: usize = 0x008;
const WIN_BASE: usize = 0x010;
const WIN_SIZE: usize = 0x018;
const MAX_BLOCK: usize = 0x020;
const STATE: usize = 0x028;
const BLOCK_SIZE: usize = 0x100;
const MODE: usize = 0x118;
const EPOCH_LEN: usize = 0x120;
const SEED: usize = 0x128;
const ARM: usize = 0x200;
const ENABLE: usize = 0x208;
const QUIESCE: usize = 0x210;
const QUIESCED: usize = 0x218;
const ZERO: usize = 0x220;
const RESET: usize = 0x228;
const STAT_ACCESS: usize = 0x300;
const STAT_STORE: usize = 0x308;
const STAT_EPOCH: usize = 0x318;

const MAGIC_VALUE: u32 = 0x4f52_414d;
const VERSION_VALUE: u32 = 1;
const ARM_MAGIC: u32 = 0x4152_4d31;

const STATE_IDLE: u32 = 0;
const STATE_CONFIGURED: u32 = 1;
const STATE_ACTIVE: u32 = 2;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum OramError {
    NotReady,
    Busy,
    NotOwner,
    InvalidParam,
}

#[derive(Clone, Copy, Debug)]
pub struct HardwareInfo {
    pub magic: u32,
    pub version: u32,
    pub caps: u32,
    pub state: u32,
    pub block_size: u32,
    pub mode: u32,
    pub win_size: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct HardwareStats {
    pub access: u64,
    pub store: u64,
    pub epoch: u64,
}

struct OramControl {
    ready: bool,
    owner: Option<TvmId>,
}

static ORAM: Mutex<OramControl> = Mutex::new(OramControl {
    ready: false,
    owner: None,
});

fn cfg_write(offset: usize, value: u32) {
    // SAFETY: `oram_cfg_start() + offset` points to a 32-bit aligned ORAM MMIO register.
    unsafe { write_volatile((layout::oram_cfg_start() + offset) as *mut u32, value) }
}

fn cfg_read(offset: usize) -> u32 {
    // SAFETY: `oram_cfg_start() + offset` points to a 32-bit aligned ORAM MMIO register.
    unsafe { read_volatile((layout::oram_cfg_start() + offset) as *const u32) }
}

fn read_hw_info() -> HardwareInfo {
    let win_size = (cfg_read(WIN_SIZE) as u64) | ((cfg_read(WIN_SIZE + 4) as u64) << 32);
    HardwareInfo {
        magic: cfg_read(MAGIC),
        version: cfg_read(VERSION),
        caps: cfg_read(CAPS),
        state: cfg_read(STATE),
        block_size: cfg_read(BLOCK_SIZE),
        mode: cfg_read(MODE),
        win_size,
    }
}

fn stop_and_reset_hw() {
    match cfg_read(STATE) {
        STATE_ACTIVE => {
            cfg_write(QUIESCE, 1);
            while cfg_read(QUIESCED) == 0 {
                core::hint::spin_loop();
            }
            cfg_write(ENABLE, 0);
            cfg_write(RESET, 1);
        }
        STATE_CONFIGURED => {
            cfg_write(RESET, 1);
        }
        STATE_IDLE => {}
        other => {
            crate::println!("\x1b[31m!! ORAM: 未知硬件状态 {}\x1b[0m", other);
            crate::halt();
        }
    }
}

pub fn init() {
    let info = read_hw_info();
    let base = (cfg_read(WIN_BASE) as usize) | ((cfg_read(WIN_BASE + 4) as usize) << 32);
    let block_size = info.block_size as usize;
    let max_block = cfg_read(MAX_BLOCK) as usize;

    if info.magic != MAGIC_VALUE
        || info.version != VERSION_VALUE
        || base != layout::oram_win_start()
        || info.win_size as usize != layout::oram_win_size()
        || !block_size.is_power_of_two()
        || !(8..=4096).contains(&block_size)
        || block_size > max_block
    {
        crate::println!(
            "\x1b[31m!! ORAM: 设备校验失败（magic={:#x} ver={} base={:#x} size={:#x} blk={}）\x1b[0m",
            info.magic,
            info.version,
            base,
            info.win_size,
            block_size
        );
        crate::halt();
    }

    ORAM.lock().ready = true;
    crate::vprintln!(
        "ORAM: 硬件就绪（win=[{:#x}, {:#x}), block={} B, mode={}, state={}）",
        base,
        base + info.win_size as usize,
        block_size,
        info.mode,
        info.state
    );
}

pub fn hardware_info() -> Result<HardwareInfo, OramError> {
    let ctrl = ORAM.lock();
    if !ctrl.ready {
        return Err(OramError::NotReady);
    }
    Ok(read_hw_info())
}

pub fn acquire_and_enable(
    owner: TvmId,
    mode: u32,
    epoch_len: u32,
    seed: u64,
) -> Result<HardwareInfo, OramError> {
    if !(1..=3).contains(&mode) {
        return Err(OramError::InvalidParam);
    }
    let mut ctrl = ORAM.lock();
    if !ctrl.ready {
        return Err(OramError::NotReady);
    }
    if ctrl.owner.is_some() {
        return Err(OramError::Busy);
    }

    stop_and_reset_hw();
    cfg_write(ARM, ARM_MAGIC);
    cfg_write(MODE, mode);
    cfg_write(EPOCH_LEN, epoch_len);
    let eff_seed = if seed == 0 { 1 } else { seed };
    cfg_write(SEED, eff_seed as u32);
    cfg_write(SEED + 4, (eff_seed >> 32) as u32);
    cfg_write(ZERO, 1);
    cfg_write(ENABLE, 1);

    ctrl.owner = Some(owner);
    Ok(read_hw_info())
}

pub fn quiesce(owner: TvmId) -> Result<(), OramError> {
    let ctrl = ORAM.lock();
    if !ctrl.ready {
        return Err(OramError::NotReady);
    }
    if ctrl.owner != Some(owner) {
        return Err(OramError::NotOwner);
    }
    if cfg_read(STATE) == STATE_ACTIVE {
        cfg_write(QUIESCE, 1);
        while cfg_read(QUIESCED) == 0 {
            core::hint::spin_loop();
        }
    }
    Ok(())
}

pub fn disable_and_release(owner: TvmId) -> Result<(), OramError> {
    let mut ctrl = ORAM.lock();
    if !ctrl.ready {
        return Err(OramError::NotReady);
    }
    if ctrl.owner != Some(owner) {
        return Err(OramError::NotOwner);
    }
    stop_and_reset_hw();
    ctrl.owner = None;
    Ok(())
}

pub fn release_if_owner(owner: TvmId) {
    let mut ctrl = ORAM.lock();
    if ctrl.ready && ctrl.owner == Some(owner) {
        stop_and_reset_hw();
        ctrl.owner = None;
    }
}

pub fn stats(owner: TvmId) -> Result<HardwareStats, OramError> {
    let ctrl = ORAM.lock();
    if !ctrl.ready {
        return Err(OramError::NotReady);
    }
    if ctrl.owner != Some(owner) {
        return Err(OramError::NotOwner);
    }
    Ok(HardwareStats {
        access: cfg_read(STAT_ACCESS) as u64,
        store: cfg_read(STAT_STORE) as u64,
        epoch: cfg_read(STAT_EPOCH) as u64,
    })
}

#[cfg(feature = "oram-smoke")]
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
