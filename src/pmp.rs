// SPDX-License-Identifier: Apache-2.0

use core::arch::asm;

macro_rules! read_csr {
    ($csr:literal) => {{
        let value: usize;
        // SAFETY: Caller passes a valid read-only/readable M-mode CSR number.
        unsafe { asm!(concat!("csrr {}, ", $csr), out(reg) value, options(nomem, nostack)) };
        value
    }};
}

macro_rules! write_csr {
    ($csr:literal, $value:expr) => {{
        let value: usize = $value;
        // SAFETY: Caller passes a valid writable M-mode CSR number.
        unsafe { asm!(concat!("csrw ", $csr, ", {}"), in(reg) value, options(nostack)) };
    }};
}

pub const MSECCFG_MML: usize = 1 << 0;
#[cfg(feature = "verbose")]
pub const MSECCFG_MMWP: usize = 1 << 1;
pub const MSECCFG_RLB: usize = 1 << 2;

// Smepmp (MML=1) pmpcfg low-byte encodings (L=bit7, X=bit2, W=bit1, R=bit0).
mod smepmp {
    pub const SHARED_RW: usize = 0b0000_0110;
    pub const M_ONLY_RX: usize = 0b1000_0101;
    pub const M_ONLY_R: usize = 0b1000_0001;
    pub const M_ONLY_RW: usize = 0b1000_0011;
    pub const SU_ONLY_RWX: usize = 0b0000_0111;
    pub const OFF: usize = 0x00;
}

const TOR_FIELD: usize = 0x08;

const ENCODINGS: [usize; 16] = [
    smepmp::SHARED_RW | TOR_FIELD,   // 0: low MMIO [0, oram_cfg)
    smepmp::M_ONLY_RW | TOR_FIELD,   // 1: ORAM cfg page
    smepmp::SHARED_RW | TOR_FIELD,   // 2: low MMIO [oram_cfg_end, fw)
    smepmp::M_ONLY_RX | TOR_FIELD,   // 3: firmware .text
    smepmp::M_ONLY_R | TOR_FIELD,    // 4: firmware .rodata
    smepmp::M_ONLY_RW | TOR_FIELD,   // 5: firmware .data/.bss/stack
    smepmp::SU_ONLY_RWX | TOR_FIELD, // 6: host RAM + DTB
    smepmp::M_ONLY_RX | TOR_FIELD,   // 7: TSM code + rodata
    smepmp::M_ONLY_RW | TOR_FIELD,   // 8: TSM data + per-hart + heap
    smepmp::OFF,                     // 9: ORAM window (32 MiB)
    smepmp::OFF,                     // 10: TVM confidential pool
    smepmp::OFF,                     // 11: above RAM
    0x00,
    0x00,
    0x00,
    0x00,
];

fn read_mseccfg() -> usize {
    read_csr!("0x747")
}

fn write_mseccfg(value: usize) {
    write_csr!("0x747", value);
}

fn pack(bytes: &[usize]) -> usize {
    let mut word = 0usize;
    for (index, byte) in bytes.iter().enumerate() {
        word |= byte << (8 * index);
    }
    word
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Match {
    Off,
    Tor,
    Na4,
    Napot,
}

impl Match {
    fn from_bits(bits: usize) -> Self {
        match bits {
            1 => Self::Tor,
            2 => Self::Na4,
            3 => Self::Napot,
            _ => Self::Off,
        }
    }

    fn name(self) -> &'static str {
        match self {
            Self::Off => "OFF",
            Self::Tor => "TOR",
            Self::Na4 => "NA4",
            Self::Napot => "NAPOT",
        }
    }
}

#[derive(Clone, Copy)]
struct Entry {
    #[cfg(feature = "verbose")]
    index: usize,
    locked: bool,
    match_mode: Match,
    read: bool,
    write: bool,
    execute: bool,
}

impl Entry {
    fn from_byte(index: usize, byte: usize) -> Self {
        let _ = index;
        Self {
            #[cfg(feature = "verbose")]
            index,
            locked: byte & 0x80 != 0,
            match_mode: Match::from_bits((byte >> 3) & 0b11),
            read: byte & 0b001 != 0,
            write: byte & 0b010 != 0,
            execute: byte & 0b100 != 0,
        }
    }

    fn semantics(&self) -> &'static str {
        match (self.locked, self.read, self.write, self.execute) {
            (false, false, false, false) => "不可访问",
            (false, false, false, true) => "S/U 仅执行",
            (false, false, true, false) => "共享数据：M 读写 / S/U 只读",
            (false, false, true, true) => "共享数据：双方读写",
            (false, true, false, false) => "S/U 只读",
            (false, true, false, true) => "S/U 读+执行",
            (false, true, true, false) => "S/U 读写",
            (false, true, true, true) => "S/U 读写执行",
            (true, false, false, false) => "锁定：不可访问",
            (true, false, false, true) => "锁定：M 仅执行",
            (true, false, true, false) => "锁定共享代码：双方仅执行",
            (true, false, true, true) => "锁定共享代码：S/U 仅执行 / M 读+执行",
            (true, true, false, false) => "锁定：M 只读",
            (true, true, false, true) => "锁定：M 读+执行",
            (true, true, true, false) => "锁定：M 读写",
            (true, true, true, true) => "锁定共享数据：双方只读",
        }
    }
}

#[cfg(feature = "verbose")]
pub fn report() {
    let mseccfg = read_mseccfg();
    crate::println!(
        "PMP: mseccfg = {:#x}（MML={} MMWP={} RLB={}）",
        mseccfg,
        ((mseccfg & MSECCFG_MML) != 0) as u8,
        ((mseccfg & MSECCFG_MMWP) != 0) as u8,
        ((mseccfg & MSECCFG_RLB) != 0) as u8
    );
    let cfg0 = read_csr!("0x3a0");
    let cfg2 = read_csr!("0x3a2");
    let addresses = [
        read_csr!("0x3b0"),
        read_csr!("0x3b1"),
        read_csr!("0x3b2"),
        read_csr!("0x3b3"),
        read_csr!("0x3b4"),
        read_csr!("0x3b5"),
        read_csr!("0x3b6"),
        read_csr!("0x3b7"),
        read_csr!("0x3b8"),
        read_csr!("0x3b9"),
        read_csr!("0x3ba"),
        read_csr!("0x3bb"),
        read_csr!("0x3bc"),
        read_csr!("0x3bd"),
        read_csr!("0x3be"),
        read_csr!("0x3bf"),
    ];
    for index in 0..16 {
        let entry = entry_at(index, cfg0, cfg2);
        if entry.match_mode == Match::Off {
            continue;
        }
        let lower = if index == 0 {
            0
        } else {
            addresses[index - 1] << 2
        };
        let upper = if index < addresses.len() {
            addresses[index] << 2
        } else {
            usize::MAX
        };
        crate::println!(
            "PMP: entry {:2} [{:#012x}, {:#012x}) {:>5} {:<26}",
            entry.index,
            lower,
            upper,
            entry.match_mode.name(),
            entry.semantics()
        );
    }
    crate::println!(
        "PMP: 机密区 [{:#x}, {:#x})：代码 RX 到 {:#x}，TSM 数据 RW 到 {:#x}，其后是 TVM 页池",
        crate::layout::conf_start(),
        crate::layout::conf_end(),
        crate::layout::code_region_end(),
        crate::layout::tsm_data_end(),
    );
}

fn program_chain(verbose: bool) {
    const HOST_RAM: usize = 6;
    let host_ram_cfg = entry_at(HOST_RAM, read_csr!("0x3a0"), read_csr!("0x3a2"));
    let host_ram_top = read_csr!("0x3b6") << 2;
    let firmware_start = read_csr!("0x3b2") << 2;
    let firmware_end = read_csr!("0x3b5") << 2;
    if host_ram_cfg.match_mode != Match::Tor
        || host_ram_cfg.locked
        || !(host_ram_cfg.read && host_ram_cfg.write && host_ram_cfg.execute)
        || host_ram_top != crate::layout::conf_end()
        || firmware_start <= crate::layout::oram_cfg_end()
        || firmware_end <= firmware_start
        || firmware_end >= crate::layout::conf_start()
    {
        crate::println!(
            "\x1b[31m!! PMP: 固件链条形状不符预期（entry {} A={} {} L={} top={:#x}，期望 TOR RWX L=0 top={:#x}；固件起点={:#x}）\x1b[0m",
            HOST_RAM,
            host_ram_cfg.match_mode.name(),
            host_ram_cfg.semantics(),
            host_ram_cfg.locked as u8,
            host_ram_top,
            crate::layout::conf_end(),
            firmware_start
        );
        crate::halt();
    }

    if verbose {
        crate::vprintln!("PMP: 需要 Smepmp（mseccfg）；-cpu 未开 smepmp 时下一句就会 trap");
    }

    // Set RLB before writing L=1 M-only executable entries, then enable MML and clear RLB.
    write_mseccfg(MSECCFG_RLB);

    write_csr!("0x3b0", crate::layout::oram_cfg_start() >> 2);
    write_csr!("0x3b1", crate::layout::oram_cfg_end() >> 2);
    write_csr!("0x3b6", crate::layout::conf_start() >> 2);
    write_csr!("0x3b7", crate::layout::code_region_end() >> 2);
    write_csr!("0x3b8", crate::layout::tsm_data_end() >> 2);
    write_csr!("0x3b9", crate::layout::pool_start() >> 2);
    write_csr!("0x3ba", crate::layout::conf_end() >> 2);
    write_csr!("0x3bb", usize::MAX >> 2);

    let cfg0 = pack(&ENCODINGS[0..8]);
    let cfg2 = pack(&ENCODINGS[8..16]);
    write_csr!("0x3a0", cfg0);
    write_csr!("0x3a2", cfg2);

    write_mseccfg(MSECCFG_RLB | MSECCFG_MML);
    write_mseccfg(MSECCFG_MML);

    let mseccfg = read_mseccfg();
    if read_csr!("0x3a0") != cfg0
        || read_csr!("0x3a2") != cfg2
        || mseccfg & MSECCFG_MML == 0
        || mseccfg & MSECCFG_RLB != 0
    {
        crate::println!(
            "\x1b[31m!! PMP: 写后读回不一致（mseccfg={:#x}），配置没有生效\x1b[0m",
            mseccfg
        );
        crate::halt();
    }
}

// Under MML=1, clearing R (not X) switches entry 6 between SU_ONLY_RWX (0b0111) and SHARED_RW (0b0110).
const HOST_RAM_R_BIT: usize = 6 * 8;

pub fn host_ram_range() -> core::ops::Range<usize> {
    let start = read_csr!("0x3b5") << 2;
    let end = crate::layout::conf_start();
    start..end
}

pub fn open_host_ram_for_tsm() {
    let cfg0 = read_csr!("0x3a0");
    write_csr!("0x3a0", cfg0 & !(1 << HOST_RAM_R_BIT));
    // SAFETY: `sfence.vma` serializes PMP changes per RISC-V privileged spec §3.7.2.
    unsafe { core::arch::asm!("sfence.vma", options(nostack)) };
}

pub fn close_host_ram() {
    let cfg0 = read_csr!("0x3a0");
    write_csr!("0x3a0", cfg0 | (1 << HOST_RAM_R_BIT));
    // SAFETY: `sfence.vma` serializes PMP changes per RISC-V privileged spec §3.7.2.
    unsafe { core::arch::asm!("sfence.vma", options(nostack)) };
}

const ORAM_WIN_SHIFT: usize = (9 - 8) * 8;
const TVM_POOL_SHIFT: usize = (10 - 8) * 8;
const TVM_SU_TOR_CFG: usize = smepmp::SU_ONLY_RWX | TOR_FIELD;

#[allow(dead_code)]
pub fn open_pool_for_tvm() {
    let cfg2 = read_csr!("0x3a2");
    let next = (cfg2 & !(0xff << TVM_POOL_SHIFT)) | (TVM_SU_TOR_CFG << TVM_POOL_SHIFT);
    write_csr!("0x3a2", next);
    // SAFETY: `sfence.vma` serializes PMP changes per RISC-V privileged spec §3.7.2.
    unsafe { core::arch::asm!("sfence.vma", options(nostack)) };
}

#[allow(dead_code)]
pub fn open_oram_window_for_tvm() {
    let cfg2 = read_csr!("0x3a2");
    let next = (cfg2 & !(0xff << ORAM_WIN_SHIFT)) | (TVM_SU_TOR_CFG << ORAM_WIN_SHIFT);
    write_csr!("0x3a2", next);
    // SAFETY: `sfence.vma` serializes PMP changes per RISC-V privileged spec §3.7.2.
    unsafe { core::arch::asm!("sfence.vma", options(nostack)) };
}

pub fn close_pool_for_tvm() {
    let cfg2 = read_csr!("0x3a2");
    let mask = (0xff << ORAM_WIN_SHIFT) | (0xff << TVM_POOL_SHIFT);
    if cfg2 & mask != 0 {
        write_csr!("0x3a2", cfg2 & !mask);
        // SAFETY: `sfence.vma` serializes PMP changes per RISC-V privileged spec §3.7.2.
        unsafe { core::arch::asm!("sfence.vma", options(nostack)) };
    }
}

#[cfg(feature = "mem-smoke")]
pub fn is_pool_open_for_tvm() -> bool {
    let cfg2 = read_csr!("0x3a2");
    let mask = (0xff << ORAM_WIN_SHIFT) | (0xff << TVM_POOL_SHIFT);
    cfg2 & mask != 0
}

#[cfg(feature = "mem-smoke")]
fn verify_pool_switch() {
    let before = read_csr!("0x3a2");
    if is_pool_open_for_tvm() {
        crate::println!("\x1b[31m!! PMP: 初始状态池开关应当关闭（pmpcfg2={:#x}）\x1b[0m", before);
        crate::halt();
    }
    open_pool_for_tvm();
    let opened = read_csr!("0x3a2");
    let entry9 = (opened >> ORAM_WIN_SHIFT) & 0xff;
    let entry10 = (opened >> TVM_POOL_SHIFT) & 0xff;
    close_pool_for_tvm();
    let after = read_csr!("0x3a2");

    if entry9 != smepmp::OFF || entry10 != TVM_SU_TOR_CFG || after != before {
        crate::println!(
            "\x1b[31m!! PMP: 池开关自检失败（entry9={:#x} entry10={:#x} before={:#x} after={:#x}）\x1b[0m",
            entry9,
            entry10,
            before,
            after
        );
        crate::halt();
    }
    crate::println!(
        "PMP: 机密池开关自检 PASS（entry 9=ORAM 窗口、entry 10=TVM 页池可独立拨动并恢复）"
    );
}

pub fn install() {
    program_chain(true);
    #[cfg(feature = "mem-smoke")]
    verify_pool_switch();
    crate::vprintln!("PMP: Smepmp 已开启（MML=1、RLB=0）：L=1 从此是 M 独占");
}

pub fn install_on_hart(hart_id: usize) {
    let _ = hart_id;
    program_chain(false);
    crate::vprintln!(
        "PMP: hart {} 已装链并锁死（mseccfg={:#x}，MML=1）",
        hart_id,
        read_mseccfg()
    );
}

fn entry_at(index: usize, cfg0: usize, cfg2: usize) -> Entry {
    let word = if index < 8 { cfg0 } else { cfg2 };
    Entry::from_byte(index, (word >> (8 * (index % 8))) & 0xff)
}
