// SPDX-License-Identifier: Apache-2.0

//! PMP（Physical Memory Protection）：条目编码、**安装**与对账。
//!
//! ## 语义选择
//!
//! 走 **Smepmp**（`mseccfg.MML = 1`）：此时 `L/R/W/X` 按 `norm:mml_truth_table`
//! 重新解释，`L=1` 才是“M 独占、S/U 拒绝、并锁死”。经典语义下 `L=1` 只是
//! “RWX 对 M 也生效”，S/U 照旧按 RWX 放行——2026-11-18 实测过（longinus 在 S 态
//! 读通了机密区），所以那套方案被推翻。经过见
//! `docs/decisions/2026-11-18-smepmp-required.md`。
//!
//! ## 分区（常量在 `linker.ld`，这里只读符号）
//!
//! ```text
//! ...宿主 RAM...[ 固件 ][ 宿主 RAM ][ DTB ][ 机密区                      ]
//!                                        ├ 代码区 RX（_code_region_end）
//!                                        ├ TSM 数据 RW（_tsm_data_end）
//!                                        └ TVM 页池（到 _conf_end，v0 不开条目）
//! ```
//!
//! ## 重建哪几条
//!
//! 固件（RustSBI）铺好了 0..5：低端 MMIO、固件 `.text`/`.rodata`/`.data`。
//! 我们要改两类：
//!
//! 1. **0..2**：固件把整个低端 MMIO 给了一条“共享”条目；ORAM 的配置页落在里面，
//!    那就等于宿主也能写它的使能位。所以把它切成三段——
//!    `[0, cfg)` 共享、`[cfg, cfg_end)` **M 独占**、`[cfg_end, 固件起点)` 共享。
//!    条目 0 的 TOR 下界按规范取 0，所以它必须是真条目（不再当锚）。;
//! 2. **6..11**：6 号从“宿主 RAM 到 RAM 顶”收窄到机密区起点，7/8 是 TSM 自己的
//!    代码与数据，9 是 32 MiB ORAM 窗口、10 是 TVM 页池、11 是 RAM 以上（三者平时
//!    都是 `A=OFF`，靠“无匹配 + MMWP=0”对 M 开放、对 S/U 默认拒绝；运行 TVM 时按需
//!    打开 10 号页池或 9 号 ORAM 窗口，trap 进 M 第一时间关回 `A=OFF`）。
//!
//! 顺序不能乱（`L=1` 一写就锁死，锁住的条目连 `pmpaddr` 都改不了）：
//!
//! ```text
//! 1. 写 pmpaddr0/1 与 6..11   ← 此刻还没有 L=1 条目，随便改
//! 2. 写 pmpcfg0                ← 一次让 0..7 生效，其中 1/3/4/5/7 变 L=1 并锁死
//! 3. 写 pmpcfg2                ← 8 号也是 L=1，9/10/11 为 OFF（L=0，运行期可拨动）
//! ```

use core::arch::asm;

/// 读一个 CSR。编号用字符串字面量，交给汇编器当立即数（助记符要靠汇编器认扩展）。
macro_rules! read_csr {
    ($csr:literal) => {{
        let value: usize;
        // SAFETY: 只读 CSR，无内存副作用；编号由调用方保证是 M 模式可读的 CSR。
        unsafe { asm!(concat!("csrr {}, ", $csr), out(reg) value, options(nomem, nostack)) };
        value
    }};
}

/// 写一个 CSR。
macro_rules! write_csr {
    ($csr:literal, $value:expr) => {{
        let value: usize = $value;
        // SAFETY: M 模式的 CSR 写；编号由调用方保证可写。
        unsafe { asm!(concat!("csrw ", $csr, ", {}"), in(reg) value, options(nostack)) };
    }};
}

/// `mseccfg` 的字段（Smepmp）。位定义见 `machine.adoc` 的 mseccfg wavedrom：
/// `MML` bit0、`MMWP` bit1、`RLB` bit2。
pub const MSECCFG_MML: usize = 1 << 0;
pub const MSECCFG_MMWP: usize = 1 << 1;
pub const MSECCFG_RLB: usize = 1 << 2;

/// Smepmp（`MML=1`）下的 `pmpcfg` 低 8 位编码。
///
/// 真值表见 `50-refs/riscv-isa-manual/repo/src/priv/smepmp.adoc` 的
/// `norm:mml_truth_table`。注意**位序是 `L`=bit7、`R`=bit0、`W`=bit1、`X`=bit2**，
/// 所以"直觉上的 `L,R,W,X` 四位串"不等于字节值，这里直接写成字节。
pub(crate) mod smepmp {
    /// `0 0 1 1`：**共享数据**，M 与 S/U 都可读写。UART 这类两边都要写的 MMIO 用它。
    /// （注意 `1 1 1 1` 也是"共享"，但对双方**只读**，写不了 THR。）
    pub const SHARED_RW: usize = 0b0000_0110;
    /// `1 1 0 1`：M 独占，M 可读+执行，S/U 拒绝。
    pub const M_ONLY_RX: usize = 0b1000_0101;
    /// `1 1 0 0`：M 独占只读。
    pub const M_ONLY_R: usize = 0b1000_0001;
    /// `1 1 1 0`：M 独占读写。
    pub const M_ONLY_RW: usize = 0b1000_0011;
    /// `0 1 1 1`：S/U 独占读写执行（M 拒绝）。
    pub const SU_ONLY_RWX: usize = 0b0000_0111;
    /// `0 0 0 0`：条目关闭（`A=OFF`）。M 态因为"无匹配条目 + MMWP=0"仍可访问，
    /// S/U 一律拒绝——页池对宿主默认拒绝就靠它。
    pub const OFF: usize = 0x00;
}

/// `pmpcfg.A` 的 TOR 编码（bit4:3 = 01）。
pub(crate) const TOR_FIELD: usize = 0x08;

/// 每个条目要写入的配置字节（含 A 字段）。下标就是条目编号。
///
/// 为什么整条链一次写全、而不是"只改建 6 号以后"：`MML=1` 改变了**所有**条目的
/// 解释方式，固件原先那几条 `L=0`（只约束 S/U）在 `MML=1` 下会变成
/// "S/U 独占、M 拒绝"，固件自己立刻失去 `.text`/`.data`/MMIO。所以必须一次性
/// 重写整条链。
const ENCODINGS: [usize; 16] = [
    /* 0  低端 MMIO 前段 [0, cfg)       */ smepmp::SHARED_RW | TOR_FIELD,
    /* 1  ORAM 配置页（M 独占）         */ smepmp::M_ONLY_RW | TOR_FIELD,
    /* 2  低端 MMIO 后段 [cfg_end, 固件) */ smepmp::SHARED_RW | TOR_FIELD,
    /* 3  固件 .text                    */ smepmp::M_ONLY_RX | TOR_FIELD,
    /* 4  固件 .rodata                  */ smepmp::M_ONLY_R | TOR_FIELD,
    /* 5  固件 .data/.bss/栈            */ smepmp::M_ONLY_RW | TOR_FIELD,
    /* 6  宿主 RAM（含 DTB）            */ smepmp::SU_ONLY_RWX | TOR_FIELD,
    /* 7  TSM 代码                      */ smepmp::M_ONLY_RX | TOR_FIELD,
    /* 8  TSM 数据                      */ smepmp::M_ONLY_RW | TOR_FIELD,
    /* 9  ORAM 窗口 32 MiB（默认关）    */ smepmp::OFF,
    /* 10 TVM 机密页池（默认关）        */ smepmp::OFF,
    /* 11 RAM 以上（默认关）            */ smepmp::OFF,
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

/// 把 8 个配置字节拼成一个 `pmpcfg`（字节 i 对应条目 i）。
fn pack(bytes: &[usize]) -> usize {
    let mut word = 0usize;
    for (index, byte) in bytes.iter().enumerate() {
        word |= byte << (8 * index);
    }
    word
}

/// 条目地址匹配模式（`pmpcfg.A`，bit4:3）。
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

/// 一个条目的配置字节（`pmpcfgN` 里的 8 位）。
#[derive(Clone, Copy)]
struct Entry {
    index: usize,
    locked: bool,
    match_mode: Match,
    read: bool,
    write: bool,
    execute: bool,
}

impl Entry {
    fn from_byte(index: usize, byte: usize) -> Self {
        Self {
            index,
            locked: byte & 0x80 != 0,
            match_mode: Match::from_bits((byte >> 3) & 0b11),
            read: byte & 0b001 != 0,
            write: byte & 0b010 != 0,
            execute: byte & 0b100 != 0,
        }
    }

    /// `MML=1` 时 `L`/`R`/`W`/`X` 的含义（`smepmp.adoc` 的 `norm:mml_truth_table`）。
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

/// 打印当前配置，并按 `pmpaddr` 把 TOR 区间还原出来（`[prev<<2, self<<2)`）。
pub fn report() {
    // 只在 Smepmp 存在时才能读 `mseccfg`（QEMU 用 `have_mseccfg` 门控）；
    // 现在本设计**依赖** Smepmp，读不到就是平台配置错了，读到即报。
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
        read_csr!("0x3b0"), // pmpaddr0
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
        read_csr!("0x3bf"), // pmpaddr15
    ];
    for index in 0..16 {
        let entry = entry_at(index, cfg0, cfg2);
        if entry.match_mode == Match::Off {
            continue;
        }
        // TOR 的下界来自**前一条**的 pmpaddr（与那一条是否匹配无关）。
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

/// 把整条 Smepmp 链装到**当前 hart** 上（PMP 与 `mseccfg` 都是 per-hart CSR）。
///
/// `verbose` 只控制信息性打印（primary 要，secondary 不要——固件已经把 secondary 串行化，
/// 但每个 hart 打一张表会把输出糊掉）。
///
/// **失败一律停机**：这是论文的附带实现，不做部分可用性处理——任何一步对不上，
/// 说明隔离已经不可信，继续跑没有意义，直接停在这里让现象可见。
fn program_chain(verbose: bool) {
    // 前置校验：固件的 6 号条目应当是"宿主 RAM RWX、L=0、上界 = RAM 顶"，
    // 且 2 号的上界（= 固件起点）要大于 ORAM 配置页的终点，否则切不出来三段。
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
        // Smepmp 不是可选的：只有 `MML=1` 时 `L=1` 才是"M-only"，那才是"宿主看不到
        // 机密区"。经典语义下 `L=1` 只是"RWX 也约束 M"，S/U 照样按 RWX 放行——
        // 2026-11-18 实测过（longinus 在 S 模式读通了机密区）。
        crate::println!("PMP: 需要 Smepmp（mseccfg）；-cpu 未开 smepmp 时下一句就会 trap");
    }

    // 1. 先置 RLB=1：允许改锁定条目，也给"MML=1 之后再写带 X 的 M-only 条目"留窗口。
    write_mseccfg(MSECCFG_RLB);

    // 2. 写 0/1 与 6..11 的 pmpaddr（2..5 沿用固件铺好的，地址不需要我们知道）。
    //    0 号是 TOR 下界、1 号把低端 MMIO 切成两段，中间那段就是 ORAM 配置页。
    //    9 号上界 = pool_start（精确包住 32 MiB ORAM 窗口，同时作为 10 号页池的 TOR 下界）；
    //    10 号上界 = conf_end（精确包住 TVM 机密页池）。
    write_csr!("0x3b0", crate::layout::oram_cfg_start() >> 2); // 0: [0, cfg) 的上界
    write_csr!("0x3b1", crate::layout::oram_cfg_end() >> 2); // 1: 配置页的上界
    write_csr!("0x3b6", crate::layout::conf_start() >> 2); // 6: 宿主 RAM 止于机密区
    write_csr!("0x3b7", crate::layout::code_region_end() >> 2); // 7: TSM 代码区终点
    write_csr!("0x3b8", crate::layout::tsm_data_end() >> 2); // 8: TSM 数据区终点
    write_csr!("0x3b9", crate::layout::pool_start() >> 2); // 9: ORAM 窗口终点（= 页池起点）
    write_csr!("0x3ba", crate::layout::conf_end() >> 2); // 10: TVM 页池终点
    write_csr!("0x3bb", usize::MAX >> 2); // 11: RAM 以上无上界

    // 3. 一次写全 16 条配置：`MML=1` 会改变所有条目的解释，不能只改自己那几条。
    let cfg0 = pack(&ENCODINGS[0..8]);
    let cfg2 = pack(&ENCODINGS[8..16]);
    write_csr!("0x3a0", cfg0);
    write_csr!("0x3a2", cfg2);

    // 4. 置 MML=1（sticky）。此刻 RLB 还是 1，所以这条写入被接受。
    write_mseccfg(MSECCFG_RLB | MSECCFG_MML);

    // 5. 清 RLB=0（sticky，此后不可再置位）——所有 L=1 条目与 MML 一起锁死。
    write_mseccfg(MSECCFG_MML);

    // 对账：读回来看是否真写进去了（MML 之后没有第二次机会）。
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

/// entry 6（宿主 RAM）在 `pmpcfg0` 里的开关位：byte 6 的 **R** 位（总 bit 48）。
///
/// 这里有个 Smepmp 特有的反直觉点：从"S/U 独占 RWX"（`0b0111`）切到"双方共享 RW"
/// （`0b0110`）**不是清 X，而是清 R**。查 `norm:mml_truth_table`：
///   `L=0,R=1,W=1,X=1` → M 拒绝、S/U RWX
///   `L=0,R=0,W=1,X=1` → M 与 S/U 都可 RW（双方都不能执行）
const HOST_RAM_R_BIT: usize = 6 * 8;

/// 宿主可用的非机密 RAM 区间（entry 6 的真实 TOR 范围：`[pmpaddr5 << 2, conf_start)`）。
///
/// 刻意排除了 `[0x8000_0000, pmpaddr5 << 2)` 处的 M-mode 固件区间（entry 3/4/5）：
/// 若只按 `0x8000_0000` 起校验，恶意宿主可借 COVH 缓冲写穿固件的 `M_ONLY_RW` 数据区
/// 或撞击固件代码区导致 TSM 停机（困惑代理）。
pub fn host_ram_range() -> core::ops::Range<usize> {
    let start = read_csr!("0x3b5") << 2;
    let end = crate::layout::conf_start();
    start..end
}

/// **临时**允许 M 访问宿主内存，用完必须 [`close_host_ram`]。
///
/// 为什么需要：Smepmp 的真值表里没有"M 与 S/U 同时 RWX"。宿主 RAM 平时是
/// `SU_ONLY_RWX`（S/U 可读写执行、**M 拒绝**），这是"宿主能跑、TSM 不碰宿主内存"的写法；
/// 但 COVH 的缓冲区、promote 要搬的内存、固件代替宿主做非对齐模拟，都需要 M 能读写。
///
/// 做法：把 entry 6 的 R 位清掉 → `SHARED_RW`（`0b0110`：M 与 S/U 都可读写、都没有 X）。
/// 打开期间 S/U 失去执行权——宿主此刻不在跑，没有影响。
///
/// # Safety
///
/// 调用方必须保证：宿主不在本 hart 上执行，且返回 HS 之前一定调用 [`close_host_ram`]。
pub fn open_host_ram_for_tsm() {
    let cfg0 = read_csr!("0x3a0");
    write_csr!("0x3a0", cfg0 & !(1 << HOST_RAM_R_BIT));
    // PMP 变更要对后续访存有序（RISC-V 特权规范 3.7.2 的建议）。
    // SAFETY: `sfence.vma` 在 M 模式可以执行，且不依赖任何地址翻译状态。
    unsafe { core::arch::asm!("sfence.vma", options(nostack)) };
}

/// 关回去：entry 6 恢复成 `SU_ONLY_RWX`（M 不可访问宿主内存）。
pub fn close_host_ram() {
    let cfg0 = read_csr!("0x3a0");
    write_csr!("0x3a0", cfg0 | (1 << HOST_RAM_R_BIT));
    // SAFETY: 同上。
    unsafe { core::arch::asm!("sfence.vma", options(nostack)) };
}

/// entry 9（ORAM 窗口）与 entry 10（TVM 机密页池）在 `pmpcfg2` 里的字节位移。
const ORAM_WIN_SHIFT: usize = (9 - 8) * 8;
const TVM_POOL_SHIFT: usize = (10 - 8) * 8;
const TVM_SU_TOR_CFG: usize = smepmp::SU_ONLY_RWX | TOR_FIELD;

/// 对 S/U（即将运行的 TVM）打开整段机密页池（entry 10 → `SU_ONLY_RWX | TOR`）。
///
/// 隔离分工：多 TVM 之间的隔离由 TSM 独占的 G-stage 页表承担；PMP 只作为整段机密页池的
/// 上下文门控，确保宿主机在 HS-mode 时永远无法触及机密池。entry 9（32 MiB ORAM 窗口）
/// 保持关闭，避免未启用 ORAM 的 TVM 访问窗口。
///
/// # Safety / 不变量
///
/// Smepmp 真值表下 `SU_ONLY_RWX` 会同时拒绝 **M-mode** 访问页池：打开之后 TSM 不得再访问
/// 页池内存，且 trap 进 M 的第一条动作必须调用 [`close_pool_for_tvm`]（不变式 I2）。
#[allow(dead_code)]
pub fn open_pool_for_tvm() {
    let cfg2 = read_csr!("0x3a2");
    let next = (cfg2 & !(0xff << TVM_POOL_SHIFT)) | (TVM_SU_TOR_CFG << TVM_POOL_SHIFT);
    write_csr!("0x3a2", next);
    // SAFETY: PMP 变更需同步地址翻译与检查流水线（RISC-V 特权规范 §3.7.2）。
    unsafe { core::arch::asm!("sfence.vma", options(nostack)) };
}

/// 按需对运行中的 TVM 打开 32 MiB ORAM 保护窗口（entry 9 → `SU_ONLY_RWX | TOR`）。
#[allow(dead_code)]
pub fn open_oram_window_for_tvm() {
    let cfg2 = read_csr!("0x3a2");
    let next = (cfg2 & !(0xff << ORAM_WIN_SHIFT)) | (TVM_SU_TOR_CFG << ORAM_WIN_SHIFT);
    write_csr!("0x3a2", next);
    // SAFETY: 同上。
    unsafe { core::arch::asm!("sfence.vma", options(nostack)) };
}

/// 关闭机密页池与 ORAM 窗口对 S/U 的访问（entry 9/10 → `A=OFF`），恢复 M-mode 访问权。
///
/// **幂等**：在 trap 入口无条件调用（不变式 I2）；若本来就处于关闭态（普通 HS trap），
/// 跳过写 CSR 与 `sfence.vma`，零额外刷新开销。
pub fn close_pool_for_tvm() {
    let cfg2 = read_csr!("0x3a2");
    let mask = (0xff << ORAM_WIN_SHIFT) | (0xff << TVM_POOL_SHIFT);
    if cfg2 & mask != 0 {
        write_csr!("0x3a2", cfg2 & !mask);
        // SAFETY: 同上。
        unsafe { core::arch::asm!("sfence.vma", options(nostack)) };
    }
}

/// 机密页池或 ORAM 窗口当前是否对 S/U 打开（供不变量 I1/I2 自检）。
pub fn is_pool_open_for_tvm() -> bool {
    let cfg2 = read_csr!("0x3a2");
    let mask = (0xff << ORAM_WIN_SHIFT) | (0xff << TVM_POOL_SHIFT);
    cfg2 & mask != 0
}

/// 启动期验证：在 `MML=1, RLB=0` 锁死后，entry 10（页池）仍可动态开关，且不影响 entry 9（ORAM 窗口）。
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

/// boot hart 的路径：打完整信息。
pub fn install() {
    program_chain(true);
    verify_pool_switch();
    crate::println!("PMP: Smepmp 已开启（MML=1、RLB=0）：L=1 从此是 M 独占");
}

/// secondary hart 的路径：只打一行结果（4 个 hart 各打一张表会把输出糊掉）。
///
/// 为什么每个 hart 都要装：`mseccfg` 与 PMP 都是 **per-hart** CSR。只在 boot hart 上装，
/// 意味着别的 hart 跑起 S 态代码时仍是固件那套经典配置——机密区对它形同虚设。
pub fn install_on_hart(hart_id: usize) {
    program_chain(false);
    crate::println!(
        "PMP: hart {} 已装链并锁死（mseccfg={:#x}，MML=1）",
        hart_id,
        read_mseccfg()
    );
}

fn entry_at(index: usize, cfg0: usize, cfg2: usize) -> Entry {
    let word = if index < 8 { cfg0 } else { cfg2 };
    Entry::from_byte(index, (word >> (8 * (index % 8))) & 0xff)
}
