// SPDX-License-Identifier: Apache-2.0

//! PMP（Physical Memory Protection）：条目编码、**安装**与对账。
//!
//! ## 语义选择
//!
//! 走**经典语义**（`mseccfg` 一个字段都不写）：`L=1` 对 M 模式也强制、对 S/U
//! 拒绝、并锁死；`L=0` 只约束 S/U，M 模式无视。这样 M 与 S/U 可以共享区间
//! （串口、共享页都靠它），而"宿主对机密区零访问"由 `L=1` 独占地实现。
//! 否决 Smepmp 的理由见 `docs/decisions/2026-11-18-classic-pmp-over-smepmp.md`。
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
//! ## 为什么只重建 6 号以后的条目
//!
//! 固件（RustSBI）已经铺好了 0..5：MMIO、固件 `.text`/`.rodata`/`.data`，以及
//! 6 号那条"宿主 RAM 全给 RWX"。我们不需要知道固件各区间的具体地址，只要
//! **把 6 号的上界从 RAM 顶收窄到机密区起点**，再往后接自己的条目即可。
//!
//! 顺序不能乱（`L=1` 一写就锁死，锁住的条目连 `pmpaddr` 都改不了）：
//!
//! ```text
//! 1. 写全部 pmpaddr6..10    ← 此刻还没有 L=1 条目，随便改
//! 2. 写 pmpcfg0             ← 一次让 6/7 生效，其中 7 号变 L=1 并锁死
//! 3. 写 pmpcfg2             ← 8/9/10 号（8 号也是 L=1）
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

/// 机密区边界，由 `linker.ld` 的 `.conf_limits` 段提供。
///
/// **为什么不直接取符号地址**：这四个边界离镜像 4 GiB，`addr_of!(_conf_end)` 会生成
/// PC 相对的 `R_RISCV_PCREL_HI20` 重定位，编译器报 "out of range"（实测）。
/// 链接脚本因此把它们作为 **4 个 `usize` 数据**放进镜像（`.conf_limits`），
/// 本模块按数据读走——单一定义仍在 `linker.ld`，没有第二份常量。
#[derive(Clone, Copy)]
#[repr(C)]
struct Limits {
    conf_start: usize,
    code_region_end: usize,
    tsm_data_end: usize,
    conf_end: usize,
}

unsafe extern "C" {
    /// `linker.ld` 的 `.conf_limits`：四个边界，顺序与 [`Limits`] 一致。
    static _conf_limits: Limits;
}

fn limits() -> Limits {
    // SAFETY: `_conf_limits` 是链接脚本放进镜像的只读数据（4×usize，8 字节对齐），
    // 生命周期与镜像相同；`Copy` 读出来的是一份快照。
    unsafe { core::ptr::read(core::ptr::addr_of!(_conf_limits)) }
}

/// 机密区起点（= 镜像起点，也是 PMP 代码区的下界）。
pub fn confidential_start() -> usize {
    limits().conf_start
}

/// 代码区终点（也是 TSM 数据区的起点）；写保护自检拿它当靶子。
pub fn code_region_end() -> usize {
    limits().code_region_end
}

/// TSM 自有数据区终点；其后是 TVM 机密页池。
pub fn tsm_data_end() -> usize {
    limits().tsm_data_end
}

/// 机密区终点（= RAM 顶，要求 `-m 8G`）。
pub fn confidential_end() -> usize {
    limits().conf_end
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
mod smepmp {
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
}

/// `pmpcfg.A` 的 TOR 编码（bit4:3 = 01）。
const TOR_FIELD: usize = 0x08;

/// 每个条目要写入的配置字节（含 A 字段）。下标就是条目编号。
///
/// 为什么整条链一次写全、而不是"只改建 6 号以后"：`MML=1` 改变了**所有**条目的
/// 解释方式，固件原先那几条 `L=0`（只约束 S/U）在 `MML=1` 下会变成
/// "S/U 独占、M 拒绝"，固件自己立刻失去 `.text`/`.data`/MMIO。所以必须一次性
/// 重写整条链。
const ENCODINGS: [usize; 16] = [
    /* 0  链锚（永不匹配）        */ 0x00,
    /* 1  MMIO（UART/CLINT/PLIC） */ smepmp::SHARED_RW | TOR_FIELD,
    /* 2  空区间（只为链锚）      */ 0x00,
    /* 3  固件 .text              */ smepmp::M_ONLY_RX | TOR_FIELD,
    /* 4  固件 .rodata            */ smepmp::M_ONLY_R | TOR_FIELD,
    /* 5  固件 .data/.bss/栈      */ smepmp::M_ONLY_RW | TOR_FIELD,
    /* 6  宿主 RAM（含 DTB）      */ smepmp::SU_ONLY_RWX | TOR_FIELD,
    /* 7  TSM 代码                */ smepmp::M_ONLY_RX | TOR_FIELD,
    /* 8  TSM 数据                */ smepmp::M_ONLY_RW | TOR_FIELD,
    /* 9  TVM 页池（v0 不开）     */ 0x00,
    /* 10 RAM 以上（v0 不开）     */ 0x00,
    0x00,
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
        confidential_start(),
        confidential_end(),
        code_region_end(),
        tsm_data_end(),
    );
}

/// 安装条目。失败一律停机（fail-stop）：配置不对时继续跑等于放弃隔离。
pub fn install() {
    // 前置校验：固件那条"宿主 RAM RWX"应当是 6 号、`L=0 RWX`、上界 = RAM 顶。
    // 不满足说明固件的链条形状变了，我们的"只改建 6 号以后"假设不再成立。
    const HOST_RAM: usize = 6;
    let host_ram_cfg = entry_at(HOST_RAM, read_csr!("0x3a0"), read_csr!("0x3a2"));
    let host_ram_top = read_csr!("0x3b6") << 2;
    if host_ram_cfg.match_mode != Match::Tor
        || host_ram_cfg.locked
        || !(host_ram_cfg.read && host_ram_cfg.write && host_ram_cfg.execute)
        || host_ram_top != confidential_end()
    {
        crate::println!(
            "\x1b[31m!! PMP: 固件链条形状不符预期（entry {} A={} {} L={} top={:#x}，期望 TOR RWX L=0 top={:#x}）\x1b[0m",
            HOST_RAM,
            host_ram_cfg.match_mode.name(),
            host_ram_cfg.semantics(),
            host_ram_cfg.locked as u8,
            host_ram_top,
            confidential_end()
        );
        crate::halt();
    }

    // Smepmp 不是可选的：只有 `MML=1` 时 `L=1` 才是"M-only"，那才是"宿主看不到
    // 机密区"。经典语义下 `L=1` 只是"RWX 也约束 M"，S/U 照样按 RWX 放行——
    // 2026-11-18 实测过（长基努斯在 S 模式读通了机密区）。
    crate::println!("PMP: 需要 Smepmp（mseccfg）；-cpu 未开 smepmp 时下一句就会 trap");

    // 1. 先置 RLB=1：允许改锁定条目，也给"MML=1 之后再写带 X 的 M-only 条目"留窗口。
    write_mseccfg(MSECCFG_RLB);

    // 2. 写 6..10 的 pmpaddr（1..5 沿用固件铺好的，地址不需要我们知道）。
    write_csr!("0x3b6", confidential_start() >> 2); // 6: 宿主 RAM 止于机密区
    write_csr!("0x3b7", code_region_end() >> 2); // 7: TSM 代码区终点
    write_csr!("0x3b8", tsm_data_end() >> 2); // 8: TSM 数据区终点
    write_csr!("0x3b9", confidential_end() >> 2); // 9: 页池终点（也是 10 号的下界）
    write_csr!("0x3ba", usize::MAX >> 2); // 10: 无上界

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
    crate::println!("PMP: Smepmp 已开启（MML=1、RLB=0）：L=1 从此是 M 独占");
}

fn entry_at(index: usize, cfg0: usize, cfg2: usize) -> Entry {
    let word = if index < 8 { cfg0 } else { cfg2 };
    Entry::from_byte(index, (word >> (8 * (index % 8))) & 0xff)
}
