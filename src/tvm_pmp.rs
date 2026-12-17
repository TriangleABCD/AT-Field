// SPDX-License-Identifier: Apache-2.0

//! TVM 的 PMP 条目预算（M5）：**只算，不写**。
//!
//! 为什么需要先算：PMP 里没有 VMID。S 态的宿主和 S 态的 TVM 对 PMP 是同一种身份，
//! 所以"把某个 TVM 的内存藏起来"只能靠**上下文切换时重写条目**——同一时刻只有一份
//! 布局在线。那么问题就变成：一次切换要动几条、16 条里还剩几条给 TVM。
//!
//! 结论（详见 `docs/decisions/2026-12-04-tvm-pmp-entry-budget.md`）：
//!
//! ```text
//! 可重写（L=0）的条目：6（宿主 RAM）与 9..=15，共 8 条
//! 已锁死（L=1 + RLB=0）：0？不，0/2 是共享但 L=0；锁死的是 1、3、4、5、7、8
//! 宿主在跑       ：2 条（6 宿主 RWX、9 页池+以上 OFF）
//! 一个 TVM、单段 ：3 条
//! 一个 TVM、两段 ：5 条（数据 + 页表各一段）
//! ⇒ 单活动 TVM 留 3 条余量；"同时在线多个 TVM"不可能，这是 PMP 语义的限制。
//! ```
//!
//! 这里产出的 [`Plan`] 就是将来 `covg` 创建/切换 TVM 时要写进 `pmpcfg`/`pmpaddr`
//! 的东西；现在只打印与自检，`pmp.rs` 的装链逻辑完全没有改动。

use core::mem::size_of;

use crate::layout;
use crate::pmp::{TOR_FIELD, smepmp};

/// 宿主 RAM 条目：固件铺好的 6 号，`L=0`，切换时可拨动。
pub const HOST_RAM_ENTRY: usize = 6;
/// 页池可用的第一条空条目。9/10 现在是两条 OFF，11..15 全空。
pub const FIRST_POOL_ENTRY: usize = 9;
/// 可重写的槽位数：`6` 加 `9..=15`。
const MAX_SLOTS: usize = 1 + (16 - FIRST_POOL_ENTRY);

/// 一段要交给 TVM 的连续物理区间（池内页）。
#[derive(Clone, Copy)]
pub struct Window {
    /// 池内首页号。
    pub start_page: usize,
    /// 页数（≥ 1）。
    pub pages: usize,
}

impl Window {
    /// 起始物理地址。
    pub fn start(&self) -> usize {
        crate::page_info::page_address(self.start_page)
    }

    /// 结束物理地址（半开）。
    pub fn end(&self) -> usize {
        self.start() + self.pages * crate::page_info::PAGE_SIZE
    }
}

/// TOR 链里的一条：上界 + 配置字节。下界 = 前一条的上界。
#[derive(Clone, Copy)]
pub struct Slot {
    /// 条目号（6 或 9..=15）。
    pub entry: usize,
    /// 上界地址（写进 `pmpaddr` 时要 `>> 2`）。
    pub upper: usize,
    /// 配置字节（含 `A=TOR`）。
    pub cfg: usize,
    /// 这一段是干什么的（只用于打印）。
    pub role: &'static str,
}

impl Slot {
    const EMPTY: Self = Self {
        entry: 0,
        upper: usize::MAX,
        cfg: smepmp::OFF,
        role: "未用（空区间）",
    };
}

/// 规划失败：说明窗口表本身错了（不是运行期条件），调用方应当停机。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PlanError {
    /// 窗口不在页池里，或页数为 0。
    OutsidePool,
    /// 窗口没有按地址递增排列 / 互相重叠。
    Unordered,
    /// 可重写条目不够用。
    TooManySlots,
}

/// 一份布局：从条目 6 起，加池内的若干段，直到 RAM 顶。
pub struct Plan {
    slots: [Slot; MAX_SLOTS],
    len: usize,
}

impl Plan {
    /// 在线使用的条目（按地址顺序）。
    pub fn slots(&self) -> &[Slot] {
        &self.slots[..self.len]
    }

    /// 还剩几条可重写条目。
    pub fn spare(&self) -> usize {
        MAX_SLOTS - self.len
    }
}

fn push(
    slots: &mut [Slot; MAX_SLOTS],
    len: &mut usize,
    entry: usize,
    upper: usize,
    cfg: usize,
    role: &'static str,
) -> Result<(), PlanError> {
    if *len >= MAX_SLOTS {
        return Err(PlanError::TooManySlots);
    }
    // TOR 链要求地址严格递增；空区间（upper == 前一条）只允许出现在关闭条目上。
    if *len > 0 && upper <= slots[*len - 1].upper {
        return Err(PlanError::Unordered);
    }
    slots[*len] = Slot {
        entry,
        upper,
        cfg,
        role,
    };
    *len += 1;
    Ok(())
}

/// 算出一份布局：宿主在跑还是某个 TVM 在跑（由 `windows` 是否为空决定）。
///
/// `windows` 必须按地址递增、互不重叠、页对齐且落在页池里。
pub fn plan(windows: &[Window]) -> Result<Plan, PlanError> {
    let mut slots = [Slot::EMPTY; MAX_SLOTS];
    let mut len = 0usize;

    // 宿主 RAM：TVM 运行时整段关掉，S 态的 TVM 因此看不到宿主内存；
    // 反过来宿主在跑时，页池那几条全是 OFF，宿主也看不到 TVM 的页。
    push(
        &mut slots,
        &mut len,
        HOST_RAM_ENTRY,
        layout::conf_start(),
        if windows.is_empty() {
            smepmp::SU_ONLY_RWX | TOR_FIELD
        } else {
            smepmp::OFF
        },
        "宿主 RAM",
    )?;

    let pool_start = layout::pool_start();
    let pool_end = layout::conf_end();
    // entry 9 的 TOR 下界来自已锁死的 pmpaddr8（`tsm_data_end`），其后是 32 MiB ORAM 窗口，
    // 再往后才是 `pool_start`。cursor 必须从 `tsm_data_end` 起算，否则首窗口位于 `pool_start`
    // 时会把 ORAM 窗口一并放行给 TVM。
    let mut cursor = layout::tsm_data_end();
    let mut entry = FIRST_POOL_ENTRY;

    for window in windows {
        if window.pages == 0 || window.start() < pool_start || window.end() > pool_end {
            return Err(PlanError::OutsidePool);
        }
        if window.start() < cursor {
            return Err(PlanError::Unordered);
        }
        if window.start() > cursor {
            push(
                &mut slots,
                &mut len,
                entry,
                window.start(),
                smepmp::OFF,
                if cursor == layout::tsm_data_end() {
                    "ORAM 窗口 + 池前间隙（关）"
                } else {
                    "页池空闲"
                },
            )?;
            entry += 1;
        }
        push(
            &mut slots,
            &mut len,
            entry,
            window.end(),
            smepmp::SU_ONLY_RWX | TOR_FIELD,
            "TVM 窗口",
        )?;
        entry += 1;
        cursor = window.end();
    }

    push(
        &mut slots,
        &mut len,
        entry,
        usize::MAX,
        smepmp::OFF,
        if windows.is_empty() {
            "页池 + RAM 以上（全关）"
        } else {
            "页池剩余 + RAM 以上"
        },
    )?;

    Ok(Plan { slots, len })
}

fn print_plan(title: &str, windows: &[Window]) {
    match plan(windows) {
        Ok(plan) => {
            for slot in plan.slots() {
                crate::println!(
                    "TVM-PMP:   entry {:>2} 上界 {:#012x}  cfg {:#04x}  {}",
                    slot.entry,
                    slot.upper,
                    slot.cfg,
                    slot.role
                );
            }
            crate::println!(
                "TVM-PMP: {} → {} 条在线，余 {} 条",
                title,
                plan.slots().len(),
                plan.spare()
            );
        }
        Err(err) => {
            crate::println!("\x1b[31m!! TVM-PMP: {} 规划失败：{:?}\x1b[0m", title, err);
            crate::halt();
        }
    }
}

/// 启动期打印三种在线布局的条目账，并自检（不写任何 PMP）。
pub fn report() {
    crate::println!("--- TVM-PMP: 条目预算（只算，不写）---");
    crate::println!(
        "TVM-PMP: 可重写条目 = {{6}} ∪ 9..=15 共 {} 条；1/3/4/5/7/8 已锁死（L=1 + RLB=0）",
        MAX_SLOTS
    );

    // 例子用池内真实页号，窗口大小只是示意。
    let one_segment = [Window {
        start_page: 0,
        pages: 16,
    }];
    let two_segments = [
        Window {
            start_page: 0,
            pages: 16,
        },
        Window {
            start_page: 256,
            pages: 8,
        },
    ];

    crate::println!(
        "TVM-PMP: 注：实装链已按“G-stage 隔离 + PMP 整段开关”把 entry 9 划为 ORAM 窗口、entry 10 划为整段页池；"
    );
    crate::println!("TVM-PMP:     以下为“按段划 PMP 窗口”路线下的理论条目预算参考（只算不写）。");

    print_plan("宿主在跑（无活动 TVM）", &[]);
    print_plan("一个 TVM，数据与页表连续", &one_segment);
    print_plan("一个 TVM，数据与页表分开", &two_segments);

    if let Err(err) = self_check(&one_segment, &two_segments) {
        crate::println!("\x1b[31m!! TVM-PMP: 自检失败：{:?}\x1b[0m", err);
        crate::halt();
    }
    crate::println!(
        "TVM-PMP: 自检 PASS（3 种布局的 TOR 链单调递增、条目数 ≤ 16、{} 字节的 Slot）",
        size_of::<Slot>()
    );
}

fn self_check(one_segment: &[Window], two_segments: &[Window]) -> Result<(), PlanError> {
    for windows in [&[][..], one_segment, two_segments] {
        let plan = plan(windows)?;
        // push() 已经保证严格递增；这里再验一次"入口的下界接上了"与规模。
        if plan.slots().len() > 16 - FIRST_POOL_ENTRY + 1 {
            return Err(PlanError::TooManySlots);
        }
        if plan.slots().last().map(|slot| slot.upper) != Some(usize::MAX) {
            return Err(PlanError::OutsidePool);
        }
    }
    // 反例：窗口越界必须被拒（否则"预算"就没有意义）
    let outside = [Window {
        start_page: crate::page_info::pool_pages(),
        pages: 1,
    }];
    if plan(&outside).is_ok() {
        return Err(PlanError::OutsidePool);
    }
    // 反例：重叠窗口必须被拒
    let overlap = [
        Window {
            start_page: 0,
            pages: 8,
        },
        Window {
            start_page: 4,
            pages: 8,
        },
    ];
    match plan(&overlap) {
        Err(PlanError::Unordered) => Ok(()),
        _ => Err(PlanError::Unordered),
    }
}
