// SPDX-License-Identifier: Apache-2.0

use core::mem::size_of;

use crate::layout;
use crate::pmp::{TOR_FIELD, smepmp};

pub const HOST_RAM_ENTRY: usize = 6;
pub const FIRST_POOL_ENTRY: usize = 9;
const MAX_SLOTS: usize = 1 + (16 - FIRST_POOL_ENTRY);

#[derive(Clone, Copy)]
pub struct Window {
    pub start_page: usize,
    pub pages: usize,
}

impl Window {
    pub fn start(&self) -> usize {
        crate::page_info::page_address(self.start_page)
    }

    pub fn end(&self) -> usize {
        self.start() + self.pages * crate::page_info::PAGE_SIZE
    }
}

#[derive(Clone, Copy)]
pub struct Slot {
    pub entry: usize,
    pub upper: usize,
    pub cfg: usize,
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

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PlanError {
    OutsidePool,
    Unordered,
    TooManySlots,
}

pub struct Plan {
    slots: [Slot; MAX_SLOTS],
    len: usize,
}

impl Plan {
    pub fn slots(&self) -> &[Slot] {
        &self.slots[..self.len]
    }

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

pub fn plan(windows: &[Window]) -> Result<Plan, PlanError> {
    let mut slots = [Slot::EMPTY; MAX_SLOTS];
    let mut len = 0usize;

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
    // Start from tsm_data_end (pmpaddr8) so the 32 MiB ORAM window stays closed before pool_start.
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

pub fn report() {
    crate::println!("--- TVM-PMP: 条目预算（只算，不写）---");
    crate::println!(
        "TVM-PMP: 可重写条目 = {{6}} ∪ 9..=15 共 {} 条；1/3/4/5/7/8 已锁死（L=1 + RLB=0）",
        MAX_SLOTS
    );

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
        if plan.slots().len() > 16 - FIRST_POOL_ENTRY + 1 {
            return Err(PlanError::TooManySlots);
        }
        if plan.slots().last().map(|slot| slot.upper) != Some(usize::MAX) {
            return Err(PlanError::OutsidePool);
        }
    }
    let outside = [Window {
        start_page: crate::page_info::pool_pages(),
        pages: 1,
    }];
    if plan(&outside).is_ok() {
        return Err(PlanError::OutsidePool);
    }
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
