// SPDX-License-Identifier: Apache-2.0

//! Sv39x4 G-stage 页表构建与遍历（TVM 纵向隔离基座）。
//!
//! # 规范要点（RISC-V 特权级规范 H 扩展 §Guest Physical Address Translation）
//!
//! - **地址宽度**：41 位客户机物理地址（GPA），bits `63:41` 必须全 0；
//! - **三级索引**：
//!   - `VPN[2]` = `gpa[40:30]`（**11 位**，0..2048）→ 根页表占 **16 KiB（连续 4 页）**，
//!     且物理起始地址**必须 16 KiB 对齐**（`hgatp.PPN` 最低 2 位为 0）；
//!   - `VPN[1]` = `gpa[29:21]`（9 位，0..511）→ 4 KiB 页表（512 项）；
//!   - `VPN[0]` = `gpa[20:12]`（9 位，0..511）→ 4 KiB 页表（512 项）；
//! - **权限位**：G-stage 把所有客户机访存都按 U-mode 校验，因此叶子 PTE **必须置 `U=1`**；
//!   非叶子指针 PTE 仅置 `V=1`（`R=W=X=U=A=D=0`）；`G` 位保持 0；
//! - **`hgatp`**：`MODE = 8`（Sv39x4，bits `63:60`）、`VMID = tvm_id`（bits `57:44`）、
//!   `PPN = root_pa >> 12`（bits `43:0`）。
//!
//! # 与 `pool` 账本的联动
//!
//! - 根表（4 页 `Kind::Structure`）与中间层表页（每页 `Kind::Structure`）全部从机密页池分配，
//!   并在写入前完成 `pool::mark_mapped`；
//! - 机密数据页映射（[`GStageTable::map_confidential_page`]）强制校验目标 HPA 位于机密页池内
//!   且归属本 TVM，同时调用 `pool::mark_mapped` 锁定页归属；
//! - 受控 MMIO 穿透映射（[`GStageTable::map_mmio_page`]，v0 仅用于 UART）与机密页路径严格分离，
//!   固定无执行权限（`X=0`），防止把宿主机 RAM 或固件区误映为机密页；
//! - 销毁 TVM 时直接调用 `pool::free_all_of(owner)`，按“先数据页、后表页”自动解映射并回收。

use crate::page_info::{self, Kind, PAGE_SIZE, PageError, TvmId};
use crate::pool::{self, PageRange};

/// `hgatp.MODE`：Sv39x4 = 8（bits 63:60）。
pub const HGATP_MODE_SV39X4: usize = 8usize << 60;
/// `hgatp.VMID` 起始位（bits 57:44，14 位）。
pub const HGATP_VMID_SHIFT: usize = 44;

/// Sv39x4 最大合法 GPA 上界（$2^{41}$，2 TiB）。
pub const MAX_GPA: usize = 1usize << 41;
/// 根页表占用的连续页数（16 KiB = 4 × 4 KiB）及其页对齐要求。
pub const ROOT_PAGES: usize = 4;
/// 根页表项数（2048 项）。
const ROOT_ENTRIES: usize = (ROOT_PAGES * PAGE_SIZE) / 8;
/// 非根页表项数（512 项）。
const LEVEL_ENTRIES: usize = PAGE_SIZE / 8;

/// Sv39 / Sv39x4 PTE 标志位。
pub mod pte {
    pub const V: usize = 1 << 0;
    pub const R: usize = 1 << 1;
    pub const W: usize = 1 << 2;
    pub const X: usize = 1 << 3;
    pub const U: usize = 1 << 4;
    pub const A: usize = 1 << 6;
    pub const D: usize = 1 << 7;

    /// 权限位掩码（非零表示叶子 PTE；全零表示非叶子指针 PTE）。
    pub const RWX_MASK: usize = R | W | X;
    /// 44 位 PPN 在 PTE 中的掩码（bits 53:10）。
    pub const PPN_MASK: usize = ((1usize << 44) - 1) << 10;

    /// TVM 机密代码/数据页默认叶子权限（v0 暂统一 RWX + U + A + D）。
    pub const LEAF_RWX: usize = V | R | W | X | U | A | D;
    /// 受控 MMIO 页默认叶子权限（只读写，禁止执行 X=0）。
    pub const LEAF_MMIO_RW: usize = V | R | W | U | A | D;
}

/// G-stage 页表操作错误。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GStageError {
    /// GPA 未页对齐或超过 41 位上限。
    InvalidGpa,
    /// HPA 未页对齐、不在预期内存区间或越出物理地址范围。
    InvalidHpa,
    /// 权限标志非法（叶子无 RWX、或未置 V/U）。
    InvalidFlags,
    /// 目标 GPA 已有映射（或遇到大页叶子），拒绝静默覆盖。
    AlreadyMapped,
    /// 底层页池分配或账本校验失败（如 OOM、OwnerMismatch）。
    Pool(PageError),
}

impl From<PageError> for GStageError {
    fn from(err: PageError) -> Self {
        Self::Pool(err)
    }
}

/// 一棵属于某个 TVM 的 Sv39x4 G-stage 页表。
///
/// 本身只保存轻量元数据（可放进静态 `Tvm` 表项），全部表页都在机密页池中由 `pool` 跟踪。
#[derive(Clone, Copy, Debug)]
pub struct GStageTable {
    owner: TvmId,
    /// 根页表物理地址（16 KiB 对齐，连续 4 页）。
    root_pa: usize,
    /// 本树已从页池分配的 `Kind::Structure` 页表页总数（含 4 页根表）。
    table_pages: usize,
}

impl GStageTable {
    /// 为 `owner` 创建一棵空 Sv39x4 G-stage 树（从机密池分配 16 KiB 对齐的 4 页根表）。
    pub fn new(owner: TvmId) -> Result<Self, GStageError> {
        let root = pool::alloc_pages_aligned(owner, ROOT_PAGES, ROOT_PAGES, Kind::Structure)?;
        if let Err(err) = pool::mark_mapped(root) {
            let _ = pool::free_pages(root);
            return Err(err.into());
        }
        let root_pa = root.address();
        debug_assert!(root_pa.is_multiple_of(ROOT_PAGES * PAGE_SIZE));
        Ok(Self {
            owner,
            root_pa,
            table_pages: ROOT_PAGES,
        })
    }

    /// 根页表物理地址（16 KiB 对齐）。
    #[allow(dead_code)] // 供 mem-smoke 与后续调试使用
    pub const fn root_pa(&self) -> usize {
        self.root_pa
    }

    /// 归属的 TVM 标识。
    #[allow(dead_code)]
    pub const fn owner(&self) -> TvmId {
        self.owner
    }

    /// 本树已消耗的页表页数（含 4 页根表 + 所有 L1/L0 中间表页）。
    pub const fn table_pages(&self) -> usize {
        self.table_pages
    }

    /// 构造写进 `hgatp` CSR 的完整值（`MODE=Sv39x4 | VMID=owner | PPN=root_pa>>12`）。
    pub const fn hgatp(&self) -> usize {
        let vmid = self.owner.get() as usize;
        HGATP_MODE_SV39X4 | (vmid << HGATP_VMID_SHIFT) | (self.root_pa >> 12)
    }

    /// 映射一页属于本 TVM 的**机密池页**（`gpa -> hpa`）。
    ///
    /// 校验：`hpa` 必须落在机密页池内且在账本中归属 `self.owner`；映射成功后联动标记
    /// `pool::mark_mapped`，防止该页在解映射前被意外释放。
    pub fn map_confidential_page(
        &mut self,
        gpa: usize,
        hpa: usize,
        flags: usize,
    ) -> Result<(), GStageError> {
        if !gpa.is_multiple_of(PAGE_SIZE) || gpa >= MAX_GPA {
            return Err(GStageError::InvalidGpa);
        }
        if !hpa.is_multiple_of(PAGE_SIZE) {
            return Err(GStageError::InvalidHpa);
        }
        let page_index = page_info::page_index(hpa).ok_or(GStageError::InvalidHpa)?;
        // 先校验页归属且未被映射（不修改账本，避免后续插表失败时误清原有 MAPPED 标志）。
        let owner_check = pool::with(|tracker| {
            let info = tracker.info(page_index);
            match info.owner() {
                None => Err(GStageError::Pool(PageError::NotAllocated)),
                Some(owner) if owner != self.owner => {
                    Err(GStageError::Pool(PageError::OwnerMismatch))
                }
                Some(_) if info.is_mapped() => Err(GStageError::AlreadyMapped),
                Some(_) => Ok(()),
            }
        })
        .unwrap_or(Err(GStageError::Pool(PageError::NotReady)));
        owner_check?;

        self.insert_leaf(gpa, hpa, flags)?;
        pool::mark_mapped(PageRange {
            start: page_index,
            pages: 1,
            owner: self.owner,
        })?;
        Ok(())
    }

    /// 映射一页受控 **MMIO**（v0 仅用于给 `cassius` 穿透 UART 串口打印）。
    ///
    /// 权限固定为 `LEAF_MMIO_RW`（无执行权限），且强制要求目标地址不在机密区、不在宿主 RAM
    /// （必须低于 `0x8000_0000`）也不落在 ORAM M-only 配置页上。
    pub fn map_mmio_page(&mut self, gpa: usize, hpa: usize) -> Result<(), GStageError> {
        if !hpa.is_multiple_of(PAGE_SIZE) {
            return Err(GStageError::InvalidHpa);
        }
        // 只允许低端共享 MMIO（如 UART 0x1000_0000），严禁把 ORAM 配置页或 RAM/机密区当 MMIO 映入。
        let in_oram_cfg =
            (crate::layout::oram_cfg_start()..crate::layout::oram_cfg_end()).contains(&hpa);
        if hpa >= 0x8000_0000 || in_oram_cfg {
            return Err(GStageError::InvalidHpa);
        }
        self.insert_leaf(gpa, hpa, pte::LEAF_MMIO_RW)
    }

    /// 核心插入：从 L2 根表逐级下探，按需从机密池分配 L1/L0 表页，在 L0 填入叶子 PTE。
    fn insert_leaf(&mut self, gpa: usize, hpa: usize, flags: usize) -> Result<(), GStageError> {
        if !gpa.is_multiple_of(PAGE_SIZE) || gpa >= MAX_GPA {
            return Err(GStageError::InvalidGpa);
        }
        if !hpa.is_multiple_of(PAGE_SIZE) || (hpa >> 12) >= (1usize << 44) {
            return Err(GStageError::InvalidHpa);
        }
        // 合法叶子必须 V=1、U=1、A=1 且具备至少一种 RWX 权限，G 位为 0。
        if flags & pte::V == 0
            || flags & pte::U == 0
            || flags & pte::A == 0
            || flags & pte::RWX_MASK == 0
            || (flags & !0xff) != 0
        {
            return Err(GStageError::InvalidFlags);
        }

        let (vpn2, vpn1, vpn0) = split_vpn(gpa);
        let l1_pa = self.ensure_next_level(self.root_pa, vpn2, ROOT_ENTRIES)?;
        let l0_pa = self.ensure_next_level(l1_pa, vpn1, LEVEL_ENTRIES)?;

        let existing = read_pte(l0_pa, vpn0);
        if existing & pte::V != 0 {
            return Err(GStageError::AlreadyMapped);
        }
        write_pte(l0_pa, vpn0, make_pte(hpa, flags));
        Ok(())
    }

    /// 读取 `table_pa[index]`：若尚未分配则从机密池分配一页 `Kind::Structure` 清零表页并接入。
    fn ensure_next_level(
        &mut self,
        table_pa: usize,
        index: usize,
        limit: usize,
    ) -> Result<usize, GStageError> {
        debug_assert!(index < limit);
        let entry = read_pte(table_pa, index);
        if entry & pte::V != 0 {
            // 中间层遇到叶子（超级页）说明地址冲突，拒绝覆盖。
            if entry & pte::RWX_MASK != 0 {
                return Err(GStageError::AlreadyMapped);
            }
            return Ok(pte_to_pa(entry));
        }

        let next = pool::alloc_pages(self.owner, 1, Kind::Structure)?;
        if let Err(err) = pool::mark_mapped(next) {
            let _ = pool::free_pages(next);
            return Err(err.into());
        }
        let next_pa = next.address();
        write_pte(table_pa, index, make_pte(next_pa, pte::V));
        self.table_pages += 1;
        Ok(next_pa)
    }

    /// 按 Sv39x4 硬件规则软件遍历（支持任意页内偏移的 GPA），返回 `Some((hpa, leaf_pte))`。
    ///
    /// 供 `promote` 与自检独立核对建树正确性（不进 VS 也能证明映射与权限无误）。
    pub fn walk(&self, gpa: usize) -> Option<(usize, usize)> {
        if gpa >= MAX_GPA {
            return None;
        }
        let (vpn2, vpn1, vpn0) = split_vpn(gpa);
        let offset = gpa & (PAGE_SIZE - 1);

        let e2 = read_pte(self.root_pa, vpn2);
        if e2 & pte::V == 0 {
            return None;
        }
        if e2 & pte::RWX_MASK != 0 {
            // 1 GiB 超级页（本实现不构造，但按规范可解码）
            let base = pte_to_pa(e2);
            return Some((base | (gpa & ((1 << 30) - 1)), e2));
        }

        let e1 = read_pte(pte_to_pa(e2), vpn1);
        if e1 & pte::V == 0 {
            return None;
        }
        if e1 & pte::RWX_MASK != 0 {
            // 2 MiB 超级页
            let base = pte_to_pa(e1);
            return Some((base | (gpa & ((1 << 21) - 1)), e1));
        }

        let e0 = read_pte(pte_to_pa(e1), vpn0);
        if e0 & pte::V == 0 || e0 & pte::RWX_MASK == 0 {
            return None;
        }
        Some((pte_to_pa(e0) | offset, e0))
    }
}

/// 拆分 Sv39x4 的三级索引：`(vpn2: 11 位, vpn1: 9 位, vpn0: 9 位)`。
#[inline]
const fn split_vpn(gpa: usize) -> (usize, usize, usize) {
    let vpn2 = (gpa >> 30) & 0x7ff;
    let vpn1 = (gpa >> 21) & 0x1ff;
    let vpn0 = (gpa >> 12) & 0x1ff;
    (vpn2, vpn1, vpn0)
}

#[inline]
const fn make_pte(pa: usize, flags: usize) -> usize {
    ((pa >> 12) << 10) | (flags & 0xff)
}

#[inline]
const fn pte_to_pa(entry: usize) -> usize {
    ((entry & pte::PPN_MASK) >> 10) << 12
}

#[inline]
fn read_pte(table_pa: usize, index: usize) -> usize {
    // SAFETY: `table_pa` 是由机密页池分配的 4 KiB/16 KiB 对齐表页，且当前运行于 M-mode
    // （池条目为 OFF，M 可读写）；`index` 经调用方限制在表容量内。
    unsafe { ((table_pa as *const usize).add(index)).read_volatile() }
}

#[inline]
fn write_pte(table_pa: usize, index: usize, value: usize) {
    // SAFETY: 同上；写独占的 TVM 页表项。
    unsafe { ((table_pa as *mut usize).add(index)).write_volatile(value) }
}

// ---------------- 自检（调试镜像专用，`mem-smoke` feature） ----------------

#[cfg(feature = "mem-smoke")]
pub fn smoke_test() {
    let mut pass = 0usize;
    let mut fail = 0usize;

    macro_rules! check {
        ($cond:expr, $what:expr) => {
            if $cond {
                pass += 1;
                crate::println!("GSTAGE-SMOKE: PASS {}", $what);
            } else {
                fail += 1;
                crate::println!("\x1b[31mGSTAGE-SMOKE: FAIL {}\x1b[0m", $what);
            }
        };
    }

    crate::println!("--- GSTAGE-SMOKE: Sv39x4 G-stage 页表自检 ---");

    let owner = TvmId::new(5).unwrap();
    let other = TvmId::new(6).unwrap();

    // 先占 1 页制造非 16 KiB 对齐状态，验证根表依然精确 16 KiB 对齐。
    let pad = pool::alloc_pages(other, 1, Kind::Data).unwrap_or_else(|_| crate::halt());
    let mut table = GStageTable::new(owner).unwrap_or_else(|_| crate::halt());
    let hgatp = table.hgatp();
    check!(
        table.root_pa().is_multiple_of(ROOT_PAGES * PAGE_SIZE),
        "Sv39x4 根页表 16 KiB 对齐"
    );
    check!(
        (hgatp >> 60) == 8 && ((hgatp >> 44) & 0x3fff) == 5 && (hgatp & 0x3) == 0,
        "hgatp 编码正确（MODE=8, VMID=5, PPN 低 2 位为 0）"
    );

    // 分配 3 页机密数据页：2 页映到 0x9000_0000（cassius 地址），1 页映到 0x100_0000_0000 - 4K（测 VPN2 第 10/11 位）
    let data = pool::alloc_pages(owner, 3, Kind::Data).unwrap_or_else(|_| crate::halt());
    let p0 = data.address();
    let p1 = p0 + PAGE_SIZE;
    let p2 = p0 + 2 * PAGE_SIZE;
    let high_gpa = (1usize << 40) + 0x2000; // VPN[2] = 1024，超出普通 Sv39 的 9 位索引

    check!(
        table
            .map_confidential_page(0x9000_0000, p0, pte::LEAF_RWX)
            .is_ok()
            && table
                .map_confidential_page(0x9000_1000, p1, pte::LEAF_RWX)
                .is_ok(),
        "映射相邻 2 页机密数据至 0x9000_0000..0x9000_2000"
    );
    check!(
        table
            .map_confidential_page(high_gpa, p2, pte::LEAF_RWX)
            .is_ok(),
        "映射高地址 GPA（VPN[2]=1024，验证 Sv39x4 11 位根索引）"
    );
    check!(
        table.map_mmio_page(0x1000_0000, 0x1000_0000).is_ok(),
        "1:1 映射 UART MMIO（0x1000_0000，无执行权限）"
    );

    // walk 逐一验证：含页内偏移与权限位
    check!(
        matches!(table.walk(0x9000_0123), Some((hpa, entry)) if hpa == p0 + 0x123 && (entry & 0xff) == pte::LEAF_RWX),
        "walk(0x9000_0123) 精确还原 HPA 与 RWX+U 权限"
    );
    check!(
        matches!(table.walk(0x9000_1ff8), Some((hpa, _)) if hpa == p1 + 0xff8),
        "walk(0x9000_1ff8) 相邻页共用 L1/L0 表页正确翻译"
    );
    check!(
        matches!(table.walk(high_gpa + 0x40), Some((hpa, _)) if hpa == p2 + 0x40),
        "walk(high_gpa + 0x40) 正确通过扩展 11 位 VPN[2] 翻译"
    );
    check!(
        matches!(table.walk(0x1000_0005), Some((hpa, entry)) if hpa == 0x1000_0005 && (entry & pte::X) == 0 && (entry & pte::U) != 0),
        "walk(UART + 5) 精确 1:1 翻译且无执行权"
    );
    check!(table.walk(0x9000_2000).is_none(), "未映射 GPA 返回 None");

    // 负例：物理页重复映射、用新页覆盖已有 GPA、跨 owner 盗映、ORAM 配置页当 MMIO、超 41 位 GPA
    let extra_page = pool::alloc_pages(owner, 1, Kind::Data).unwrap_or_else(|_| crate::halt());
    check!(
        table.map_confidential_page(0x9000_9000, p0, pte::LEAF_RWX) == Err(GStageError::AlreadyMapped),
        "同一机密物理页拒绝别名映射到第二个 GPA（AlreadyMapped）"
    );
    check!(
        table.map_confidential_page(0x9000_0000, extra_page.address(), pte::LEAF_RWX)
            == Err(GStageError::AlreadyMapped)
            && pool::with(|t| t.info(data.start).is_mapped()).unwrap_or(false),
        "覆盖已有 GPA 被拒且不破坏原页 MAPPED 标志"
    );
    let _ = pool::free_pages(extra_page);
    check!(
        table.map_confidential_page(0x9000_5000, pad.address(), pte::LEAF_RWX)
            == Err(GStageError::Pool(PageError::OwnerMismatch)),
        "禁止将其他 TVM 名下的机密页映入本树（OwnerMismatch）"
    );
    check!(
        table.map_mmio_page(0x0302_0000, crate::layout::oram_cfg_start())
            == Err(GStageError::InvalidHpa),
        "禁止将 M-only ORAM 配置页作为 MMIO 映入 TVM"
    );
    check!(
        table.map_confidential_page(MAX_GPA, p0, pte::LEAF_RWX) == Err(GStageError::InvalidGpa),
        "超 41 位 GPA 被拒绝（InvalidGpa）"
    );

    // 账本对账：root(4) + 3 个独立 1GiB 槽各自的 L1+L0(3*2 = 6) = 10 页表页；+ 3 数据页 = 13 页
    check!(
        table.table_pages() == 10 && pool::allocated_by(owner) == 13,
        "页表页数（10）与池总账（13 = 10 表页 + 3 数据页）完全吻合"
    );

    // 销毁回收
    let freed_owner = pool::free_all_of(owner);
    let freed_other = pool::free_all_of(other);
    check!(
        freed_owner == 13 && freed_other == 1 && pool::allocated() == 0,
        "free_all_of 回收全部表页与数据页后池计数归零"
    );

    if fail == 0 {
        crate::println!("GSTAGE-SMOKE: {} 项通过", pass);
    } else {
        crate::println!(
            "\x1b[31m!! GSTAGE-SMOKE: {} 项通过，{} 项失败\x1b[0m",
            pass,
            fail
        );
        crate::halt();
    }
}
