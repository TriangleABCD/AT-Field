// SPDX-License-Identifier: Apache-2.0

use crate::page_info::{self, Kind, PAGE_SIZE, PageError, TvmId};
use crate::pool::{self, PageRange};

pub const HGATP_MODE_SV39X4: usize = 8usize << 60;
pub const HGATP_VMID_SHIFT: usize = 44;

pub const MAX_GPA: usize = 1usize << 41;
pub const ROOT_PAGES: usize = 4;
const ROOT_ENTRIES: usize = (ROOT_PAGES * PAGE_SIZE) / 8;
const LEVEL_ENTRIES: usize = PAGE_SIZE / 8;

pub mod pte {
    pub const V: usize = 1 << 0;
    pub const R: usize = 1 << 1;
    pub const W: usize = 1 << 2;
    pub const X: usize = 1 << 3;
    pub const U: usize = 1 << 4;
    pub const A: usize = 1 << 6;
    pub const D: usize = 1 << 7;

    pub const RWX_MASK: usize = R | W | X;
    pub const PPN_MASK: usize = ((1usize << 44) - 1) << 10;

    // G-stage checks guest accesses with U-mode permissions, so leaves must set U=1.
    pub const LEAF_RWX: usize = V | R | W | X | U | A | D;
    pub const LEAF_MMIO_RW: usize = V | R | W | U | A | D;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum GStageError {
    InvalidGpa,
    InvalidHpa,
    InvalidFlags,
    AlreadyMapped,
    Pool(PageError),
}

impl From<PageError> for GStageError {
    fn from(err: PageError) -> Self {
        Self::Pool(err)
    }
}

#[derive(Clone, Copy, Debug)]
pub struct GStageTable {
    owner: TvmId,
    root_pa: usize,
    table_pages: usize,
}

impl GStageTable {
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

    #[allow(dead_code)]
    pub const fn root_pa(&self) -> usize {
        self.root_pa
    }

    #[allow(dead_code)]
    pub const fn owner(&self) -> TvmId {
        self.owner
    }

    pub const fn table_pages(&self) -> usize {
        self.table_pages
    }

    pub const fn hgatp(&self) -> usize {
        let vmid = self.owner.get() as usize;
        HGATP_MODE_SV39X4 | (vmid << HGATP_VMID_SHIFT) | (self.root_pa >> 12)
    }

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

    pub fn map_mmio_page(&mut self, gpa: usize, hpa: usize) -> Result<(), GStageError> {
        if !hpa.is_multiple_of(PAGE_SIZE) {
            return Err(GStageError::InvalidHpa);
        }
        let in_oram_cfg =
            (crate::layout::oram_cfg_start()..crate::layout::oram_cfg_end()).contains(&hpa);
        if hpa >= 0x8000_0000 || in_oram_cfg {
            return Err(GStageError::InvalidHpa);
        }
        self.insert_leaf(gpa, hpa, pte::LEAF_MMIO_RW)
    }

    pub fn map_oram_page(&mut self, gpa: usize, hpa: usize) -> Result<(), GStageError> {
        let win_start = crate::layout::oram_win_start();
        let win_end = win_start + crate::layout::oram_win_size();
        if !hpa.is_multiple_of(PAGE_SIZE) || !(win_start..win_end).contains(&hpa) {
            return Err(GStageError::InvalidHpa);
        }
        // ORAM window holds sensitive data only (non-executable, X=0).
        self.insert_leaf(gpa, hpa, pte::LEAF_MMIO_RW)
    }

    pub fn unmap_oram_page(&mut self, gpa: usize) -> Result<(), GStageError> {
        if !gpa.is_multiple_of(PAGE_SIZE) || gpa >= MAX_GPA {
            return Err(GStageError::InvalidGpa);
        }
        let (vpn2, vpn1, vpn0) = split_vpn(gpa);
        let e2 = read_pte(self.root_pa, vpn2);
        if e2 & pte::V == 0 || e2 & pte::RWX_MASK != 0 {
            return Err(GStageError::InvalidGpa);
        }
        let e1 = read_pte(pte_to_pa(e2), vpn1);
        if e1 & pte::V == 0 || e1 & pte::RWX_MASK != 0 {
            return Err(GStageError::InvalidGpa);
        }
        let l0_pa = pte_to_pa(e1);
        let e0 = read_pte(l0_pa, vpn0);
        if e0 & pte::V == 0 || e0 & pte::RWX_MASK == 0 {
            return Err(GStageError::InvalidGpa);
        }
        let win_start = crate::layout::oram_win_start();
        let win_end = win_start + crate::layout::oram_win_size();
        let hpa = pte_to_pa(e0);
        if !(win_start..win_end).contains(&hpa) {
            return Err(GStageError::InvalidHpa);
        }
        write_pte(l0_pa, vpn0, 0);
        Ok(())
    }

    fn insert_leaf(&mut self, gpa: usize, hpa: usize, flags: usize) -> Result<(), GStageError> {
        if !gpa.is_multiple_of(PAGE_SIZE) || gpa >= MAX_GPA {
            return Err(GStageError::InvalidGpa);
        }
        if !hpa.is_multiple_of(PAGE_SIZE) || (hpa >> 12) >= (1usize << 44) {
            return Err(GStageError::InvalidHpa);
        }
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

    fn ensure_next_level(
        &mut self,
        table_pa: usize,
        index: usize,
        limit: usize,
    ) -> Result<usize, GStageError> {
        debug_assert!(index < limit);
        let entry = read_pte(table_pa, index);
        if entry & pte::V != 0 {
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
            let base = pte_to_pa(e2);
            return Some((base | (gpa & ((1 << 30) - 1)), e2));
        }

        let e1 = read_pte(pte_to_pa(e2), vpn1);
        if e1 & pte::V == 0 {
            return None;
        }
        if e1 & pte::RWX_MASK != 0 {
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
    // SAFETY: `table_pa` is a pool-allocated table page accessible in M-mode; `index` is in bounds.
    unsafe { ((table_pa as *const usize).add(index)).read_volatile() }
}

#[inline]
fn write_pte(table_pa: usize, index: usize, value: usize) {
    // SAFETY: `table_pa` is a pool-allocated table page owned by this TVM; `index` is in bounds.
    unsafe { ((table_pa as *mut usize).add(index)).write_volatile(value) }
}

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

    let data = pool::alloc_pages(owner, 3, Kind::Data).unwrap_or_else(|_| crate::halt());
    let p0 = data.address();
    let p1 = p0 + PAGE_SIZE;
    let p2 = p0 + 2 * PAGE_SIZE;
    let high_gpa = (1usize << 40) + 0x2000;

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

    check!(
        table.table_pages() == 10 && pool::allocated_by(owner) == 13,
        "页表页数（10）与池总账（13 = 10 表页 + 3 数据页）完全吻合"
    );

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
