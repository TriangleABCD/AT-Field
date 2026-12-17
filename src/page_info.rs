// SPDX-License-Identifier: Apache-2.0

//! 机密池的**账本**：每页一条 [`PageInfo`]，配一张空闲位图，外加池的几何与预算。
//!
//! **目前没有接线**：没有存储（位图的 `&mut [u64]` 还没人给）、没有分配器入口、
//! 启动期也没人调用。这一步只把"每页记什么、池在哪、位图长什么样"定下来。
//!
//! 为什么记录和位图放同一个模块：两者总是同时使用（位图管"是否分配"、`PageInfo.owner`
//! 管"归谁"），且总共两百来行——拆成两个文件只会多一层跳转。
//!
//! # 一、每页记录
//!
//! ## 为什么是 2 字节
//!
//! 池是 `[conf_start + 96 MiB, conf_end)` = `0xFA00_0000` 字节 = **1,024,000 页**
//! （起点跳过了 32 MiB 的 ORAM 窗口，见 `2026-12-04-memory-management-v0.md`）。
//! 每页一条记录，2 B/页，所以台账是 2,048,000 B。1,024,000 小于 2²⁰，池内页号 20 位够用。
//!
//! ## 只有两个字段
//!
//! - `owner`：`0` = 池里未分配；`1..=255` = `TvmId(n - 1)`。
//!   **单值**而不是 Salus 的 `ArrayVec<PageOwnerId, N>`——DM3 静态划分下，
//!   一个机密页只可能属于 TSM 或某一个 TVM。
//! - `flags`：`dirty`（内容不可直接交付）/ `mapped`（已进 TVM 页表）/ `structure`
//!   （页表页、元数据页，区别于数据页）。高 5 位留给 v2（例如 `measured`）。
//!
//! **刻意没有**的字段：`mem_type`（MMIO 在池外，数组索引不到，另记在 TVM 的区间表里）、
//! `refcount`（v0/v1 无共享页）、`state` 宽枚举（Salus 那 11 个变体是为"机密↔非机密
//! 转换"付的代价，我们不做转换）、TLB version（没有 TSM 自己的地址翻译）。
//!
//! ## 状态机
//!
//! ```text
//! Free(clean)    --assign(tvm, kind)-->  Allocated(tvm)
//! Free(dirty)    --zeroed()-->           Free(clean)
//! Allocated(tvm) --mark_mapped()-->      Allocated(tvm, mapped)
//! Allocated(tvm) --unmap()-->            Allocated(tvm)
//! Allocated(tvm) --release()-->          Free(dirty)
//! ```
//!
//! 守卫失败返回 [`PageError`]；调用方按项目定位（`2026-11-19-paper-project-scope.md`）
//! 一律停机，不做恢复。
//!
//! # 二、池几何与预算
//!
//! 池是 ③ 段的尾部 `[tsm_data_end, conf_end)`，两边都来自 `layout.rs`（也就是
//! `linker.ld`），这里**不重复写常量**。8 GiB 布局下：
//!
//! ```text
//! 池        0xFC00_0000 = 3.9375 GiB = 1,032,192 页（正好 16,128 个字）
//! 位图      16,128 × 8 B = 129,024 B = 126 KiB
//! PageInfo  1,032,192 × 2 B = 2,064,384 B = 1.97 MiB
//! 合计      2,193,408 B = 2.09 MiB = 536 页
//! ```
//!
//! # 三、位图
//!
//! **`1` = 已分配，`0` = 空闲**，与 `PageInfo::owner != 0` 必须始终一致。位图是"分配"的
//! 真值，`owner` 是"归属"的真值，两者在同一个操作里一起改。
//!
//! 为什么用位图而不是 Salus 那样的空闲链：链表的 `next` 要么存在页里（页内容被写坏就断链），
//! 要么存在 `PageInfo` 里（记录从 2 字节涨到 8 字节、多 6 MiB）。位图只花 126 KiB，
//! 且**不怕页内容被写坏**——对论文项目里最难查的那类 bug 更友好。

#![allow(dead_code)] // 尚未接线：等启动期与分配器一起用

use core::mem::size_of;

use crate::layout;

/// 机密页的粒度。池只按 4 KiB 管理（不做大页/超级页）。
pub const PAGE_SIZE: usize = 4096;

/// TVM 标识。`0` 保留给"未分配"，所以有效范围是 `1..=255`。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TvmId(u8);

impl TvmId {
    /// 最多支持的 TVM 数（`u8` 减去"未分配"那个 0）。
    pub const MAX_COUNT: usize = u8::MAX as usize;

    /// 构造一个 TVM 标识；`0` 不是合法标识（它表示"不在任何 TVM 名下"）。
    pub const fn new(raw: u8) -> Option<Self> {
        if raw == 0 { None } else { Some(Self(raw)) }
    }

    /// 原始编号（`1..=255`）。
    pub const fn get(self) -> u8 {
        self.0
    }
}

/// 页的用途。只影响账本上的一个标志位：页表/元数据页与数据页在回收时一起回收，
/// 但排查问题时需要能区分。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    /// 普通机密页（TVM 的数据/代码）。
    Data,
    /// TVM 的页表页或 TSM 为它维护的元数据页。
    Structure,
}

/// `flags` 的位定义。
pub mod flags {
    /// 内容不可直接交付（回收过，或被写过）。分配前必须清零。
    pub const DIRTY: u8 = 1 << 0;
    /// 已映射进该 TVM 的页表；回收前必须先 unmap。
    pub const MAPPED: u8 = 1 << 1;
    /// 页表页/元数据页（[`Kind::Structure`]）。
    pub const STRUCTURE: u8 = 1 << 2;
    // 其余 5 位留给 v2（例如 `measured`）。
}

/// 状态转移被守卫拒绝。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PageError {
    /// 页不在池里可用状态（仍被某个 TVM 持有）。
    NotFree,
    /// 页内容不干净，必须先清零。
    Dirty,
    /// 页当前不属于任何 TVM。
    NotAllocated,
    /// 页没有被标记为已映射。
    NotMapped,
    /// 页仍映射在 TVM 页表里，必须先 [`PageInfo::unmap`] 再回收
    /// （TVM 销毁走 `pool::free_all_of`，由它负责先解映射）。
    StillMapped,
    /// 请求的页数非法（0，或超过整个池）。
    InvalidRequest,
    /// 池里没有这么多**连续**空闲页。
    OutOfMemory,
    /// 回收时给的 owner 与账本不符（页属于别人）。
    OwnerMismatch,
    /// 账本还没初始化（启动期没跑到 `pool::init`）。
    NotReady,
}

/// 一个机密页的账本记录。**2 字节**，数组下标 = 池内页号。
#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PageInfo {
    owner: u8,
    flags: u8,
}

// 账本预算是按 2 字节算的；结构一变，整个元数据预算就要重算。
const _: () = assert!(core::mem::size_of::<PageInfo>() == 2);

impl PageInfo {
    /// 池里"未分配、但内容不可信"的初值（`Free(dirty)`）。
    ///
    /// 池内存在镜像之外，上电内容不确定，所以**默认必须是脏的**：第一次分配
    /// 一定先清零再记账。这就是"给 TVM 的页从拿到起就是零页"的起点。
    pub const fn free_dirty() -> Self {
        Self {
            owner: 0,
            flags: flags::DIRTY,
        }
    }

    /// 池里"未分配且干净"的初值。
    ///
    /// 池的初始状态由启动期一次性写满（`dirty = 0` 意味着"启动期清零策略"）；
    /// 若改成"分配时清零"，这个初值仍然成立，只是 `dirty` 会更多被用到。
    pub const fn free() -> Self {
        Self { owner: 0, flags: 0 }
    }

    /// 是否在池里可用（未被任何 TVM 持有）。
    pub const fn is_free(&self) -> bool {
        self.owner == 0
    }

    /// 归属的 TVM；`None` 表示未分配。
    pub const fn owner(&self) -> Option<TvmId> {
        TvmId::new(self.owner)
    }

    pub const fn is_dirty(&self) -> bool {
        self.flags & flags::DIRTY != 0
    }

    pub const fn is_mapped(&self) -> bool {
        self.flags & flags::MAPPED != 0
    }

    pub const fn is_structure(&self) -> bool {
        self.flags & flags::STRUCTURE != 0
    }

    /// 打包成 `u16`（高位 `flags`、低位 `owner`），便于打印整本账本或做快照比对。
    pub const fn to_raw(&self) -> u16 {
        ((self.flags as u16) << 8) | self.owner as u16
    }

    /// 从 [`Self::to_raw`] 的编码还原。
    pub const fn from_raw(raw: u16) -> Self {
        Self {
            owner: raw as u8,
            flags: (raw >> 8) as u8,
        }
    }

    /// `Free(clean)` → `Allocated(tvm)`。
    ///
    /// 守卫：必须在池里可用、且内容干净。**脏页必须先 [`Self::zeroed`]**——
    /// 这条守卫是"给 TVM 的页一定是零页"的唯一保证点。
    pub fn assign(&mut self, owner: TvmId, kind: Kind) -> Result<(), PageError> {
        if !self.is_free() {
            return Err(PageError::NotFree);
        }
        if self.is_dirty() {
            return Err(PageError::Dirty);
        }
        self.owner = owner.get();
        self.flags = match kind {
            Kind::Data => 0,
            Kind::Structure => flags::STRUCTURE,
        };
        Ok(())
    }

    /// 记下"已映射进 TVM 页表"。
    pub fn mark_mapped(&mut self) -> Result<(), PageError> {
        if self.is_free() {
            return Err(PageError::NotAllocated);
        }
        self.flags |= flags::MAPPED;
        Ok(())
    }

    /// 撤销映射（仍归该 TVM，只是不再出现在页表里）。
    pub fn unmap(&mut self) -> Result<(), PageError> {
        if self.is_free() {
            return Err(PageError::NotAllocated);
        }
        if !self.is_mapped() {
            return Err(PageError::NotMapped);
        }
        self.flags &= !flags::MAPPED;
        Ok(())
    }

    /// `Allocated(tvm)` → `Free(dirty)`。
    ///
    /// 不清零、也不保留 `mapped`/`structure`——内容已不可信，交给 [`Self::zeroed`] 处理。
    /// **仍映射的页拒绝回收**（[`PageError::StillMapped`]）：先 [`Self::unmap`]。
    /// 这条守卫让"页表里还指着的页被回收掉"变成错误而不是静默的悬空引用。
    pub fn release(&mut self) -> Result<(), PageError> {
        if self.is_free() {
            return Err(PageError::NotAllocated);
        }
        if self.is_mapped() {
            return Err(PageError::StillMapped);
        }
        self.owner = 0;
        self.flags = flags::DIRTY;
        Ok(())
    }

    /// `Free(dirty)` → `Free(clean)`：内容已清零。
    pub fn zeroed(&mut self) -> Result<(), PageError> {
        if !self.is_free() {
            return Err(PageError::NotFree);
        }
        self.flags &= !flags::DIRTY;
        Ok(())
    }
}

/// 池的起始物理地址（TSM 自有内存 + ORAM 窗口之后；窗口不进账本）。
pub fn pool_base() -> usize {
    layout::pool_start()
}

/// 池的结束物理地址（= `conf_end`，RAM 顶）。
pub fn pool_end() -> usize {
    layout::conf_end()
}

/// 池里的页数。8 GiB 布局下是 `0xFA000` = 1,024,000（已跳过 32 MiB 窗口）。
pub fn pool_pages() -> usize {
    (pool_end() - pool_base()) / PAGE_SIZE
}

/// 池内页号 → 物理地址。
pub fn page_address(index: usize) -> usize {
    pool_base() + index * PAGE_SIZE
}

/// 物理地址 → 池内页号；不在池里则返回 `None`。
pub fn page_index(address: usize) -> Option<usize> {
    if address < pool_base() || address >= pool_end() {
        return None;
    }
    Some((address - pool_base()) / PAGE_SIZE)
}

/// 位图需要多少个 `u64`。1,024,000 页正好是 16,000 个字（没有尾巴）。
pub fn bitmap_words(pages: usize) -> usize {
    pages.div_ceil(u64::BITS as usize)
}

/// 位图占多少字节。
pub fn bitmap_bytes(pages: usize) -> usize {
    bitmap_words(pages) * size_of::<u64>()
}

/// `PageInfo` 数组占多少字节。
pub fn ledger_bytes(pages: usize) -> usize {
    pages * size_of::<PageInfo>()
}

/// 元数据合计占多少字节（位图 + `PageInfo` 数组）。
pub fn metadata_bytes(pages: usize) -> usize {
    bitmap_bytes(pages) + ledger_bytes(pages)
}

/// 元数据需要多少个 4 KiB 页（向上取整）——`linker.ld` 要按这个数预留。
pub fn metadata_pages(pages: usize) -> usize {
    metadata_bytes(pages).div_ceil(PAGE_SIZE)
}

/// 空闲位图：一位一页，`1` = 已分配。
///
/// 只借用存储、不拥有存储——存储由启动期从预留区切出来（那一步还没写）。
pub struct Bitmap<'a> {
    words: &'a mut [u64],
    /// 有效位数（= 池页数）。最后一个字里可能有多余的位，编码时视为"已分配"，
    /// 这样 `find_contiguous` 永远不会分到池外。
    bits: usize,
}

impl<'a> Bitmap<'a> {
    /// 用一个 `&mut [u64]` 建位图。`bits` 是池页数。
    ///
    /// 未使用的尾位会被置成"已分配"，避免将来的连续分配扫出池外。
    pub fn new(words: &'a mut [u64], bits: usize) -> Self {
        let mut bitmap = Self { words, bits };
        bitmap.mask_tail();
        bitmap
    }

    /// 有效位数（池页数）。
    pub fn len(&self) -> usize {
        self.bits
    }

    /// 是否全空闲（启动期写完账本后应当为真；忽略 `mask_tail` 置位的无效尾位）。
    pub fn is_all_free(&self) -> bool {
        let full = self.bits / u64::BITS as usize;
        let tail = self.bits % u64::BITS as usize;
        if !self.words[..full].iter().all(|word| *word == 0) {
            return false;
        }
        if tail == 0 {
            true
        } else {
            let keep = (1u64 << tail) - 1;
            self.words[full] & keep == 0
        }
    }

    /// 第 `index` 页是否已分配。池外一律视为已分配。
    pub fn is_allocated(&self, index: usize) -> bool {
        if index >= self.bits {
            return true;
        }
        self.words[index / u64::BITS as usize] & (1 << (index % u64::BITS as usize)) != 0
    }

    /// 标记已分配。
    pub fn mark_allocated(&mut self, index: usize) {
        if index >= self.bits {
            return;
        }
        self.words[index / u64::BITS as usize] |= 1 << (index % u64::BITS as usize);
    }

    /// 标记空闲。
    pub fn mark_free(&mut self, index: usize) {
        if index >= self.bits {
            return;
        }
        self.words[index / u64::BITS as usize] &= !(1 << (index % u64::BITS as usize));
    }

    /// 已分配的页数（仅统计有效 `bits` 内的 popcount，排除 `mask_tail` 尾位）。
    pub fn count_allocated(&self) -> usize {
        let full = self.bits / u64::BITS as usize;
        let tail = self.bits % u64::BITS as usize;
        let mut total: usize = self.words[..full]
            .iter()
            .map(|word| word.count_ones() as usize)
            .sum();
        if tail != 0 {
            let keep = (1u64 << tail) - 1;
            total += (self.words[full] & keep).count_ones() as usize;
        }
        total
    }

    /// 从 `start` 开始找 `count` 个连续空闲页，返回首页号。
    pub fn find_contiguous_free(&self, start: usize, count: usize) -> Option<usize> {
        self.find_contiguous_free_aligned(start, count, 1, 0)
    }

    /// 从 `start` 开始找 `count` 个连续空闲页，且满足 `(base_pfn + index) % align == 0`。
    ///
    /// `align` 必须是 2 的幂（以页为单位，例如 Sv39x4 G-stage 根页表要求 16 KiB = 4 页对齐）。
    /// 传入 `base_pfn`（池起点的物理页帧号）可保证结果在**物理地址**上严格按 `align * 4 KiB` 对齐。
    pub fn find_contiguous_free_aligned(
        &self,
        start: usize,
        count: usize,
        align: usize,
        base_pfn: usize,
    ) -> Option<usize> {
        if count == 0 || count > self.bits || !align.is_power_of_two() {
            return None;
        }
        let last_start = self.bits - count;
        let align_mask = align - 1;
        let align_up = |idx: usize| -> Option<usize> {
            let rem = base_pfn.wrapping_add(idx) & align_mask;
            if rem == 0 {
                Some(idx)
            } else {
                idx.checked_add(align - rem)
            }
        };

        let mut index = align_up(start)?;
        while index <= last_start {
            let mut run = 0;
            while run < count && !self.is_allocated(index + run) {
                run += 1;
            }
            if run == count {
                return Some(index);
            }
            // index + run 已被占用，跨过它并向上对齐到下一个候选起点。
            index = align_up(index + run + 1)?;
        }
        None
    }

    /// 把最后一个字里超出 `bits` 的尾位置成"已分配"。
    fn mask_tail(&mut self) {
        let tail = self.bits % u64::BITS as usize;
        if tail == 0 {
            return;
        }
        if let Some(last) = self.words.last_mut() {
            // 保留低 `tail` 位，其余置 1。
            let keep = (1u64 << tail) - 1;
            *last = (*last & keep) | !keep;
        }
    }
}
