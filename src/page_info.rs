// SPDX-License-Identifier: Apache-2.0

//! 机密池的**每页账本**：一个机密页的元数据。
//!
//! **目前没有接线**：只有类型、编码与状态转移的守卫，没有任何调用方。位图、池区间、
//! 分配器都还没写（见 `docs/decisions/2026-11-19-memory-management-plan.md`）。
//!
//! ## 为什么是 2 字节
//!
//! 池是 `[conf_start + 64 MiB, conf_end)` = `0xFC00_0000` 字节 = **1,032,192 页**，
//! 每页一条记录，所以**每个字节都是 1 MiB**。1,032,192 刚好小于 2²⁰，池内页号 20 位够用。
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

#![allow(dead_code)] // 尚未接线：等位图与分配器一起用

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
    /// 调用方若在页仍映射时就回收，会在这里丢掉 `mapped` 痕迹，所以**回收前必须先
    /// [`Self::unmap`]**（现在没有守卫强制，等接入页表后补 assert）。
    pub fn release(&mut self) -> Result<(), PageError> {
        if self.is_free() {
            return Err(PageError::NotAllocated);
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
