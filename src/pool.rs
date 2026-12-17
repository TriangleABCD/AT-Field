// SPDX-License-Identifier: Apache-2.0

//! 机密页池的账本与分配器（M2 + M3）。
//!
//! - **M2**：从启动期堆切出 `PageInfo` 数组与空闲位图、初始化、自检静态不变量；
//! - **M3**：`alloc_pages` / `free_pages` / `pages_of` —— 按连续页分配、按 owner 归属、
//!   分配时清零；
//! - **M4**：`mark_mapped` / `unmap_pages` / `free_all_of` —— 映射守卫与销毁路径。
//!
//! 设计见 `docs/decisions/2026-12-04-memory-management-v0.md`。三条不变量：
//!
//! ```text
//! bit == 1  ⇔  已分配  ⇔  owner != 0          // 位图是"是否分配"的真值
//! 分配出去的页，内容一定是零（初始 dirty + 分配时清零）
//! 失败一律返回 PageError，由上层决定停机还是回 SBI 错误码
//! ```

// 分配接口目前只有 `mem-smoke` 自检在调；TVM 创建接上之后删掉这一行。
#![allow(dead_code)]

use spin::Mutex;

use crate::page_info::{self, Bitmap, Kind, PageError, PageInfo, TvmId};
use crate::{halt, layout, mem};

/// 全局账本。`Once` 保证只初始化一次；`Mutex` 让任意 hart 都能安全分配
/// （COVG 会在哪个 hart 上被调用还不确定，不能假设只有 boot hart）。
static TRACKER: spin::Once<Mutex<Tracker>> = spin::Once::new();

/// 一段连续的机密页。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PageRange {
    /// 池内首页号。
    pub start: usize,
    /// 页数（≥ 1）。
    pub pages: usize,
    /// 归属的 TVM。
    pub owner: TvmId,
}

impl PageRange {
    /// 末页之后的页号（半开区间）。
    pub fn end(&self) -> usize {
        self.start + self.pages
    }

    /// 物理地址区间。
    pub fn address(&self) -> usize {
        page_info::page_address(self.start)
    }
}

/// 池的账本：每页一条记录 + 空闲位图 + 分配起点提示。
pub struct Tracker {
    /// 池内每页一条，下标 = 池内页号。
    ledger: &'static mut [PageInfo],
    /// `1` = 已分配；真值来源。
    bitmap: Bitmap<'static>,
    /// 下一次分配从这里开始找连续空闲页（回收会把提示拉回来，便于立刻复用）。
    hint: usize,
}

impl Tracker {
    /// 池里的总页数。
    pub fn pages(&self) -> usize {
        self.bitmap.len()
    }

    /// 已分配的页数（位图的 popcount）。
    pub fn allocated(&self) -> usize {
        self.bitmap.count_allocated()
    }

    /// 第 `index` 页的账本记录。
    pub fn info(&self, index: usize) -> &PageInfo {
        &self.ledger[index]
    }

    /// 分配 `count` 个**连续**页给 `owner`（4 KiB 页对齐）。
    ///
    /// 成功返回的页内容保证是零：池内存在镜像之外、上电内容不可信，所以账本初值是
    /// `Free(dirty)`，这里先清零再记账。失败返回 [`PageError`]，不停机。
    pub fn alloc_pages(
        &mut self,
        owner: TvmId,
        count: usize,
        kind: Kind,
    ) -> Result<PageRange, PageError> {
        self.alloc_pages_aligned(owner, count, 1, kind)
    }

    /// 分配 `count` 个**连续**页给 `owner`，且起始**物理地址**按 `align_pages * 4 KiB` 对齐。
    ///
    /// `align_pages` 必须是 2 的幂（例如 Sv39x4 G-stage 根页表需要 `count = 4, align_pages = 4`，
    /// 即 16 KiB 连续且 16 KiB 对齐）。
    pub fn alloc_pages_aligned(
        &mut self,
        owner: TvmId,
        count: usize,
        align_pages: usize,
        kind: Kind,
    ) -> Result<PageRange, PageError> {
        if count == 0 || count > self.pages() || !align_pages.is_power_of_two() {
            return Err(PageError::InvalidRequest);
        }

        let base_pfn = page_info::pool_base() / page_info::PAGE_SIZE;
        // 先按提示找，找不到再从头扫一遍（提示只是加速，正确性靠位图）。
        let start = match self
            .bitmap
            .find_contiguous_free_aligned(self.hint, count, align_pages, base_pfn)
        {
            Some(start) => start,
            None => self
                .bitmap
                .find_contiguous_free_aligned(0, count, align_pages, base_pfn)
                .ok_or(PageError::OutOfMemory)?,
        };

        for index in start..start + count {
            // 构造上这些页都是空闲的，下面两步不会失败；仍按 `?` 传播，
            // 避免以后位图/账本脱节时静默把脏页交出去。
            self.zero_page(index);
            self.ledger[index].zeroed()?;
            self.ledger[index].assign(owner, kind)?;
            self.bitmap.mark_allocated(index);
        }
        // 对齐分配可能跳过 hint 处的几个小空洞：仅当紧接 hint 分配或未要求高对齐时推进 hint，
        // 避免后续普通 1 页分配白白跳过前端空闲页。
        if align_pages == 1 || start == self.hint {
            self.hint = start + count;
        }

        Ok(PageRange {
            start,
            pages: count,
            owner,
        })
    }

    /// 回收一段页。
    ///
    /// 先整体校验 owner 与范围，再改状态——不会出现"改到一半发现有人不是这个 owner"。
    /// 回收后页是 `Free(dirty)`，下次分配会清零。
    pub fn free_pages(&mut self, range: PageRange) -> Result<(), PageError> {
        self.check_range(range)?;
        let end = range.end();
        // 仍映射的页不能回收：否则 TVM 页表里会留下指向空闲页的悬空项。
        for index in range.start..end {
            if self.ledger[index].is_mapped() {
                return Err(PageError::StillMapped);
            }
        }
        for index in range.start..end {
            self.ledger[index].release()?;
            self.bitmap.mark_free(index);
        }
        // 把提示拉回最低的刚释放页：下一次分配优先复用，而不是一路向上吃新页。
        self.hint = self.hint.min(range.start);
        Ok(())
    }

    /// 记下"已映射进 TVM 页表"（TVM 创建时装页表时调）。
    pub fn mark_mapped(&mut self, range: PageRange) -> Result<(), PageError> {
        self.check_range(range)?;
        for index in range.start..range.end() {
            self.ledger[index].mark_mapped()?;
        }
        Ok(())
    }

    /// 撤销一段页的映射。**幂等**：本来就没映射的页不算错（销毁路径可能只解了一部分）。
    pub fn unmap_pages(&mut self, range: PageRange) -> Result<(), PageError> {
        self.check_range(range)?;
        for index in range.start..range.end() {
            if self.ledger[index].is_mapped() {
                self.ledger[index].unmap()?;
            }
        }
        Ok(())
    }

    /// **销毁路径**：把某个 owner 名下的页全部回收，返回回收的页数。
    ///
    /// 与 [`Self::free_pages`] 的区别（有意为之）：
    ///
    /// | | 正常回收 | 销毁路径 |
    /// | --- | --- | --- |
    /// | 仍映射的页 | 拒绝（`StillMapped`） | 先强制 `unmap` 再回收 |
    /// | 范围 | 调用方给出 | 按 owner 扫全池 |
    /// | 顺序 | 调用方保证 | **先数据页、后页表页**（两趟遍历） |
    ///
    /// 顺序的理由：页表页不能比它指着的页先消失。代价是两趟全池扫描（2 × 1,024,000），
    /// 每次 TVM 销毁一次；等 TVM 注册表带上"owner → 页"的索引再优化。
    pub fn free_all_of(&mut self, owner: TvmId) -> usize {
        let mut freed = 0usize;
        let mut lowest = usize::MAX;

        for kind in [Kind::Data, Kind::Structure] {
            for index in 0..self.pages() {
                if self.ledger[index].owner() != Some(owner) {
                    continue;
                }
                if self.ledger[index].is_structure() != (kind == Kind::Structure) {
                    continue;
                }
                if self.ledger[index].is_mapped() {
                    // 页表随 TVM 一起没了，所以这里允许强制解映射。
                    let _ = self.ledger[index].unmap();
                }
                if self.ledger[index].release().is_ok() {
                    self.bitmap.mark_free(index);
                    freed += 1;
                    lowest = lowest.min(index);
                }
            }
        }
        if freed > 0 {
            self.hint = self.hint.min(lowest);
        }
        freed
    }

    /// 一段范围的合法性 + 归属校验（正常回收/映射/解映射共用）。
    fn check_range(&self, range: PageRange) -> Result<(), PageError> {
        let end = range
            .start
            .checked_add(range.pages)
            .ok_or(PageError::InvalidRequest)?;
        if range.pages == 0 || end > self.pages() {
            return Err(PageError::InvalidRequest);
        }
        for index in range.start..end {
            match self.ledger[index].owner() {
                // 页根本没分配出去（例如 double free）：比 owner 不符更具体
                None => return Err(PageError::NotAllocated),
                Some(owner) if owner != range.owner => return Err(PageError::OwnerMismatch),
                Some(_) => {}
            }
        }
        Ok(())
    }

    /// 遍历某个 owner 名下的所有页（池内页号升序）。
    pub fn pages_of(&self, owner: TvmId) -> PagesOf<'_> {
        PagesOf {
            ledger: self.ledger,
            owner,
            index: 0,
        }
    }

    /// 某个 owner 名下的页数。
    pub fn allocated_by(&self, owner: TvmId) -> usize {
        self.pages_of(owner).count()
    }

    /// 清零一个池内页。M 态可直接写：PMP 条目 9 是 `A=OFF`，无匹配条目
    /// → M 允许、S/U 拒绝。
    fn zero_page(&self, index: usize) {
        let addr = page_info::page_address(index) as *mut u8;
        // SAFETY: `index` 来自位图给出的空闲页，本次分配归调用方所有；写满一页
        // 不越界（页号已由 `Bitmap` 的尾位掩码保证在池内）。
        unsafe { core::ptr::write_bytes(addr, 0, page_info::PAGE_SIZE) };
    }
}

/// [`Tracker::pages_of`] 的迭代器：不分配内存，直接扫账本。
pub struct PagesOf<'a> {
    ledger: &'a [PageInfo],
    owner: TvmId,
    index: usize,
}

impl Iterator for PagesOf<'_> {
    type Item = usize;

    fn next(&mut self) -> Option<usize> {
        while self.index < self.ledger.len() {
            let index = self.index;
            self.index += 1;
            if self.ledger[index].owner() == Some(self.owner) {
                return Some(index);
            }
        }
        None
    }
}

/// 在锁内跑一段账本操作。账本未初始化时返回 `None`。
pub fn with<R>(f: impl FnOnce(&mut Tracker) -> R) -> Option<R> {
    TRACKER.get().map(|tracker| f(&mut *tracker.lock()))
}

/// 分配连续页的全局入口（`PageError::NotReady` = 账本还没初始化）。
pub fn alloc_pages(owner: TvmId, count: usize, kind: Kind) -> Result<PageRange, PageError> {
    with(|tracker| tracker.alloc_pages(owner, count, kind)).unwrap_or(Err(PageError::NotReady))
}

/// 分配按 `align_pages * 4 KiB` 物理对齐的连续页（供 Sv39x4 16 KiB 根页表等使用）。
pub fn alloc_pages_aligned(
    owner: TvmId,
    count: usize,
    align_pages: usize,
    kind: Kind,
) -> Result<PageRange, PageError> {
    with(|tracker| tracker.alloc_pages_aligned(owner, count, align_pages, kind))
        .unwrap_or(Err(PageError::NotReady))
}

/// 回收页的全局入口。
pub fn free_pages(range: PageRange) -> Result<(), PageError> {
    with(|tracker| tracker.free_pages(range)).unwrap_or(Err(PageError::NotReady))
}

/// 记下"已映射进 TVM 页表"的全局入口。
pub fn mark_mapped(range: PageRange) -> Result<(), PageError> {
    with(|tracker| tracker.mark_mapped(range)).unwrap_or(Err(PageError::NotReady))
}

/// 撤销映射的全局入口（幂等）。
pub fn unmap_pages(range: PageRange) -> Result<(), PageError> {
    with(|tracker| tracker.unmap_pages(range)).unwrap_or(Err(PageError::NotReady))
}

/// 销毁路径的全局入口：回收某个 owner 名下的全部页，返回页数。
pub fn free_all_of(owner: TvmId) -> usize {
    with(|tracker| tracker.free_all_of(owner)).unwrap_or(0)
}

/// 某个 owner 名下的页数（账本未初始化时为 0）。
pub fn allocated_by(owner: TvmId) -> usize {
    with(|tracker| tracker.allocated_by(owner)).unwrap_or(0)
}

/// 已分配总页数（账本未初始化时为 0）。
pub fn allocated() -> usize {
    with(|tracker| tracker.allocated()).unwrap_or(0)
}

/// 从启动期堆里切出元数据、写满账本、然后自检。由 `primary_main` 调一次。
pub fn init() {
    let tracker = TRACKER.call_once(|| {
        mem::init();

        let pages = page_info::pool_pages();
        let ledger_addr = match mem::alloc_bytes(page_info::ledger_bytes(pages), 8) {
            Some(addr) => addr,
            None => oom("PageInfo 台账", pages),
        };
        let bitmap_addr = match mem::alloc_bytes(page_info::bitmap_bytes(pages), 8) {
            Some(addr) => addr,
            None => oom("空闲位图", pages),
        };

        let word_count = page_info::bitmap_words(pages);
        // SAFETY: `alloc_bytes` 从启动期堆里一次性切出对应字节数，游标只向前走，
        // 这两块区域此后不会再发给任何人，因此各自独占；对齐按 8 申请，
        // 满足 `PageInfo`（对齐 1）与 `u64`（对齐 8）的要求。
        // 这段内存在镜像之外，上电内容不确定：先完成逐项写入与清零再构造切片，
        // 台账一律记成 `Free(dirty)`、位图全零，避免依赖上电全零或读取未初始化内存。
        let ledger = unsafe {
            let ptr = ledger_addr as *mut PageInfo;
            for index in 0..pages {
                ptr.add(index).write(PageInfo::free_dirty());
            }
            core::slice::from_raw_parts_mut(ptr, pages)
        };
        let words = unsafe {
            let ptr = bitmap_addr as *mut u64;
            core::ptr::write_bytes(ptr, 0, word_count);
            core::slice::from_raw_parts_mut(ptr, word_count)
        };

        Mutex::new(Tracker {
            ledger,
            bitmap: Bitmap::new(words, pages),
            hint: 0,
        })
    });

    self_check(tracker);
}

/// 元数据装不下时停机——启动期没有"稍后再来"这条路。
fn oom(what: &str, pages: usize) -> ! {
    crate::println!(
        "\x1b[31m!! POOL: 启动期堆装不下{what}（池 {pages} 页，需要 {} B，余量 {} B）\x1b[0m",
        page_info::metadata_bytes(pages),
        mem::remaining()
    );
    halt()
}

/// 静态不变量：全空闲、计数一致、页号↔地址互逆、窗口与池外地址都落在"池外"、
/// 元数据装得下堆、初始页是脏的（分配时必须清零的前提）。
fn self_check(tracker: &Mutex<Tracker>) {
    let guard = tracker.lock();
    let pages = page_info::pool_pages();
    let mut failures = 0usize;

    if !guard.bitmap.is_all_free() {
        crate::println!("\x1b[31m!! POOL: 位图不是全空闲\x1b[0m");
        failures += 1;
    }
    if guard.bitmap.count_allocated() != 0 {
        crate::println!(
            "\x1b[31m!! POOL: 已分配计数不为 0（{}）\x1b[0m",
            guard.bitmap.count_allocated()
        );
        failures += 1;
    }
    for index in [0, pages / 2, pages - 1] {
        if page_info::page_index(page_info::page_address(index)) != Some(index) {
            crate::println!("\x1b[31m!! POOL: 页号↔地址不互逆（页 {}）\x1b[0m", index);
            failures += 1;
        }
    }
    // ORAM 窗口不进账本：它整段落在池起点之下。
    if page_info::page_index(layout::oram_win_start()).is_some() {
        crate::println!("\x1b[31m!! POOL: ORAM 窗口被算进了池里\x1b[0m");
        failures += 1;
    }
    if page_info::page_index(layout::oram_win_start() + layout::oram_win_size()) != Some(0) {
        crate::println!("\x1b[31m!! POOL: 池起点不等于窗口末端\x1b[0m");
        failures += 1;
    }
    if page_info::page_index(page_info::pool_end()).is_some() {
        crate::println!("\x1b[31m!! POOL: 池末地址仍被算作池内\x1b[0m");
        failures += 1;
    }
    if page_info::metadata_bytes(pages) > mem::capacity() {
        crate::println!("\x1b[31m!! POOL: 元数据超过堆容量\x1b[0m");
        failures += 1;
    }
    if !guard.info(0).is_free() || !guard.info(0).is_dirty() {
        crate::println!("\x1b[31m!! POOL: 第 0 页的初值不是 Free(dirty)\x1b[0m");
        failures += 1;
    }

    drop(guard);
    if failures == 0 {
        crate::println!("POOL: 台账自检 PASS（9 项）");
    } else {
        crate::println!("\x1b[31m!! POOL: 台账自检失败（{} 项）\x1b[0m", failures);
        halt();
    }
}

/// 打印池与元数据的水位。
pub fn report() {
    let pages = page_info::pool_pages();
    crate::println!(
        "POOL: 池 [{:#x}, {:#x})，{} 页（{:#x} 字节）",
        page_info::pool_base(),
        page_info::pool_end(),
        pages,
        pages * page_info::PAGE_SIZE
    );
    crate::println!(
        "POOL: 元数据 台账 {} B + 位图 {} B（{} words）= {} B，占堆 {} B",
        page_info::ledger_bytes(pages),
        page_info::bitmap_bytes(pages),
        page_info::bitmap_words(pages),
        page_info::metadata_bytes(pages),
        mem::used()
    );

    if let Some(tracker) = TRACKER.get() {
        let guard = tracker.lock();
        crate::println!(
            "POOL: 已分配 {} 页 / {} 页",
            guard.allocated(),
            guard.pages()
        );
    }
}

// ---------------- 自检（调试镜像专用，`mem-smoke` feature） ----------------

#[cfg(feature = "mem-smoke")]
fn verdict(ok: bool, what: &str, pass: &mut usize, fail: &mut usize) {
    if ok {
        *pass += 1;
        crate::println!("MEM-SMOKE: PASS {}", what);
    } else {
        *fail += 1;
        crate::println!("\x1b[31mMEM-SMOKE: FAIL {}\x1b[0m", what);
    }
}

/// 分配接口的自检：连续分配、清零、回收、错误路径、位图↔账本对账。
///
/// 只在 `mem-smoke` feature 下编译（测试代码不进被测镜像，同 `oram-smoke`）。
#[cfg(feature = "mem-smoke")]
pub fn smoke_test() {
    let pages = page_info::pool_pages();
    let one = TvmId::new(1).unwrap();
    let two = TvmId::new(2).unwrap();
    let mut pass = 0usize;
    let mut fail = 0usize;

    crate::println!("--- MEM-SMOKE: 页池分配接口自检 ---");

    // 1. 分配一页：位置、归属、位图、清零（初值是 dirty，所以这里必然清过）
    let first = alloc_pages(one, 1, Kind::Data);
    verdict(
        matches!(&first, Ok(range) if range.pages == 1 && range.owner == one),
        "分配 1 页（owner 1，Kind::Data）",
        &mut pass,
        &mut fail,
    );
    let first = match first {
        Ok(range) => range,
        Err(err) => {
            crate::println!(
                "\x1b[31mMEM-SMOKE: 分配失败 {:?}，后续检查全部跳过\x1b[0m",
                err
            );
            halt()
        }
    };
    let zeroed = page_is_zero(first.start);
    verdict(
        with(|t| t.info(first.start).owner() == Some(one) && t.bitmap.is_allocated(first.start))
            .unwrap_or(false),
        "账本与位图同时置位",
        &mut pass,
        &mut fail,
    );
    verdict(
        zeroed,
        "新分配的页内容是零（初始 dirty + 分配时清零）",
        &mut pass,
        &mut fail,
    );
    verdict(allocated() == 1, "已分配计数为 1", &mut pass, &mut fail);

    // 2. 写脏 → 回收 → 再分配（提示被拉回，应该复用同一页）→ 读回零
    poke_page(first.start, 0xaa);
    let freed = free_pages(first);
    let again = alloc_pages(one, 1, Kind::Data);
    verdict(freed.is_ok(), "回收 1 页", &mut pass, &mut fail);
    verdict(
        matches!(&again, Ok(range) if range.start == first.start),
        "复用刚释放的那一页（提示回退）",
        &mut pass,
        &mut fail,
    );
    verdict(
        matches!(&again, Ok(range) if page_is_zero(range.start)),
        "复用页上的旧内容已被清零",
        &mut pass,
        &mut fail,
    );

    // 3. 连续 4 页（页表页，Kind::Structure）
    let structures = alloc_pages(one, 4, Kind::Structure);
    verdict(
        matches!(&structures, Ok(range) if range.pages == 4),
        "连续分配 4 页",
        &mut pass,
        &mut fail,
    );
    let structures = match structures {
        Ok(range) => range,
        Err(_) => halt(),
    };
    let contiguous = with(|t| {
        (structures.start..structures.end())
            .all(|index| t.info(index).owner() == Some(one) && t.info(index).is_structure())
    })
    .unwrap_or(false);
    verdict(
        contiguous,
        "4 页连续且都带 Kind::Structure 标志",
        &mut pass,
        &mut fail,
    );
    verdict(
        matches!(&again, Ok(range) if structures.start >= range.end()),
        "与已分配的区间不重叠",
        &mut pass,
        &mut fail,
    );

    // 4. 另一个 owner 独立记账
    let other = alloc_pages(two, 2, Kind::Data);
    verdict(
        matches!(&other, Ok(range) if range.owner == two && range.pages == 2),
        "给 owner 2 分配 2 页",
        &mut pass,
        &mut fail,
    );
    verdict(
        allocated_by(one) == 5 && allocated_by(two) == 2 && allocated() == 7,
        "按 owner 计数（1→5、2→2、总 7）",
        &mut pass,
        &mut fail,
    );

    // 5. 错误路径：双 free、owner 不符、非法页数
    let double = free_pages(again.unwrap_or(first));
    let double_again = free_pages(again.unwrap_or(first));
    verdict(
        double.is_ok() && double_again == Err(PageError::NotAllocated),
        "双 free：第一次成功，第二次 NotAllocated",
        &mut pass,
        &mut fail,
    );
    let borrowed = PageRange {
        start: structures.start,
        pages: 1,
        owner: two,
    };
    verdict(
        free_pages(borrowed) == Err(PageError::OwnerMismatch)
            && with(|t| t.info(structures.start).owner() == Some(one)).unwrap_or(false),
        "owner 不符时拒绝回收且不改账本",
        &mut pass,
        &mut fail,
    );
    verdict(
        alloc_pages(one, 0, Kind::Data) == Err(PageError::InvalidRequest)
            && alloc_pages(one, pages + 1, Kind::Data) == Err(PageError::InvalidRequest),
        "非法页数（0 / 超过池）被拒绝",
        &mut pass,
        &mut fail,
    );

    // 6. 全表对账：bit ⇔ owner != 0（只在调试镜像里跑，1,024,000 次）
    let reconciled = with(|t| {
        (0..t.pages()).all(|index| t.bitmap.is_allocated(index) == t.info(index).owner().is_some())
    })
    .unwrap_or(false);
    verdict(
        reconciled,
        "全表对账：位图 bit ⇔ 账本 owner",
        &mut pass,
        &mut fail,
    );

    // 7. 全部回收后回到零
    let _ = free_pages(structures);
    if let Ok(range) = other {
        let _ = free_pages(range);
    }
    verdict(
        allocated() == 0 && with(|t| t.bitmap.is_all_free()).unwrap_or(false),
        "全部回收后已分配计数归零、位图全空",
        &mut pass,
        &mut fail,
    );

    // ---- M4：映射守卫与销毁路径 ----
    crate::println!("--- MEM-SMOKE: 回收守卫与销毁路径 ---");
    let three = TvmId::new(3).unwrap();
    let four = TvmId::new(4).unwrap();

    let keep = alloc_pages(four, 1, Kind::Data);
    let (data, tables) = match (
        alloc_pages(three, 2, Kind::Data),
        alloc_pages(three, 3, Kind::Structure),
    ) {
        (Ok(data), Ok(tables)) => (data, tables),
        _ => halt(),
    };
    verdict(
        mark_mapped(data).is_ok() && mark_mapped(tables).is_ok(),
        "标记两段页已映射（数据页 + 页表页）",
        &mut pass,
        &mut fail,
    );
    verdict(
        free_pages(data) == Err(PageError::StillMapped) && allocated_by(three) == 5,
        "已映射的页不能直接回收（StillMapped）且账本不变",
        &mut pass,
        &mut fail,
    );
    verdict(
        unmap_pages(data).is_ok() && free_pages(data).is_ok() && allocated_by(three) == 3,
        "先 unmap 再回收成功",
        &mut pass,
        &mut fail,
    );
    verdict(
        unmap_pages(PageRange {
            start: tables.start,
            pages: 1,
            owner: four,
        }) == Err(PageError::OwnerMismatch),
        "owner 不符时解映射被拒",
        &mut pass,
        &mut fail,
    );
    verdict(
        free_all_of(three) == 3 && allocated_by(three) == 0,
        "销毁路径回收剩余 3 页（含仍映射的页表页）",
        &mut pass,
        &mut fail,
    );
    verdict(
        free_all_of(three) == 0,
        "销毁路径幂等（再调回收 0 页）",
        &mut pass,
        &mut fail,
    );
    verdict(
        allocated_by(four) == 1,
        "销毁某个 owner 不影响别人的页",
        &mut pass,
        &mut fail,
    );
    if let Ok(range) = keep {
        let _ = free_pages(range);
    }
    verdict(
        allocated() == 0,
        "M4 结束后已分配计数归零",
        &mut pass,
        &mut fail,
    );

    // ---- 对齐分配自检（Sv39x4 根页表要求 16 KiB = 4 页物理对齐） ----
    crate::println!("--- MEM-SMOKE: 物理对齐分配自检 ---");
    let offset_page = alloc_pages(one, 1, Kind::Data);
    let root_table = alloc_pages_aligned(one, 4, 4, Kind::Structure);
    verdict(
        matches!(&offset_page, Ok(r) if r.start == 0),
        "先占第 0 页以制造非 16 KiB 对齐起点",
        &mut pass,
        &mut fail,
    );
    verdict(
        matches!(&root_table, Ok(r) if r.pages == 4
            && r.address().is_multiple_of(4 * page_info::PAGE_SIZE)
            && r.start == 4),
        "16 KiB 对齐分配 4 页（Sv39x4 根表，跳过页 1..3 落于页 4）",
        &mut pass,
        &mut fail,
    );
    let fill_gap = alloc_pages(one, 1, Kind::Data);
    verdict(
        matches!(&fill_gap, Ok(r) if r.start == 1),
        "后续普通 1 页分配复用被跳过的前端空洞（页 1）",
        &mut pass,
        &mut fail,
    );
    verdict(
        alloc_pages_aligned(one, 4, 0, Kind::Structure) == Err(PageError::InvalidRequest)
            && alloc_pages_aligned(one, 4, 3, Kind::Structure) == Err(PageError::InvalidRequest),
        "非法对齐参数（0 / 非 2 的幂 3）被拒绝",
        &mut pass,
        &mut fail,
    );
    verdict(
        free_all_of(one) == 6 && allocated() == 0,
        "对齐分配用例回收后池计数归零",
        &mut pass,
        &mut fail,
    );

    if fail == 0 {
        crate::println!("MEM-SMOKE: {} 项通过", pass);
    } else {
        crate::println!(
            "\x1b[31m!! MEM-SMOKE: {} 项通过，{} 项失败\x1b[0m",
            pass,
            fail
        );
        halt();
    }
}

/// 读一页的首尾字节，判断是否全零（扫一遍更严格，1 页 4 KiB 不算贵）。
#[cfg(feature = "mem-smoke")]
fn page_is_zero(index: usize) -> bool {
    let addr = page_info::page_address(index) as *const u8;
    for offset in 0..page_info::PAGE_SIZE {
        // SAFETY: 页在池内且归调用方；只读，不越界。
        if unsafe { core::ptr::read_volatile(addr.add(offset)) } != 0 {
            return false;
        }
    }
    true
}

/// 往一页里写一个字节，制造"脏内容"。
#[cfg(feature = "mem-smoke")]
fn poke_page(index: usize, value: u8) {
    let addr = page_info::page_address(index) as *mut u8;
    // SAFETY: 页在池内且归调用方；只写首字节。
    unsafe {
        core::ptr::write_volatile(addr, value);
        core::ptr::write_volatile(addr.add(page_info::PAGE_SIZE - 1), value);
    }
}
