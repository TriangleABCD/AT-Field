// SPDX-License-Identifier: Apache-2.0

use spin::Mutex;

use crate::page_info::{self, Bitmap, Kind, PageError, PageInfo, TvmId};
use crate::{halt, layout, mem};

static TRACKER: spin::Once<Mutex<Tracker>> = spin::Once::new();

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PageRange {
    pub start: usize,
    pub pages: usize,
    pub owner: TvmId,
}

impl PageRange {
    pub fn end(&self) -> usize {
        self.start + self.pages
    }

    pub fn address(&self) -> usize {
        page_info::page_address(self.start)
    }
}

pub struct Tracker {
    ledger: &'static mut [PageInfo],
    bitmap: Bitmap<'static>,
    hint: usize,
}

impl Tracker {
    pub fn pages(&self) -> usize {
        self.bitmap.len()
    }

    #[cfg(any(feature = "verbose", feature = "mem-smoke"))]
    pub fn allocated(&self) -> usize {
        self.bitmap.count_allocated()
    }

    pub fn info(&self, index: usize) -> &PageInfo {
        &self.ledger[index]
    }

    pub fn alloc_pages(
        &mut self,
        owner: TvmId,
        count: usize,
        kind: Kind,
    ) -> Result<PageRange, PageError> {
        self.alloc_pages_aligned(owner, count, 1, kind)
    }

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
            self.zero_page(index);
            self.ledger[index].zeroed()?;
            self.ledger[index].assign(owner, kind)?;
            self.bitmap.mark_allocated(index);
        }
        if align_pages == 1 || start == self.hint {
            self.hint = start + count;
        }

        Ok(PageRange {
            start,
            pages: count,
            owner,
        })
    }

    pub fn free_pages(&mut self, range: PageRange) -> Result<(), PageError> {
        self.check_range(range)?;
        let end = range.end();
        for index in range.start..end {
            if self.ledger[index].is_mapped() {
                return Err(PageError::StillMapped);
            }
        }
        for index in range.start..end {
            self.ledger[index].release()?;
            self.bitmap.mark_free(index);
        }
        self.hint = self.hint.min(range.start);
        Ok(())
    }

    pub fn mark_mapped(&mut self, range: PageRange) -> Result<(), PageError> {
        self.check_range(range)?;
        for index in range.start..range.end() {
            self.ledger[index].mark_mapped()?;
        }
        Ok(())
    }

    #[cfg(feature = "mem-smoke")]
    pub fn unmap_pages(&mut self, range: PageRange) -> Result<(), PageError> {
        self.check_range(range)?;
        for index in range.start..range.end() {
            if self.ledger[index].is_mapped() {
                self.ledger[index].unmap()?;
            }
        }
        Ok(())
    }

    // Two-pass teardown: release Data pages before Structure (page-table) pages.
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
                None => return Err(PageError::NotAllocated),
                Some(owner) if owner != range.owner => return Err(PageError::OwnerMismatch),
                Some(_) => {}
            }
        }
        Ok(())
    }

    pub fn pages_of(&self, owner: TvmId) -> PagesOf<'_> {
        PagesOf {
            ledger: self.ledger,
            owner,
            index: 0,
        }
    }

    pub fn allocated_by(&self, owner: TvmId) -> usize {
        self.pages_of(owner).count()
    }

    fn zero_page(&self, index: usize) {
        let addr = page_info::page_address(index) as *mut u8;
        // SAFETY: `index` is a valid free pool page exclusively owned by the tracker lock;
        // pool entry is OFF so M-mode can write.
        unsafe { core::ptr::write_bytes(addr, 0, page_info::PAGE_SIZE) };
    }
}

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

pub fn with<R>(f: impl FnOnce(&mut Tracker) -> R) -> Option<R> {
    TRACKER.get().map(|tracker| f(&mut *tracker.lock()))
}

pub fn alloc_pages(owner: TvmId, count: usize, kind: Kind) -> Result<PageRange, PageError> {
    with(|tracker| tracker.alloc_pages(owner, count, kind)).unwrap_or(Err(PageError::NotReady))
}

pub fn alloc_pages_aligned(
    owner: TvmId,
    count: usize,
    align_pages: usize,
    kind: Kind,
) -> Result<PageRange, PageError> {
    with(|tracker| tracker.alloc_pages_aligned(owner, count, align_pages, kind))
        .unwrap_or(Err(PageError::NotReady))
}

pub fn free_pages(range: PageRange) -> Result<(), PageError> {
    with(|tracker| tracker.free_pages(range)).unwrap_or(Err(PageError::NotReady))
}

pub fn mark_mapped(range: PageRange) -> Result<(), PageError> {
    with(|tracker| tracker.mark_mapped(range)).unwrap_or(Err(PageError::NotReady))
}

#[cfg(feature = "mem-smoke")]
pub fn unmap_pages(range: PageRange) -> Result<(), PageError> {
    with(|tracker| tracker.unmap_pages(range)).unwrap_or(Err(PageError::NotReady))
}

pub fn free_all_of(owner: TvmId) -> usize {
    with(|tracker| tracker.free_all_of(owner)).unwrap_or(0)
}

pub fn allocated_by(owner: TvmId) -> usize {
    with(|tracker| tracker.allocated_by(owner)).unwrap_or(0)
}

#[cfg(any(feature = "verbose", feature = "mem-smoke"))]
pub fn allocated() -> usize {
    with(|tracker| tracker.allocated()).unwrap_or(0)
}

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
        // SAFETY: `alloc_bytes` returns disjoint 8-byte aligned ranges from the boot heap;
        // every element is initialized before creating the `'static` slices.
        let ledger = unsafe {
            let ptr = ledger_addr as *mut PageInfo;
            for index in 0..pages {
                ptr.add(index).write(PageInfo::free_dirty());
            }
            core::slice::from_raw_parts_mut(ptr, pages)
        };
        // SAFETY: Same disjoint boot-heap guarantee; zeroed before constructing the slice.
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

fn oom(what: &str, pages: usize) -> ! {
    crate::println!(
        "\x1b[31m!! POOL: 启动期堆装不下{what}（池 {pages} 页，需要 {} B，余量 {} B）\x1b[0m",
        page_info::metadata_bytes(pages),
        mem::remaining()
    );
    halt()
}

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
        crate::vprintln!("POOL: 台账自检 PASS（9 项）");
    } else {
        crate::println!("\x1b[31m!! POOL: 台账自检失败（{} 项）\x1b[0m", failures);
        halt();
    }
}

#[cfg(feature = "verbose")]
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

#[cfg(feature = "mem-smoke")]
pub fn smoke_test() {
    let pages = page_info::pool_pages();
    let one = TvmId::new(1).unwrap();
    let two = TvmId::new(2).unwrap();
    let mut pass = 0usize;
    let mut fail = 0usize;

    crate::println!("--- MEM-SMOKE: 页池分配接口自检 ---");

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

#[cfg(feature = "mem-smoke")]
fn page_is_zero(index: usize) -> bool {
    let addr = page_info::page_address(index) as *const u8;
    for offset in 0..page_info::PAGE_SIZE {
        // SAFETY: `index` is a valid allocated pool page in M-mode accessible memory.
        if unsafe { core::ptr::read_volatile(addr.add(offset)) } != 0 {
            return false;
        }
    }
    true
}

#[cfg(feature = "mem-smoke")]
fn poke_page(index: usize, value: u8) {
    let addr = page_info::page_address(index) as *mut u8;
    // SAFETY: `index` is a valid allocated pool page exclusively owned by the test.
    unsafe {
        core::ptr::write_volatile(addr, value);
        core::ptr::write_volatile(addr.add(page_info::PAGE_SIZE - 1), value);
    }
}
