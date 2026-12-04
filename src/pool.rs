// SPDX-License-Identifier: Apache-2.0

//! 机密页池的账本：把 [`page_info`] 的数据结构接上真实存储（M2）。
//!
//! M1 的 bump 分配器给出两块区域，这里把它们变成"每页一条 [`PageInfo`] + 一张空闲位图"，
//! 然后自检静态不变量。**分配/释放接口（M3）还没写**——`Tracker` 目前只被自检和
//! [`report`] 读，`spin::Mutex` 是给 M3 预留的（COVG 可能在任何 hart 上被调用）。
//!
//! 设计见 `docs/decisions/2026-12-04-memory-management-v0.md`。

use spin::Mutex;

use crate::page_info::{self, Bitmap, PageInfo};
use crate::{halt, layout, mem};

/// 全局账本。`Once` 保证只初始化一次。
static TRACKER: spin::Once<Mutex<Tracker>> = spin::Once::new();

/// 池的账本：每页一条记录 + 空闲位图。
pub struct Tracker {
    /// 池内每页一条，下标 = 池内页号。
    ledger: &'static mut [PageInfo],
    /// `1` = 已分配；真值来源。
    bitmap: Bitmap<'static>,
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

        // SAFETY: `alloc_bytes` 从启动期堆里一次性切出对应字节数，游标只向前走，
        // 这两块区域此后不会再发给任何人，因此各自独占；对齐按 8 申请，
        // 满足 `PageInfo`（对齐 1）与 `u64`（对齐 8）的要求。
        let ledger = unsafe { core::slice::from_raw_parts_mut(ledger_addr as *mut PageInfo, pages) };
        let words = unsafe {
            core::slice::from_raw_parts_mut(
                bitmap_addr as *mut u64,
                page_info::bitmap_words(pages),
            )
        };

        // 这段内存在镜像之外，上电内容不确定，必须逐条写成"未分配且干净"。
        for info in ledger.iter_mut() {
            *info = PageInfo::free();
        }

        Mutex::new(Tracker {
            ledger,
            bitmap: Bitmap::new(words, pages),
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
/// 元数据装得下堆。运行期性质（不重叠、不双 free、清零）属于 M3/M4。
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
            crate::println!(
                "\x1b[31m!! POOL: 页号↔地址不互逆（页 {}）\x1b[0m",
                index
            );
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
    if !guard.info(0).is_free() {
        crate::println!("\x1b[31m!! POOL: 第 0 页的账本记录不是 Free\x1b[0m");
        failures += 1;
    }

    drop(guard);
    if failures == 0 {
        crate::println!("POOL: 台账自检 PASS（8 项）");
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
