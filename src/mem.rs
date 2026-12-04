// SPDX-License-Identifier: Apache-2.0

//! 启动期 bump 分配器——TSM 里唯一允许"分配"的地方（M1）。
//!
//! 设计见 `docs/decisions/2026-12-04-memory-management-v0.md`：
//!
//! - 只服务**启动期**的固定预留（池台账、位图、将来的 TVM 注册表）；
//! - [`seal`] 之后运行期零动态分配——再有人要分配就是编程错误，直接停机；
//! - 装不下返回 `None`，由调用方决定怎么失败（启动期调用方一律停机）。
//!
//! 区间是 `[layout::heap_start(), layout::tsm_data_end())`，即 ③ 段的运行期区，
//! 在 PMP 里属于条目 8（TSM 数据，M 独占 RW）。这段内存不在镜像里（没有 `.bss`
//! 覆盖它），所以**内容无初值**——谁拿到都得自己写一遍。

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::page_info::PAGE_SIZE;
use crate::{halt, layout};

/// 堆起点。`0` = 尚未初始化（`.bss` 已由 `main::clear_bss_once` 清零）。
static START: AtomicUsize = AtomicUsize::new(0);
/// 下一个空闲字节。
static CURSOR: AtomicUsize = AtomicUsize::new(0);
/// 是否已 [`seal`]。
static SEALED: AtomicBool = AtomicBool::new(false);

/// 幂等：把游标放到堆起点。重复调用无害。
pub fn init() {
    let base = layout::heap_start();
    if START
        .compare_exchange(0, base, Ordering::AcqRel, Ordering::Acquire)
        .is_err()
    {
        return;
    }
    CURSOR.store(base, Ordering::Release);
}

/// 分配 `bytes` 字节，按 `align`（2 的幂）对齐。装不下返回 `None`。
///
/// 分配过就永远不会被回收——bump 的语义就是"只向前走"。
pub fn alloc_bytes(bytes: usize, align: usize) -> Option<usize> {
    if SEALED.load(Ordering::Acquire) {
        crate::println!(
            "\x1b[31m!! MEM: seal() 之后又有人要分配 {} B（运行期不允许动态分配）\x1b[0m",
            bytes
        );
        halt();
    }
    if !align.is_power_of_two() {
        crate::println!("\x1b[31m!! MEM: 对齐 {} 不是 2 的幂\x1b[0m", align);
        halt();
    }
    if bytes == 0 {
        return None;
    }

    let cursor = CURSOR.load(Ordering::Relaxed);
    let aligned = cursor.checked_add(align - 1)? & !(align - 1);
    let end = aligned.checked_add(bytes)?;
    // 堆的上界是 TSM 自有内存的末端；再往上是 TVM 页池，不属于我们。
    if end > layout::tsm_data_end() {
        return None;
    }
    CURSOR.store(end, Ordering::Release);
    Some(aligned)
}

/// 分配 `count` 个 4 KiB 页（页对齐）。
///
/// M3 的 `alloc_pages(owner, count, kind)` 会用它把"页"这个单位的请求换到字节 bump 上。
#[allow(dead_code)]
pub fn alloc_pages(count: usize) -> Option<usize> {
    alloc_bytes(count.checked_mul(PAGE_SIZE)?, PAGE_SIZE)
}

/// 封存：此后任何 [`alloc_bytes`] / [`alloc_pages`] 都会停机。
pub fn seal() {
    SEALED.store(true, Ordering::Release);
}

/// 堆容量（字节）。
pub fn capacity() -> usize {
    layout::tsm_data_end() - layout::heap_start()
}

/// 已用字节数。
pub fn used() -> usize {
    CURSOR.load(Ordering::Acquire) - START.load(Ordering::Acquire)
}

/// 剩余字节数。
pub fn remaining() -> usize {
    layout::tsm_data_end() - CURSOR.load(Ordering::Acquire)
}

/// 打印一次水位（启动期用，便于发现"某块预留吃掉太多堆"）。
pub fn report() {
    crate::println!(
        "MEM: 启动期堆 [{:#x}, {:#x})：已用 {} B / {} B（{} KiB 余量）{}",
        layout::heap_start(),
        layout::tsm_data_end(),
        used(),
        capacity(),
        remaining() / 1024,
        if SEALED.load(Ordering::Acquire) {
            "，已 seal"
        } else {
            ""
        }
    );
}
