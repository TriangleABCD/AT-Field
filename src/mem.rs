// SPDX-License-Identifier: Apache-2.0

use core::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

use crate::page_info::PAGE_SIZE;
use crate::{halt, layout};

static START: AtomicUsize = AtomicUsize::new(0);
static CURSOR: AtomicUsize = AtomicUsize::new(0);
static SEALED: AtomicBool = AtomicBool::new(false);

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
    if end > layout::tsm_data_end() {
        return None;
    }
    CURSOR.store(end, Ordering::Release);
    Some(aligned)
}

#[allow(dead_code)]
pub fn alloc_pages(count: usize) -> Option<usize> {
    alloc_bytes(count.checked_mul(PAGE_SIZE)?, PAGE_SIZE)
}

pub fn seal() {
    SEALED.store(true, Ordering::Release);
}

pub fn capacity() -> usize {
    layout::tsm_data_end() - layout::heap_start()
}

pub fn used() -> usize {
    CURSOR.load(Ordering::Acquire) - START.load(Ordering::Acquire)
}

pub fn remaining() -> usize {
    layout::tsm_data_end() - CURSOR.load(Ordering::Acquire)
}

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
