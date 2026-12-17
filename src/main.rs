// SPDX-License-Identifier: Apache-2.0

#![no_std]
#![no_main]

mod console;
mod covh;
mod fdt;
mod gstage;
mod hart;
mod init;
mod layout;
mod mem;
#[cfg(feature = "oram-smoke")]
mod oram;
mod page_info;
mod pmp;
mod pool;
mod trap;
mod tvm;
mod tvm_pmp;
mod uart;

use core::arch::global_asm;
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicU8, Ordering};

global_asm!(include_str!("start.S"));
global_asm!(include_str!("trap.S"));

#[unsafe(no_mangle)]
pub extern "C" fn _primary_main(hart_id: usize, fdt: usize, hooks: usize) {
    // Must run before console/locks init since they reside in .bss.
    clear_bss_once();
    console_init_once();
    trap::set_foreign_hook(hooks);
    if primary_main(hart_id, fdt).is_err() {
        halt();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn _secondary_main(hart_id: usize, fdt: usize, hooks: usize) {
    console_init_once();
    trap::set_foreign_hook(hooks);
    if secondary_main(hart_id, fdt).is_err() {
        halt();
    }
}

fn primary_main(hart_id: usize, fdt: usize) -> Result<(), Error> {
    crate::println!("\x1b[31mHART {}: AT Field init (primary)\x1b[0m", hart_id);

    hart::init(hart_id, hart::Role::Primary);
    let (stack_low, stack_high) = hart::stack_bounds();
    crate::println!(
        "HART {}: tp 绑定 {}（栈 [{:#x}, {:#x})，共 {} KiB）",
        hart_id,
        if hart::tp_is_bound() {
            "正确"
        } else {
            "错误（start.S 与 hart.rs 不一致）"
        },
        stack_low,
        stack_high,
        (stack_high - stack_low) / 1024
    );
    layout::report();
    fdt::report(fdt);
    init::report(fdt);

    mem::init();
    pool::init();
    pool::report();
    mem::seal();
    mem::report();

    #[cfg(feature = "mem-smoke")]
    {
        pool::smoke_test();
        gstage::smoke_test();
    }

    crate::println!("--- PMP: 装入前的配置（固件铺的） ---");
    pmp::report();

    pmp::install();

    crate::println!("--- PMP: 装入后的配置 ---");
    pmp::report();

    tvm_pmp::report();

    #[cfg(feature = "oram-smoke")]
    oram::smoke_test();

    trap::take_over();

    if PMP_SELF_TEST {
        trap::probe_write_to_code(layout::conf_start());
    }

    Ok(())
}

const PMP_SELF_TEST: bool = false;

fn secondary_main(hart_id: usize, fdt: usize) -> Result<(), Error> {
    crate::println!(
        "\x1b[33mHART {}: AT Field init (secondary), fdt {:#x}\x1b[0m",
        hart_id,
        fdt
    );

    hart::init(hart_id, hart::Role::Secondary);
    let (stack_low, stack_high) = hart::stack_bounds();
    crate::println!(
        "HART {}: tp 绑定 {}（栈 [{:#x}, {:#x})）",
        hart_id,
        if hart::tp_is_bound() {
            "正确"
        } else {
            "错误"
        },
        stack_low,
        stack_high
    );

    pmp::install_on_hart(hart_id);
    trap::take_over();
    Ok(())
}

fn console_init_once() {
    uart::UART0.bind(uart::QEMU_VIRT_UART0);
    uart::UART0.init();
    console::install(&uart::UART0);
}

// Non-zero init keeps BSS_STATE in .data so clear_bss_once() does not wipe it.
static BSS_STATE: AtomicU8 = AtomicU8::new(BSS_PENDING);

const BSS_PENDING: u8 = 1;
const BSS_CLEARING: u8 = 2;
const BSS_CLEARED: u8 = 3;

unsafe extern "C" {
    static _bss_start: u8;
    static _bss_end: u8;
}

fn clear_bss_once() {
    if BSS_STATE
        .compare_exchange(
            BSS_PENDING,
            BSS_CLEARING,
            Ordering::AcqRel,
            Ordering::Acquire,
        )
        .is_err()
    {
        return;
    }
    let start = core::ptr::addr_of!(_bss_start) as usize;
    let end = core::ptr::addr_of!(_bss_end) as usize;
    if !start.is_multiple_of(8) || !end.is_multiple_of(8) || end < start {
        halt();
    }
    let mut cursor = start;
    while cursor < end {
        // SAFETY: [_bss_start, _bss_end) is owned exclusively by this image, 8-byte aligned,
        // and no secondary hart enters before primary completes init.
        unsafe { (cursor as *mut usize).write_volatile(0) };
        cursor += 8;
    }
    BSS_STATE.store(BSS_CLEARED, Ordering::Release);
}

pub(crate) fn halt() -> ! {
    loop {
        // SAFETY: wfi is side-effect free.
        unsafe { core::arch::asm!("wfi", options(nomem, nostack)) }
    }
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    halt()
}

#[allow(dead_code)]
#[derive(Debug, Clone, Copy)]
pub enum Error {
    Unimplemented,
}
