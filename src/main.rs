// SPDX-License-Identifier: Apache-2.0

#![no_std]
#![no_main]

mod console;
mod covg;
mod covh;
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
mod sha384;
mod trap;
mod tvm;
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
    primary_main(hart_id, fdt);
}

#[unsafe(no_mangle)]
pub extern "C" fn _secondary_main(hart_id: usize, fdt: usize, hooks: usize) {
    console_init_once();
    trap::set_foreign_hook(hooks);
    secondary_main(hart_id, fdt);
}

fn primary_main(hart_id: usize, fdt: usize) {
    crate::vprintln!("\x1b[31mHART {}: AT Field init (primary)\x1b[0m", hart_id);

    hart::init(hart_id, hart::Role::Primary);
    if !hart::tp_is_bound() {
        crate::println!("\x1b[31m!! HART {}: tp 绑定错误\x1b[0m", hart_id);
        halt();
    }
    #[cfg(feature = "verbose")]
    {
        let (stack_low, stack_high) = hart::stack_bounds();
        crate::println!(
            "HART {}: tp 绑定 正确（栈 [{:#x}, {:#x})，共 {} KiB）",
            hart_id,
            stack_low,
            stack_high,
            (stack_high - stack_low) / 1024
        );
        layout::report();
    }

    init::verify(fdt);

    mem::init();
    pool::init();
    #[cfg(feature = "verbose")]
    pool::report();
    mem::seal();
    #[cfg(feature = "verbose")]
    mem::report();

    #[cfg(feature = "mem-smoke")]
    {
        pool::smoke_test();
        gstage::smoke_test();
        sha384::smoke_test();
    }

    #[cfg(feature = "verbose")]
    {
        crate::println!("--- PMP: 装入前的配置（固件铺的） ---");
        pmp::report();
    }

    pmp::install();
    tvm::measure_tsm();

    #[cfg(feature = "verbose")]
    {
        crate::println!("--- PMP: 装入后的配置 ---");
        pmp::report();
    }

    #[cfg(feature = "oram-smoke")]
    oram::smoke_test();

    trap::take_over();

    crate::println!(
        "[AT-Field] ready: hart {}, conf [{:#x}, {:#x}), pool {} pages, Smepmp MML=1",
        hart_id,
        layout::conf_start(),
        layout::conf_end(),
        page_info::pool_pages()
    );
}

fn secondary_main(hart_id: usize, fdt: usize) {
    let _ = fdt;
    crate::vprintln!(
        "\x1b[33mHART {}: AT Field init (secondary), fdt {:#x}\x1b[0m",
        hart_id,
        fdt
    );

    hart::init(hart_id, hart::Role::Secondary);
    if !hart::tp_is_bound() {
        crate::println!("\x1b[31m!! HART {}: tp 绑定错误\x1b[0m", hart_id);
        halt();
    }
    #[cfg(feature = "verbose")]
    {
        let (stack_low, stack_high) = hart::stack_bounds();
        crate::println!(
            "HART {}: tp 绑定 正确（栈 [{:#x}, {:#x})）",
            hart_id,
            stack_low,
            stack_high
        );
    }

    pmp::install_on_hart(hart_id);
    trap::take_over();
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
