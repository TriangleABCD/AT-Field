// SPDX-License-Identifier: Apache-2.0

#![no_std]
#![no_main]

mod uart;

use core::arch::global_asm;
use core::panic::PanicInfo;

global_asm!(include_str!("start.S"));

pub const LINK_ADDRESS: usize = 0x9000_0000;

#[unsafe(no_mangle)]
extern "C" fn rust_main(hart_id: usize, _arg: usize) -> ! {
    crate::println!(
        "[cassius] 启动：hart {}，链接地址 {:#x}",
        hart_id,
        LINK_ADDRESS
    );
    crate::println!("[cassius] 骨架就位：gp / sp / .bss / UART 都正常");
    crate::println!("[cassius] 等 TSM 的 promote + run_tvm_vcpu 接上之后，我才真正以 VS-mode 跑起来");
    halt()
}

fn halt() -> ! {
    loop {
        // SAFETY: wfi is side-effect free.
        unsafe { core::arch::asm!("wfi", options(nomem, nostack)) }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    crate::println!("[cassius] panic: {:?}", info);
    halt()
}
