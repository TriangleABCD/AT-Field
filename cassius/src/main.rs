// SPDX-License-Identifier: Apache-2.0

#![no_std]
#![no_main]

mod uart;

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;

global_asm!(include_str!("start.S"));

const EID_SRST: usize = 0x5352_5354;
const FID_SYSTEM_RESET: usize = 0;
const RESET_TYPE_SHUTDOWN: usize = 0;
const RESET_REASON_NONE: usize = 0;

#[unsafe(no_mangle)]
extern "C" fn rust_main(vcpu_id: usize, entry: usize) -> ! {
    crate::println!("[cassius] boot: vcpu {}, entry {:#x}", vcpu_id, entry);
    crate::println!("[cassius] shutdown");
    sbi_shutdown()
}

fn sbi_shutdown() -> ! {
    // SAFETY: Issues SBI System Reset Shutdown ecall; AT Field exits the TVM to host (kind=1).
    unsafe {
        asm!(
            "ecall",
            in("a0") RESET_TYPE_SHUTDOWN,
            in("a1") RESET_REASON_NONE,
            in("a6") FID_SYSTEM_RESET,
            in("a7") EID_SRST,
            options(nostack)
        );
    }
    halt()
}

fn halt() -> ! {
    loop {
        // SAFETY: wfi is side-effect free (traps to TSM when mstatus.TW=1).
        unsafe { asm!("wfi", options(nomem, nostack)) }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    crate::println!("[cassius] panic: {:?}", info);
    halt()
}
