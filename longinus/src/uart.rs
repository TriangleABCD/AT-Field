// SPDX-License-Identifier: Apache-2.0

use core::fmt::{self, Write};

const UART0_BASE: usize = 0x1000_0000;
const REG_THR: usize = 0x00;
const REG_LSR: usize = 0x05;
const LSR_THRE: u8 = 1 << 5;

struct Uart;

static UART: Uart = Uart;

impl Uart {
    fn read_reg(&self, offset: usize) -> u8 {
        // SAFETY: `UART0_BASE` is the QEMU virt NS16550 MMIO base accessible to S-mode.
        unsafe { ((UART0_BASE + offset) as *const u8).read_volatile() }
    }

    fn write_reg(&self, offset: usize, value: u8) {
        // SAFETY: `UART0_BASE` is the QEMU virt NS16550 MMIO base accessible to S-mode.
        unsafe { ((UART0_BASE + offset) as *mut u8).write_volatile(value) }
    }

    fn put(&self, byte: u8) {
        while self.read_reg(REG_LSR) & LSR_THRE == 0 {
            core::hint::spin_loop();
        }
        self.write_reg(REG_THR, byte);
    }
}

impl Write for Uart {
    fn write_str(&mut self, s: &str) -> fmt::Result {
        for byte in s.bytes() {
            if byte == b'\n' {
                UART.put(b'\r');
            }
            UART.put(byte);
        }
        Ok(())
    }
}

#[doc(hidden)]
pub fn _print(args: fmt::Arguments<'_>) {
    let _ = Uart.write_fmt(args);
}

#[macro_export]
macro_rules! print {
    ($($arg:tt)*) => ($crate::uart::_print(format_args!($($arg)*)));
}

#[macro_export]
macro_rules! println {
    () => ($crate::print!("\n"));
    ($($arg:tt)*) => ($crate::print!("{}\n", format_args!($($arg)*)));
}
