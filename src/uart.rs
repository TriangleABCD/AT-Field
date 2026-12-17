// SPDX-License-Identifier: Apache-2.0

use core::sync::atomic::{AtomicUsize, Ordering};

use crate::console::Sink;

pub const QEMU_VIRT_UART0: usize = 0x1000_0000;

const REG_THR: usize = 0x00;
const REG_IER: usize = 0x01;
const REG_LCR: usize = 0x03;
const REG_LSR: usize = 0x05;

const LSR_THRE: u8 = 1 << 5;
const LCR_8N1: u8 = 0x03;

pub struct Ns16550 {
    base: AtomicUsize,
}

impl Ns16550 {
    pub const fn new() -> Self {
        Self {
            base: AtomicUsize::new(0),
        }
    }

    pub fn bind(&self, base: usize) {
        self.base.store(base, Ordering::Relaxed);
    }

    fn base(&self) -> usize {
        self.base.load(Ordering::Relaxed)
    }

    fn read_reg(&self, offset: usize) -> u8 {
        // SAFETY: `base` was bound to a valid NS16550 MMIO base address.
        unsafe { ((self.base() + offset) as *const u8).read_volatile() }
    }

    fn write_reg(&self, offset: usize, value: u8) {
        // SAFETY: `base` was bound to a valid NS16550 MMIO base address.
        unsafe { ((self.base() + offset) as *mut u8).write_volatile(value) }
    }

    pub fn init(&self) {
        self.write_reg(REG_IER, 0x00);
        self.write_reg(REG_LCR, LCR_8N1);
    }

    fn put_blocking(&self, byte: u8) {
        while self.read_reg(REG_LSR) & LSR_THRE == 0 {
            core::hint::spin_loop();
        }
        self.write_reg(REG_THR, byte);
    }
}

impl Sink for Ns16550 {
    fn put(&self, byte: u8) {
        self.put_blocking(byte);
    }
}

pub static UART0: Ns16550 = Ns16550::new();
