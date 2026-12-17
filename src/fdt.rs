// SPDX-License-Identifier: Apache-2.0

use core::sync::atomic::{AtomicUsize, Ordering};

pub const MAGIC: u32 = 0xd00d_feed;

mod offset {
    pub(super) const MAGIC: usize = 0;
    pub(super) const TOTAL_SIZE: usize = 4;
    pub(super) const OFF_STRUCT: usize = 8;
    pub(super) const OFF_STRINGS: usize = 12;
    pub(super) const OFF_RSVMAP: usize = 16;
    pub(super) const VERSION: usize = 20;
    pub(super) const LAST_COMP_VERSION: usize = 24;
}

static ADDRESS: AtomicUsize = AtomicUsize::new(0);

pub fn bind(address: usize) -> usize {
    ADDRESS.store(address, Ordering::Relaxed);
    address
}

#[allow(dead_code)]
pub fn address() -> usize {
    ADDRESS.load(Ordering::Relaxed)
}

#[derive(Clone, Copy)]
pub struct Header {
    base: usize,
}

impl Header {
    pub const fn at(base: usize) -> Self {
        Self { base }
    }

    fn be32(&self, offset: usize) -> u32 {
        let ptr = (self.base + offset) as *const u8;
        let mut value = 0u32;
        for index in 0..4 {
            // SAFETY: Caller guarantees [base, base + 28) is readable FDT header memory.
            value = (value << 8) | unsafe { ptr.add(index).read_volatile() } as u32;
        }
        value
    }

    pub fn magic(&self) -> u32 {
        self.be32(offset::MAGIC)
    }

    pub fn total_size(&self) -> u32 {
        self.be32(offset::TOTAL_SIZE)
    }

    pub fn off_struct(&self) -> u32 {
        self.be32(offset::OFF_STRUCT)
    }

    pub fn off_strings(&self) -> u32 {
        self.be32(offset::OFF_STRINGS)
    }

    pub fn off_rsvmap(&self) -> u32 {
        self.be32(offset::OFF_RSVMAP)
    }

    pub fn version(&self) -> u32 {
        self.be32(offset::VERSION)
    }

    pub fn last_comp_version(&self) -> u32 {
        self.be32(offset::LAST_COMP_VERSION)
    }

    pub fn is_valid(&self) -> bool {
        self.magic() == MAGIC
    }
}

pub fn report(fdt: usize) {
    bind(fdt);
    if fdt == 0 {
        crate::println!("FDT: 固件没有传地址（a2 = 0）");
        return;
    }
    let header = Header::at(fdt);
    if !header.is_valid() {
        crate::println!(
            "FDT @ {:#x}: 魔数不符 {:#010x}（期望 {:#010x}）",
            fdt,
            header.magic(),
            MAGIC
        );
        return;
    }
    crate::println!(
        "FDT @ {:#x}: totalsize {} B, version {} (last_comp {})",
        fdt,
        header.total_size(),
        header.version(),
        header.last_comp_version()
    );
    crate::println!(
        "FDT: off_struct {} off_strings {} off_rsvmap {}",
        header.off_struct(),
        header.off_strings(),
        header.off_rsvmap()
    );
}
