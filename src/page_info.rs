// SPDX-License-Identifier: Apache-2.0

#![allow(dead_code)]

use core::mem::size_of;

use crate::layout;

pub const PAGE_SIZE: usize = 4096;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TvmId(u8);

impl TvmId {
    pub const MAX_COUNT: usize = u8::MAX as usize;

    pub const fn new(raw: u8) -> Option<Self> {
        if raw == 0 { None } else { Some(Self(raw)) }
    }

    pub const fn get(self) -> u8 {
        self.0
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Data,
    Structure,
}

pub mod flags {
    pub const DIRTY: u8 = 1 << 0;
    pub const MAPPED: u8 = 1 << 1;
    pub const STRUCTURE: u8 = 1 << 2;
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum PageError {
    NotFree,
    Dirty,
    NotAllocated,
    NotMapped,
    StillMapped,
    InvalidRequest,
    OutOfMemory,
    OwnerMismatch,
    NotReady,
}

#[repr(C)]
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct PageInfo {
    owner: u8,
    flags: u8,
}

const _: () = assert!(core::mem::size_of::<PageInfo>() == 2);

impl PageInfo {
    pub const fn free_dirty() -> Self {
        Self {
            owner: 0,
            flags: flags::DIRTY,
        }
    }

    pub const fn free() -> Self {
        Self { owner: 0, flags: 0 }
    }

    pub const fn is_free(&self) -> bool {
        self.owner == 0
    }

    pub const fn owner(&self) -> Option<TvmId> {
        TvmId::new(self.owner)
    }

    pub const fn is_dirty(&self) -> bool {
        self.flags & flags::DIRTY != 0
    }

    pub const fn is_mapped(&self) -> bool {
        self.flags & flags::MAPPED != 0
    }

    pub const fn is_structure(&self) -> bool {
        self.flags & flags::STRUCTURE != 0
    }

    pub const fn to_raw(&self) -> u16 {
        ((self.flags as u16) << 8) | self.owner as u16
    }

    pub const fn from_raw(raw: u16) -> Self {
        Self {
            owner: raw as u8,
            flags: (raw >> 8) as u8,
        }
    }

    pub fn assign(&mut self, owner: TvmId, kind: Kind) -> Result<(), PageError> {
        if !self.is_free() {
            return Err(PageError::NotFree);
        }
        if self.is_dirty() {
            return Err(PageError::Dirty);
        }
        self.owner = owner.get();
        self.flags = match kind {
            Kind::Data => 0,
            Kind::Structure => flags::STRUCTURE,
        };
        Ok(())
    }

    pub fn mark_mapped(&mut self) -> Result<(), PageError> {
        if self.is_free() {
            return Err(PageError::NotAllocated);
        }
        self.flags |= flags::MAPPED;
        Ok(())
    }

    pub fn unmap(&mut self) -> Result<(), PageError> {
        if self.is_free() {
            return Err(PageError::NotAllocated);
        }
        if !self.is_mapped() {
            return Err(PageError::NotMapped);
        }
        self.flags &= !flags::MAPPED;
        Ok(())
    }

    pub fn release(&mut self) -> Result<(), PageError> {
        if self.is_free() {
            return Err(PageError::NotAllocated);
        }
        if self.is_mapped() {
            return Err(PageError::StillMapped);
        }
        self.owner = 0;
        self.flags = flags::DIRTY;
        Ok(())
    }

    pub fn zeroed(&mut self) -> Result<(), PageError> {
        if !self.is_free() {
            return Err(PageError::NotFree);
        }
        self.flags &= !flags::DIRTY;
        Ok(())
    }
}

pub fn pool_base() -> usize {
    layout::pool_start()
}

pub fn pool_end() -> usize {
    layout::conf_end()
}

pub fn pool_pages() -> usize {
    (pool_end() - pool_base()) / PAGE_SIZE
}

pub fn page_address(index: usize) -> usize {
    pool_base() + index * PAGE_SIZE
}

pub fn page_index(address: usize) -> Option<usize> {
    if address < pool_base() || address >= pool_end() {
        return None;
    }
    Some((address - pool_base()) / PAGE_SIZE)
}

pub fn bitmap_words(pages: usize) -> usize {
    pages.div_ceil(u64::BITS as usize)
}

pub fn bitmap_bytes(pages: usize) -> usize {
    bitmap_words(pages) * size_of::<u64>()
}

pub fn ledger_bytes(pages: usize) -> usize {
    pages * size_of::<PageInfo>()
}

pub fn metadata_bytes(pages: usize) -> usize {
    bitmap_bytes(pages) + ledger_bytes(pages)
}

pub fn metadata_pages(pages: usize) -> usize {
    metadata_bytes(pages).div_ceil(PAGE_SIZE)
}

pub struct Bitmap<'a> {
    words: &'a mut [u64],
    bits: usize,
}

impl<'a> Bitmap<'a> {
    pub fn new(words: &'a mut [u64], bits: usize) -> Self {
        let mut bitmap = Self { words, bits };
        bitmap.mask_tail();
        bitmap
    }

    pub fn len(&self) -> usize {
        self.bits
    }

    pub fn is_all_free(&self) -> bool {
        let full = self.bits / u64::BITS as usize;
        let tail = self.bits % u64::BITS as usize;
        if !self.words[..full].iter().all(|word| *word == 0) {
            return false;
        }
        if tail == 0 {
            true
        } else {
            let keep = (1u64 << tail) - 1;
            self.words[full] & keep == 0
        }
    }

    pub fn is_allocated(&self, index: usize) -> bool {
        if index >= self.bits {
            return true;
        }
        self.words[index / u64::BITS as usize] & (1 << (index % u64::BITS as usize)) != 0
    }

    pub fn mark_allocated(&mut self, index: usize) {
        if index >= self.bits {
            return;
        }
        self.words[index / u64::BITS as usize] |= 1 << (index % u64::BITS as usize);
    }

    pub fn mark_free(&mut self, index: usize) {
        if index >= self.bits {
            return;
        }
        self.words[index / u64::BITS as usize] &= !(1 << (index % u64::BITS as usize));
    }

    pub fn count_allocated(&self) -> usize {
        let full = self.bits / u64::BITS as usize;
        let tail = self.bits % u64::BITS as usize;
        let mut total: usize = self.words[..full]
            .iter()
            .map(|word| word.count_ones() as usize)
            .sum();
        if tail != 0 {
            let keep = (1u64 << tail) - 1;
            total += (self.words[full] & keep).count_ones() as usize;
        }
        total
    }

    pub fn find_contiguous_free(&self, start: usize, count: usize) -> Option<usize> {
        self.find_contiguous_free_aligned(start, count, 1, 0)
    }

    pub fn find_contiguous_free_aligned(
        &self,
        start: usize,
        count: usize,
        align: usize,
        base_pfn: usize,
    ) -> Option<usize> {
        if count == 0 || count > self.bits || !align.is_power_of_two() {
            return None;
        }
        let last_start = self.bits - count;
        let align_mask = align - 1;
        let align_up = |idx: usize| -> Option<usize> {
            let rem = base_pfn.wrapping_add(idx) & align_mask;
            if rem == 0 {
                Some(idx)
            } else {
                idx.checked_add(align - rem)
            }
        };

        let mut index = align_up(start)?;
        while index <= last_start {
            let mut run = 0;
            while run < count && !self.is_allocated(index + run) {
                run += 1;
            }
            if run == count {
                return Some(index);
            }
            index = align_up(index + run + 1)?;
        }
        None
    }

    // Mark padding bits past `self.bits` as allocated so contiguous scans never run past the pool.
    fn mask_tail(&mut self) {
        let tail = self.bits % u64::BITS as usize;
        if tail == 0 {
            return;
        }
        if let Some(last) = self.words.last_mut() {
            let keep = (1u64 << tail) - 1;
            *last = (*last & keep) | !keep;
        }
    }
}
