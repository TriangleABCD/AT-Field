// SPDX-License-Identifier: Apache-2.0

use core::mem::{offset_of, size_of};
use core::ops::Range;

use crate::gstage::{self, GStageError, GStageTable, pte};
use crate::hart::TrapFrame;
use crate::page_info::{self, Kind, PAGE_SIZE, PageError, TvmId};
use crate::pmp;
use crate::pool;
use crate::tvm::{self, Tvm, TvmError};
use crate::uart::QEMU_VIRT_UART0;

pub const EXT_COVH: usize = 0x434f_5648;

pub const SBI_SUCCESS: usize = 0;
pub const SBI_ERR_FAILED: usize = (-1isize) as usize;
pub const SBI_ERR_NOT_SUPPORTED: usize = (-2isize) as usize;
pub const SBI_ERR_INVALID_PARAM: usize = (-3isize) as usize;
pub const SBI_ERR_INVALID_ADDRESS: usize = (-5isize) as usize;
// Unnumbered in SBI 3.0 (-1..-14); -16 avoids colliding with standard codes.
pub const SBI_ERR_OUT_OF_MEMORY: usize = (-16isize) as usize;

const FID_GET_TSM_INFO: usize = 0;
const FID_PROMOTE_TO_TVM: usize = 7;
const FID_DESTROY_TVM: usize = 8;

const TSM_STATE_READY: u32 = 2;
const TSM_IMPL_ID: u32 = 0x4154_4631;
const TSM_VERSION: u32 = 0x0001_0000;
const TSM_INFO_LEN: usize = 48;

const TVM_DESC_MAGIC: u32 = 0x5646_5441;
const TVM_DESC_VERSION: u32 = 1;
const MAX_REGIONS: usize = 4;
const EXIT_BLOCK_SIZE: usize = 64;

#[repr(C)]
#[derive(Clone, Copy)]
struct RegionDesc {
    gpa: u64,
    size: u64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct TvmDesc {
    magic: u32,
    version: u32,
    entry_gpa: u64,
    hart_count: u32,
    flags: u32,
    exit_block: u64,
    region_count: u32,
    _pad: u32,
    regions: [RegionDesc; MAX_REGIONS],
}

const _: () = {
    assert!(size_of::<RegionDesc>() == 16);
    assert!(size_of::<TvmDesc>() == 104);
    assert!(offset_of!(TvmDesc, magic) == 0);
    assert!(offset_of!(TvmDesc, version) == 4);
    assert!(offset_of!(TvmDesc, entry_gpa) == 8);
    assert!(offset_of!(TvmDesc, hart_count) == 16);
    assert!(offset_of!(TvmDesc, flags) == 20);
    assert!(offset_of!(TvmDesc, exit_block) == 24);
    assert!(offset_of!(TvmDesc, region_count) == 32);
    assert!(offset_of!(TvmDesc, _pad) == 36);
    assert!(offset_of!(TvmDesc, regions) == 40);
};

// RAII guard enforcing invariant I7: restore entry 6 to SU_ONLY_RWX on every exit path.
struct HostRamGuard;

impl HostRamGuard {
    fn enter() -> Self {
        pmp::open_host_ram_for_tsm();
        Self
    }
}

impl Drop for HostRamGuard {
    fn drop(&mut self) {
        pmp::close_host_ram();
    }
}

fn range_in_host_ram(addr: usize, len: usize, host_ram: &Range<usize>) -> bool {
    if len == 0 {
        return false;
    }
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    addr >= host_ram.start && end <= host_ram.end
}

pub fn handle(frame: &mut TrapFrame) -> usize {
    let fid = frame.regs[16];
    let (error, value) = match fid {
        FID_GET_TSM_INFO => get_tsm_info(frame.regs[10], frame.regs[11]),
        FID_PROMOTE_TO_TVM => promote_to_tvm(frame),
        FID_DESTROY_TVM => destroy_tvm(frame.regs[10]),
        other => {
            let _ = other;
            crate::vprintln!(
                "COVH: FID {} 未实现（v0 只做单步创建：0=get_tsm_info、7=promote、8=destroy、15=run）",
                other
            );
            (SBI_ERR_NOT_SUPPORTED, 0)
        }
    };
    frame.regs[10] = error;
    frame.regs[11] = value;
    frame.mepc = frame.mepc.wrapping_add(4);
    0
}

fn get_tsm_info(address: usize, len: usize) -> (usize, usize) {
    if !address.is_multiple_of(8) || len < TSM_INFO_LEN {
        crate::vprintln!(
            "COVH: get_tsm_info 参数不合法（addr {:#x}，len {}）",
            address,
            len
        );
        return (SBI_ERR_INVALID_PARAM, 0);
    }
    let host_ram = pmp::host_ram_range();
    if !range_in_host_ram(address, TSM_INFO_LEN, &host_ram) {
        crate::vprintln!(
            "COVH: get_tsm_info 缓冲区不在宿主 RAM [{:#x}, {:#x})（{:#x}）",
            host_ram.start,
            host_ram.end,
            address
        );
        return (SBI_ERR_INVALID_ADDRESS, 0);
    }

    {
        let _guard = HostRamGuard::enter();
        // SAFETY: `address` is 8-byte aligned and `[address, address + 48)` is within host RAM;
        // `HostRamGuard` permits M-mode writes for this scope.
        unsafe {
            let base = address as *mut u32;
            base.add(0).write_volatile(TSM_STATE_READY);
            base.add(1).write_volatile(TSM_IMPL_ID);
            base.add(2).write_volatile(TSM_VERSION);
            base.add(3).write_volatile(0);
            base.add(4).write_volatile(1);
            base.add(5).write_volatile(0);
            base.add(6).write_volatile(0);
            base.add(7).write_volatile(0);
            base.add(8).write_volatile(1);
            base.add(9).write_volatile(0);
            base.add(10).write_volatile(0);
            base.add(11).write_volatile(0);
        }
    }

    crate::vprintln!("COVH: get_tsm_info → 往宿主 {:#x} 写了 48 字节", address);
    (SBI_SUCCESS, TSM_INFO_LEN)
}

fn promote_to_tvm(frame: &TrapFrame) -> (usize, usize) {
    let fdt_addr = frame.regs[10];
    let tap_addr = frame.regs[11];
    let entry_sepc = frame.regs[12];
    let tvm_identity_addr = frame.regs[13];
    let desc_addr = frame.regs[14];

    if fdt_addr != 0 || tap_addr != 0 || tvm_identity_addr != 0 {
        crate::vprintln!(
            "COVH: promote_to_tvm 保留参数非零（a0={:#x} a1={:#x} a3={:#x}）",
            fdt_addr,
            tap_addr,
            tvm_identity_addr
        );
        return (SBI_ERR_INVALID_PARAM, 0);
    }

    let hgatp: usize;
    // SAFETY: `hgatp` is readable in M-mode (H extension verified in init).
    unsafe { core::arch::asm!("csrr {}, hgatp", out(reg) hgatp, options(nomem, nostack)) };
    let hgatp_mode = hgatp >> 60;
    if hgatp_mode != 0 && hgatp_mode != 8 {
        crate::vprintln!(
            "COVH: promote_to_tvm 不支持的宿主 hgatp.MODE={}",
            hgatp_mode
        );
        return (SBI_ERR_INVALID_PARAM, 0);
    }

    if !desc_addr.is_multiple_of(8) || (desc_addr & (PAGE_SIZE - 1)) + size_of::<TvmDesc>() > PAGE_SIZE
    {
        crate::vprintln!(
            "COVH: promote_to_tvm 描述符未 8 字节对齐或跨页（a4={:#x}）",
            desc_addr
        );
        return (SBI_ERR_INVALID_PARAM, 0);
    }
    let host_ram = pmp::host_ram_range();
    if !range_in_host_ram(desc_addr, size_of::<TvmDesc>(), &host_ram) {
        crate::vprintln!(
            "COVH: promote_to_tvm 描述符不在宿主 RAM [{:#x}, {:#x})（a4={:#x}）",
            host_ram.start,
            host_ram.end,
            desc_addr
        );
        return (SBI_ERR_INVALID_ADDRESS, 0);
    }

    // Copy once into TSM stack to prevent host TOCTOU during validation.
    let desc = {
        let _guard = HostRamGuard::enter();
        // SAFETY: `desc_addr` is 8-byte aligned, non-page-crossing, and within host RAM;
        // `HostRamGuard` permits M-mode reads for this scope.
        unsafe { (desc_addr as *const TvmDesc).read_volatile() }
    };

    let region_count = desc.region_count as usize;
    if desc.magic != TVM_DESC_MAGIC
        || desc.version != TVM_DESC_VERSION
        || desc.entry_gpa as usize != entry_sepc
        || desc.hart_count != 1
        || desc.flags != 0
        || region_count == 0
        || region_count > MAX_REGIONS
    {
        crate::vprintln!(
            "COVH: promote_to_tvm 描述符字段非法（magic={:#x} ver={} entry={:#x}/a2={:#x} harts={} flags={:#x} regions={}）",
            desc.magic,
            desc.version,
            desc.entry_gpa,
            entry_sepc,
            desc.hart_count,
            desc.flags,
            desc.region_count
        );
        return (SBI_ERR_INVALID_PARAM, 0);
    }

    let exit_block = desc.exit_block as usize;
    if !exit_block.is_multiple_of(8) || !range_in_host_ram(exit_block, EXIT_BLOCK_SIZE, &host_ram) {
        crate::vprintln!(
            "COVH: promote_to_tvm exit_block 非法（{:#x}，不在宿主 RAM 或未对齐）",
            exit_block
        );
        return (SBI_ERR_INVALID_ADDRESS, 0);
    }

    let mut entry_covered = false;
    for i in 0..region_count {
        let gpa = desc.regions[i].gpa as usize;
        let size = desc.regions[i].size as usize;
        if size == 0
            || !gpa.is_multiple_of(PAGE_SIZE)
            || !size.is_multiple_of(PAGE_SIZE)
            || !range_in_host_ram(gpa, size, &host_ram)
        {
            crate::vprintln!(
                "COVH: promote_to_tvm region[{}] 非法（gpa={:#x} size={:#x}，宿主 RAM [{:#x}, {:#x})）",
                i,
                gpa,
                size,
                host_ram.start,
                host_ram.end
            );
            return (SBI_ERR_INVALID_ADDRESS, 0);
        }
        let end = gpa + size;
        if end > gstage::MAX_GPA {
            crate::vprintln!(
                "COVH: promote_to_tvm region[{}] 超出 Sv39x4 GPA 上限（end={:#x}）",
                i,
                end
            );
            return (SBI_ERR_INVALID_ADDRESS, 0);
        }
        for j in 0..i {
            let prev_gpa = desc.regions[j].gpa as usize;
            let prev_end = prev_gpa + desc.regions[j].size as usize;
            if gpa < prev_end && prev_gpa < end {
                crate::vprintln!(
                    "COVH: promote_to_tvm region[{}] 与 region[{}] 重叠（[{:#x},{:#x}) vs [{:#x},{:#x})）",
                    i,
                    j,
                    gpa,
                    end,
                    prev_gpa,
                    prev_end
                );
                return (SBI_ERR_INVALID_ADDRESS, 0);
            }
        }
        if entry_sepc >= gpa && entry_sepc < end {
            entry_covered = true;
        }
    }
    if !entry_covered || !entry_sepc.is_multiple_of(2) {
        crate::vprintln!(
            "COVH: promote_to_tvm entry_gpa={:#x} 未落在任何 region 内或未 2 字节对齐",
            entry_sepc
        );
        return (SBI_ERR_INVALID_PARAM, 0);
    }

    let id = match tvm::reserve_id() {
        Ok(id) => id,
        Err(TvmError::TableFull) => {
            crate::vprintln!(
                "COVH: promote_to_tvm TVM 注册表已满（MAX_TVMS={}）",
                tvm::MAX_TVMS
            );
            return (SBI_ERR_OUT_OF_MEMORY, 0);
        }
        Err(_) => return (SBI_ERR_FAILED, 0),
    };

    match build_tvm(id, &desc) {
        Ok(tvm) => {
            #[cfg(feature = "verbose")]
            let (hgatp, data_pages, table_pages, total_pages) = (
                tvm.hgatp(),
                tvm.data_pages(),
                tvm.table_pages(),
                tvm.total_pages(),
            );
            tvm::commit(tvm);
            crate::vprintln!(
                "COVH: promote_to_tvm 成功 → tvm_id={} hgatp={:#x} entry={:#x} exit_block={:#x} data={}页 table={}页 total={}页",
                id.get(),
                hgatp,
                entry_sepc,
                exit_block,
                data_pages,
                table_pages,
                total_pages
            );
            (SBI_SUCCESS, id.get() as usize)
        }
        Err(err) => {
            let reclaimed = pool::free_all_of(id);
            let _ = reclaimed;
            tvm::abort_reserve(id);
            if pool::allocated_by(id) != 0 {
                crate::println!(
                    "\x1b[31m!! COVH: promote 回滚后仍有残留页（id={}）\x1b[0m",
                    id.get()
                );
                crate::halt();
            }
            crate::vprintln!(
                "COVH: promote_to_tvm 失败（err={:#x}），已回滚释放 {} 页（id={}）",
                err,
                reclaimed,
                id.get()
            );
            (err, 0)
        }
    }
}

fn build_tvm(id: TvmId, desc: &TvmDesc) -> Result<Tvm, usize> {
    let mut gstage = GStageTable::new(id).map_err(gstage_to_sbi_err)?;
    let pool_capacity = page_info::pool_pages();
    let entry_gpa = desc.entry_gpa as usize;
    let region_count = desc.region_count as usize;

    let mut total_data_pages = 0usize;
    let mut expected_entry_hpa: Option<usize> = None;

    for i in 0..region_count {
        let gpa = desc.regions[i].gpa as usize;
        let size = desc.regions[i].size as usize;
        let pages = size / PAGE_SIZE;

        if pages > pool_capacity {
            return Err(SBI_ERR_OUT_OF_MEMORY);
        }

        let range = pool::alloc_pages(id, pages, Kind::Data).map_err(page_to_sbi_err)?;
        let hpa = range.address();

        copy_region_from_host(gpa, hpa, size);

        for p in 0..pages {
            let off = p * PAGE_SIZE;
            gstage
                .map_confidential_page(gpa + off, hpa + off, pte::LEAF_RWX)
                .map_err(gstage_to_sbi_err)?;
        }

        if entry_gpa >= gpa && entry_gpa < gpa + size {
            expected_entry_hpa = Some(hpa + (entry_gpa - gpa));
        }
        total_data_pages += pages;
    }

    gstage
        .map_mmio_page(QEMU_VIRT_UART0, QEMU_VIRT_UART0)
        .map_err(gstage_to_sbi_err)?;

    let expected_hpa = expected_entry_hpa.ok_or(SBI_ERR_FAILED)?;
    let entry_walk_ok = matches!(
        gstage.walk(entry_gpa),
        Some((hpa, entry_pte))
            if hpa == expected_hpa
                && (entry_pte & (pte::V | pte::R | pte::X | pte::U))
                    == (pte::V | pte::R | pte::X | pte::U)
    );
    let uart_walk_ok = matches!(
        gstage.walk(QEMU_VIRT_UART0),
        Some((hpa, uart_pte))
            if hpa == QEMU_VIRT_UART0
                && (uart_pte & pte::X) == 0
                && (uart_pte & (pte::V | pte::R | pte::W | pte::U))
                    == (pte::V | pte::R | pte::W | pte::U)
    );
    let ledger_ok = pool::allocated_by(id) == total_data_pages + gstage.table_pages();

    if !entry_walk_ok || !uart_walk_ok || !ledger_ok {
        crate::println!(
            "COVH: promote 自检失败（entry_ok={} uart_ok={} ledger_ok={}）",
            entry_walk_ok,
            uart_walk_ok,
            ledger_ok
        );
        return Err(SBI_ERR_FAILED);
    }

    Ok(Tvm::new(
        id,
        gstage,
        entry_gpa,
        desc.exit_block as usize,
        total_data_pages,
    ))
}

fn copy_region_from_host(src_gpa: usize, dst_hpa: usize, size: usize) {
    let _guard = HostRamGuard::enter();
    let words = size / size_of::<u64>();
    let src = src_gpa as *const u64;
    let dst = dst_hpa as *mut u64;
    // SAFETY: `[src_gpa, src_gpa + size)` is page-aligned within host RAM (`HostRamGuard` open);
    // `[dst_hpa, dst_hpa + size)` is newly allocated confidential pool memory disjoint from host RAM.
    unsafe {
        for i in 0..words {
            dst.add(i).write_volatile(src.add(i).read_volatile());
        }
    }
}

fn destroy_tvm(raw_id: usize) -> (usize, usize) {
    match tvm::destroy(raw_id) {
        Ok(freed) => {
            let _ = freed;
            if let Some(id) = TvmId::new(raw_id as u8) {
                let left = pool::allocated_by(id);
                if left != 0 {
                    crate::println!(
                        "\x1b[31m!! COVH: destroy_tvm 后账本未归零（tvm_id={} 剩余 {} 页）\x1b[0m",
                        raw_id,
                        left
                    );
                    crate::halt();
                }
            }
            crate::vprintln!(
                "COVH: destroy_tvm 成功 → tvm_id={} 回收 {} 页（池当前已分配 {} 页）",
                raw_id,
                freed,
                pool::allocated()
            );
            (SBI_SUCCESS, 0)
        }
        Err(TvmError::NotFound) => {
            crate::vprintln!("COVH: destroy_tvm 无效的 tvm_id={}", raw_id);
            (SBI_ERR_INVALID_PARAM, 0)
        }
        Err(TvmError::Busy) => {
            crate::vprintln!("COVH: destroy_tvm 拒绝销毁运行中的 TVM（tvm_id={}）", raw_id);
            (SBI_ERR_INVALID_PARAM, 0)
        }
        Err(_) => (SBI_ERR_FAILED, 0),
    }
}

fn page_to_sbi_err(err: PageError) -> usize {
    match err {
        PageError::OutOfMemory => SBI_ERR_OUT_OF_MEMORY,
        _ => SBI_ERR_FAILED,
    }
}

fn gstage_to_sbi_err(err: GStageError) -> usize {
    match err {
        GStageError::Pool(page_err) => page_to_sbi_err(page_err),
        GStageError::InvalidGpa | GStageError::InvalidHpa => SBI_ERR_INVALID_ADDRESS,
        GStageError::InvalidFlags | GStageError::AlreadyMapped => SBI_ERR_FAILED,
    }
}
