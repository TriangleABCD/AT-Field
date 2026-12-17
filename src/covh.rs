// SPDX-License-Identifier: Apache-2.0

//! COVH：宿主（HS）→ TSM 的调用面。
//!
//! 形状见 `docs/covh-covg-abi-v0.md`。v0 只实现单步创建路径里的少数几条，**其余一律返回
//! `NOT_SUPPORTED`**（而不是"FID 不存在"——让宿主能探测到"这个 TSM 只做单步"）。
//!
//! 当前已实现：
//! - FID 0：`covh_get_tsm_info`（能力探测与安全写宿主内存）；
//! - FID 7：`covh_promote_to_tvm`（单步创建：校验描述符、从机密池分配并拷贝数据页、建 Sv39x4 G-stage 树与 UART 穿透映射、注册 TVM）；
//! - FID 8：`covh_destroy_tvm`（校验非运行态后通过 `pool::free_all_of` 回收全部数据页与表页并释放槽位）。

use core::mem::{offset_of, size_of};
use core::ops::Range;

use crate::gstage::{self, GStageError, GStageTable, pte};
use crate::hart::TrapFrame;
use crate::page_info::{self, Kind, PAGE_SIZE, PageError, TvmId};
use crate::pmp;
use crate::pool;
use crate::tvm::{self, Tvm, TvmError};
use crate::uart::QEMU_VIRT_UART0;

/// COVH 的扩展号（ASCII "COVH"）。
pub const EXT_COVH: usize = 0x434f_5648;

// 标准 SBI 错误码（负值按 `usize` 表示）。
pub const SBI_SUCCESS: usize = 0;
pub const SBI_ERR_FAILED: usize = (-1isize) as usize; // -1
pub const SBI_ERR_NOT_SUPPORTED: usize = (-2isize) as usize; // -2
pub const SBI_ERR_INVALID_PARAM: usize = (-3isize) as usize; // -3
pub const SBI_ERR_INVALID_ADDRESS: usize = (-5isize) as usize; // -5
/// CoVE 草案中的 `SBI_ERR_OUT_OF_MEMORY`。
/// 标准 SBI 3.0 仅定义到 -14，此处采用 -16 以避开标准码冲突，使宿主可精确区分 OOM 与通用 `FAILED`。
pub const SBI_ERR_OUT_OF_MEMORY: usize = (-16isize) as usize; // -16

/// `covh_get_tsm_info`。
const FID_GET_TSM_INFO: usize = 0;
/// `covh_promote_to_tvm`。
const FID_PROMOTE_TO_TVM: usize = 7;
/// `covh_destroy_tvm`。
const FID_DESTROY_TVM: usize = 8;

/// `tsm_state`：规范里 READY = 2（`sbi_cove.adoc` 的 `enum tsm_state`）。
const TSM_STATE_READY: u32 = 2;
/// 实现号（自定义）：ASCII "ATF1"。
const TSM_IMPL_ID: u32 = 0x4154_4631;
/// 版本：`major << 16 | minor`。
const TSM_VERSION: u32 = 0x0001_0000;
/// `struct tsm_info` 的长度（12 个 32 位字段）。
const TSM_INFO_LEN: usize = 48;

/// `atf_tvm_desc` 魔数：小端 `"ATFV"`。
const TVM_DESC_MAGIC: u32 = 0x5646_5441;
/// `atf_tvm_desc` 版本号（v0 ABI 固定为 1）。
const TVM_DESC_VERSION: u32 = 1;
/// 最多允许宿主声明的内存区间数（见 ABI 草案 §5.1 与 §12）。
const MAX_REGIONS: usize = 4;
/// 宿主退出记录区（`struct atf_exit_block`）大小。
const EXIT_BLOCK_SIZE: usize = 64;

/// 宿主在 `atf_tvm_desc` 里声明的一段连续物理内存区间。
#[repr(C)]
#[derive(Clone, Copy)]
struct RegionDesc {
    gpa: u64,
    size: u64,
}

/// v0 单步 `promote` 描述符（见 `docs/covh-covg-abi-v0.md` §5.1，总长 104 字节，8 字节对齐且不跨页）。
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

// 跨镜像 ABI 布局钉死在编译期，防止字段重排或填充漂移。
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

/// RAII 守卫：临时将 Smepmp entry 6 切为 `SHARED_RW` 以允许 M-mode 读写宿主 RAM，
/// 离开作用域时无条件恢复为 `SU_ONLY_RWX`（保障不变量 I7 在所有错误返回路径上成立）。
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

/// 校验 `[addr, addr + len)` 非空、不溢出且完整落在 entry 6 宿主 RAM 区间内（排除 M-mode 固件区与机密区）。
fn range_in_host_ram(addr: usize, len: usize, host_ram: &Range<usize>) -> bool {
    if len == 0 {
        return false;
    }
    let Some(end) = addr.checked_add(len) else {
        return false;
    };
    addr >= host_ram.start && end <= host_ram.end
}

/// 处理一条 `ecall from HS`（`a7` = COVH）。返回 0 = 恢复后 `mret`，1 = 停机。
pub fn handle(frame: &mut TrapFrame) -> usize {
    let fid = frame.regs[16]; // a6
    let (error, value) = match fid {
        FID_GET_TSM_INFO => get_tsm_info(frame.regs[10], frame.regs[11]),
        FID_PROMOTE_TO_TVM => promote_to_tvm(frame),
        FID_DESTROY_TVM => destroy_tvm(frame.regs[10]),
        other => {
            crate::println!(
                "COVH: FID {} 未实现（v0 只做单步创建：0=get_tsm_info、7=promote、8=destroy、15=run）",
                other
            );
            (SBI_ERR_NOT_SUPPORTED, 0)
        }
    };
    // SBI 约定：a0 = error，a1 = value，跳过 ecall 这条指令。
    frame.regs[10] = error;
    frame.regs[11] = value;
    frame.mepc = frame.mepc.wrapping_add(4);
    0
}

/// FID 0：把 `struct tsm_info` 写进宿主缓冲区，返回写入字节数。
fn get_tsm_info(address: usize, len: usize) -> (usize, usize) {
    if !address.is_multiple_of(8) || len < TSM_INFO_LEN {
        crate::println!(
            "COVH: get_tsm_info 参数不合法（addr {:#x}，len {}）",
            address,
            len
        );
        return (SBI_ERR_INVALID_PARAM, 0);
    }
    // 必须校验落在 entry 6 真正的宿主 RAM 内（排除固件 M-only 区间与机密区），并防加法溢出。
    let host_ram = pmp::host_ram_range();
    if !range_in_host_ram(address, TSM_INFO_LEN, &host_ram) {
        crate::println!(
            "COVH: get_tsm_info 缓冲区不在宿主 RAM [{:#x}, {:#x})（{:#x}）",
            host_ram.start,
            host_ram.end,
            address
        );
        return (SBI_ERR_INVALID_ADDRESS, 0);
    }

    // 宿主 RAM 平时对 M 关闭（Smepmp 下没有"M 与 S/U 同时 RWX"），写之前临时打开。
    {
        let _guard = HostRamGuard::enter();
        // SAFETY: 上面校验了对齐与范围；`address` 指向宿主的一块可写缓冲，TSM 只写不读。
        unsafe {
            let base = address as *mut u32;
            base.add(0).write_volatile(TSM_STATE_READY);
            base.add(1).write_volatile(TSM_IMPL_ID);
            base.add(2).write_volatile(TSM_VERSION);
            base.add(3).write_volatile(0); // padding
            // capabilities（u64）：bit0 = 支持单步创建；证明/AIA/MRIF/动态分配全 0。
            base.add(4).write_volatile(1);
            base.add(5).write_volatile(0);
            // tvm_state_pages（unsigned long）= 0：静态分配。
            base.add(6).write_volatile(0);
            base.add(7).write_volatile(0);
            // tvm_max_vcpus（u64）= 1：v0 单 vCPU。
            base.add(8).write_volatile(1);
            base.add(9).write_volatile(0);
            // tvm_vcpu_state_pages = 0。
            base.add(10).write_volatile(0);
            base.add(11).write_volatile(0);
        }
    }

    crate::println!("COVH: get_tsm_info → 往宿主 {:#x} 写了 48 字节", address);
    (SBI_SUCCESS, TSM_INFO_LEN)
}

/// FID 7：单步提升（`covh_promote_to_tvm`），成功返回 `(SBI_SUCCESS, tvm_id)`。
///
/// 参数约定（`docs/covh-covg-abi-v0.md` §5.1）：
/// - `a0 = 0`（FDT，v0 禁用）、`a1 = 0`（TAP，v0 禁用）、`a2 = entry_sepc`、
///   `a3 = 0`（tvm_identity，v0 禁用）、`a4 = atf_tvm_desc` 宿主物理地址。
fn promote_to_tvm(frame: &TrapFrame) -> (usize, usize) {
    let fdt_addr = frame.regs[10]; // a0
    let tap_addr = frame.regs[11]; // a1
    let entry_sepc = frame.regs[12]; // a2
    let tvm_identity_addr = frame.regs[13]; // a3
    let desc_addr = frame.regs[14]; // a4

    // 1. 保留参数检查（v0 只走描述符路径，FDT/TAP/identity 必须全 0）。
    if fdt_addr != 0 || tap_addr != 0 || tvm_identity_addr != 0 {
        crate::println!(
            "COVH: promote_to_tvm 保留参数非零（a0={:#x} a1={:#x} a3={:#x}）",
            fdt_addr,
            tap_addr,
            tvm_identity_addr
        );
        return (SBI_ERR_INVALID_PARAM, 0);
    }

    // 2. 校验调用 hart 的 hgatp.MODE（只接受 Bare=0 或 Sv39x4=8）。
    let hgatp: usize;
    // SAFETY: `hgatp` 是 H 扩展寄存器，启动期 `init::report` 已验证 H 扩展存在。
    unsafe { core::arch::asm!("csrr {}, hgatp", out(reg) hgatp, options(nomem, nostack)) };
    let hgatp_mode = hgatp >> 60;
    if hgatp_mode != 0 && hgatp_mode != 8 {
        crate::println!(
            "COVH: promote_to_tvm 不支持的宿主 hgatp.MODE={}",
            hgatp_mode
        );
        return (SBI_ERR_INVALID_PARAM, 0);
    }

    // 3. 校验描述符指针：8 字节对齐、不跨 4 KiB 页、整块落在宿主 RAM 内。
    if !desc_addr.is_multiple_of(8) || (desc_addr & (PAGE_SIZE - 1)) + size_of::<TvmDesc>() > PAGE_SIZE
    {
        crate::println!(
            "COVH: promote_to_tvm 描述符未 8 字节对齐或跨页（a4={:#x}）",
            desc_addr
        );
        return (SBI_ERR_INVALID_PARAM, 0);
    }
    let host_ram = pmp::host_ram_range();
    if !range_in_host_ram(desc_addr, size_of::<TvmDesc>(), &host_ram) {
        crate::println!(
            "COVH: promote_to_tvm 描述符不在宿主 RAM [{:#x}, {:#x})（a4={:#x}）",
            host_ram.start,
            host_ram.end,
            desc_addr
        );
        return (SBI_ERR_INVALID_ADDRESS, 0);
    }

    // 4. 一次性把描述符拷入 TSM 私有栈副本（防多 hart TOCTOU），随即关回宿主 RAM 开关。
    let desc = {
        let _guard = HostRamGuard::enter();
        // SAFETY: 已校验 `desc_addr` 8 字节对齐、不跨页、整块 104 字节位于 `host_ram_range()` 内，
        // 且 `HostRamGuard` 在本次读取期间临时放行 M-mode 读宿主 RAM。
        unsafe { (desc_addr as *const TvmDesc).read_volatile() }
    };

    // 5. 校验描述符头部字段与参数一致性。
    let region_count = desc.region_count as usize;
    if desc.magic != TVM_DESC_MAGIC
        || desc.version != TVM_DESC_VERSION
        || desc.entry_gpa as usize != entry_sepc
        || desc.hart_count != 1
        || desc.flags != 0
        || region_count == 0
        || region_count > MAX_REGIONS
    {
        crate::println!(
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

    // 6. 校验 exit_block：8 字节对齐且 64 字节完整落在宿主 RAM 内。
    let exit_block = desc.exit_block as usize;
    if !exit_block.is_multiple_of(8) || !range_in_host_ram(exit_block, EXIT_BLOCK_SIZE, &host_ram) {
        crate::println!(
            "COVH: promote_to_tvm exit_block 非法（{:#x}，不在宿主 RAM 或未对齐）",
            exit_block
        );
        return (SBI_ERR_INVALID_ADDRESS, 0);
    }

    // 7. 校验每个 region：非空、页对齐、不溢出、落在宿主 RAM 且 <= Sv39x4 MAX_GPA、两两不重叠，
    //    同时确认 entry_sepc 落在某个已声明 region 内。
    let mut entry_covered = false;
    for i in 0..region_count {
        let gpa = desc.regions[i].gpa as usize;
        let size = desc.regions[i].size as usize;
        if size == 0
            || !gpa.is_multiple_of(PAGE_SIZE)
            || !size.is_multiple_of(PAGE_SIZE)
            || !range_in_host_ram(gpa, size, &host_ram)
        {
            crate::println!(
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
            crate::println!(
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
                crate::println!(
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
        crate::println!(
            "COVH: promote_to_tvm entry_gpa={:#x} 未落在任何 region 内或未 2 字节对齐",
            entry_sepc
        );
        return (SBI_ERR_INVALID_PARAM, 0);
    }

    // 8. 预留 TVM 槽位与 ID（槽位满返回 OUT_OF_MEMORY）。
    let id = match tvm::reserve_id() {
        Ok(id) => id,
        Err(TvmError::TableFull) => {
            crate::println!(
                "COVH: promote_to_tvm TVM 注册表已满（MAX_TVMS={}）",
                tvm::MAX_TVMS
            );
            return (SBI_ERR_OUT_OF_MEMORY, 0);
        }
        Err(_) => return (SBI_ERR_FAILED, 0),
    };

    // 9. 执行池分配、数据拷贝与 G-stage 建树；任何一步失败一律触发全量回滚（不变量 I5）。
    match build_tvm(id, &desc) {
        Ok(tvm) => {
            let hgatp = tvm.hgatp();
            let data_pages = tvm.data_pages();
            let table_pages = tvm.table_pages();
            let total_pages = tvm.total_pages();
            tvm::commit(tvm);
            crate::println!(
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
            tvm::abort_reserve(id);
            if pool::allocated_by(id) != 0 {
                crate::println!(
                    "\x1b[31m!! COVH: promote 回滚后仍有残留页（id={}）\x1b[0m",
                    id.get()
                );
                crate::halt();
            }
            crate::println!(
                "COVH: promote_to_tvm 失败（err={:#x}），已回滚释放 {} 页（id={}）",
                err,
                reclaimed,
                id.get()
            );
            (err, 0)
        }
    }
}

/// 在已预留 `id` 的前提下构建 TVM：建 Sv39x4 根表 → 分配并拷贝全部 region → 映射数据页与 UART → 自检。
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

        // 超过整池容量的合法宿主 RAM 区间按 OOM 返回（pool::alloc_pages 会把 count > pool_pages 记为 InvalidRequest）。
        if pages > pool_capacity {
            return Err(SBI_ERR_OUT_OF_MEMORY);
        }

        let range = pool::alloc_pages(id, pages, Kind::Data).map_err(page_to_sbi_err)?;
        let hpa = range.address();

        // 逐字拷贝宿主内存到新分配的机密数据页；不回清宿主原页（见 ABI 草案 §9 第 5 条）。
        copy_region_from_host(gpa, hpa, size);

        // 在 G-stage 树中按 identity GPA 建立机密叶子映射（并同步置 pool MAPPED 标志）。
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

    // v0 调试便利：1:1 穿透映射 QEMU virt UART0（0x1000_0000，无执行权 X=0），供 cassius 直接打印。
    gstage
        .map_mmio_page(QEMU_VIRT_UART0, QEMU_VIRT_UART0)
        .map_err(gstage_to_sbi_err)?;

    // 提交前独立软件 walk 与页池账本对账（不变量 I3/I4 前置保障）。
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

/// 将宿主 RAM 中已校验的 `[src_gpa, src_gpa + size)` 拷入机密页池 `[dst_hpa, dst_hpa + size)`。
fn copy_region_from_host(src_gpa: usize, dst_hpa: usize, size: usize) {
    let _guard = HostRamGuard::enter();
    let words = size / size_of::<u64>();
    let src = src_gpa as *const u64;
    let dst = dst_hpa as *mut u64;
    // SAFETY:
    // - `src_gpa` 与 `size` 经调用方校验为 4 KiB 页对齐且完整落在 `host_ram_range()` 内，
    //   `HostRamGuard` 在拷贝期间临时放行 M-mode 读宿主 RAM；
    // - `dst_hpa` 为刚从机密页池分配并归属本 TVM 的连续页（池条目为 OFF，M-mode 可写）；
    // - 宿主 RAM（< conf_start）与机密页池（>= pool_start）物理地址完全不相交。
    unsafe {
        for i in 0..words {
            dst.add(i).write_volatile(src.add(i).read_volatile());
        }
    }
}

/// FID 8：销毁 TVM 并回收其名下全部机密池页（`covh_destroy_tvm`）。
fn destroy_tvm(raw_id: usize) -> (usize, usize) {
    match tvm::destroy(raw_id) {
        Ok(freed) => {
            // 不变量 I3：销毁后该 owner 名下页数必须严格归零。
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
            crate::println!(
                "COVH: destroy_tvm 成功 → tvm_id={} 回收 {} 页（池当前已分配 {} 页）",
                raw_id,
                freed,
                pool::allocated()
            );
            (SBI_SUCCESS, 0)
        }
        Err(TvmError::NotFound) => {
            crate::println!("COVH: destroy_tvm 无效的 tvm_id={}", raw_id);
            (SBI_ERR_INVALID_PARAM, 0)
        }
        Err(TvmError::Busy) => {
            crate::println!("COVH: destroy_tvm 拒绝销毁运行中的 TVM（tvm_id={}）", raw_id);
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
