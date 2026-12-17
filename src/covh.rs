// SPDX-License-Identifier: Apache-2.0

//! COVH：宿主（HS）→ TSM 的调用面。
//!
//! 形状见 `docs/covh-covg-abi-v0.md`。v0 只实现单步创建路径里的少数几条，**其余一律返回
//! `NOT_SUPPORTED`**（而不是"FID 不存在"——让宿主能探测到"这个 TSM 只做单步"）。
//!
//! 这一版只做 FID 0（`get_tsm_info`）：它是宿主判断"TSM 支持什么"的入口，也是检验
//! "TSM 能不能安全地写宿主内存"的最小用例。

use crate::hart::TrapFrame;
use crate::pmp;

/// COVH 的扩展号（ASCII "COVH"）。
pub const EXT_COVH: usize = 0x434f_5648;

// 标准 SBI 错误码（负值按 `usize` 表示）。
pub const SBI_SUCCESS: usize = 0;
pub const SBI_ERR_NOT_SUPPORTED: usize = usize::MAX - 1; // -2
pub const SBI_ERR_INVALID_PARAM: usize = usize::MAX - 2; // -3
pub const SBI_ERR_INVALID_ADDRESS: usize = usize::MAX - 4; // -5

/// `covh_get_tsm_info`。
const FID_GET_TSM_INFO: usize = 0;

/// `tsm_state`：规范里 READY = 2（`sbi_cove.adoc` 的 `enum tsm_state`）。
const TSM_STATE_READY: u32 = 2;
/// 实现号（自定义）：ASCII "ATF1"。
const TSM_IMPL_ID: u32 = 0x4154_4631;
/// 版本：`major << 16 | minor`。
const TSM_VERSION: u32 = 0x0001_0000;

/// `struct tsm_info` 的长度（12 个 32 位字段）。
const TSM_INFO_LEN: usize = 48;

/// 处理一条 `ecall from HS`（`a7` = COVH）。返回 0 = 恢复后 `mret`，1 = 停机。
pub fn handle(frame: &mut TrapFrame) -> usize {
    let fid = frame.regs[16]; // a6
    let (error, value) = match fid {
        FID_GET_TSM_INFO => get_tsm_info(frame.regs[10], frame.regs[11]),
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
    let Some(last) = address.checked_add(TSM_INFO_LEN - 1) else {
        crate::println!("COVH: get_tsm_info 缓冲区地址溢出（{:#x}）", address);
        return (SBI_ERR_INVALID_ADDRESS, 0);
    };
    if !host_ram.contains(&address) || !host_ram.contains(&last) {
        crate::println!(
            "COVH: get_tsm_info 缓冲区不在宿主 RAM [{:#x}, {:#x})（{:#x}）",
            host_ram.start,
            host_ram.end,
            address
        );
        return (SBI_ERR_INVALID_ADDRESS, 0);
    }

    // 宿主 RAM 平时对 M 关闭（Smepmp 下没有"M 与 S/U 同时 RWX"），写之前临时打开。
    pmp::open_host_ram_for_tsm();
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
    pmp::close_host_ram();

    crate::println!("COVH: get_tsm_info → 往宿主 {:#x} 写了 48 字节", address);
    (SBI_SUCCESS, TSM_INFO_LEN)
}
