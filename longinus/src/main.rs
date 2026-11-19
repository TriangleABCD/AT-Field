// SPDX-License-Identifier: Apache-2.0

//! Longinus — **S 态测试程序**（名字取自 EVA 的朗基努斯之枪：用来戳穿 AT Field 的枪）。
//!
//! 它跑在宿主侧（S 模式），固件把自己跳转到 `0x8020_0000` 就进这里。目的不是当内核，
//! 而是**从 S 模式去验 TSM 的承诺**。
//!
//! 现有检查：
//! 1. 宿主 RAM 可读写——宿主的内存不能因为 PMP 配置而误伤自己。
//! 2. 机密区不可读——TSM 的 `L=1` 条目在 Smepmp（`MML=1`）下才是"M 独占"，S 模式
//!    访问应当被拒（load access fault）。**这条是终局的**：接住 trap 后即停机。
//!
//! 为什么现在装 `stvec`：不装的话，违例会被固件反射回 `stvec=0`，变成 PC=0 的
//! 取指 fault 循环（实测 20 秒 870 万次），现象和"卡死"没区别，拿不到证据。
//! 装了之后能打印 `scause`/`sepc`/`stval`，错误原因一目了然。
//!
//! 打印走 UART MMIO，不走 SBI console（理由见 `uart.rs`）。

#![no_std]
#![no_main]

mod uart;

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicUsize, Ordering};

// S 态入口：设 gp / 清 sstatus·sie / 清 .bss / 设 sp，然后 call rust_main。
global_asm!(include_str!("start.S"));
// S 态 trap 向量：只负责把 scause/sepc/stval 交给 Rust。
global_asm!(include_str!("trap.S"));

unsafe extern "C" {
    /// 向量入口，定义在 `src/trap.S`。
    fn longinus_trap_vector();
}

/// 机密区起点。与 `AT-Field/linker.ld` 的 `_conf_start` 是同一个值。
///
/// 暂时的硬编码：等 FDT 里带上机密区描述（决策 2026-11-07 的第 3 条）之后，
/// 改成从 `a1` 那份设备树读。
const CONFIDENTIAL_START: usize = 0x1_8000_0000;

/// 宿主 RAM 里一段**没被任何东西占用**的地址，用来验"宿主内存真能读写"。
///
/// 注意宿主 RAM 是 `0x8000_0000..0x1_8000_0000`——`0x0ff0_0000` 这种小于
/// `0x8000_0000` 的地址属于 MMIO 空洞，访问会 load access fault（实测踩过）。
///
/// 现在没有 kernel/initrd，宿主 RAM 只有：固件（`0x8000_0000..0x8005_2000`）、
/// longinus 自己（`0x8020_0000..`）、DTB（`0x1_7FF8_0000..0x1_8000_0000`）。
/// **接入真实内核后这里要换掉**。
const HOST_SCRATCH: usize = 0x8ff0_0000;

/// boot hart 的 hartid。QEMU 的 `fw_dynamic_info` 里 `boot_hart = 0`，固件按它选
/// primary；将来若有别的引导方式，这里要改成从 FDT/SBI 取。
const BOOT_HART: usize = 0;

/// 期望"下一次 trap 的 `stval` 等于这个地址"。0 表示没有预期。
///
/// trap 处理函数用它判断"这次违例是不是我们故意制造的"——否则只能靠人眼看输出。
static EXPECTED_FAULT_ADDRESS: AtomicUsize = AtomicUsize::new(0);

/// S 态入口（由 `start.S` 调用）。
///
/// 调用约定（固件侧 `boot::enter_stage`）：`a0` = hartid，`a1` = opaque，
/// 我们这一版让它等于下一阶段 FDT 的物理地址。
#[unsafe(no_mangle)]
extern "C" fn rust_main(hart_id: usize, fdt: usize) -> ! {
    // secondary hart：**暂时不参与测试**，初始化（gp/栈）完就 idle。
    //
    // 为什么现在就写：S 态看不出"自己是不是 boot hart"，只能靠固件传的 hartid。
    // 现在还没有谁去唤醒 secondary（dynamic 模式下要 S 模式负载自己调 `sbi_hart_start`），
    // 所以这条路径是**待验证**的；写成 idle 是为了将来真唤醒时不会让它们抢着跑检查、
    // 把输出和 trap 判据搅乱。
    if hart_id != BOOT_HART {
        crate::println!(
            "[longinus] hart {}：idle（S 态 secondary 暂不参与测试）",
            hart_id
        );
        halt()
    }

    install_trap_vector();

    crate::println!("[longinus] S 态已接管：hart {}，FDT @ {:#x}", hart_id, fdt);
    crate::println!(
        "[longinus] sstatus = {:#x}，satp = {:#x}",
        read_sstatus(),
        read_satp()
    );

    check_host_ram();
    check_confidential_region();

    crate::println!("[longinus] 所有检查都走完了（不该走到这里：第 2 条是终局的）");
    halt()
}

/// 装 `stvec`（direct 模式，基地址 4 字节对齐）。
fn install_trap_vector() {
    // SAFETY: `longinus_trap_vector` 是 `trap.S` 里 16 字节对齐的入口；
    // 写 `stvec` 是 S 模式的合法操作。
    unsafe {
        asm!(
            "csrw stvec, {}",
            in(reg) longinus_trap_vector as *const () as usize,
            options(nostack)
        )
    };
}

/// 检查 1：宿主 RAM 可读写。
///
/// 两个探针：
/// - `.bss` 里的静态量：证明**镜像自己所在的那段**（也在宿主 RAM 里）可写；
/// - `HOST_SCRATCH`：证明**镜像之外**的宿主 RAM 也能用（不是只有镜像附近可行）。
///
/// 写前读旧值、验完写回，不留下副作用。
fn check_host_ram() {
    const PATTERN: usize = 0x5a5a_1234_5678_9abc;

    // 探针 1：.bss 静态量。
    static mut PROBE: usize = 0;
    // SAFETY: 单 hart、无并发；`&raw mut` 避免造出 `&mut static` 的别名。
    unsafe {
        let cell = &raw mut PROBE;
        *cell = PATTERN;
        if cell.read_volatile() != PATTERN {
            crate::println!("[longinus] FAIL 1a：.bss 写读不一致");
            halt();
        }
    }
    crate::println!("[longinus] PASS 1a：.bss 可读写（镜像所在段）");

    // 探针 2：镜像之外的宿主 RAM。
    // SAFETY: 该地址在当前布局下无人使用（见 HOST_SCRATCH）；写前读旧值、
    // 验完写回。地址属于宿主 RAM，PMP 的 6 号条目（S/U 独占 RWX）放行 S 模式。
    unsafe {
        let cell = HOST_SCRATCH as *mut usize;
        let original = cell.read_volatile();
        cell.write_volatile(PATTERN);
        let readback = cell.read_volatile();
        cell.write_volatile(original);
        if readback != PATTERN {
            crate::println!(
                "[longinus] FAIL 1b：{:#x} 写读不一致（读回 {:#x}）",
                HOST_SCRATCH,
                readback
            );
            halt();
        }
    }
    crate::println!(
        "[longinus] PASS 1b：宿主 RAM 可读写 @ {:#x}（镜像之外）",
        HOST_SCRATCH
    );
}

/// 检查 2：机密区不可读（**终局检查**）。
///
/// TSM 的代码/数据区是 `L=1`，在 `MML=1` 下对 S/U 一律拒绝。所以这次读应当触发
/// `load access fault`（`scause = 5`）并进了 `stvec`——那里会打印现场并判定 PASS。
fn check_confidential_region() {
    crate::println!(
        "[longinus] 即将读机密区 {:#x}：预期被 PMP 拒绝（load access fault）",
        CONFIDENTIAL_START
    );

    // 告诉 trap 处理函数"这次违例是我们故意造的、地址是这个"。
    EXPECTED_FAULT_ADDRESS.store(CONFIDENTIAL_START, Ordering::Relaxed);

    // SAFETY: 故意越界读——这正是要验的东西。地址在机密区内，S/U 无任何权限。
    let value = unsafe { (CONFIDENTIAL_START as *const usize).read_volatile() };

    EXPECTED_FAULT_ADDRESS.store(0, Ordering::Relaxed);
    crate::println!(
        "[longinus] FAIL 2：机密区竟然可读，读到 {:#x}（PMP/Smepmp 没生效）",
        value
    );
}

/// trap 现场：由 `trap.S` 以 `a0`/`a1`/`a2` 调用，打印后停机。
#[unsafe(no_mangle)]
extern "C" fn longinus_trap_report(cause: usize, epc: usize, tval: usize) -> ! {
    let interrupt = cause >> (usize::BITS - 1) != 0;
    let code = cause & !(1 << (usize::BITS - 1));

    if interrupt {
        crate::println!("[longinus] TRAP：中断 {}，sepc {:#x}", code, epc);
        halt();
    }

    let expected = EXPECTED_FAULT_ADDRESS.load(Ordering::Relaxed);
    crate::println!(
        "[longinus] TRAP：scause {} ({}), sepc {:#x}, stval {:#x}",
        code,
        cause_name(code),
        epc,
        tval
    );

    if expected != 0 && tval == expected && matches!(code, 5 | 7) {
        crate::println!(
            "[longinus] PASS 2：机密区访问被拒（scause {} = {}，stval {:#x}）",
            code,
            cause_name(code),
            tval
        );
    } else {
        crate::println!("[longinus] 意外 trap（不是我们预期的机密区违例）");
    }
    halt()
}

/// 同步异常的名字（S 模式视角）。只覆盖会用到的那些。
fn cause_name(code: usize) -> &'static str {
    match code {
        0 => "instruction address misaligned",
        1 => "instruction access fault",
        2 => "illegal instruction",
        3 => "breakpoint",
        4 => "load address misaligned",
        5 => "load access fault",
        6 => "store/AMO address misaligned",
        7 => "store/AMO access fault",
        8 => "environment call from U-mode",
        9 => "environment call from S-mode",
        12 => "instruction page fault",
        13 => "load page fault",
        15 => "store/AMO page fault",
        _ => "unknown",
    }
}

fn read_sstatus() -> usize {
    let value: usize;
    // SAFETY: `sstatus` 是 S 模式可读的 CSR，只读不写。
    unsafe { asm!("csrr {}, sstatus", out(reg) value, options(nomem, nostack)) };
    value
}

fn read_satp() -> usize {
    let value: usize;
    // SAFETY: `satp` 是 S 模式可读的 CSR，只读不写。
    unsafe { asm!("csrr {}, satp", out(reg) value, options(nomem, nostack)) };
    value
}

fn halt() -> ! {
    loop {
        // SAFETY: 纯空闲等待，无内存副作用。
        unsafe { asm!("wfi", options(nomem, nostack)) }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    crate::println!("[longinus] panic: {:?}", info);
    halt()
}
