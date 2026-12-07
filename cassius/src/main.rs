// SPDX-License-Identifier: Apache-2.0

//! Cassius — **TVM 侧的测试负载**。
//!
//! 名字取自《新世纪福音战士》的**卡西乌斯之枪**：与 `longinus`（宿主侧的枪）成对，
//! 是"另一根枪"——从 guest 侧去验 AT Field 的承诺。
//!
//! # 它将来是什么
//!
//! 一个由 AT Field **单步创建**（`covh_promote_to_tvm`）出来的 TVM 里的负载：
//! 内存由 TSM 从机密池分配并拷贝，G-stage 由 TSM 建，宿主看不到它的页。入口地址
//! 就是链接地址 `0x9000_0000`（identity 映射，见 `cassius.lds`）。
//!
//! # 现在是什么
//!
//! **骨架**：`promote` / `run_tvm_vcpu` 还没接线，所以它目前只能被"人工跳进来"
//! 冒烟（验证 gp/sp/.bss/UART 与链接布局）。真正被 TSM 启动要等 COVH 那条路径。
//!
//! # 以后的检查项（写在这里免得忘）
//!
//! 1. 自己能读写自己的页（G-stage 映射正确）；
//! 2. 访问没有映射的 GPA → guest 页错误，应当作为 exit 交给宿主（`kind = 2`）；
//! 3. `COVG` 调用能到 TSM 并拿到返回（现在一律 `NOT_SUPPORTED`）；
//! 4. 死循环时被定时器抢占（`kind = 3`），宿主能拿回 CPU；
//! 5. 宿主看不见自己的页（这条要靠宿主侧检查，不是这里）。

#![no_std]
#![no_main]

mod uart;

use core::arch::global_asm;
use core::panic::PanicInfo;

// 入口：设 gp / 清 CSR 与 .bss / 设 sp，然后 call rust_main。
global_asm!(include_str!("start.S"));

/// 链接地址：也是宿主将来在 promote 描述符里填的 `regions[0].gpa`。
pub const LINK_ADDRESS: usize = 0x9000_0000;

/// 入口：由 `start.S` 调用（`a0` = hartid，`a1` = 保留）。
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
        // SAFETY: 纯空闲等待，无内存副作用。
        unsafe { core::arch::asm!("wfi", options(nomem, nostack)) }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    crate::println!("[cassius] panic: {:?}", info);
    halt()
}
