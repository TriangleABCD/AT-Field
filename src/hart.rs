// SPDX-License-Identifier: Apache-2.0

//! 每-hart 的状态与栈：② 段的唯一使用方。
//!
//! 布局由 `linker.ld` 决定，`start.S` 与这里必须一致：
//!
//! ```text
//! slot_base = hart_area_start + hart_id * hart_stride
//!   slot_base + 0x0000 .. +0x8000   栈（向下生长；sp 初值 = +0x8000）
//!   slot_base + 0x8000 .. +0x9000   Hart 状态（tp 指向 +0x8000）
//! ```
//!
//! **`tp` 只在 AT Field 运行期间指向本 hart 的状态**，返回固件前 `start.S` 会还原
//! 调用者的 `tp`。所以：
//!
//! - 普通代码里取本 hart 状态：读 `tp`（[`current`]）；
//! - **trap 入口不能用 `tp`**（被打断的可能是 S 模式软件，`tp` 是它的值），
//!   要用 [`at`] —— 读 `mhartid` 再按步长索引。
//!
//! 每个 hart 的格子由**该 hart 自己**初始化（[`init`]），primary 不碰别人的格子；
//! 这样不需要跨 hart 的初始化顺序假设。

use crate::layout;

/// 最多支持的 hart 数。与 `linker.ld` 的 `_hart_capacity` 必须一致。
pub const HART_CAPACITY: usize = 8;

/// 每 hart 栈大小。与 `linker.ld` 的 `_stack_per_hart` 必须一致（脚本里有 ASSERT）。
pub const STACK_PER_HART: usize = 0x8000;

/// 状态结构最前面留给"调用者上下文"的字数：ra/sp/gp/s0/tp。
///
/// `start.S` 在进 Rust 之前写它、在返回之前读它；[`init`] **不得覆盖**这一段。
const SAVED_CONTEXT_WORDS: usize = 5;

/// 本 hart 的身份。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    /// 固件选出的 boot hart（跑全局初始化）。
    Primary,
    /// 其余 hart（只做 per-hart 初始化）。
    Secondary,
}

/// 每个 hart 一份的运行时状态。
///
/// 放在 ② 段的固定位置（NOLOAD，不进镜像），所以**没有任何初值**——[`init`] 必须
/// 把除 `saved` 之外的字段全部写一遍。
#[repr(C)]
pub struct Hart {
    /// 调用者上下文：`start.S` 写，Rust 只读。**必须是第一个字段。**
    saved: [usize; SAVED_CONTEXT_WORDS],
    hart_id: usize,
    role: Role,
    stack_low: usize,
    stack_high: usize,
    /// trap 现场。`mscratch` 指向它（每 hart 一份，`trap.S` 直接按偏移写）。
    trap: TrapFrame,
}

/// 一条 trap 的完整现场。**布局与 `trap.S` 的硬编码偏移绑定**（见下面的断言）。
///
/// 为什么放在每-hart 状态区而不是栈上：trap 入口进来时 `sp` 是出事上下文的栈，
/// 不能用来存现场；而换栈需要先知道"我们自己的地址"，这又必须不破坏任何 GPR。
/// `mscratch` 就是解决这个先有鸡还是先有蛋的唯一手段（固件已把它让给 TSM）。
#[repr(C)]
pub struct TrapFrame {
    /// `x0..x31`。`x0` 槽位保留不用，这样下标就等于寄存器号。
    pub regs: [usize; 32],
    /// 出事的那条指令。
    pub mepc: usize,
    /// 原始 `mcause`（含最高位的"是否中断"）。
    pub mcause: usize,
    /// 附属信息：出错地址 / 非法指令字 / 陷入原因。
    pub mtval: usize,
    /// 出事时的 `mstatus`（来源就从这里的 `MPP`/`MPV` 读）。
    pub mstatus: usize,
    /// 重入深度：0 = 正常；非 0 说明在 handler 里又 trap 了（直接停机）。
    pub depth: usize,
}

// `trap.S` 里的偏移是常量，改结构必须两边一起改——在这里绑死。
const _: () = {
    assert!(core::mem::offset_of!(Hart, trap) == 72);
    assert!(core::mem::size_of::<Hart>() <= 0x1000);
    assert!(core::mem::offset_of!(TrapFrame, mepc) == 256);
    assert!(core::mem::offset_of!(TrapFrame, mcause) == 264);
    assert!(core::mem::offset_of!(TrapFrame, mtval) == 272);
    assert!(core::mem::offset_of!(TrapFrame, mstatus) == 280);
    assert!(core::mem::offset_of!(TrapFrame, depth) == 288);
};

/// 第 `hart_id` 格的基址（栈底）。
pub fn slot_base(hart_id: usize) -> usize {
    layout::hart_area_start() + hart_id * layout::hart_stride()
}

/// 第 `hart_id` 格的状态结构地址（= 该格栈顶 = `tp` 的值）。
pub fn slot_state(hart_id: usize) -> usize {
    slot_base(hart_id) + STACK_PER_HART
}

/// 按 hartid 取状态指针。**trap 入口用它**（不依赖 `tp`）。
///
/// 返回裸指针而不是引用：同一份状态不该同时被多个 `&mut` 持有，调用方自己保证
/// "只有本 hart 访问自己的格子"。等真正需要跨 hart 读字段时，再改成原子字段。
pub fn at(hart_id: usize) -> *mut Hart {
    if hart_id >= HART_CAPACITY {
        // 论文项目不做恢复：越界就是配置错了，停下比继续安全。
        crate::halt();
    }
    slot_state(hart_id) as *mut Hart
}

/// 本 hart 的状态（`start.S` 已把 `tp` 指好）。
pub fn current() -> *mut Hart {
    let tp: usize;
    // SAFETY: `tp` 是保留寄存器（线程指针），LLVM 不会拿它做通用分配；
    // AT Field 期间它由 start.S 设成本 hart 的状态地址。
    unsafe { core::arch::asm!("mv {}, tp", out(reg) tp, options(nomem, nostack)) };
    tp as *mut Hart
}

/// 本 hart 的 hartid。
pub fn current_id() -> usize {
    let id: usize;
    // SAFETY: `mhartid` 是 M 模式只读 CSR。
    unsafe { core::arch::asm!("csrr {}, mhartid", out(reg) id, options(nomem, nostack)) };
    id
}

/// 初始化本 hart 的格子。`start.S` 已经把调用者上下文写进最前面 5 个字，
/// 这里**只写其余字段**。
pub fn init(hart_id: usize, role: Role) {
    let hart = at(hart_id);
    let low = slot_base(hart_id);
    // SAFETY: `hart` 指向本 hart 自己那一格；此刻没有别人在并发访问它
    // （固件保证 secondary 在 boot hart 完成 primary 之后才进来，而每格只由
    // 本 hart 写）。`saved` 字段不动——它是 start.S 写的调用者上下文。
    unsafe {
        (*hart).hart_id = hart_id;
        (*hart).role = role;
        (*hart).stack_low = low;
        (*hart).stack_high = low + STACK_PER_HART;
        // 状态区是 NOLOAD，上电内容不确定；现场区必须从"干净"开始。
        core::ptr::write_bytes(core::ptr::addr_of_mut!((*hart).trap), 0, 1);
    }
}

/// 第 `hart_id` 个 hart 的 trap frame 地址（`trap.S` 把它写进 `mscratch`）。
pub fn trap_frame(hart_id: usize) -> *mut TrapFrame {
    // SAFETY: `at()` 给出本 hart 自己那一格；调用方是同一个 hart（启动期或
    // trap 入口），不会与别人并发写这一格。
    unsafe { core::ptr::addr_of_mut!((*at(hart_id)).trap) }
}

/// 本 hart 的身份（从 `tp` 读）。trap 分派（后续步骤）会用它区分来源。
#[allow(dead_code)]
pub fn role() -> Role {
    // SAFETY: `current()` 返回本 hart 自己的格子。
    unsafe { (*current()).role }
}

/// 本 hart 的栈区间 `[low, high)`（从 `tp` 读）。
pub fn stack_bounds() -> (usize, usize) {
    // SAFETY: 同上。
    unsafe {
        let hart = current();
        ((*hart).stack_low, (*hart).stack_high)
    }
}

/// `tp` 是否已经指向本 hart 的格子（`start.S` 设对了就为真）。
///
/// 用来在启动期做一次自检：`tp == slot_state(mhartid)`。
pub fn tp_is_bound() -> bool {
    let tp: usize;
    // SAFETY: 只读 `tp`。
    unsafe { core::arch::asm!("mv {}, tp", out(reg) tp, options(nomem, nostack)) };
    tp == slot_state(current_id())
}
