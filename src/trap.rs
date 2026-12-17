// SPDX-License-Identifier: Apache-2.0

//! M 模式 trap 的接管与分派。
//!
//! # 这一版做到哪
//!
//! **接管 + 分类 + 打印 + 少数几条能直接处理的**。SBI 转发还没接（决策见
//! `docs/decisions/2026-12-04-trap-takeover-v0.md`），所以除白名单之外一律停机，
//! 而不是假装能转发。
//!
//! # 分类的两条轴
//!
//! - **来源**：`mstatus.MPP`（特权级）+ `mstatus.MPV`（虚拟化态）。注意 `mcause`
//!   里没有来源信息：VS 在特权级上就是 S，只能靠 `MPV` 区分；`mtval` 是 VA 还是
//!   GPA 看 `mstatus.GVA`。
//! - **语义**：见 [`Semantics`]。判据是"处理它需要什么"（机密状态 / M 独占 CSR /
//!   给对端一个虚拟化视图），不是"谁触发的"。
//!
//! # 白名单（v0）
//!
//! | trap | 处理 |
//! | --- | --- |
//! | 来源 = M | 停机 + 全量现场（TSM 自己的 bug，不转发） |
//! | `ecall from S`，EID = COVH | 打印 + 返回"未实现"（COVH 的 ABI 还没定） |
//! | `ecall from VS` | 同上（COVG） |
//! | `ecall from S`，其它 EID | 打印 + 返回 `SBI_ERR_NOT_SUPPORTED`（转发还没接） |
//! | 5/7 且 `mtval` 落在机密区 | 记一次拒绝，按普通 fault 注入回 S |
//! | 其余 | 打印 + 停机（"还没有转发"） |

use core::arch::asm;

use crate::hart::{self, TrapFrame};
use crate::{halt, layout};

// `mtvec` 的入口，定义在 `src/trap.S`。
unsafe extern "C" {
    /// 4 字节对齐的 `.text` 入口（direct 模式的 `mtvec`）。
    fn atfield_trap_vector();
}

/// COVG 的扩展号（ASCII "COVG"）。COVH 的常量在 `covh` 模块里（那边才是它的归属）。
const EID_COVG: usize = 0x434f_5647;

/// 固件原来的 `mtvec`（接管前的值）。转发期间临时切回去。
///
/// 为什么需要：固件在处理我们的转发时会**故意**读可能不存在的 CSR 来探测能力
/// （`fwft.rs` 的 `menvcfg` 一类），它靠自己的 `recovery::find_fixup()` 从这种
/// M 来源 fault 里恢复。那个恢复路径只有"fault 进入固件自己的 trap entry"时才成立，
/// 而 entry 的地址就是它接管前的 `mtvec`。所以转发期间把向量临时还给它——
/// 这也正是它原本的嵌套语义（`runtime_stack = 0` 那条分支）。
static FIRMWARE_MTVEC: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// 固件给的 trap 转发入口（入口 `a3`）。0 = 还没拿到。
static FOREIGN_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// 记录固件给的转发入口。每个 hart 进来都会调一次，值必须一致。
pub fn set_foreign_hook(hook: usize) {
    let previous = FOREIGN_HOOK.swap(hook, core::sync::atomic::Ordering::AcqRel);
    if previous != 0 && previous != hook {
        crate::println!(
            "\x1b[31m!! TRAP: 固件给的转发入口不一致（{:#x} vs {:#x}）\x1b[0m",
            previous,
            hook
        );
        halt();
    }
}

/// `SBI_ERR_NOT_SUPPORTED`（`-2`）。
const SBI_ERR_NOT_SUPPORTED: usize = usize::MAX - 1;

const MSTATUS_MPP: usize = 0b11 << 11;
const MSTATUS_MPV: usize = 1 << 39;
const MSTATUS_GVA: usize = 1 << 38;

/// trap 的来源。由 `mstatus.MPP` + `mstatus.MPV` 决定。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    /// M 模式：TSM 自己（或它调用的固件）。
    Machine,
    /// HS/S：宿主。
    Supervisor,
    /// U：宿主的用户态。
    User,
    /// VS：TVM（特权级是 S，但 `MPV=1`）。
    Vs,
    /// `MPP=2` 是保留值。
    Reserved,
}

/// 这条 trap 归谁处理。由来源 + cause + `mtval`/EID 判定。
#[derive(Clone, Copy, PartialEq, Eq)]
enum Semantics {
    /// TSM 自己出的事：停机（不转发，转发等于掩盖）。
    TsmFault,
    /// 访问机密区被 PMP 拒绝：记账，然后当普通 fault 注入回 S。
    ConfidentialAccess,
    /// 宿主 → TSM 的 COVH 调用。
    CovhCall,
    /// TVM → TSM 的 COVG 调用。
    CovgCall,
    /// 普通 SBI 调用：转发给固件（SBI 服务都在它那儿）。
    SbiCall,
    /// 交给固件处理：中断、SBI 调用，以及其余低特权级异常
    /// （固件会模拟非对齐/非法指令，或按 `redirect_trap` 把 fault 注入回 S/VS）。
    Foreign,
}

fn source(mstatus: usize) -> Source {
    match (mstatus & MSTATUS_MPP) >> 11 {
        3 => Source::Machine,
        1 => {
            if mstatus & MSTATUS_MPV != 0 {
                Source::Vs
            } else {
                Source::Supervisor
            }
        }
        0 => Source::User,
        _ => Source::Reserved,
    }
}

impl Source {
    fn name(self) -> &'static str {
        match self {
            Source::Machine => "M",
            Source::Supervisor => "HS/S",
            Source::User => "U",
            Source::Vs => "VS",
            Source::Reserved => "保留值",
        }
    }

    /// 是否来自低特权级（可以注入回 S）。
    fn is_lower(self) -> bool {
        matches!(self, Source::Supervisor | Source::User | Source::Vs)
    }
}

impl Semantics {
    fn name(self) -> &'static str {
        match self {
            Semantics::TsmFault => "TSM 自身故障",
            Semantics::ConfidentialAccess => "机密区访问被拒",
            Semantics::CovhCall => "COVH（宿主 → TSM）",
            Semantics::CovgCall => "COVG（TVM → TSM）",
            Semantics::SbiCall => "SBI 调用（转发给固件）",
            Semantics::Foreign => "转发给固件",
        }
    }
}

/// 判定这条 trap 的语义归属（纯函数，便于单测和日志对照）。
fn classify(source: Source, interrupt: bool, code: usize, mtval: usize, eid: usize) -> Semantics {
    if source == Source::Machine {
        return Semantics::TsmFault;
    }
    if interrupt {
        // 中断一律交固件：timer/IPI/external 的簿记都在它那儿。
        return Semantics::Foreign;
    }
    match code {
        // ecall from S：只有 COVH 归 TSM，其余按普通 SBI 转发给固件
        // （禁止 HS 宿主从 S-mode 冒充 TVM 走 COVG 路径）。
        9 => match eid {
            crate::covh::EXT_COVH => Semantics::CovhCall,
            _ => Semantics::SbiCall,
        },
        // ecall from VS：COVG 归 TSM，其余转发处理。
        10 => match eid {
            EID_COVG => Semantics::CovgCall,
            _ => Semantics::Foreign,
        },
        // instruction/load/store access fault 且落在机密区或 ORAM 配置页：PMP 干了它该干的事
        1 | 5 | 7 if in_protected_range(mtval) => Semantics::ConfidentialAccess,
        // 其余低特权级异常一律交固件：它要么模拟，要么按自己的 redirect 规则注入回去。
        // 不认识的 trap 由固件决定 = 与接管前行为一致，不让宿主比之前更差。
        _ => Semantics::Foreign,
    }
}

fn in_protected_range(address: usize) -> bool {
    (layout::conf_start()..layout::conf_end()).contains(&address)
        || (layout::oram_cfg_start()..layout::oram_cfg_end()).contains(&address)
}

/// 接管本 hart 的 `mtvec` 与 `mscratch`（**不归还**，这是永久接管）。
///
/// 顺序：先设 `mscratch`（frame 指针），再设 `mtvec`——万一在两条指令之间来 trap，
/// 向量还没指向我们，行为与接管前一致。
pub fn take_over() {
    let hart_id = hart::current_id();
    let frame = hart::trap_frame(hart_id) as usize;
    let vector = atfield_trap_vector as *const () as usize;

    // SAFETY: 写 `mscratch`/`mtvec` 是 M 模式特权操作；`atfield_trap_vector` 是
    // 4 字节对齐的 `.text` 入口（direct 模式的要求），`frame` 指向本 hart 的
    // 状态区（② 段，PMP 里是 M 独占 RW，常开）。
    let previous: usize;
    unsafe {
        asm!("csrr {}, mtvec", out(reg) previous, options(nomem, nostack));
        asm!("csrw mscratch, {}", in(reg) frame, options(nostack));
        asm!("csrw mtvec, {}", in(reg) vector, options(nostack));
    }
    // 每个 hart 接管前的向量必须一致（都是固件的同一个入口）。
    match FIRMWARE_MTVEC.compare_exchange(
        0,
        previous,
        core::sync::atomic::Ordering::AcqRel,
        core::sync::atomic::Ordering::Acquire,
    ) {
        Ok(_) => {}
        Err(existing) if existing == previous => {}
        Err(existing) => {
            crate::println!(
                "\x1b[31m!! TRAP: 各 hart 接管前的 mtvec 不一致（{:#x} vs {:#x}）\x1b[0m",
                existing,
                previous
            );
            halt();
        }
    }
    crate::println!(
        "TRAP: hart {} 接管 mtvec = {:#x}、mscratch = {:#x}（frame {:#x} 字节）",
        hart_id,
        vector,
        frame,
        core::mem::size_of::<TrapFrame>()
    );

    // COVE 的 COVG 是"TVM → TSM"，所以 `ecall from VS` 必须进入 M 而不是 HS。
    // 控制这件事的是 `medeleg`（M↔HS），不是 `hedeleg`（HS↔VS）——见 `assert_trap_routing`。
    //
    // 11-05 决策写的是"每次切入机密 hart 时重新断言"：`medeleg` 只有我们能写，
    // 但 hypervisor 能写 `hedeleg`/`hideleg`。现在还没有上下文切换，接管时断言一次即为全部。
    assert_trap_routing(hart_id);
}

/// 断言 trap 路由：**`ecall from VS`（cause 10）必须到 M**，`ecall from S`（cause 9，
/// SBI）也必须在 M。
///
/// 这里踩过一个坑，值得写下来：`medeleg` 管的是 **M ↔ HS** 的委派，`hedeleg` 管的是
/// **HS ↔ VS**——规格（`hypervisor.adoc` §"Hypervisor Trap Delegation"）的原话是
/// "`medeleg`/`mideleg` 把 trap 委派给 HS，`hedeleg`/`hideleg` 允许这些 trap 再往下
/// 委派给 VS-mode guest"。所以"让 COVG 到 TSM"要清的是 **`medeleg[10]`**；只清
/// `hedeleg[10]` 挡不住——陷阱会照样进 HS（实测：落在 hypervisor 的 `stvec` 上）。
///
/// 固件当前的 `medeleg` 是"除 9/2/4/5/6/7 之外全委派"，所以 10 位是开的，必须清。
/// `hedeleg[10]` 也顺手清掉：一旦有人把 `medeleg[10]` 又打开，至少让它落到 HS 而不是
/// 悄悄交给 guest 自己处理。
fn assert_trap_routing(hart_id: usize) {
    let medeleg: usize;
    let hedeleg: usize;
    unsafe {
        asm!("csrr {}, medeleg", out(reg) medeleg, options(nomem, nostack));
        asm!("csrr {}, hedeleg", out(reg) hedeleg, options(nomem, nostack));
    }
    let next = medeleg & !((1 << 9) | (1 << 10));
    unsafe {
        asm!("csrw medeleg, {}", in(reg) next, options(nostack));
        asm!("csrw hedeleg, {}", in(reg) hedeleg & !(1 << 10), options(nostack));
    }
    let after: usize;
    unsafe {
        asm!("csrr {}, medeleg", out(reg) after, options(nomem, nostack));
    }
    crate::println!(
        "TRAP: hart {} 断言 medeleg：{:#x} → {:#x}（9=SBI、10=ecall from VS 都归 M）；hedeleg {:#x}",
        hart_id,
        medeleg,
        after,
        hedeleg
    );
    if after & ((1 << 9) | (1 << 10)) != 0 {
        crate::println!(
            "\x1b[31m!! TRAP: medeleg 里的 9/10 位清不掉，SBI 与 COVG 会被 HS 截获\x1b[0m"
        );
        halt();
    }
}

/// 入口汇编调它：分类、打印、必要时处理。返回 0 = 恢复后 `mret`，1 = 停机。
///
/// `no_mangle` 是必须的（汇编按符号名 `call` 过来）。
#[unsafe(no_mangle)]
extern "C" fn atfield_trap_dispatch(frame: &mut TrapFrame) -> usize {
    // 不变量 I2：trap 进 M 的第一条动作立刻关回机密池与 ORAM 窗口，恢复 TSM 对页池的访问权。
    // （普通 HS trap 时池本就处于关闭态，内部仅读一次 pmpcfg2 立即返回，零 sfence.vma 开销。）
    crate::pmp::close_pool_for_tvm();

    let cause = frame.mcause;
    let interrupt = cause >> (usize::BITS - 1) != 0;
    let code = cause & !(1 << (usize::BITS - 1));
    let source = source(frame.mstatus);
    let eid = frame.regs[17]; // a7
    let fault_addr = if !interrupt && code == 1 && frame.mtval == 0 {
        frame.mepc
    } else {
        frame.mtval
    };
    let semantics = classify(source, interrupt, code, fault_addr, eid);

    crate::println!(
        "TRAP: 来源 {}，mcause {}（{}{}），语义 {}，mepc {:#x}，mtval {:#x}{}",
        source.name(),
        code,
        if interrupt { "中断 " } else { "" },
        cause_name(code, interrupt),
        semantics.name(),
        frame.mepc,
        frame.mtval,
        if frame.mstatus & MSTATUS_GVA != 0 {
            "（GVA）"
        } else {
            ""
        }
    );

    match semantics {
        Semantics::TsmFault => {
            dump(frame, source);
            crate::println!("\x1b[31m!! TRAP: M 来源的 trap 不转发，停机\x1b[0m");
            1
        }
        Semantics::ConfidentialAccess => {
            if inject_into_supervisor(frame, code, frame.mtval, source) {
                crate::println!(
                    "TRAP: 机密区访问按普通 fault 注入回 {}（拒绝计数 +1）",
                    if source == Source::User { "U" } else { "S" }
                );
                0
            } else {
                crate::println!(
                    "\x1b[31m!! TRAP: 注入 VS 还没实现（要 vscause/vsepc），停机\x1b[0m"
                );
                1
            }
        }
        Semantics::CovhCall => {
            crate::println!(
                "TRAP: COVH 调用（FID {}，EID {:#x}）→ TSM",
                frame.regs[16],
                eid
            );
            crate::covh::handle(frame)
        }
        Semantics::CovgCall => {
            crate::println!(
                "TRAP: {} 的 EID {:#x} 已到 TSM，但 ABI 还没实现 → 返回 NOT_SUPPORTED",
                semantics.name(),
                eid
            );
            frame.regs[10] = SBI_ERR_NOT_SUPPORTED; // a0
            frame.mepc += 4; // 跳过 ecall
            0
        }
        Semantics::SbiCall => {
            crate::println!("TRAP: SBI 调用 EID {:#x} → 转发给固件", eid);
            forward(frame)
        }
        Semantics::Foreign => forward(frame),
    }
}

/// 入口汇编发现重入（handler 里又 trap）时调它：打印后停机。
#[unsafe(no_mangle)]
extern "C" fn atfield_trap_nested(frame: &TrapFrame) -> ! {
    crate::println!(
        "\x1b[31m!! TRAP: handler 里再次 trap（depth {}），停机\x1b[0m",
        frame.depth
    );
    dump(frame, source(frame.mstatus));
    halt()
}

/// 把 trap 交给固件（调用式转发）：固件构造自己那份现场、走同一条 dispatch，
/// 然后把可能改过的 `epc`/`mstatus` 与全部 GPR 写回来。
fn forward(frame: &mut TrapFrame) -> usize {
    type Foreign =
        unsafe extern "C" fn(usize, usize, usize, usize, *mut usize, *mut usize, *mut usize);

    let hook = FOREIGN_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if hook == 0 {
        crate::println!("\x1b[31m!! TRAP: 固件没有提供转发入口（a3 = 0），停机\x1b[0m");
        return 1;
    }

    let foreign: Foreign = unsafe { core::mem::transmute(hook) };
    let mut epc = frame.mepc;
    let mut status = frame.mstatus;
    let firmware_mtvec = FIRMWARE_MTVEC.load(core::sync::atomic::Ordering::Acquire);
    let our_vector = atfield_trap_vector as *const () as usize;
    // SAFETY: `hook` 来自固件在入口 `a3` 给的地址，签名与
    // `runtime::trap::rustsbi_foreign_trap` 一致；它只读写 `frame.regs` 与两个 out 参数。
    // 期间把 `mtvec` 临时交给固件：它自己的可恢复探测要靠这一点（见 `FIRMWARE_MTVEC`）。
    unsafe {
        if firmware_mtvec != 0 {
            asm!("csrw mtvec, {}", in(reg) firmware_mtvec, options(nostack));
        }
        foreign(
            frame.mcause,
            frame.mepc,
            frame.mtval,
            frame.mstatus,
            frame.regs.as_mut_ptr(),
            &mut epc,
            &mut status,
        );
        asm!("csrw mtvec, {}", in(reg) our_vector, options(nostack));
    }
    frame.mepc = epc;
    frame.mstatus = status;
    crate::println!("TRAP: 已交固件处理（epc 回到 {:#x}）", frame.mepc);
    0
}

/// 把一次 fault 注入回 S：写 `scause/stval/sepc`，`mret` 落到 `stvec`。
///
/// 这是 `trap.rs` 里唯一"真的改语义"的动作，也是宿主能正常跑页错误/访问错误的前提
/// （固件原来在 `redirect_trap()` 里做同一件事）。
fn inject_into_supervisor(
    frame: &mut TrapFrame,
    cause: usize,
    tval: usize,
    source: Source,
) -> bool {
    if !source.is_lower() || source == Source::Vs {
        return false;
    }
    // SAFETY: `scause`/`stval`/`sepc`/`stvec` 都是 S 级 CSR，M 模式可读写；
    // 这里是在为将要进入的 S 模式构造 trap 现场。
    unsafe {
        asm!("csrw scause, {}", in(reg) cause, options(nostack));
        asm!("csrw stval, {}", in(reg) tval, options(nostack));
        asm!("csrw sepc, {}", in(reg) frame.mepc, options(nostack));

        let stvec: usize;
        asm!("csrr {}, stvec", out(reg) stvec, options(nomem, nostack));
        frame.mepc = stvec & !0b11;
    }

    // `sstatus` 是 `mstatus` 的影子视图，且 `trap.S` 在 `mret` 前会执行 `csrw mstatus, frame.mstatus`。
    // 必须直接更新 `frame.mstatus`，否则写硬件 `sstatus` 会被随后覆盖；同时把 MPP 置为 S-mode
    // 并清 MPV，确保 U-mode 触发机密区违例时也会以 S 特权级进入 `stvec`。
    let mut mstatus = frame.mstatus;
    let sie = (mstatus >> 1) & 1;
    mstatus &= !(1 << 1); // SIE = 0
    mstatus = (mstatus & !(1 << 5)) | (sie << 5); // SPIE = 旧 SIE
    mstatus = (mstatus & !(1 << 8)) | if source == Source::User { 0 } else { 1 << 8 }; // SPP
    mstatus = (mstatus & !MSTATUS_MPP) | (1 << 11); // MPP = S-mode
    mstatus &= !MSTATUS_MPV; // MPV = 0
    frame.mstatus = mstatus;
    true
}

/// 打印一份现场（停机路径才用；正常路径只打一行）。
fn dump(frame: &TrapFrame, source: Source) {
    let r = &frame.regs;
    crate::println!(
        "TRAP: 现场（来源 {}）mepc {:#x} mcause {:#x} mtval {:#x} mstatus {:#x}",
        source.name(),
        frame.mepc,
        frame.mcause,
        frame.mtval,
        frame.mstatus
    );
    crate::println!(
        "TRAP:   ra {:#x} sp {:#x} gp {:#x} tp {:#x}",
        r[1],
        r[2],
        r[3],
        r[4]
    );
    for group in 0..2 {
        let base = 10 + group * 4;
        crate::println!(
            "TRAP:   a{}..a{} {:#x} {:#x} {:#x} {:#x}",
            base - 10,
            base - 7,
            r[base],
            r[base + 1],
            r[base + 2],
            r[base + 3]
        );
    }
    crate::println!(
        "TRAP:   t0 {:#x} t1 {:#x} t2 {:#x} t3 {:#x}",
        r[5],
        r[6],
        r[7],
        r[28]
    );
    crate::println!(
        "TRAP:   s0 {:#x} s1 {:#x} s2 {:#x} t4 {:#x} t5 {:#x} t6 {:#x}",
        r[8],
        r[9],
        r[18],
        r[29],
        r[30],
        r[31]
    );
}

/// cause 的编号在"异常"和"中断"两张表里含义不同，不能合成一个 match
/// （1/3/5/7/9 两边都占着）。
fn cause_name(code: usize, interrupt: bool) -> &'static str {
    if interrupt {
        return match code {
            1 => "supervisor software interrupt",
            3 => "machine software interrupt",
            5 => "supervisor timer interrupt",
            7 => "machine timer interrupt",
            9 => "supervisor external interrupt",
            11 => "machine external interrupt",
            _ => "未知中断号",
        };
    }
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
        10 => "environment call from VS-mode",
        11 => "environment call from M-mode",
        12 => "instruction page fault",
        13 => "load page fault",
        15 => "store/AMO page fault",
        _ => "未知异常号",
    }
}

/// 故意制造一条 M 来源的 trap，验证"接管后能自己接住"（启动自检用）。
pub fn probe_write_to_code(address: usize) {
    crate::println!(
        "TRAP: 向代码区 {:#x} 写一字节（PMP 里是 L=1 RX），期望 store/AMO access fault",
        address
    );
    // SAFETY: 故意违例。PMP 应当拦下并进我们自己的向量；万一没拦，被改的是一条
    // 指令，随后由 trap 路径停机。
    unsafe { (address as *mut u8).write_volatile(0xff) };
    crate::println!("!! 意外：写代码区没有触发 fault（PMP 没对 M 模式生效）");
    halt();
}
