// SPDX-License-Identifier: Apache-2.0

use core::arch::asm;

use crate::hart::{self, TrapFrame};
use crate::{halt, layout};

unsafe extern "C" {
    fn atfield_trap_vector();
}

const EID_COVG: usize = 0x434f_5647;
const SBI_ERR_NOT_SUPPORTED: usize = usize::MAX - 1;

const MSTATUS_MPP: usize = 0b11 << 11;
const MSTATUS_MPV: usize = 1 << 39;
const MSTATUS_GVA: usize = 1 << 38;

static FIRMWARE_MTVEC: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);
static FOREIGN_HOOK: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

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

#[derive(Clone, Copy, PartialEq, Eq)]
enum Source {
    Machine,
    Supervisor,
    User,
    Vs,
    Reserved,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Semantics {
    TsmFault,
    ConfidentialAccess,
    CovhCall,
    CovgCall,
    SbiCall,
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

fn classify(source: Source, interrupt: bool, code: usize, mtval: usize, eid: usize) -> Semantics {
    if source == Source::Machine {
        return Semantics::TsmFault;
    }
    if interrupt {
        return Semantics::Foreign;
    }
    match code {
        9 => match eid {
            crate::covh::EXT_COVH => Semantics::CovhCall,
            _ => Semantics::SbiCall,
        },
        10 => match eid {
            EID_COVG => Semantics::CovgCall,
            _ => Semantics::Foreign,
        },
        1 | 5 | 7 if in_protected_range(mtval) => Semantics::ConfidentialAccess,
        _ => Semantics::Foreign,
    }
}

fn in_protected_range(address: usize) -> bool {
    (layout::conf_start()..layout::conf_end()).contains(&address)
        || (layout::oram_cfg_start()..layout::oram_cfg_end()).contains(&address)
}

pub fn take_over() {
    let hart_id = hart::current_id();
    let frame = hart::trap_frame(hart_id) as usize;
    let vector = atfield_trap_vector as *const () as usize;

    let previous: usize;
    // SAFETY: Write `mscratch` before `mtvec` so traps always observe a valid TrapFrame pointer.
    unsafe {
        asm!("csrr {}, mtvec", out(reg) previous, options(nomem, nostack));
        asm!("csrw mscratch, {}", in(reg) frame, options(nostack));
        asm!("csrw mtvec, {}", in(reg) vector, options(nostack));
    }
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

    assert_trap_routing(hart_id);
}

// Clear medeleg[9,10] (M<->HS) so HS SBI and VS COVG ecalls always trap to M-mode.
fn assert_trap_routing(hart_id: usize) {
    let medeleg: usize;
    let hedeleg: usize;
    // SAFETY: `medeleg`/`hedeleg` are writable M-mode CSRs (H extension verified in init).
    unsafe {
        asm!("csrr {}, medeleg", out(reg) medeleg, options(nomem, nostack));
        asm!("csrr {}, hedeleg", out(reg) hedeleg, options(nomem, nostack));
    }
    let next = medeleg & !((1 << 9) | (1 << 10));
    // SAFETY: Same as above.
    unsafe {
        asm!("csrw medeleg, {}", in(reg) next, options(nostack));
        asm!("csrw hedeleg, {}", in(reg) hedeleg & !(1 << 10), options(nostack));
    }
    let after: usize;
    // SAFETY: Read-back verification of `medeleg`.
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

#[unsafe(no_mangle)]
extern "C" fn atfield_trap_dispatch(frame: &mut TrapFrame) -> usize {
    // Invariant I2: close TVM pool/ORAM PMP gates immediately on every M-mode trap entry.
    crate::pmp::close_pool_for_tvm();

    let cause = frame.mcause;
    let interrupt = cause >> (usize::BITS - 1) != 0;
    let code = cause & !(1 << (usize::BITS - 1));
    let source = source(frame.mstatus);
    let eid = frame.regs[17];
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
            frame.regs[10] = SBI_ERR_NOT_SUPPORTED;
            frame.mepc += 4;
            0
        }
        Semantics::SbiCall => {
            crate::println!("TRAP: SBI 调用 EID {:#x} → 转发给固件", eid);
            forward(frame)
        }
        Semantics::Foreign => forward(frame),
    }
}

#[unsafe(no_mangle)]
extern "C" fn atfield_trap_nested(frame: &TrapFrame) -> ! {
    crate::println!(
        "\x1b[31m!! TRAP: handler 里再次 trap（depth {}），停机\x1b[0m",
        frame.depth
    );
    dump(frame, source(frame.mstatus));
    halt()
}

fn forward(frame: &mut TrapFrame) -> usize {
    type Foreign =
        unsafe extern "C" fn(usize, usize, usize, usize, *mut usize, *mut usize, *mut usize);

    let hook = FOREIGN_HOOK.load(core::sync::atomic::Ordering::Acquire);
    if hook == 0 {
        crate::println!("\x1b[31m!! TRAP: 固件没有提供转发入口（a3 = 0），停机\x1b[0m");
        return 1;
    }

    // SAFETY: `hook` is the `rustsbi_foreign_trap` entry passed by firmware in `a3`.
    let foreign: Foreign = unsafe { core::mem::transmute(hook) };
    let mut epc = frame.mepc;
    let mut status = frame.mstatus;
    let firmware_mtvec = FIRMWARE_MTVEC.load(core::sync::atomic::Ordering::Acquire);
    let our_vector = atfield_trap_vector as *const () as usize;
    // SAFETY: Temporarily restore firmware `mtvec` so its fixup-based CSR probes work,
    // pass exclusive pointers to `frame.regs` and outputs, then reclaim `mtvec`.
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

fn inject_into_supervisor(
    frame: &mut TrapFrame,
    cause: usize,
    tval: usize,
    source: Source,
) -> bool {
    if !source.is_lower() || source == Source::Vs {
        return false;
    }
    // SAFETY: Writing S-mode trap CSRs from M-mode to inject an exception into HS/S.
    unsafe {
        asm!("csrw scause, {}", in(reg) cause, options(nostack));
        asm!("csrw stval, {}", in(reg) tval, options(nostack));
        asm!("csrw sepc, {}", in(reg) frame.mepc, options(nostack));

        let stvec: usize;
        asm!("csrr {}, stvec", out(reg) stvec, options(nomem, nostack));
        frame.mepc = stvec & !0b11;
    }

    // Update `frame.mstatus` directly because trap.S reloads mstatus from the frame before mret.
    let mut mstatus = frame.mstatus;
    let sie = (mstatus >> 1) & 1;
    mstatus &= !(1 << 1);
    mstatus = (mstatus & !(1 << 5)) | (sie << 5);
    mstatus = (mstatus & !(1 << 8)) | if source == Source::User { 0 } else { 1 << 8 };
    mstatus = (mstatus & !MSTATUS_MPP) | (1 << 11);
    mstatus &= !MSTATUS_MPV;
    frame.mstatus = mstatus;
    true
}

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

pub fn probe_write_to_code(address: usize) {
    crate::println!(
        "TRAP: 向代码区 {:#x} 写一字节（PMP 里是 L=1 RX），期望 store/AMO access fault",
        address
    );
    // SAFETY: Intentional access-fault probe against locked RX code region; traps and halts.
    unsafe { (address as *mut u8).write_volatile(0xff) };
    crate::println!("!! 意外：写代码区没有触发 fault（PMP 没对 M 模式生效）");
    halt();
}
