// SPDX-License-Identifier: Apache-2.0

use crate::layout;
use crate::page_info::TvmId;

pub const HART_CAPACITY: usize = 8;
pub const STACK_PER_HART: usize = 0x8000;

// Leading caller-saved words (ra/sp/gp/s0/tp) written by start.S; init() must preserve them.
const SAVED_CONTEXT_WORDS: usize = 5;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Role {
    Primary,
    Secondary,
}

#[repr(C)]
pub struct Hart {
    saved: [usize; SAVED_CONTEXT_WORDS],
    hart_id: usize,
    role: Role,
    stack_low: usize,
    stack_high: usize,
    trap: TrapFrame,
    host: Option<HostContext>,
}

#[derive(Clone, Copy)]
#[repr(C)]
pub struct TrapFrame {
    pub regs: [usize; 32],
    pub mepc: usize,
    pub mcause: usize,
    pub mtval: usize,
    pub mstatus: usize,
    pub depth: usize,
}

#[derive(Clone, Copy)]
pub struct HostContext {
    pub tvm_id: TvmId,
    pub exit_block: usize,
    pub frame: TrapFrame,
    pub hgatp: usize,
    pub hstatus: usize,
    pub medeleg: usize,
    pub mideleg: usize,
    pub hedeleg: usize,
    pub hideleg: usize,
    pub hie: usize,
    pub hvip: usize,
}

// Offsets hardcoded in trap.S.
const _: () = {
    assert!(core::mem::offset_of!(Hart, trap) == 72);
    assert!(core::mem::size_of::<Hart>() <= 0x1000);
    assert!(core::mem::offset_of!(TrapFrame, mepc) == 256);
    assert!(core::mem::offset_of!(TrapFrame, mcause) == 264);
    assert!(core::mem::offset_of!(TrapFrame, mtval) == 272);
    assert!(core::mem::offset_of!(TrapFrame, mstatus) == 280);
    assert!(core::mem::offset_of!(TrapFrame, depth) == 288);
};

pub fn slot_base(hart_id: usize) -> usize {
    layout::hart_area_start() + hart_id * layout::hart_stride()
}

pub fn slot_state(hart_id: usize) -> usize {
    slot_base(hart_id) + STACK_PER_HART
}

pub fn at(hart_id: usize) -> *mut Hart {
    if hart_id >= HART_CAPACITY {
        crate::halt();
    }
    slot_state(hart_id) as *mut Hart
}

pub fn current() -> *mut Hart {
    let tp: usize;
    // SAFETY: `tp` points to the current hart's `Hart` slot while running in AT Field.
    unsafe { core::arch::asm!("mv {}, tp", out(reg) tp, options(nomem, nostack)) };
    tp as *mut Hart
}

pub fn current_id() -> usize {
    let id: usize;
    // SAFETY: `mhartid` is a read-only M-mode CSR.
    unsafe { core::arch::asm!("csrr {}, mhartid", out(reg) id, options(nomem, nostack)) };
    id
}

pub fn init(hart_id: usize, role: Role) {
    let hart = at(hart_id);
    let low = slot_base(hart_id);
    // SAFETY: Each hart initializes only its own slot; `saved` is left untouched for start.S.
    unsafe {
        (*hart).hart_id = hart_id;
        (*hart).role = role;
        (*hart).stack_low = low;
        (*hart).stack_high = low + STACK_PER_HART;
        core::ptr::write_bytes(core::ptr::addr_of_mut!((*hart).trap), 0, 1);
        core::ptr::write(core::ptr::addr_of_mut!((*hart).host), None);
    }
}

pub fn has_active_tvm() -> bool {
    // SAFETY: `current()` points exclusively to this hart's initialized `Hart` slot.
    unsafe { (*current()).host.is_some() }
}

pub fn active_tvm_id() -> Option<TvmId> {
    // SAFETY: `current()` points exclusively to this hart's initialized `Hart` slot.
    unsafe { (*current()).host.map(|ctx| ctx.tvm_id) }
}

pub fn begin_tvm_run(ctx: HostContext) -> bool {
    // SAFETY: `current()` points exclusively to this hart's initialized `Hart` slot.
    unsafe {
        let slot = &mut (*current()).host;
        if slot.is_some() {
            return false;
        }
        *slot = Some(ctx);
        true
    }
}

pub fn take_tvm_run() -> Option<HostContext> {
    // SAFETY: `current()` points exclusively to this hart's initialized `Hart` slot.
    unsafe { (*current()).host.take() }
}

pub fn trap_frame(hart_id: usize) -> *mut TrapFrame {
    // SAFETY: `at(hart_id)` points to this hart's valid `Hart` struct.
    unsafe { core::ptr::addr_of_mut!((*at(hart_id)).trap) }
}

#[cfg(feature = "verbose")]
pub fn stack_bounds() -> (usize, usize) {
    // SAFETY: `current()` points to this hart's initialized `Hart` struct.
    unsafe {
        let hart = current();
        ((*hart).stack_low, (*hart).stack_high)
    }
}

pub fn tp_is_bound() -> bool {
    let tp: usize;
    // SAFETY: Reading `tp` has no side effects.
    unsafe { core::arch::asm!("mv {}, tp", out(reg) tp, options(nomem, nostack)) };
    tp == slot_state(current_id())
}
