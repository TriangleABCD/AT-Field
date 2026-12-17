// SPDX-License-Identifier: Apache-2.0

use spin::Mutex;

use crate::gstage::GStageTable;
use crate::page_info::TvmId;
use crate::pool;

pub const MAX_TVMS: usize = 15;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TvmState {
    Runnable,
    #[allow(dead_code)]
    Running { hart_id: usize },
}

#[allow(dead_code)]
#[derive(Clone, Copy, Debug)]
pub struct VcpuState {
    pub regs: [usize; 32],
    pub sepc: usize,
    pub vsatp: usize,
    pub vstvec: usize,
    pub vsstatus: usize,
}

impl VcpuState {
    pub const fn new(entry_gpa: usize) -> Self {
        let mut regs = [0usize; 32];
        regs[10] = 0;
        regs[11] = entry_gpa;
        Self {
            regs,
            sepc: entry_gpa,
            vsatp: 0,
            vstvec: 0,
            vsstatus: 0,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Tvm {
    id: TvmId,
    state: TvmState,
    gstage: GStageTable,
    #[allow(dead_code)]
    entry_gpa: usize,
    #[allow(dead_code)]
    exit_block: usize,
    #[cfg_attr(not(feature = "verbose"), allow(dead_code))]
    data_pages: usize,
    #[allow(dead_code)]
    vcpu: VcpuState,
}

impl Tvm {
    pub const fn new(
        id: TvmId,
        gstage: GStageTable,
        entry_gpa: usize,
        exit_block: usize,
        #[cfg_attr(not(feature = "verbose"), allow(dead_code))]
    data_pages: usize,
    ) -> Self {
        Self {
            id,
            state: TvmState::Runnable,
            gstage,
            entry_gpa,
            exit_block,
            data_pages,
            vcpu: VcpuState::new(entry_gpa),
        }
    }

    pub const fn id(&self) -> TvmId {
        self.id
    }

    #[allow(dead_code)]
    pub const fn state(&self) -> TvmState {
        self.state
    }

    #[allow(dead_code)]
    pub const fn gstage(&self) -> &GStageTable {
        &self.gstage
    }

    #[allow(dead_code)]
    pub const fn hgatp(&self) -> usize {
        self.gstage.hgatp()
    }

    #[allow(dead_code)]
    pub const fn entry_gpa(&self) -> usize {
        self.entry_gpa
    }

    #[allow(dead_code)]
    pub const fn exit_block(&self) -> usize {
        self.exit_block
    }

    #[cfg(feature = "verbose")]
    pub const fn data_pages(&self) -> usize {
        self.data_pages
    }

    #[cfg(feature = "verbose")]
    pub const fn table_pages(&self) -> usize {
        self.gstage.table_pages()
    }

    #[cfg(feature = "verbose")]
    pub const fn total_pages(&self) -> usize {
        self.data_pages + self.gstage.table_pages()
    }

    #[allow(dead_code)]
    pub const fn vcpu(&self) -> &VcpuState {
        &self.vcpu
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TvmError {
    TableFull,
    NotFound,
    Busy,
}

// Three-state slot avoids holding REGISTRY lock across pool operations or ID reuse races.
#[derive(Clone, Copy)]
enum Slot {
    Empty,
    Reserved(TvmId),
    Active(Tvm),
}

struct Registry {
    slots: [Slot; MAX_TVMS],
}

impl Registry {
    const fn new() -> Self {
        Self {
            slots: [Slot::Empty; MAX_TVMS],
        }
    }

    fn slot_index(raw_id: usize) -> Option<(usize, TvmId)> {
        if raw_id == 0 || raw_id > MAX_TVMS {
            return None;
        }
        let id = TvmId::new(raw_id as u8)?;
        Some((raw_id - 1, id))
    }
}

static REGISTRY: Mutex<Registry> = Mutex::new(Registry::new());

pub fn reserve_id() -> Result<TvmId, TvmError> {
    let mut reg = REGISTRY.lock();
    for (idx, slot) in reg.slots.iter_mut().enumerate() {
        if matches!(slot, Slot::Empty) {
            let id = TvmId::new((idx + 1) as u8).unwrap_or_else(|| crate::halt());
            *slot = Slot::Reserved(id);
            return Ok(id);
        }
    }
    Err(TvmError::TableFull)
}

pub fn abort_reserve(id: TvmId) {
    let mut reg = REGISTRY.lock();
    let idx = (id.get() as usize) - 1;
    if idx >= MAX_TVMS {
        crate::halt();
    }
    match reg.slots[idx] {
        Slot::Reserved(reserved) if reserved == id => {
            reg.slots[idx] = Slot::Empty;
        }
        _ => {
            crate::println!(
                "\x1b[31m!! TVM: abort_reserve 状态损坏（id={}）\x1b[0m",
                id.get()
            );
            crate::halt();
        }
    }
}

pub fn commit(tvm: Tvm) {
    let mut reg = REGISTRY.lock();
    let id = tvm.id();
    let idx = (id.get() as usize) - 1;
    if idx >= MAX_TVMS {
        crate::halt();
    }
    match reg.slots[idx] {
        Slot::Reserved(reserved) if reserved == id => {
            reg.slots[idx] = Slot::Active(tvm);
        }
        _ => {
            crate::println!(
                "\x1b[31m!! TVM: commit 状态损坏（id={}）\x1b[0m",
                id.get()
            );
            crate::halt();
        }
    }
}

#[allow(dead_code)]
pub fn snapshot(raw_id: usize) -> Option<Tvm> {
    let (idx, _) = Registry::slot_index(raw_id)?;
    let reg = REGISTRY.lock();
    match reg.slots[idx] {
        Slot::Active(tvm) => Some(tvm),
        Slot::Empty | Slot::Reserved(_) => None,
    }
}

#[allow(dead_code)]
pub fn active_count() -> usize {
    let reg = REGISTRY.lock();
    reg.slots
        .iter()
        .filter(|slot| matches!(slot, Slot::Active(_)))
        .count()
}

pub fn destroy(raw_id: usize) -> Result<usize, TvmError> {
    let (idx, id) = Registry::slot_index(raw_id).ok_or(TvmError::NotFound)?;

    {
        let mut reg = REGISTRY.lock();
        match reg.slots[idx] {
            Slot::Active(tvm) => match tvm.state {
                TvmState::Runnable => {
                    reg.slots[idx] = Slot::Reserved(id);
                }
                TvmState::Running { .. } => return Err(TvmError::Busy),
            },
            Slot::Empty | Slot::Reserved(_) => return Err(TvmError::NotFound),
        }
    }

    let freed = pool::free_all_of(id);

    {
        let mut reg = REGISTRY.lock();
        match reg.slots[idx] {
            Slot::Reserved(reserved) if reserved == id => {
                reg.slots[idx] = Slot::Empty;
            }
            _ => {
                crate::println!(
                    "\x1b[31m!! TVM: destroy 收尾时槽位状态损坏（id={}）\x1b[0m",
                    id.get()
                );
                crate::halt();
            }
        }
    }

    Ok(freed)
}
