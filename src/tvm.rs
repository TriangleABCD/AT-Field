// SPDX-License-Identifier: Apache-2.0

use spin::Mutex;

use crate::gstage::GStageTable;
use crate::layout;
use crate::page_info::TvmId;
use crate::pool;
use crate::sha384::{DIGEST_LEN, Sha384};

pub const MAX_TVMS: usize = 15;
pub const INITIAL_MSMT_COUNT: usize = 3;
pub const RUNTIME_MSMT_COUNT: usize = 2;
pub const MSMT_REG_COUNT: usize = INITIAL_MSMT_COUNT + RUNTIME_MSMT_COUNT;

static TSM_MEASUREMENT: spin::Once<[u8; DIGEST_LEN]> = spin::Once::new();

pub fn measure_tsm() {
    let digest = *TSM_MEASUREMENT.call_once(|| {
        let start = layout::conf_start();
        let end = layout::code_region_end();
        let len = end - start;
        let mut hasher = Sha384::new();
        hasher.update(b"AT-FIELD-TSM-V1");
        hasher.update(&(start as u64).to_le_bytes());
        hasher.update(&(end as u64).to_le_bytes());
        // SAFETY: `[conf_start, code_region_end)` is AT Field's static RX image in PMP entry 7 (M_ONLY_RX).
        let image = unsafe { core::slice::from_raw_parts(start as *const u8, len) };
        hasher.update(image);
        hasher.finalize()
    });
    let _ = digest;
    crate::vprintln!(
        "ATTEST: TSM RX 度量完成 [{:#x}, {:#x}) → {:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}...",
        layout::conf_start(),
        layout::code_region_end(),
        digest[0],
        digest[1],
        digest[2],
        digest[3],
        digest[4],
        digest[5],
        digest[6],
        digest[7]
    );
}

pub fn tsm_measurement() -> [u8; DIGEST_LEN] {
    match TSM_MEASUREMENT.get() {
        Some(&digest) => digest,
        None => crate::halt(),
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TvmState {
    Runnable,
    Running { hart_id: usize },
}

#[derive(Clone, Copy, Debug)]
pub struct VcpuState {
    pub regs: [usize; 32],
    pub sepc: usize,
    pub vsatp: usize,
    pub vstvec: usize,
    pub vsstatus: usize,
    pub vsie: usize,
    pub vsscratch: usize,
    pub vsepc: usize,
    pub vscause: usize,
    pub vstval: usize,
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
            vsie: 0,
            vsscratch: 0,
            vsepc: 0,
            vscause: 0,
            vstval: 0,
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub struct OramBinding {
    pub gpa: usize,
    pub size: usize,
}

#[derive(Clone, Copy, Debug)]
pub struct RunTarget {
    pub id: TvmId,
    pub hgatp: usize,
    pub exit_block: usize,
    pub oram_active: bool,
    pub vcpu: VcpuState,
}

#[derive(Clone, Copy, Debug)]
pub struct Tvm {
    id: TvmId,
    state: TvmState,
    gstage: GStageTable,
    exit_block: usize,
    #[cfg_attr(not(feature = "verbose"), allow(dead_code))]
    data_pages: usize,
    measurements: [[u8; DIGEST_LEN]; MSMT_REG_COUNT],
    oram: Option<OramBinding>,
    vcpu: VcpuState,
}

impl Tvm {
    pub const fn new(
        id: TvmId,
        gstage: GStageTable,
        entry_gpa: usize,
        exit_block: usize,
        data_pages: usize,
        tsm_measurement: [u8; DIGEST_LEN],
        initial_measurement: [u8; DIGEST_LEN],
    ) -> Self {
        let mut measurements = [[0u8; DIGEST_LEN]; MSMT_REG_COUNT];
        measurements[0] = tsm_measurement;
        measurements[1] = initial_measurement;
        Self {
            id,
            state: TvmState::Runnable,
            gstage,
            exit_block,
            data_pages,
            measurements,
            oram: None,
            vcpu: VcpuState::new(entry_gpa),
        }
    }

    pub const fn id(&self) -> TvmId {
        self.id
    }

    pub const fn hgatp(&self) -> usize {
        self.gstage.hgatp()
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

pub fn acquire_for_run(raw_id: usize, hart_id: usize) -> Result<RunTarget, TvmError> {
    let (idx, _) = Registry::slot_index(raw_id).ok_or(TvmError::NotFound)?;
    let mut reg = REGISTRY.lock();
    match reg.slots[idx] {
        Slot::Active(mut tvm) => match tvm.state {
            TvmState::Runnable => {
                tvm.state = TvmState::Running { hart_id };
                let target = RunTarget {
                    id: tvm.id,
                    hgatp: tvm.hgatp(),
                    exit_block: tvm.exit_block,
                    oram_active: tvm.oram.is_some(),
                    vcpu: tvm.vcpu,
                };
                reg.slots[idx] = Slot::Active(tvm);
                Ok(target)
            }
            TvmState::Running { .. } => Err(TvmError::Busy),
        },
        Slot::Empty | Slot::Reserved(_) => Err(TvmError::NotFound),
    }
}

pub fn release_from_run(id: TvmId, hart_id: usize, vcpu: VcpuState) {
    let idx = (id.get() as usize) - 1;
    if idx >= MAX_TVMS {
        crate::halt();
    }
    let mut reg = REGISTRY.lock();
    match reg.slots[idx] {
        Slot::Active(mut tvm)
            if tvm.id == id && tvm.state == TvmState::Running { hart_id } =>
        {
            tvm.vcpu = vcpu;
            tvm.state = TvmState::Runnable;
            reg.slots[idx] = Slot::Active(tvm);
        }
        _ => {
            crate::println!(
                "\x1b[31m!! TVM: release_from_run 状态损坏（id={} hart={}）\x1b[0m",
                id.get(),
                hart_id
            );
            crate::halt();
        }
    }
}

pub fn running_snapshot(
    id: TvmId,
    hart_id: usize,
) -> Option<(GStageTable, [[u8; DIGEST_LEN]; MSMT_REG_COUNT])> {
    let idx = (id.get() as usize).checked_sub(1)?;
    if idx >= MAX_TVMS {
        return None;
    }
    let reg = REGISTRY.lock();
    match reg.slots[idx] {
        Slot::Active(tvm) if tvm.id == id && tvm.state == TvmState::Running { hart_id } => {
            Some((tvm.gstage, tvm.measurements))
        }
        _ => None,
    }
}

pub fn update_running_measurement(
    id: TvmId,
    hart_id: usize,
    msmt_index: usize,
    digest: [u8; DIGEST_LEN],
) -> bool {
    let Some(idx) = (id.get() as usize).checked_sub(1) else {
        return false;
    };
    if idx >= MAX_TVMS || msmt_index >= MSMT_REG_COUNT {
        return false;
    }
    let mut reg = REGISTRY.lock();
    match reg.slots[idx] {
        Slot::Active(mut tvm)
            if tvm.id == id && tvm.state == TvmState::Running { hart_id } =>
        {
            tvm.measurements[msmt_index] = digest;
            reg.slots[idx] = Slot::Active(tvm);
            true
        }
        _ => false,
    }
}

pub fn running_oram_state(
    id: TvmId,
    hart_id: usize,
) -> Option<(GStageTable, Option<OramBinding>, [u8; DIGEST_LEN])> {
    let idx = (id.get() as usize).checked_sub(1)?;
    if idx >= MAX_TVMS {
        return None;
    }
    let reg = REGISTRY.lock();
    match reg.slots[idx] {
        Slot::Active(tvm) if tvm.id == id && tvm.state == TvmState::Running { hart_id } => {
            Some((tvm.gstage, tvm.oram, tvm.measurements[2]))
        }
        _ => None,
    }
}

pub fn has_active_oram(id: TvmId, hart_id: usize) -> bool {
    let Some(idx) = (id.get() as usize).checked_sub(1) else {
        return false;
    };
    if idx >= MAX_TVMS {
        return false;
    }
    let reg = REGISTRY.lock();
    matches!(
        reg.slots[idx],
        Slot::Active(tvm)
            if tvm.id == id && tvm.state == TvmState::Running { hart_id } && tvm.oram.is_some()
    )
}

pub fn commit_running_oram(
    id: TvmId,
    hart_id: usize,
    gstage: GStageTable,
    oram: Option<OramBinding>,
    oram_msmt: Option<[u8; DIGEST_LEN]>,
) -> bool {
    let Some(idx) = (id.get() as usize).checked_sub(1) else {
        return false;
    };
    if idx >= MAX_TVMS {
        return false;
    }
    let mut reg = REGISTRY.lock();
    match reg.slots[idx] {
        Slot::Active(mut tvm)
            if tvm.id == id && tvm.state == TvmState::Running { hart_id } =>
        {
            tvm.gstage = gstage;
            tvm.oram = oram;
            if let Some(digest) = oram_msmt {
                tvm.measurements[2] = digest;
            }
            reg.slots[idx] = Slot::Active(tvm);
            true
        }
        _ => false,
    }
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

    crate::oram::release_if_owner(id);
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
