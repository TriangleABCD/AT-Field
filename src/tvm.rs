// SPDX-License-Identifier: Apache-2.0

//! 静态 TVM 注册表与生命周期状态机（v0 单步创建模型）。
//!
//! 形状与不变量见 `docs/covh-covg-abi-v0.md` §5、§7、§10：
//!
//! - 容量固定为 [`MAX_TVMS`]（15 个槽位，ID `1..=15`，与 `TvmId` 及 `hgatp.VMID` 一一对应）；
//! - **零运行时堆分配**：整张表静态驻留在 TSM 的 `.bss`（PMP entry 8，M 独占 RW）；
//! - **三态槽位防锁序反转与 ID 竞争**：
//!   - `promote` 先持表锁把空闲槽位占位成 `Reserved(id)`、释放锁后再调用 `pool` 分配页与建树，
//!     成功时 [`commit`] 转 `Active(tvm)`，失败时由调用方先 `pool::free_all_of(id)` 再 [`abort_reserve`]；
//!   - `destroy` 先持表锁确认状态为 `Runnable` 并切回 `Reserved(id)`、释放锁后再调用 `pool::free_all_of(id)`，
//!     回收完成后再重新持表锁清回 `Empty`。
//!   因此全局 `REGISTRY` 锁与 `pool::TRACKER` 锁**永不嵌套**，且回收期间同一 `TvmId` 不会被并发复分配。

use spin::Mutex;

use crate::gstage::GStageTable;
use crate::page_info::TvmId;
use crate::pool;

/// v0 支持的最大并发 TVM 数量（有效 `tvm_id` 为 `1..=15`）。
pub const MAX_TVMS: usize = 15;

/// TVM 生命周期状态机（见 ABI 草案 §10）。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TvmState {
    /// 已就绪、未被任何物理 hart 执行；可进入 `run` 或被 `destroy`。
    Runnable,
    /// 正在指定物理 hart 上执行；禁止重入 `run`（不变量 I6）与并发 `destroy`。
    #[allow(dead_code)] // FID 15 (`covh_run_tvm_vcpu`) 接入后使用
    Running { hart_id: usize },
}

/// 单个 vCPU 的最小执行上下文（v0 单 vCPU，供 `covh_run_tvm_vcpu` 使用）。
#[allow(dead_code)] // FID 15 (`covh_run_tvm_vcpu`) 接入后读取
#[derive(Clone, Copy, Debug)]
pub struct VcpuState {
    /// 通用寄存器 `x0..x31`（`x0` 恒为 0）。
    pub regs: [usize; 32],
    /// 客户机恢复执行地址（`sepc` / 切入 VS 时的 `mepc`）。
    pub sepc: usize,
    /// VS-stage 页表寄存器（v0 固定为 0，Bare）。
    pub vsatp: usize,
    /// VS-mode trap 向量（v0 固定为 0，所有故障交宿主处理）。
    pub vstvec: usize,
    /// VS-mode 状态寄存器。
    pub vsstatus: usize,
}

impl VcpuState {
    /// 按 ABI 草案 §5.4 构造初始 boot vCPU 状态：`a0 = 0`（vCPU/hart id）、`a1 = entry_gpa`、`sepc = entry_gpa`。
    pub const fn new(entry_gpa: usize) -> Self {
        let mut regs = [0usize; 32];
        regs[10] = 0; // a0: boot vCPU hartid = 0
        regs[11] = entry_gpa; // a1: 入口 GPA（与草案 §5.4 一致）
        Self {
            regs,
            sepc: entry_gpa,
            vsatp: 0,
            vstvec: 0,
            vsstatus: 0,
        }
    }
}

/// 一个已完成创建的机密虚拟机（TVM）元数据对象。
#[derive(Clone, Copy, Debug)]
pub struct Tvm {
    id: TvmId,
    state: TvmState,
    gstage: GStageTable,
    #[allow(dead_code)] // FID 15 (`covh_run_tvm_vcpu`) 接入后读取
    entry_gpa: usize,
    #[allow(dead_code)] // FID 15 (`covh_run_tvm_vcpu`) 接入后读取
    exit_block: usize,
    data_pages: usize,
    #[allow(dead_code)] // FID 15 (`covh_run_tvm_vcpu`) 接入后读取
    vcpu: VcpuState,
}

impl Tvm {
    /// 构造处于 `Runnable` 状态的 TVM（仅在 `promote` 全流程与自检通过后调用）。
    pub const fn new(
        id: TvmId,
        gstage: GStageTable,
        entry_gpa: usize,
        exit_block: usize,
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

    pub const fn data_pages(&self) -> usize {
        self.data_pages
    }

    pub const fn table_pages(&self) -> usize {
        self.gstage.table_pages()
    }

    pub const fn total_pages(&self) -> usize {
        self.data_pages + self.gstage.table_pages()
    }

    #[allow(dead_code)]
    pub const fn vcpu(&self) -> &VcpuState {
        &self.vcpu
    }
}

/// 注册表操作错误。
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TvmError {
    /// 所有 `MAX_TVMS` 个槽位均已被占用或预留。
    TableFull,
    /// 给定的 `tvm_id` 无效或未处于活跃状态。
    NotFound,
    /// 目标 TVM 正在运行，禁止销毁或重入运行。
    Busy,
}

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

/// 为一次新的 `promote` 预留空闲的 `TvmId`（状态 `Empty -> Reserved`）。
///
/// 后续成功必须调用 [`commit`]，失败必须先回收池页再调用 [`abort_reserve`]。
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

/// 放弃已预留的 `TvmId`（状态 `Reserved -> Empty`）。仅用于 `promote` 失败回滚。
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

/// 将已构建完成的 TVM 提交为活跃对象（状态 `Reserved -> Active`）。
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

/// 按 `raw_id` 查询活跃 TVM 的只读快照（用于调试与状态核对）。
#[allow(dead_code)]
pub fn snapshot(raw_id: usize) -> Option<Tvm> {
    let (idx, _) = Registry::slot_index(raw_id)?;
    let reg = REGISTRY.lock();
    match reg.slots[idx] {
        Slot::Active(tvm) => Some(tvm),
        Slot::Empty | Slot::Reserved(_) => None,
    }
}

/// 统计当前活跃的 TVM 数量。
#[allow(dead_code)]
pub fn active_count() -> usize {
    let reg = REGISTRY.lock();
    reg.slots
        .iter()
        .filter(|slot| matches!(slot, Slot::Active(_)))
        .count()
}

/// 销毁指定 TVM 并回收其名下全部机密池页（数据页 + G-stage 页表页），返回回收页数。
///
/// 校验：`raw_id` 必须对应一个处于 `Runnable` 状态的活跃 TVM；若正在运行返回 [`TvmError::Busy`]。
/// 回收池页期间释放 `REGISTRY` 锁，以槽位 `Reserved` 阻止并发复分配同一 ID。
pub fn destroy(raw_id: usize) -> Result<usize, TvmError> {
    let (idx, id) = Registry::slot_index(raw_id).ok_or(TvmError::NotFound)?;

    // 阶段 1：持表锁检查状态并把槽位切到 Reserved（阻止并发 run / destroy / reserve_id）。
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

    // 阶段 2：不持表锁回收该 TVM 名下的全部机密页（先数据页、后表页）。
    let freed = pool::free_all_of(id);

    // 阶段 3：重新持表锁释放槽位回 Empty。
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
