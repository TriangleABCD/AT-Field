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
    /// VS-mode 的 trap 向量，定义在 `src/trap.S`。
    fn longinus_vs_trap();
}

/// COVG 的 SBI 扩展号（ASCII "COVG"），与 AT-Field 的 `trap.rs` 保持一致。
const EID_COVG: usize = 0x434f_5647;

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
    check_covh();
    check_promote_and_destroy();
    check_confidential_region();

    crate::println!("[longinus] 所有检查都走完了（不该走到这里：第 2 条是终局的）");
    halt()
}

/// 从 HS 进入 VS：**G-stage 与 VS-stage 都用 bare**（`hgatp=0`、`vsatp=0`），
/// 于是 `GPA = HPA`、`VA = GPA`——先把"两阶段翻译"这套留到以后，先验证
/// "VS 的 trap 会不会到 TSM、TSM 能不能把它处理掉再回到 VS"。
///
/// 为什么把这一步接在 PASS 2 后面：那之前我们还没证明 PMP 挡住了 S 态；
/// 先证明隔离，再谈 TVM。
fn enter_vs() -> ! {
    let mut tmp: usize = 0;
    // SAFETY: 这些 CSR 都是 HS/M 可写的（H 扩展存在，AT-Field 已经确认过）。
    unsafe {
        // 1. 两阶段翻译关掉、VS 的 trap 向量就位
        asm!(
            "csrw hgatp, zero",
            "csrw vsatp, zero",
            "csrw vstvec, {}",
            in(reg) longinus_vs_trap as *const () as usize,
        );
        // 2. hstatus.SPV=1（`sret` 之后进入 V=1）、SPVP=1（VS 内部是 S）
        asm!("csrr {}, hstatus", out(reg) tmp, options(nomem, nostack));
        tmp |= (1 << 7) | (1 << 8);
        asm!("csrw hstatus, {}", in(reg) tmp);
        // 3. sepc = VS 入口
        asm!("csrw sepc, {}", in(reg) guest_main as *const () as usize);
        // 4. sstatus.SPP=1（回 S 特权级）、SIE=0
        asm!("csrr {}, sstatus", out(reg) tmp, options(nomem, nostack));
        tmp = (tmp | (1 << 8)) & !(1 << 1);
        asm!("csrw sstatus, {}", in(reg) tmp);
        // 5. 进 VS，不返回
        asm!("sret", options(noreturn));
    }
}

/// 在 **VS-mode** 里跑的 demo：发一次 COVG 调用，看它是不是经 M（TSM）处理后又回到 VS。
///
/// 这里的 `println!` 写 UART MMIO——PMP 的"共享"条目对 S/U 放行，VS 在 PMP 眼里就是 S/U。
#[unsafe(no_mangle)]
extern "C" fn guest_main() -> ! {
    crate::println!("[guest] 已在 VS-mode（hgatp/vsatp 都是 bare）");

    let ret: usize;
    // SAFETY: 在 VS 里发一条 `ecall`（cause 10）。按 COVE，这条应当由 TSM 处理。
    unsafe {
        asm!(
            "ecall",
            inlateout("a0") 0usize => ret,
            in("a7") EID_COVG,
            options(nostack)
        );
    }
    crate::println!(
        "[guest] COVG 返回 a0 = {:#x}（-2 = ABI 还没实现，但这一趟走到了 TSM 又回到 VS）",
        ret
    );
    crate::println!("[guest] VS 路径验证完成：来源识别 / ecall 路由 / 返回 VS");
    halt()
}

/// VS 里出意外时（不该发生）打出现场。
#[unsafe(no_mangle)]
extern "C" fn longinus_vs_trap_report(cause: usize, epc: usize, tval: usize) -> ! {
    crate::println!(
        "[guest] VS trap：vscause {:#x}，vsepc {:#x}，vstval {:#x}（不该发生）",
        cause,
        epc,
        tval
    );
    halt()
}

/// 检查 3：COVH 的 `get_tsm_info`——顺带证明"TSM 能安全写宿主内存"。
///
/// 这也是 `docs/covh-covg-abi-v0.md` 里的第一条验收：Smepmp 下 M 平时读不了宿主内存，
/// 必须靠 entry 6 的临时开关（清 R 位）才能写进来。
fn check_covh() {
    /// COVH = ASCII "COVH"。
    const EXT_COVH: usize = 0x434f_5648;
    /// FID 0。
    const FID_GET_TSM_INFO: usize = 0;
    /// `SBI_ERR_INVALID_ADDRESS`（-5）。
    const SBI_ERR_INVALID_ADDRESS: usize = usize::MAX - 4;

    #[repr(C, align(8))]
    struct TsmInfoBuf([u32; 12]);

    let mut buf = TsmInfoBuf([0u32; 12]); // 48 字节，显式 8 字节对齐
    let (error, value): (usize, usize);
    // SAFETY: `buf` 是本地可写缓冲，显式 8 字节对齐；只发一条 ecall。
    unsafe {
        core::arch::asm!(
            "ecall",
            inlateout("a0") buf.0.as_mut_ptr() as usize => error,
            inlateout("a1") 48usize => value,
            in("a6") FID_GET_TSM_INFO,
            in("a7") EXT_COVH,
            options(nostack)
        );
    }
    let info = &buf.0;
    let caps = (info[4] as u64) | ((info[5] as u64) << 32);
    let max_vcpus = (info[8] as u64) | ((info[9] as u64) << 32);
    crate::println!(
        "[longinus] COVH get_tsm_info：a0={:#x} a1={} state={} impl={:#x} caps={:#x} vcpus={}",
        error,
        value,
        info[0],
        info[1],
        caps,
        max_vcpus
    );
    if error != 0 || value != 48 || info[0] != 2 || caps != 1 || max_vcpus != 1 {
        crate::println!("[longinus] FAIL 3：get_tsm_info 的返回不符合 ABI 草案");
        halt();
    }
    // 负例：把缓冲区指向 M-mode 固件区（0x8000_0000），必须被 TSM 拒绝（防困惑代理）。
    let bad_err: usize;
    unsafe {
        core::arch::asm!(
            "ecall",
            inlateout("a0") 0x8000_0000usize => bad_err,
            in("a1") 48usize,
            in("a6") FID_GET_TSM_INFO,
            in("a7") EXT_COVH,
            options(nostack)
        );
    }
    if bad_err != SBI_ERR_INVALID_ADDRESS {
        crate::println!(
            "[longinus] FAIL 3b：指向固件区的 get_tsm_info 应返回 INVALID_ADDRESS，实际 {:#x}",
            bad_err
        );
        halt();
    }
    crate::println!("[longinus] PASS 3：COVH get_tsm_info 返回 48 字节且拒绝固件区缓冲");
}

/// 检查 4：COVH 单步创建（FID 7 `promote_to_tvm`）与销毁（FID 8 `destroy_tvm`）。
///
/// 覆盖 ABI 草案 §5、§7、§10 的核心路径与不变量：
/// - 4a：提升 `0x9000_0000` 处的 `cassius.bin`（256 KiB = 64 页）→ 拿到 `tvm_id = 1`；
/// - 4b：保留参数 `a0 != 0` → `SBI_ERR_INVALID_PARAM`；
/// - 4c：region 指向 M-mode 固件区 `0x8000_0000` → `SBI_ERR_INVALID_ADDRESS`（防困惑代理）；
/// - 4d：两段 region（第 1 段分配成功、第 2 段超池触发 OOM）→ `SBI_ERR_OUT_OF_MEMORY` 且 TSM 回滚释放全部半途页（不变量 I5）；
/// - 4e：`destroy` 不存在的 ID（99）→ `SBI_ERR_INVALID_PARAM`；
/// - 4f：`destroy(1)` 回收全部页 + 再次 `destroy(1)` 被拒（`INVALID_PARAM`）；
/// - 4g：重新 `promote` 复用 `tvm_id = 1` 并 `destroy` 归零（验证 ID 与机密页干净复用）。
fn check_promote_and_destroy() {
    const EXT_COVH: usize = 0x434f_5648;
    const FID_PROMOTE_TO_TVM: usize = 7;
    const FID_DESTROY_TVM: usize = 8;

    const SBI_ERR_INVALID_PARAM: usize = (-3isize) as usize;
    const SBI_ERR_INVALID_ADDRESS: usize = (-5isize) as usize;
    const SBI_ERR_OUT_OF_MEMORY: usize = (-16isize) as usize;

    const TVM_DESC_MAGIC: u32 = 0x5646_5441; // "ATFV"
    const TVM_DESC_VERSION: u32 = 1;
    const CASSIUS_ENTRY: usize = 0x9000_0000;
    const CASSIUS_SIZE: usize = 0x4_0000; // 256 KiB = 64 页（覆盖代码/数据/.bss 与 128 KiB 栈）

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct RegionDesc {
        gpa: u64,
        size: u64,
    }

    #[repr(C)]
    #[derive(Clone, Copy)]
    struct AtfTvmDesc {
        magic: u32,
        version: u32,
        entry_gpa: u64,
        hart_count: u32,
        flags: u32,
        exit_block: u64,
        region_count: u32,
        _pad: u32,
        regions: [RegionDesc; 4],
    }

    // 128 字节对齐包裹 104 字节描述符：数学上保证绝不会跨越 4 KiB 页边界。
    #[repr(C, align(128))]
    #[derive(Clone, Copy)]
    struct AlignedDesc(AtfTvmDesc);

    #[repr(C, align(8))]
    struct ExitBlock([u64; 8]);

    const _: () = {
        assert!(core::mem::size_of::<AtfTvmDesc>() == 104);
        assert!(core::mem::offset_of!(AtfTvmDesc, regions) == 40);
        assert!(core::mem::size_of::<ExitBlock>() == 64);
    };

    let promote = |a0: usize, a1: usize, a2: usize, a3: usize, a4: usize| -> (usize, usize) {
        let (err, val): (usize, usize);
        // SAFETY: 向 TSM 发起 COVH FID 7 ecall，按 SBI 约定返回 (a0, a1)。
        unsafe {
            asm!(
                "ecall",
                inlateout("a0") a0 => err,
                inlateout("a1") a1 => val,
                in("a2") a2,
                in("a3") a3,
                in("a4") a4,
                in("a6") FID_PROMOTE_TO_TVM,
                in("a7") EXT_COVH,
                options(nostack)
            );
        }
        (err, val)
    };

    let destroy = |tvm_id: usize| -> (usize, usize) {
        let (err, val): (usize, usize);
        // SAFETY: 向 TSM 发起 COVH FID 8 ecall，按 SBI 约定返回 (a0, a1)。
        unsafe {
            asm!(
                "ecall",
                inlateout("a0") tvm_id => err,
                lateout("a1") val,
                in("a6") FID_DESTROY_TVM,
                in("a7") EXT_COVH,
                options(nostack)
            );
        }
        (err, val)
    };

    let exit_block = ExitBlock([0u64; 8]);
    let exit_block_addr = &exit_block as *const ExitBlock as u64;

    let empty_region = RegionDesc { gpa: 0, size: 0 };
    let desc = AlignedDesc(AtfTvmDesc {
        magic: TVM_DESC_MAGIC,
        version: TVM_DESC_VERSION,
        entry_gpa: CASSIUS_ENTRY as u64,
        hart_count: 1,
        flags: 0,
        exit_block: exit_block_addr,
        region_count: 1,
        _pad: 0,
        regions: [
            RegionDesc {
                gpa: CASSIUS_ENTRY as u64,
                size: CASSIUS_SIZE as u64,
            },
            empty_region,
            empty_region,
            empty_region,
        ],
    });

    // 4a. 正例：提升 cassius.bin
    let (err, tvm_id) = promote(0, 0, CASSIUS_ENTRY, 0, &desc.0 as *const AtfTvmDesc as usize);
    if err != 0 || tvm_id != 1 {
        crate::println!(
            "[longinus] FAIL 4a：promote cassius 失败（err={:#x} tvm_id={}）",
            err,
            tvm_id
        );
        halt();
    }

    // 4b. 负例：保留参数 a0 != 0
    let (err, _) = promote(1, 0, CASSIUS_ENTRY, 0, &desc.0 as *const AtfTvmDesc as usize);
    if err != SBI_ERR_INVALID_PARAM {
        crate::println!(
            "[longinus] FAIL 4b：a0!=0 应返回 INVALID_PARAM，实际 {:#x}",
            err
        );
        halt();
    }

    // 4c. 负例：region 指向 M-mode 固件区（0x8000_0000）
    let mut bad_fw_desc = desc;
    bad_fw_desc.0.entry_gpa = 0x8000_0000;
    bad_fw_desc.0.regions[0] = RegionDesc {
        gpa: 0x8000_0000,
        size: 0x1000,
    };
    let (err, _) = promote(
        0,
        0,
        0x8000_0000,
        0,
        &bad_fw_desc.0 as *const AtfTvmDesc as usize,
    );
    if err != SBI_ERR_INVALID_ADDRESS {
        crate::println!(
            "[longinus] FAIL 4c：固件区 region 应返回 INVALID_ADDRESS，实际 {:#x}",
            err
        );
        halt();
    }

    // 4d. 负例：半途 OOM 回滚（region 0 分配 4 页成功，region 1 申请整池 0xFA00_0000 触发 OOM）
    let mut oom_desc = desc;
    oom_desc.0.entry_gpa = 0x1_7b00_0000;
    oom_desc.0.region_count = 2;
    oom_desc.0.regions[0] = RegionDesc {
        gpa: 0x1_7b00_0000,
        size: 0x4000,
    };
    oom_desc.0.regions[1] = RegionDesc {
        gpa: 0x8100_0000,
        size: 0xfa00_0000,
    };
    let (err, _) = promote(
        0,
        0,
        0x1_7b00_0000,
        0,
        &oom_desc.0 as *const AtfTvmDesc as usize,
    );
    if err != SBI_ERR_OUT_OF_MEMORY {
        crate::println!(
            "[longinus] FAIL 4d：OOM 场景应返回 OUT_OF_MEMORY，实际 {:#x}",
            err
        );
        halt();
    }

    // 4e. 负例：销毁不存在的 TVM
    let (err, _) = destroy(99);
    if err != SBI_ERR_INVALID_PARAM {
        crate::println!(
            "[longinus] FAIL 4e：destroy(99) 应返回 INVALID_PARAM，实际 {:#x}",
            err
        );
        halt();
    }

    // 4f. 正例：销毁 tvm_id=1，再双删验证被拒
    let (err, _) = destroy(tvm_id);
    if err != 0 {
        crate::println!("[longinus] FAIL 4f：destroy(1) 失败（err={:#x}）", err);
        halt();
    }
    let (err, _) = destroy(tvm_id);
    if err != SBI_ERR_INVALID_PARAM {
        crate::println!(
            "[longinus] FAIL 4f：重复 destroy(1) 应返回 INVALID_PARAM，实际 {:#x}",
            err
        );
        halt();
    }

    // 4g. 正例：再次 promote 复用 tvm_id=1 并 destroy，确认 ID 与页池归零闭环
    let (err, tvm_id2) = promote(0, 0, CASSIUS_ENTRY, 0, &desc.0 as *const AtfTvmDesc as usize);
    if err != 0 || tvm_id2 != 1 {
        crate::println!(
            "[longinus] FAIL 4g：二次 promote 复用 ID 失败（err={:#x} tvm_id={}）",
            err,
            tvm_id2
        );
        halt();
    }
    let (err, _) = destroy(tvm_id2);
    if err != 0 {
        crate::println!("[longinus] FAIL 4g：二次 destroy 失败（err={:#x}）", err);
        halt();
    }

    crate::println!(
        "[longinus] PASS 4：COVH promote_to_tvm / destroy_tvm（正例、负例、OOM 回滚与 ID/页复用）全部通过"
    );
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
        // 前两条检查都过了：接着把宿主升级成最小 hypervisor，进 VS 去验 COVG 路径。
        // （这一步永远不会"返回"——VS 里把结论打完之后停机。）
        enter_vs()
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
