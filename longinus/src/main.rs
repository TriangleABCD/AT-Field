// SPDX-License-Identifier: Apache-2.0

#![no_std]
#![no_main]

mod uart;

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
#[cfg(feature = "self-tests")]
use core::sync::atomic::{AtomicUsize, Ordering};

global_asm!(include_str!("start.S"));
global_asm!(include_str!("trap.S"));

unsafe extern "C" {
    fn longinus_trap_vector();
    #[cfg(feature = "self-tests")]
    fn longinus_vs_trap();
}

const EXT_COVH: usize = 0x434f_5648;
const EID_SRST: usize = 0x5352_5354;
const FID_GET_TSM_INFO: usize = 0;
const FID_PROMOTE_TO_TVM: usize = 7;
const FID_DESTROY_TVM: usize = 8;
const FID_RUN_TVM_VCPU: usize = 15;

const EXIT_KIND_ECALL: usize = 1;
#[cfg(feature = "self-tests")]
const EXIT_KIND_FAULT: usize = 2;

const TVM_DESC_MAGIC: u32 = 0x5646_5441;
const TVM_DESC_VERSION: u32 = 1;
const CASSIUS_ENTRY: usize = 0x9000_0000;
const CASSIUS_SIZE: usize = 0x4_0000;

const BOOT_HART: usize = 0;

#[cfg(feature = "self-tests")]
const EID_COVG: usize = 0x434f_5647;
#[cfg(feature = "self-tests")]
const CONFIDENTIAL_START: usize = 0x1_8000_0000;
#[cfg(feature = "self-tests")]
const HOST_SCRATCH: usize = 0x8ff0_0000;
#[cfg(feature = "self-tests")]
static EXPECTED_FAULT_ADDRESS: AtomicUsize = AtomicUsize::new(0);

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

// 128-byte alignment guarantees the 104-byte descriptor never crosses a 4 KiB page boundary.
#[repr(C, align(128))]
#[derive(Clone, Copy)]
struct AlignedDesc(AtfTvmDesc);

#[repr(C, align(8))]
#[derive(Clone, Copy)]
struct ExitBlock {
    kind: u64,
    scause: u64,
    sepc: u64,
    stval: u64,
    gprs: [u64; 4],
}

impl ExitBlock {
    const fn zeroed() -> Self {
        Self {
            kind: 0,
            scause: 0,
            sepc: 0,
            stval: 0,
            gprs: [0; 4],
        }
    }
}

const _: () = {
    assert!(core::mem::size_of::<AtfTvmDesc>() == 104);
    assert!(core::mem::offset_of!(AtfTvmDesc, regions) == 40);
    assert!(core::mem::size_of::<ExitBlock>() == 64);
};

#[unsafe(no_mangle)]
extern "C" fn rust_main(hart_id: usize, fdt: usize) -> ! {
    if hart_id != BOOT_HART {
        halt()
    }

    install_trap_vector();
    crate::println!("[longinus] boot: hart {}, fdt {:#x}", hart_id, fdt);

    #[cfg(feature = "self-tests")]
    {
        check_host_ram();
        check_covh_self_tests();
        check_promote_self_tests();
        check_run_self_tests();
        check_confidential_region();
        halt()
    }

    #[cfg(not(feature = "self-tests"))]
    {
        run_tvm_lifecycle();
        crate::println!("[longinus] shutdown");
        sbi_shutdown()
    }
}

fn covh_get_tsm_info(buf_pa: usize, len: usize) -> (usize, usize) {
    let (err, val): (usize, usize);
    // SAFETY: Issues COVH FID 0 ecall following SBI calling convention.
    unsafe {
        asm!(
            "ecall",
            inlateout("a0") buf_pa => err,
            inlateout("a1") len => val,
            in("a6") FID_GET_TSM_INFO,
            in("a7") EXT_COVH,
            options(nostack)
        );
    }
    (err, val)
}

fn covh_promote(a0: usize, a1: usize, a2: usize, a3: usize, a4: usize) -> (usize, usize) {
    let (err, val): (usize, usize);
    // SAFETY: Issues COVH FID 7 ecall following SBI calling convention.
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
}

fn covh_destroy(tvm_id: usize) -> (usize, usize) {
    let (err, val): (usize, usize);
    // SAFETY: Issues COVH FID 8 ecall following SBI calling convention.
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
}

fn covh_run_tvm_vcpu(tvm_id: usize, vcpu_id: usize) -> (usize, usize) {
    let (err, val): (usize, usize);
    // SAFETY: Issues COVH FID 15 ecall following SBI calling convention.
    unsafe {
        asm!(
            "ecall",
            inlateout("a0") tvm_id => err,
            inlateout("a1") vcpu_id => val,
            in("a6") FID_RUN_TVM_VCPU,
            in("a7") EXT_COVH,
            options(nostack)
        );
    }
    (err, val)
}

fn cassius_desc(exit_block_addr: u64) -> AlignedDesc {
    let empty = RegionDesc { gpa: 0, size: 0 };
    AlignedDesc(AtfTvmDesc {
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
            empty,
            empty,
            empty,
        ],
    })
}

#[cfg(not(feature = "self-tests"))]
fn run_tvm_lifecycle() {
    #[repr(C, align(8))]
    struct TsmInfoBuf([u32; 12]);

    let mut info_buf = TsmInfoBuf([0u32; 12]);
    let (err, len) = covh_get_tsm_info(info_buf.0.as_mut_ptr() as usize, 48);
    let info = &info_buf.0;
    let caps = (info[4] as u64) | ((info[5] as u64) << 32);
    let max_vcpus = (info[8] as u64) | ((info[9] as u64) << 32);
    if err != 0 || len != 48 || info[0] != 2 || caps != 1 || max_vcpus != 1 {
        crate::println!("[longinus] ERROR: get_tsm_info failed (err={:#x}, len={})", err, len);
        sbi_shutdown();
    }
    crate::println!(
        "[longinus] tsm ready: impl {:#x}, caps {:#x}, max_vcpus {}",
        info[1],
        caps,
        max_vcpus
    );

    let exit_block = ExitBlock::zeroed();
    let desc = cassius_desc(&exit_block as *const ExitBlock as u64);
    let (err, tvm_id) = covh_promote(0, 0, CASSIUS_ENTRY, 0, &desc.0 as *const AtfTvmDesc as usize);
    if err != 0 {
        crate::println!("[longinus] ERROR: promote_to_tvm failed (err={:#x})", err);
        sbi_shutdown();
    }
    crate::println!(
        "[longinus] promoted cassius -> tvm_id {} (entry {:#x}, size {} KiB)",
        tvm_id,
        CASSIUS_ENTRY,
        CASSIUS_SIZE / 1024
    );

    let (err, kind) = covh_run_tvm_vcpu(tvm_id, 0);
    // SAFETY: `exit_block` is live on stack and was written by TSM before `covh_run_tvm_vcpu` returned.
    let block = unsafe { core::ptr::read_volatile(&exit_block) };
    if err != 0
        || kind != EXIT_KIND_ECALL
        || block.kind != EXIT_KIND_ECALL as u64
        || block.gprs[0] != EID_SRST as u64
        || block.gprs[1] != 0
        || block.gprs[2] != 0
    {
        crate::println!(
            "[longinus] ERROR: unexpected TVM exit (err={:#x}, kind={}, block.kind={}, eid={:#x}, scause={:#x}, sepc={:#x})",
            err,
            kind,
            block.kind,
            block.gprs[0],
            block.scause,
            block.sepc
        );
        sbi_shutdown();
    }
    crate::println!(
        "[longinus] tvm {} exited: kind {}, eid {:#x}, sepc {:#x}",
        tvm_id,
        kind,
        block.gprs[0],
        block.sepc
    );

    let (err, _) = covh_destroy(tvm_id);
    if err != 0 {
        crate::println!("[longinus] ERROR: destroy_tvm({}) failed (err={:#x})", tvm_id, err);
        sbi_shutdown();
    }
    crate::println!("[longinus] destroyed tvm_id {}", tvm_id);
}

#[cfg(not(feature = "self-tests"))]
fn sbi_shutdown() -> ! {
    const FID_SYSTEM_RESET: usize = 0;
    const RESET_TYPE_SHUTDOWN: usize = 0;
    const RESET_REASON_NONE: usize = 0;
    // SAFETY: Issues SBI System Reset Shutdown ecall (forwarded to RustSBI by AT Field).
    unsafe {
        asm!(
            "ecall",
            in("a0") RESET_TYPE_SHUTDOWN,
            in("a1") RESET_REASON_NONE,
            in("a6") FID_SYSTEM_RESET,
            in("a7") EID_SRST,
            options(nostack)
        );
    }
    halt()
}

#[cfg(feature = "self-tests")]
fn enter_vs() -> ! {
    let mut tmp: usize = 0;
    // SAFETY: Running in HS-mode with H extension verified by AT Field; CSR writes enter VS-mode.
    unsafe {
        asm!(
            "csrw hgatp, zero",
            "csrw vsatp, zero",
            "csrw vstvec, {}",
            in(reg) longinus_vs_trap as *const () as usize,
        );
        asm!("csrr {}, hstatus", out(reg) tmp, options(nomem, nostack));
        tmp |= (1 << 7) | (1 << 8);
        asm!("csrw hstatus, {}", in(reg) tmp);
        asm!("csrw sepc, {}", in(reg) guest_main as *const () as usize);
        asm!("csrr {}, sstatus", out(reg) tmp, options(nomem, nostack));
        tmp = (tmp | (1 << 8)) & !(1 << 1);
        asm!("csrw sstatus, {}", in(reg) tmp);
        asm!("sret", options(noreturn));
    }
}

#[cfg(feature = "self-tests")]
#[unsafe(no_mangle)]
extern "C" fn guest_main() -> ! {
    crate::println!("[guest] 已在 VS-mode（hgatp/vsatp 都是 bare）");

    let ret: usize;
    // SAFETY: Issues a COVG ecall from VS-mode to TSM.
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

#[unsafe(no_mangle)]
extern "C" fn longinus_vs_trap_report(cause: usize, epc: usize, tval: usize) -> ! {
    crate::println!(
        "[guest] VS trap：vscause {:#x}，vsepc {:#x}，vstval {:#x}",
        cause,
        epc,
        tval
    );
    halt()
}

#[cfg(feature = "self-tests")]
fn check_covh_self_tests() {
    const SBI_ERR_INVALID_ADDRESS: usize = usize::MAX - 4;

    #[repr(C, align(8))]
    struct TsmInfoBuf([u32; 12]);

    let mut buf = TsmInfoBuf([0u32; 12]);
    let (error, value) = covh_get_tsm_info(buf.0.as_mut_ptr() as usize, 48);
    let info = &buf.0;
    let caps = (info[4] as u64) | ((info[5] as u64) << 32);
    let max_vcpus = (info[8] as u64) | ((info[9] as u64) << 32);
    if error != 0 || value != 48 || info[0] != 2 || caps != 1 || max_vcpus != 1 {
        crate::println!("[longinus] FAIL 3：get_tsm_info 的返回不符合 ABI 草案");
        halt();
    }

    let (bad_err, _) = covh_get_tsm_info(0x8000_0000, 48);
    if bad_err != SBI_ERR_INVALID_ADDRESS {
        crate::println!(
            "[longinus] FAIL 3b：指向固件区的 get_tsm_info 应返回 INVALID_ADDRESS，实际 {:#x}",
            bad_err
        );
        halt();
    }
    crate::println!("[longinus] PASS 3：COVH get_tsm_info 返回 48 字节且拒绝固件区缓冲");
}

#[cfg(feature = "self-tests")]
fn check_promote_self_tests() {
    const SBI_ERR_INVALID_PARAM: usize = (-3isize) as usize;
    const SBI_ERR_INVALID_ADDRESS: usize = (-5isize) as usize;
    const SBI_ERR_OUT_OF_MEMORY: usize = (-16isize) as usize;

    let exit_block = ExitBlock::zeroed();
    let desc = cassius_desc(&exit_block as *const ExitBlock as u64);

    let (err, tvm_id) = covh_promote(0, 0, CASSIUS_ENTRY, 0, &desc.0 as *const AtfTvmDesc as usize);
    if err != 0 || tvm_id != 1 {
        crate::println!(
            "[longinus] FAIL 4a：promote cassius 失败（err={:#x} tvm_id={}）",
            err,
            tvm_id
        );
        halt();
    }

    let (err, _) = covh_promote(1, 0, CASSIUS_ENTRY, 0, &desc.0 as *const AtfTvmDesc as usize);
    if err != SBI_ERR_INVALID_PARAM {
        crate::println!(
            "[longinus] FAIL 4b：a0!=0 应返回 INVALID_PARAM，实际 {:#x}",
            err
        );
        halt();
    }

    let mut bad_fw_desc = desc;
    bad_fw_desc.0.entry_gpa = 0x8000_0000;
    bad_fw_desc.0.regions[0] = RegionDesc {
        gpa: 0x8000_0000,
        size: 0x1000,
    };
    let (err, _) = covh_promote(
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
    let (err, _) = covh_promote(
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

    let (err, _) = covh_destroy(99);
    if err != SBI_ERR_INVALID_PARAM {
        crate::println!(
            "[longinus] FAIL 4e：destroy(99) 应返回 INVALID_PARAM，实际 {:#x}",
            err
        );
        halt();
    }

    let (err, _) = covh_destroy(tvm_id);
    if err != 0 {
        crate::println!("[longinus] FAIL 4f：destroy(1) 失败（err={:#x}）", err);
        halt();
    }
    let (err, _) = covh_destroy(tvm_id);
    if err != SBI_ERR_INVALID_PARAM {
        crate::println!(
            "[longinus] FAIL 4f：重复 destroy(1) 应返回 INVALID_PARAM，实际 {:#x}",
            err
        );
        halt();
    }

    let (err, tvm_id2) = covh_promote(0, 0, CASSIUS_ENTRY, 0, &desc.0 as *const AtfTvmDesc as usize);
    if err != 0 || tvm_id2 != 1 {
        crate::println!(
            "[longinus] FAIL 4g：二次 promote 复用 ID 失败（err={:#x} tvm_id={}）",
            err,
            tvm_id2
        );
        halt();
    }
    let (err, _) = covh_destroy(tvm_id2);
    if err != 0 {
        crate::println!("[longinus] FAIL 4g：二次 destroy 失败（err={:#x}）", err);
        halt();
    }

    crate::println!(
        "[longinus] PASS 4：COVH promote_to_tvm / destroy_tvm（正例、负例、OOM 回滚与 ID/页复用）全部通过"
    );
}

#[cfg(feature = "self-tests")]
fn check_run_self_tests() {
    const SBI_ERR_INVALID_PARAM: usize = (-3isize) as usize;

    let (err, _) = covh_run_tvm_vcpu(0, 0);
    if err != SBI_ERR_INVALID_PARAM {
        crate::println!("[longinus] FAIL 5a：tvm_id=0 未返回 INVALID_PARAM（{:#x}）", err);
        halt();
    }
    let (err, _) = covh_run_tvm_vcpu(99, 0);
    if err != SBI_ERR_INVALID_PARAM {
        crate::println!("[longinus] FAIL 5a：不存在的 tvm_id 未返回 INVALID_PARAM（{:#x}）", err);
        halt();
    }

    let exit_block = ExitBlock::zeroed();
    let desc = cassius_desc(&exit_block as *const ExitBlock as u64);
    let (err, tvm_id) = covh_promote(0, 0, CASSIUS_ENTRY, 0, &desc.0 as *const AtfTvmDesc as usize);
    if err != 0 || tvm_id == 0 {
        crate::println!("[longinus] FAIL 5b：promote 失败（err={:#x}）", err);
        halt();
    }

    let (err, _) = covh_run_tvm_vcpu(tvm_id, 1);
    if err != SBI_ERR_INVALID_PARAM {
        crate::println!("[longinus] FAIL 5b：vcpu_id=1 未返回 INVALID_PARAM（{:#x}）", err);
        halt();
    }

    let (err, kind) = covh_run_tvm_vcpu(tvm_id, 0);
    // SAFETY: `exit_block` is live on stack and was written by TSM before `covh_run_tvm_vcpu` returned.
    let first = unsafe { core::ptr::read_volatile(&exit_block) };
    if err != 0
        || kind != EXIT_KIND_ECALL
        || first.kind != EXIT_KIND_ECALL as u64
        || first.scause != 10
        || first.sepc < CASSIUS_ENTRY as u64
        || first.sepc >= (CASSIUS_ENTRY + CASSIUS_SIZE) as u64
        || first.gprs != [EID_SRST as u64, 0, 0, 0]
    {
        crate::println!(
            "[longinus] FAIL 5c：首次 run 退出不符（err={:#x} kind={} block.kind={} scause={} sepc={:#x} gprs={:#x?}）",
            err,
            kind,
            first.kind,
            first.scause,
            first.sepc,
            first.gprs
        );
        halt();
    }

    // Re-entering resumes at `sepc + 4`, where cassius executes `wfi` and traps via mstatus.TW=1.
    let (err, kind) = covh_run_tvm_vcpu(tvm_id, 0);
    // SAFETY: Same live stack `exit_block` written by TSM during the second run.
    let second = unsafe { core::ptr::read_volatile(&exit_block) };
    if err != 0
        || kind != EXIT_KIND_FAULT
        || second.kind != EXIT_KIND_FAULT as u64
        || second.scause != 2
        || second.sepc < first.sepc + 4
        || second.gprs != [0; 4]
    {
        crate::println!(
            "[longinus] FAIL 5d：重入故障退出不符（err={:#x} kind={} block.kind={} scause={} sepc={:#x} gprs={:#x?}）",
            err,
            kind,
            second.kind,
            second.scause,
            second.sepc,
            second.gprs
        );
        halt();
    }

    let (err, _) = covh_destroy(tvm_id);
    if err != 0 {
        crate::println!("[longinus] FAIL 5e：run 后 destroy 失败（err={:#x}）", err);
        halt();
    }

    crate::println!(
        "[longinus] PASS 5：COVH run_tvm_vcpu（cassius 实跑、SRST 退出、sepc+4 重入与 TW 故障隔离）全部通过"
    );
}

fn install_trap_vector() {
    // SAFETY: `longinus_trap_vector` is a 16-byte aligned S-mode trap entry in trap.S.
    unsafe {
        asm!(
            "csrw stvec, {}",
            in(reg) longinus_trap_vector as *const () as usize,
            options(nostack)
        )
    };
}

#[cfg(feature = "self-tests")]
fn check_host_ram() {
    const PATTERN: usize = 0x5a5a_1234_5678_9abc;

    static mut PROBE: usize = 0;
    // SAFETY: Single boot hart, no concurrent access to `PROBE`.
    unsafe {
        let cell = &raw mut PROBE;
        *cell = PATTERN;
        if cell.read_volatile() != PATTERN {
            crate::println!("[longinus] FAIL 1a：.bss 写读不一致");
            halt();
        }
    }
    crate::println!("[longinus] PASS 1a：.bss 可读写（镜像所在段）");

    // SAFETY: `HOST_SCRATCH` is unused host RAM; original value is restored after probing.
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

#[cfg(feature = "self-tests")]
fn check_confidential_region() {
    crate::println!(
        "[longinus] 即将读机密区 {:#x}：预期被 PMP 拒绝（load access fault）",
        CONFIDENTIAL_START
    );

    EXPECTED_FAULT_ADDRESS.store(CONFIDENTIAL_START, Ordering::Relaxed);

    // SAFETY: Intentional out-of-bounds probe into confidential memory expected to trap.
    let value = unsafe { (CONFIDENTIAL_START as *const usize).read_volatile() };

    EXPECTED_FAULT_ADDRESS.store(0, Ordering::Relaxed);
    crate::println!(
        "[longinus] FAIL 2：机密区竟然可读，读到 {:#x}（PMP/Smepmp 没生效）",
        value
    );
}

#[unsafe(no_mangle)]
extern "C" fn longinus_trap_report(cause: usize, epc: usize, tval: usize) -> ! {
    let interrupt = cause >> (usize::BITS - 1) != 0;
    let code = cause & !(1 << (usize::BITS - 1));

    if interrupt {
        crate::println!("[longinus] TRAP：中断 {}，sepc {:#x}", code, epc);
        halt();
    }

    crate::println!(
        "[longinus] TRAP：scause {} ({}), sepc {:#x}, stval {:#x}",
        code,
        cause_name(code),
        epc,
        tval
    );

    #[cfg(feature = "self-tests")]
    {
        let expected = EXPECTED_FAULT_ADDRESS.load(Ordering::Relaxed);
        if expected != 0 && tval == expected && matches!(code, 5 | 7) {
            crate::println!(
                "[longinus] PASS 2：机密区访问被拒（scause {} = {}，stval {:#x}）",
                code,
                cause_name(code),
                tval
            );
            enter_vs()
        }
    }

    crate::println!("[longinus] 意外 trap");
    halt()
}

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

fn halt() -> ! {
    loop {
        // SAFETY: wfi is side-effect free.
        unsafe { asm!("wfi", options(nomem, nostack)) }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    crate::println!("[longinus] panic: {:?}", info);
    halt()
}
