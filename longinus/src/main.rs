// SPDX-License-Identifier: Apache-2.0

#![no_std]
#![no_main]

mod uart;

use core::arch::{asm, global_asm};
use core::panic::PanicInfo;
use core::sync::atomic::{AtomicUsize, Ordering};

global_asm!(include_str!("start.S"));
global_asm!(include_str!("trap.S"));

unsafe extern "C" {
    fn longinus_trap_vector();
    fn longinus_vs_trap();
}

const EID_COVG: usize = 0x434f_5647;
const CONFIDENTIAL_START: usize = 0x1_8000_0000;
const HOST_SCRATCH: usize = 0x8ff0_0000;
const BOOT_HART: usize = 0;

static EXPECTED_FAULT_ADDRESS: AtomicUsize = AtomicUsize::new(0);

#[unsafe(no_mangle)]
extern "C" fn rust_main(hart_id: usize, fdt: usize) -> ! {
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
        "[guest] VS trap：vscause {:#x}，vsepc {:#x}，vstval {:#x}（不该发生）",
        cause,
        epc,
        tval
    );
    halt()
}

fn check_covh() {
    const EXT_COVH: usize = 0x434f_5648;
    const FID_GET_TSM_INFO: usize = 0;
    const SBI_ERR_INVALID_ADDRESS: usize = usize::MAX - 4;

    #[repr(C, align(8))]
    struct TsmInfoBuf([u32; 12]);

    let mut buf = TsmInfoBuf([0u32; 12]);
    let (error, value): (usize, usize);
    // SAFETY: `buf` is an 8-byte aligned writable stack buffer; issues COVH FID 0 ecall.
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

    let bad_err: usize;
    // SAFETY: Negative test passing firmware address 0x8000_0000; TSM rejects without writing.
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

fn check_promote_and_destroy() {
    const EXT_COVH: usize = 0x434f_5648;
    const FID_PROMOTE_TO_TVM: usize = 7;
    const FID_DESTROY_TVM: usize = 8;

    const SBI_ERR_INVALID_PARAM: usize = (-3isize) as usize;
    const SBI_ERR_INVALID_ADDRESS: usize = (-5isize) as usize;
    const SBI_ERR_OUT_OF_MEMORY: usize = (-16isize) as usize;

    const TVM_DESC_MAGIC: u32 = 0x5646_5441;
    const TVM_DESC_VERSION: u32 = 1;
    const CASSIUS_ENTRY: usize = 0x9000_0000;
    const CASSIUS_SIZE: usize = 0x4_0000;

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
    struct ExitBlock([u64; 8]);

    const _: () = {
        assert!(core::mem::size_of::<AtfTvmDesc>() == 104);
        assert!(core::mem::offset_of!(AtfTvmDesc, regions) == 40);
        assert!(core::mem::size_of::<ExitBlock>() == 64);
    };

    let promote = |a0: usize, a1: usize, a2: usize, a3: usize, a4: usize| -> (usize, usize) {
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
    };

    let destroy = |tvm_id: usize| -> (usize, usize) {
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

    let (err, tvm_id) = promote(0, 0, CASSIUS_ENTRY, 0, &desc.0 as *const AtfTvmDesc as usize);
    if err != 0 || tvm_id != 1 {
        crate::println!(
            "[longinus] FAIL 4a：promote cassius 失败（err={:#x} tvm_id={}）",
            err,
            tvm_id
        );
        halt();
    }

    let (err, _) = promote(1, 0, CASSIUS_ENTRY, 0, &desc.0 as *const AtfTvmDesc as usize);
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

    let (err, _) = destroy(99);
    if err != SBI_ERR_INVALID_PARAM {
        crate::println!(
            "[longinus] FAIL 4e：destroy(99) 应返回 INVALID_PARAM，实际 {:#x}",
            err
        );
        halt();
    }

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
        enter_vs()
    } else {
        crate::println!("[longinus] 意外 trap（不是我们预期的机密区违例）");
    }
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

fn read_sstatus() -> usize {
    let value: usize;
    // SAFETY: `sstatus` is readable in S-mode.
    unsafe { asm!("csrr {}, sstatus", out(reg) value, options(nomem, nostack)) };
    value
}

fn read_satp() -> usize {
    let value: usize;
    // SAFETY: `satp` is readable in S-mode.
    unsafe { asm!("csrr {}, satp", out(reg) value, options(nomem, nostack)) };
    value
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
