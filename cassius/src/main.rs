// SPDX-License-Identifier: Apache-2.0

#![no_std]
#![no_main]

mod uart;

use core::arch::{asm, global_asm};
use core::mem::size_of;
use core::panic::PanicInfo;

global_asm!(include_str!("start.S"));

const EID_COVG: usize = 0x434f_5647;
const EID_SRST: usize = 0x5352_5354;
const FID_SYSTEM_RESET: usize = 0;
const RESET_TYPE_SHUTDOWN: usize = 0;
const RESET_REASON_NONE: usize = 0;

const FID_GET_ATTCAPS: usize = 6;
const FID_EXTEND_MEASUREMENT: usize = 7;
const FID_GET_EVIDENCE: usize = 8;
const FID_READ_MEASUREMENT: usize = 10;

const HASH_ALG_SHA384: u32 = 0;
const ATTEST_FORMAT_ATFIELD_RAW: u32 = 1 << 16;
const EVIDENCE_MAGIC: u32 = 0x4546_5441;
const DIGEST_LEN: usize = 48;
const PAGE_SIZE: usize = 4096;

#[repr(C)]
#[derive(Clone, Copy)]
struct MeasurementRegisterDescriptor {
    hash_algorithm: u32,
    measurement_type: u32,
    tcg_pcr_index: u8,
    _pad: [u8; 3],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AttestationCapabilities {
    tcb_svn: u64,
    hash_algorithm: u32,
    certificate_formats: u32,
    initial_measurements: u8,
    runtime_measurements: u8,
    _pad: [u8; 2],
    msmt_regs: [MeasurementRegisterDescriptor; 26],
    _tail_pad: [u8; 4],
}

#[repr(C)]
#[derive(Clone, Copy)]
struct AtfEvidence {
    magic: u32,
    version: u32,
    tvm_id: u32,
    _pad: u32,
    tcb_svn: u64,
    challenge: [u8; DIGEST_LEN],
    measurements: [[u8; DIGEST_LEN]; 5],
    tag: [u8; DIGEST_LEN],
}

const _: () = {
    assert!(size_of::<AttestationCapabilities>() == 336);
    assert!(size_of::<AtfEvidence>() == 360);
};

#[repr(C, align(4096))]
struct PageBuf([u8; PAGE_SIZE]);

static mut CAPS_PAGE: PageBuf = PageBuf([0; PAGE_SIZE]);
static mut IO_PAGE: PageBuf = PageBuf([0; PAGE_SIZE]);
static mut EVIDENCE_PAGE: PageBuf = PageBuf([0; PAGE_SIZE]);

#[unsafe(no_mangle)]
extern "C" fn rust_main(vcpu_id: usize, entry: usize) -> ! {
    crate::println!("[cassius] boot: vcpu {}, entry {:#x}", vcpu_id, entry);
    run_covg_attestation();
    #[cfg(feature = "self-tests")]
    run_covg_negative_tests();
    crate::println!("[cassius] shutdown");
    sbi_shutdown()
}

fn run_covg_attestation() {
    let caps_gpa = (&raw mut CAPS_PAGE) as usize;
    let io_gpa = (&raw mut IO_PAGE) as usize;
    let ev_gpa = (&raw mut EVIDENCE_PAGE) as usize;

    let (err, len) = covg_call2(FID_GET_ATTCAPS, caps_gpa, PAGE_SIZE);
    // SAFETY: `CAPS_PAGE` is 4 KiB-aligned single-vCPU static memory written by TSM.
    let caps = unsafe { (caps_gpa as *const AttestationCapabilities).read_volatile() };
    if err != 0
        || len != size_of::<AttestationCapabilities>()
        || caps.hash_algorithm != HASH_ALG_SHA384
        || caps.certificate_formats != ATTEST_FORMAT_ATFIELD_RAW
        || caps.initial_measurements != 3
        || caps.runtime_measurements != 2
    {
        crate::println!("[cassius] ERROR: get_attcaps failed (err={:#x}, len={})", err, len);
        halt();
    }
    crate::println!(
        "[cassius] attcaps: alg sha384, fmt {:#x}, regs {} init + {} rt",
        caps.certificate_formats,
        caps.initial_measurements,
        caps.runtime_measurements
    );

    let (err, len) = covg_call3(FID_READ_MEASUREMENT, io_gpa, DIGEST_LEN, 0);
    let tsm_msmt = read_digest(io_gpa);
    if err != 0 || len != DIGEST_LEN || tsm_msmt == [0; DIGEST_LEN] {
        crate::println!("[cassius] ERROR: read_measurement(0) failed (err={:#x})", err);
        halt();
    }
    crate::print!("[cassius] tsm msmt[0]: ");
    print_hex_prefix(&tsm_msmt);
    crate::println!("...");

    let (err, len) = covg_call3(FID_READ_MEASUREMENT, io_gpa, DIGEST_LEN, 1);
    let tvm_msmt = read_digest(io_gpa);
    if err != 0 || len != DIGEST_LEN || tvm_msmt == [0; DIGEST_LEN] || tvm_msmt == tsm_msmt {
        crate::println!("[cassius] ERROR: read_measurement(1) failed (err={:#x})", err);
        halt();
    }
    crate::print!("[cassius] tvm msmt[1]: ");
    print_hex_prefix(&tvm_msmt);
    crate::println!("...");

    const RTMR_INPUT: [u8; DIGEST_LEN] = [0x42; DIGEST_LEN];
    write_digest(io_gpa, &RTMR_INPUT);
    let (err, _) = covg_call3(FID_EXTEND_MEASUREMENT, io_gpa, DIGEST_LEN, 3);
    if err != 0 {
        crate::println!("[cassius] ERROR: extend_measurement(3) failed (err={:#x})", err);
        halt();
    }

    let (err, len) = covg_call3(FID_READ_MEASUREMENT, io_gpa, DIGEST_LEN, 3);
    let rtmr3 = read_digest(io_gpa);
    if err != 0 || len != DIGEST_LEN || rtmr3 == [0; DIGEST_LEN] {
        crate::println!("[cassius] ERROR: read_measurement(3) failed (err={:#x})", err);
        halt();
    }
    crate::print!("[cassius] rtmr[3]: ");
    print_hex_prefix(&rtmr3);
    crate::println!("...");

    const CHALLENGE: [u8; DIGEST_LEN] = [0xa5; DIGEST_LEN];
    write_digest(io_gpa, &CHALLENGE);
    let (err, len) = covg_get_evidence(
        0,
        0,
        io_gpa,
        ATTEST_FORMAT_ATFIELD_RAW as usize,
        ev_gpa,
        PAGE_SIZE,
    );
    // SAFETY: `EVIDENCE_PAGE` is 4 KiB-aligned single-vCPU static memory written by TSM.
    let ev = unsafe { (ev_gpa as *const AtfEvidence).read_volatile() };
    if err != 0
        || len != size_of::<AtfEvidence>()
        || ev.magic != EVIDENCE_MAGIC
        || ev.version != 1
        || ev.tvm_id == 0
        || ev.tcb_svn != 1
        || ev.challenge != CHALLENGE
        || ev.measurements[0] != tsm_msmt
        || ev.measurements[1] != tvm_msmt
        || ev.measurements[2] != [0; DIGEST_LEN]
        || ev.measurements[3] != rtmr3
        || ev.tag == [0; DIGEST_LEN]
    {
        crate::println!(
            "[cassius] ERROR: get_evidence failed (err={:#x}, len={}, magic={:#x})",
            err,
            len,
            ev.magic
        );
        halt();
    }
    crate::print!("[cassius] evidence: magic ATFE, tvm {}, tag ", ev.tvm_id);
    print_hex_prefix(&ev.tag);
    crate::println!("...");
}

#[cfg(feature = "self-tests")]
fn run_covg_negative_tests() {
    const SBI_ERR_NOT_SUPPORTED: usize = (-2isize) as usize;
    const SBI_ERR_INVALID_PARAM: usize = (-3isize) as usize;
    const SBI_ERR_INVALID_ADDRESS: usize = (-5isize) as usize;
    const UART_MMIO_GPA: usize = 0x1000_0000;
    const UNMAPPED_GPA: usize = 0x9005_0000;

    let io_gpa = (&raw mut IO_PAGE) as usize;
    let ev_gpa = (&raw mut EVIDENCE_PAGE) as usize;

    let (err, _) = covg_call2(0, io_gpa, PAGE_SIZE);
    if err != SBI_ERR_NOT_SUPPORTED {
        crate::println!("[cassius] FAIL COVG: 未实现 FID 0 应返回 NOT_SUPPORTED（{:#x}）", err);
        halt();
    }
    let (err, _) = covg_call2(FID_GET_ATTCAPS, io_gpa + 8, PAGE_SIZE);
    if err != SBI_ERR_INVALID_ADDRESS {
        crate::println!("[cassius] FAIL COVG: 非页对齐 GPA 应被拒（{:#x}）", err);
        halt();
    }
    let (err, _) = covg_call3(FID_READ_MEASUREMENT, UNMAPPED_GPA, DIGEST_LEN, 0);
    if err != SBI_ERR_INVALID_ADDRESS {
        crate::println!("[cassius] FAIL COVG: 未映射 GPA 应被拒（{:#x}）", err);
        halt();
    }
    let (err, _) = covg_call3(FID_READ_MEASUREMENT, UART_MMIO_GPA, DIGEST_LEN, 0);
    if err != SBI_ERR_INVALID_PARAM {
        crate::println!("[cassius] FAIL COVG: UART MMIO 困惑代理 GPA 应被拒（{:#x}）", err);
        halt();
    }
    for ro_idx in 0..3 {
        let (err, _) = covg_call3(FID_EXTEND_MEASUREMENT, io_gpa, DIGEST_LEN, ro_idx);
        if err != SBI_ERR_INVALID_PARAM {
            crate::println!(
                "[cassius] FAIL COVG: 只读初始度量 idx={} 不得 extend（{:#x}）",
                ro_idx,
                err
            );
            halt();
        }
    }
    let (err, _) = covg_call3(FID_READ_MEASUREMENT, io_gpa, DIGEST_LEN, 5);
    if err != SBI_ERR_INVALID_PARAM {
        crate::println!("[cassius] FAIL COVG: 越界 idx=5 应被拒（{:#x}）", err);
        halt();
    }
    let (err, _) = covg_get_evidence(0, 0, io_gpa, 1, ev_gpa, PAGE_SIZE);
    if err != SBI_ERR_INVALID_PARAM {
        crate::println!("[cassius] FAIL COVG: 不支持的 cert_format 应被拒（{:#x}）", err);
        halt();
    }

    // SAFETY: `EVIDENCE_PAGE` holds the evidence produced in `run_covg_attestation`.
    let tag1 = unsafe { (ev_gpa as *const AtfEvidence).read_volatile().tag };
    const CHALLENGE2: [u8; DIGEST_LEN] = [0x5a; DIGEST_LEN];
    write_digest(io_gpa, &CHALLENGE2);
    let (err, _) = covg_get_evidence(
        0,
        0,
        io_gpa,
        ATTEST_FORMAT_ATFIELD_RAW as usize,
        ev_gpa,
        PAGE_SIZE,
    );
    // SAFETY: Same single-vCPU `EVIDENCE_PAGE` written by TSM.
    let tag2 = unsafe { (ev_gpa as *const AtfEvidence).read_volatile().tag };
    if err != 0 || tag1 == tag2 {
        crate::println!("[cassius] FAIL COVG: 不同 challenge 未改变 evidence tag");
        halt();
    }

    crate::println!("[cassius] PASS COVG: 全部负例、MMIO 防困惑代理与 challenge 防重放校验通过");
}

fn read_digest(gpa: usize) -> [u8; DIGEST_LEN] {
    let mut out = [0u8; DIGEST_LEN];
    // SAFETY: `gpa` points to static 4 KiB-aligned single-vCPU buffer `IO_PAGE`.
    unsafe {
        let ptr = gpa as *const u8;
        for (i, byte) in out.iter_mut().enumerate() {
            *byte = ptr.add(i).read_volatile();
        }
    }
    out
}

fn write_digest(gpa: usize, data: &[u8; DIGEST_LEN]) {
    // SAFETY: `gpa` points to static 4 KiB-aligned single-vCPU buffer `IO_PAGE`.
    unsafe {
        let ptr = gpa as *mut u8;
        for (i, &byte) in data.iter().enumerate() {
            ptr.add(i).write_volatile(byte);
        }
    }
}

fn print_hex_prefix(bytes: &[u8; DIGEST_LEN]) {
    for &b in &bytes[..8] {
        crate::print!("{:02x}", b);
    }
}

fn covg_call2(fid: usize, a0: usize, a1: usize) -> (usize, usize) {
    let (err, val): (usize, usize);
    // SAFETY: Issues COVG ecall following SBI calling convention.
    unsafe {
        asm!(
            "ecall",
            inlateout("a0") a0 => err,
            inlateout("a1") a1 => val,
            in("a6") fid,
            in("a7") EID_COVG,
            options(nostack)
        );
    }
    (err, val)
}

fn covg_call3(fid: usize, a0: usize, a1: usize, a2: usize) -> (usize, usize) {
    let (err, val): (usize, usize);
    // SAFETY: Issues COVG ecall following SBI calling convention.
    unsafe {
        asm!(
            "ecall",
            inlateout("a0") a0 => err,
            inlateout("a1") a1 => val,
            in("a2") a2,
            in("a6") fid,
            in("a7") EID_COVG,
            options(nostack)
        );
    }
    (err, val)
}

fn covg_get_evidence(
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> (usize, usize) {
    let (err, val): (usize, usize);
    // SAFETY: Issues COVG FID 8 ecall following SBI calling convention.
    unsafe {
        asm!(
            "ecall",
            inlateout("a0") a0 => err,
            inlateout("a1") a1 => val,
            in("a2") a2,
            in("a3") a3,
            in("a4") a4,
            in("a5") a5,
            in("a6") FID_GET_EVIDENCE,
            in("a7") EID_COVG,
            options(nostack)
        );
    }
    (err, val)
}

fn sbi_shutdown() -> ! {
    // SAFETY: Issues SBI System Reset Shutdown ecall; AT Field exits the TVM to host (kind=1).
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

fn halt() -> ! {
    loop {
        // SAFETY: wfi is side-effect free (traps to TSM when mstatus.TW=1).
        unsafe { asm!("wfi", options(nomem, nostack)) }
    }
}

#[panic_handler]
fn panic(info: &PanicInfo) -> ! {
    crate::println!("[cassius] panic: {:?}", info);
    halt()
}
