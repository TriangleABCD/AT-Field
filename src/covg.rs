// SPDX-License-Identifier: Apache-2.0

use core::mem::{offset_of, size_of};

use crate::covh::{
    SBI_ERR_FAILED, SBI_ERR_INVALID_ADDRESS, SBI_ERR_INVALID_PARAM, SBI_ERR_NOT_SUPPORTED,
    SBI_SUCCESS,
};
use crate::gstage::{self, GStageTable, pte};
use crate::hart::TrapFrame;
use crate::page_info::{self, PAGE_SIZE, TvmId};
use crate::pool;
use crate::sha384::{DIGEST_LEN, Sha384, hmac_sha384};
use crate::tvm::{self, INITIAL_MSMT_COUNT, MSMT_REG_COUNT, RUNTIME_MSMT_COUNT};

pub const EXT_COVG: usize = 0x434f_5647;

const FID_GET_ATTCAPS: usize = 6;
const FID_EXTEND_MEASUREMENT: usize = 7;
const FID_GET_EVIDENCE: usize = 8;
const FID_READ_MEASUREMENT: usize = 10;

const HASH_ALG_SHA384: u32 = 0;
const ATTEST_FORMAT_ATFIELD_RAW: u32 = 1 << 16;
const MSMT_TYPE_INITIAL: u32 = 0;
const MSMT_TYPE_RUNTIME: u32 = 1;
const UNMAPPED_TCG_PCR: u8 = 0xff;
const MAX_MEASUREMENT_REGISTERS: usize = 26;

const EVIDENCE_MAGIC: u32 = 0x4546_5441;
const EVIDENCE_VERSION: u32 = 1;
const TCB_SVN: u64 = 1;
const MAX_PUB_KEY_SIZE: usize = 64;

// Prototype RoT-derived attestation secret confined to M-only RX memory (PMP entry 7).
const TSM_ATTEST_KEY: [u8; DIGEST_LEN] = [
    0x41, 0x54, 0x46, 0x2d, 0x52, 0x4f, 0x54, 0x2d, 0x4b, 0x45, 0x59, 0x2d, 0x56, 0x31, 0x00, 0x11,
    0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x10, 0x20,
    0x30, 0x40, 0x50, 0x60, 0x70, 0x80, 0x90, 0xa0, 0xb0, 0xc0, 0xd0, 0xe0, 0xf0, 0x01, 0x02, 0x03,
];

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
    msmt_regs: [MeasurementRegisterDescriptor; MAX_MEASUREMENT_REGISTERS],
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
    measurements: [[u8; DIGEST_LEN]; MSMT_REG_COUNT],
    tag: [u8; DIGEST_LEN],
}

const _: () = {
    assert!(size_of::<MeasurementRegisterDescriptor>() == 12);
    assert!(size_of::<AttestationCapabilities>() == 336);
    assert!(offset_of!(AttestationCapabilities, hash_algorithm) == 8);
    assert!(offset_of!(AttestationCapabilities, certificate_formats) == 12);
    assert!(offset_of!(AttestationCapabilities, initial_measurements) == 16);
    assert!(offset_of!(AttestationCapabilities, runtime_measurements) == 17);
    assert!(offset_of!(AttestationCapabilities, msmt_regs) == 20);

    assert!(size_of::<AtfEvidence>() == 360);
    assert!(offset_of!(AtfEvidence, magic) == 0);
    assert!(offset_of!(AtfEvidence, tcb_svn) == 16);
    assert!(offset_of!(AtfEvidence, challenge) == 24);
    assert!(offset_of!(AtfEvidence, measurements) == 72);
    assert!(offset_of!(AtfEvidence, tag) == 312);
};

pub fn handle(frame: &mut TrapFrame, tvm_id: TvmId, hart_id: usize) {
    let fid = frame.regs[16];
    let (error, value) = match fid {
        FID_GET_ATTCAPS => get_attcaps(tvm_id, hart_id, frame.regs[10], frame.regs[11]),
        FID_EXTEND_MEASUREMENT => {
            extend_measurement(tvm_id, hart_id, frame.regs[10], frame.regs[11], frame.regs[12])
        }
        FID_GET_EVIDENCE => get_evidence(
            tvm_id,
            hart_id,
            frame.regs[10],
            frame.regs[11],
            frame.regs[12],
            frame.regs[13],
            frame.regs[14],
            frame.regs[15],
        ),
        FID_READ_MEASUREMENT => {
            read_measurement(tvm_id, hart_id, frame.regs[10], frame.regs[11], frame.regs[12])
        }
        other => {
            let _ = other;
            crate::vprintln!("COVG: FID {} 未实现 → NOT_SUPPORTED", other);
            (SBI_ERR_NOT_SUPPORTED, 0)
        }
    };

    frame.regs[10] = error;
    frame.regs[11] = value;
    frame.mepc = frame.mepc.wrapping_add(4);
}

fn resolve_tvm_page(
    gstage: &GStageTable,
    tvm_id: TvmId,
    gpa: usize,
    need_write: bool,
) -> Result<usize, usize> {
    if !gpa.is_multiple_of(PAGE_SIZE) {
        return Err(SBI_ERR_INVALID_ADDRESS);
    }
    let Some((hpa, entry)) = gstage.walk(gpa) else {
        return Err(SBI_ERR_INVALID_ADDRESS);
    };
    if entry & pte::R == 0 || (need_write && entry & pte::W == 0) {
        return Err(SBI_ERR_INVALID_ADDRESS);
    }
    // Verify `hpa` is a confidential Data page owned by this TVM (blocks MMIO/host/TSM proxy).
    let Some(page_idx) = page_info::page_index(hpa) else {
        return Err(SBI_ERR_INVALID_PARAM);
    };
    let owned = pool::with(|tracker| {
        let info = tracker.info(page_idx);
        info.owner() == Some(tvm_id) && !info.is_structure()
    })
    .unwrap_or(false);
    if !owned {
        return Err(SBI_ERR_INVALID_PARAM);
    }
    Ok(hpa)
}

fn resolve_tvm_pages(
    gstage: &GStageTable,
    tvm_id: TvmId,
    gpa: usize,
    size: usize,
    need_write: bool,
) -> Result<usize, usize> {
    if size == 0 || size > gstage::MAX_GPA {
        return Err(SBI_ERR_INVALID_PARAM);
    }
    let end = gpa.checked_add(size).ok_or(SBI_ERR_INVALID_ADDRESS)?;
    if end > gstage::MAX_GPA {
        return Err(SBI_ERR_INVALID_ADDRESS);
    }
    let first_hpa = resolve_tvm_page(gstage, tvm_id, gpa, need_write)?;
    let pages = size.div_ceil(PAGE_SIZE);
    for p in 1..pages {
        resolve_tvm_page(gstage, tvm_id, gpa + p * PAGE_SIZE, need_write)?;
    }
    Ok(first_hpa)
}

fn get_attcaps(tvm_id: TvmId, hart_id: usize, caps_gpa: usize, caps_size: usize) -> (usize, usize) {
    if caps_size < PAGE_SIZE || !caps_size.is_multiple_of(PAGE_SIZE) {
        return (SBI_ERR_INVALID_PARAM, 0);
    }
    let Some((gstage, _)) = tvm::running_snapshot(tvm_id, hart_id) else {
        return (SBI_ERR_FAILED, 0);
    };
    let out_hpa = match resolve_tvm_pages(&gstage, tvm_id, caps_gpa, caps_size, true) {
        Ok(hpa) => hpa,
        Err(err) => return (err, 0),
    };

    let empty = MeasurementRegisterDescriptor {
        hash_algorithm: HASH_ALG_SHA384,
        measurement_type: MSMT_TYPE_INITIAL,
        tcg_pcr_index: UNMAPPED_TCG_PCR,
        _pad: [0; 3],
    };
    let mut regs = [empty; MAX_MEASUREMENT_REGISTERS];
    for i in INITIAL_MSMT_COUNT..MSMT_REG_COUNT {
        regs[i].measurement_type = MSMT_TYPE_RUNTIME;
    }

    let caps = AttestationCapabilities {
        tcb_svn: TCB_SVN,
        hash_algorithm: HASH_ALG_SHA384,
        certificate_formats: ATTEST_FORMAT_ATFIELD_RAW,
        initial_measurements: INITIAL_MSMT_COUNT as u8,
        runtime_measurements: RUNTIME_MSMT_COUNT as u8,
        _pad: [0; 2],
        msmt_regs: regs,
        _tail_pad: [0; 4],
    };

    // SAFETY: `out_hpa` is a page-aligned confidential Data page owned by this TVM while pool is OFF.
    unsafe { (out_hpa as *mut AttestationCapabilities).write_volatile(caps) };
    crate::vprintln!(
        "COVG: tvm_id={} get_attcaps → gpa={:#x} ({} B)",
        tvm_id.get(),
        caps_gpa,
        size_of::<AttestationCapabilities>()
    );
    (SBI_SUCCESS, size_of::<AttestationCapabilities>())
}

fn extend_measurement(
    tvm_id: TvmId,
    hart_id: usize,
    buf_gpa: usize,
    buf_len: usize,
    msmt_index: usize,
) -> (usize, usize) {
    if buf_len != DIGEST_LEN || msmt_index < INITIAL_MSMT_COUNT || msmt_index >= MSMT_REG_COUNT {
        return (SBI_ERR_INVALID_PARAM, 0);
    }
    let Some((gstage, measurements)) = tvm::running_snapshot(tvm_id, hart_id) else {
        return (SBI_ERR_FAILED, 0);
    };
    let src_hpa = match resolve_tvm_page(&gstage, tvm_id, buf_gpa, false) {
        Ok(hpa) => hpa,
        Err(err) => return (err, 0),
    };

    let mut input = [0u8; DIGEST_LEN];
    // SAFETY: `src_hpa` is a page-aligned confidential Data page owned by this TVM while pool is OFF.
    unsafe {
        let ptr = src_hpa as *const u8;
        for (i, byte) in input.iter_mut().enumerate() {
            *byte = ptr.add(i).read_volatile();
        }
    }

    let mut hasher = Sha384::new();
    hasher.update(&measurements[msmt_index]);
    hasher.update(&input);
    let next = hasher.finalize();

    if !tvm::update_running_measurement(tvm_id, hart_id, msmt_index, next) {
        return (SBI_ERR_FAILED, 0);
    }
    crate::vprintln!(
        "COVG: tvm_id={} extend_measurement idx={} 完成",
        tvm_id.get(),
        msmt_index
    );
    (SBI_SUCCESS, 0)
}

#[allow(clippy::too_many_arguments)]
fn get_evidence(
    tvm_id: TvmId,
    hart_id: usize,
    pub_key_gpa: usize,
    pub_key_size: usize,
    challenge_gpa: usize,
    cert_format: usize,
    cert_out_gpa: usize,
    cert_size: usize,
) -> (usize, usize) {
    if cert_format != ATTEST_FORMAT_ATFIELD_RAW as usize
        || cert_size < size_of::<AtfEvidence>()
        || pub_key_size > MAX_PUB_KEY_SIZE
        || (pub_key_size == 0 && pub_key_gpa != 0)
    {
        return (SBI_ERR_INVALID_PARAM, 0);
    }
    let Some((gstage, measurements)) = tvm::running_snapshot(tvm_id, hart_id) else {
        return (SBI_ERR_FAILED, 0);
    };

    let mut pub_key = [0u8; MAX_PUB_KEY_SIZE];
    if pub_key_size > 0 {
        let pk_hpa = match resolve_tvm_page(&gstage, tvm_id, pub_key_gpa, false) {
            Ok(hpa) => hpa,
            Err(err) => return (err, 0),
        };
        // SAFETY: `pk_hpa` is a validated page-aligned confidential Data page (`pub_key_size <= 64`).
        unsafe {
            let ptr = pk_hpa as *const u8;
            for (i, byte) in pub_key.iter_mut().take(pub_key_size).enumerate() {
                *byte = ptr.add(i).read_volatile();
            }
        }
    }

    let chal_hpa = match resolve_tvm_page(&gstage, tvm_id, challenge_gpa, false) {
        Ok(hpa) => hpa,
        Err(err) => return (err, 0),
    };
    let mut challenge = [0u8; DIGEST_LEN];
    // SAFETY: `chal_hpa` is a validated page-aligned confidential Data page while pool is OFF.
    unsafe {
        let ptr = chal_hpa as *const u8;
        for (i, byte) in challenge.iter_mut().enumerate() {
            *byte = ptr.add(i).read_volatile();
        }
    }

    let out_hpa = match resolve_tvm_pages(&gstage, tvm_id, cert_out_gpa, cert_size, true) {
        Ok(hpa) => hpa,
        Err(err) => return (err, 0),
    };

    let tvm_id_u32 = tvm_id.get() as u32;
    let tag = hmac_sha384(
        &TSM_ATTEST_KEY,
        &[
            &EVIDENCE_MAGIC.to_le_bytes(),
            &EVIDENCE_VERSION.to_le_bytes(),
            &tvm_id_u32.to_le_bytes(),
            &0u32.to_le_bytes(),
            &TCB_SVN.to_le_bytes(),
            &challenge,
            &measurements[0],
            &measurements[1],
            &measurements[2],
            &measurements[3],
            &measurements[4],
            &pub_key[..pub_key_size],
        ],
    );

    let evidence = AtfEvidence {
        magic: EVIDENCE_MAGIC,
        version: EVIDENCE_VERSION,
        tvm_id: tvm_id_u32,
        _pad: 0,
        tcb_svn: TCB_SVN,
        challenge,
        measurements,
        tag,
    };

    // SAFETY: `out_hpa` is a validated page-aligned writable confidential Data page while pool is OFF.
    unsafe { (out_hpa as *mut AtfEvidence).write_volatile(evidence) };
    crate::vprintln!(
        "COVG: tvm_id={} get_evidence → gpa={:#x} ({} B)",
        tvm_id.get(),
        cert_out_gpa,
        size_of::<AtfEvidence>()
    );
    (SBI_SUCCESS, size_of::<AtfEvidence>())
}

fn read_measurement(
    tvm_id: TvmId,
    hart_id: usize,
    out_gpa: usize,
    out_size: usize,
    msmt_index: usize,
) -> (usize, usize) {
    if out_size < DIGEST_LEN || msmt_index >= MSMT_REG_COUNT {
        return (SBI_ERR_INVALID_PARAM, 0);
    }
    let Some((gstage, measurements)) = tvm::running_snapshot(tvm_id, hart_id) else {
        return (SBI_ERR_FAILED, 0);
    };
    let out_hpa = match resolve_tvm_pages(&gstage, tvm_id, out_gpa, out_size, true) {
        Ok(hpa) => hpa,
        Err(err) => return (err, 0),
    };

    // SAFETY: `out_hpa` is a validated page-aligned writable confidential Data page while pool is OFF.
    unsafe {
        let ptr = out_hpa as *mut u8;
        for (i, &byte) in measurements[msmt_index].iter().enumerate() {
            ptr.add(i).write_volatile(byte);
        }
    }
    crate::vprintln!(
        "COVG: tvm_id={} read_measurement idx={} → gpa={:#x}",
        tvm_id.get(),
        msmt_index,
        out_gpa
    );
    (SBI_SUCCESS, DIGEST_LEN)
}
