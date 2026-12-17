// SPDX-License-Identifier: Apache-2.0

use core::arch::asm;

use crate::{halt, layout};

const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

// Hard upper bound matching RustSBI's 512 KiB FDT handoff region.
const FDT_MAX_LEN: usize = 512 * 1024;

const MAX_MEMORY: usize = 4;
const MAX_RESERVED: usize = 8;
const MAX_DEPTH: usize = 8;

#[derive(Clone, Copy)]
pub struct Range {
    pub start: u64,
    pub end: u64,
}

const EMPTY_RANGE: Range = Range { start: 0, end: 0 };

#[cfg_attr(not(feature = "verbose"), allow(dead_code))]
pub struct Info {
    pub claimed_totalsize: u32,
    pub struct_range: (usize, usize),
    pub strings_range: (usize, usize),
    pub version: u32,
    pub virtio: bool,
    pub model_len: usize,
    pub memory: [Range; MAX_MEMORY],
    pub memory_count: usize,
    pub harts: usize,
    pub timebase: u32,
    pub reserved: [Range; MAX_RESERVED],
    pub no_map: [bool; MAX_RESERVED],
    pub reserved_count: usize,
    pub has_chosen: bool,
    pub has_stdout: bool,
    pub conf_region: Option<Range>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Node {
    Root,
    Memory,
    Cpus,
    ReservedMemory,
    Cpu,
    ReservedChild,
    Chosen,
    Other,
}

fn be32(base: usize, off: usize) -> u32 {
    let mut bytes = [0u8; 4];
    for (index, byte) in bytes.iter_mut().enumerate() {
        // SAFETY: Caller validates `off + 4` stays within the FDT region.
        *byte = unsafe { core::ptr::read_volatile((base + off + index) as *const u8) };
    }
    u32::from_be_bytes(bytes)
}

fn bytes(base: usize, off: usize, len: usize) -> &'static [u8] {
    // SAFETY: Caller validates `[off, off + len)` stays within the FDT buffer.
    unsafe { core::slice::from_raw_parts((base + off) as *const u8, len) }
}

fn starts_with(value: &[u8], prefix: &[u8]) -> bool {
    value.len() >= prefix.len() && &value[..prefix.len()] == prefix
}

fn contains(value: &[u8], needle: &[u8]) -> bool {
    value.windows(needle.len()).any(|window| window == needle)
}

fn align4(value: usize) -> usize {
    (value + 3) & !3
}

fn node_name(base: usize, off: usize, limit: usize) -> Result<(usize, usize, usize), &'static str> {
    let mut cursor = off;
    // SAFETY: `cursor < limit` stays within the validated FDT struct block.
    while cursor < limit && unsafe { core::ptr::read_volatile((base + cursor) as *const u8) } != 0 {
        cursor += 1;
    }
    if cursor >= limit {
        return Err("节点名没有结束符");
    }
    Ok((off, cursor - off, align4(cursor + 1)))
}

fn decode_reg(
    base: usize,
    off: usize,
    len: usize,
    address_cells: usize,
    size_cells: usize,
    out: &mut [Range],
    count: &mut usize,
) -> Result<(), &'static str> {
    let cells = address_cells + size_cells;
    if cells == 0 || address_cells > 2 || size_cells > 2 || len % (cells * 4) != 0 {
        return Err("reg 的长度与 #address-cells/#size-cells 不符");
    }
    for chunk in 0..len / (cells * 4) {
        let mut start = 0u64;
        for i in 0..address_cells {
            start = (start << 32) | be32(base, off + (chunk * cells + i) * 4) as u64;
        }
        let mut size = 0u64;
        for i in 0..size_cells {
            size = (size << 32) | be32(base, off + (chunk * cells + address_cells + i) * 4) as u64;
        }
        let end = start.checked_add(size).ok_or("reg 区间地址溢出")?;
        if *count >= out.len() {
            return Err("reg 条目超过本解析器的容量");
        }
        out[*count] = Range { start, end };
        *count += 1;
    }
    Ok(())
}

pub fn parse(base: usize) -> Result<Info, &'static str> {
    if base == 0 {
        return Err("没有拿到 FDT（a2 = 0）");
    }
    if be32(base, 0) != FDT_MAGIC {
        return Err("FDT 魔数不对");
    }

    // Use FDT v17 size_dt_struct/size_dt_strings rather than totalsize (handoff buffer capacity).
    let claimed_totalsize = be32(base, 4);
    let off_struct = be32(base, 8) as usize;
    let off_strings = be32(base, 12) as usize;
    let off_rsvmap = be32(base, 16) as usize;
    let version = be32(base, 20);
    let last_comp = be32(base, 24);
    let size_strings = be32(base, 32) as usize;
    let size_struct = be32(base, 36) as usize;

    if version < 17 {
        return Err("FDT 版本 < 17：没有 size_dt_struct/size_dt_strings，不能安全定界");
    }
    if last_comp > 17 {
        return Err("last_comp_version > 17，说明这份 FDT 比解析器新");
    }
    let struct_end = off_struct
        .checked_add(size_struct)
        .ok_or("结构块偏移溢出")?;
    let strings_end = off_strings
        .checked_add(size_strings)
        .ok_or("字符串块偏移溢出")?;
    if struct_end > FDT_MAX_LEN || strings_end > FDT_MAX_LEN {
        return Err("FDT 越出 512 KiB 交接区");
    }
    if (base + off_rsvmap) % 8 != 0 {
        return Err("memory reservation block 没有 8 字节对齐");
    }

    let mut info = Info {
        claimed_totalsize,
        struct_range: (off_struct, struct_end),
        strings_range: (off_strings, strings_end),
        version,
        virtio: false,
        model_len: 0,
        memory: [EMPTY_RANGE; MAX_MEMORY],
        memory_count: 0,
        harts: 0,
        timebase: 0,
        reserved: [EMPTY_RANGE; MAX_RESERVED],
        no_map: [false; MAX_RESERVED],
        reserved_count: 0,
        has_chosen: false,
        has_stdout: false,
        conf_region: None,
    };

    let (mut root_ac, mut root_sc) = (2usize, 2usize);
    let (mut res_ac, mut res_sc) = (2usize, 2usize);

    let mut kinds = [Node::Other; MAX_DEPTH + 1];
    kinds[0] = Node::Root;
    let mut depth = 0usize;
    let mut off = off_struct;
    let mut ended = false;
    let mut child_start = 0usize;
    let mut child_no_map = false;

    while off + 4 <= struct_end {
        let token = be32(base, off);
        off += 4;
        match token {
            FDT_BEGIN_NODE => {
                let (name_off, name_len, next) = node_name(base, off, struct_end)?;
                off = next;
                depth += 1;
                if depth > MAX_DEPTH {
                    return Err("设备树深度超过 8");
                }
                let name = bytes(base, name_off, name_len);
                let parent = kinds[depth - 1];
                let kind = if depth == 1 && name.is_empty() {
                    Node::Root
                } else {
                    match parent {
                        Node::Root if starts_with(name, b"memory@") => Node::Memory,
                        Node::Root if name == b"cpus" => Node::Cpus,
                        Node::Root if name == b"reserved-memory" => Node::ReservedMemory,
                        Node::Root if name == b"chosen" => Node::Chosen,
                        Node::Cpus if starts_with(name, b"cpu@") => {
                            info.harts += 1;
                            Node::Cpu
                        }
                        Node::ReservedMemory => {
                            child_start = info.reserved_count;
                            child_no_map = false;
                            Node::ReservedChild
                        }
                        _ => Node::Other,
                    }
                };
                kinds[depth] = kind;
            }
            FDT_END_NODE => {
                if depth == 0 {
                    return Err("END_NODE 多于 BEGIN_NODE");
                }
                if kinds[depth] == Node::ReservedChild && !child_no_map {
                    for index in child_start..info.reserved_count {
                        info.no_map[index] = false;
                    }
                }
                depth -= 1;
            }
            FDT_PROP => {
                if off + 8 > struct_end {
                    return Err("属性头越界");
                }
                let len = be32(base, off) as usize;
                let name_off = be32(base, off + 4) as usize;
                let value_off = off + 8;
                let next = value_off.checked_add(align4(len)).ok_or("属性长度溢出")?;
                if next > struct_end || off_strings + name_off >= strings_end {
                    return Err("属性越界");
                }
                let mut name_cursor = off_strings + name_off;
                // SAFETY: `name_cursor < strings_end` stays within the validated strings block.
                while name_cursor < strings_end
                    && unsafe { core::ptr::read_volatile((base + name_cursor) as *const u8) } != 0
                {
                    name_cursor += 1;
                }
                if name_cursor >= strings_end {
                    return Err("属性名没有结束符");
                }
                let name = bytes(
                    base,
                    off_strings + name_off,
                    name_cursor - off_strings - name_off,
                );

                match kinds[depth] {
                    Node::Root => match name {
                        b"compatible" => {
                            info.virtio = contains(bytes(base, value_off, len), b"riscv-virtio")
                        }
                        b"model" => info.model_len = len,
                        b"#address-cells" => {
                            if len != 4 {
                                return Err("根 #address-cells 长度不为 4");
                            }
                            root_ac = be32(base, value_off) as usize;
                        }
                        b"#size-cells" => {
                            if len != 4 {
                                return Err("根 #size-cells 长度不为 4");
                            }
                            root_sc = be32(base, value_off) as usize;
                        }
                        _ => {}
                    },
                    Node::Memory if name == b"reg" => {
                        decode_reg(
                            base,
                            value_off,
                            len,
                            root_ac,
                            root_sc,
                            &mut info.memory,
                            &mut info.memory_count,
                        )?;
                    }
                    Node::ReservedMemory => match name {
                        b"#address-cells" => {
                            if len != 4 {
                                return Err("reserved-memory #address-cells 长度不为 4");
                            }
                            res_ac = be32(base, value_off) as usize;
                        }
                        b"#size-cells" => {
                            if len != 4 {
                                return Err("reserved-memory #size-cells 长度不为 4");
                            }
                            res_sc = be32(base, value_off) as usize;
                        }
                        _ => {}
                    },
                    Node::ReservedChild => match name {
                        b"reg" => {
                            decode_reg(
                                base,
                                value_off,
                                len,
                                res_ac,
                                res_sc,
                                &mut info.reserved,
                                &mut info.reserved_count,
                            )?;
                            for index in child_start..info.reserved_count {
                                info.no_map[index] = child_no_map;
                            }
                        }
                        b"no-map" => {
                            child_no_map = true;
                            for index in child_start..info.reserved_count {
                                info.no_map[index] = true;
                            }
                        }
                        _ => {}
                    },
                    Node::Cpus if name == b"timebase-frequency" => {
                        if len != 4 {
                            return Err("timebase-frequency 长度不为 4");
                        }
                        info.timebase = be32(base, value_off);
                    }
                    Node::Chosen => {
                        info.has_chosen = true;
                        if name == b"stdout-path" {
                            info.has_stdout = true;
                        }
                        if name == b"atfield,confidential-region" {
                            let mut ranges = [EMPTY_RANGE; 1];
                            let mut count = 0;
                            decode_reg(base, value_off, len, 2, 2, &mut ranges, &mut count)?;
                            if count == 1 {
                                info.conf_region = Some(ranges[0]);
                            }
                        }
                    }
                    _ => {}
                }
                off = next;
            }
            FDT_NOP => {}
            FDT_END => {
                ended = true;
                break;
            }
            _ => return Err("结构块里出现未知 token"),
        }
    }

    if !ended {
        return Err("结构块里没有 FDT_END（size_dt_struct 与实际不符）");
    }
    if depth != 0 {
        return Err("有节点没有闭合");
    }
    Ok(info)
}

fn covered(ranges: &[Range], count: usize, start: u64, end: u64) -> bool {
    (0..count).any(|index| ranges[index].start <= start && end <= ranges[index].end)
}

fn covered_no_map(
    ranges: &[Range],
    no_map: &[bool],
    count: usize,
    start: u64,
    end: u64,
) -> bool {
    (0..count).any(|index| no_map[index] && ranges[index].start <= start && end <= ranges[index].end)
}

fn csr_misa() -> usize {
    let value: usize;
    // SAFETY: `misa` is a read-only M-mode CSR.
    unsafe { asm!("csrr {}, 0x301", out(reg) value, options(nomem, nostack)) };
    value
}

const MISA_A: usize = 1 << 0;
const MISA_C: usize = 1 << 2;
const MISA_H: usize = 1 << 7;
const MISA_M: usize = 1 << 12;

pub fn verify(fdt: usize) {
    let info = match parse(fdt) {
        Ok(info) => info,
        Err(reason) => {
            crate::println!(
                "\x1b[31m!! FDT: 解析失败：{}（地址 {:#x}）\x1b[0m",
                reason,
                fdt
            );
            halt();
        }
    };

    #[cfg(feature = "verbose")]
    {
        crate::println!(
            "FDT: v{} 结构块 [{}..{})、字符串块 [{}..{})；头里声称 totalsize {}（= 交接区容量，**不采用**）",
            info.version,
            info.struct_range.0,
            info.struct_range.1,
            info.strings_range.0,
            info.strings_range.1,
            info.claimed_totalsize
        );
        crate::println!(
            "FDT: 根 compatible 含 riscv-virtio = {}，model {} 字节",
            info.virtio,
            info.model_len
        );
        for index in 0..info.memory_count {
            let range = info.memory[index];
            crate::println!(
                "FDT: /memory 段 {}：[{:#x}, {:#x}) 共 {:#x} 字节",
                index,
                range.start,
                range.end,
                range.end - range.start
            );
        }
        crate::println!(
            "FDT: /cpus：{} 个 cpu，timebase {:#x}",
            info.harts,
            info.timebase
        );
        for index in 0..info.reserved_count {
            let range = info.reserved[index];
            crate::println!(
                "FDT: /reserved-memory 段 {}{}：[{:#x}, {:#x})",
                index,
                if info.no_map[index] {
                    "（no-map）"
                } else {
                    ""
                },
                range.start,
                range.end
            );
        }
        crate::println!(
            "FDT: /chosen = {}，stdout-path = {}",
            info.has_chosen,
            info.has_stdout
        );
    }

    let misa = csr_misa();
    let has_m = misa & MISA_M != 0;
    let has_a = misa & MISA_A != 0;
    let has_c = misa & MISA_C != 0;
    let has_h = misa & MISA_H != 0;
    let mhartid: usize;
    // SAFETY: `mhartid` is a read-only M-mode CSR.
    unsafe { asm!("csrr {}, 0xf14", out(reg) mhartid, options(nomem, nostack)) };
    crate::vprintln!(
        "CAP: misa = {:#x}（M {} / A {} / C {} / H {}），mhartid {}",
        misa,
        if has_m { "✓" } else { "✗" },
        if has_a { "✓" } else { "✗" },
        if has_c { "✓" } else { "✗" },
        if has_h { "✓" } else { "✗" },
        mhartid
    );

    let mut failures = 0usize;
    if !info.virtio {
        crate::println!("\x1b[31m!! FDT: 根 compatible 不含 riscv-virtio（跑错平台？）\x1b[0m");
        failures += 1;
    }
    if info.memory_count == 0 {
        crate::println!("\x1b[31m!! FDT: 没有 /memory 节点\x1b[0m");
        failures += 1;
    }
    if info.harts == 0 {
        crate::println!("\x1b[31m!! FDT: /cpus 下没有 cpu 节点\x1b[0m");
        failures += 1;
    }
    if mhartid >= info.harts {
        crate::println!(
            "\x1b[31m!! FDT: mhartid {} 超出 /cpus 的 {} 个 cpu\x1b[0m",
            mhartid,
            info.harts
        );
        failures += 1;
    }
    if !has_m || !has_a || !has_c {
        crate::println!("\x1b[31m!! CAP: 缺少必需的扩展（M/A/C）\x1b[0m");
        failures += 1;
    }
    if !has_h {
        crate::println!("\x1b[31m!! CAP: 缺少 H 扩展（TVM 在 VS-mode，必须有）\x1b[0m");
        failures += 1;
    }

    let conf_start = layout::conf_start() as u64;
    let conf_end = layout::conf_end() as u64;
    if !covered(&info.memory, info.memory_count, conf_start, conf_end) {
        crate::println!(
            "\x1b[31m!! FDT: 机密区 [{:#x}, {:#x}) 不在任何 /memory 段内（linker.ld 与 QEMU -m 不一致？）\x1b[0m",
            conf_start,
            conf_end
        );
        failures += 1;
    } else {
        crate::vprintln!(
            "FDT: 机密区 [{:#x}, {:#x}) 在 /memory 之内（linker.ld 与 -m 一致）",
            conf_start,
            conf_end
        );
    }

    match info.conf_region {
        Some(range) => {
            if range.start != conf_start || range.end != conf_end {
                crate::println!(
                    "\x1b[31m!! FDT: /chosen/atfield,confidential-region [{:#x}, {:#x}) 与 linker.ld [{:#x}, {:#x}) 不一致\x1b[0m",
                    range.start,
                    range.end,
                    conf_start,
                    conf_end
                );
                failures += 1;
            } else {
                crate::vprintln!(
                    "FDT: /chosen/atfield,confidential-region 与 linker.ld 一致（[{:#x}, {:#x})）",
                    range.start,
                    range.end
                );
            }
        }
        None => {
            crate::println!(
                "\x1b[31m!! FDT: /chosen 里缺少 atfield,confidential-region\x1b[0m"
            );
            failures += 1;
        }
    }

    if !covered_no_map(
        &info.reserved,
        &info.no_map,
        info.reserved_count,
        conf_start,
        conf_end,
    ) {
        crate::println!(
            "\x1b[31m!! FDT: /reserved-memory 没有带 no-map 覆盖机密区\x1b[0m"
        );
        failures += 1;
    }

    if failures == 0 {
        crate::vprintln!("INIT: FDT 解析与能力校验 PASS");
    } else {
        crate::println!(
            "\x1b[31m!! INIT: FDT/能力校验失败（{} 项）\x1b[0m",
            failures
        );
        halt();
    }
}
