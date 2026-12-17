// SPDX-License-Identifier: Apache-2.0

//! FDT 解析与能力校验（第 2 步）。
//!
//! 目标：把"硬编码的地址布局"和"设备树说的世界"对上账，并把 M/A/C 这类能力
//! 在位（`misa`）检查一遍。解析只读、只打印；对不上就停机（`paper-project-scope`
//! 定位：不做降级）。
//!
//! # 为什么不信任 `totalsize`
//!
//! 实测（2026-12-04，`-m 8G`，RustSBI 交接的那份）：头里 `totalsize = 524288`，
//! 但 `off_dt_struct + size_dt_struct = 4680`、`off_dt_strings + size_dt_strings = 5225`——
//! 524288 恰好是 RustSBI `FDT_HANDOFF` 的**缓冲区容量**。若按 `totalsize` 定界，
//! 会把缓冲区尾部几百 KiB 的垃圾当设备树读。
//!
//! 所以：**只认 FDT v17 的 `size_dt_struct` / `size_dt_strings`**，版本低于 17 直接拒绝
//! （那种 FDT 没有长度字段，只能靠 `FDT_END` 扫，风险不值得为 v0 承担）。

use core::arch::asm;

use crate::{halt, layout};

const FDT_MAGIC: u32 = 0xd00d_feed;
const FDT_BEGIN_NODE: u32 = 1;
const FDT_END_NODE: u32 = 2;
const FDT_PROP: u32 = 3;
const FDT_NOP: u32 = 4;
const FDT_END: u32 = 9;

/// 交接区容量（RustSBI `FDT_HANDOFF` 的 512 KiB）。**硬上限**：任何偏移越过它都算坏数据。
const FDT_MAX_LEN: usize = 512 * 1024;

/// 最多记几段 `/memory`、几段 `/reserved-memory`。
const MAX_MEMORY: usize = 4;
const MAX_RESERVED: usize = 8;
const MAX_DEPTH: usize = 8;

/// 一个物理区间（半开）。
#[derive(Clone, Copy)]
pub struct Range {
    pub start: u64,
    pub end: u64,
}

const EMPTY_RANGE: Range = Range { start: 0, end: 0 };

/// 解析结果。全部是定长数组，不依赖堆（`mem::init` 之前就要能跑）。
pub struct Info {
    /// 头里声称的总长（只用于打印，不用于定界）。
    pub claimed_totalsize: u32,
    /// 结构块范围 `[start, end)`。
    pub struct_range: (usize, usize),
    /// 字符串块范围。
    pub strings_range: (usize, usize),
    pub version: u32,
    /// 根 `compatible` 里是否含 `riscv-virtio`。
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
    /// `/chosen/atfield,confidential-region`（固件告诉"这块归 TSM"）。
    pub conf_region: Option<Range>,
}

/// 当前节点在设备树里的角色（只区分我们关心的几种）。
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
        // SAFETY: 调用方保证 `off + 4` 在已校验的边界内；FDT 在 RAM 里，
        // volatile 只是为了避免把这块"外部写入"的内容当常量优化掉。
        *byte = unsafe { core::ptr::read_volatile((base + off + index) as *const u8) };
    }
    u32::from_be_bytes(bytes)
}

/// 取一段字节（不复制）。调用方保证边界。
fn bytes(base: usize, off: usize, len: usize) -> &'static [u8] {
    // SAFETY: 边界由调用方按 `struct_end` / `strings_end` 校验；FDT 缓冲在整个启动期有效。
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

/// 读 `name\0`，返回（名字偏移，长度，下一个 4 字节对齐位置）。
fn node_name(base: usize, off: usize, limit: usize) -> Result<(usize, usize, usize), &'static str> {
    let mut cursor = off;
    while cursor < limit && unsafe { core::ptr::read_volatile((base + cursor) as *const u8) } != 0 {
        cursor += 1;
    }
    if cursor >= limit {
        return Err("节点名没有结束符");
    }
    Ok((off, cursor - off, align4(cursor + 1)))
}

/// 把 `reg` 解成若干区间。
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

/// 解析头部与整棵树。只读，不做任何分配。
pub fn parse(base: usize) -> Result<Info, &'static str> {
    if base == 0 {
        return Err("没有拿到 FDT（a2 = 0）");
    }
    if be32(base, 0) != FDT_MAGIC {
        return Err("FDT 魔数不对");
    }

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
    // 规范要求 memory reservation block 8 字节对齐（QEMU 给的是 off_rsvmap = 40，
    // 加上 2 MiB 对齐的基址正好 8 对齐；要求 16 会误杀）。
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

    // 根与 /reserved-memory 的 cells 数，默认按 2/2（QEMU virt 就是 2/2）。
    let (mut root_ac, mut root_sc) = (2usize, 2usize);
    let (mut res_ac, mut res_sc) = (2usize, 2usize);

    let mut kinds = [Node::Other; MAX_DEPTH + 1];
    kinds[0] = Node::Root;
    let mut depth = 0usize;
    let mut off = off_struct;
    let mut ended = false;
    // 当前 /reserved-memory 子节点的区间起点与 no-map 状态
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
                // `depth == 1` 的那个 BEGIN_NODE 就是根节点本身（名字是空串）。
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
                    // 没标 no-map 的保留区是给设备用的（例如 shared-dma-pool），
                    // 不算"从宿主手里拿走"，这里把标记落定。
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

/// 机密区是否被某个 `/memory` 区间完整覆盖。
fn covered(ranges: &[Range], count: usize, start: u64, end: u64) -> bool {
    (0..count).any(|index| ranges[index].start <= start && end <= ranges[index].end)
}

/// 机密区是否被某个带 `no-map` 属性的 `/reserved-memory` 区间完整覆盖。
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
    // SAFETY: `misa` 是 M 模式只读 CSR，读它没有副作用。
    unsafe { asm!("csrr {}, 0x301", out(reg) value, options(nomem, nostack)) };
    value
}

const MISA_A: usize = 1 << 0; // 原子指令（spin 的自旋锁靠它）
const MISA_C: usize = 1 << 2; // 压缩指令（我们的镜像按 rv64gc 编）
const MISA_H: usize = 1 << 7; // 虚拟化（TVM 是 VS-mode，trap 分类靠 MPV）
const MISA_M: usize = 1 << 12; // 乘除法（多处用到）

/// 解析 + 校验 + 打印。任何一条对不上就停机。
pub fn report(fdt: usize) {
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

    // 能力位
    let misa = csr_misa();
    let has_m = misa & MISA_M != 0;
    let has_a = misa & MISA_A != 0;
    let has_c = misa & MISA_C != 0;
    let has_h = misa & MISA_H != 0;
    let mhartid: usize;
    // SAFETY: `mhartid` 是 M 模式只读 CSR。
    unsafe { asm!("csrr {}, 0xf14", out(reg) mhartid, options(nomem, nostack)) };
    crate::println!(
        "CAP: misa = {:#x}（M {} / A {} / C {} / H {}），mhartid {}",
        misa,
        if has_m { "✓" } else { "✗" },
        if has_a { "✓" } else { "✗" },
        if has_c { "✓" } else { "✗" },
        if has_h { "✓" } else { "✗" },
        mhartid
    );

    // 校验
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
    // H 从"可选的观察项"变成硬依赖：TVM 是 VS-mode，来源分类靠 `mstatus.MPV`，
    // 没有 H 就既没有 VS，也谈不上 `ecall from VS` 这条 COVG 路径。
    if !has_h {
        crate::println!("\x1b[31m!! CAP: 缺少 H 扩展（TVM 在 VS-mode，必须有）\x1b[0m");
        failures += 1;
    }

    // 机密区必须落在 /memory 里（否则 linker 常量与设备树说的不是同一个世界）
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
        crate::println!(
            "FDT: 机密区 [{:#x}, {:#x}) 在 /memory 之内（linker.ld 与 -m 一致）",
            conf_start,
            conf_end
        );
    }

    // 固件在 /chosen 里给出的"这块归 TSM"：必须与 linker.ld 一致。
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
                crate::println!(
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

    // 机密区必须被带 `no-map` 的 /reserved-memory 覆盖，否则宿主会把那 4 GiB 当作普通 RAM。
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
        crate::println!("INIT: FDT 解析与能力校验 PASS");
    } else {
        crate::println!(
            "\x1b[31m!! INIT: FDT/能力校验失败（{} 项）\x1b[0m",
            failures
        );
        halt();
    }
}
