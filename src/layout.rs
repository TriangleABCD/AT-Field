// SPDX-License-Identifier: Apache-2.0

// Must match the QUAD order in linker.ld `.conf_limits`.
#[derive(Clone, Copy)]
#[repr(C)]
struct Limits {
    conf_start: usize,
    code_region_end: usize,
    tsm_data_end: usize,
    conf_end: usize,
    hart_area_start: usize,
    hart_stride: usize,
    heap_start: usize,
    pool_start: usize,
}

unsafe extern "C" {
    static _conf_limits: Limits;
}

fn limits() -> Limits {
    // SAFETY: `_conf_limits` is a static, 8-byte aligned read-only table emitted by linker.ld.
    unsafe { core::ptr::read(core::ptr::addr_of!(_conf_limits)) }
}

pub fn conf_start() -> usize {
    limits().conf_start
}

pub fn code_region_end() -> usize {
    limits().code_region_end
}

pub fn tsm_data_end() -> usize {
    limits().tsm_data_end
}

pub fn conf_end() -> usize {
    limits().conf_end
}

pub fn hart_area_start() -> usize {
    limits().hart_area_start
}

pub fn hart_stride() -> usize {
    limits().hart_stride
}

pub fn heap_start() -> usize {
    limits().heap_start
}

pub fn pool_start() -> usize {
    limits().pool_start
}

pub fn oram_cfg_start() -> usize {
    0x0302_0000
}

pub fn oram_cfg_end() -> usize {
    oram_cfg_start() + 0x1000
}

pub fn oram_win_start() -> usize {
    conf_start() + 0x0400_0000
}

pub fn oram_win_size() -> usize {
    32 * 1024 * 1024
}

#[cfg(feature = "verbose")]
pub fn report() {
    crate::println!(
        "MEM: ① 镜像 [{:#x}, {:#x})  代码 RX 到 {:#x}",
        conf_start(),
        hart_area_start(),
        code_region_end()
    );
    crate::println!(
        "MEM: ② 每-hart [{:#x}, {:#x})  步长 {:#x}",
        hart_area_start(),
        heap_start(),
        hart_stride()
    );
    crate::println!(
        "MEM: ③ 启动期堆 [{:#x}, {:#x})（seal 后不再增长）",
        heap_start(),
        tsm_data_end()
    );
    crate::println!(
        "MEM: ORAM 窗口 [{:#x}, {:#x})  32 MiB，设备接管，不进页账本",
        oram_win_start(),
        oram_win_start() + oram_win_size()
    );
    crate::println!(
        "MEM: TVM 页池 [{:#x}, {:#x})  机密区止于 {:#x}",
        pool_start(),
        conf_end(),
        conf_end()
    );
}
