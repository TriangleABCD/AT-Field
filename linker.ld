/* SPDX-License-Identifier: Apache-2.0 */

ENTRY(_start)

SECTIONS
{
    PROVIDE(_conf_start = 0x180000000);
    PROVIDE(_code_region_end = _conf_start + 0x40000);
    PROVIDE(_tsm_data_end = _conf_start + 0x4000000);
    PROVIDE(_conf_end = 0x280000000);

    PROVIDE(_stack_per_hart = 0x8000);
    PROVIDE(_hart_state_size = 0x1000);
    PROVIDE(_hart_stride = _stack_per_hart + _hart_state_size);
    PROVIDE(_hart_capacity = 8);
    PROVIDE(_hart_area_start = _conf_start + 0x50000);
    PROVIDE(_hart_area_end = _hart_area_start + _hart_capacity * _hart_stride);
    PROVIDE(_heap_start = _hart_area_end);

    PROVIDE(_oram_win_size = 0x2000000);
    PROVIDE(_pool_start = _tsm_data_end + _oram_win_size);

    . = _conf_start;

    .text : {
        *(.text.entry)
        *(.text .text.*)
        . = ALIGN(8);
        PROVIDE(_text_end = .);
    }

    .rodata : {
        *(.rodata .rodata.*)
        . = ALIGN(8);
    }

    /* Stored as 64-bit data to avoid PC-relative relocation overflow across 4 GiB. */
    .conf_limits : {
        . = ALIGN(8);
        PROVIDE(_conf_limits = ABSOLUTE(.));
        QUAD(_conf_start)
        QUAD(_code_region_end)
        QUAD(_tsm_data_end)
        QUAD(_conf_end)
        QUAD(_hart_area_start)
        QUAD(_hart_stride)
        QUAD(_heap_start)
        QUAD(_pool_start)
        . = ALIGN(8);
    }

    . = _code_region_end;

    .data : {
        *(.sdata .sdata.*)
        *(.data .data.*)
        . = ALIGN(8);
        PROVIDE(__global_pointer$ = . + 0x800);
    }

    .bss : {
        . = ALIGN(8);
        PROVIDE(_bss_start = .);
        *(.sbss .sbss.*)
        *(.bss .bss.*)
        *(COMMON)
        . = ALIGN(8);
        PROVIDE(_bss_end = .);
    }

    . = _hart_area_start;
    .hart_area (NOLOAD) : {
        . = . + (_hart_area_end - _hart_area_start);
    }

    ASSERT(_start == _conf_start, "AT Field entry must sit at the confidential region base")
    ASSERT(_conf_limits + 64 <= _code_region_end,
           "AT Field .conf_limits escaped the RX region (_code_region_end)")
    ASSERT(_bss_end <= _hart_area_start,
           "AT Field image data overlapped the per-hart area (_hart_area_start)")
    ASSERT(_hart_area_end == _heap_start, "per-hart area must end where the heap starts")
    ASSERT(_heap_start < _tsm_data_end, "runtime heap must be non-empty")
    ASSERT(_conf_start + 0x50000 == _hart_area_start, "per-hart area must follow the image")
    ASSERT(_hart_capacity == 8, "hart capacity must match start.S (HART_CAPACITY)")
    ASSERT(_hart_stride == 0x9000, "hart stride must match start.S (HART_STRIDE)")
    ASSERT(_stack_per_hart == 0x8000, "stack size must match start.S (STACK_PER_HART)")
    ASSERT(_conf_start < _code_region_end, "code region must be non-empty")
    ASSERT(_code_region_end < _tsm_data_end, "TSM data region must be non-empty")
    ASSERT(_tsm_data_end < _pool_start, "the ORAM window must sit above the TSM data region")
    ASSERT(_pool_start < _conf_end, "TVM pool must be non-empty")
    ASSERT(_pool_start == _tsm_data_end + 0x2000000,
           "pool start must skip the 32 MiB ORAM window (layout.rs oram_win_size)")
    ASSERT(((_conf_end - _pool_start) / 0x1000) * 2
           + (((_conf_end - _pool_start) / 0x1000 + 63) / 64) * 8
           <= _tsm_data_end - _heap_start,
           "page ledger + bitmap must fit in the TSM heap")
}
