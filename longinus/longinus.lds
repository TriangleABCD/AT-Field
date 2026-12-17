/* SPDX-License-Identifier: Apache-2.0 */

OUTPUT_ARCH("riscv")
ENTRY(_start)

SECTIONS
{
    . = 0x80200000;

    .text : {
        *(.text.start)
        *(.text .text.*)
        . = ALIGN(8);
        PROVIDE(_text_end = .);
    }

    .rodata : {
        *(.rodata .rodata.*)
        . = ALIGN(8);
    }

    .data : {
        . = ALIGN(4096);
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

    .stack (NOLOAD) : {
        . = ALIGN(16);
        PROVIDE(_stack_start = .);
        . += 8 * 0x4000;
        PROVIDE(_stack_end = .);
    }

    ASSERT(_stack_end - _stack_start == 8 * 0x4000,
           "stack region must be 8 * STACK_PER_HART (0x20000)")
    ASSERT(_start == 0x80200000, "longinus entry must sit at 0x8020_0000")
}
