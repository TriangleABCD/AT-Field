/* SPDX-License-Identifier: Apache-2.0 */
/* Cassius — TVM 侧测试负载的链接脚本。
 *
 * 链在 0x9000_0000：
 *   - 在宿主 RAM（0x8000_0000..0x1_8000_0000）里，避开了固件（0x8000_0000 起）
 *     与 longinus（0x8020_0000）；
 *   - 低于机密区起点 0x1_8000_0000；
 *   - 它就是将来 promote 描述符里 `regions[0].gpa` 的取值——TSM 会把这段内容
 *     拷进机密池，并用**同样的 GPA** 建 G-stage 树（identity 映射），所以
 *     "链接地址 = guest 看到的地址"。
 *
 * Symbols consumed by src/start.S:
 *   __global_pointer$    gp
 *   _bss_start/_bss_end  必须 8 字节对齐（用 sd 清零）
 *   _stack_end           初始 sp（栈向下生长）
 */

OUTPUT_ARCH("riscv")
ENTRY(_start)

SECTIONS
{
    . = 0x90000000;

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

    /* 栈：每 hart 一段（8 × 16 KiB），`start.S` 用 STACK_PER_HART 从 `_stack_end` 往下切。 */
    .stack (NOLOAD) : {
        . = ALIGN(16);
        PROVIDE(_stack_start = .);
        . += 8 * 0x4000;
        PROVIDE(_stack_end = .);
    }

    ASSERT(_stack_end - _stack_start == 8 * 0x4000,
           "stack region must be 8 * STACK_PER_HART (0x20000)")
    ASSERT(_start == 0x90000000, "cassius entry must sit at 0x9000_0000")
}
