# SPDX-License-Identifier: Apache-2.0

.section .text
.align 4
.global longinus_trap_vector
longinus_trap_vector:
    csrr a0, scause
    csrr a1, sepc
    csrr a2, stval
    j    longinus_trap_report

# In VS-mode (V=1), scause/sepc/stval transparently alias vscause/vsepc/vstval.
.section .text
.align 4
.global longinus_vs_trap
longinus_vs_trap:
    csrr a0, scause
    csrr a1, sepc
    csrr a2, stval
    j    longinus_vs_trap_report
