# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
    .text
    .globl sim_v2
sim_v2:
    pushq %rbx
    subq $32, %rsp
    nop
    nop
    addq $32, %rsp
    popq %rbx
    retq
sim_v2_end:
    .section .xdata,"dr"
    .p2align 2
v2_unwind:
    .byte 2, 5, 4, 0
    # UWOP_EPILOG: size 6, last epilogue at end of function; padding.
    .byte 6, 0x16, 0, 6
    # Ordinary prologue unwind operations follow the epilogue descriptors.
    .byte 5, 0x32, 1, 0x30
    .section .pdata,"dr"
    .rva sim_v2, sim_v2_end, v2_unwind

    .text
    .globl sim_far
sim_far:
    subq $0x90000, %rsp
    movq %rbx, 0x80000(%rsp)
    movaps %xmm6, 0x80010(%rsp)
sim_far_body:
    nop
    movq 0x80000(%rsp), %rbx
    movaps 0x80010(%rsp), %xmm6
    addq $0x90000, %rsp
    retq
sim_far_end:
    .section .xdata,"dr"
    .p2align 2
far_unwind:
    .byte 1, sim_far_body-sim_far, 9, 0
    .byte sim_far_body-sim_far, 0x69
    .long 0x80010
    .byte 15, 0x35
    .long 0x80000
    .byte 7, 0x11
    .long 0x90000
    .short 0
    .section .pdata,"dr"
    .rva sim_far, sim_far_end, far_unwind
