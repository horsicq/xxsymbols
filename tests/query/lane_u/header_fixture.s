# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
    .text
    .globl header_fixture
header_fixture:
    .cfi_startproc
    pushq %rbp
    .cfi_def_cfa_offset 16
    .cfi_offset %rbp, -16
    movq %rsp, %rbp
    .cfi_def_cfa_register %rbp
    nop
    popq %rbp
    .cfi_def_cfa %rsp, 8
    retq
    .cfi_endproc
