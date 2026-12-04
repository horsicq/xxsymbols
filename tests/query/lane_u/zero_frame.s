# Copyright (c) 2026 hors<horsicq@gmail.com>
# SPDX-License-Identifier: MIT
    .text
    .globl sample
sample:
    ret
    .section .debug_frame,"",@progbits
    .long 0
    .long 20
    .long -1
    .byte 4,0,8,0,1,0x78,16,12,7,8,0x90,1
    .long 0
