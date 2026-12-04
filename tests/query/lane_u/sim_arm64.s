// Copyright (c) 2026 hors<horsicq@gmail.com>
// SPDX-License-Identifier: MIT
    .text
    .globl sim_full
    .seh_proc sim_full
sim_full:
    sub sp, sp, #96
    .seh_stackalloc 96
    stp x29, x30, [sp, #80]
    .seh_save_fplr 80
    stp x19, x20, [sp, #64]
    .seh_save_regp x19, 64
    add x29, sp, #80
    .seh_add_fp 80
    .seh_endprologue
    nop
    .seh_startepilogue
    ldp x19, x20, [sp, #64]
    .seh_save_regp x19, 64
    ldp x29, x30, [sp, #80]
    .seh_save_fplr 80
    add sp, sp, #96
    .seh_stackalloc 96
    .seh_endepilogue
    ret
    .seh_endproc

    .globl sim_next
    .seh_proc sim_next
sim_next:
    stp x19, x20, [sp, #-64]!
    .seh_save_r19r20_x 64
    stp x21, x22, [sp, #16]
    .seh_save_next
    stp d8, d9, [sp, #32]
    .seh_save_fregp d8, 32
    str x30, [sp, #48]
    .seh_save_reg x30, 48
    .seh_endprologue
    nop
    .seh_startepilogue
    ldr x30, [sp, #48]
    .seh_save_reg x30, 48
    ldp d8, d9, [sp, #32]
    .seh_save_fregp d8, 32
    ldp x21, x22, [sp, #16]
    .seh_save_regp x21, 16
    ldp x19, x20, [sp], #64
    .seh_save_r19r20_x 64
    .seh_endepilogue
    ret
    .seh_endproc

    .globl sim_lr
    .seh_proc sim_lr
sim_lr:
    str x30, [sp, #-16]!
    .seh_save_reg_x x30, 16
    .seh_endprologue
    nop
    .seh_startepilogue
    ldr x30, [sp], #16
    .seh_save_reg_x x30, 16
    .seh_endepilogue
    ret
    .seh_endproc

    .globl sim_pac
    .seh_proc sim_pac
sim_pac:
    pacibsp
    .seh_pac_sign_lr
    stp x29, x30, [sp, #-16]!
    .seh_save_fplr_x 16
    mov x29, sp
    .seh_set_fp
    .seh_endprologue
    nop
    .seh_startepilogue
    ldp x29, x30, [sp], #16
    .seh_save_fplr_x 16
    autibsp
    .seh_pac_sign_lr
    .seh_endepilogue
    ret
    .seh_endproc
