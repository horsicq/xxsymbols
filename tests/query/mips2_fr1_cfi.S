/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* o32 FR=1 CFI edge cases, assembled with -mfp64 (.MIPS.abiflags FP64).
 * DWARF 52/53 are the low/high 32-bit halves of the 64-bit f20 in the
 * GCC/LLVM description of a saved FR=1 register; LO/HI are the offsets of
 * those words inside one 8-byte slot in this byte order. */
#ifdef __MIPSEB__
#define LO -4
#define HI -8
#else
#define LO -8
#define HI -4
#endif
#define FUNCTION(name) .globl name; .type name,@function; .ent name; name:
#define END(name) jr $ra; nop; .end name; .size name, .-name

    .text
    .cfi_sections .debug_frame
    .set noreorder

FUNCTION(fr1_complete)
    .cfi_startproc
    .cfi_def_cfa 29, 16
    .cfi_offset 52, LO
    .cfi_offset 53, HI
    END(fr1_complete)
    .cfi_endproc

FUNCTION(fr1_low_only)
    .cfi_startproc
    .cfi_def_cfa 29, 16
    .cfi_offset 52, -8
    END(fr1_low_only)
    .cfi_endproc

FUNCTION(fr1_high_only)
    .cfi_startproc
    .cfi_def_cfa 29, 16
    .cfi_offset 53, -4
    END(fr1_high_only)
    .cfi_endproc

FUNCTION(fr1_undefined)
    .cfi_startproc
    .cfi_def_cfa 29, 16
    .cfi_offset 52, -8
    .cfi_undefined 53
    END(fr1_undefined)
    .cfi_endproc

FUNCTION(fr1_wrong_order)
    .cfi_startproc
    .cfi_def_cfa 29, 16
    .cfi_offset 52, HI
    .cfi_offset 53, LO
    END(fr1_wrong_order)
    .cfi_endproc

FUNCTION(fr1_apart)
    .cfi_startproc
    .cfi_def_cfa 29, 16
    .cfi_offset 52, -8
    .cfi_offset 53, -16
    END(fr1_apart)
    .cfi_endproc
