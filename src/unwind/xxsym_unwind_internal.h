/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_UNWIND_INTERNAL_H
#define XXSYM_UNWIND_INTERNAL_H
#include "../query/xxsym_query_backend.h"
#include "xxfclib/formats/executable/dwarf/xx_query_cfi.h"
#include "xxfclib/formats/executable/pe/xx_query_pe_unwind.h"
#define XU_MAGIC UINT32_C(0x58555731)

typedef struct xu_record
{
    uint32_t magic;
    struct xu_record *next;
    xxsym_unwind_info info;
    const xx_qpe_image *image;
    xx_qpe_unwind *pe;
    size_t cfi_cost;
    uint32_t frame_max_stack;
    uint8_t address_size;
    bool big_endian;
    bool ra_signed;
    bool ra_key_b;
    bool personality_indirect;
    bool lsda_indirect;
    bool leaf;
    bool mips_fp64; /* o32 FR=1: 64-bit FPR rules */
    uint64_t preferred_base;
    uint64_t lookup_pc;
    xxsym_unwind_rule rules[XX_QCFI_REGISTERS];
} xu_record;

typedef struct xu_value
{
    xxsym_reg_desc reg;
    uint8_t bytes[64];
    size_t size;
} xu_value;

typedef struct xu_exec
{
    const xxsym_unwind_context *ctx;
    const xu_record *record;
    xxsym_machine machine;
    size_t operations;
    size_t memory_reads;
    size_t stack_limit;
    size_t count;
    uint8_t width;
    bool big_endian;
    bool signal_frame;
    bool extended;
    bool mips_fp64;
    xxsym_unwind_authenticate_ra_fn authenticate_return_address;
    void *authenticate_user;
    uint32_t pac_va_bits;
    uint32_t result_flags;
    uint64_t base;
    uint64_t preferred;
    uint64_t cfa;
    xu_value values[128];
} xu_exec;

xxsym_status xu_authenticate_ra(xu_exec *, uint64_t *, uint64_t, uint32_t);
xxsym_status xu_status(xx_qcfi_status);
xxsym_reg_desc xu_reg(xxsym_reg, unsigned);
xxsym_reg_desc xu_sp(xxsym_machine);
xxsym_reg_desc xu_pc(xxsym_machine);
xxsym_status xu_tick(xu_exec *);
xxsym_status xu_read(xu_exec *, xxsym_reg_desc, void *, size_t);
xxsym_status xu_scalar(xu_exec *, xxsym_reg_desc, uint64_t *);
xxsym_status xu_memory(xu_exec *, uint64_t, void *, size_t);
xxsym_status xu_mem_scalar(xu_exec *, uint64_t, unsigned, uint64_t *);
xxsym_status xu_stage(xu_exec *, xxsym_reg_desc, const void *, size_t);
xxsym_status xu_stage_scalar(xu_exec *, xxsym_reg_desc, uint64_t);
uint64_t xu_uint(const uint8_t *, unsigned, bool);
void xu_put(uint8_t *, unsigned, bool, uint64_t);
bool xu_add(uint64_t, int64_t, uint64_t *);
xxsym_status xu_expression(xu_exec *, const uint8_t *, size_t, bool, uint64_t *, bool *);
xxsym_status xu_frame_program(xu_exec *, const xxsym_unwind_info *, uint64_t *, uint64_t *);
xxsym_status xu_execute_pe(xu_exec *, const xu_record *, uint64_t, uint64_t *, uint64_t *);
xxsym_status xu_x86_fpo(xu_exec *, const xu_record *, uint64_t, uint64_t *, uint64_t *);
xxsym_status xu_x86_epilogue(xu_exec *, const xu_record *, uint64_t, uint64_t *, uint64_t *);
xxsym_status xu_ra_search(xu_exec *, uint64_t, uint64_t *);
/* Space mapping-selection PC (MIPS ISA-tagged return addresses). */
uint64_t xxsym_space_return_lookup(const xxsym_space *, uint64_t, bool, xxsym_machine);
#endif
