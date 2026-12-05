/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsym_unwind_internal.h"
#include "../query/xxsym_sized.h"
#include <string.h>
#include <stdlib.h>
#include <limits.h>

xxsym_reg_desc xu_reg(xxsym_reg r, unsigned width)
{
    xxsym_reg_desc d;
    d.reg = r;
    d.bit_offset = 0;
    d.bit_width = (uint16_t)width;
    return d;
}

xxsym_reg_desc xu_sp(xxsym_machine m)
{
    return xu_reg(m == XXSYM_MACHINE_ARM64   ? XXSYM_REG_ARM64_SP
                  : m == XXSYM_MACHINE_ARM32 ? XXSYM_REG_ARM32_R13
                  : m == XXSYM_MACHINE_MIPS32 || m == XXSYM_MACHINE_MIPS64 ? XXSYM_REG_MIPS_R29
                                             : XXSYM_REG_X86_RSP,
                  m == XXSYM_MACHINE_X86 || m == XXSYM_MACHINE_ARM32 || m == XXSYM_MACHINE_MIPS32 ? 32 : 64);
}

xxsym_reg_desc xu_pc(xxsym_machine m)
{
    return xu_reg(m == XXSYM_MACHINE_ARM64   ? XXSYM_REG_ARM64_PC
                  : m == XXSYM_MACHINE_ARM32 ? XXSYM_REG_ARM32_R15
                  : m == XXSYM_MACHINE_MIPS32 || m == XXSYM_MACHINE_MIPS64 ? XXSYM_REG_MIPS_PC
                                             : XXSYM_REG_X86_RIP,
                  m == XXSYM_MACHINE_X86 || m == XXSYM_MACHINE_ARM32 || m == XXSYM_MACHINE_MIPS32 ? 32 : 64);
}

uint64_t xu_uint(const uint8_t *p, unsigned n, bool big)
{
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < n; ++i)
    {
        v |= (uint64_t)p[i] << (8u * (big ? n - i - 1 : i));
    }
    return v;
}

void xu_put(uint8_t *p, unsigned n, bool big, uint64_t v)
{
    unsigned i;
    for (i = 0; i < n; ++i)
    {
        p[i] = (uint8_t)(v >> (8u * (big ? n - i - 1 : i)));
    }
}

bool xu_add(uint64_t a, int64_t b, uint64_t *v)
{
    if (b >= 0)
    {
        if ((uint64_t)b > UINT64_MAX - a)
        {
            return false;
        }
        *v = a + (uint64_t)b;
    }
    else
    {
        uint64_t n = 0 - (uint64_t)b;
        if (n > a)
        {
            return false;
        }
        *v = a - n;
    }
    return true;
}

xxsym_status xu_tick(xu_exec *e)
{
    if (e->ctx->cancel && e->ctx->cancel(e->ctx->cancel_user))
    {
        return XXSYM_E_CANCELLED;
    }
    if (!e->operations)
    {
        return XXSYM_E_LIMIT;
    }
    --e->operations;
    return XXSYM_OK;
}

xxsym_status xu_read(xu_exec *e, xxsym_reg_desc r, void *b, size_t n)
{
    xxsym_status s = xu_tick(e);
    if (s != XXSYM_OK)
    {
        return s;
    }
    if (r.reg == XXSYM_REG_NONE || !r.bit_width || n != (r.bit_width + 7u) / 8u)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    return e->ctx->input.read(e->ctx->input.user, r, b, n);
}

xxsym_status xu_scalar(xu_exec *e, xxsym_reg_desc r, uint64_t *v)
{
    uint8_t b[8];
    size_t n = (r.bit_width + 7u) / 8u;
    xxsym_status s;
    if (n > 8 || !n)
    {
        return XXSYM_E_UNSUPPORTED;
    }
    s = xu_read(e, r, b, n);
    if (s == XXSYM_OK)
    {
        *v = xu_uint(b, (unsigned)n, e->big_endian);
    }
    return s;
}

/* n32 (and ELF32 o64/EABI64) has 64-bit registers and 32-bit addresses. */
static uint64_t xu_address(const xu_exec *e, uint64_t value)
{
    return e->machine == XXSYM_MACHINE_MIPS64 && e->width == 4 ? (uint32_t)value : value;
}

xxsym_status xu_memory(xu_exec *e, uint64_t a, void *b, size_t n)
{
    xxsym_status s = xu_tick(e);
    if (s != XXSYM_OK)
    {
        return s;
    }
    if (!e->memory_reads)
    {
        return XXSYM_E_LIMIT;
    }
    --e->memory_reads;
    if (!e->ctx->read_memory)
    {
        return XXSYM_E_UNAVAILABLE;
    }
    a = xu_address(e, a);
    if (n > UINT64_MAX - a || (e->width == 4 && (a > UINT32_MAX || n > UINT64_C(0x100000000) - a)))
    {
        return XXSYM_E_BAD_FORMAT;
    }
    return e->ctx->read_memory(e->ctx->memory_user, a, b, n);
}

xxsym_status xu_mem_scalar(xu_exec *e, uint64_t a, unsigned n, uint64_t *v)
{
    uint8_t b[8];
    xxsym_status s;
    if (!n || n > 8)
    {
        return XXSYM_E_UNSUPPORTED;
    }
    s = xu_memory(e, a, b, n);
    if (s == XXSYM_OK)
    {
        *v = xu_uint(b, n, e->big_endian);
    }
    return s;
}

static bool xu_equal(xxsym_reg_desc a, xxsym_reg_desc b)
{
    return a.reg == b.reg && a.bit_offset == b.bit_offset && a.bit_width == b.bit_width;
}

xxsym_status xu_stage(xu_exec *e, xxsym_reg_desc r, const void *bytes, size_t size)
{
    size_t i;
    if (size > 64 || !size || size != (r.bit_width + 7u) / 8u)
    {
        return XXSYM_E_UNSUPPORTED;
    }
    for (i = 0; i < e->count; ++i)
    {
        if (xu_equal(r, e->values[i].reg))
        {
            break;
        }
    }
    if (i == e->count)
    {
        if (e->count == 128)
        {
            return XXSYM_E_LIMIT;
        }
        ++e->count;
    }
    e->values[i].reg = r;
    e->values[i].size = size;
    memcpy(e->values[i].bytes, bytes, size);
    return XXSYM_OK;
}

xxsym_status xu_stage_scalar(xu_exec *e, xxsym_reg_desc r, uint64_t v)
{
    uint8_t b[8];
    unsigned n = (r.bit_width + 7u) / 8u;
    if (!n || n > 8)
    {
        return XXSYM_E_UNSUPPORTED;
    }
    xu_put(b, n, e->big_endian, v);
    return xu_stage(e, r, b, n);
}

static xxsym_status xu_preserve_one(xu_exec *e, xxsym_reg_desc r)
{
    uint8_t b[64];
    size_t n = (r.bit_width + 7u) / 8u;
    xxsym_status s;
    s = xu_read(e, r, b, n);
    if (s == XXSYM_E_UNAVAILABLE || s == XXSYM_E_NOT_FOUND)
    {
        return XXSYM_OK;
    }
    return s == XXSYM_OK ? xu_stage(e, r, b, n) : s;
}

static xxsym_status xu_preserve(xu_exec *e)
{
    static const xxsym_reg x86[] = {XXSYM_REG_X86_RBX, XXSYM_REG_X86_RBP, XXSYM_REG_X86_RSI, XXSYM_REG_X86_RDI,
                                    XXSYM_REG_X86_R12, XXSYM_REG_X86_R13, XXSYM_REG_X86_R14, XXSYM_REG_X86_R15};
    unsigned i;
    unsigned n;
    xxsym_status s;
    xxsym_reg_desc d;
    if (e->machine == XXSYM_MACHINE_X86 || e->machine == XXSYM_MACHINE_X64)
    {
        n = e->machine == XXSYM_MACHINE_X86 ? 4 : 8;
        for (i = 0; i < n; ++i)
        {
            if (e->machine == XXSYM_MACHINE_X64 && (!e->record || !e->record->image) && (i == 2 || i == 3))
            {
                continue;
            }
            s = xu_preserve_one(e, xu_reg(x86[i], e->width * 8u));
            if (s != XXSYM_OK)
            {
                return s;
            }
        }
        if (e->machine == XXSYM_MACHINE_X64 && e->record && e->record->image)
        {
            for (i = 23; i <= 32; ++i)
            {
                s = xxsym_reg_from_dwarf(e->machine, i, &d);
                if (s != XXSYM_OK)
                {
                    return s;
                }
                s = xu_preserve_one(e, d);
                if (s != XXSYM_OK)
                {
                    return s;
                }
            }
        }
    }
    else if (e->machine == XXSYM_MACHINE_ARM64)
    {
        for (i = 19; i <= 30; ++i)
        {
            s = xu_preserve_one(e, xu_reg((xxsym_reg)(XXSYM_REG_ARM64_X0 + i), 64));
            if (s != XXSYM_OK)
            {
                return s;
            }
        }
        for (i = 8; i <= 15; ++i)
        {
            s = xu_preserve_one(e, xu_reg((xxsym_reg)(XXSYM_REG_ARM64_V0 + i), 64));
            if (s != XXSYM_OK)
            {
                return s;
            }
        }
    }
    else if (e->machine == XXSYM_MACHINE_MIPS32 || e->machine == XXSYM_MACHINE_MIPS64)
    {
        unsigned bits = e->machine == XXSYM_MACHINE_MIPS32 ? 32 : 64;
        for (i = 16; i <= 31; ++i)
        {
            if (i > 23 && i < 28) continue;
            if (i == 29 || (i == 28 && e->machine == XXSYM_MACHINE_MIPS32)) continue;
            s = xu_preserve_one(e, xu_reg((xxsym_reg)(XXSYM_REG_MIPS_R0 + i), bits));
            if (s != XXSYM_OK) return s;
        }
        /* n32 preserves even f20-f30; n64 preserves f24-f31; o32 FR=1
         * (-mfp64) preserves the 64-bit even registers f20-f30. */
        for (i = e->machine == XXSYM_MACHINE_MIPS64 && e->width == 8 ? 24u : 20u; i <= 31;
             i += (e->machine == XXSYM_MACHINE_MIPS64 && e->width == 4) || e->mips_fp64 ? 2u : 1u)
        {
            s = xu_preserve_one(e, xu_reg((xxsym_reg)(XXSYM_REG_MIPS_F0 + i), e->mips_fp64 ? 64u : bits));
            if (s != XXSYM_OK) return s;
        }
    }
    else if (e->machine == XXSYM_MACHINE_ARM32)
    {
        for (i = 4; i <= 14; ++i)
        {
            if (i == 13)
            {
                continue;
            }
            s = xu_preserve_one(e, xu_reg((xxsym_reg)(XXSYM_REG_ARM32_R0 + i), 32));
            if (s != XXSYM_OK)
            {
                return s;
            }
        }
    }
    return XXSYM_OK;
}

static xxsym_status xu_execute_cfi(xu_exec *e, const xxsym_unwind_info *u, uint64_t *pc, uint64_t *sp)
{
    size_t i;
    uint64_t v = 0;
    xxsym_status s;
    bool value = false;
    bool have_ra = false;
    bool have_sp = false;
    if (u->cfa_expression)
    {
        s = xu_expression(e, u->cfa_expression, u->cfa_expression_size, false, &e->cfa, &value);
        if (s != XXSYM_OK)
        {
            return s;
        }
    }
    else
    {
        s = xu_scalar(e, u->cfa_register, &v);
        if (s != XXSYM_OK)
        {
            return s;
        }
        if (e->machine == XXSYM_MACHINE_MIPS64 && e->width == 4)
        {
            e->cfa = (uint32_t)(v + (uint64_t)u->cfa_offset);
        }
        else if (!xu_add(v, u->cfa_offset, &e->cfa))
        {
            return XXSYM_E_BAD_FORMAT;
        }
    }
    e->cfa = xu_address(e, e->cfa);
    *sp = e->cfa;
    for (i = 0; i < u->rule_count; ++i)
    {
        const xxsym_unwind_rule *r = &u->rules[i];
        uint8_t b[64];
        size_t n = (r->target.bit_width + 7u) / 8u;
        bool ra = xu_equal(r->target, u->return_register);
        s = xu_tick(e);
        if (s != XXSYM_OK)
        {
            return s;
        }
        if (!n || n > sizeof(b))
        {
            return XXSYM_E_UNSUPPORTED;
        }
        if (r->kind == XXSYM_RULE_UNDEFINED)
        {
            size_t j = 0;
            if (ra)
            {
                return XXSYM_E_END;
            }
            while (j < e->count)
            {
                if (e->values[j].reg.reg == r->target.reg)
                {
                    e->values[j] = e->values[--e->count];
                }
                else
                {
                    ++j;
                }
            }
            continue;
        }
        switch (r->kind)
        {
            case XXSYM_RULE_SAME:
                s = xu_read(e, r->target, b, n);
                break;
            case XXSYM_RULE_REGISTER:
                if (r->source.bit_width != r->target.bit_width)
                {
                    return XXSYM_E_UNSUPPORTED;
                }
                s = xu_read(e, r->source, b, n);
                break;
            case XXSYM_RULE_CFA_OFFSET:
                if (!xu_add(e->cfa, r->offset, &v))
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                s = xu_memory(e, v, b, n);
                break;
            case XXSYM_RULE_CFA_VALUE_OFFSET:
                if (n > 8 || !xu_add(e->cfa, r->offset, &v))
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                xu_put(b, (unsigned)n, e->big_endian, v);
                s = XXSYM_OK;
                break;
            case XXSYM_RULE_EXPRESSION:
            case XXSYM_RULE_VALUE_EXPRESSION:
                s = xu_expression(e, r->expression, r->expression_size, true, &v, &value);
                if (s != XXSYM_OK)
                {
                    return s;
                }
                if (r->kind == XXSYM_RULE_EXPRESSION && !value)
                {
                    s = xu_memory(e, v, b, n);
                }
                else
                {
                    if (n > 8)
                    {
                        return XXSYM_E_UNSUPPORTED;
                    }
                    xu_put(b, (unsigned)n, e->big_endian, v);
                }
                break;
            default:
                return XXSYM_E_UNSUPPORTED;
        }
        if (s != XXSYM_OK)
        {
            return s;
        }
        if (ra || xu_equal(r->target, xu_sp(e->machine)))
        {
            xu_put(b, (unsigned)n, e->big_endian, xu_address(e, xu_uint(b, (unsigned)n, e->big_endian)));
        }
        if (e->mips_fp64 && r->target.reg >= XXSYM_REG_MIPS_F0 && r->target.reg <= XXSYM_REG_MIPS_F31 &&
            r->target.bit_width < 64)
        {
            /* FR=1 half recovered alone: the preserved full register is not
             * the caller's value any more; only the recovered slice is. */
            size_t j = 0;
            while (j < e->count)
            {
                if (e->values[j].reg.reg == r->target.reg && e->values[j].reg.bit_width == 64)
                {
                    e->values[j] = e->values[--e->count];
                }
                else
                {
                    ++j;
                }
            }
        }
        s = xu_stage(e, r->target, b, n);
        if (s != XXSYM_OK)
        {
            return s;
        }
        if (ra)
        {
            if (n > 8)
            {
                return XXSYM_E_UNSUPPORTED;
            }
            *pc = xu_uint(b, (unsigned)n, e->big_endian);
            have_ra = true;
        }
        if (xu_equal(r->target, xu_sp(e->machine)))
        {
            *sp = xu_uint(b, (unsigned)n, e->big_endian);
            have_sp = true;
        }
    }
    if (!have_ra)
    {
        /* MIPS CIEs may omit the live r31 rule at entry and in leaf
         * functions. Explicit UNDEFINED rules already returned END above.
         * Retain the extended-only ARM64 live-LR behavior. */
        bool mips = (e->machine == XXSYM_MACHINE_MIPS32 || e->machine == XXSYM_MACHINE_MIPS64) &&
                    xu_equal(u->return_register, xu_reg(XXSYM_REG_MIPS_R31,
                                                       e->machine == XXSYM_MACHINE_MIPS32 ? 32 : 64));
        if (!mips && (!e->extended || e->machine != XXSYM_MACHINE_ARM64 ||
            !xu_equal(u->return_register, xu_reg(XXSYM_REG_ARM64_X30, 64))))
        {
            return XXSYM_E_END;
        }
        s = xu_scalar(e, u->return_register, pc);
        if (s != XXSYM_OK)
        {
            return s;
        }
    }
    if (e->machine == XXSYM_MACHINE_MIPS64 && e->width == 4)
    {
        *pc = xu_address(e, *pc);
        *sp = xu_address(e, *sp);
        s = xu_stage_scalar(e, u->return_register, *pc);
        if (s != XXSYM_OK) return s;
    }
    if (!have_sp)
    {
        *sp = e->cfa;
    }
    return XXSYM_OK;
}

static xxsym_status xu_fpo(xu_exec *e, const xxsym_unwind_info *u, uint64_t rva, uint64_t *pc, uint64_t *sp)
{
    uint64_t v;
    uint64_t bp;
    xxsym_status s;
    if (rva - u->range.start_rva < u->prologue_size)
    {
        return XXSYM_E_UNAVAILABLE;
    }
    if (u->kind == XXSYM_UNWIND_PDB_FRAMEDATA && u->frame_program && *u->frame_program)
    {
        return xu_frame_program(e, u, pc, sp);
    }
    if (u->frame_type == 3)
    {
        s = xu_scalar(e, xu_reg(XXSYM_REG_X86_RBP, 32), &bp);
        if (s != XXSYM_OK)
        {
            return s;
        }
        s = xu_mem_scalar(e, bp, 4, &v);
        if (s != XXSYM_OK)
        {
            return s;
        }
        s = xu_stage_scalar(e, xu_reg(XXSYM_REG_X86_RBP, 32), v);
        if (s != XXSYM_OK)
        {
            return s;
        }
        if (!xu_add(bp, 4, &v))
        {
            return XXSYM_E_BAD_FORMAT;
        }
    }
    else
    {
        if (u->frame_type == 1 || u->frame_type == 2 || u->use_bp)
        {
            return XXSYM_E_UNSUPPORTED;
        }
        s = xu_scalar(e, xu_sp(e->machine), &v);
        if (s != XXSYM_OK)
        {
            return s;
        }
        if (u->frame_size > INT64_MAX || !xu_add(v, (int64_t)u->frame_size, &v))
        {
            return XXSYM_E_BAD_FORMAT;
        }
        /* FPO_DATA has only a byte count and no register identities. Do not
         * fabricate saved-register values; FRAMEDATA supplies those rules. */
        if (u->saved_regs_size)
        {
            return XXSYM_E_UNAVAILABLE;
        }
    }
    s = xu_mem_scalar(e, v, 4, pc);
    if (s != XXSYM_OK)
    {
        return s;
    }
    if (!xu_add(v, 4, sp))
    {
        return XXSYM_E_BAD_FORMAT;
    }
    e->cfa = *sp;
    return XXSYM_OK;
}

static xxsym_status xu_step(xxsym_module *m, const xxsym_unwind_context *c, xxsym_unwind_result *out,
                            xxsym_unwind_authenticate_ra_fn authenticate, void *authenticate_user,
                            uint32_t va_bits, bool extended, uint32_t *flags)
{
    xxsym_module_info meta;
    xxsym_unwind_info u;
    xu_exec *e;
    const xu_record *r;
    xxsym_status s;
    uint64_t lookup;
    uint64_t pc = 0;
    uint64_t sp = 0;
    uint64_t original_sp = 0;
    size_t i;
    if (out)
    {
        memset(out, 0, sizeof(*out));
    }
    if (!m || !c || !out || c->struct_size != sizeof(*c) || !c->input.read || !c->output.write || c->pc < c->load_base)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    s = xxsym_module_get_info(m, &meta);
    if (s != XXSYM_OK)
    {
        return s;
    }
    if ((c->input.machine && c->input.machine != meta.machine) ||
        (c->output.machine && c->output.machine != meta.machine))
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    if (c->cancel && c->cancel(c->cancel_user))
    {
        return XXSYM_E_CANCELLED;
    }
    lookup = c->pc - c->load_base;
    if (meta.machine == XXSYM_MACHINE_MIPS32 || meta.machine == XXSYM_MACHINE_MIPS64)
    {
        lookup &= ~UINT64_C(1); /* MIPS16/microMIPS ISA tag. */
    }
    if (c->pc_is_return_address)
    {
        /* One byte selects the call or its delay slot for MIPS, including
         * R6 compact calls and tagged two-byte MIPS16/microMIPS calls. */
        uint64_t adjust = meta.machine == XXSYM_MACHINE_MIPS32 || meta.machine == XXSYM_MACHINE_MIPS64 ? 1 :
                          meta.machine == XXSYM_MACHINE_ARM64 ? 4 : meta.machine == XXSYM_MACHINE_ARM32 ? 2 : 1;
        if (lookup < adjust)
        {
            return XXSYM_E_END;
        }
        lookup -= adjust;
    }
    s = xxsym_module_get_unwind_info(m, lookup, &u);
    if (s != XXSYM_OK)
    {
        return s;
    }
    r = (const xu_record *)u.provider_data;
    e = (xu_exec *)calloc(1, sizeof(*e));
    if (!e)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    e->ctx = c;
    e->extended = extended;
    e->authenticate_return_address = authenticate;
    e->authenticate_user = authenticate_user;
    e->pac_va_bits = va_bits ? va_bits : 48;
    e->machine = meta.machine;
    e->width = meta.address_size;
    e->big_endian = meta.big_endian;
    e->base = c->load_base;
    e->preferred = meta.preferred_base;
    e->operations = c->max_operations ? c->max_operations : 100000;
    e->memory_reads = c->max_memory_reads ? c->max_memory_reads : 4096;
    e->stack_limit = c->max_stack ? c->max_stack : 64;
    if (r && r->magic == XU_MAGIC)
    {
        e->record = r;
        e->mips_fp64 = r->mips_fp64 && e->machine == XXSYM_MACHINE_MIPS32;
        if (r->cfi_cost > e->operations)
        {
            s = XXSYM_E_LIMIT;
            goto done;
        }
        e->operations -= r->cfi_cost;
        if (r->ra_signed && (!extended || e->machine != XXSYM_MACHINE_ARM64 || e->width != 8))
        {
            s = XXSYM_E_UNSUPPORTED;
            goto done;
        }
    }
    s = xu_scalar(e, xu_sp(e->machine), &original_sp);
    if (s != XXSYM_OK)
    {
        goto done;
    }
    s = xu_preserve(e);
    if (s != XXSYM_OK)
    {
        goto done;
    }
    switch (u.kind)
    {
        case XXSYM_UNWIND_DWARF_CFI:
            s = xu_execute_cfi(e, &u, &pc, &sp);
            if (s == XXSYM_OK && e->record && e->record->ra_signed)
            {
                s = xu_authenticate_ra(e, &pc, e->cfa,
                                       e->record->ra_key_b ? XXSYM_UNWIND_AUTH_KEY_B : 0);
                if (s == XXSYM_OK)
                {
                    s = xu_stage_scalar(e, u.return_register, pc);
                }
            }
            break;
        case XXSYM_UNWIND_PE_X64:
        case XXSYM_UNWIND_PE_ARM64:
            s = r && r->magic == XU_MAGIC ? xu_execute_pe(e, r, lookup, &pc, &sp) : XXSYM_E_UNSUPPORTED;
            break;
        case XXSYM_UNWIND_PDB_FPO:
        case XXSYM_UNWIND_PDB_FRAMEDATA:
            s = r && r->magic == XU_MAGIC && r->image ? xu_x86_epilogue(e, r, lookup, &pc, &sp) : XXSYM_E_NOT_FOUND;
            if (s == XXSYM_E_NOT_FOUND)
            {
                if (r && r->magic == XU_MAGIC && r->image &&
                    (u.kind == XXSYM_UNWIND_PDB_FPO || lookup - u.range.start_rva < u.prologue_size))
                {
                    s = xu_x86_fpo(e, r, lookup, &pc, &sp);
                }
                else
                {
                    s = xu_fpo(e, &u, lookup, &pc, &sp);
                }
            }
            break;
        default:
            s = XXSYM_E_UNSUPPORTED;
            break;
    }
    if (s != XXSYM_OK)
    {
        goto done;
    }
    pc = xu_address(e, pc);
    sp = xu_address(e, sp);
    e->cfa = xu_address(e, e->cfa);
    original_sp = xu_address(e, original_sp);
    if (e->width == 4 && (pc > UINT32_MAX || sp > UINT32_MAX || e->cfa > UINT32_MAX))
    {
        s = XXSYM_E_BAD_FORMAT;
        goto done;
    }
    if (!pc || (pc == xu_address(e, c->pc) && sp == original_sp))
    {
        s = XXSYM_E_END;
        goto done;
    }
    s = xu_stage_scalar(e, xu_pc(e->machine), pc);
    if (s != XXSYM_OK)
    {
        goto done;
    }
    s = xu_stage_scalar(e, xu_sp(e->machine), sp);
    if (s != XXSYM_OK)
    {
        goto done;
    }
    s = xu_tick(e);
    if (s != XXSYM_OK)
    {
        goto done;
    }
    out->struct_size = sizeof(*out);
    out->caller_pc = pc;
    out->caller_sp = sp;
    out->cfa = e->cfa;
    out->signal_frame = u.signal_frame || e->signal_frame;
    for (i = 0; i < e->count; ++i)
    {
        s = c->output.write(c->output.user, e->values[i].reg, e->values[i].bytes, e->values[i].size);
        if (s != XXSYM_OK)
        {
            goto done;
        }
        ++out->registers_written;
    }
done:
    if (flags)
    {
        *flags = e->result_flags;
    }
    free(e);
    return s;
}

xxsym_status xu_authenticate_ra(xu_exec *e, uint64_t *pc, uint64_t modifier, uint32_t flags)
{
    uint64_t value;
    uint64_t mask;
    xxsym_status s;
    if (!e->extended || e->machine != XXSYM_MACHINE_ARM64 || e->width != 8)
    {
        return XXSYM_E_UNSUPPORTED;
    }
    s = xu_tick(e);
    if (s != XXSYM_OK)
    {
        return s;
    }
    if (e->authenticate_return_address)
    {
        value = 0;
        s = e->authenticate_return_address(e->authenticate_user, e->machine, *pc, modifier, flags, &value);
        if (s != XXSYM_OK)
        {
            return s;
        }
        *pc = value;
        e->result_flags |= XXSYM_UNWIND_RA_AUTHENTICATED;
    }
    else
    {
        unsigned bits = e->pac_va_bits ? e->pac_va_bits : 48;
        if (bits > 56)
        {
            return XXSYM_E_INVALID_ARGUMENT;
        }
        mask = (UINT64_C(1) << bits) - 1;
        value = *pc & mask;
        if (*pc & (UINT64_C(1) << 55))
        {
            value |= ~mask;
        }
        *pc = value;
        e->result_flags |= XXSYM_UNWIND_RA_STRIPPED;
    }
    return XXSYM_OK;
}

xxsym_status xxsym_unwind_step(xxsym_module *m, const xxsym_unwind_context *c, xxsym_unwind_result *out)
{
    return xu_step(m, c, out, NULL, NULL, 48, false, NULL);
}

#define XU_HAS(c, field) ((c)->struct_size >= offsetof(xxsym_unwind_context_ex, field) + sizeof((c)->field))

static xxsym_status xu_context_ex(const xxsym_unwind_context_ex *c)
{
    if (!xxsym_sized_valid(c, XXSYM_UNWIND_CONTEXT_EX_SIZE_V3) || c->context.struct_size != sizeof(c->context) ||
        (XU_HAS(c, pac_va_bits) && c->pac_va_bits > 56))
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    return XXSYM_OK;
}

xxsym_status xxsym_unwind_step_ex(xxsym_module *m, const xxsym_unwind_context_ex *c, xxsym_unwind_result_ex *out)
{
    xxsym_unwind_result_ex result;
    xxsym_status s;
    s = xu_context_ex(c);
    if (s != XXSYM_OK || !xxsym_sized_valid(out, XXSYM_UNWIND_RESULT_EX_SIZE_V3))
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    memset(&result, 0, sizeof(result));
    s = xu_step(m, &c->context, &result.result,
                XU_HAS(c, authenticate_return_address) ? c->authenticate_return_address : NULL,
                XU_HAS(c, authenticate_user) ? c->authenticate_user : NULL,
                XU_HAS(c, pac_va_bits) ? c->pac_va_bits : 48, true, &result.flags);
    xxsym_sized_copy(out, &result, sizeof(result));
    return s;
}

xxsym_status xxsym_space_unwind_step_ex(xxsym_space *space, const xxsym_unwind_context_ex *c,
                                       xxsym_unwind_result_ex *out)
{
    xxsym_unwind_context_ex local;
    xxsym_mapping_info map;
    xxsym_status s = xu_context_ex(c);
    uint64_t lookup;
    size_t size;
    if (s != XXSYM_OK || !xxsym_sized_valid(out, XXSYM_UNWIND_RESULT_EX_SIZE_V3))
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    lookup = xxsym_space_return_lookup(space, c->context.pc, c->context.pc_is_return_address, c->context.input.machine);
    s = xxsym_space_find_module(space, lookup, &map);
    if (s != XXSYM_OK)
    {
        xxsym_unwind_result_ex empty = {0};
        xxsym_sized_copy(out, &empty, sizeof(empty));
        return s;
    }
    memset(&local, 0, sizeof(local));
    size = c->struct_size < sizeof(local) ? c->struct_size : sizeof(local);
    memcpy(&local, c, size);
    local.struct_size = (uint32_t)size;
    local.context.load_base = map.load_base;
    return xxsym_unwind_step_ex(map.module, &local, out);
}

xxsym_status xxsym_module_get_unwind_info_ex(xxsym_module *module, uint64_t rva, xxsym_unwind_info_ex *out)
{
    xxsym_unwind_info_ex result;
    const xu_record *record;
    xxsym_status s;
    if (!xxsym_sized_valid(out, XXSYM_UNWIND_INFO_EX_SIZE_V3))
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    memset(&result, 0, sizeof(result));
    s = xxsym_module_get_unwind_info(module, rva, &result.info);
    if (s == XXSYM_OK && result.info.kind == XXSYM_UNWIND_DWARF_CFI)
    {
        record = (const xu_record *)result.info.provider_data;
        if (record && record->magic == XU_MAGIC)
        {
            result.personality_indirect = result.info.has_personality && record->personality_indirect;
            result.lsda_indirect = result.info.has_lsda && record->lsda_indirect;
        }
    }
    xxsym_sized_copy(out, &result, sizeof(result));
    return s;
}

xxsym_status xxsym_space_get_unwind_info_ex(xxsym_space *space, uint64_t va, xxsym_unwind_info_ex *out)
{
    xxsym_mapping_info map;
    xxsym_status s;
    if (!xxsym_sized_valid(out, XXSYM_UNWIND_INFO_EX_SIZE_V3))
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    s = xxsym_space_find_module(space, va, &map);
    if (s == XXSYM_OK)
        return xxsym_module_get_unwind_info_ex(map.module, va - map.load_base, out);
    {
        xxsym_unwind_info_ex empty = {0};
        xxsym_sized_copy(out, &empty, sizeof(empty));
    }
    return s;
}
