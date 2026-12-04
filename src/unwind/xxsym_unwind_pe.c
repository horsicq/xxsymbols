/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsym_unwind_internal.h"
#include <string.h>
#include <limits.h>
#include <stdlib.h>

static xxsym_reg_desc xp_gpr(unsigned r)
{
    static const xxsym_reg regs[] = {XXSYM_REG_X86_RAX, XXSYM_REG_X86_RCX, XXSYM_REG_X86_RDX, XXSYM_REG_X86_RBX,
                                     XXSYM_REG_X86_RSP, XXSYM_REG_X86_RBP, XXSYM_REG_X86_RSI, XXSYM_REG_X86_RDI,
                                     XXSYM_REG_X86_R8,  XXSYM_REG_X86_R9,  XXSYM_REG_X86_R10, XXSYM_REG_X86_R11,
                                     XXSYM_REG_X86_R12, XXSYM_REG_X86_R13, XXSYM_REG_X86_R14, XXSYM_REG_X86_R15};
    return xu_reg(r < 16 ? regs[r] : XXSYM_REG_NONE, 64);
}

static xxsym_status xp_restore(xu_exec *e, xxsym_reg_desc reg, uint64_t address)
{
    uint8_t bytes[64];
    size_t size = (reg.bit_width + 7u) / 8u;
    xxsym_status s;
    if (size > sizeof(bytes))
    {
        return XXSYM_E_UNSUPPORTED;
    }
    s = xu_memory(e, address, bytes, size);
    return s == XXSYM_OK ? xu_stage(e, reg, bytes, size) : s;
}

typedef struct xp_epi
{
    unsigned kind;
    unsigned reg;
    int64_t offset;
} xp_epi;

static xxsym_status xp_x64_same_function(xu_exec *e, const xu_record *record, uint64_t target, bool *same)
{
    xx_qpe_function function;
    xx_qpe_unwind *unwind;
    xx_qcfi_status status;
    size_t i;
    size_t j;
    *same = false;
    status = xx_qpe_find(record->image, target, &function);
    if (status == XX_QCFI_END)
    {
        return XXSYM_OK;
    }
    if (status != XX_QCFI_OK)
    {
        return xu_status(status);
    }
    unwind = (xx_qpe_unwind *)malloc(sizeof(*unwind));
    if (!unwind)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    status = xx_qpe_decode(record->image, &function, unwind);
    if (status == XX_QCFI_OK)
    {
        for (i = 0; i <= record->pe->count && !*same; ++i)
        {
            uint32_t begin = i == record->pe->count ? record->pe->function.begin : record->pe->codes[i].function_begin;
            for (j = 0; j <= unwind->count; ++j)
            {
                uint32_t other = j == unwind->count ? unwind->function.begin : unwind->codes[j].function_begin;
                xxsym_status tick = xu_tick(e);
                if (tick != XXSYM_OK)
                {
                    free(unwind);
                    return tick;
                }
                if (begin == other)
                {
                    *same = true;
                    break;
                }
            }
        }
    }
    free(unwind);
    return xu_status(status);
}

static xxsym_status xp_epilogue(xu_exec *e, const xu_record *r, uint64_t pc, uint64_t *caller, uint64_t *sp)
{
    xp_epi ops[64];
    size_t count = 0;
    size_t i;
    uint64_t at = pc;
    uint64_t end = r->pe->function.end;
    bool terminal = false;
    xxsym_status s;
    uint64_t v;
    unsigned extra = 0;
    /* Recognize the ABI's restricted epilogue grammar before reading stack
     * memory or staging restoration. No speculative execution on a mismatch. */
    while (at < end && count < 64)
    {
        const uint8_t *p = xx_qpe_rva(r->image, at, 1);
        unsigned rex = 0;
        unsigned op;
        size_t len = 0;
        s = xu_tick(e);
        if (s != XXSYM_OK)
        {
            return s;
        }
        if (!p)
        {
            return XXSYM_E_BAD_FORMAT;
        }
        if (*p >= 0x40 && *p <= 0x4f)
        {
            rex = *p;
            p = xx_qpe_rva(r->image, at + 1, 1);
            if (!p)
            {
                return XXSYM_E_BAD_FORMAT;
            }
            len = 1;
        }
        op = *p;
        if (count == 0 && rex == 0x48 && (op == 0x83 || op == 0x81))
        {
            size_t n = op == 0x83 ? 4 : 7;
            p = xx_qpe_rva(r->image, at, n);
            if (!p)
            {
                return XXSYM_E_BAD_FORMAT;
            }
            if (p[2] != 0xc4)
            {
                return XXSYM_E_NOT_FOUND;
            }
            ops[count].kind = 0;
            ops[count++].offset = op == 0x83 ? (int8_t)p[3] : (int32_t)xu_uint(p + 3, 4, false);
            len = n;
        }
        else if (count == 0 && (rex & 8) && op == 0x8d)
        {
            unsigned mod;
            unsigned rm;
            p = xx_qpe_rva(r->image, at, 4);
            if (!p)
            {
                return XXSYM_E_BAD_FORMAT;
            }
            mod = p[2] >> 6;
            rm = p[2] & 7;
            if (((p[2] >> 3) & 7) != 4 || (mod != 1 && mod != 2) || rm == 4)
            {
                return XXSYM_E_NOT_FOUND;
            }
            len = mod == 1 ? 4 : 7;
            p = xx_qpe_rva(r->image, at, len);
            if (!p)
            {
                return XXSYM_E_BAD_FORMAT;
            }
            ops[count].kind = 1;
            ops[count].reg = rm + ((rex & 1) ? 8 : 0);
            ops[count++].offset = mod == 1 ? (int8_t)p[3] : (int32_t)xu_uint(p + 3, 4, false);
        }
        else if (op >= 0x58 && op <= 0x5f)
        {
            ops[count].kind = 2;
            ops[count++].reg = op - 0x58 + ((rex & 1) ? 8 : 0);
            ++len;
        }
        else if (op == 0xc3 || op == 0xc2 || op == 0xf3 || op == 0xf2)
        {
            if (op == 0xc2)
            {
                p = xx_qpe_rva(r->image, at + len, 3);
                if (!p)
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                extra = (unsigned)xu_uint(p + 1, 2, false);
            }
            if (op == 0xf3 || op == 0xf2)
            {
                p = xx_qpe_rva(r->image, at + len, 2);
                if (!p || p[1] != 0xc3)
                {
                    return XXSYM_E_NOT_FOUND;
                }
            }
            terminal = true;
            break;
        }
        else if (op == 0xe9 || op == 0xeb)
        {
            bool same;
            uint64_t target;
            int64_t disp;
            size_t n = op == 0xe9 ? 5 : 2;
            p = xx_qpe_rva(r->image, at + len, n);
            if (!p)
            {
                return XXSYM_E_BAD_FORMAT;
            }
            disp = op == 0xe9 ? (int32_t)xu_uint(p + 1, 4, false) : (int8_t)p[1];
            if (!xu_add(at + len + n, disp, &target) || (target >= r->pe->function.begin && target < end))
            {
                return XXSYM_E_NOT_FOUND;
            }
            s = xp_x64_same_function(e, r, target, &same);
            if (s != XXSYM_OK)
            {
                return s;
            }
            if (same)
            {
                return XXSYM_E_NOT_FOUND;
            }
            terminal = true;
            break;
        }
        else if (op == 0xff)
        {
            p = xx_qpe_rva(r->image, at + len, 2);
            if (!p)
            {
                return XXSYM_E_BAD_FORMAT;
            }
            if ((p[1] & 0x38) != 0x20 || ((p[1] & 0xc0) != 0 && !((rex & 8) && (p[1] & 0xc0) == 0xc0)))
            {
                return XXSYM_E_NOT_FOUND;
            }
            if ((p[1] & 0xc7) == 4)
            {
                p = xx_qpe_rva(r->image, at + len, 3);
                if (!p)
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                /* Indexed dispatch jumps are body control flow. Windows'
                 * epilogue recognizer accepts only a SIB with no index here. */
                if ((p[2] & 0x38) != 0x20 || (rex & 2))
                {
                    return XXSYM_E_NOT_FOUND;
                }
            }
            terminal = true;
            break;
        }
        else
        {
            return XXSYM_E_NOT_FOUND;
        }
        if (!len || len > end - at)
        {
            return XXSYM_E_NOT_FOUND;
        }
        at += len;
    }
    if (!terminal)
    {
        return XXSYM_E_NOT_FOUND;
    }
    for (i = 0; i < count; ++i)
    {
        if (ops[i].kind == 0)
        {
            if (!xu_add(*sp, ops[i].offset, sp))
            {
                return XXSYM_E_BAD_FORMAT;
            }
        }
        else if (ops[i].kind == 1)
        {
            s = xu_scalar(e, xp_gpr(ops[i].reg), &v);
            if (s != XXSYM_OK)
            {
                return s;
            }
            if (!xu_add(v, ops[i].offset, sp))
            {
                return XXSYM_E_BAD_FORMAT;
            }
        }
        else
        {
            s = xp_restore(e, xp_gpr(ops[i].reg), *sp);
            if (s != XXSYM_OK)
            {
                return s;
            }
            if (!xu_add(*sp, 8, sp))
            {
                return XXSYM_E_BAD_FORMAT;
            }
        }
    }
    s = xu_mem_scalar(e, *sp, 8, caller);
    if (s != XXSYM_OK)
    {
        return s;
    }
    if (!xu_add(*sp, 8 + (int64_t)extra, sp))
    {
        return XXSYM_E_BAD_FORMAT;
    }
    e->cfa = *sp;
    return XXSYM_OK;
}

static xxsym_status xp_x64(xu_exec *e, const xu_record *r, uint64_t pc, uint64_t *caller, uint64_t *sp)
{
    size_t i;
    xxsym_status s;
    uint64_t v;
    uint64_t addr;
    bool mach = false;
    s = xu_scalar(e, xu_sp(e->machine), sp);
    if (s != XXSYM_OK)
    {
        return s;
    }
    if (pc >= r->pe->function.begin + r->pe->prologue_size)
    {
        s = xp_epilogue(e, r, pc, caller, sp);
        if (s != XXSYM_E_NOT_FOUND)
        {
            return s;
        }
    }
    for (i = 0; i < r->pe->count; ++i)
    {
        const xx_qpe_code *c = &r->pe->codes[i];
        xxsym_reg_desc d;
        s = xu_tick(e);
        if (s != XXSYM_OK)
        {
            return s;
        }
        if (c->function_begin == r->pe->function.begin && pc - c->function_begin < r->pe->prologue_size &&
            pc - c->function_begin < c->code_offset)
        {
            continue;
        }
        switch (c->op)
        {
            case 0:
                s = xp_restore(e, xp_gpr(c->info), *sp);
                if (s != XXSYM_OK)
                {
                    return s;
                }
                if (!xu_add(*sp, 8, sp))
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                break;
            case 1:
            case 2:
                if (!xu_add(*sp, c->operand, sp))
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                break;
            case 3:
                s = xu_scalar(e, xp_gpr(c->frame_reg), &v);
                if (s != XXSYM_OK)
                {
                    return s;
                }
                if (!xu_add(v, -(int64_t)c->frame_offset * 16, sp))
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                break;
            case 4:
            case 5:
            case 8:
            case 9:
                if (!xu_add(*sp, c->operand, &addr))
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                if (c->op == 4 || c->op == 5)
                {
                    d = xp_gpr(c->info);
                }
                else
                {
                    s = xxsym_reg_from_dwarf(XXSYM_MACHINE_X64, 17u + c->info, &d);
                    if (s != XXSYM_OK)
                    {
                        return s;
                    }
                }
                s = xp_restore(e, d, addr);
                if (s != XXSYM_OK)
                {
                    return s;
                }
                break;
            case 6:
                break; /* Version-2 epilogue descriptors have no prologue effect. */
            case 10:
                if (!xu_add(*sp, c->info ? 8 : 0, &addr))
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                s = xu_mem_scalar(e, addr, 8, caller);
                if (s != XXSYM_OK)
                {
                    return s;
                }
                if (!xu_add(addr, 24, &addr))
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                s = xu_mem_scalar(e, addr, 8, sp);
                if (s != XXSYM_OK)
                {
                    return s;
                }
                mach = true;
                break;
            default:
                return XXSYM_E_UNSUPPORTED;
        }
    }
    if (!mach)
    {
        s = xu_mem_scalar(e, *sp, 8, caller);
        if (s != XXSYM_OK)
        {
            return s;
        }
        if (!xu_add(*sp, 8, sp))
        {
            return XXSYM_E_BAD_FORMAT;
        }
    }
    e->cfa = *sp;
    return XXSYM_OK;
}

static xxsym_reg_desc xp_armreg(unsigned r, bool fp, unsigned width)
{
    return xu_reg((xxsym_reg)((fp ? XXSYM_REG_ARM64_V0 : XXSYM_REG_ARM64_X0) + r), width * 8);
}

static xxsym_status xp_arm_pair(xu_exec *e, unsigned r, unsigned r2, bool fp, unsigned width, uint64_t addr,
                                uint64_t *lr)
{
    xxsym_status s;
    uint64_t v;
    s = xp_restore(e, xp_armreg(r, fp, width), addr);
    if (s != XXSYM_OK)
    {
        return s;
    }
    if (!fp && r == 30)
    {
        s = xu_mem_scalar(e, addr, 8, lr);
        if (s != XXSYM_OK)
        {
            return s;
        }
    }
    if (r2 < 32)
    {
        if (!xu_add(addr, width, &addr))
        {
            return XXSYM_E_BAD_FORMAT;
        }
        s = xp_restore(e, xp_armreg(r2, fp, width), addr);
        if (s != XXSYM_OK)
        {
            return s;
        }
        if (!fp && r2 == 30)
        {
            s = xu_mem_scalar(e, addr, 8, &v);
            if (s != XXSYM_OK)
            {
                return s;
            }
            *lr = v;
        }
    }
    return XXSYM_OK;
}

static xxsym_status xp_arm_packed(xu_exec *e, const xu_record *r, uint64_t pc, uint64_t *caller, uint64_t *sp)
{
    uint32_t w = r->pe->packed_word;
    unsigned ri = (w >> 16) & 15;
    unsigned rf = (w >> 13) & 7;
    unsigned cr = (w >> 21) & 3;
    unsigned h = (w >> 20) & 1;
    unsigned i;
    uint64_t frame = (uint64_t)(w >> 23) * 16;
    uint64_t save;
    uint64_t locals;
    uint64_t addr;
    xxsym_status s;
    if (ri > 10 || (cr == 2 && !e->extended))
    {
        return XXSYM_E_UNSUPPORTED;
    }
    rf = rf ? rf + 1 : 0;
    save = ((uint64_t)ri * 8 + (cr == 1 ? 8u : 0u) + (uint64_t)rf * 8 + (h ? 64u : 0u) + 15) & ~UINT64_C(15);
    if (frame < save || (cr >= 2 && frame - save < 16))
    {
        return XXSYM_E_BAD_FORMAT;
    }
    locals = frame - save;
    /* Packed prologues have a canonical instruction sequence. Reject a
     * partial sequence until its instruction boundary is known. */
    if ((w & 3) == 1 && (pc - r->pe->function.begin < 4u * ((ri + (cr == 1 ? 1u : 0u) + 1) / 2 + (rf + 1) / 2 +
                                                            (h ? 4 : 0) + (locals ? 1 : 0) + (cr >= 2 ? 1 : 0) + (cr == 2 ? 1 : 0)) ||
                         r->pe->function.end - pc <= 4))
    {
        return XXSYM_E_UNAVAILABLE;
    }
    s = xu_scalar(e, xu_reg(XXSYM_REG_ARM64_X30, 64), caller);
    if (s != XXSYM_OK)
    {
        return s;
    }
    if (cr >= 2)
    {
        s = xp_arm_pair(e, 29, 30, false, 8, *sp, caller);
        if (s != XXSYM_OK)
        {
            return s;
        }
    }
    if (!xu_add(*sp, (int64_t)locals, &addr))
    {
        return XXSYM_E_BAD_FORMAT;
    }
    for (i = 0; i < ri; ++i)
    {
        s = xp_arm_pair(e, 19 + i, 32, false, 8, addr + i * 8, caller);
        if (s != XXSYM_OK)
        {
            return s;
        }
    }
    addr += (uint64_t)ri * 8;
    if (cr == 1)
    {
        s = xp_arm_pair(e, 30, 32, false, 8, addr, caller);
        if (s != XXSYM_OK)
        {
            return s;
        }
        addr += 8;
    }
    for (i = 0; i < rf; ++i)
    {
        s = xp_arm_pair(e, 8 + i, 32, true, 8, addr + i * 8, caller);
        if (s != XXSYM_OK)
        {
            return s;
        }
    }
    if (!xu_add(*sp, (int64_t)frame, sp))
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if (cr == 2)
    {
        /* Packed CR=2 is the chained FP/LR frame plus PACIBSP. The
         * restored caller SP is the signing modifier, as for 0xfc. */
        s = xu_authenticate_ra(e, caller, *sp, XXSYM_UNWIND_AUTH_KEY_B);
        if (s != XXSYM_OK)
        {
            return s;
        }
        s = xu_stage_scalar(e, xu_reg(XXSYM_REG_ARM64_X30, 64), *caller);
        if (s != XXSYM_OK)
        {
            return s;
        }
    }
    e->cfa = *sp;
    return XXSYM_OK;
}

static xxsym_status xp_arm_length(xu_exec *e, const xx_qpe_unwind *u, size_t at, size_t *count)
{
    xx_qpe_arm_code c;
    xx_qcfi_status q;
    xxsym_status s;
    *count = 0;
    while (at < u->arm_code_size)
    {
        s = xu_tick(e);
        if (s != XXSYM_OK)
        {
            return s;
        }
        q = xx_qpe_arm_decode(u->arm_codes + at, u->arm_code_size - at, &c);
        if (q != XX_QCFI_OK)
        {
            return xu_status(q);
        }
        if (c.terminal)
        {
            return XXSYM_OK;
        }
        ++*count;
        at += c.size;
    }
    return XXSYM_E_BAD_FORMAT;
}

static xxsym_status xp_arm_full(xu_exec *e, const xu_record *r, uint64_t pc, uint64_t *caller, uint64_t *sp)
{
    const xx_qpe_unwind *u = r->pe;
    size_t at = 0;
    size_t skip = 0;
    size_t count;
    size_t i;
    xxsym_status s;
    bool epilogue = false;
    uint64_t offset = pc - u->function.begin;
    s = xp_arm_length(e, u, 0, &count);
    if (s != XXSYM_OK)
    {
        return s;
    }
    if (offset < count * 4)
    {
        skip = count - (size_t)(offset / 4);
    }
    else
    {
        if (u->arm_epilog_in_header)
        {
            size_t ec;
            s = xp_arm_length(e, u, u->arm_epilog_index, &ec);
            if (s != XXSYM_OK)
            {
                return s;
            }
            if ((ec + 1) * 4 <= u->function.end - u->function.begin && pc >= u->function.end - (ec + 1) * 4)
            {
                at = u->arm_epilog_index;
                skip = (size_t)((pc - (u->function.end - (ec + 1) * 4)) / 4);
                epilogue = true;
            }
        }
        else
        {
            for (i = 0; i < u->arm_scope_count; ++i)
            {
                uint32_t scope = (uint32_t)xu_uint(u->arm_scopes + i * 4, 4, false);
                size_t start = scope >> 22;
                size_t ec;
                uint64_t begin = (uint64_t)(scope & 0x3ffff) * 4;
                if (start >= u->arm_code_size || (scope & 0x3c0000))
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                s = xp_arm_length(e, u, start, &ec);
                if (s != XXSYM_OK)
                {
                    return s;
                }
                if (offset >= begin && offset < begin + (ec + 1) * 4)
                {
                    at = start;
                    skip = (size_t)((offset - begin) / 4);
                    epilogue = true;
                    break;
                }
            }
        }
    }
    (void)epilogue;
    s = xu_scalar(e, xu_reg(XXSYM_REG_ARM64_X30, 64), caller);
    if (s != XXSYM_OK)
    {
        return s;
    }
    while (at < u->arm_code_size)
    {
        xx_qpe_arm_code c;
        xx_qcfi_status q;
        uint64_t address;
        s = xu_tick(e);
        if (s != XXSYM_OK)
        {
            return s;
        }
        q = xx_qpe_arm_decode_at(u->arm_codes, u->arm_code_size, at, &c);
        if (q != XX_QCFI_OK)
        {
            return xu_status(q);
        }
        at += c.size;
        if (c.op == 0xe5)
        {
            continue; /* end_c: continue parent prologue */
        }
        if (c.terminal)
        {
            e->cfa = *sp;
            return XXSYM_OK;
        }
        if (skip)
        {
            --skip;
            continue;
        }
        if (c.op == 0xe1 || c.op == 0xe2)
        {
            uint64_t fp;
            s = xu_scalar(e, xu_reg(XXSYM_REG_ARM64_X29, 64), &fp);
            if (s != XXSYM_OK)
            {
                return s;
            }
            if (!xu_add(fp, -(int64_t)c.offset, sp))
            {
                return XXSYM_E_BAD_FORMAT;
            }
        }
        else if (c.op == 0xe9)
        {
            uint64_t saved = *sp;
            s = xu_mem_scalar(e, saved, 8, sp);
            if (s != XXSYM_OK)
            {
                return s;
            }
            if (!xu_add(saved, 8, &saved))
            {
                return XXSYM_E_BAD_FORMAT;
            }
            s = xu_mem_scalar(e, saved, 8, caller);
            if (s != XXSYM_OK)
            {
                return s;
            }
            e->signal_frame = true;
            e->cfa = *sp;
            return XXSYM_OK;
        }
        else if (c.op == 0xea)
        {
            uint64_t saved = *sp;
            unsigned k;
            if (!xu_add(saved, 4, &address))
            {
                return XXSYM_E_BAD_FORMAT;
            }
            s = xp_restore(e, xu_reg(XXSYM_REG_ARM64_PSTATE, 32), address);
            if (s != XXSYM_OK)
            {
                return s;
            }
            for (k = 0; k < 31; ++k)
            {
                if (!xu_add(saved, 8 + (int64_t)k * 8, &address))
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                s = xp_restore(e, xp_armreg(k, false, 8), address);
                if (s != XXSYM_OK)
                {
                    return s;
                }
            }
            for (k = 0; k < 32; ++k)
            {
                if (!xu_add(saved, 272 + (int64_t)k * 16, &address))
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                s = xp_restore(e, xp_armreg(k, true, 16), address);
                if (s != XXSYM_OK)
                {
                    return s;
                }
            }
            if (!xu_add(saved, 784, &address))
            {
                return XXSYM_E_BAD_FORMAT;
            }
            s = xp_restore(e, xu_reg(XXSYM_REG_ARM64_FPCR, 32), address);
            if (s != XXSYM_OK)
            {
                return s;
            }
            if (!xu_add(saved, 788, &address))
            {
                return XXSYM_E_BAD_FORMAT;
            }
            s = xp_restore(e, xu_reg(XXSYM_REG_ARM64_FPSR, 32), address);
            if (s != XXSYM_OK)
            {
                return s;
            }
            if (!xu_add(saved, 256, &address))
            {
                return XXSYM_E_BAD_FORMAT;
            }
            s = xu_mem_scalar(e, address, 8, sp);
            if (s != XXSYM_OK)
            {
                return s;
            }
            if (!xu_add(saved, 264, &address))
            {
                return XXSYM_E_BAD_FORMAT;
            }
            s = xu_mem_scalar(e, address, 8, caller);
            if (s != XXSYM_OK)
            {
                return s;
            }
            e->signal_frame = true;
            e->cfa = *sp;
            return XXSYM_OK;
        }
        else if (c.op == 0xec)
        {
            e->signal_frame = true;
        }
        else if (c.op == 0xe8 || c.op == 0xeb)
        {
            return XXSYM_E_UNSUPPORTED;
        }
        else if (c.op == 0xfc)
        {
            /* Windows pac_sign_lr describes PACIBSP/AUTIBSP (key B).
             * Earlier unwind operations have restored its signing SP. */
            s = xu_authenticate_ra(e, caller, *sp, XXSYM_UNWIND_AUTH_KEY_B);
            if (s != XXSYM_OK)
            {
                return s;
            }
            s = xu_stage_scalar(e, xu_reg(XXSYM_REG_ARM64_X30, 64), *caller);
            if (s != XXSYM_OK)
            {
                return s;
            }
        }
        else
        {
            if (c.count)
            {
                if (!xu_add(*sp, c.offset, &address))
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                s = xp_arm_pair(e, c.reg, c.count == 2 ? c.reg2 : 32, c.floating, c.width, address, caller);
                if (s != XXSYM_OK)
                {
                    return s;
                }
            }
            if (c.allocation && !xu_add(*sp, c.allocation, sp))
            {
                return XXSYM_E_BAD_FORMAT;
            }
        }
    }
    return XXSYM_E_BAD_FORMAT;
}

/* Decode only the architecturally constrained stack setup/teardown subset.
 * This covers partial packed prologues and epilogues without guessing which
 * canonical packed instruction has already executed. */
static bool xp_arm_instruction(uint32_t w, bool restore, xx_qpe_arm_code *c)
{
    unsigned rn = (w >> 5) & 31;
    unsigned rt = w & 31;
    int off;
    memset(c, 0, sizeof(*c));
    c->width = 8;
    if ((w & UINT32_C(0xfffffc1f)) == UINT32_C(0xd65f0000))
    {
        c->terminal = true;
        return restore;
    }
    if (restore &&
        ((w & UINT32_C(0xfc000000)) == UINT32_C(0x14000000) || (w & UINT32_C(0xfffffc1f)) == UINT32_C(0xd61f0000)))
    {
        c->terminal = true;
        return true;
    }
    if (w == UINT32_C(0xd503201f))
    {
        c->op = 0xe3;
        return true;
    }
    if ((w & UINT32_C(0xff800000)) == (restore ? UINT32_C(0x91000000) : UINT32_C(0xd1000000)) && rt == 31 && rn == 31)
    {
        c->allocation = ((w >> 10) & 4095) << ((w & (1u << 22)) ? 12 : 0);
        return true;
    }
    if (w == UINT32_C(0x910003fd) && !restore)
    {
        c->op = 0xe3;
        return true;
    }
    if ((w & UINT32_C(0x3a000000)) == UINT32_C(0x28000000) && rn == 31 && ((w >> 22) & 1) == (restore ? 1u : 0u))
    {
        unsigned mode = (w >> 23) & 3;
        unsigned opc = w >> 30;
        bool fp = (w & (1u << 26)) != 0;
        if ((!fp && opc != 2) || (fp && opc != 1 && opc != 2) || mode == 0)
        {
            return false;
        }
        c->width = (uint8_t)(fp && opc == 2 ? 16 : 8);
        c->floating = fp;
        c->reg = (uint8_t)rt;
        c->reg2 = (uint8_t)((w >> 10) & 31);
        c->count = 2;
        off = (int)((w >> 15) & 127);
        if (off & 64)
        {
            off -= 128;
        }
        off *= c->width;
        if (mode == 2)
        {
            if (off < 0)
            {
                return false;
            }
            c->offset = (uint32_t)off;
        }
        else if ((!restore && mode == 3 && off < 0) || (restore && mode == 1 && off > 0))
        {
            c->preindexed = true;
            c->allocation = (uint32_t)(off < 0 ? -off : off);
        }
        else
        {
            return false;
        }
        return true;
    }
    if ((w & UINT32_C(0xffe00000)) == (restore ? UINT32_C(0xf8400000) : UINT32_C(0xf8000000)) && rn == 31)
    {
        unsigned mode = (w >> 10) & 3;
        off = (int)((w >> 12) & 511);
        if (off & 256)
        {
            off -= 512;
        }
        if ((!restore && mode == 3 && off < 0) || (restore && mode == 1 && off > 0))
        {
            c->reg = (uint8_t)rt;
            c->count = 1;
            c->preindexed = true;
            c->allocation = (uint32_t)(off < 0 ? -off : off);
            return true;
        }
    }
    return false;
}

static xxsym_status xp_arm_partial(xu_exec *e, const xu_record *r, uint64_t pc, bool epilogue, uint64_t *caller,
                                   uint64_t *sp)
{
    xx_qpe_arm_code ops[64];
    size_t count = 0;
    size_t i;
    uint64_t at = epilogue ? pc : r->pe->function.begin;
    bool complete = !epilogue;
    uint64_t end = epilogue ? r->pe->function.end : pc;
    xxsym_status s;
    if (end < at || (end - at) / 4 > 64)
    {
        return XXSYM_E_NOT_FOUND;
    }
    while (at < end && count < 64)
    {
        const uint8_t *p = xx_qpe_rva(r->image, at, 4);
        xx_qpe_arm_code c;
        uint32_t instruction;
        s = xu_tick(e);
        if (s != XXSYM_OK)
        {
            return s;
        }
        if (!p)
        {
            return XXSYM_E_NOT_FOUND;
        }
        instruction = (uint32_t)xu_uint(p, 4, false);
        if (e->extended && ((r->pe->packed_word >> 21) & 3) == 2 &&
            instruction == (epilogue ? UINT32_C(0xd50323ff) : UINT32_C(0xd503237f)))
        {
            /* AUTIBSP in a remaining epilogue, or PACIBSP in the
             * already-executed prologue; both undo signing here. */
            memset(&c, 0, sizeof(c));
            c.op = 0xfc;
        }
        else if (!xp_arm_instruction(instruction, epilogue, &c))
        {
            return XXSYM_E_NOT_FOUND;
        }
        if (c.terminal && (instruction & UINT32_C(0xfc000000)) == UINT32_C(0x14000000))
        {
            int64_t displacement = (int64_t)(instruction & 0x3ffffff);
            uint64_t target;
            if (displacement & 0x2000000)
            {
                displacement -= 0x4000000;
            }
            if (!xu_add(at, displacement * 4, &target) ||
                (target >= r->pe->function.begin && target < r->pe->function.end))
            {
                return XXSYM_E_NOT_FOUND;
            }
        }
        if (c.terminal)
        {
            complete = true;
            break;
        }
        ops[count++] = c;
        at += 4;
    }
    if (!complete)
    {
        return XXSYM_E_NOT_FOUND;
    }
    s = xu_scalar(e, xu_reg(XXSYM_REG_ARM64_X30, 64), caller);
    if (s != XXSYM_OK)
    {
        return s;
    }
    for (i = 0; i < count; ++i)
    {
        const xx_qpe_arm_code *c = &ops[epilogue ? i : count - i - 1];
        uint64_t addr;
        if (c->count)
        {
            if (!xu_add(*sp, c->offset, &addr))
            {
                return XXSYM_E_BAD_FORMAT;
            }
            s = xp_arm_pair(e, c->reg, c->count == 2 ? c->reg2 : 32, c->floating, c->width, addr, caller);
            if (s != XXSYM_OK)
            {
                return s;
            }
        }
        if (!xu_add(*sp, c->allocation, sp))
        {
            return XXSYM_E_BAD_FORMAT;
        }
        if (c->op == 0xfc)
        {
            s = xu_authenticate_ra(e, caller, *sp, XXSYM_UNWIND_AUTH_KEY_B);
            if (s != XXSYM_OK)
            {
                return s;
            }
            s = xu_stage_scalar(e, xu_reg(XXSYM_REG_ARM64_X30, 64), *caller);
            if (s != XXSYM_OK)
            {
                return s;
            }
        }
    }
    e->cfa = *sp;
    return XXSYM_OK;
}

xxsym_status xu_execute_pe(xu_exec *e, const xu_record *r, uint64_t pc, uint64_t *caller, uint64_t *sp)
{
    xxsym_status s;
    if (r->leaf)
    {
        s = xu_scalar(e, xu_sp(e->machine), sp);
        if (s != XXSYM_OK)
        {
            return s;
        }
        if (e->machine == XXSYM_MACHINE_ARM64)
        {
            s = xu_scalar(e, xu_reg(XXSYM_REG_ARM64_X30, 64), caller);
        }
        else
        {
            s = xu_mem_scalar(e, *sp, 8, caller);
            if (s == XXSYM_OK && !xu_add(*sp, 8, sp))
            {
                return XXSYM_E_BAD_FORMAT;
            }
        }
        e->cfa = *sp;
        return s;
    }
    if (!r->pe || !r->image)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if (e->machine == XXSYM_MACHINE_X64)
    {
        return xp_x64(e, r, pc, caller, sp);
    }
    if (e->machine != XXSYM_MACHINE_ARM64)
    {
        return XXSYM_E_UNSUPPORTED;
    }
    s = xu_scalar(e, xu_sp(e->machine), sp);
    if (s != XXSYM_OK)
    {
        return s;
    }
    if (r->pe->packed)
    {
        s = xp_arm_partial(e, r, pc, true, caller, sp);
        if (s != XXSYM_E_NOT_FOUND)
        {
            return s;
        }
        if ((r->pe->packed_word & 3) == 1)
        {
            s = xp_arm_partial(e, r, pc, false, caller, sp);
            if (s != XXSYM_E_NOT_FOUND)
            {
                return s;
            }
        }
    }
    return r->pe->packed ? xp_arm_packed(e, r, pc, caller, sp) : xp_arm_full(e, r, pc, caller, sp);
}

static size_t xp_x86_modrm(const uint8_t *p, size_t n)
{
    size_t length = 1;
    unsigned mod;
    unsigned rm;
    if (!n)
    {
        return 0;
    }
    mod = p[0] >> 6;
    rm = p[0] & 7;
    if (mod != 3 && rm == 4)
    {
        if (n < 2)
        {
            return 0;
        }
        ++length;
        if (mod == 0 && (p[1] & 7) == 5)
        {
            length += 4;
        }
    }
    if (mod == 1)
    {
        ++length;
    }
    else if (mod == 2 || (mod == 0 && rm == 5))
    {
        length += 4;
    }
    return length <= n ? length : 0;
}

xxsym_status xu_x86_fpo(xu_exec *e, const xu_record *r, uint64_t pc, uint64_t *caller, uint64_t *caller_sp)
{
    size_t at = 0;
    size_t limit = r->info.prologue_size;
    size_t count = 0;
    size_t i;
    uint64_t delta = 0;
    uint64_t fp_delta = 0;
    uint64_t entry;
    uint64_t slots[16];
    unsigned regs[16];
    bool have_fp = false;
    const uint8_t *p;
    xxsym_status s;
    if (r->info.kind == XXSYM_UNWIND_PDB_FPO && r->info.frame_type != 0 && r->info.frame_type != 3)
    {
        return XXSYM_E_UNSUPPORTED;
    }
    if (pc < r->info.range.start_rva || pc >= r->info.range.end_rva)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if (limit > r->info.range.end_rva - r->info.range.start_rva)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if (pc - r->info.range.start_rva < limit)
    {
        limit = (size_t)(pc - r->info.range.start_rva);
    }
    p = xx_qpe_rva(r->image, r->info.range.start_rva, limit);
    if (!p)
    {
        return XXSYM_E_UNAVAILABLE;
    }
    while (at < limit)
    {
        uint8_t op = p[at];
        size_t len = 0;
        uint64_t amount = 0;
        s = xu_tick(e);
        if (s != XXSYM_OK)
        {
            return s;
        }
        if (op >= 0x50 && op <= 0x57)
        {
            unsigned reg = op - 0x50u;
            delta += 4;
            if (reg == 3 || reg == 5 || reg == 6 || reg == 7)
            {
                if (count == 16)
                {
                    return XXSYM_E_LIMIT;
                }
                regs[count] = reg;
                slots[count++] = delta;
            }
            len = 1;
        }
        else if (op == 0x90)
        {
            len = 1;
        }
        else if (op == 0x6a && limit - at >= 2)
        {
            len = 2;
            amount = 4;
        }
        else if (op == 0x68 && limit - at >= 5)
        {
            len = 5;
            amount = 4;
        }
        else if (limit - at >= 2 && ((op == 0x8b && p[at + 1] == 0xec) || (op == 0x89 && p[at + 1] == 0xe5)))
        {
            len = 2;
            have_fp = true;
            fp_delta = delta;
        }
        else if (op == 0x83 && limit - at >= 3 && p[at + 1] == 0xec && p[at + 2] < 128)
        {
            len = 3;
            amount = p[at + 2];
        }
        else if (op == 0x81 && limit - at >= 6 && p[at + 1] == 0xec)
        {
            len = 6;
            amount = xu_uint(p + at + 2, 4, false);
        }
        else if ((op >= 0xb8 && op <= 0xbf) || op == 0xa1 || op == 0xa3)
        {
            if (limit - at < 5 || op == 0xbc)
            {
                return XXSYM_E_UNAVAILABLE;
            }
            len = 5;
        }
        else if (op == 0x8b || op == 0x89 || op == 0x8d || op == 0x31 || op == 0x33 || op == 0xc7 || op == 0x85)
        {
            size_t operand = xp_x86_modrm(p + at + 1, limit - at - 1);
            unsigned modrm;
            if (!operand)
            {
                return XXSYM_E_UNAVAILABLE;
            }
            modrm = p[at + 1];
            len = 1 + operand + (op == 0xc7 ? 4u : 0u);
            if (len > limit - at)
            {
                return XXSYM_E_UNAVAILABLE;
            }
            /* Reject unmodelled writes to SP/BP; ordinary cookie/argument
             * setup is harmless to the locations of saved registers. */
            if ((op == 0x8b || op == 0x8d || op == 0x33) && ((modrm >> 3) & 7) == 4)
            {
                return XXSYM_E_UNAVAILABLE;
            }
            if ((op == 0x89 || op == 0x31 || op == 0xc7) && (modrm & 0xc7) == 0xc4)
            {
                return XXSYM_E_UNAVAILABLE;
            }
        }
        else
        {
            return XXSYM_E_UNAVAILABLE;
        }
        delta += amount;
        if (delta > UINT32_MAX)
        {
            return XXSYM_E_BAD_FORMAT;
        }
        at += len;
    }
    s = xu_scalar(e, have_fp ? xu_reg(XXSYM_REG_X86_RBP, 32) : xu_sp(e->machine), &entry);
    if (s != XXSYM_OK)
    {
        return s;
    }
    if (!xu_add(entry, (int64_t)(have_fp ? fp_delta : delta), &entry) || entry > UINT32_MAX)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if (!have_fp && pc - r->info.range.start_rva >= r->info.prologue_size)
    {
        s = xu_ra_search(e, entry, &entry);
        if (s != XXSYM_OK)
        {
            return s;
        }
    }
    s = xu_mem_scalar(e, entry, 4, caller);
    if (s != XXSYM_OK)
    {
        return s;
    }
    for (i = 0; i < count; ++i)
    {
        uint64_t address;
        xxsym_reg_desc d = xp_gpr(regs[i]);
        d.bit_width = 32;
        if (!xu_add(entry, -(int64_t)slots[i], &address))
        {
            return XXSYM_E_BAD_FORMAT;
        }
        s = xp_restore(e, d, address);
        if (s != XXSYM_OK)
        {
            return s;
        }
    }
    if (!xu_add(entry, 4, caller_sp))
    {
        return XXSYM_E_BAD_FORMAT;
    }
    e->cfa = *caller_sp;
    return XXSYM_OK;
}

xxsym_status xu_x86_epilogue(xu_exec *e, const xu_record *r, uint64_t pc, uint64_t *caller, uint64_t *sp)
{
    xp_epi ops[64];
    size_t count = 0;
    size_t i;
    uint64_t at = pc;
    uint64_t end = r->info.range.end_rva;
    bool terminal = false;
    unsigned extra = 0;
    xxsym_status s;
    while (at < end && count < 64)
    {
        const uint8_t *p = xx_qpe_rva(r->image, at, 1);
        size_t len = 0;
        s = xu_tick(e);
        if (s != XXSYM_OK)
        {
            return s;
        }
        if (!p)
        {
            return XXSYM_E_NOT_FOUND;
        }
        if (*p >= 0x58 && *p <= 0x5f && *p != 0x5c)
        {
            ops[count].kind = 2;
            ops[count++].reg = *p - 0x58u;
            len = 1;
        }
        else if (*p == 0xc9)
        {
            ops[count++].kind = 3;
            len = 1;
        }
        else if (*p == 0x8b || *p == 0x89)
        {
            p = xx_qpe_rva(r->image, at, 2);
            if (!p || !((p[0] == 0x8b && p[1] == 0xe5) || (p[0] == 0x89 && p[1] == 0xec)))
            {
                return XXSYM_E_NOT_FOUND;
            }
            ops[count].kind = 1;
            ops[count++].offset = 0;
            len = 2;
        }
        else if (*p == 0x83 || *p == 0x81)
        {
            len = *p == 0x83 ? 3 : 6;
            p = xx_qpe_rva(r->image, at, len);
            if (!p || p[1] != 0xc4)
            {
                return XXSYM_E_NOT_FOUND;
            }
            ops[count].kind = 0;
            ops[count++].offset = len == 3 ? (int8_t)p[2] : (int32_t)xu_uint(p + 2, 4, false);
        }
        else if (*p == 0x8d)
        {
            p = xx_qpe_rva(r->image, at, 3);
            if (!p || (p[1] != 0x65 && p[1] != 0xa5))
            {
                return XXSYM_E_NOT_FOUND;
            }
            len = p[1] == 0x65 ? 3 : 6;
            p = xx_qpe_rva(r->image, at, len);
            if (!p)
            {
                return XXSYM_E_NOT_FOUND;
            }
            ops[count].kind = 1;
            ops[count++].offset = len == 3 ? (int8_t)p[2] : (int32_t)xu_uint(p + 2, 4, false);
        }
        else if (*p == 0xc3 || *p == 0xc2 || *p == 0xf3)
        {
            if (*p == 0xc2)
            {
                p = xx_qpe_rva(r->image, at, 3);
                if (!p)
                {
                    return XXSYM_E_NOT_FOUND;
                }
                extra = (unsigned)xu_uint(p + 1, 2, false);
            }
            else if (*p == 0xf3)
            {
                p = xx_qpe_rva(r->image, at, 2);
                if (!p || p[1] != 0xc3)
                {
                    return XXSYM_E_NOT_FOUND;
                }
            }
            terminal = true;
            break;
        }
        else
        {
            return XXSYM_E_NOT_FOUND;
        }
        if (len > end - at)
        {
            return XXSYM_E_NOT_FOUND;
        }
        at += len;
    }
    if (!terminal)
    {
        return XXSYM_E_NOT_FOUND;
    }
    s = xu_scalar(e, xu_sp(e->machine), sp);
    if (s != XXSYM_OK)
    {
        return s;
    }
    for (i = 0; i < count; ++i)
    {
        if (ops[i].kind == 0)
        {
            if (!xu_add(*sp, ops[i].offset, sp))
            {
                return XXSYM_E_BAD_FORMAT;
            }
        }
        else if (ops[i].kind == 1 || ops[i].kind == 3)
        {
            s = xu_scalar(e, xu_reg(XXSYM_REG_X86_RBP, 32), sp);
            if (s != XXSYM_OK)
            {
                return s;
            }
            if (ops[i].kind == 1 && !xu_add(*sp, ops[i].offset, sp))
            {
                return XXSYM_E_BAD_FORMAT;
            }
        }
        if (ops[i].kind == 2 || ops[i].kind == 3)
        {
            xxsym_reg_desc d = xp_gpr(ops[i].kind == 3 ? 5 : ops[i].reg);
            d.bit_width = 32;
            s = xp_restore(e, d, *sp);
            if (s != XXSYM_OK)
            {
                return s;
            }
            if (!xu_add(*sp, 4, sp))
            {
                return XXSYM_E_BAD_FORMAT;
            }
        }
    }
    s = xu_mem_scalar(e, *sp, 4, caller);
    if (s != XXSYM_OK)
    {
        return s;
    }
    if (!xu_add(*sp, 4 + (int64_t)extra, sp))
    {
        return XXSYM_E_BAD_FORMAT;
    }
    e->cfa = *sp;
    return XXSYM_OK;
}

/* A return-address search must validate an actual CALL ending at the candidate.
 * Code comes from the GUID-checked sibling PE or the client's memory callback.
 * Both the stack scan and external code reads consume the execution budgets. */
xxsym_status xu_ra_search(xu_exec *e, uint64_t start, uint64_t *out)
{
    size_t i;
    size_t n;
    xxsym_status s;
    const xx_qpe_image *image = e->record ? e->record->image : NULL;
    for (i = 0; i < 16384; ++i)
    {
        uint64_t address;
        uint64_t value;
        s = xu_tick(e);
        if (s != XXSYM_OK)
        {
            return s;
        }
        if (!xu_add(start, (int64_t)i * 4, &address) || address > UINT32_MAX)
        {
            return XXSYM_E_BAD_FORMAT;
        }
        s = xu_mem_scalar(e, address, 4, &value);
        if (s != XXSYM_OK)
        {
            return s;
        }
        if (value < 0x10000)
        {
            continue;
        }
        for (n = 2; n <= 7; ++n)
        {
            const uint8_t *p = NULL;
            uint8_t bytes[7];
            bool call = false;
            if (image && value >= e->base + n && value - e->base <= image->image_size)
            {
                p = xx_qpe_rva(image, value - e->base - n, n);
            }
            else
            {
                s = xu_memory(e, value - n, bytes, n);
                if (s == XXSYM_E_UNAVAILABLE || s == XXSYM_E_NOT_FOUND)
                {
                    continue;
                }
                if (s != XXSYM_OK)
                {
                    return s;
                }
                p = bytes;
            }
            if (!p)
            {
                continue;
            }
            if (n == 5 && p[0] == 0xe8)
            {
                call = true;
            }
            if (p[0] == 0xff && (p[1] & 0x38) == 0x10)
            {
                unsigned mod = p[1] >> 6;
                unsigned rm = p[1] & 7;
                size_t length = 2;
                if (mod != 3 && rm == 4)
                {
                    if (n < 3)
                    {
                        continue;
                    }
                    ++length;
                    if (mod == 0 && (p[2] & 7) == 5)
                    {
                        length += 4;
                    }
                }
                if (mod == 1)
                {
                    ++length;
                }
                else if (mod == 2 || (mod == 0 && rm == 5))
                {
                    length += 4;
                }
                call = length == n;
            }
            if (call)
            {
                *out = address;
                return XXSYM_OK;
            }
        }
    }
    return XXSYM_E_LIMIT;
}
