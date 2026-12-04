/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsym_unwind_internal.h"
#include <stdlib.h>
#include <string.h>
#include <limits.h>

typedef struct xe_cursor
{
    const uint8_t *p;
    size_t at;
    size_t n;
    bool big;
    bool bad;
} xe_cursor;

static uint64_t xe_get(xe_cursor *c, unsigned n)
{
    uint64_t v;
    if (n > 8 || c->at > c->n || n > c->n - c->at)
    {
        c->bad = true;
        return 0;
    }
    v = xu_uint(c->p + c->at, n, c->big);
    c->at += n;
    return v;
}

static uint64_t xe_leb(xe_cursor *c, bool sign)
{
    uint64_t v = 0;
    unsigned i;
    for (i = 0; i < 10; ++i)
    {
        uint8_t b = (uint8_t)xe_get(c, 1);
        unsigned shift = i * 7;
        if (c->bad || (i == 9 && (sign ? (b != 0 && b != 127) : (b & 0xfe) != 0)))
        {
            c->bad = true;
            return 0;
        }
        v |= (uint64_t)(b & 127) << shift;
        if (!(b & 128))
        {
            if (sign && shift < 57 && (b & 64))
            {
                v |= UINT64_MAX << (shift + 7);
            }
            return v;
        }
    }
    c->bad = true;
    return 0;
}

static xxsym_status xe_dreg(xu_exec *e, uint64_t reg, uint64_t *v)
{
    xxsym_reg_desc d;
    xxsym_status s;
    if (reg > UINT32_MAX)
    {
        return XXSYM_E_UNSUPPORTED;
    }
    s = xxsym_reg_from_dwarf(e->machine, (uint32_t)reg, &d);
    return s == XXSYM_OK ? xu_scalar(e, d, v) : XXSYM_E_UNSUPPORTED;
}

xxsym_status xu_expression(xu_exec *e, const uint8_t *bytes, size_t size, bool has_cfa, uint64_t *out, bool *is_value)
{
    xe_cursor c;
    uint64_t *stack;
    size_t n = 0;
    size_t cap = e->stack_limit < 4096 ? e->stack_limit : 4096;
    xxsym_status s = XXSYM_OK;
    bool value = false;
    uint64_t mask = e->width == 4 ? UINT32_MAX : UINT64_MAX;
    if (!bytes || !size || !out || !is_value)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if (!cap)
    {
        return XXSYM_E_LIMIT;
    }
    stack = (uint64_t *)malloc(cap * sizeof(*stack));
    if (!stack)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    c.p = bytes;
    c.at = 0;
    c.n = size;
    c.big = e->big_endian;
    c.bad = false;
    if (has_cfa)
    {
        stack[n++] = e->cfa;
    }
    while (c.at < c.n)
    {
        uint8_t op;
        uint64_t a = 0;
        uint64_t b = 0;
        uint64_t v = 0;
        unsigned width;
        bool push = false;
        s = xu_tick(e);
        if (s != XXSYM_OK)
        {
            goto done;
        }
        op = (uint8_t)xe_get(&c, 1);
        if (op >= 0x30 && op <= 0x4f)
        {
            v = op - 0x30u;
            push = true;
        }
        else if (op >= 0x50 && op <= 0x6f)
        {
            s = xe_dreg(e, op - 0x50u, &v);
            value = true;
            push = true;
        }
        else if (op >= 0x70 && op <= 0x8f)
        {
            a = xe_leb(&c, true);
            s = xe_dreg(e, op - 0x70u, &v);
            v = (v + a) & mask;
            push = true;
        }
        else
        {
            switch (op)
            {
                case 0x03:
                    v = xe_get(&c, e->width);
                    if (v < e->preferred || v - e->preferred > UINT64_MAX - e->base)
                    {
                        s = XXSYM_E_BAD_FORMAT;
                        goto done;
                    }
                    v = v - e->preferred + e->base;
                    push = true;
                    break;
                case 0x06:
                case 0x94:
                    if (!n)
                    {
                        goto malformed;
                    }
                    width = op == 0x94 ? (unsigned)xe_get(&c, 1) : e->width;
                    s = xu_mem_scalar(e, stack[n - 1], width, &stack[n - 1]);
                    break;
                case 0x08:
                case 0x09:
                case 0x0a:
                case 0x0b:
                case 0x0c:
                case 0x0d:
                case 0x0e:
                case 0x0f:
                    width = 1u << ((op - 8) / 2);
                    v = xe_get(&c, width);
                    if ((op & 1) && width < 8 && (v & (UINT64_C(1) << (width * 8 - 1))))
                    {
                        v |= UINT64_MAX << (width * 8);
                    }
                    push = true;
                    break;
                case 0x10:
                case 0x11:
                    v = xe_leb(&c, op == 0x11);
                    push = true;
                    break;
                case 0x12:
                    if (!n)
                    {
                        goto malformed;
                    }
                    v = stack[n - 1];
                    push = true;
                    break;
                case 0x13:
                    if (!n)
                    {
                        goto malformed;
                    }
                    --n;
                    break;
                case 0x14:
                    if (n < 2)
                    {
                        goto malformed;
                    }
                    v = stack[n - 2];
                    push = true;
                    break;
                case 0x15:
                    a = xe_get(&c, 1);
                    if (a >= n)
                    {
                        goto malformed;
                    }
                    v = stack[n - 1 - (size_t)a];
                    push = true;
                    break;
                case 0x16:
                    if (n < 2)
                    {
                        goto malformed;
                    }
                    a = stack[n - 1];
                    stack[n - 1] = stack[n - 2];
                    stack[n - 2] = a;
                    break;
                case 0x17:
                    if (n < 3)
                    {
                        goto malformed;
                    }
                    a = stack[n - 1];
                    stack[n - 1] = stack[n - 2];
                    stack[n - 2] = stack[n - 3];
                    stack[n - 3] = a;
                    break;
                case 0x19:
                case 0x1f:
                case 0x20:
                    if (!n)
                    {
                        goto malformed;
                    }
                    a = stack[n - 1];
                    stack[n - 1] = op == 0x20 ? ~a : op == 0x1f ? 0 - a : ((int64_t)a < 0 ? 0 - a : a);
                    stack[n - 1] &= mask;
                    break;
                case 0x23:
                    a = xe_leb(&c, false);
                    if (!n)
                    {
                        goto malformed;
                    }
                    stack[n - 1] = (stack[n - 1] + a) & mask;
                    break;
                case 0x1a:
                case 0x1b:
                case 0x1c:
                case 0x1d:
                case 0x1e:
                case 0x21:
                case 0x22:
                case 0x24:
                case 0x25:
                case 0x26:
                case 0x27:
                case 0x29:
                case 0x2a:
                case 0x2b:
                case 0x2c:
                case 0x2d:
                case 0x2e:
                    if (n < 2)
                    {
                        goto malformed;
                    }
                    b = stack[--n];
                    a = stack[n - 1];
                    if (e->width == 4)
                    {
                        a = (uint64_t)(int64_t)(int32_t)a;
                        b = (uint64_t)(int64_t)(int32_t)b;
                    }
                    switch (op)
                    {
                        case 0x1a:
                            v = a & b;
                            break;
                        case 0x1b:
                            if (!b || (a == UINT64_C(0x8000000000000000) && b == UINT64_MAX))
                            {
                                goto malformed;
                            }
                            v = (uint64_t)((int64_t)a / (int64_t)b);
                            break;
                        case 0x1c:
                            v = a - b;
                            break;
                        case 0x1d:
                            if (!b)
                            {
                                goto malformed;
                            }
                            v = (a & mask) % (b & mask);
                            break;
                        case 0x1e:
                            v = a * b;
                            break;
                        case 0x21:
                            v = a | b;
                            break;
                        case 0x22:
                            v = a + b;
                            break;
                        case 0x24:
                            if (b >= e->width * 8u)
                            {
                                goto malformed;
                            }
                            v = (a & mask) << (unsigned)b;
                            break;
                        case 0x25:
                            if (b >= e->width * 8u)
                            {
                                goto malformed;
                            }
                            v = (a & mask) >> (unsigned)b;
                            break;
                        case 0x26:
                            if (b >= e->width * 8u)
                            {
                                goto malformed;
                            }
                            v = (uint64_t)((int64_t)a >> (unsigned)b);
                            break;
                        case 0x27:
                            v = a ^ b;
                            break;
                        case 0x29:
                            v = a == b;
                            break;
                        case 0x2a:
                            v = (int64_t)a >= (int64_t)b;
                            break;
                        case 0x2b:
                            v = (int64_t)a > (int64_t)b;
                            break;
                        case 0x2c:
                            v = (int64_t)a <= (int64_t)b;
                            break;
                        case 0x2d:
                            v = (int64_t)a < (int64_t)b;
                            break;
                        default:
                            v = a != b;
                            break;
                    }
                    stack[n - 1] = v & mask;
                    break;
                case 0x28:
                case 0x2f:
                    a = xe_get(&c, 2);
                    if (op == 0x28)
                    {
                        if (!n)
                        {
                            goto malformed;
                        }
                        b = stack[--n];
                    }
                    else
                    {
                        b = 1;
                    }
                    if (b)
                    {
                        uint64_t pos;
                        if (!xu_add(c.at, (int16_t)a, &pos) || pos > c.n)
                        {
                            goto malformed;
                        }
                        c.at = (size_t)pos;
                    }
                    break;
                case 0x90:
                    a = xe_leb(&c, false);
                    s = xe_dreg(e, a, &v);
                    value = true;
                    push = true;
                    break;
                case 0x92:
                    a = xe_leb(&c, false);
                    b = xe_leb(&c, true);
                    s = xe_dreg(e, a, &v);
                    v = (v + b) & mask;
                    push = true;
                    break;
                case 0x96:
                    break;
                case 0x9c:
                    if (!has_cfa)
                    {
                        goto malformed;
                    }
                    v = e->cfa;
                    push = true;
                    break;
                case 0x9e:
                    a = xe_leb(&c, false);
                    if (a > 8)
                    {
                        s = XXSYM_E_UNSUPPORTED;
                        goto done;
                    }
                    v = xe_get(&c, (unsigned)a);
                    value = true;
                    push = true;
                    break;
                case 0x9f:
                    value = true;
                    break;
                default:
                    s = XXSYM_E_UNSUPPORTED;
                    goto done;
            }
        }
        if (s != XXSYM_OK)
        {
            goto done;
        }
        if (c.bad)
        {
            goto malformed;
        }
        if (push)
        {
            if (n == cap)
            {
                s = XXSYM_E_LIMIT;
                goto done;
            }
            stack[n++] = v & mask;
        }
    }
    if (!n)
    {
        goto malformed;
    }
    *out = stack[n - 1];
    *is_value = value;
    goto done;
malformed:
    s = XXSYM_E_BAD_FORMAT;
done:
    free(stack);
    return s;
}

typedef struct xf_var
{
    uint64_t value;
    bool known;
    bool assigned;
    xxsym_reg_desc reg;
} xf_var;

typedef struct xf_item
{
    uint64_t value;
    int slot;
} xf_item;

static int xf_slot(const char *token)
{
    static const char *const names[] = {"$eax", "$ecx", "$edx", "$ebx", "$esp", "$ebp", "$esi", "$edi", "$eip"};
    static const xxsym_reg regs[] = {XXSYM_REG_X86_RAX, XXSYM_REG_X86_RCX, XXSYM_REG_X86_RDX,
                                     XXSYM_REG_X86_RBX, XXSYM_REG_X86_RSP, XXSYM_REG_X86_RBP,
                                     XXSYM_REG_X86_RSI, XXSYM_REG_X86_RDI, XXSYM_REG_X86_RIP};
    unsigned i;
    char *end;
    unsigned long n;
    for (i = 0; i < 9; ++i)
    {
        if (!strcmp(token, names[i]))
        {
            return (int)i;
        }
    }
    if (token[0] == '$' && token[1] >= '0' && token[1] <= '9')
    {
        xxsym_reg_desc d;
        n = strtoul(token + 1, &end, 10);
        if (!*end && n <= UINT32_MAX && xxsym_reg_from_codeview(XXSYM_MACHINE_X86, (uint32_t)n, &d) == XXSYM_OK &&
            d.bit_width == 32)
        {
            for (i = 0; i < 9; ++i)
            {
                if (d.reg == regs[i])
                {
                    return (int)i;
                }
            }
        }
    }
    if (token[0] == '$' && (token[1] == 'T' || token[1] == 't'))
    {
        n = strtoul(token + 2, &end, 10);
        if (*end == 0 && end != token + 2 && n < 32)
        {
            return 9 + (int)n;
        }
    }
    return -1;
}

static xxsym_status xf_value(xu_exec *e, xf_var *vars, xf_item item, uint64_t *v)
{
    if (item.slot < 0)
    {
        *v = item.value;
        return XXSYM_OK;
    }
    if (!vars[item.slot].known)
    {
        xxsym_status s;
        if (item.slot >= 9)
        {
            return XXSYM_E_UNAVAILABLE;
        }
        s = xu_scalar(e, vars[item.slot].reg, &vars[item.slot].value);
        if (s != XXSYM_OK)
        {
            return s;
        }
        vars[item.slot].known = true;
    }
    *v = vars[item.slot].value;
    return XXSYM_OK;
}

xxsym_status xu_frame_program(xu_exec *e, const xxsym_unwind_info *u, uint64_t *pc, uint64_t *sp)
{
    static const xxsym_reg regs[] = {XXSYM_REG_X86_RAX, XXSYM_REG_X86_RCX, XXSYM_REG_X86_RDX,
                                     XXSYM_REG_X86_RBX, XXSYM_REG_X86_RSP, XXSYM_REG_X86_RBP,
                                     XXSYM_REG_X86_RSI, XXSYM_REG_X86_RDI, XXSYM_REG_X86_RIP};
    xf_var vars[41];
    xf_item *stack;
    size_t n = 0;
    size_t cap = e->stack_limit < 4096 ? e->stack_limit : 4096;
    size_t at = 0;
    xxsym_status s = XXSYM_OK;
    uint64_t entry_sp;
    unsigned i;
    const char *p = u->frame_program;
    memset(vars, 0, sizeof(vars));
    for (i = 0; i < 9; ++i)
    {
        vars[i].reg = xu_reg(regs[i], 32);
    }
    s = xu_scalar(e, xu_sp(e->machine), &entry_sp);
    if (s != XXSYM_OK)
    {
        return s;
    }
    if (!cap)
    {
        return XXSYM_E_LIMIT;
    }
    stack = (xf_item *)malloc(cap * sizeof(*stack));
    if (!stack)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    while (p[at])
    {
        char token[96];
        size_t len = 0;
        int slot;
        uint64_t a = 0;
        uint64_t b = 0;
        uint64_t v = 0;
        bool push = false;
        while (p[at] == ' ' || p[at] == '\t' || p[at] == '\r' || p[at] == '\n')
        {
            ++at;
        }
        if (!p[at])
        {
            break;
        }
        s = xu_tick(e);
        if (s != XXSYM_OK)
        {
            goto done;
        }
        while (p[at] && p[at] != ' ' && p[at] != '\t' && p[at] != '\r' && p[at] != '\n')
        {
            if (len == sizeof(token) - 1)
            {
                s = XXSYM_E_BAD_FORMAT;
                goto done;
            }
            token[len++] = p[at++];
        }
        token[len] = 0;
        slot = xf_slot(token);
        if (slot >= 0)
        {
            push = true;
        }
        else if (!strcmp(token, "="))
        {
            int dest;
            if (n < 2 || stack[n - 2].slot < 0)
            {
                goto malformed;
            }
            dest = stack[n - 2].slot;
            s = xf_value(e, vars, stack[n - 1], &v);
            if (s != XXSYM_OK)
            {
                goto done;
            }
            vars[dest].known = true;
            vars[dest].assigned = true;
            vars[dest].value = v & UINT32_MAX;
            n -= 2;
        }
        else if (!strcmp(token, "^"))
        {
            if (!n)
            {
                goto malformed;
            }
            s = xf_value(e, vars, stack[n - 1], &a);
            if (s != XXSYM_OK)
            {
                goto done;
            }
            s = xu_mem_scalar(e, a, 4, &v);
            if (s != XXSYM_OK)
            {
                goto done;
            }
            stack[n - 1].slot = -1;
            stack[n - 1].value = v;
        }
        else if (len == 1 && strchr("+-*/%&|@", token[0]))
        {
            if (n < 2)
            {
                goto malformed;
            }
            s = xf_value(e, vars, stack[n - 2], &a);
            if (s != XXSYM_OK)
            {
                goto done;
            }
            s = xf_value(e, vars, stack[n - 1], &b);
            if (s != XXSYM_OK)
            {
                goto done;
            }
            switch (token[0])
            {
                case '+':
                    v = a + b;
                    break;
                case '-':
                    v = a - b;
                    break;
                case '*':
                    v = a * b;
                    break;
                case '/':
                    if (!b)
                    {
                        goto malformed;
                    }
                    v = a / b;
                    break;
                case '%':
                    if (!b)
                    {
                        goto malformed;
                    }
                    v = a % b;
                    break;
                case '&':
                    v = a & b;
                    break;
                case '@':
                    if (!b || (b & (b - 1)))
                    {
                        goto malformed;
                    }
                    v = a & ~(b - 1);
                    break;
                default:
                    v = a | b;
                    break;
            }
            --n;
            stack[n - 1].slot = -1;
            stack[n - 1].value = v & UINT32_MAX;
        }
        else if (!strcmp(token, "~"))
        {
            if (!n)
            {
                goto malformed;
            }
            s = xf_value(e, vars, stack[n - 1], &v);
            if (s != XXSYM_OK)
            {
                goto done;
            }
            stack[n - 1].slot = -1;
            stack[n - 1].value = (~v) & UINT32_MAX;
        }
        else if (!strcmp(token, ".cbLocals"))
        {
            v = u->locals_size;
            push = true;
        }
        else if (!strcmp(token, ".cbStkMax"))
        {
            if (!e->record)
            {
                s = XXSYM_E_UNAVAILABLE;
                goto done;
            }
            v = e->record->frame_max_stack;
            push = true;
        }
        else if (!strcmp(token, ".cbParams"))
        {
            v = u->params_size;
            push = true;
        }
        else if (!strcmp(token, ".cbSavedRegs"))
        {
            v = u->saved_regs_size;
            push = true;
        }
        else if (!strcmp(token, ".raFrame"))
        {
            v = entry_sp + u->locals_size + u->saved_regs_size;
            push = true;
        }
        else if (!strcmp(token, ".raSearch") || !strcmp(token, ".raSearchStart"))
        {
            v = entry_sp + u->locals_size + u->saved_regs_size;
            if (v > UINT32_MAX)
            {
                s = XXSYM_E_BAD_FORMAT;
                goto done;
            }
            s = xu_ra_search(e, v, &v);
            if (s != XXSYM_OK)
            {
                goto done;
            }
            push = true;
        }
        else
        {
            char *end;
            v = strtoull(token, &end, 0);
            if (end == token || *end)
            {
                s = XXSYM_E_UNSUPPORTED;
                goto done;
            }
            push = true;
        }
        if (push)
        {
            if (n == cap)
            {
                s = XXSYM_E_LIMIT;
                goto done;
            }
            stack[n].slot = slot;
            stack[n++].value = v;
        }
    }
    if (n || !vars[8].known || !vars[4].known)
    {
        goto malformed;
    }
    *pc = vars[8].value;
    *sp = vars[4].value;
    e->cfa = *sp;
    for (i = 0; i < 9; ++i)
    {
        if (vars[i].assigned)
        {
            s = xu_stage_scalar(e, vars[i].reg, vars[i].value);
            if (s != XXSYM_OK)
            {
                goto done;
            }
        }
    }
    goto done;
malformed:
    s = XXSYM_E_BAD_FORMAT;
done:
    free(stack);
    return s;
}
