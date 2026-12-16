/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "../symtab/xxsym_native_private.h"
#include "../symtab/xxsym_leb_private.h"
#include "xxsym_dwarf_expr_private.h"
#include "../xxsym_sized.h"
#include <string.h>

/* The evaluator is core (every provider's locations): read target integers
 * here instead of through xxfclib's ELF query reader (xx_query_read_uint,
 * same semantics), which builds without native providers do not link. */
static uint64_t ev_read_uint(const uint8_t *p, unsigned n, bool be)
{
    uint64_t v = 0;
    unsigned j;
    for (j = 0; j < n; j++)
    {
        v = (v << 8) | p[be ? j : n - j - 1];
    }
    return v;
}

typedef struct ev_state
{
    const xxsym_eval_context *c;
    const xxsym_module *module;
    xxsym_module_info info;
    size_t ops;
    size_t limit;
    size_t stack;
    size_t bytes;
    uint8_t width;
    bool has_cfa, computing_cfa, missing_frame_base;
    uint64_t cfa;
    /* Register source of this evaluation: the frame itself, the state on
     * function entry or the caller frame. Memory always uses c->user. */
    xxsym_read_register_fn read_register;
    void *register_user;
    void *dwarf; /* built-in DWARF provider of module, for unit contexts */
    bool no_entry, no_caller; /* inside a caller-frame / entry-state evaluation */
    /* Expressions being evaluated inside one another: DW_OP_call* targets,
     * DW_OP_entry_value blocks and call-site values. Nested evaluations copy
     * this state, so the count follows every path and bounds the C stack. */
    unsigned nesting;
    bool mips_fp64; /* o32 FR=1: DWARF 32-63 name 64-bit FPRs */
} ev_state;
enum { EV_MAX_NESTING = 16 };

static xxsym_status ev_context(const xxsym_module *m, const xxsym_eval_context *ctx, xxsym_eval_context *out)
{
    xxsym_module_info info = {0};
    size_t old_size = offsetof(xxsym_eval_context, context_flags);
    size_t flags_size = offsetof(xxsym_eval_context, read_entry_register);
    xxsym_status status;
    /* The three published sizes: the original context, the one ending with
     * context_flags and the current one with entry values and a caller frame. */
    if (!ctx || (ctx->struct_size != old_size && ctx->struct_size != flags_size && ctx->struct_size != sizeof(*ctx)))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    memcpy(out, ctx, ctx->struct_size);
    if (out->context_flags & ~(uint64_t)XXSYM_EVAL_EXPLICIT_ENDIAN)
        return XXSYM_E_INVALID_ARGUMENT;
    out->struct_size = sizeof(*out);
    if (m)
    {
        status = xxsym_module_get_info(m, &info);
        if (status != XXSYM_OK)
            return status;
    }
    if (!out->address_size)
        out->address_size = info.address_size;
    if (!(out->context_flags & XXSYM_EVAL_EXPLICIT_ENDIAN) && !out->big_endian)
        out->big_endian = info.big_endian;
    return XXSYM_OK;
}

static uint64_t ev_mask(const ev_state *s)
{
    return s->width == 8 ? UINT64_MAX : (UINT64_C(1) << (s->width * 8)) - 1;
}

static int64_t ev_signed(const ev_state *s, uint64_t value)
{
    uint64_t mask = ev_mask(s);
    value &= mask;
    if (s->width < 8 && (value & (UINT64_C(1) << (s->width * 8 - 1))))
    {
        value |= ~mask;
    }
    return (int64_t)value;
}

static xxsym_status ev_tick(ev_state *s)
{
    if (s->c->cancel && s->c->cancel(s->c->user))
    {
        return XXSYM_E_CANCELLED;
    }
    return s->ops++ >= s->limit ? XXSYM_E_LIMIT : XXSYM_OK;
}

static bool ev_add(uint64_t a, int64_t b, uint64_t *v)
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
        if (0 - (uint64_t)b > a)
        {
            return false;
        }
        *v = a - (0 - (uint64_t)b);
    }
    return true;
}

static void ev_put(uint8_t *p, size_t n, uint64_t v, bool be)
{
    size_t i;
    for (i = 0; i < n; i++)
    {
        p[be ? n - i - 1 : i] = (uint8_t)v;
        v >>= 8;
    }
}

static xxsym_status ev_buf(ev_state *s, xxsym_eval_result *r, size_t n)
{
    if (n > s->bytes)
    {
        return XXSYM_E_LIMIT;
    }
    r->bytes = xx_mem_calloc(n ? n : 1, 1);
    if (!r->bytes)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    r->byte_count = n;
    r->struct_size = sizeof(*r);
    return XXSYM_OK;
}

static xxsym_status ev_scalar(ev_state *s, xxsym_eval_result *r, uint64_t v, bool value)
{
    xxsym_status st;
    r->struct_size = sizeof(*r);
    r->kind = value ? XXSYM_EVAL_VALUE : XXSYM_EVAL_ADDRESS;
    if (!value)
    {
        r->address = v;
        return XXSYM_OK;
    }
    st = ev_buf(s, r, s->width);
    if (!st)
    {
        ev_put(r->bytes, r->byte_count, v, s->c->big_endian);
    }
    return st;
}

/* A CFA is a value; evaluating a CFA expression must never dereference the
 * final address. Share operation/cancellation budgets with the outer eval. */
static xxsym_status ev_eval(ev_state *, const xxsym_location *, xxsym_eval_result *, unsigned);
static xxsym_status ev_reg(ev_state *, xxsym_reg_desc, xxsym_eval_result *);
static xxsym_status ev_init(const xxsym_module *, const xxsym_eval_context *, xxsym_eval_context *, ev_state *);
static xxsym_status ev_location(ev_state *, const xxsym_loc_list *, xxsym_eval_result *);
/* DWARF register number to descriptor. In an o32 FR=1 module (-mfp64)
 * every FPR is 64 bits wide, so DWARF 32-63 select the whole register
 * rather than the generic MIPS32 32-bit slice. */
static xxsym_status ev_dwarf_reg(const ev_state *s, uint32_t number, xxsym_reg_desc *out)
{
    xxsym_status st = xxsym_reg_from_dwarf(s->info.machine, number, out);
    if (st == XXSYM_OK && s->mips_fp64 && s->info.machine == XXSYM_MACHINE_MIPS32 &&
        out->reg >= XXSYM_REG_MIPS_F0 && out->reg <= XXSYM_REG_MIPS_F31)
    {
        out->bit_width = 64;
    }
    return st;
}
static xxsym_status ev_cfa(ev_state *s, uint64_t *value)
{
    xxsym_unwind_info row;
    xxsym_eval_result result = {0};
    xxsym_location location = {0};
    xxsym_status status;
    uint64_t base;
    if (s->has_cfa)
    {
        *value = s->cfa;
        return XXSYM_OK;
    }
    if (!s->module)
        return XXSYM_E_UNAVAILABLE;
    if (s->computing_cfa)
        return XXSYM_E_BAD_FORMAT;
    status = xxsym_module_get_unwind_info((xxsym_module *)s->module, s->c->pc_rva, &row);
    if (status != XXSYM_OK)
        return status == XXSYM_E_NOT_FOUND || status == XXSYM_E_NOT_IMPLEMENTED ? XXSYM_E_UNAVAILABLE : status;
    /* PE/PDB caller SP is not necessarily a DWARF frame's CFA. */
    if (row.kind != XXSYM_UNWIND_DWARF_CFI)
        return XXSYM_E_UNAVAILABLE;
    s->computing_cfa = true;
    if (row.cfa_expression_size)
    {
        location.struct_size = sizeof(location);
        location.kind = XXSYM_LOC_DWARF_EXPR;
        location.bytes = row.cfa_expression;
        location.byte_count = row.cfa_expression_size;
        /* These bytes belong to the unwind row's target, independent of any
         * explicit byte-order override used for register callback results. */
        location.big_endian = s->info.big_endian;
        location.address_size = s->info.address_size ? s->info.address_size : s->width;
        status = ev_eval(s, &location, &result, 0);
    }
    else
        status = ev_reg(s, row.cfa_register, &result);
    s->computing_cfa = false;
    if (status == XXSYM_OK)
    {
        if (result.kind == XXSYM_EVAL_ADDRESS)
            base = result.address;
        else if (result.byte_count && result.byte_count <= 8)
            base = ev_read_uint(result.bytes, (unsigned)result.byte_count, s->c->big_endian);
        else
        {
            xx_mem_free(result.bytes);
            return XXSYM_E_UNAVAILABLE;
        }
        if (!row.cfa_expression_size && !ev_add(base, row.cfa_offset, &base))
            status = XXSYM_E_BAD_FORMAT;
        if (status == XXSYM_OK && base > ev_mask(s))
            status = XXSYM_E_BAD_FORMAT;
        if (status == XXSYM_OK)
        {
            s->has_cfa = true;
            *value = s->cfa = base;
        }
    }
    xx_mem_free(result.bytes);
    return status;
}

static xxsym_status ev_base(ev_state *s, const xxsym_loc_list *list, uint64_t *value)
{
    xxsym_eval_result result = {0};
    xxsym_status status;
    *value = 0;
    status = ev_location(s, list, &result);
    if (status == XXSYM_OK)
    {
        if (result.kind == XXSYM_EVAL_ADDRESS)
            *value = result.address;
        else if (result.byte_count && result.byte_count <= 8)
            *value = ev_read_uint(result.bytes, (unsigned)result.byte_count, s->c->big_endian);
        else
            status = XXSYM_E_UNAVAILABLE;
    }
    xx_mem_free(result.bytes);
    return status;
}
static xxsym_status ev_function_base(ev_state *s, const xxsym_func_info *function, uint64_t *value, bool parameter)
{
    xxsym_status status;
    xxsym_loc_range frame;
    xxsym_loc_list list;
    status = ev_base(s, parameter ? &function->parameter_base : &function->frame_base, value);
    if (status != XXSYM_E_UNAVAILABLE || XXSYM_ID_SOURCE(function->symbol.id) != XXSYM_SOURCE_PDB)
        return status;
    status = xxsym_query_pdb_frame_location(s->module, function->symbol.id, parameter, &frame);
    if (status != XXSYM_OK)
        return status;
    list.items = &frame;
    list.count = 1;
    return ev_base(s, &list, value);
}
static xxsym_status ev_public_base(const xxsym_module *m, const xxsym_func_info *function,
                                   const xxsym_eval_context *ctx, uint64_t *value, bool parameter)
{
    ev_state state = {0};
    xxsym_eval_context normalized;
    xxsym_status status;
    if (!m || !function || !value)
        return XXSYM_E_INVALID_ARGUMENT;
    *value = 0;
    status = ev_init(m, ctx, &normalized, &state);
    return status == XXSYM_OK ? ev_function_base(&state, function, value, parameter) : status;
}
xxsym_status xxsym_eval_frame_base(const xxsym_module *m, const xxsym_func_info *function,
                                   const xxsym_eval_context *ctx, uint64_t *value)
{
    return ev_public_base(m, function, ctx, value, false);
}
xxsym_status xxsym_eval_parameter_base(const xxsym_module *m, const xxsym_func_info *function,
                                       const xxsym_eval_context *ctx, uint64_t *value)
{
    return ev_public_base(m, function, ctx, value, true);
}
xxsym_status xxsym_eval_variable(const xxsym_module *m, const xxsym_func_info *function,
                                 const xxsym_variable *variable, const xxsym_eval_context *ctx, xxsym_eval_result *out)
{
    ev_state state = {0};
    xxsym_eval_context local;
    xxsym_status status;
    bool parameter;
    if (!m || !function || !variable || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    status = ev_init(m, ctx, &local, &state);
    if (status != XXSYM_OK)
        return status;
    /* Never reuse a local base for PDB parameters. Register/constant results
     * succeed without evaluating any frame base. All passes share state. */
    parameter = variable->kind == XXSYM_VAR_PARAM && XXSYM_ID_SOURCE(variable->id) == XXSYM_SOURCE_PDB;
    if (parameter)
        local.has_frame_base = false;
    status = ev_location(&state, &variable->locations, out);
    if (status != XXSYM_E_UNAVAILABLE || !state.missing_frame_base)
        return status;
    status = ev_function_base(&state, function, &local.frame_base, parameter);
    if (status != XXSYM_OK)
        return status;
    local.has_frame_base = true;
    return ev_location(&state, &variable->locations, out);
}

static xxsym_status ev_reg(ev_state *s, xxsym_reg_desc reg, xxsym_eval_result *r)
{
    xxsym_status st;
    size_t n = ((size_t)reg.bit_width + 7) / 8;
    if (!n || !reg.reg || !s->read_register)
    {
        return XXSYM_E_UNAVAILABLE;
    }
    st = ev_buf(s, r, n);
    if (st)
    {
        return st;
    }
    r->kind = XXSYM_EVAL_REGISTER;
    r->reg = reg;
    return s->read_register(s->register_user, reg, r->bytes, n);
}

static bool ev_leb(const uint8_t *p, size_t n, size_t *at, bool sign, uint64_t *v)
{
    unsigned shift = 0;
    uint8_t b;
    if (!sign)
    {
        return xxsym_s_uleb(p, n, at, v);
    }
    *v = 0;
    do
    {
        if (*at >= n || shift > 63)
        {
            return false;
        }
        b = p[(*at)++];
        if (shift == 63 && (sign ? ((b & 127) != 0 && (b & 127) != 127) : (b & 126) != 0))
        {
            return false;
        }
        *v |= (uint64_t)(b & 127) << shift;
        shift += 7;
    } while (b & 128);
    if (sign && (b & 64) && shift < 64)
    {
        *v |= UINT64_MAX << shift;
    }
    return true;
}

static xxsym_status ev_material(ev_state *s, xxsym_eval_result *r, size_t n)
{
    xxsym_status st;
    if (r->kind != XXSYM_EVAL_ADDRESS)
    {
        return n <= r->byte_count ? XXSYM_OK : XXSYM_E_UNAVAILABLE;
    }
    if (!s->c->read_memory)
    {
        return XXSYM_E_UNAVAILABLE;
    }
    st = ev_buf(s, r, n);
    if (st)
    {
        return st;
    }
    r->kind = XXSYM_EVAL_VALUE;
    return s->c->read_memory(s->c->user, r->address, r->bytes, n);
}

static xxsym_status ev_bits(ev_state *s, uint8_t *dst, uint64_t d, const uint8_t *src, size_t bytes, uint64_t b, uint64_t count,
                            bool register_source)
{
    uint64_t j;
    if (b > UINT64_MAX - count || b + count > (uint64_t)bytes * 8)
    {
        return XXSYM_E_UNAVAILABLE;
    }
    for (j = 0; j < count; j++)
    {
        unsigned sb = (unsigned)((b + j) & 7);
        unsigned db = (unsigned)((d + j) & 7);
        size_t source_byte = (size_t)((b + j) / 8);
        uint8_t v;
        if (!(j & 1023))
        {
            xxsym_status st = ev_tick(s);
            if (st)
            {
                return st;
            }
        }
        if (s->c->big_endian)
        {
            if (register_source)
            {
                uint64_t bit = b + count - 1 - j;
                source_byte = bytes - 1 - (size_t)(bit / 8);
                sb = (unsigned)(bit & 7);
            }
            else
            {
                sb = 7 - sb;
            }
            db = 7 - db;
        }
        v = (src[source_byte] >> sb) & 1;
        dst[(size_t)((d + j) / 8)] = (uint8_t)((dst[(size_t)((d + j) / 8)] & ~(1u << db)) | (v << db));
    }
    return XXSYM_OK;
}

static xxsym_status ev_eval(ev_state *, const xxsym_location *, xxsym_eval_result *, unsigned);
static xxsym_status ev_cfa(ev_state *, uint64_t *);


/* Typed stack entries (DWARF 5 2.5.1): kind 0 is the generic type, an
 * address-sized integer. Otherwise the low byte is the size in bytes and the
 * high byte the class. Signed integers are kept sign-extended to 64 bits,
 * unsigned ones zero-extended and floats as their IEEE bit pattern. */
enum { EV_SIGNED = 1, EV_UNSIGNED = 2, EV_FLOAT = 3 };

typedef struct ev_frame
{
    uint64_t *stack;
    uint16_t *kinds;
    size_t top;
    uint64_t piece_bits;
    uint8_t *pieces;
    const uint8_t *implicit;
    size_t implicit_size;
    bool value, is_reg;
    xxsym_reg_desc reg;
} ev_frame;

static unsigned ev_kind_size(const ev_state *s, uint16_t kind)
{
    return kind ? (unsigned)(kind & 0xff) : s->width;
}

static uint64_t ev_normalize(const ev_state *s, uint16_t kind, uint64_t v)
{
    unsigned size = ev_kind_size(s, kind);
    if (size < 8)
    {
        uint64_t mask = (UINT64_C(1) << (size * 8)) - 1;
        v &= mask;
        if ((kind >> 8) == EV_SIGNED && (v & (UINT64_C(1) << (size * 8 - 1))))
        {
            v |= ~mask;
        }
    }
    return v;
}

static xxsym_status ev_type_kind(const void *context, uint64_t offset, uint16_t *kind)
{
    uint32_t size = 0;
    uint32_t encoding = 0;
    xxsym_status st;
    *kind = 0;
    if (!offset)
    {
        return XXSYM_OK;
    }
    if (!context)
    {
        /* The type DIE offset is relative to a unit this location does not name. */
        return XXSYM_E_UNSUPPORTED;
    }
    st = xxsym_dw_expr_base_type(context, offset, &size, &encoding);
    if (st != XXSYM_OK)
    {
        return st;
    }
    switch (encoding)
    {
    case 0x01: /* address */
    case 0x02: /* boolean */
    case 0x07: /* unsigned */
    case 0x08: /* unsigned_char */
    case 0x10: /* UTF */
    case 0x11: /* UCS */
    case 0x12: /* ASCII */
        if (size != 1 && size != 2 && size != 4 && size != 8)
        {
            return XXSYM_E_UNSUPPORTED;
        }
        *kind = (uint16_t)((EV_UNSIGNED << 8) | size);
        return XXSYM_OK;
    case 0x05: /* signed */
    case 0x06: /* signed_char */
        if (size != 1 && size != 2 && size != 4 && size != 8)
        {
            return XXSYM_E_UNSUPPORTED;
        }
        *kind = (uint16_t)((EV_SIGNED << 8) | size);
        return XXSYM_OK;
    case 0x04: /* float */
        if (size != 4 && size != 8)
        {
            return XXSYM_E_UNSUPPORTED;
        }
        *kind = (uint16_t)((EV_FLOAT << 8) | size);
        return XXSYM_OK;
    default:
        return XXSYM_E_UNSUPPORTED;
    }
}

static double ev_to_double(const ev_state *s, uint16_t kind, uint64_t v)
{
    if ((kind >> 8) == EV_FLOAT)
    {
        if ((kind & 0xff) == 4)
        {
            uint32_t bits = (uint32_t)v;
            float narrow;
            memcpy(&narrow, &bits, sizeof(narrow));
            return (double)narrow;
        }
        else
        {
            double wide;
            memcpy(&wide, &v, sizeof(wide));
            return wide;
        }
    }
    if ((kind >> 8) == EV_UNSIGNED)
    {
        return (double)v;
    }
    /* The generic type converts as a signed integer of address size. */
    return (double)(kind ? (int64_t)v : ev_signed(s, v));
}

static uint64_t ev_from_double(const ev_state *s, uint16_t kind, double d)
{
    uint64_t v = 0;
    if ((kind >> 8) == EV_FLOAT)
    {
        if ((kind & 0xff) == 4)
        {
            float narrow = (float)d;
            uint32_t bits;
            memcpy(&bits, &narrow, sizeof(bits));
            return bits;
        }
        memcpy(&v, &d, sizeof(v));
        return v;
    }
    /* Out-of-range and NaN conversions are undefined in C; they yield zero. */
    if ((kind >> 8) == EV_UNSIGNED)
    {
        if (d >= 0.0 && d < 18446744073709551616.0)
        {
            v = (uint64_t)d;
        }
    }
    else if (d >= -9223372036854775808.0 && d < 9223372036854775808.0)
    {
        v = (uint64_t)(int64_t)d;
    }
    return ev_normalize(s, kind, v);
}

static uint64_t ev_convert(const ev_state *s, uint16_t from, uint16_t to, uint64_t v)
{
    if ((from >> 8) == EV_FLOAT || (to >> 8) == EV_FLOAT)
    {
        return ev_from_double(s, to, ev_to_double(s, from, v));
    }
    if (!from)
    {
        v = (uint64_t)ev_signed(s, v);
    }
    return ev_normalize(s, to, v);
}

static xxsym_status ev_typed_unary(const ev_state *s, uint8_t op, uint16_t kind, uint64_t *v)
{
    if ((kind >> 8) == EV_FLOAT)
    {
        double d = ev_to_double(s, kind, *v);
        if (op == 0x20)
        {
            return XXSYM_E_BAD_FORMAT;
        }
        *v = ev_from_double(s, kind, op == 0x1f ? -d : d < 0.0 ? -d : d);
        return XXSYM_OK;
    }
    if (op == 0x20)
    {
        *v = ev_normalize(s, kind, ~*v);
    }
    else if (op == 0x1f || ((kind >> 8) == EV_SIGNED && (int64_t)*v < 0))
    {
        *v = ev_normalize(s, kind, 0 - *v);
    }
    return XXSYM_OK;
}

/* Both operands should have one type; a generic operand (a shift count, a
 * literal) is converted to the typed side. Comparisons yield a generic 0/1. */
static xxsym_status ev_typed_binary(const ev_state *s, uint8_t op, uint16_t ka, uint16_t kb, uint64_t a, uint64_t b,
                                    uint64_t *out, uint16_t *out_kind)
{
    uint16_t kind = ka ? ka : kb;
    bool compare = op >= 0x29 && op <= 0x2e;
    bool shift = op == 0x24 || op == 0x25 || op == 0x26;
    uint64_t v = 0;
    unsigned bits;
    /* DWARF 5 2.5.1.4: both operands have the same type. Only a shift count
     * may be another integral type; a generic operand joins the typed side. */
    if (ka && kb && ka != kb && !(shift && (ka >> 8) != EV_FLOAT && (kb >> 8) != EV_FLOAT))
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if ((ka >> 8) == EV_FLOAT || (kb >> 8) == EV_FLOAT)
    {
        double x = ev_to_double(s, ka, a);
        double y = ev_to_double(s, kb, b);
        double r = 0.0;
        if ((ka >> 8) != EV_FLOAT)
        {
            kind = kb;
        }
        switch (op)
        {
        case 0x1b:
            if (y == 0.0)
            {
                return XXSYM_E_BAD_FORMAT;
            }
            r = x / y;
            break;
        case 0x1c:
            r = x - y;
            break;
        case 0x1e:
            r = x * y;
            break;
        case 0x22:
            r = x + y;
            break;
        case 0x29:
            v = x == y;
            break;
        case 0x2a:
            v = x >= y;
            break;
        case 0x2b:
            v = x > y;
            break;
        case 0x2c:
            v = x <= y;
            break;
        case 0x2d:
            v = x < y;
            break;
        case 0x2e:
            v = x != y;
            break;
        default:
            return XXSYM_E_BAD_FORMAT;
        }
        *out = compare ? v : ev_from_double(s, kind, r);
        *out_kind = compare ? 0 : kind;
        return XXSYM_OK;
    }
    if (!ka)
    {
        a = ev_convert(s, 0, kind, a);
    }
    if (!kb && op != 0x24 && op != 0x25 && op != 0x26)
    {
        b = ev_convert(s, 0, kind, b);
    }
    bits = (unsigned)(kind & 0xff) * 8u;
    switch (op)
    {
    case 0x1a:
        v = a & b;
        break;
    case 0x1b:
        if (!b)
        {
            return XXSYM_E_BAD_FORMAT;
        }
        if ((kind >> 8) == EV_SIGNED)
        {
            v = (int64_t)b == -1 ? 0 - a : (uint64_t)((int64_t)a / (int64_t)b);
        }
        else
        {
            v = a / b;
        }
        break;
    case 0x1c:
        v = a - b;
        break;
    case 0x1d:
        if (!b)
        {
            return XXSYM_E_BAD_FORMAT;
        }
        if ((kind >> 8) == EV_SIGNED)
        {
            v = (int64_t)b == -1 ? 0 : (uint64_t)((int64_t)a % (int64_t)b);
        }
        else
        {
            v = a % b;
        }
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
        v = b >= bits ? 0 : a << b;
        break;
    case 0x25:
        v = b >= bits ? 0 : (bits == 64 ? a : a & ((UINT64_C(1) << bits) - 1)) >> b;
        break;
    case 0x26:
        v = b >= bits ? ((int64_t)ev_normalize(s, (uint16_t)((EV_SIGNED << 8) | (kind & 0xff)), a) < 0 ? UINT64_MAX : 0)
                      : (uint64_t)((int64_t)ev_normalize(s, (uint16_t)((EV_SIGNED << 8) | (kind & 0xff)), a) >> b);
        break;
    case 0x27:
        v = a ^ b;
        break;
    case 0x29:
        v = a == b;
        break;
    case 0x2e:
        v = a != b;
        break;
    default:
        if ((kind >> 8) == EV_SIGNED)
        {
            int64_t x = (int64_t)a;
            int64_t y = (int64_t)b;
            v = op == 0x2a ? x >= y : op == 0x2b ? x > y : op == 0x2c ? x <= y : x < y;
        }
        else
        {
            v = op == 0x2a ? a >= b : op == 0x2b ? a > b : op == 0x2c ? a <= b : a < b;
        }
        break;
    }
    *out = compare ? v : ev_normalize(s, kind, v);
    *out_kind = compare ? 0 : kind;
    return XXSYM_OK;
}

/* The single entry left on the stack: a memory address, or with
 * DW_OP_stack_value the value in its own type's size. */
static xxsym_status ev_top(ev_state *s, const ev_frame *f, xxsym_eval_result *r)
{
    uint16_t kind = f->kinds[f->top - 1];
    xxsym_status st;
    if (!kind || !f->value)
    {
        return ev_scalar(s, r, f->stack[f->top - 1] & ev_mask(s), f->value);
    }
    st = ev_buf(s, r, (size_t)(kind & 0xff));
    if (!st)
    {
        r->kind = XXSYM_EVAL_VALUE;
        ev_put(r->bytes, r->byte_count, f->stack[f->top - 1], s->c->big_endian);
    }
    return st;
}

static xxsym_status ev_expr(ev_state *, const xxsym_location *, xxsym_eval_result *, const void *, bool);

static xxsym_status ev_result_value(const ev_state *s, const xxsym_eval_result *r, uint64_t *value)
{
    if (r->kind == XXSYM_EVAL_ADDRESS)
    {
        *value = r->address;
        return XXSYM_OK;
    }
    if (!r->byte_count || r->byte_count > 8)
    {
        return XXSYM_E_UNSUPPORTED;
    }
    *value = ev_read_uint(r->bytes, (unsigned)r->byte_count, s->c->big_endian);
    return XXSYM_OK;
}

/* The caller frame's DW_AT_call_value for the register an entry value names.
 * The expression runs against the caller frame: its registers, its pc just
 * before the return address and its own frame base / CFA. */
static xxsym_status ev_call_site(ev_state *s, uint32_t dwarf_register, uint64_t *value)
{
    const xxsym_eval_context *c = s->c;
    const xxsym_module *caller = c->caller_module ? c->caller_module : s->module;
    xxsym_location location;
    const void *context = NULL;
    xxsym_eval_context frame;
    xxsym_eval_result r = {0};
    xxsym_symbol_info callee;
    xxsym_query_filter filter = {0};
    const char *callee_name = NULL;
    ev_state sub;
    void *dwarf;
    xxsym_status st;
    if (s->no_caller || !c->has_caller || !caller || !c->read_caller_register)
    {
        return XXSYM_E_UNAVAILABLE;
    }
    if (s->nesting >= EV_MAX_NESTING)
    {
        return XXSYM_E_LIMIT;
    }
    dwarf = xxsym_query_native_state(caller, XXSYM_SOURCE_DWARF);
    if (!dwarf)
    {
        return XXSYM_E_UNAVAILABLE;
    }
    filter.struct_size = sizeof(filter);
    filter.kind_mask = XXSYM_SYM_FUNCTION;
    if (s->module)
    {
        st = xxsym_module_resolve_address((xxsym_module *)s->module, c->pc_rva, &filter, &callee);
        if (st == XXSYM_OK || st == XXSYM_E_AMBIGUOUS)
        {
            callee_name = callee.raw_name ? callee.raw_name : callee.name;
        }
    }
    st = xxsym_dw_call_site_value(dwarf, c->caller_pc_rva, dwarf_register, callee_name, &location, &context);
    if (st != XXSYM_OK)
    {
        return st;
    }
    frame = *c;
    frame.pc_rva = c->caller_pc_rva ? c->caller_pc_rva - 1 : 0;
    if (c->caller_module)
    {
        frame.load_base = c->caller_load_base;
    }
    frame.has_frame_base = c->has_caller_frame_base;
    frame.frame_base = c->caller_frame_base;
    frame.has_cfa = c->has_caller_cfa;
    frame.cfa = c->caller_cfa;
    frame.has_caller = false;
    frame.read_entry_register = NULL;
    sub = *s;
    sub.c = &frame;
    sub.module = caller;
    sub.dwarf = dwarf;
    /* The caller module decides its own FPR width (o32 FR=1 or not). */
    sub.mips_fp64 = ((const xxsym_s_native *)dwarf)->mips_fp64;
    sub.has_cfa = frame.has_cfa;
    sub.cfa = frame.cfa;
    sub.computing_cfa = false;
    sub.missing_frame_base = false;
    sub.read_register = c->read_caller_register;
    sub.register_user = c->caller_user;
    sub.no_entry = true;
    sub.no_caller = true;
    sub.nesting = s->nesting + 1;
    if (caller != s->module)
    {
        st = xxsym_module_get_info(caller, &sub.info);
        if (st != XXSYM_OK)
        {
            return st;
        }
        if (sub.info.address_size == 1 || sub.info.address_size == 2 || sub.info.address_size == 4 ||
            sub.info.address_size == 8)
        {
            sub.width = sub.info.address_size;
        }
    }
    st = ev_expr(&sub, &location, &r, context, false);
    if (st == XXSYM_E_UNAVAILABLE && sub.missing_frame_base && !frame.has_frame_base)
    {
        xxsym_func_info function;
        xxsym_status found = xxsym_module_get_func_at((xxsym_module *)caller, frame.pc_rva, &function);
        if (found == XXSYM_OK || found == XXSYM_E_AMBIGUOUS)
        {
            found = ev_function_base(&sub, &function, &frame.frame_base, false);
            if (found == XXSYM_OK)
            {
                frame.has_frame_base = true;
                sub.missing_frame_base = false;
                st = ev_expr(&sub, &location, &r, context, false);
            }
        }
        if (found == XXSYM_E_CANCELLED || found == XXSYM_E_LIMIT || found == XXSYM_E_OUT_OF_MEMORY)
            st = found;
    }
    s->ops = sub.ops;
    if (st == XXSYM_OK)
    {
        st = ev_result_value(&sub, &r, value);
    }
    xx_mem_free(r.bytes);
    return st;
}

/* DW_OP_entry_value: the value its block had on entry to the frame's function.
 * A register block asks read_entry_register first and then the caller's
 * call-site parameters; any other block is evaluated against the entry
 * registers. Nothing to ask => UNAVAILABLE. */
static xxsym_status ev_entry(ev_state *s, const xxsym_location *loc, const void *context, const uint8_t *block,
                             size_t size, uint64_t *value, uint16_t *kind)
{
    const xxsym_eval_context *c = s->c;
    uint64_t number = 0;
    uint64_t type = 0;
    size_t at = 1;
    bool is_register = false;
    xxsym_status st;
    *kind = 0;
    *value = 0;
    if (!size)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if (block[0] >= 0x50 && block[0] <= 0x6f)
    {
        number = (uint64_t)(block[0] - 0x50);
        is_register = size == 1;
    }
    else if (block[0] == 0x90)
    {
        if (!xxsym_s_uleb(block, size, &at, &number))
        {
            return XXSYM_E_BAD_FORMAT;
        }
        is_register = at == size;
    }
    else if (block[0] == 0xa5 || block[0] == 0xf5)
    {
        if (!xxsym_s_uleb(block, size, &at, &number) || !xxsym_s_uleb(block, size, &at, &type))
        {
            return XXSYM_E_BAD_FORMAT;
        }
        is_register = at == size;
        if (is_register)
        {
            st = ev_type_kind(context, type, kind);
            if (st != XXSYM_OK)
            {
                return st;
            }
        }
    }
    if (is_register)
    {
        xxsym_reg_desc reg;
        size_t count;
        if (number > UINT32_MAX || ev_dwarf_reg(s, (uint32_t)number, &reg))
        {
            return XXSYM_E_UNSUPPORTED;
        }
        if (*kind)
        {
            if ((unsigned)(*kind & 0xff) * 8u > reg.bit_width)
            {
                return XXSYM_E_UNSUPPORTED;
            }
            reg.bit_width = (uint16_t)((*kind & 0xff) * 8u);
        }
        count = ((size_t)reg.bit_width + 7) / 8;
        if (!count || count > 8)
        {
            return XXSYM_E_UNSUPPORTED;
        }
        if (c->read_entry_register && !s->no_entry)
        {
            uint8_t bytes[8];
            st = c->read_entry_register(c->entry_user, reg, bytes, count);
            if (st == XXSYM_OK)
            {
                *value = ev_read_uint(bytes, (unsigned)count, c->big_endian);
                return XXSYM_OK;
            }
            if (st != XXSYM_E_UNAVAILABLE && st != XXSYM_E_NOT_FOUND)
            {
                return st;
            }
        }
        return ev_call_site(s, (uint32_t)number, value);
    }
    if (!c->read_entry_register || s->no_entry)
    {
        return XXSYM_E_UNAVAILABLE;
    }
    if (s->nesting >= EV_MAX_NESTING)
    {
        return XXSYM_E_LIMIT;
    }
    {
        /* Memory is read as it is now; only registers are those on entry. */
        ev_state sub = *s;
        xxsym_location inner = *loc;
        xxsym_eval_result r = {0};
        sub.read_register = c->read_entry_register;
        sub.register_user = c->entry_user;
        sub.missing_frame_base = false;
        sub.no_caller = true;
        sub.nesting = s->nesting + 1;
        inner.bytes = block;
        inner.byte_count = size;
        inner.stack_value = false;
        st = ev_expr(&sub, &inner, &r, context, false);
        s->ops = sub.ops;
        if (st == XXSYM_OK)
        {
            st = ev_result_value(&sub, &r, value);
        }
        xx_mem_free(r.bytes);
        return st;
    }
}

static xxsym_status ev_ops(ev_state *s, ev_frame *f, const xxsym_location *loc, const void *context)
{
    const uint8_t *p = loc->bytes;
    size_t n = loc->byte_count;
    size_t at = 0;
    xxsym_status st = XXSYM_OK;
    while (at < n)
    {
        uint8_t op = p[at++];
        uint64_t a = 0;
        uint64_t b = 0;
        uint64_t v = 0;
        unsigned w = 0;
        uint16_t kind = 0;
        bool push = false;
        st = ev_tick(s);
        if (st)
        {
            goto done;
        }
        if (op >= 0x30 && op <= 0x4f)
        {
            v = op - 0x30;
            push = true;
        }
        else if ((op >= 0x50 && op <= 0x6f) || op == 0x90)
        {
            a = op == 0x90 ? 0 : (uint64_t)(op - 0x50);
            if (op == 0x90 && !ev_leb(p, n, &at, false, &a))
            {
                goto bad;
            }
            if (a > UINT32_MAX || ev_dwarf_reg(s, (uint32_t)a, &f->reg))
            {
                st = XXSYM_E_UNSUPPORTED;
                goto done;
            }
            f->is_reg = true;
            f->top = 0;
        }
        else if ((op >= 0x70 && op <= 0x8f) || op == 0x92)
        {
            xxsym_eval_result r = {0};
            a = op == 0x92 ? 0 : (uint64_t)(op - 0x70);
            if ((op == 0x92 && !ev_leb(p, n, &at, false, &a)) || !ev_leb(p, n, &at, true, &b))
            {
                goto bad;
            }
            if (a > UINT32_MAX || ev_dwarf_reg(s, (uint32_t)a, &f->reg))
            {
                st = XXSYM_E_UNSUPPORTED;
                goto done;
            }
            st = ev_reg(s, f->reg, &r);
            if (!st && r.byte_count > 8)
            {
                st = XXSYM_E_UNSUPPORTED;
            }
            if (!st)
            {
                a = ev_read_uint(r.bytes, (unsigned)r.byte_count, s->c->big_endian);
            }
            xx_mem_free(r.bytes);
            if (st)
            {
                goto done;
            }
            if (!ev_add(a, (int64_t)b, &v))
            {
                goto bad;
            }
            f->is_reg = false;
            push = true;
        }
        else
        {
            switch (op)
            {
            case 0x03:
                w = loc->address_size ? loc->address_size : s->width;
                if (!w || w > 8 || w > n - at)
                {
                    goto bad;
                }
                a = ev_read_uint(p + at, w, loc->big_endian);
                at += w;
                if (a < s->info.preferred_base || a - s->info.preferred_base > UINT64_MAX - s->c->load_base)
                {
                    goto bad;
                }
                v = a - s->info.preferred_base + s->c->load_base;
                if (v > ev_mask(s))
                {
                    goto bad;
                }
                push = true;
                break;
            case 8:
            case 9:
            case 10:
            case 11:
            case 12:
            case 13:
            case 14:
            case 15:
                w = 1u << ((op - 8) / 2);
                if (w > n - at)
                {
                    goto bad;
                }
                v = ev_read_uint(p + at, w, loc->big_endian);
                at += w;
                if ((op & 1) && w < 8 && (v & (UINT64_C(1) << (w * 8 - 1))))
                {
                    v |= UINT64_MAX << (w * 8);
                }
                push = true;
                break;
            case 0x10:
            case 0x11:
                if (!ev_leb(p, n, &at, op == 0x11, &v))
                {
                    goto bad;
                }
                push = true;
                break;
            case 0x12:
                if (!f->top)
                {
                    goto bad;
                }
                v = f->stack[f->top - 1];
                kind = f->kinds[f->top - 1];
                push = true;
                break;
            case 0x13:
                if (!f->top)
                {
                    goto bad;
                }
                f->top--;
                break;
            case 0x14:
                if (f->top < 2)
                {
                    goto bad;
                }
                v = f->stack[f->top - 2];
                kind = f->kinds[f->top - 2];
                push = true;
                break;
            case 0x15:
                if (at == n || p[at] >= f->top)
                {
                    goto bad;
                }
                kind = f->kinds[f->top - 1 - p[at]];
                v = f->stack[f->top - 1 - p[at++]];
                push = true;
                break;
            case 0x16:
                if (f->top < 2)
                {
                    goto bad;
                }
                v = f->stack[f->top - 1];
                f->stack[f->top - 1] = f->stack[f->top - 2];
                f->stack[f->top - 2] = v;
                kind = f->kinds[f->top - 1];
                f->kinds[f->top - 1] = f->kinds[f->top - 2];
                f->kinds[f->top - 2] = kind;
                kind = 0;
                break;
            case 0x17:
                if (f->top < 3)
                {
                    goto bad;
                }
                v = f->stack[f->top - 1];
                f->stack[f->top - 1] = f->stack[f->top - 2];
                f->stack[f->top - 2] = f->stack[f->top - 3];
                f->stack[f->top - 3] = v;
                kind = f->kinds[f->top - 1];
                f->kinds[f->top - 1] = f->kinds[f->top - 2];
                f->kinds[f->top - 2] = f->kinds[f->top - 3];
                f->kinds[f->top - 3] = kind;
                kind = 0;
                break;
            case 0x19:
            case 0x1f:
            case 0x20:
                if (!f->top)
                {
                    goto bad;
                }
                if (f->kinds[f->top - 1])
                {
                    st = ev_typed_unary(s, op, f->kinds[f->top - 1], &f->stack[f->top - 1]);
                    if (st)
                    {
                        goto done;
                    }
                    break;
                }
                a = f->stack[f->top - 1];
                f->stack[f->top - 1] = op == 0x20 ? ~a : op == 0x1f ? 0 - a : ev_signed(s, a) < 0 ? 0 - a : a;
                break;
            case 0x23:
                if (!f->top || !ev_leb(p, n, &at, false, &a))
                {
                    goto bad;
                }
                if (f->kinds[f->top - 1])
                {
                    if ((f->kinds[f->top - 1] >> 8) == EV_FLOAT)
                    {
                        goto bad;
                    }
                    f->stack[f->top - 1] = ev_normalize(s, f->kinds[f->top - 1], f->stack[f->top - 1] + a);
                    break;
                }
                f->stack[f->top - 1] += a;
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
                if (f->top < 2)
                {
                    goto bad;
                }
                b = f->stack[--f->top];
                a = f->stack[f->top - 1];
                if (f->kinds[f->top] || f->kinds[f->top - 1])
                {
                    st = ev_typed_binary(s, op, f->kinds[f->top - 1], f->kinds[f->top], a, b, &f->stack[f->top - 1],
                                         &f->kinds[f->top - 1]);
                    if (st)
                    {
                        goto done;
                    }
                    break;
                }
                switch (op)
                {
                case 0x1a:
                    v = a & b;
                    break;
                case 0x1b:
                    if (!b)
                    {
                        goto bad;
                    }
                    v = ev_signed(s, a) == INT64_MIN && ev_signed(s, b) == -1 ? a
                                                                                 : (uint64_t)(ev_signed(s, a) / ev_signed(s, b));
                    break;
                case 0x1c:
                    v = a - b;
                    break;
                case 0x1d:
                    if (!b)
                    {
                        goto bad;
                    }
                    v = a % b;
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
                    v = b >= (uint64_t)s->width * 8 ? 0 : a << b;
                    break;
                case 0x25:
                    v = b >= (uint64_t)s->width * 8 ? 0 : a >> b;
                    break;
                case 0x26:
                    v = b >= (uint64_t)s->width * 8 ? (ev_signed(s, a) < 0 ? UINT64_MAX : 0)
                                                   : (uint64_t)(ev_signed(s, a) >> b);
                    break;
                case 0x27:
                    v = a ^ b;
                    break;
                case 0x29:
                    v = a == b;
                    break;
                case 0x2a:
                    v = ev_signed(s, a) >= ev_signed(s, b);
                    break;
                case 0x2b:
                    v = ev_signed(s, a) > ev_signed(s, b);
                    break;
                case 0x2c:
                    v = ev_signed(s, a) <= ev_signed(s, b);
                    break;
                case 0x2d:
                    v = ev_signed(s, a) < ev_signed(s, b);
                    break;
                default:
                    v = a != b;
                    break;
                }
                f->stack[f->top - 1] = v;
                break;
            case 0x28:
            case 0x2f:
                if (n - at < 2)
                {
                    goto bad;
                }
                a = ev_read_uint(p + at, 2, loc->big_endian);
                at += 2;
                if (op == 0x28)
                {
                    if (!f->top)
                    {
                        goto bad;
                    }
                    if (!f->stack[--f->top])
                    {
                        break;
                    }
                }
                if (!ev_add(at, (int16_t)a, &v) || v > n)
                {
                    goto bad;
                }
                at = (size_t)v;
                break;
            case 0x06:
            case 0x94:
            {
                uint8_t bytes[8];
                if (!f->top)
                {
                    goto bad;
                }
                w = s->width;
                if (op == 0x94)
                {
                    if (at == n)
                    {
                        goto bad;
                    }
                    w = p[at++];
                }
                if (!w || w > 8)
                {
                    goto bad;
                }
                if (!s->c->read_memory)
                {
                    st = XXSYM_E_UNAVAILABLE;
                    goto done;
                }
                st = s->c->read_memory(s->c->user, f->stack[f->top - 1], bytes, w);
                if (st)
                {
                    goto done;
                }
                f->stack[f->top - 1] = ev_read_uint(bytes, w, s->c->big_endian);
                f->kinds[f->top - 1] = 0;
                break;
            }
            case 0x91:
                if (!ev_leb(p, n, &at, true, &a))
                {
                    goto bad;
                }
                if (!s->c->has_frame_base)
                {
                    s->missing_frame_base = true;
                    st = XXSYM_E_UNAVAILABLE;
                    goto done;
                }
                if (!ev_add(s->c->frame_base, (int64_t)a, &v))
                {
                    goto bad;
                }
                push = true;
                break;
            case 0x9c:
                st = ev_cfa(s, &v);
                if (st != XXSYM_OK)
                {
                    goto done;
                }
                push = true;
                break;
            case 0x9b:
            case 0xe0:
                if (!f->top)
                {
                    goto bad;
                }
                if (!s->c->has_tls_base)
                {
                    st = XXSYM_E_UNAVAILABLE;
                    goto done;
                }
                if (!ev_add(s->c->tls_base, (int64_t)f->stack[f->top - 1], &v))
                {
                    goto bad;
                }
                f->stack[f->top - 1] = v;
                break;
            case 0x96:
                break;
            case 0x9f:
                f->value = true;
                break;
            case 0x9e:
                if (!ev_leb(p, n, &at, false, &a) || a > n - at)
                {
                    goto bad;
                }
                if (a > s->bytes)
                {
                    st = XXSYM_E_LIMIT;
                    goto done;
                }
                f->implicit = p + at;
                f->implicit_size = (size_t)a;
                at += (size_t)a;
                f->top = 0;
                f->is_reg = false;
                f->value = true;
                break;
            case 0xa3:
            case 0xf3:
                /* DW_OP_entry_value / DW_OP_GNU_entry_value */
                if (!ev_leb(p, n, &at, false, &a) || a > n - at)
                {
                    goto bad;
                }
                st = ev_entry(s, loc, context, p + at, (size_t)a, &v, &kind);
                if (st != XXSYM_OK)
                {
                    goto done;
                }
                at += (size_t)a;
                f->is_reg = false;
                push = true;
                break;
            case 0xa4:
            case 0xf4:
                /* DW_OP_const_type: type DIE, size, constant bytes */
                if (!ev_leb(p, n, &at, false, &a) || at == n)
                {
                    goto bad;
                }
                w = p[at++];
                if (w > n - at)
                {
                    goto bad;
                }
                st = ev_type_kind(context, a, &kind);
                if (st != XXSYM_OK)
                {
                    goto done;
                }
                if (!kind || w != (unsigned)(kind & 0xff))
                {
                    goto bad;
                }
                v = ev_read_uint(p + at, w, loc->big_endian);
                at += w;
                push = true;
                break;
            case 0xa5:
            case 0xf5:
            {
                /* DW_OP_regval_type: register contents read as a base type */
                xxsym_eval_result r = {0};
                xxsym_reg_desc typed;
                if (!ev_leb(p, n, &at, false, &a) || !ev_leb(p, n, &at, false, &b))
                {
                    goto bad;
                }
                st = ev_type_kind(context, b, &kind);
                if (st != XXSYM_OK)
                {
                    goto done;
                }
                if (a > UINT32_MAX || ev_dwarf_reg(s, (uint32_t)a, &typed))
                {
                    st = XXSYM_E_UNSUPPORTED;
                    goto done;
                }
                if (kind)
                {
                    if ((unsigned)(kind & 0xff) * 8u > typed.bit_width)
                    {
                        st = XXSYM_E_UNSUPPORTED;
                        goto done;
                    }
                    typed.bit_width = (uint16_t)((kind & 0xff) * 8u);
                }
                st = ev_reg(s, typed, &r);
                if (!st && r.byte_count > 8)
                {
                    st = XXSYM_E_UNSUPPORTED;
                }
                if (!st)
                {
                    v = ev_read_uint(r.bytes, (unsigned)r.byte_count, s->c->big_endian);
                }
                xx_mem_free(r.bytes);
                if (st)
                {
                    goto done;
                }
                f->is_reg = false;
                push = true;
                break;
            }
            case 0xa6:
            case 0xf6:
            {
                /* DW_OP_deref_type: size, type DIE */
                uint8_t bytes[8];
                /* The address operand has the generic type. */
                if (!f->top || at == n || f->kinds[f->top - 1])
                {
                    goto bad;
                }
                w = p[at++];
                if (!ev_leb(p, n, &at, false, &b))
                {
                    goto bad;
                }
                st = ev_type_kind(context, b, &kind);
                if (st != XXSYM_OK)
                {
                    goto done;
                }
                if (!w || w > 8 || (kind && w != (unsigned)(kind & 0xff)) || (!kind && w > s->width))
                {
                    goto bad;
                }
                if (!s->c->read_memory)
                {
                    st = XXSYM_E_UNAVAILABLE;
                    goto done;
                }
                st = s->c->read_memory(s->c->user, f->stack[f->top - 1] & ev_mask(s), bytes, w);
                if (st)
                {
                    goto done;
                }
                f->stack[f->top - 1] = ev_normalize(s, kind, ev_read_uint(bytes, w, s->c->big_endian));
                f->kinds[f->top - 1] = kind;
                kind = 0;
                break;
            }
            case 0xa8:
            case 0xa9:
            case 0xf7:
            case 0xf9:
                /* DW_OP_convert / DW_OP_reinterpret; type 0 is the generic type */
                if (!f->top || !ev_leb(p, n, &at, false, &a))
                {
                    goto bad;
                }
                st = ev_type_kind(context, a, &kind);
                if (st != XXSYM_OK)
                {
                    goto done;
                }
                if (op == 0xa8 || op == 0xf7)
                {
                    f->stack[f->top - 1] = ev_convert(s, f->kinds[f->top - 1], kind, f->stack[f->top - 1]);
                }
                else
                {
                    if (ev_kind_size(s, kind) != ev_kind_size(s, f->kinds[f->top - 1]))
                    {
                        goto bad;
                    }
                    f->stack[f->top - 1] = ev_normalize(s, kind, f->stack[f->top - 1]);
                }
                f->kinds[f->top - 1] = kind;
                kind = 0;
                break;
            case 0xa1:
            case 0xa2:
            case 0xfb:
            case 0xfc:
                /* DW_OP_addrx / DW_OP_constx and the GNU index forms */
                if (!ev_leb(p, n, &at, false, &a))
                {
                    goto bad;
                }
                if (!context)
                {
                    st = XXSYM_E_UNSUPPORTED;
                    goto done;
                }
                st = xxsym_dw_expr_address(context, a, &b);
                if (st != XXSYM_OK)
                {
                    goto done;
                }
                if (op == 0xa1 || op == 0xfb)
                {
                    if (b < s->info.preferred_base || b - s->info.preferred_base > UINT64_MAX - s->c->load_base)
                    {
                        goto bad;
                    }
                    v = b - s->info.preferred_base + s->c->load_base;
                    if (v > ev_mask(s))
                    {
                        goto bad;
                    }
                }
                else
                {
                    v = b;
                }
                push = true;
                break;
            case 0x98:
            case 0x99:
            case 0x9a:
            {
                /* DW_OP_call2 / call4 / call_ref run the target DIE's location
                 * expression on this stack, as if its bytes were inserted here. */
                xxsym_location callee;
                const void *callee_context = NULL;
                uint8_t offset_size = 4;
                if (!context)
                {
                    st = XXSYM_E_UNSUPPORTED;
                    goto done;
                }
                xxsym_dw_expr_unit(context, NULL, NULL, &offset_size, NULL);
                w = op == 0x98 ? 2u : op == 0x99 ? 4u : offset_size;
                if ((w != 2 && w != 4 && w != 8) || w > n - at)
                {
                    goto bad;
                }
                a = ev_read_uint(p + at, w, loc->big_endian);
                at += w;
                if (s->nesting >= EV_MAX_NESTING)
                {
                    st = XXSYM_E_LIMIT;
                    goto done;
                }
                st = xxsym_dw_expr_call(context, a, op == 0x9a, s->c->pc_rva, &callee, &callee_context);
                if (st != XXSYM_OK)
                {
                    goto done;
                }
                if (callee.bytes && callee.byte_count)
                {
                    s->nesting++;
                    st = ev_ops(s, f, &callee, callee_context);
                    s->nesting--;
                    if (st != XXSYM_OK)
                    {
                        goto done;
                    }
                }
                break;
            }
            case 0x93:
            case 0x9d:
            {
                xxsym_eval_result r = {0};
                uint8_t *grown;
                uint64_t need;
                size_t old = (size_t)((f->piece_bits + 7) / 8);
                if (!ev_leb(p, n, &at, false, &a))
                {
                    goto bad;
                }
                if (op == 0x93)
                {
                    if (a > UINT64_MAX / 8)
                    {
                        goto bad;
                    }
                    a *= 8;
                }
                else if (!ev_leb(p, n, &at, false, &b))
                {
                    goto bad;
                }
                if (a > UINT64_MAX - f->piece_bits || b > UINT64_MAX - a || f->piece_bits + a > UINT64_MAX - 7 || a + b > UINT64_MAX - 7)
                {
                    goto bad;
                }
                need = (f->piece_bits + a + 7) / 8;
                if (need > s->bytes)
                {
                    st = XXSYM_E_LIMIT;
                    goto done;
                }
                grown = xx_mem_realloc(f->pieces, (size_t)(need ? need : 1));
                if (!grown)
                {
                    st = XXSYM_E_OUT_OF_MEMORY;
                    goto done;
                }
                f->pieces = grown;
                memset(f->pieces + old, 0, (size_t)need - old);
                if (!f->top && !f->is_reg && !f->implicit)
                {
                    st = XXSYM_E_UNAVAILABLE;
                    goto done;
                }
                if (f->implicit)
                {
                    st = ev_buf(s, &r, f->implicit_size);
                    if (!st && f->implicit_size)
                    {
                        memcpy(r.bytes, f->implicit, f->implicit_size);
                    }
                    r.kind = XXSYM_EVAL_VALUE;
                }
                else
                {
                    st = f->is_reg ? ev_reg(s, f->reg, &r) : ev_top(s, f, &r);
                }
                if (!st)
                {
                    st = ev_material(s, &r, (size_t)((a + b + 7) / 8));
                }
                if (!st)
                {
                    st = ev_bits(s, f->pieces, f->piece_bits, r.bytes, r.byte_count, b, a, r.kind == XXSYM_EVAL_REGISTER);
                }
                xx_mem_free(r.bytes);
                if (st)
                {
                    goto done;
                }
                f->piece_bits += a;
                f->top = 0;
                f->is_reg = false;
                f->value = false;
                f->implicit = NULL;
                f->implicit_size = 0;
                break;
            }
            default:
                st = XXSYM_E_UNSUPPORTED;
                goto done;
            }
        }
        if (push)
        {
            if (f->is_reg)
            {
                goto bad;
            }
            if (f->top >= s->stack)
            {
                st = XXSYM_E_LIMIT;
                goto done;
            }
            f->kinds[f->top] = kind;
            f->stack[f->top++] = kind ? ev_normalize(s, kind, v) : v & ev_mask(s);
        }
        else if (f->top && !f->kinds[f->top - 1])
        {
            f->stack[f->top - 1] &= ev_mask(s);
        }
    }
    return XXSYM_OK;
bad:
    return XXSYM_E_BAD_FORMAT;
done:
    return st;
}

/* One expression: a fresh frame, the operators, then the DWARF result rules.
 * lookup resolves the unit context the provider recorded for these bytes. */
static xxsym_status ev_expr(ev_state *s, const xxsym_location *loc, xxsym_eval_result *out, const void *context,
                            bool lookup)
{
    ev_frame frame = {0};
    ev_frame *f = &frame;
    xxsym_status st;
    if (!loc->bytes || !loc->byte_count)
    {
        return XXSYM_E_UNAVAILABLE;
    }
    if (lookup && s->dwarf)
    {
        context = xxsym_dw_expr_find(s->dwarf, loc->bytes);
        if (xxsym_dw_expr_ambiguous(context))
            return XXSYM_E_UNAVAILABLE;
    }
    /* Values and their type tags share one block. */
    f->stack = xx_mem_calloc(s->stack, sizeof(*f->stack) + sizeof(*f->kinds));
    if (!f->stack)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    f->kinds = (uint16_t *)(f->stack + s->stack);
    f->value = loc->stack_value;
    st = ev_ops(s, f, loc, context);
    if (st != XXSYM_OK)
    {
        goto done;
    }
    if (f->piece_bits)
    {
        out->struct_size = sizeof(*out);
        out->kind = XXSYM_EVAL_VALUE;
        out->bytes = f->pieces;
        out->byte_count = (size_t)((f->piece_bits + 7) / 8);
        f->pieces = NULL;
    }
    else if (f->implicit)
    {
        st = ev_buf(s, out, f->implicit_size);
        if (!st && f->implicit_size)
        {
            memcpy(out->bytes, f->implicit, f->implicit_size);
        }
        out->kind = XXSYM_EVAL_VALUE;
    }
    else if (f->is_reg)
    {
        st = ev_reg(s, f->reg, out);
    }
    else if (f->top == 1)
    {
        st = ev_top(s, f, out);
    }
    else
    {
        st = XXSYM_E_BAD_FORMAT;
    }
done:
    xx_mem_free(f->pieces);
    xx_mem_free(f->stack);
    return st;
}

static xxsym_status ev_eval(ev_state *s, const xxsym_location *l, xxsym_eval_result *r, unsigned depth)
{
    uint64_t base = 0;
    uint64_t address;
    size_t i;
    xxsym_status st = ev_tick(s);
    if (st)
    {
        return st;
    }
    if (depth >= s->stack || depth > 128)
    {
        return XXSYM_E_LIMIT;
    }
    if (l->struct_size != sizeof(*l))
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    switch (l->kind)
    {
    case XXSYM_LOC_UNAVAILABLE:
        return XXSYM_E_UNAVAILABLE;
    case XXSYM_LOC_REGISTER:
        return ev_reg(s, l->reg, r);
    case XXSYM_LOC_DWARF_EXPR:
        return ev_expr(s, l, r, NULL, true);
    case XXSYM_LOC_CONSTANT:
        if (!l->bytes && l->byte_count)
        {
            return XXSYM_E_INVALID_ARGUMENT;
        }
        st = ev_buf(s, r, l->byte_count);
        if (st)
        {
            return st;
        }
        if (l->byte_count)
        {
            memcpy(r->bytes, l->bytes, l->byte_count);
        }
        r->kind = XXSYM_EVAL_VALUE;
        return XXSYM_OK;
    case XXSYM_LOC_IL_SLOT:
        if (!s->c->read_il_slot)
        {
            return XXSYM_E_UNAVAILABLE;
        }
        st = ev_buf(s, r, l->byte_count ? l->byte_count : s->width);
        if (st)
        {
            return st;
        }
        r->kind = XXSYM_EVAL_VALUE;
        return s->c->read_il_slot(s->c->user, l->il_slot, r->bytes, r->byte_count);
    case XXSYM_LOC_PIECES:
    {
        uint64_t bits = 0;
        if (!l->pieces && l->piece_count)
        {
            return XXSYM_E_INVALID_ARGUMENT;
        }
        if (l->piece_count > s->limit)
        {
            return XXSYM_E_LIMIT;
        }
        for (i = 0; i < l->piece_count; i++)
        {
            const xxsym_location_piece *p = &l->pieces[i];
            if (p->bit_size > UINT64_MAX - p->destination_bit_offset)
            {
                return XXSYM_E_BAD_FORMAT;
            }
            if (p->destination_bit_offset + p->bit_size > bits)
            {
                bits = p->destination_bit_offset + p->bit_size;
            }
        }
        if (bits > UINT64_MAX - 7 || (bits + 7) / 8 > s->bytes)
        {
            return XXSYM_E_LIMIT;
        }
        st = ev_buf(s, r, (size_t)((bits + 7) / 8));
        if (st)
        {
            return st;
        }
        r->kind = XXSYM_EVAL_VALUE;
        for (i = 0; i < l->piece_count; i++)
        {
            const xxsym_location_piece *p = &l->pieces[i];
            xxsym_eval_result item = {0};
            uint64_t needed;
            if (!p->location)
            {
                return XXSYM_E_UNAVAILABLE;
            }
            if (p->source_bit_offset > UINT64_MAX - p->bit_size || p->source_bit_offset + p->bit_size > UINT64_MAX - 7)
            {
                return XXSYM_E_BAD_FORMAT;
            }
            needed = (p->source_bit_offset + p->bit_size + 7) / 8;
            if (needed > s->bytes)
            {
                return XXSYM_E_LIMIT;
            }
            st = ev_eval(s, p->location, &item, depth + 1);
            if (!st)
            {
                st = ev_material(s, &item, (size_t)needed);
            }
            if (!st)
            {
                st = ev_bits(s, r->bytes, p->destination_bit_offset, item.bytes, item.byte_count, p->source_bit_offset, p->bit_size,
                             item.kind == XXSYM_EVAL_REGISTER);
            }
            xx_mem_free(item.bytes);
            if (st)
            {
                return st;
            }
        }
        return XXSYM_OK;
    }
    case XXSYM_LOC_REG_REL:
    {
        xxsym_eval_result reg = {0};
        st = ev_reg(s, l->reg, &reg);
        if (!st && reg.byte_count > 8)
        {
            st = XXSYM_E_UNSUPPORTED;
        }
        if (!st)
        {
            base = ev_read_uint(reg.bytes, (unsigned)reg.byte_count, s->c->big_endian);
        }
        xx_mem_free(reg.bytes);
        if (st)
        {
            return st;
        }
        break;
    }
    case XXSYM_LOC_FRAME_REL:
        if (!s->c->has_frame_base)
        {
            s->missing_frame_base = true;
            return XXSYM_E_UNAVAILABLE;
        }
        base = s->c->frame_base;
        break;
    case XXSYM_LOC_CFA_REL:
        st = ev_cfa(s, &base);
        if (st != XXSYM_OK)
        {
            return st;
        }
        break;
    case XXSYM_LOC_TLS_OFFSET:
        if (!s->c->has_tls_base)
        {
            return XXSYM_E_UNAVAILABLE;
        }
        base = s->c->tls_base;
        break;
    case XXSYM_LOC_ADDRESS:
        if (l->address_rva > UINT64_MAX - s->c->load_base)
        {
            return XXSYM_E_BAD_FORMAT;
        }
        base = l->address_rva + s->c->load_base;
        break;
    default:
        return XXSYM_E_UNSUPPORTED;
    }
    if (!ev_add(base, l->offset, &address))
    {
        return XXSYM_E_BAD_FORMAT;
    }
    return ev_scalar(s, r, address, l->stack_value);
}

static xxsym_status ev_init(const xxsym_module *m, const xxsym_eval_context *ctx,
                              xxsym_eval_context *normalized, ev_state *s)
{
    xxsym_status st;
    st = ev_context(m, ctx, normalized);
    if (st != XXSYM_OK)
        return st;
    ctx = normalized;
    s->c = ctx;
    s->has_cfa = ctx->has_cfa;
    s->cfa = ctx->cfa;
    s->limit = ctx->max_operations ? ctx->max_operations : 100000;
    s->stack = ctx->max_stack ? ctx->max_stack : 128;
    s->bytes = ctx->max_result_bytes ? ctx->max_result_bytes : 1048576;
    if (s->stack > 65536 || s->bytes > 64u * 1024u * 1024u)
    {
        return XXSYM_E_LIMIT;
    }
    if (m)
    {
        st = xxsym_module_get_info(m, &s->info);
        if (st)
        {
            return st;
        }
    }
    /* Kept separately from metadata: CFA lookup needs the owning module. */
    s->module = m;
    s->read_register = ctx->read_register;
    s->register_user = ctx->user;
    s->dwarf = m ? xxsym_query_native_state(m, XXSYM_SOURCE_DWARF) : NULL;
    s->mips_fp64 = s->dwarf && ((const xxsym_s_native *)s->dwarf)->mips_fp64;
    s->width = ctx->address_size ? ctx->address_size : s->info.address_size;
    if (s->width != 1 && s->width != 2 && s->width != 4 && s->width != 8)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    return XXSYM_OK;
}
static xxsym_status ev_location(ev_state *s, const xxsym_loc_list *list, xxsym_eval_result *out)
{
    const xxsym_location *chosen = NULL, *fallback = NULL;
    size_t i;
    xxsym_status st;
    if (!list || !out || (!list->items && list->count))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    s->missing_frame_base = false;
    for (i = 0; i < list->count; i++)
    {
        const xxsym_loc_range *r = &list->items[i];
        st = ev_tick(s);
        if (st)
        {
            return st;
        }
        if (!r->has_range)
        {
            fallback = &r->location;
        }
        else
        {
            if (r->range.start_rva > r->range.end_rva)
            {
                return XXSYM_E_BAD_FORMAT;
            }
            if (s->c->pc_rva >= r->range.start_rva && s->c->pc_rva < r->range.end_rva)
            {
                chosen = &r->location;
            }
        }
    }
    if (!chosen)
    {
        chosen = fallback;
    }
    if (!chosen)
    {
        return XXSYM_E_UNAVAILABLE;
    }
    st = ev_eval(s, chosen, out, 0);
    if (st)
    {
        xx_mem_free(out->bytes);
        memset(out, 0, sizeof(*out));
        out->struct_size = sizeof(*out);
    }
    return st;
}

xxsym_status xxsym_eval_location(const xxsym_module *m, const xxsym_loc_list *list, const xxsym_eval_context *ctx,
                                  xxsym_eval_result *out)
{
    ev_state state = {0};
    xxsym_eval_context normalized;
    xxsym_status status;
    if (!out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    status = ev_init(m, ctx, &normalized, &state);
    return status == XXSYM_OK ? ev_location(&state, list, out) : status;
}

xxsym_status xxsym_module_get_location_ex(xxsym_module *m, const xxsym_location *location, xxsym_location_ex *out)
{
    xxsym_location_ex result;
    size_t size;
    void *dwarf;
    if (!m || !location || !out || location->struct_size != sizeof(*location))
        return XXSYM_E_INVALID_ARGUMENT;
    size = out->struct_size;
    if (!xxsym_sized_valid(out, XXSYM_LOCATION_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&result, 0, sizeof(result));
    result.location = *location;
    dwarf = xxsym_query_native_state(m, XXSYM_SOURCE_DWARF);
    if (dwarf && location->kind == XXSYM_LOC_DWARF_EXPR && location->bytes)
        result.provider_context = xxsym_dw_expr_find(dwarf, location->bytes);
    if (xxsym_dw_expr_ambiguous(result.provider_context))
    {
        result.provider_context = NULL;
        xxsym_sized_copy(out, &result, sizeof(result));
        return XXSYM_E_UNAVAILABLE;
    }
    if (result.provider_context)
    {
        uint32_t version = 0;
        result.source = XXSYM_SOURCE_DWARF;
        xxsym_dw_expr_unit(result.provider_context, &result.unit_offset, &version, NULL, NULL);
        result.unit_version = version;
    }
    if (size > sizeof(result))
    {
        memset((uint8_t *)out + sizeof(result), 0, size - sizeof(result));
        size = sizeof(result);
    }
    result.struct_size = (uint32_t)size;
    memcpy(out, &result, size);
    return XXSYM_OK;
}

xxsym_status xxsym_eval_location_ex(const xxsym_module *m, const xxsym_location_ex *location,
                                    const xxsym_eval_context *ctx, xxsym_eval_result *out)
{
    ev_state state = {0};
    xxsym_eval_context normalized;
    xxsym_status status;
    if (!out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    if (!xxsym_sized_valid(location, XXSYM_LOCATION_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = ev_init(m, ctx, &normalized, &state);
    if (status != XXSYM_OK)
        return status;
    /* A context is honored only when it belongs to this module's provider. */
    if (location->provider_context && (!state.dwarf || !xxsym_dw_expr_owns(state.dwarf, location->provider_context)))
        return XXSYM_E_INVALID_ARGUMENT;
    if (location->location.kind == XXSYM_LOC_DWARF_EXPR && location->provider_context)
    {
        status = ev_tick(&state);
        if (status == XXSYM_OK && location->location.struct_size != sizeof(location->location))
            status = XXSYM_E_INVALID_ARGUMENT;
        if (status == XXSYM_OK)
            status = ev_expr(&state, &location->location, out, location->provider_context, false);
    }
    else
        status = ev_eval(&state, &location->location, out, 0);
    if (status != XXSYM_OK)
    {
        xx_mem_free(out->bytes);
        memset(out, 0, sizeof(*out));
        out->struct_size = sizeof(*out);
    }
    return status;
}
