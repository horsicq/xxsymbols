/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_adapters.h"
#include <xxfclib/memory/xx_memory.h>
#include <string.h>
#include <limits.h>

struct xxsym_function_view {
    xxsym_module *module;
    xxsym_func_info function;
    xxsym_machine machine;
    uint64_t base;
    uint64_t image_size;
};
static bool add_signed(int64_t a, int64_t b, int64_t *out)
{
    if ((b > 0 && a > INT64_MAX - b) || (b < 0 && a < INT64_MIN - b)) {
        return false;
    }
    *out = a + b;
    return true;
}
static bool live(const xxsym_range *ranges, size_t n, uint64_t pc)
{
    size_t i;
    for (i = 0; i < n; ++i) {
        if (pc >= ranges[i].start_rva && pc < ranges[i].end_rva) {
            return true;
        }
    }
    return false;
}
xxsym_status xxsym_adapter_source_register(xxsym_machine machine, xxsym_reg_desc r, uint32_t *out)
{
    static const xxsym_reg gpr[] = {XXSYM_REG_X86_RAX, XXSYM_REG_X86_RCX, XXSYM_REG_X86_RDX, XXSYM_REG_X86_RBX,
                                    XXSYM_REG_X86_RSP, XXSYM_REG_X86_RBP, XXSYM_REG_X86_RSI, XXSYM_REG_X86_RDI,
                                    XXSYM_REG_X86_R8,  XXSYM_REG_X86_R9,  XXSYM_REG_X86_R10, XXSYM_REG_X86_R11,
                                    XXSYM_REG_X86_R12, XXSYM_REG_X86_R13, XXSYM_REG_X86_R14, XXSYM_REG_X86_R15};
    static const xxsym_reg xmm[] = {XXSYM_REG_X86_ZMM0,  XXSYM_REG_X86_ZMM1,  XXSYM_REG_X86_ZMM2,  XXSYM_REG_X86_ZMM3,
                                    XXSYM_REG_X86_ZMM4,  XXSYM_REG_X86_ZMM5,  XXSYM_REG_X86_ZMM6,  XXSYM_REG_X86_ZMM7,
                                    XXSYM_REG_X86_ZMM8,  XXSYM_REG_X86_ZMM9,  XXSYM_REG_X86_ZMM10, XXSYM_REG_X86_ZMM11,
                                    XXSYM_REG_X86_ZMM12, XXSYM_REG_X86_ZMM13, XXSYM_REG_X86_ZMM14, XXSYM_REG_X86_ZMM15};
    size_t i;
    if (!out) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    if (r.bit_offset || (r.bit_width != 8 && r.bit_width != 16 && r.bit_width != 32 && r.bit_width != 64 && r.bit_width != 128)) {
        return XXSYM_E_UNSUPPORTED;
    }
    if (machine == XXSYM_MACHINE_X86 || machine == XXSYM_MACHINE_X64) {
        for (i = 0; i < (machine == XXSYM_MACHINE_X86 ? 8u : 16u); ++i) {
            if (gpr[i] == r.reg && r.bit_width <= (machine == XXSYM_MACHINE_X86 ? 32u : 64u)) {
                *out = (uint32_t)i;
                return XXSYM_OK;
            }
        }
        if (machine == XXSYM_MACHINE_X64) {
            for (i = 0; i < 16; ++i) {
                if (xmm[i] == r.reg && (r.bit_width == 32 || r.bit_width == 64 || r.bit_width == 128)) {
                    *out = 32u + (uint32_t)i;
                    return XXSYM_OK;
                }
            }
        }
    }
    if (machine == XXSYM_MACHINE_ARM32 && r.reg >= XXSYM_REG_ARM32_R0 && r.reg <= XXSYM_REG_ARM32_R14 && r.bit_width <= 32) {
        *out = (uint32_t)(r.reg - XXSYM_REG_ARM32_R0);
        return XXSYM_OK;
    }
    if (machine == XXSYM_MACHINE_ARM64 && r.reg >= XXSYM_REG_ARM64_X0 && r.reg <= XXSYM_REG_ARM64_X30 && r.bit_width <= 64) {
        *out = (uint32_t)(r.reg - XXSYM_REG_ARM64_X0);
        return XXSYM_OK;
    }
    if ((machine == XXSYM_MACHINE_MIPS32 || machine == XXSYM_MACHINE_MIPS64) &&
        r.reg >= XXSYM_REG_MIPS_R0 && r.reg <= XXSYM_REG_MIPS_R31 && r.bit_width <= (machine == XXSYM_MACHINE_MIPS32 ? 32u : 64u)) {
        /* Architectural indices include v0/v1 (2/3), o32 a0-a3 (4-7),
         * and n32/n64 a0-a7 (4-11). Do not infer an ABI from pointer size. */
        *out = (uint32_t)(r.reg - XXSYM_REG_MIPS_R0);
        return XXSYM_OK;
    }
    return XXSYM_E_UNSUPPORTED;
}
xxsym_status xxsym_function_view_open(xxsym_module *m, uint64_t rva, uint64_t base, xxsym_function_view **out)
{
    xxsym_function_view *v;
    xxsym_module_info info = {0};
    xxsym_status s;
    if (!out) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    if (!m) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    v = (xxsym_function_view *)xx_mem_calloc(1, sizeof(*v));
    if (!v) {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    s = xxsym_module_get_func_at(m, rva, &v->function);
    if (s == XXSYM_OK) {
        s = xxsym_module_get_info(m, &info);
    }
    if (s == XXSYM_OK && (base > UINT64_MAX - info.image_size || v->function.entry_rva > UINT64_MAX - base)) {
        s = XXSYM_E_LIMIT;
    }
    if (s == XXSYM_OK && info.image_size && v->function.entry_rva >= info.image_size) {
        s = XXSYM_E_BAD_FORMAT;
    }
    if (s == XXSYM_OK) {
        s = xxsym_module_retain(m);
    }
    if (s != XXSYM_OK) {
        xx_mem_free(v);
        return s;
    }
    v->module = m;
    v->base = base;
    v->image_size = info.image_size;
    v->machine = info.machine;
    *out = v;
    return XXSYM_OK;
}
xxsym_status xxsym_function_view_close(xxsym_function_view *v)
{
    if (!v) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    (void)xxsym_module_release(v->module);
    xx_mem_free(v);
    return XXSYM_OK;
}
xxsym_status xxsym_function_view_info(const xxsym_function_view *v, const xxsym_func_info **out, uint64_t *va)
{
    if (!v || !out || !va) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    *out = &v->function;
    *va = v->base + v->function.entry_rva;
    return XXSYM_OK;
}

static bool is_stack_pointer(xxsym_machine machine, xxsym_reg_desc reg)
{
    if (reg.bit_offset) {
        return false;
    }
    switch (machine) {
    case XXSYM_MACHINE_X86:
        return reg.reg == XXSYM_REG_X86_RSP && reg.bit_width == 32;
    case XXSYM_MACHINE_X64:
        return reg.reg == XXSYM_REG_X86_RSP && reg.bit_width == 64;
    case XXSYM_MACHINE_ARM32:
        return reg.reg == XXSYM_REG_ARM32_R13 && reg.bit_width == 32;
    case XXSYM_MACHINE_ARM64:
        return reg.reg == XXSYM_REG_ARM64_SP && reg.bit_width == 64;
    case XXSYM_MACHINE_MIPS32:
        return reg.reg == XXSYM_REG_MIPS_R29 && reg.bit_width == 32;
    case XXSYM_MACHINE_MIPS64:
        return reg.reg == XXSYM_REG_MIPS_R29 && reg.bit_width == 64;
    default:
        return false;
    }
}
xxsym_status xxsym_function_view_variable(const xxsym_function_view *v, size_t index, const xxsym_binding_context *ctx,
                                          xxsym_variable_binding *out)
{
    const xxsym_variable *var;
    const xxsym_location *loc = NULL;
    const xxsym_location *fallback = NULL;
    size_t i;
    size_t depth = 0;
    uint32_t scope;
    int64_t delta = 0;
    bool has_delta = false;
    if (!v || !ctx || !out || index >= v->function.variable_count) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    var = &v->function.variables[index];
    out->variable = var;
    if (var->is_home_copy || !live(v->function.ranges, v->function.range_count, ctx->pc_rva)) {
        return XXSYM_E_UNAVAILABLE;
    }
    scope = var->scope_index;
    while (scope != UINT32_MAX) {
        const xxsym_scope *sc;
        if (scope >= v->function.scope_count || ++depth > v->function.scope_count) {
            return XXSYM_E_BAD_FORMAT;
        }
        sc = &v->function.scopes[scope];
        if (sc->range_count && !live(sc->ranges, sc->range_count, ctx->pc_rva)) {
            return XXSYM_E_UNAVAILABLE;
        }
        scope = sc->parent_index;
    }
    for (i = 0; i < var->locations.count; ++i) {
        const xxsym_loc_range *r = &var->locations.items[i];
        if (!r->has_range) {
            fallback = &r->location;
        } else if (ctx->pc_rva >= r->range.start_rva && ctx->pc_rva < r->range.end_rva) {
            loc = &r->location;
            break;
        }
    }
    if (!loc) {
        loc = fallback;
    }
    if (!loc || loc->kind == XXSYM_LOC_UNAVAILABLE) {
        return XXSYM_E_UNAVAILABLE;
    }
    out->location = loc;
    if (loc->stack_value && (loc->kind == XXSYM_LOC_ADDRESS || loc->kind == XXSYM_LOC_FRAME_REL || loc->kind == XXSYM_LOC_CFA_REL ||
                             loc->kind == XXSYM_LOC_REG_REL)) {
        return XXSYM_E_UNSUPPORTED;
    }
    if (loc->kind == XXSYM_LOC_REGISTER) {
        xxsym_status s = xxsym_adapter_source_register(v->machine, loc->reg, &out->register_index);
        if (s != XXSYM_OK) {
            return s;
        }
        out->has_register = true;
    } else if (loc->kind == XXSYM_LOC_ADDRESS) {
        xxsym_module_info info;
        xxsym_status s = xxsym_module_get_info(v->module, &info);
        if (s != XXSYM_OK) {
            return s;
        }
        if (loc->address_rva >= info.image_size) {
            return XXSYM_E_BAD_FORMAT;
        }
        out->has_address = true;
        out->address = v->base + loc->address_rva;
    } else if (loc->kind == XXSYM_LOC_FRAME_REL) {
        has_delta = ctx->has_frame_offset;
        delta = ctx->frame_from_entry_sp;
    } else if (loc->kind == XXSYM_LOC_CFA_REL) {
        has_delta = ctx->has_cfa_offset;
        delta = ctx->cfa_from_entry_sp;
    } else if (loc->kind == XXSYM_LOC_REG_REL && is_stack_pointer(v->machine, loc->reg)) {
        has_delta = ctx->has_sp_offset;
        delta = ctx->sp_from_entry_sp;
    } else {
        return XXSYM_E_UNSUPPORTED;
    }
    if (has_delta) {
        if (!add_signed(delta, loc->offset, &out->stack_offset)) {
            return XXSYM_E_LIMIT;
        }
        out->has_stack_offset = true;
    } else if (!out->has_register && !out->has_address) {
        return XXSYM_E_UNAVAILABLE;
    }
    return XXSYM_OK;
}
xxsym_status xxsym_function_view_type(const xxsym_function_view *v, xxsym_type_id id, const xxsym_ctype_type **out)
{
    if (!v) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    return xxsym_module_get_type(v->module, id, out);
}
xxsym_status xxsym_function_view_callee(const xxsym_function_view *v, uint64_t va, xxsym_func_info *out)
{
    if (!v || !out) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    if (va < v->base || (v->image_size && va - v->base >= v->image_size)) {
        return XXSYM_E_NOT_FOUND;
    }
    return xxsym_module_get_func_at(v->module, va - v->base, out);
}
typedef struct line_context {
    const xxsym_function_view *view;
    xxsym_line_fn fn;
    void *user;
    size_t work;
} line_context;
static xxsym_status mapped_line(void *user, const xxsym_line_info *line)
{
    line_context *c = (line_context *)user;
    xxsym_line_info mapped = *line;
    size_t i;
    for (i = 0; i < c->view->function.range_count; ++i) {
        xxsym_range r = c->view->function.ranges[i];
        if (++c->work > 16777216u) {
            return XXSYM_E_LIMIT;
        }
        if (line->range.start_rva < r.end_rva && r.start_rva < line->range.end_rva) {
            mapped.range.start_rva = line->range.start_rva > r.start_rva ? line->range.start_rva : r.start_rva;
            mapped.range.end_rva = line->range.end_rva < r.end_rva ? line->range.end_rva : r.end_rva;
            if (mapped.range.end_rva > UINT64_MAX - c->view->base) {
                return XXSYM_E_LIMIT;
            }
            mapped.start_va = c->view->base + mapped.range.start_rva;
            mapped.end_va = c->view->base + mapped.range.end_rva;
            {
                xxsym_status s = c->fn(c->user, &mapped);
                if (s != XXSYM_OK) {
                    return s;
                }
            }
        }
    }
    return XXSYM_OK;
}
xxsym_status xxsym_function_view_lines(const xxsym_function_view *v, xxsym_line_fn fn, void *user)
{
    line_context c = {0};
    xxsym_query_filter filter = {0};
    size_t i;
    if (!v || !fn) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    if (!v->function.range_count) {
        return XXSYM_OK;
    }
    filter.struct_size = sizeof(filter);
    filter.has_range = true;
    filter.range.start_rva = UINT64_MAX;
    for (i = 0; i < v->function.range_count; ++i) {
        xxsym_range range = v->function.ranges[i];
        if (range.start_rva > range.end_rva) {
            return XXSYM_E_BAD_FORMAT;
        }
        if (range.start_rva == range.end_rva) {
            continue;
        }
        if (range.start_rva < filter.range.start_rva) {
            filter.range.start_rva = range.start_rva;
        }
        if (range.end_rva > filter.range.end_rva) {
            filter.range.end_rva = range.end_rva;
        }
    }
    if (filter.range.start_rva == UINT64_MAX) {
        return XXSYM_OK;
    }
    c.view = v;
    c.fn = fn;
    c.user = user;
    return xxsym_module_enum_lines(v->module, &filter, mapped_line, &c);
}
typedef struct analysis_context {
    xxsym_symbol_fn symbol;
    bool want_functions;
    void *user;
    xxsym_analysis_counts *counts;
    xxsym_symbol_id *ids;
    size_t count;
    size_t capacity;
} analysis_context;
static xxsym_status analyze_symbol(void *user, const xxsym_symbol_info *s)
{
    analysis_context *c = (analysis_context *)user;
    xxsym_status status = XXSYM_OK;
    if (c->counts->symbols == SIZE_MAX) {
        return XXSYM_E_LIMIT;
    }
    if (c->want_functions && (s->kind & (XXSYM_SYM_FUNCTION | XXSYM_SYM_THUNK))) {
        /* Never call back into this module during its enumeration callback. */
        if (c->count == 1048576u) {
            return XXSYM_E_LIMIT;
        }
        if (c->count == c->capacity) {
            size_t cap = c->capacity ? c->capacity * 2 : 32;
            void *p = xx_mem_realloc(c->ids, cap * sizeof(*c->ids));
            if (!p) {
                return XXSYM_E_OUT_OF_MEMORY;
            }
            c->ids = (xxsym_symbol_id *)p;
            c->capacity = cap;
        }
        c->ids[c->count++] = s->id;
    }
    ++c->counts->symbols;
    if (s->kind & XXSYM_SYM_FUNCTION) {
        ++c->counts->functions;
    }
    if (s->kind & (XXSYM_SYM_DATA | XXSYM_SYM_TLS)) {
        ++c->counts->data;
    }
    if (s->kind & (XXSYM_SYM_PUBLIC | XXSYM_SYM_EXPORT)) {
        ++c->counts->publics;
    }
    if (s->kind & XXSYM_SYM_THUNK) {
        ++c->counts->thunks;
    }
    if (c->symbol) {
        status = c->symbol(c->user, s);
    }
    return status;
}
xxsym_status xxsym_adapter_analyze(xxsym_module *m, const xxsym_query_filter *filter, xxsym_symbol_fn symbol, xxsym_function_fn function,
                                   void *user, xxsym_analysis_counts *counts)
{
    analysis_context c;
    xxsym_status status;
    size_t i;
    if (!m || !counts) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    memset(counts, 0, sizeof(*counts));
    memset(&c, 0, sizeof(c));
    c.symbol = symbol;
    c.want_functions = function != NULL;
    c.user = user;
    c.counts = counts;
    status = xxsym_module_enum_symbols(m, filter, analyze_symbol, &c);
    for (i = 0; status == XXSYM_OK && function && i < c.count; ++i) {
        xxsym_func_info f;
        if (filter && filter->cancel && filter->cancel(filter->user)) {
            status = XXSYM_E_CANCELLED;
            break;
        }
        status = xxsym_module_get_func_by_id(m, c.ids[i], &f);
        if (status == XXSYM_E_NOT_FOUND || status == XXSYM_E_NOT_IMPLEMENTED) {
            status = XXSYM_OK;
            continue;
        }
        if (status == XXSYM_OK) {
            status = function(user, &f);
        }
        if (status == XXSYM_E_END) {
            status = XXSYM_OK;
            break;
        }
    }
    xx_mem_free(c.ids);
    return status;
}
/* MIPS psABI register sets: o32/o64 pass four integer arguments (a0-a3) and
 * FP arguments in f12/f14; n32/n64 pass eight (a0-a7) and f12-f19; EABI
 * passes eight integer and eight FP arguments (f12-f19 with 64-bit FPRs,
 * even f12-f18 with 32-bit FPRs). Returns use v0/v1 and f0/f2. */
xxsym_status xxsym_adapter_cc_registers(xxsym_machine machine, xxsym_calling_convention cc, uint32_t set,
                                        xxsym_reg_desc *out, size_t capacity, size_t *count)
{
    xxsym_reg_desc regs[8];
    size_t n = 0;
    size_t i;
    unsigned width;
    bool four;
    if (!count || (!out && capacity) || set > XXSYM_CC_REGS_FP_RETURN) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    *count = 0;
    if (cc != XXSYM_CC_MIPS_O32 && cc != XXSYM_CC_MIPS_N32 && cc != XXSYM_CC_MIPS_N64 &&
        cc != XXSYM_CC_MIPS_O64 && cc != XXSYM_CC_MIPS_EABI) {
        return XXSYM_E_UNSUPPORTED;
    }
    if ((machine != XXSYM_MACHINE_MIPS32 && machine != XXSYM_MACHINE_MIPS64) ||
        (cc == XXSYM_CC_MIPS_O32 && machine != XXSYM_MACHINE_MIPS32) ||
        ((cc == XXSYM_CC_MIPS_N32 || cc == XXSYM_CC_MIPS_N64 || cc == XXSYM_CC_MIPS_O64) && machine != XXSYM_MACHINE_MIPS64)) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    width = machine == XXSYM_MACHINE_MIPS32 ? 32u : 64u;
    four = cc == XXSYM_CC_MIPS_O32 || cc == XXSYM_CC_MIPS_O64;
    for (i = 0; i < 8; ++i) {
        regs[i].bit_offset = 0;
        regs[i].bit_width = (uint16_t)width;
    }
    switch (set) {
    case XXSYM_CC_REGS_INT_ARGS:
        n = four ? 4u : 8u;
        for (i = 0; i < n; ++i) {
            regs[i].reg = (xxsym_reg)(XXSYM_REG_MIPS_R4 + i);
        }
        break;
    case XXSYM_CC_REGS_INT_RETURN:
        n = 2;
        regs[0].reg = XXSYM_REG_MIPS_R2;
        regs[1].reg = XXSYM_REG_MIPS_R3;
        break;
    case XXSYM_CC_REGS_FP_ARGS:
        if (four || (cc == XXSYM_CC_MIPS_EABI && width == 32)) {
            n = four ? 2u : 4u;
            for (i = 0; i < n; ++i) {
                regs[i].reg = (xxsym_reg)(XXSYM_REG_MIPS_F12 + 2 * i);
            }
        } else {
            n = 8;
            for (i = 0; i < n; ++i) {
                regs[i].reg = (xxsym_reg)(XXSYM_REG_MIPS_F12 + i);
            }
        }
        break;
    default:
        n = 2;
        regs[0].reg = XXSYM_REG_MIPS_F0;
        regs[1].reg = XXSYM_REG_MIPS_F2;
        break;
    }
    *count = n;
    if (!capacity) {
        return XXSYM_OK;
    }
    if (capacity < n) {
        return XXSYM_E_LIMIT;
    }
    memcpy(out, regs, n * sizeof(regs[0]));
    return XXSYM_OK;
}
