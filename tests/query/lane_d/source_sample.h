/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_SOURCE_SAMPLE_H
#define XXSYM_SOURCE_SAMPLE_H
#include <xxdecompiler/xxdecompiler_source.h>
#include <xxanalyze/xxanalyze.h>
#include "xxsymbols/xxsym_adapters.h"
#include <string.h>
/* Caller builds/finalizes a real xxdecompiler_type_graph and maintains an
 * explicit (source-tagged xxsym_type_id -> graph reference) map. */
typedef xxsym_status (*xxsym_sample_type_map)(void *, xxsym_type_id, const xxsym_ctype_type *, xxdecompiler_type_ref *);
/* Register locks require a proven instruction definition, not the beginning
 * of a location live range. Return UNAVAILABLE to omit an unproved lock. */
typedef xxsym_status (*xxsym_sample_definition)(void *, const xxsym_variable *, uint64_t *);
typedef struct xxsym_source_sample {
    xxdecompiler_source_function function;
    xxdecompiler_source_parameter parameters[64];
    xxdecompiler_source_local locals[64];
    xxdecompiler_source_global globals[64];
    xxdecompiler_source_register_lock locks[16];
} xxsym_source_sample;
static xxsym_status xxsym_sample_map_type(xxsym_function_view *view, xxsym_type_id id, xxsym_sample_type_map map, void *user,
                                          xxdecompiler_type_ref *ref)
{
    const xxsym_ctype_type *type = NULL;
    xxsym_status s;
    if (!id) {
        return XXSYM_E_UNAVAILABLE;
    }
    s = xxsym_function_view_type(view, id, &type);
    return s == XXSYM_OK ? map(user, id, type, ref) : s;
}
static xxsym_status xxsym_sample_source(xxsym_function_view *view, const xxsym_binding_context *ctx, xxsym_machine machine,
                                        const xxdecompiler_type_graph *graph, xxsym_sample_type_map map, xxsym_sample_definition definition,
                                        void *user, xxsym_source_sample *out)
{
    const xxsym_func_info *info;
    uint64_t address;
    size_t i;
    xxsym_status s;
    if (!view || !ctx || !graph || !map || !out) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    s = xxsym_function_view_info(view, &info, &address);
    if (s != XXSYM_OK) {
        return s;
    }
    if (info->variable_count > 64) {
        return XXSYM_E_LIMIT;
    }
    if (machine != XXSYM_MACHINE_X64) {
        return XXSYM_E_UNSUPPORTED;
    }
    out->function.family = XXDECOMPILER_FAMILY_X86;
    out->function.mode = XXDECOMPILER_X86_64;
    out->function.address = address;
    out->function.name = info->symbol.name;
    out->function.types = graph;
    out->function.dialect = XXDECOMPILER_SOURCE_DISPLAY;
    if (info->calling_convention == XXSYM_CC_WIN64) {
        out->function.abi = XXDECOMPILER_SOURCE_ABI_X64_WINDOWS;
    } else if (info->calling_convention == XXSYM_CC_SYSV_AMD64) {
        out->function.abi = XXDECOMPILER_SOURCE_ABI_X64_SYSV;
    } else {
        return XXSYM_E_UNSUPPORTED;
    }
    s = xxsym_sample_map_type(view, info->return_type_id, map, user, &out->function.return_type.type_ref);
    if (s != XXSYM_OK) {
        return s;
    }
    out->function.parameters = out->parameters;
    out->function.locals = out->locals;
    out->function.globals = out->globals;
    out->function.register_locks = out->locks;
    for (i = 0; i < info->variable_count; ++i) {
        xxsym_variable_binding b;
        xxdecompiler_type_ref ref;
        const xxsym_variable *var;
        s = xxsym_function_view_variable(view, i, ctx, &b);
        if (s == XXSYM_E_UNAVAILABLE) {
            if (info->variables[i].kind == XXSYM_VAR_PARAM && !info->variables[i].is_home_copy) {
                return s;
            }
            continue;
        }
        if (s != XXSYM_OK) {
            return s;
        }
        var = b.variable;
        s = xxsym_sample_map_type(view, var->type_id, map, user, &ref);
        if (s != XXSYM_OK) {
            return s;
        }
        if (var->kind == XXSYM_VAR_PARAM) {
            xxdecompiler_source_parameter *param = out->parameters + out->function.parameter_count;
            /* Parameter indexes must be contiguous and in declaration order. */
            if (var->parameter_index != out->function.parameter_count) {
                return XXSYM_E_UNSUPPORTED;
            }
            if (b.has_register && b.register_index != 4) {
                param->register_index = b.register_index;
            } else if (b.has_stack_offset && b.stack_offset >= 8 && b.stack_offset <= 128 && (b.stack_offset - 8) % 8 == 0) {
                param->register_index = XXDECOMPILER_SOURCE_X64_STACK0 + (unsigned)((b.stack_offset - 8) / 8);
            } else {
                return XXSYM_E_UNSUPPORTED;
            }
            param->type.type_ref = ref;
            param->name = var->name;
            ++out->function.parameter_count;
        } else if (var->kind == XXSYM_VAR_LOCAL && b.has_stack_offset) {
            xxdecompiler_source_local *local = out->locals + out->function.local_count++;
            local->stack_offset = b.stack_offset;
            local->type_ref = ref;
            local->name = var->name;
        } else if (var->kind == XXSYM_VAR_STATIC && b.has_address) {
            xxdecompiler_source_global *global = out->globals + out->function.global_count++;
            global->address = b.address;
            global->type_ref = ref;
            global->name = var->name;
            global->function_scope = true;
        } else if (var->kind == XXSYM_VAR_LOCAL && b.has_register && definition) {
            xxdecompiler_source_register_lock *lock;
            if (b.register_index >= 16 || out->function.register_lock_count >= 16) {
                return XXSYM_E_UNSUPPORTED;
            }
            lock = out->locks + out->function.register_lock_count;
            s = definition(user, var, &lock->address);
            if (s == XXSYM_E_UNAVAILABLE) {
                continue;
            }
            if (s != XXSYM_OK) {
                return s;
            }
            lock->register_index = b.register_index;
            lock->type_ref = ref;
            lock->name = var->name;
            ++out->function.register_lock_count;
        } else {
            return XXSYM_E_UNSUPPORTED;
        }
    }
    return XXSYM_OK;
}
static xxsym_status xxsym_sample_callee(xxsym_function_view *view, uint64_t address, xxdecompiler_source_callee *out)
{
    xxsym_func_info info;
    xxsym_status s = xxsym_function_view_callee(view, address, &info);
    if (s != XXSYM_OK || !out) {
        return s == XXSYM_OK ? XXSYM_E_INVALID_ARGUMENT : s;
    }
    memset(out, 0, sizeof(*out));
    out->address = address;
    out->name = info.symbol.name;
    out->does_not_return = (info.flags & XXSYM_FUNC_NORETURN) != 0;
    out->variadic = (info.flags & XXSYM_FUNC_VARIADIC) != 0;
    out->memory_effects = XXDECOMPILER_SOURCE_MEMORY_UNKNOWN;
    /* Caller supplies translated signature and target ABI caller-saved mask
     * before passing this descriptor to the decompiler. */
    return XXSYM_OK;
}
static xxsym_status xxsym_sample_analyzer(xxsym_module *module, xxanalyze_summary *summary)
{
    xxsym_analysis_counts counts;
    xxsym_status s;
    if (!summary) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    s = xxsym_adapter_analyze(module, NULL, NULL, NULL, NULL, &counts);
    if (s == XXSYM_OK) {
        summary->symbols = counts.symbols;
        summary->functions = counts.functions;
    }
    return s;
}
#endif
