/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Inline frames, entry values and typed DWARF expressions against a running
 * optimized fixture (tests/query/inline_fixture.c): every report of the
 * fixture carries the true values, which are compared with what the debug
 * information yields for the reporting frame's real registers and memory.
 *   live <fixture.dll>      in-process checks (PDB or DWARF, decided by the file)
 *   dbghelp <fixture.dll>   PDB: inline traces, lines and locals against DbgHelp
 *   dump <fixture.dll>      per-address inline stacks and instances, for the
 *                           binutils comparison in inline_oracle.py
 *   split <plain.dll> <split.dll>  the same code with split DWARF (.dwo): equal
 *                           frames, instances and variables, and DW_OP_addrx /
 *                           DW_OP_constx against the .debug_addr bytes
 *   provider                provider table versions: an older table that only
 *                           has the plain inline stack, and a current one */
#include "xxsymbols/xxsym_query.h"
#include "../../src/query/xxsym_query_backend.h"
#include "../../src/query/dwarf/xxsym_dwarf_expr_private.h"
#include "xxfclib/formats/executable/dwarf/xx_dwarf.h"
#include "xxfclib/io/xx_io.h"
#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)
#define EXPECT(x) do { if (!(x)) { fprintf(stderr, "line %d: %s (%s phase %d)\n", __LINE__, #x, name, phase); state->failed++; } } while (0)

typedef void (*inspector)(const char *, int, int, long long, long long, long long);

typedef struct test_state
{
    xxsym_space *space;
    xxsym_module *module;
    uint64_t base;
    bool dwarf;
    CONTEXT frame;  /* the fixture frame that called inspect */
    CONTEXT caller; /* the frame that called it */
    uint64_t entry[4]; /* rcx, rdx, r8, r9 on entry of the reporting function */
    bool has_entry;
    long long truth[3];
    unsigned failed;
    size_t reports, inline_reports, frames, by_id, step_outs, own_views;
    size_t values_ok, values_unavailable;
    size_t entry_plain_ok, entry_plain_unavailable, entry_callback_ok, entry_caller_ok, entry_caller_unavailable;
    size_t entry_only, entry_checks, entry_fallthrough_ok, multi_range;
    size_t typed_ok, typed_unavailable, typed_convert, context_checks, synthetic, nesting_checks;
    const char *path;
    uint64_t die_real;
    uint32_t pending_mid_line;
    xxsym_symbol_id first_mid, first_mid_origin, first_mid_symbol;
    uint32_t first_mid_line;
    size_t distinct_instances;
    int typed_value;
    unsigned char typed_narrow;
    /* CU-relative DIE offsets for the synthetic expressions (DWARF only) */
    uint64_t die_int, die_unsigned, die_double, die_long_long, die_anchor, die_anchor_info;
    bool has_dies;
} test_state;

/* Test-only bridge to the fixture's callback; the library has no global state. */
static test_state *active;

static xxsym_status read_memory(void *user, uint64_t address, void *bytes, size_t count)
{
    SIZE_T got;
    (void)user;
    return ReadProcessMemory(GetCurrentProcess(), (const void *)(uintptr_t)address, bytes, count, &got) && got == count
               ? XXSYM_OK : XXSYM_E_UNAVAILABLE;
}

static xxsym_status put_register(uint64_t value, xxsym_reg_desc reg, void *bytes, size_t count)
{
    size_t i;
    if (count > 8 || reg.bit_offset >= 64)
        return XXSYM_E_UNAVAILABLE;
    value >>= reg.bit_offset;
    for (i = 0; i < count; ++i)
    {
        ((unsigned char *)bytes)[i] = (unsigned char)value;
        value >>= 8;
    }
    return XXSYM_OK;
}

/* Only registers that survive the call to inspect are known for a frame. */
static xxsym_status context_register(const CONTEXT *context, xxsym_reg_desc reg, void *bytes, size_t count)
{
    uint64_t value;
    switch (reg.reg)
    {
    case XXSYM_REG_X86_RSP: value = context->Rsp; break;
    case XXSYM_REG_X86_RBP: value = context->Rbp; break;
    case XXSYM_REG_X86_RBX: value = context->Rbx; break;
    case XXSYM_REG_X86_RSI: value = context->Rsi; break;
    case XXSYM_REG_X86_RDI: value = context->Rdi; break;
    case XXSYM_REG_X86_R12: value = context->R12; break;
    case XXSYM_REG_X86_R13: value = context->R13; break;
    case XXSYM_REG_X86_R14: value = context->R14; break;
    case XXSYM_REG_X86_R15: value = context->R15; break;
    default: return XXSYM_E_UNAVAILABLE;
    }
    return put_register(value, reg, bytes, count);
}

static xxsym_status frame_register(void *user, xxsym_reg_desc reg, void *bytes, size_t count)
{
    return context_register(&((test_state *)user)->frame, reg, bytes, count);
}

static xxsym_status caller_register(void *user, xxsym_reg_desc reg, void *bytes, size_t count)
{
    return context_register(&((test_state *)user)->caller, reg, bytes, count);
}

static xxsym_status entry_register(void *user, xxsym_reg_desc reg, void *bytes, size_t count)
{
    const test_state *state = user;
    if (!state->has_entry)
        return XXSYM_E_UNAVAILABLE;
    switch (reg.reg)
    {
    case XXSYM_REG_X86_RCX: return put_register(state->entry[0], reg, bytes, count);
    case XXSYM_REG_X86_RDX: return put_register(state->entry[1], reg, bytes, count);
    case XXSYM_REG_X86_R8: return put_register(state->entry[2], reg, bytes, count);
    case XXSYM_REG_X86_R9: return put_register(state->entry[3], reg, bytes, count);
    default: return XXSYM_E_UNAVAILABLE;
    }
}

static xxsym_status unknown_register(void *user, xxsym_reg_desc reg, void *bytes, size_t count)
{
    (void)user; (void)reg; (void)bytes; (void)count;
    return XXSYM_E_UNAVAILABLE;
}

static xxsym_status failing_register(void *user, xxsym_reg_desc reg, void *bytes, size_t count)
{
    (void)user; (void)reg; (void)bytes; (void)count;
    return XXSYM_E_IO;
}

static void eval_setup(test_state *state, xxsym_eval_context *eval)
{
    memset(eval, 0, sizeof(*eval));
    eval->struct_size = sizeof(*eval);
    eval->pc_rva = state->frame.Rip - state->base - 1;
    eval->load_base = state->base;
    eval->read_register = frame_register;
    eval->read_memory = read_memory;
    eval->user = state;
}

static const xxsym_variable *find_variable(const xxsym_func_info *function, const char *name)
{
    size_t i;
    for (i = 0; i < function->variable_count; ++i)
        if (function->variables[i].name && !strcmp(function->variables[i].name, name))
            return &function->variables[i];
    return NULL;
}

static const xxsym_location *live_location(const xxsym_variable *variable, uint64_t pc)
{
    const xxsym_location *chosen = NULL, *fallback = NULL;
    size_t i;
    for (i = 0; i < variable->locations.count; ++i)
    {
        const xxsym_loc_range *r = &variable->locations.items[i];
        if (!r->has_range)
            fallback = &r->location;
        else if (pc >= r->range.start_rva && pc < r->range.end_rva)
            chosen = &r->location;
    }
    return chosen ? chosen : fallback;
}

static bool has_opcode(const xxsym_location *location, unsigned char first, unsigned char second)
{
    size_t i;
    if (!location || location->kind != XXSYM_LOC_DWARF_EXPR)
        return false;
    for (i = 0; i < location->byte_count; ++i)
        if (location->bytes[i] == first || location->bytes[i] == second)
            return true;
    return false;
}

static xxsym_status result_bits(test_state *state, const xxsym_eval_result *result, size_t size, uint64_t *bits)
{
    unsigned char raw[8] = {0};
    xxsym_status status = XXSYM_OK;
    if (!size || size > 8)
        size = 4;
    if (result->kind == XXSYM_EVAL_ADDRESS)
        status = read_memory(state, result->address, raw, size);
    else if (result->byte_count)
        memcpy(raw, result->bytes, result->byte_count < size ? result->byte_count : size);
    else
        status = XXSYM_E_UNAVAILABLE;
    memcpy(bits, raw, sizeof(raw));
    return status;
}

/* OK with *equal set, UNAVAILABLE, or another status the caller reports. */
static xxsym_status evaluate(test_state *state, const xxsym_func_info *function, const xxsym_variable *variable,
                             const xxsym_eval_context *eval, uint64_t expected, bool *equal)
{
    xxsym_eval_result result = {0};
    uint64_t size = 0, bits = 0, mask;
    xxsym_status status = xxsym_eval_variable(state->module, function, variable, eval, &result);
    *equal = false;
    if (status == XXSYM_OK)
    {
        if (xxsym_module_type_size(state->module, variable->type_id, &size) != XXSYM_OK || !size || size > 8)
            size = 4;
        status = result_bits(state, &result, (size_t)size, &bits);
        mask = size == 8 ? UINT64_MAX : (UINT64_C(1) << (size * 8)) - 1;
        *equal = status == XXSYM_OK && (bits & mask) == (expected & mask);
        if (status == XXSYM_OK && !*equal)
            fprintf(stderr, "  %s: got %llx expected %llx (size %llu)\n", variable->name, (unsigned long long)(bits & mask),
                    (unsigned long long)(expected & mask), (unsigned long long)size);
    }
    xxsym_free(result.bytes);
    return status;
}

static void check_values(test_state *state, const char *name, int phase, const xxsym_func_info *function,
                         const char *const *names, const long long *values, const char *required)
{
    xxsym_eval_context eval;
    size_t i;
    eval_setup(state, &eval);
    for (i = 0; i < 3; ++i)
    {
        const xxsym_variable *variable = find_variable(function, names[i]);
        bool equal;
        xxsym_status status;
        if (!variable)
        {
            EXPECT(strcmp(names[i], required) != 0);
            continue;
        }
        status = evaluate(state, function, variable, &eval, (uint64_t)values[i], &equal);
        if (status == XXSYM_OK && equal)
            state->values_ok++;
        else if (status == XXSYM_E_UNAVAILABLE && strcmp(names[i], required))
            state->values_unavailable++;
        else
        {
            fprintf(stderr, "value %s.%s phase=%d status=%d\n", name, names[i], phase, status);
            state->failed++;
        }
    }
}

static void check_inline(test_state *state, const char *name, int phase, int call_line, long long a, long long b, long long c)
{
    static const char *const leaf_names[3] = {"leaf_x", "leaf_y", "leaf_local"};
    static const char *const mid_names[3] = {"mid_p", "mid_q", "mid_local"};
    static const char *const outer_names[3] = {"a", "b", "outer_local"};
    static const char *const split_names[3] = {"split_x", "split_x", "split_local"};
    static const char *const split_outer_names[3] = {"a", "split_outer", "split_outer"};
    bool split = !strcmp(name, "inl_split") || !strcmp(name, "inline_split");
    const char *const *names = !strcmp(name, "inl_leaf") ? leaf_names : !strcmp(name, "inl_mid") ? mid_names
                               : !strcmp(name, "inl_split") ? split_names : split ? split_outer_names : outer_names;
    size_t depth = names == leaf_names ? 2 : names == mid_names || names == split_names ? 1 : 0;
    long long values[3];
    xxsym_inline_frame_ex frames[8];
    xxsym_inline_frame_ex one;
    xxsym_inline_stack_ex stack = {0};
    xxsym_inline_stack_ex counted = {0};
    xxsym_inline_step_out out = {0};
    xxsym_mapping_info mapping;
    xxsym_func_info function, same, full;
    uint64_t pc = state->frame.Rip - state->base - 1;
    xxsym_status status;
    size_t i, j;
    values[0] = a;
    values[1] = names == split_names ? a : b;
    values[2] = names == split_outer_names ? b : c;
    memset(frames, 0xa5, sizeof(frames));
    stack.struct_size = sizeof(stack);
    stack.frame_struct_size = sizeof(frames[0]);
    stack.frames = frames;
    stack.capacity = 8;
    status = xxsym_space_get_inline_frames(state->space, state->frame.Rip, XXSYM_PC_RETURN_ADDRESS, &mapping, &stack);
    EXPECT(status == XXSYM_OK && stack.count == depth + 1 && mapping.module == state->module);
    if (status != XXSYM_OK || stack.count != depth + 1)
    {
        fprintf(stderr, "  status=%d count=%zu innermost=%s\n", status, stack.count,
                status == XXSYM_OK && stack.count ? frames[0].function_name : "?");
        return;
    }
    counted.struct_size = sizeof(counted);
    counted.frame_struct_size = sizeof(frames[0]);
    status = xxsym_module_get_inline_frames(state->module, pc + 1, XXSYM_PC_RETURN_ADDRESS, &counted);
    EXPECT(counted.count == stack.count && status == (stack.count ? XXSYM_E_BUFFER_TOO_SMALL : XXSYM_OK));
    EXPECT(!strcmp(frames[0].function_name, name));
    EXPECT(frames[0].line.line != 0);
    for (i = 0; i < stack.count; ++i)
    {
        const xxsym_inline_frame_ex *f = &frames[i];
        bool inside = false;
        state->frames++;
        EXPECT(f->struct_size == sizeof(*f) && f->depth == depth - i && f->inlined == (i < depth));
        EXPECT(f->inline_id != 0 && f->function_id == frames[stack.count - 1].inline_id);
        EXPECT(f->parent_id == (i + 1 < stack.count ? frames[i + 1].inline_id : 0));
        EXPECT(f->range_count != 0 && f->ranges != NULL);
        state->multi_range += f->inlined && f->range_count > 1;
        for (j = 0; j < f->range_count; ++j)
        {
            inside = inside || (pc >= f->ranges[j].start_rva && pc < f->ranges[j].end_rva);
            if (f->inlined)
            {
                EXPECT(f->ranges[j].start_rva < f->ranges[j].end_rva);
                EXPECT(!j || f->ranges[j - 1].end_rva < f->ranges[j].start_rva);
            }
        }
        EXPECT(inside);
        if (!f->inlined)
            continue;
        inside = false;
        for (j = 0; j < f->range_count; ++j)
            inside = inside || (f->entry_rva >= f->ranges[j].start_rva && f->entry_rva < f->ranges[j].end_rva);
        EXPECT(inside);
        EXPECT(f->origin_id != 0);
        memset(&one, 0xa5, sizeof(one));
        one.struct_size = sizeof(one);
        status = xxsym_module_get_inline_by_id(state->module, f->inline_id, &one);
        EXPECT(status == XXSYM_OK && one.struct_size == sizeof(one) && one.inline_id == f->inline_id &&
               one.symbol_id == f->symbol_id && one.origin_id == f->origin_id && one.function_id == f->function_id &&
               one.parent_id == f->parent_id && one.function_name == f->function_name && one.entry_rva == f->entry_rva &&
               one.ranges == f->ranges && one.range_count == f->range_count && one.depth == f->depth && one.inlined &&
               one.line.line == 0);
        if (state->dwarf)
            EXPECT(one.call_line.line == f->call_line.line);
        state->by_id++;
    }
    if (depth)
    {
        state->inline_reports++;
        EXPECT(frames[0].call_line.line == (uint32_t)call_line);
        /* The enclosing frames are executing the call they were inlined at. */
        EXPECT(frames[1].line.line == (uint32_t)call_line);
    }
    if (depth == 2)
        state->pending_mid_line = frames[1].call_line.line;
    if (depth == 1 && !split)
    {
        EXPECT(state->pending_mid_line == (uint32_t)call_line);
        if (!state->first_mid)
        {
            state->first_mid = frames[0].inline_id;
            state->first_mid_origin = frames[0].origin_id;
            state->first_mid_symbol = frames[0].symbol_id;
            state->first_mid_line = (uint32_t)call_line;
        }
        else if (state->first_mid_line != (uint32_t)call_line)
        {
            /* Two call sites of one function: distinct instances, one origin. */
            EXPECT(frames[0].inline_id != state->first_mid && frames[0].origin_id == state->first_mid_origin);
            if (!state->dwarf)
                EXPECT(frames[0].symbol_id == state->first_mid_symbol);
            state->distinct_instances++;
        }
    }
    out.struct_size = sizeof(out);
    status = xxsym_space_inline_step_out(state->space, state->frame.Rip, XXSYM_PC_RETURN_ADDRESS, NULL, &out);
    if (depth)
    {
        EXPECT(status == XXSYM_OK && out.struct_size == sizeof(out) && out.inline_id == frames[0].inline_id &&
               out.parent_id == frames[1].inline_id && out.ranges == frames[0].ranges &&
               out.range_count == frames[0].range_count && out.depth == depth && out.call_line.line == (uint32_t)call_line);
        state->step_outs++;
    }
    else
        EXPECT(status == XXSYM_E_NOT_FOUND);
    status = xxsym_module_get_frame_func(state->module, frames[0].inline_id, &function);
    EXPECT(status == XXSYM_OK);
    if (status != XXSYM_OK)
        return;
    EXPECT(function.symbol.id == frames[0].inline_id && function.scope_count >= 1 && function.scopes[0].parent_index == UINT32_MAX);
    status = xxsym_module_get_func_by_id(state->module, frames[stack.count - 1].inline_id, &full);
    /* The function's full list still holds the variables of every frame. */
    if (split)
        EXPECT(status == XXSYM_OK && find_variable(&full, "split_local") && find_variable(&full, "split_outer"));
    else
        EXPECT(status == XXSYM_OK && find_variable(&full, "leaf_local") && find_variable(&full, "mid_local") &&
               find_variable(&full, "outer_local"));
    if (depth)
    {
        status = xxsym_module_get_func_by_id(state->module, frames[0].inline_id, &same);
        EXPECT(status == XXSYM_OK && same.symbol.id == function.symbol.id && same.variables == function.variables &&
               same.variable_count == function.variable_count && same.scopes == function.scopes);
        EXPECT(!strcmp(function.symbol.name, name) && function.range_count == frames[0].range_count &&
               function.ranges == frames[0].ranges && function.entry_rva == frames[0].entry_rva);
        EXPECT(function.frame_base.count == full.frame_base.count && function.frame_base.items == full.frame_base.items);
    }
    /* A frame lists its own variables only. */
    for (i = 0; i < 3 && !split; ++i)
    {
        if (names != leaf_names)
            EXPECT(!find_variable(&function, leaf_names[i]));
        if (names != mid_names)
            EXPECT(!find_variable(&function, mid_names[i]));
        if (names != outer_names)
            EXPECT(!find_variable(&function, outer_names[i]));
    }
    if (split)
        EXPECT(!find_variable(&function, depth ? "split_outer" : "split_local"));
    for (i = 0; i < function.variable_count; ++i)
        EXPECT(function.variables[i].scope_index < function.scope_count);
    state->own_views++;
    check_values(state, name, phase, &function, names, values, names[2]);
}

static bool unwind_frame(const CONTEXT *from, CONTEXT *to)
{
    DWORD64 image;
    PVOID handler;
    DWORD64 establisher;
    PRUNTIME_FUNCTION entry = RtlLookupFunctionEntry(from->Rip - 1, &image, NULL);
    if (!entry)
        return false;
    *to = *from;
    RtlVirtualUnwind(UNW_FLAG_NHANDLER, image, from->Rip - 1, entry, to, &handler, &establisher, NULL);
    return true;
}

static void check_entry(test_state *state, const char *name, int phase, long long a, long long b, long long c)
{
    static const char *const names[3] = {"first", "second", "third"};
    xxsym_space_func_info function;
    xxsym_eval_context eval;
    xxsym_status status;
    size_t i;
    if (phase == 1)
    {
        state->truth[0] = a;
        state->truth[1] = b;
        state->truth[2] = c;
        state->entry[0] = (uint64_t)a;
        state->entry[1] = (uint64_t)b;
        state->entry[2] = (uint64_t)c;
        state->has_entry = true;
    }
    status = xxsym_space_get_func_at_ex(state->space, state->frame.Rip, XXSYM_PC_RETURN_ADDRESS, &function);
    EXPECT(status == XXSYM_OK && !strcmp(function.function.symbol.name, name));
    if (status != XXSYM_OK)
        return;
    EXPECT(unwind_frame(&state->frame, &state->caller));
    for (i = 0; i < 3; ++i)
    {
        const xxsym_variable *variable = find_variable(&function.function, names[i]);
        const xxsym_location *location;
        bool equal, plain, entry_based;
        if (!variable)
            continue;
        state->entry_checks++;
        eval_setup(state, &eval);
        location = live_location(variable, eval.pc_rva);
        entry_based = has_opcode(location, 0xa3, 0xf3);
        /* No entry state at all: an entry value is a documented UNAVAILABLE. */
        status = evaluate(state, &function.function, variable, &eval, (uint64_t)state->truth[i], &equal);
        plain = status == XXSYM_OK && equal;
        if (plain)
            state->entry_plain_ok++;
        else if (status == XXSYM_E_UNAVAILABLE)
            state->entry_plain_unavailable++;
        else
        {
            fprintf(stderr, "entry plain %s phase=%d status=%d\n", names[i], phase, status);
            state->failed++;
        }
        if (entry_based)
            EXPECT(status == XXSYM_E_UNAVAILABLE);
        if (!state->dwarf)
            continue;
        /* The register values on entry, from the debugger's own record. */
        eval.read_entry_register = entry_register;
        eval.entry_user = state;
        status = evaluate(state, &function.function, variable, &eval, (uint64_t)state->truth[i], &equal);
        if (status == XXSYM_OK && equal)
        {
            state->entry_callback_ok++;
            if (entry_based && !plain)
                state->entry_only++;
        }
        else if (status != XXSYM_E_UNAVAILABLE || entry_based)
        {
            fprintf(stderr, "entry callback %s phase=%d status=%d\n", names[i], phase, status);
            state->failed++;
        }
        /* No entry record: the caller's call-site parameters. */
        eval.read_entry_register = NULL;
        eval.entry_user = NULL;
        eval.has_caller = true;
        eval.caller_pc_rva = state->caller.Rip - state->base;
        eval.read_caller_register = caller_register;
        eval.caller_user = state;
        status = evaluate(state, &function.function, variable, &eval, (uint64_t)state->truth[i], &equal);
        if (status == XXSYM_OK && equal)
            state->entry_caller_ok++;
        else if (status == XXSYM_E_UNAVAILABLE)
            state->entry_caller_unavailable++;
        else
        {
            fprintf(stderr, "entry caller %s phase=%d status=%d\n", names[i], phase, status);
            state->failed++;
        }
        /* An entry callback that does not know the register falls through
         * to the call site; any other error of the callback is final. */
        eval.read_entry_register = unknown_register;
        if (evaluate(state, &function.function, variable, &eval, (uint64_t)state->truth[i], &equal) == XXSYM_OK && equal)
            state->entry_fallthrough_ok++;
        eval.read_entry_register = failing_register;
        if (entry_based)
            EXPECT(evaluate(state, &function.function, variable, &eval, (uint64_t)state->truth[i], &equal) == XXSYM_E_IO);
        /* A caller frame that is not the real caller has no such call site. */
        eval.read_entry_register = NULL;
        eval.caller_pc_rva = state->caller.Rip - state->base + 1;
        if (entry_based)
            EXPECT(evaluate(state, &function.function, variable, &eval, (uint64_t)state->truth[i], &equal) ==
                   XXSYM_E_UNAVAILABLE);
    }
}

static uint64_t double_bits(double value)
{
    uint64_t bits;
    memcpy(&bits, &value, sizeof(bits));
    return bits;
}

/* One expression built by the test, evaluated with a real unit context. */
static bool synthetic(test_state *state, const void *context, const xxsym_eval_context *eval, const unsigned char *bytes,
                      size_t size, bool stack_value, xxsym_status expected_status, size_t expected_size, uint64_t expected)
{
    xxsym_location_ex location = {0};
    xxsym_eval_result result = {0};
    uint64_t bits = 0;
    xxsym_status status;
    bool ok;
    location.struct_size = sizeof(location);
    location.location.struct_size = sizeof(location.location);
    location.location.kind = XXSYM_LOC_DWARF_EXPR;
    location.location.bytes = bytes;
    location.location.byte_count = size;
    location.location.address_size = 8;
    location.location.stack_value = stack_value;
    location.provider_context = context;
    status = xxsym_eval_location_ex(state->module, &location, eval, &result);
    ok = status == expected_status;
    if (ok && status == XXSYM_OK)
    {
        if (result.kind == XXSYM_EVAL_ADDRESS)
            bits = result.address;
        else
        {
            ok = result.byte_count == expected_size;
            memcpy(&bits, result.bytes, result.byte_count < 8 ? result.byte_count : 8);
        }
        ok = ok && bits == expected;
    }
    if (!ok)
        fprintf(stderr, "synthetic: status=%d bytes=%zu value=%llx expected status=%d size=%zu value=%llx\n", status,
                result.byte_count, (unsigned long long)bits, expected_status, expected_size, (unsigned long long)expected);
    xxsym_free(result.bytes);
    state->synthetic += ok;
    return ok;
}

static size_t put_uleb(unsigned char *bytes, uint64_t value)
{
    size_t n = 0;
    do
    {
        bytes[n] = (unsigned char)(value & 127);
        value >>= 7;
        if (value)
            bytes[n] |= 128;
        n++;
    } while (value);
    return n;
}

static void check_synthetic(test_state *state, const char *name, int phase, const xxsym_func_info *function,
                            const void *context, const xxsym_eval_context *base_eval)
{
    xxsym_eval_context eval = *base_eval;
    const xxsym_variable *anchor = find_variable(function, "anchor");
    xxsym_eval_result direct = {0};
    unsigned char e[64];
    size_t n;
    uint64_t frame_base = 0;
    double product = 10.0;
    if (!state->has_dies)
        return;
    EXPECT(xxsym_eval_frame_base(state->module, function, &eval, &frame_base) == XXSYM_OK);
    eval.frame_base = frame_base;
    eval.has_frame_base = true;
    /* const_type<int>(-5); convert<double>; stack_value */
    n = 0;
    e[n++] = 0xa4; n += put_uleb(e + n, state->die_int); e[n++] = 4;
    e[n++] = 0xfb; e[n++] = 0xff; e[n++] = 0xff; e[n++] = 0xff;
    e[n++] = 0xa8; n += put_uleb(e + n, state->die_double);
    EXPECT(synthetic(state, context, &eval, e, n, true, XXSYM_OK, 8, double_bits(-5.0)));
    /* const_type<double>(2.5); const_type<double>(4.0); mul; convert<int>; stack_value */
    n = 0;
    e[n++] = 0xa4; n += put_uleb(e + n, state->die_double); e[n++] = 8;
    { uint64_t bits = double_bits(2.5); memcpy(e + n, &bits, 8); n += 8; }
    e[n++] = 0xa4; n += put_uleb(e + n, state->die_double); e[n++] = 8;
    { uint64_t bits = double_bits(4.0); memcpy(e + n, &bits, 8); n += 8; }
    e[n++] = 0x1e;
    e[n++] = 0xa8; n += put_uleb(e + n, state->die_int);
    EXPECT(synthetic(state, context, &eval, e, n, true, XXSYM_OK, 4, (uint64_t)product));
    /* the same with the GNU operators */
    n = 0;
    e[n++] = 0xf4; n += put_uleb(e + n, state->die_int); e[n++] = 4;
    e[n++] = 0x07; e[n++] = 0; e[n++] = 0; e[n++] = 0;
    e[n++] = 0xf7; n += put_uleb(e + n, state->die_double);
    EXPECT(synthetic(state, context, &eval, e, n, true, XXSYM_OK, 8, double_bits(7.0)));
    /* const_type<int>(-1); reinterpret<unsigned int>; convert<long long>; stack_value */
    n = 0;
    e[n++] = 0xa4; n += put_uleb(e + n, state->die_int); e[n++] = 4;
    e[n++] = 0xff; e[n++] = 0xff; e[n++] = 0xff; e[n++] = 0xff;
    e[n++] = 0xa9; n += put_uleb(e + n, state->die_unsigned);
    e[n++] = 0xa8; n += put_uleb(e + n, state->die_long_long);
    EXPECT(synthetic(state, context, &eval, e, n, true, XXSYM_OK, 8, UINT64_C(0xffffffff)));
    /* const_type<int>(-7); const_type<int>(2); div; convert<generic>; stack_value: signed typed division */
    n = 0;
    e[n++] = 0xa4; n += put_uleb(e + n, state->die_int); e[n++] = 4;
    e[n++] = 0xf9; e[n++] = 0xff; e[n++] = 0xff; e[n++] = 0xff;
    e[n++] = 0xa4; n += put_uleb(e + n, state->die_int); e[n++] = 4;
    e[n++] = 0x02; e[n++] = 0; e[n++] = 0; e[n++] = 0;
    e[n++] = 0x1b;
    e[n++] = 0xa8; e[n++] = 0;
    EXPECT(synthetic(state, context, &eval, e, n, true, XXSYM_OK, 8, (uint64_t)(int64_t)-3));
    /* regval_type<rbx, long long>; stack_value */
    n = 0;
    e[n++] = 0xa5; e[n++] = 3; n += put_uleb(e + n, state->die_long_long);
    EXPECT(synthetic(state, context, &eval, e, n, true, XXSYM_OK, 8, state->frame.Rbx));
    /* regval_type<rbx, int>; convert<long long>: the low half, sign-extended */
    n = 0;
    e[n++] = 0xa5; e[n++] = 3; n += put_uleb(e + n, state->die_int);
    e[n++] = 0xa8; n += put_uleb(e + n, state->die_long_long);
    EXPECT(synthetic(state, context, &eval, e, n, true, XXSYM_OK, 8, (uint64_t)(int64_t)(int32_t)state->frame.Rbx));
    if (anchor && xxsym_eval_variable(state->module, function, anchor, &eval, &direct) == XXSYM_OK &&
        direct.kind == XXSYM_EVAL_ADDRESS)
    {
        /* call4 / call2 / call_ref of the variable's DIE: its own location */
        n = 0;
        e[n++] = 0x99;
        e[n++] = (unsigned char)state->die_anchor; e[n++] = (unsigned char)(state->die_anchor >> 8);
        e[n++] = (unsigned char)(state->die_anchor >> 16); e[n++] = (unsigned char)(state->die_anchor >> 24);
        EXPECT(synthetic(state, context, &eval, e, n, false, XXSYM_OK, 0, direct.address));
        if (state->die_anchor < 65536)
        {
            n = 0;
            e[n++] = 0x98; e[n++] = (unsigned char)state->die_anchor; e[n++] = (unsigned char)(state->die_anchor >> 8);
            EXPECT(synthetic(state, context, &eval, e, n, false, XXSYM_OK, 0, direct.address));
        }
        n = 0;
        e[n++] = 0x9a;
        e[n++] = (unsigned char)state->die_anchor_info; e[n++] = (unsigned char)(state->die_anchor_info >> 8);
        e[n++] = (unsigned char)(state->die_anchor_info >> 16); e[n++] = (unsigned char)(state->die_anchor_info >> 24);
        EXPECT(synthetic(state, context, &eval, e, n, false, XXSYM_OK, 0, direct.address));
        /* call4; deref_type<4, int>; convert<long long>; stack_value: the variable's value */
        n = 0;
        e[n++] = 0x99;
        e[n++] = (unsigned char)state->die_anchor; e[n++] = (unsigned char)(state->die_anchor >> 8);
        e[n++] = (unsigned char)(state->die_anchor >> 16); e[n++] = (unsigned char)(state->die_anchor >> 24);
        e[n++] = 0xa6; e[n++] = 4; n += put_uleb(e + n, state->die_int);
        e[n++] = 0xa8; n += put_uleb(e + n, state->die_long_long);
        EXPECT(synthetic(state, context, &eval, e, n, true, XXSYM_OK, 8, (uint64_t)(int64_t)state->typed_value));
    }
    else
        EXPECT(anchor == NULL);
    xxsym_free(direct.bytes);
    /* A base-type offset that is not a base type, and no .debug_addr in this image. */
    n = 0;
    e[n++] = 0xa4; n += put_uleb(e + n, state->die_anchor); e[n++] = 4;
    e[n++] = 0; e[n++] = 0; e[n++] = 0; e[n++] = 0;
    EXPECT(synthetic(state, context, &eval, e, n, true, XXSYM_E_BAD_FORMAT, 0, 0));
    n = 0;
    e[n++] = 0xa1; e[n++] = 0;
    EXPECT(synthetic(state, context, &eval, e, n, false, XXSYM_E_UNAVAILABLE, 0, 0));
    /* Without a context a typed operator cannot name its type. */
    n = 0;
    e[n++] = 0xa4; n += put_uleb(e + n, state->die_int); e[n++] = 4;
    e[n++] = 1; e[n++] = 0; e[n++] = 0; e[n++] = 0;
    EXPECT(synthetic(state, NULL, &eval, e, n, true, XXSYM_E_UNSUPPORTED, 0, 0));
    /* Operands of two different base types, and a typed address for deref_type. */
    n = 0;
    e[n++] = 0xa4; n += put_uleb(e + n, state->die_int); e[n++] = 4;
    e[n++] = 1; e[n++] = 0; e[n++] = 0; e[n++] = 0;
    e[n++] = 0xa4; n += put_uleb(e + n, state->die_unsigned); e[n++] = 4;
    e[n++] = 1; e[n++] = 0; e[n++] = 0; e[n++] = 0;
    e[n++] = 0x22;
    EXPECT(synthetic(state, context, &eval, e, n, true, XXSYM_E_BAD_FORMAT, 0, 0));
    n = 0;
    e[n++] = 0xa4; n += put_uleb(e + n, state->die_int); e[n++] = 4;
    e[n++] = 0x10; e[n++] = 0; e[n++] = 0; e[n++] = 0;
    e[n++] = 0xa4; n += put_uleb(e + n, state->die_unsigned); e[n++] = 4;
    e[n++] = 4; e[n++] = 0; e[n++] = 0; e[n++] = 0;
    e[n++] = 0x24; /* a shift count may have another integer type */
    EXPECT(synthetic(state, context, &eval, e, n, true, XXSYM_OK, 4, 0x100));
    n = 0;
    e[n++] = 0xa4; n += put_uleb(e + n, state->die_long_long); e[n++] = 8;
    memcpy(e + n, &frame_base, 8); n += 8;
    e[n++] = 0xa6; e[n++] = 4; n += put_uleb(e + n, state->die_int);
    EXPECT(synthetic(state, context, &eval, e, n, true, XXSYM_E_BAD_FORMAT, 0, 0));
    {
        /* Entry values nested in entry values: DW_OP_entry_value(... (DW_OP_reg2)).
         * A few levels evaluate; many levels end with LIMIT instead of
         * exhausting the C stack. */
        unsigned char nested[200];
        unsigned char next[200];
        size_t size = 1, level;
        nested[0] = 0x52;
        for (level = 1; level <= 60; ++level)
        {
            next[0] = 0xa3;
            next[1] = (unsigned char)size;
            memcpy(next + 2, nested, size);
            size += 2;
            memcpy(nested, next, size);
            if (level == 10)
                EXPECT(synthetic(state, NULL, &eval, nested, size, false, XXSYM_OK, 0, state->entry[0]));
            if (level == 16)
                EXPECT(synthetic(state, NULL, &eval, nested, size, false, XXSYM_OK, 0, state->entry[0]));
            if (level == 18 || level == 60)
                EXPECT(synthetic(state, NULL, &eval, nested, size, false, XXSYM_E_LIMIT, 0, 0));
        }
        state->nesting_checks += 4;
    }
    /* The generic type needs none: lit5; convert<generic>; lit3; plus; stack_value */
    n = 0;
    e[n++] = 0x35; e[n++] = 0xa8; e[n++] = 0; e[n++] = 0x33; e[n++] = 0x22;
    EXPECT(synthetic(state, NULL, &eval, e, n, true, XXSYM_OK, 8, 8));
}

static bool read_file(const char *, void **, size_t *);

/* A location that refers to itself: in a copy of the image the live
 * expression of "real" is overwritten with
 * DW_OP_entry_value(DW_OP_call2 <real>), so evaluating the variable enters
 * its own location through an entry-value block again and again. The answer
 * must be LIMIT, not a crash. */
static int self_reference(test_state *state, const xxsym_location *location, uint64_t pc_rva)
{
    void *bytes;
    size_t size, i, found = 0;
    xxsym_module_options options;
    xxsym_module *module = NULL;
    xxsym_symbol_info symbol;
    xxsym_func_info function;
    const xxsym_variable *variable;
    xxsym_eval_context eval = {0};
    xxsym_eval_result result = {0};
    xxsym_status status;
    CHECK(state->die_real && state->die_real < 65536 && location->byte_count >= 5 && location->byte_count <= 64);
    CHECK(read_file(state->path, &bytes, &size));
    for (i = 0; i + location->byte_count <= size; ++i)
    {
        unsigned char *at = (unsigned char *)bytes + i;
        if (memcmp(at, location->bytes, location->byte_count))
            continue;
        found++;
        memset(at, 0x96, location->byte_count); /* DW_OP_nop */
        at[0] = 0xa3;
        at[1] = 3;
        at[2] = 0x98;
        at[3] = (unsigned char)state->die_real;
        at[4] = (unsigned char)(state->die_real >> 8);
    }
    CHECK(found != 0);
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    CHECK(xxsym_module_open_memory("self-reference", bytes, size, &options, &module) == XXSYM_OK);
    CHECK(xxsym_module_resolve_name(module, "typed_values", 0, &symbol) == XXSYM_OK);
    CHECK(xxsym_module_get_func_by_id(module, symbol.id, &function) == XXSYM_OK);
    variable = find_variable(&function, "real");
    CHECK(variable != NULL);
    eval.struct_size = sizeof(eval);
    eval.pc_rva = pc_rva;
    eval.read_entry_register = unknown_register;
    eval.read_register = unknown_register;
    status = xxsym_eval_variable(module, &function, variable, &eval, &result);
    xxsym_free(result.bytes);
    if (status != XXSYM_E_LIMIT)
        fprintf(stderr, "self reference: status %d\n", status);
    CHECK(status == XXSYM_E_LIMIT);
    /* Without entry registers the block is never entered. */
    eval.read_entry_register = NULL;
    CHECK(xxsym_eval_variable(module, &function, variable, &eval, &result) == XXSYM_E_UNAVAILABLE);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    free(bytes);
    state->nesting_checks++;
    return 0;
}

static void check_typed(test_state *state, const char *name, int phase)
{
    static const char *const names[7] = {"value", "narrow", "wide", "masked", "real", "small", "anchor"};
    uint64_t expected[7];
    xxsym_space_func_info function;
    xxsym_eval_context eval;
    xxsym_status status;
    size_t i;
    int v = state->typed_value;
    unsigned char narrow = state->typed_narrow;
    expected[0] = (uint64_t)(int64_t)v;
    expected[1] = narrow;
    expected[2] = (uint64_t)((long long)v * 3);
    expected[3] = (uint64_t)narrow + 1000u;
    expected[4] = double_bits((double)v);
    expected[5] = (uint64_t)(int64_t)(short)(v + narrow);
    expected[6] = (uint64_t)(int64_t)v;
    state->entry[0] = (uint64_t)(int64_t)v;
    state->entry[1] = narrow;
    state->has_entry = true;
    status = xxsym_space_get_func_at_ex(state->space, state->frame.Rip, XXSYM_PC_RETURN_ADDRESS, &function);
    EXPECT(status == XXSYM_OK && !strcmp(function.function.symbol.name, name));
    if (status != XXSYM_OK)
        return;
    eval_setup(state, &eval);
    if (state->dwarf)
    {
        eval.read_entry_register = entry_register;
        eval.entry_user = state;
    }
    for (i = 0; i < 7; ++i)
    {
        const xxsym_variable *variable = find_variable(&function.function, names[i]);
        const xxsym_location *location;
        bool equal;
        if (!variable)
            continue;
        location = live_location(variable, eval.pc_rva);
        status = evaluate(state, &function.function, variable, &eval, expected[i], &equal);
        if (status == XXSYM_OK && equal)
        {
            state->typed_ok++;
            if (has_opcode(location, 0xa8, 0xf7))
            {
                /* DW_OP_convert through the unit's base types, three ways:
                 * found by the evaluator, passed explicitly, and withheld. */
                xxsym_location_ex extended = {0};
                xxsym_location_ex copied;
                xxsym_eval_result result = {0};
                xxsym_eval_context with_base = eval;
                unsigned char own[64];
                uint64_t bits = 0, frame_base = 0;
                state->typed_convert++;
                if (xxsym_eval_frame_base(state->module, &function.function, &eval, &frame_base) == XXSYM_OK)
                {
                    with_base.frame_base = frame_base;
                    with_base.has_frame_base = true;
                }
                extended.struct_size = sizeof(extended);
                EXPECT(xxsym_module_get_location_ex(state->module, location, &extended) == XXSYM_OK);
                EXPECT(extended.struct_size == sizeof(extended) && extended.provider_context != NULL &&
                       extended.source == XXSYM_SOURCE_DWARF && (extended.unit_version == 4 || extended.unit_version == 5) &&
                       extended.location.bytes == location->bytes);
                EXPECT(location->byte_count <= sizeof(own));
                if (extended.provider_context && location->byte_count <= sizeof(own))
                {
                    memcpy(own, location->bytes, location->byte_count);
                    copied = extended;
                    copied.location.bytes = own;
                    status = xxsym_eval_location_ex(state->module, &copied, &with_base, &result);
                    EXPECT(status == XXSYM_OK && result_bits(state, &result, 8, &bits) == XXSYM_OK && bits == expected[i]);
                    xxsym_free(result.bytes);
                    memset(&result, 0, sizeof(result));
                    copied.provider_context = NULL;
                    status = xxsym_eval_location_ex(state->module, &copied, &with_base, &result);
                    EXPECT(status == XXSYM_E_UNSUPPORTED && !result.bytes);
                    copied.provider_context = &copied;
                    EXPECT(xxsym_eval_location_ex(state->module, &copied, &with_base, &result) == XXSYM_E_INVALID_ARGUMENT);
                    state->context_checks++;
                    if (phase == 1)
                    {
                        check_synthetic(state, name, phase, &function.function, extended.provider_context, &eval);
                        EXPECT(self_reference(state, location, eval.pc_rva) == 0);
                    }
                }
            }
        }
        else if (status == XXSYM_E_UNAVAILABLE)
            state->typed_unavailable++;
        else
        {
            fprintf(stderr, "typed %s phase=%d status=%d\n", names[i], phase, status);
            state->failed++;
        }
    }
}

static void inspect(const char *name, int phase, int call_line, long long a, long long b, long long c)
{
    test_state *state = active;
    CONTEXT context;
    RtlCaptureContext(&context);
    if (!unwind_frame(&context, &state->frame))
    {
        /* RtlCaptureContext's Rip is inside this function, not a return address. */
        DWORD64 image;
        PVOID handler;
        DWORD64 establisher;
        PRUNTIME_FUNCTION entry = RtlLookupFunctionEntry(context.Rip, &image, NULL);
        if (!entry)
        {
            state->failed++;
            return;
        }
        state->frame = context;
        RtlVirtualUnwind(UNW_FLAG_NHANDLER, image, context.Rip, entry, &state->frame, &handler, &establisher, NULL);
    }
    state->reports++;
    if (!strcmp(name, "inl_leaf") || !strcmp(name, "inl_mid") || !strcmp(name, "inline_outer") ||
        !strcmp(name, "inl_split") || !strcmp(name, "inline_split"))
        check_inline(state, name, phase, call_line, a, b, c);
    else if (!strcmp(name, "entry_callee"))
        check_entry(state, name, phase, a, b, c);
    else if (!strcmp(name, "typed_values"))
        check_typed(state, name, phase);
    else if (strcmp(name, "entry_caller"))
        state->failed++;
}

static bool read_file(const char *path, void **bytes, size_t *size)
{
    FILE *file = fopen(path, "rb");
    long length;
    *bytes = NULL;
    *size = 0;
    if (!file)
        return false;
    if (fseek(file, 0, SEEK_END) || (length = ftell(file)) <= 0 || fseek(file, 0, SEEK_SET))
    {
        fclose(file);
        return false;
    }
    *bytes = malloc((size_t)length);
    if (*bytes && fread(*bytes, 1, (size_t)length, file) == (size_t)length)
        *size = (size_t)length;
    fclose(file);
    return *size != 0;
}

/* CU-relative offsets of the base types and of the variable "anchor", read
 * with the DWARF reader directly so the synthetic expressions are independent
 * of the query provider. */
static void find_dies(test_state *state, const char *path)
{
    void *bytes;
    size_t size;
    xx_io_device *device;
    xx_dwarf *dwarf;
    if (!read_file(path, &bytes, &size))
        return;
    device = xx_io_mem_open_ro(bytes, size);
    dwarf = device ? xx_dwarf_open(device, NULL) : NULL;
    if (dwarf)
    {
        const xx_dwarf_die *type_int = xx_dwarf_find_die(dwarf, XX_DW_TAG_BASE_TYPE, "int", 0);
        const xx_dwarf_die *type_unsigned = xx_dwarf_find_die(dwarf, XX_DW_TAG_BASE_TYPE, "unsigned int", 0);
        const xx_dwarf_die *type_double = xx_dwarf_find_die(dwarf, XX_DW_TAG_BASE_TYPE, "double", 0);
        const xx_dwarf_die *type_long = xx_dwarf_find_die(dwarf, XX_DW_TAG_BASE_TYPE, "long long int", 0);
        const xx_dwarf_die *anchor = xx_dwarf_find_die(dwarf, XX_DW_TAG_VARIABLE, "anchor", 0);
        const xx_dwarf_die *real = xx_dwarf_find_die(dwarf, XX_DW_TAG_VARIABLE, "real", 0);
        if (type_int && type_unsigned && type_double && type_long && anchor && type_int->unit_index == anchor->unit_index &&
            type_unsigned->unit_index == anchor->unit_index && type_double->unit_index == anchor->unit_index &&
            type_long->unit_index == anchor->unit_index)
        {
            const xx_dwarf_unit *unit = xx_dwarf_get_unit(dwarf, anchor->unit_index);
            state->die_int = type_int->offset - unit->offset;
            state->die_unsigned = type_unsigned->offset - unit->offset;
            state->die_double = type_double->offset - unit->offset;
            state->die_long_long = type_long->offset - unit->offset;
            state->die_anchor = anchor->offset - unit->offset;
            state->die_anchor_info = anchor->offset;
            state->die_real = real && real->unit_index == anchor->unit_index ? real->offset - unit->offset : 0;
            state->has_dies = true;
        }
        xx_dwarf_free(dwarf);
    }
    if (device)
        xx_io_close(device);
    free(bytes);
}

static int load_fixture(test_state *state, const char *path, HMODULE *library)
{
    xxsym_module_options options;
    xxsym_mapping_info mapping;
    xxsym_module_info info;
    xxsym_mapping_id id;
    *library = LoadLibraryA(path);
    CHECK(*library != NULL);
    state->base = (uint64_t)(uintptr_t)*library;
    CHECK(xxsym_space_create(&state->space) == XXSYM_OK);
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK && options.abi_version == 3u);
    options.has_load_base = true;
    options.load_base = state->base;
    CHECK(xxsym_space_load_file(state->space, path, &options, &id) == XXSYM_OK);
    CHECK(xxsym_space_find_module(state->space, state->base, &mapping) == XXSYM_OK);
    state->module = mapping.module;
    CHECK(xxsym_module_get_info(state->module, &info) == XXSYM_OK);
    state->dwarf = (info.source_mask & XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF)) != 0;
    CHECK(state->dwarf || (info.source_mask & XXSYM_SOURCE_BIT(XXSYM_SOURCE_PDB)) != 0);
    return 0;
}

static int contract(test_state *state)
{
    xxsym_inline_frame_ex frames[2];
    xxsym_inline_stack_ex stack = {0};
    xxsym_inline_step_out out = {0};
    xxsym_inline_frame_ex one = {0};
    xxsym_func_info function;
    xxsym_symbol_info symbol;
    struct { xxsym_inline_frame_ex frame; uint64_t later[4]; } wide[4];
    xxsym_source source = state->dwarf ? XXSYM_SOURCE_DWARF : XXSYM_SOURCE_PDB;
    CHECK(xxsym_module_resolve_name(state->module, "inline_outer", 0, &symbol) == XXSYM_OK);
    /* Size negotiation: too small is rejected, a larger caller struct is zero-filled. */
    stack.struct_size = sizeof(stack) - 1;
    stack.frame_struct_size = sizeof(frames[0]);
    stack.frames = frames;
    stack.capacity = 2;
    CHECK(xxsym_module_get_inline_frames(state->module, symbol.rva, 0, &stack) == XXSYM_E_INVALID_ARGUMENT);
    stack.struct_size = sizeof(stack);
    stack.frame_struct_size = sizeof(frames[0]) - 1;
    CHECK(xxsym_module_get_inline_frames(state->module, symbol.rva, 0, &stack) == XXSYM_E_INVALID_ARGUMENT);
    stack.frame_struct_size = sizeof(frames[0]);
    stack.frames = NULL;
    CHECK(xxsym_module_get_inline_frames(state->module, symbol.rva, 0, &stack) == XXSYM_E_INVALID_ARGUMENT);
    stack.frames = frames;
    CHECK(xxsym_module_get_inline_frames(state->module, symbol.rva, 2, &stack) == XXSYM_E_INVALID_ARGUMENT);
    CHECK(xxsym_module_get_inline_frames(NULL, symbol.rva, 0, &stack) == XXSYM_E_INVALID_ARGUMENT);
    CHECK(xxsym_module_get_inline_frames(state->module, symbol.rva, 0, NULL) == XXSYM_E_INVALID_ARGUMENT);
    CHECK(xxsym_module_get_inline_frames(state->module, symbol.rva, 0, &stack) == XXSYM_OK && stack.count == 1 &&
          !frames[0].inlined && frames[0].inline_id == symbol.id && frames[0].depth == 0 && frames[0].parent_id == 0 &&
          frames[0].entry_rva == symbol.rva && frames[0].line.start_va == state->base + frames[0].line.range.start_rva);
    memset(wide, 0xa5, sizeof(wide));
    stack.frames = &wide[0].frame;
    stack.frame_struct_size = sizeof(wide[0]);
    stack.capacity = 4;
    CHECK(xxsym_module_get_inline_frames(state->module, symbol.rva, 0, &stack) == XXSYM_OK && stack.count == 1 &&
          wide[0].frame.struct_size == sizeof(xxsym_inline_frame_ex) && wide[0].frame.inline_id == symbol.id &&
          wide[0].later[0] == 0 && wide[0].later[3] == 0 && wide[1].later[0] == UINT64_C(0xa5a5a5a5a5a5a5a5));
    CHECK(xxsym_module_get_inline_frames(state->module, UINT64_C(0x7fffffff0000), 0, &stack) != XXSYM_OK);
    /* A stride that would misalign the elements is rejected. */
    stack.frame_struct_size = sizeof(wide[0]) + 1;
    CHECK(xxsym_module_get_inline_frames(state->module, symbol.rva, 0, &stack) == XXSYM_E_INVALID_ARGUMENT);
    stack.frame_struct_size = sizeof(wide[0]);
    {
        /* A caller built against a later, larger stack struct: the unknown
         * tail is zeroed and struct_size reports what was filled. */
        struct { xxsym_inline_stack_ex stack; uint64_t later[3]; } big;
        memset(&big, 0xa5, sizeof(big));
        big.stack.struct_size = sizeof(big);
        big.stack.frame_struct_size = sizeof(frames[0]);
        big.stack.frames = frames;
        big.stack.capacity = 2;
        CHECK(xxsym_module_get_inline_frames(state->module, symbol.rva, 0, &big.stack) == XXSYM_OK &&
              big.stack.count == 1 && big.stack.struct_size == sizeof(xxsym_inline_stack_ex) && big.later[0] == 0 &&
              big.later[1] == 0 && big.later[2] == 0);
    }
    out.struct_size = sizeof(out) - 1;
    CHECK(xxsym_module_inline_step_out(state->module, symbol.rva, 0, &out) == XXSYM_E_INVALID_ARGUMENT);
    out.struct_size = sizeof(out);
    CHECK(xxsym_module_inline_step_out(state->module, symbol.rva, 0, &out) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_inline_step_out(state->module, symbol.rva, 4, &out) == XXSYM_E_INVALID_ARGUMENT);
    one.struct_size = sizeof(one) - 1;
    CHECK(xxsym_module_get_inline_by_id(state->module, symbol.id, &one) == XXSYM_E_INVALID_ARGUMENT);
    one.struct_size = sizeof(one);
    CHECK(xxsym_module_get_inline_by_id(state->module, symbol.id, &one) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_get_inline_by_id(state->module, 0, &one) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_get_inline_by_id(state->module, XXSYM_MAKE_ID(source, UINT64_C(0x4000000000) + 0xffffff), &one) ==
          XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_get_inline_by_id(state->module, XXSYM_MAKE_ID(source, UINT64_C(0x20000000000000) + 0xfffff), &one) ==
          XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_get_func_by_id(state->module, XXSYM_MAKE_ID(source, UINT64_C(0x4000000000) + 0xffffff), &function) ==
          XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_get_frame_func(state->module, XXSYM_MAKE_ID(source, UINT64_C(0x20000000000000) + 0xfffff), &function) ==
          XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_get_frame_func(state->module, 0, &function) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_get_frame_func(state->module, symbol.id, &function) == XXSYM_OK && function.symbol.id == symbol.id);
    return 0;
}

static int live(const char *path)
{
    typedef int (*outer_fn)(int, int, inspector);
    typedef int (*caller_fn)(int, inspector);
    typedef int (*typed_fn)(int, unsigned char, inspector);
    test_state state = {0};
    HMODULE library;
    FARPROC address;
    outer_fn outer;
    caller_fn caller;
    typed_fn typed;
    if (load_fixture(&state, path, &library))
        return 1;
    state.path = path;
    if (state.dwarf)
        find_dies(&state, path);
    active = &state;
    CHECK(contract(&state) == 0);
    address = GetProcAddress(library, "inline_outer");
    CHECK(address != NULL);
    memcpy(&outer, &address, sizeof(outer));
    (void)outer(11, 7, inspect);
    (void)outer(-3, 1000, inspect);
    address = GetProcAddress(library, "inline_split");
    CHECK(address != NULL);
    memcpy(&caller, &address, sizeof(caller));
    (void)caller(5, inspect);
    (void)caller(424242, inspect); /* takes the cold path */
    state.has_entry = false;
    state.entry[3] = (uint64_t)(uintptr_t)inspect;
    address = GetProcAddress(library, "entry_caller");
    CHECK(address != NULL);
    memcpy(&caller, &address, sizeof(caller));
    (void)caller(9, inspect);
    (void)caller(-1234, inspect);
    address = GetProcAddress(library, "typed_values");
    CHECK(address != NULL);
    memcpy(&typed, &address, sizeof(typed));
    state.typed_value = 12345;
    state.typed_narrow = 200;
    state.entry[2] = (uint64_t)(uintptr_t)inspect;
    (void)typed(state.typed_value, state.typed_narrow, inspect);
    state.typed_value = -77;
    state.typed_narrow = 3;
    (void)typed(state.typed_value, state.typed_narrow, inspect);
    printf("INLINE_LIVE: kind=%s reports=%zu inline_reports=%zu frames=%zu by_id=%zu step_out=%zu own_views=%zu "
           "distinct_instances=%zu multi_range_frames=%zu values_ok=%zu values_unavailable=%zu\n",
           state.dwarf ? "dwarf" : "pdb", state.reports, state.inline_reports, state.frames, state.by_id, state.step_outs,
           state.own_views, state.distinct_instances, state.multi_range, state.values_ok, state.values_unavailable);
    printf("ENTRY_VALUES: checks=%zu plain_ok=%zu plain_unavailable=%zu callback_ok=%zu entry_only=%zu caller_ok=%zu "
           "caller_unavailable=%zu fallthrough_ok=%zu\n",
           state.entry_checks, state.entry_plain_ok, state.entry_plain_unavailable, state.entry_callback_ok, state.entry_only,
           state.entry_caller_ok, state.entry_caller_unavailable, state.entry_fallthrough_ok);
    printf("TYPED_VALUES: ok=%zu unavailable=%zu with_convert=%zu context_checks=%zu synthetic_ok=%zu nesting_checks=%zu\n",
           state.typed_ok, state.typed_unavailable, state.typed_convert, state.context_checks, state.synthetic,
           state.nesting_checks);
    CHECK(state.failed == 0);
    CHECK(state.reports == 2 * 8 + 2 + 4 + 2 * 8 + 2 * 2);
    CHECK(state.inline_reports == 2 * 6 + 1 + 3 && state.step_outs == state.inline_reports && state.distinct_instances != 0);
    CHECK(state.values_ok >= state.own_views);
    if (state.dwarf)
    {
        CHECK(state.has_dies);
        CHECK(state.entry_only != 0 && state.entry_callback_ok > state.entry_plain_ok);
        CHECK(state.entry_caller_ok > state.entry_plain_ok);
        CHECK(state.entry_fallthrough_ok == state.entry_caller_ok);
        CHECK(state.typed_convert != 0 && state.context_checks != 0 && state.synthetic >= 12);
        CHECK(state.nesting_checks >= 2 * 5);
        CHECK(state.multi_range != 0);
    }
    CHECK(xxsym_space_release(state.space) == XXSYM_OK);
    puts("INLINE_FRAMES_OK");
    return 0;
}

/* ---- DbgHelp comparison (PDB) --------------------------------------- */

typedef struct name_list
{
    char names[64][128];
    size_t count;
} name_list;

static BOOL CALLBACK local_cb(PSYMBOL_INFO symbol, ULONG size, void *user)
{
    name_list *list = user;
    (void)size;
    if ((symbol->Flags & (SYMFLAG_LOCAL | SYMFLAG_PARAMETER | SYMFLAG_REGREL | SYMFLAG_REGISTER | SYMFLAG_FRAMEREL)) &&
        list->count < 64)
    {
        strncpy(list->names[list->count], symbol->Name, sizeof(list->names[0]) - 1);
        list->names[list->count][sizeof(list->names[0]) - 1] = 0;
        list->count++;
    }
    return TRUE;
}

static int name_order(const void *a, const void *b)
{
    return strcmp(a, b);
}

static int dbghelp(const char *path)
{
    static const char *const functions[] = {"inline_outer", "inline_split", "entry_caller", "entry_callee", "typed_values"};
    test_state state = {0};
    HMODULE library;
    HANDLE process = GetCurrentProcess();
    xxsym_symbol_id seen[256];
    size_t seen_count = 0;
    size_t addresses = 0, stacks_equal = 0, inline_addresses = 0, frames = 0, names_equal = 0, lines = 0, lines_equal = 0;
    size_t local_sets = 0, local_sets_equal = 0, local_names = 0, depth_max = 0;
    size_t f, r;
    if (load_fixture(&state, path, &library))
        return 1;
    CHECK(!state.dwarf);
    SymSetOptions(SYMOPT_LOAD_LINES);
    CHECK(SymInitialize(process, NULL, FALSE));
    CHECK(SymLoadModuleEx(process, NULL, path, NULL, state.base, 0, NULL, 0) == state.base);
    {
        IMAGEHLP_MODULE64 loaded;
        memset(&loaded, 0, sizeof(loaded));
        loaded.SizeOfStruct = sizeof(loaded);
        CHECK(SymGetModuleInfo64(process, state.base, &loaded));
        printf("DBGHELP_MODULE: symtype=%d lines=%d pdb=%s\n", (int)loaded.SymType, (int)loaded.LineNumbers,
               loaded.LoadedPdbName);
        CHECK(loaded.SymType == SymPdb);
    }
    for (f = 0; f < sizeof(functions) / sizeof(functions[0]); ++f)
    {
        xxsym_symbol_info symbol;
        xxsym_func_info function;
        CHECK(xxsym_module_resolve_name(state.module, functions[f], 0, &symbol) == XXSYM_OK);
        CHECK(xxsym_module_get_func_by_id(state.module, symbol.id, &function) == XXSYM_OK && function.range_count);
        for (r = 0; r < function.range_count; ++r)
        {
            uint64_t rva;
            for (rva = function.ranges[r].start_rva; rva < function.ranges[r].end_rva; ++rva)
            {
                DWORD64 address = state.base + rva;
                DWORD count = SymAddrIncludeInlineTrace(process, address);
                DWORD context = 0, index = 0;
                xxsym_inline_frame_ex ours[16];
                xxsym_inline_stack_ex stack = {0};
                bool equal;
                DWORD k;
                stack.struct_size = sizeof(stack);
                stack.frame_struct_size = sizeof(ours[0]);
                stack.frames = ours;
                stack.capacity = 16;
                CHECK(xxsym_module_get_inline_frames(state.module, rva, 0, &stack) == XXSYM_OK && stack.count >= 1);
                addresses++;
                equal = stack.count - 1 == count;
                if (count)
                    CHECK(SymQueryInlineTrace(process, address, 0, address, address, &context, &index));
                inline_addresses += count != 0;
                if (count > depth_max)
                    depth_max = count;
                for (k = 0; equal && k < count; ++k)
                {
                    union { SYMBOL_INFO info; char bytes[sizeof(SYMBOL_INFO) + 512]; } raw;
                    IMAGEHLP_LINE64 line;
                    DWORD64 displacement = 0;
                    DWORD line_displacement = 0;
                    size_t s;
                    bool known = false;
                    memset(&raw, 0, sizeof(raw));
                    raw.info.SizeOfStruct = sizeof(SYMBOL_INFO);
                    raw.info.MaxNameLen = 512;
                    CHECK(SymFromInlineContext(process, address, context + k, &displacement, &raw.info));
                    frames++;
                    if (!strcmp(raw.info.Name, ours[k].function_name))
                        names_equal++;
                    else
                    {
                        fprintf(stderr, "name at %llx frame %lu: dbghelp %s ours %s\n", (unsigned long long)rva, k, raw.info.Name,
                                ours[k].function_name);
                        equal = false;
                    }
                    memset(&line, 0, sizeof(line));
                    line.SizeOfStruct = sizeof(line);
                    if (SymGetLineFromInlineContext(process, address, context + k, 0, &line_displacement, &line))
                    {
                        lines++;
                        if (line.LineNumber == ours[k].line.line)
                            lines_equal++;
                        else
                            fprintf(stderr, "line at %llx frame %lu (%s): dbghelp %lu ours %u\n", (unsigned long long)rva, k,
                                    raw.info.Name, line.LineNumber, ours[k].line.line);
                    }
                    for (s = 0; s < seen_count; ++s)
                        known = known || seen[s] == ours[k].inline_id;
                    if (!known && seen_count < 256)
                    {
                        /* Once per inline instance: the locals DbgHelp lists
                         * for that inline scope against the frame's own view. */
                        name_list theirs = {0};
                        name_list mine = {0};
                        xxsym_func_info view;
                        size_t v;
                        seen[seen_count++] = ours[k].inline_id;
                        CHECK(SymSetScopeFromInlineContext(process, address, context + k));
                        CHECK(SymEnumSymbols(process, 0, "*", local_cb, &theirs));
                        CHECK(xxsym_module_get_frame_func(state.module, ours[k].inline_id, &view) == XXSYM_OK);
                        for (v = 0; v < view.variable_count && mine.count < 64; ++v)
                        {
                            strncpy(mine.names[mine.count], view.variables[v].name, sizeof(mine.names[0]) - 1);
                            mine.count++;
                        }
                        qsort(theirs.names, theirs.count, sizeof(theirs.names[0]), name_order);
                        qsort(mine.names, mine.count, sizeof(mine.names[0]), name_order);
                        local_sets++;
                        local_names += theirs.count;
                        if (theirs.count == mine.count && !memcmp(theirs.names, mine.names, mine.count * sizeof(mine.names[0])))
                            local_sets_equal++;
                        else
                        {
                            fprintf(stderr, "locals of %s at %llx: dbghelp", ours[k].function_name, (unsigned long long)rva);
                            for (v = 0; v < theirs.count; ++v)
                                fprintf(stderr, " %s", theirs.names[v]);
                            fprintf(stderr, " | ours");
                            for (v = 0; v < mine.count; ++v)
                                fprintf(stderr, " %s", mine.names[v]);
                            fprintf(stderr, "\n");
                        }
                    }
                }
                if (equal)
                    stacks_equal++;
                else
                    fprintf(stderr, "stack at %llx: dbghelp %lu inline frames, ours %zu\n", (unsigned long long)rva, count,
                            stack.count - 1);
            }
        }
    }
    printf("DBGHELP_INLINE: addresses=%zu stacks_equal=%zu inline_addresses=%zu max_depth=%zu frames=%zu names_equal=%zu "
           "lines=%zu lines_equal=%zu instances=%zu local_sets_equal=%zu local_names=%zu\n",
           addresses, stacks_equal, inline_addresses, depth_max, frames, names_equal, lines, lines_equal, local_sets,
           local_sets_equal, local_names);
    CHECK(addresses != 0 && stacks_equal == addresses && inline_addresses != 0 && depth_max >= 2);
    CHECK(names_equal == frames && lines != 0 && lines_equal == lines);
    CHECK(local_sets != 0 && local_sets_equal == local_sets);
    SymCleanup(process);
    CHECK(xxsym_space_release(state.space) == XXSYM_OK);
    puts("DBGHELP_INLINE_OK");
    return 0;
}

/* ---- dump for the binutils comparison (DWARF) ----------------------- */

static int dump(const char *path)
{
    static const char *const functions[] = {"inline_outer", "inline_split", "entry_caller", "entry_callee", "typed_values"};
    xxsym_module_options options;
    xxsym_module *module = NULL;
    xxsym_module_info info;
    xxsym_symbol_id seen[256];
    size_t seen_count = 0;
    size_t f, r, i;
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    CHECK(xxsym_module_open_file(path, &options, &module) == XXSYM_OK);
    CHECK(xxsym_module_get_info(module, &info) == XXSYM_OK);
    for (f = 0; f < sizeof(functions) / sizeof(functions[0]); ++f)
    {
        xxsym_symbol_info symbol;
        xxsym_func_info function;
        CHECK(xxsym_module_resolve_name(module, functions[f], 0, &symbol) == XXSYM_OK);
        CHECK(xxsym_module_get_func_by_id(module, symbol.id, &function) == XXSYM_OK && function.range_count);
        for (r = 0; r < function.range_count; ++r)
        {
            uint64_t rva;
            for (rva = function.ranges[r].start_rva; rva < function.ranges[r].end_rva; ++rva)
            {
                xxsym_inline_frame_ex frames[16];
                xxsym_inline_stack_ex stack = {0};
                stack.struct_size = sizeof(stack);
                stack.frame_struct_size = sizeof(frames[0]);
                stack.frames = frames;
                stack.capacity = 16;
                CHECK(xxsym_module_get_inline_frames(module, rva, 0, &stack) == XXSYM_OK && stack.count >= 1);
                printf("A\t%llx", (unsigned long long)(info.preferred_base + rva));
                for (i = 0; i < stack.count; ++i)
                {
                    size_t s;
                    bool known = false;
                    printf("\t%s:%u:%llx", frames[i].function_name, frames[i].line.line,
                           (unsigned long long)XXSYM_ID_LOCAL(frames[i].inline_id));
                    for (s = 0; s < seen_count; ++s)
                        known = known || seen[s] == frames[i].inline_id;
                    if (frames[i].inlined && !known && seen_count < 256)
                        seen[seen_count++] = frames[i].inline_id;
                }
                printf("\n");
            }
        }
    }
    for (i = 0; i < seen_count; ++i)
    {
        xxsym_inline_frame_ex frame = {0};
        xxsym_func_info view;
        size_t j;
        frame.struct_size = sizeof(frame);
        CHECK(xxsym_module_get_inline_by_id(module, seen[i], &frame) == XXSYM_OK);
        CHECK(xxsym_module_get_frame_func(module, seen[i], &view) == XXSYM_OK);
        printf("I\t%llx\t%s\t%u\t%u\t%llx\t", (unsigned long long)XXSYM_ID_LOCAL(seen[i]), frame.function_name,
               frame.call_line.line, frame.call_line.column, (unsigned long long)(info.preferred_base + frame.entry_rva));
        for (j = 0; j < frame.range_count; ++j)
            printf("%s%llx-%llx", j ? "," : "", (unsigned long long)(info.preferred_base + frame.ranges[j].start_rva),
                   (unsigned long long)(info.preferred_base + frame.ranges[j].end_rva));
        printf("\t");
        for (j = 0; j < view.variable_count; ++j)
            printf("%s%s", j ? "," : "", view.variables[j].name);
        printf("\t%u\n", frame.depth);
    }
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

static int frames_at(xxsym_module *module, uint64_t rva, xxsym_inline_frame_ex *frames, size_t *count)
{
    xxsym_inline_stack_ex stack = {0};
    stack.struct_size = sizeof(stack);
    stack.frame_struct_size = sizeof(frames[0]);
    stack.frames = frames;
    stack.capacity = 16;
    CHECK(xxsym_module_get_inline_frames(module, rva, 0, &stack) == XXSYM_OK && stack.count >= 1);
    *count = stack.count;
    return 0;
}

static int same_frame(const xxsym_inline_frame_ex *a, const xxsym_inline_frame_ex *b, bool with_line)
{
    size_t j;
    CHECK(!strcmp(a->function_name, b->function_name) && a->depth == b->depth && a->inlined == b->inlined);
    CHECK(a->entry_rva == b->entry_rva && a->range_count == b->range_count);
    for (j = 0; j < a->range_count; ++j)
        CHECK(a->ranges[j].start_rva == b->ranges[j].start_rva && a->ranges[j].end_rva == b->ranges[j].end_rva);
    CHECK(a->call_line.line == b->call_line.line && a->call_line.column == b->call_line.column);
    CHECK((a->origin_id != 0) == (b->origin_id != 0) && (a->origin_function_id != 0) == (b->origin_function_id != 0));
    if (with_line)
        CHECK(a->line.line == b->line.line && a->line.range.start_rva == b->line.range.start_rva);
    return 0;
}

static xxsym_status zero_register(void *user, xxsym_reg_desc reg, void *bytes, size_t count)
{
    (void)user; (void)reg;
    memset(bytes, 0, count);
    return XXSYM_OK;
}

/* The parameter of addr_callee is known only through the call site in
 * addr_caller, whose value is the address of a global. Evaluating it many
 * times must not add to what the provider keeps for the module lifetime. */
static int call_site_cache(xxsym_module *module, const char *label)
{
    test_state state = {0};
    xxsym_module_info info;
    xxsym_symbol_info callee, caller, global;
    xxsym_func_info function, caller_function;
    const xxsym_variable *pointer;
    xxsym_eval_context eval = {0};
    void *provider = xxsym_query_native_state(module, XXSYM_SOURCE_DWARF);
    size_t contexts_first = 0, cached_first = 0, contexts_last = 0, cached_last = 0;
    uint64_t pc = 0, return_rva = 0, at;
    bool equal = false, found = false;
    size_t r, i;
    state.module = module;
    CHECK(provider != NULL);
    CHECK(xxsym_module_get_info(module, &info) == XXSYM_OK);
    CHECK(xxsym_module_resolve_name(module, "addr_callee", 0, &callee) == XXSYM_OK);
    CHECK(xxsym_module_resolve_name(module, "addr_caller", 0, &caller) == XXSYM_OK);
    CHECK(xxsym_module_resolve_name(module, "fixture_global", 0, &global) == XXSYM_OK);
    CHECK(xxsym_module_get_func_by_id(module, callee.id, &function) == XXSYM_OK);
    CHECK(xxsym_module_get_func_by_id(module, caller.id, &caller_function) == XXSYM_OK);
    pointer = find_variable(&function, "pointer");
    CHECK(pointer != NULL);
    for (r = 0; r < function.range_count && !found; ++r)
        for (at = function.ranges[r].end_rva; at > function.ranges[r].start_rva && !found; --at)
            if (has_opcode(live_location(pointer, at - 1), 0xa3, 0xf3))
            {
                pc = at - 1;
                found = true;
            }
    CHECK(found);
    eval.struct_size = sizeof(eval);
    eval.pc_rva = pc;
    eval.load_base = info.load_base + 0x20000; /* as if rebased */
    eval.address_size = 8;
    eval.has_caller = true;
    eval.read_caller_register = zero_register;
    found = false;
    for (r = 0; r < caller_function.range_count && !found; ++r)
        for (at = caller_function.ranges[r].start_rva; at <= caller_function.ranges[r].end_rva && !found; ++at)
        {
            eval.caller_pc_rva = at;
            if (evaluate(&state, &function, pointer, &eval, global.rva + eval.load_base, &equal) == XXSYM_OK)
            {
                return_rva = at;
                found = true;
            }
        }
    CHECK(found && equal);
    eval.caller_pc_rva = return_rva;
    xxsym_dw_expr_stats(provider, &contexts_first, &cached_first);
    for (i = 0; i < 2000; ++i)
        CHECK(evaluate(&state, &function, pointer, &eval, global.rva + eval.load_base, &equal) == XXSYM_OK && equal);
    xxsym_dw_expr_stats(provider, &contexts_last, &cached_last);
    printf("CALL_SITE_CACHE: %s evaluations=2000 contexts=%zu->%zu cached=%zu->%zu\n", label, contexts_first, contexts_last,
           cached_first, cached_last);
    CHECK(contexts_last == contexts_first && cached_last == cached_first && cached_first != 0);
    return 0;
}

static int split(const char *plain_path, const char *split_path)
{
    static const char *const functions[] = {"inline_outer", "inline_split", "entry_caller", "entry_callee", "typed_values"};
    xxsym_module_options options;
    xxsym_module *plain = NULL, *parts = NULL;
    xxsym_module_info info;
    xxsym_symbol_id seen[256];
    size_t seen_count = 0, addresses = 0, frames = 0, variables = 0, entries = 0, checked = 0;
    size_t f, r, i, j;
    test_state state = {0};
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    CHECK(xxsym_module_open_file(plain_path, &options, &plain) == XXSYM_OK);
    CHECK(xxsym_module_open_file(split_path, &options, &parts) == XXSYM_OK);
    CHECK(xxsym_module_get_info(parts, &info) == XXSYM_OK);
    for (f = 0; f < sizeof(functions) / sizeof(functions[0]); ++f)
    {
        xxsym_symbol_info symbol, other;
        xxsym_func_info function;
        CHECK(xxsym_module_resolve_name(plain, functions[f], 0, &symbol) == XXSYM_OK);
        CHECK(xxsym_module_resolve_name(parts, functions[f], 0, &other) == XXSYM_OK && other.rva == symbol.rva);
        CHECK(xxsym_module_get_func_by_id(plain, symbol.id, &function) == XXSYM_OK && function.range_count);
        for (r = 0; r < function.range_count; ++r)
        {
            uint64_t rva;
            for (rva = function.ranges[r].start_rva; rva < function.ranges[r].end_rva; ++rva)
            {
                xxsym_inline_frame_ex a[16], b[16];
                size_t count_a, count_b;
                CHECK(!frames_at(plain, rva, a, &count_a) && !frames_at(parts, rva, b, &count_b) && count_a == count_b);
                addresses++;
                for (i = 0; i < count_a; ++i)
                {
                    bool known = false;
                    CHECK(!same_frame(&a[i], &b[i], true));
                    frames++;
                    for (j = 0; j < seen_count; ++j)
                        known = known || seen[j] == b[i].inline_id;
                    if (b[i].inlined && !known && seen_count < 256)
                    {
                        xxsym_inline_frame_ex one_a = {0}, one_b = {0};
                        xxsym_func_info view_a, view_b;
                        seen[seen_count++] = b[i].inline_id;
                        /* The split unit is a separate reader: its ids carry its part. */
                        CHECK(XXSYM_ID_LOCAL(b[i].inline_id) >> 40 != 0 && XXSYM_ID_LOCAL(a[i].inline_id) >> 40 == 0);
                        one_a.struct_size = one_b.struct_size = sizeof(one_a);
                        CHECK(xxsym_module_get_inline_by_id(plain, a[i].inline_id, &one_a) == XXSYM_OK);
                        CHECK(xxsym_module_get_inline_by_id(parts, b[i].inline_id, &one_b) == XXSYM_OK);
                        CHECK(!same_frame(&one_a, &one_b, false) && one_b.inline_id == b[i].inline_id);
                        CHECK(xxsym_module_get_frame_func(plain, a[i].inline_id, &view_a) == XXSYM_OK);
                        CHECK(xxsym_module_get_func_by_id(parts, b[i].inline_id, &view_b) == XXSYM_OK);
                        CHECK(view_a.variable_count == view_b.variable_count && view_a.scope_count == view_b.scope_count);
                        for (j = 0; j < view_a.variable_count; ++j)
                        {
                            CHECK(!strcmp(view_a.variables[j].name, view_b.variables[j].name) &&
                                  view_a.variables[j].kind == view_b.variables[j].kind &&
                                  view_a.variables[j].locations.count == view_b.variables[j].locations.count &&
                                  view_a.variables[j].scope_index == view_b.variables[j].scope_index);
                            variables++;
                        }
                    }
                }
            }
        }
    }
    {
        /* Indexed addresses and constants, checked against the raw section. */
        xxsym_symbol_info symbol;
        xxsym_func_info function;
        const xxsym_variable *anchor;
        xxsym_location_ex extended = {0};
        xxsym_eval_context eval = {0};
        void *bytes;
        size_t size;
        xx_io_device *device;
        xx_dwarf *dwarf;
        const uint8_t *table;
        const xx_dwarf_unit *unit;
        uint64_t table_size = 0;
        CHECK(xxsym_module_resolve_name(parts, "typed_values", 0, &symbol) == XXSYM_OK);
        CHECK(xxsym_module_get_func_by_id(parts, symbol.id, &function) == XXSYM_OK);
        anchor = find_variable(&function, "anchor");
        CHECK(anchor && anchor->locations.count == 1 && anchor->locations.items[0].location.kind == XXSYM_LOC_DWARF_EXPR);
        extended.struct_size = sizeof(extended);
        CHECK(xxsym_module_get_location_ex(parts, &anchor->locations.items[0].location, &extended) == XXSYM_OK &&
              extended.provider_context && extended.unit_version == 5);
        CHECK(read_file(split_path, &bytes, &size));
        device = xx_io_mem_open_ro(bytes, size);
        CHECK(device != NULL);
        dwarf = xx_dwarf_open_fat_slice(device, 0, NULL);
        CHECK(dwarf != NULL);
        CHECK(xx_dwarf_get_number_of_units(dwarf) >= 1);
        unit = xx_dwarf_get_unit(dwarf, 0);
        table = xx_dwarf_get_section_data(dwarf, XX_DWARF_SECTION_ADDR, &table_size);
        CHECK(table && unit->address_size == 8 && unit->address_base < table_size);
        entries = (size_t)((table_size - unit->address_base) / 8);
        CHECK(entries != 0);
        eval.struct_size = sizeof(eval);
        eval.load_base = info.load_base + 0x10000; /* as if rebased */
        eval.address_size = 8;
        state.module = parts;
        for (i = 0; i < entries && i < 64; ++i)
        {
            unsigned char e[16];
            uint64_t value;
            size_t n;
            memcpy(&value, table + unit->address_base + i * 8, 8);
            n = 0;
            e[n++] = 0xa2; n += put_uleb(e + n, i);
            CHECK(synthetic(&state, extended.provider_context, &eval, e, n, true, XXSYM_OK, 8, value));
            e[0] = 0xfc;
            CHECK(synthetic(&state, extended.provider_context, &eval, e, n, true, XXSYM_OK, 8, value));
            if (value < info.preferred_base)
                continue;
            e[0] = 0xa1;
            CHECK(synthetic(&state, extended.provider_context, &eval, e, n, false, XXSYM_OK, 0,
                            value - info.preferred_base + eval.load_base));
            e[0] = 0xfb;
            CHECK(synthetic(&state, extended.provider_context, &eval, e, n, false, XXSYM_OK, 0,
                            value - info.preferred_base + eval.load_base));
            checked++;
        }
        {
            unsigned char e[16];
            size_t n = 0;
            e[n++] = 0xa1; n += put_uleb(e + n, entries + 1000);
            CHECK(synthetic(&state, extended.provider_context, &eval, e, n, false, XXSYM_E_BAD_FORMAT, 0, 0));
            CHECK(synthetic(&state, NULL, &eval, e, n, false, XXSYM_E_UNSUPPORTED, 0, 0));
        }
        xx_dwarf_free(dwarf);
        xx_io_close(device);
        free(bytes);
    }
    CHECK(call_site_cache(plain, "plain") == 0);
    CHECK(call_site_cache(parts, "split") == 0);
    printf("SPLIT_DWARF: addresses=%zu frames_equal=%zu instances=%zu variables_equal=%zu addr_entries=%zu addrx_checked=%zu\n",
           addresses, frames, seen_count, variables, entries, checked);
    CHECK(addresses != 0 && seen_count >= 5 && variables != 0 && checked != 0);
    CHECK(xxsym_module_release(plain) == XXSYM_OK && xxsym_module_release(parts) == XXSYM_OK);
    puts("SPLIT_DWARF_OK");
    return 0;
}

/* ---- provider table versions ---------------------------------------- */

static const xxsym_range provider_ranges[2] = {{0x1010, 0x1020}, {0x1040, 0x1048}};

static void provider_close(void *state)
{
    ++*(unsigned *)state;
}

static xxsym_status provider_stack(void *state, uint64_t rva, xxsym_inline_stack *out)
{
    static xxsym_inline_frame frames[2];
    (void)state;
    if (rva < 0x1000 || rva >= 0x1100)
        return XXSYM_E_NOT_FOUND;
    memset(frames, 0, sizeof(frames));
    frames[0].symbol_id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 77);
    frames[0].function_name = "inner";
    frames[0].inlined = true;
    frames[0].line.struct_size = sizeof(frames[0].line);
    frames[0].line.line = 12;
    frames[0].line.range.start_rva = 0x1010;
    frames[0].line.range.end_rva = 0x1014;
    frames[0].call_line.struct_size = sizeof(frames[0].call_line);
    frames[0].call_line.line = 40;
    frames[1].symbol_id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 1);
    frames[1].function_name = "outer";
    frames[1].line = frames[0].call_line;
    out->struct_size = sizeof(*out);
    out->frames = frames;
    out->count = rva >= 0x1010 && rva < 0x1020 ? 2 : 1;
    if (out->count == 1)
        out->frames = &frames[1];
    return XXSYM_OK;
}

static xxsym_status provider_frames(void *state, uint64_t rva, const xxsym_inline_frame_ex **frames, size_t *count)
{
    static xxsym_inline_frame_ex result[2];
    (void)state;
    if (rva < 0x1010 || rva >= 0x1020)
        return XXSYM_E_NOT_FOUND;
    memset(result, 0, sizeof(result));
    result[0].struct_size = sizeof(result[0]);
    result[0].depth = 1;
    result[0].inline_id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 500);
    result[0].parent_id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 1);
    result[0].function_name = "inner";
    result[0].inlined = true;
    result[0].entry_rva = 0x1010;
    result[0].ranges = provider_ranges;
    result[0].range_count = 2;
    result[0].call_line.struct_size = sizeof(result[0].call_line);
    result[0].call_line.line = 40;
    result[0].call_line.range.start_rva = 0x1008;
    result[0].call_line.range.end_rva = 0x1010;
    result[1].struct_size = sizeof(result[1]);
    result[1].inline_id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 1);
    result[1].function_name = "outer";
    *frames = result;
    *count = 2;
    return XXSYM_OK;
}

static xxsym_status provider_function(void *state, xxsym_symbol_id id, xxsym_func_info *out)
{
    (void)state;
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    out->symbol.id = id;
    return XXSYM_OK;
}

static int provider(void)
{
    xxsym_module_info info = {0};
    xxsym_module *module = NULL;
    xxsym_backend_vtable table = {0};
    xxsym_backend backend = {0};
    xxsym_inline_frame_ex frames[4];
    xxsym_inline_frame_ex one = {0};
    xxsym_inline_stack_ex stack = {0};
    xxsym_inline_step_out out = {0};
    xxsym_func_info function;
    unsigned closed = 0;
    info.struct_size = sizeof(info);
    info.load_base = 0x400000;
    info.image_size = 0x10000;
    stack.struct_size = sizeof(stack);
    stack.frame_struct_size = sizeof(frames[0]);
    stack.frames = frames;
    stack.capacity = 4;
    out.struct_size = sizeof(out);
    one.struct_size = sizeof(one);
    /* An ABI 2 table ends before the inline-frame slots. Poisoned values in
     * that tail must never be called: the plain inline stack is converted. */
    CHECK(xxsym_module_create(&info, &module) == XXSYM_OK);
    table.struct_size = (uint32_t)offsetof(xxsym_backend_vtable, inline_frames);
    table.abi_version = 2u;
    table.source = XXSYM_SOURCE_PDB;
    table.close = provider_close;
    table.inline_stack = provider_stack;
    table.func_by_id = provider_function;
    memset(&table.inline_frames, 0xcc, sizeof(table) - offsetof(xxsym_backend_vtable, inline_frames));
    backend.vtable = &table;
    backend.state = &closed;
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_OK);
    CHECK(xxsym_module_get_inline_frames(module, 0x1012, 0, &stack) == XXSYM_OK && stack.count == 2);
    CHECK(frames[0].struct_size == sizeof(frames[0]) && frames[0].inlined && frames[0].depth == 1 && !frames[0].inline_id &&
          frames[0].symbol_id == XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 77) && !frames[0].range_count && !frames[0].ranges &&
          !strcmp(frames[0].function_name, "inner") && frames[0].line.line == 12 && frames[0].line.start_va == 0x401010 &&
          frames[0].call_line.line == 40 && frames[0].call_line.start_va == 0 &&
          frames[0].function_id == XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 1));
    CHECK(!frames[1].inlined && frames[1].depth == 0 && frames[1].inline_id == XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 1) &&
          !strcmp(frames[1].function_name, "outer") && frames[1].line.line == 40);
    CHECK(xxsym_module_get_inline_frames(module, 0x1013, XXSYM_PC_RETURN_ADDRESS, &stack) == XXSYM_OK && stack.count == 2);
    CHECK(xxsym_module_get_inline_frames(module, 0x1030, 0, &stack) == XXSYM_OK && stack.count == 1 && !frames[0].inlined);
    CHECK(xxsym_module_get_inline_frames(module, 0x2000, 0, &stack) == XXSYM_E_NOT_FOUND && stack.count == 0);
    stack.capacity = 1;
    CHECK(xxsym_module_get_inline_frames(module, 0x1012, 0, &stack) == XXSYM_E_BUFFER_TOO_SMALL && stack.count == 2 &&
          frames[0].inlined);
    stack.capacity = 4;
    CHECK(xxsym_module_inline_step_out(module, 0x1012, 0, &out) == XXSYM_E_UNAVAILABLE);
    CHECK(xxsym_module_inline_step_out(module, 0x1030, 0, &out) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_get_inline_by_id(module, XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 500), &one) == XXSYM_E_NOT_IMPLEMENTED);
    CHECK(xxsym_module_get_frame_func(module, XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 1), &function) == XXSYM_OK &&
          function.symbol.id == XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 1));
    CHECK(xxsym_module_release(module) == XXSYM_OK && closed == 1);
    /* The current table: the provider's own frames, with extents. */
    CHECK(xxsym_module_create(&info, &module) == XXSYM_OK);
    memset(&table, 0, sizeof(table));
    table.struct_size = sizeof(table);
    table.abi_version = XXSYM_QUERY_ABI_VERSION;
    table.source = XXSYM_SOURCE_PDB;
    table.close = provider_close;
    table.inline_stack = provider_stack;
    table.inline_frames = provider_frames;
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_OK);
    CHECK(xxsym_module_get_inline_frames(module, 0x1012, 0, &stack) == XXSYM_OK && stack.count == 2 &&
          frames[0].inline_id == XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 500) && frames[0].ranges == provider_ranges &&
          frames[0].range_count == 2 && frames[0].call_line.start_va == 0x401008 && frames[0].call_line.end_va == 0x401010);
    CHECK(xxsym_module_inline_step_out(module, 0x1012, 0, &out) == XXSYM_OK && out.struct_size == sizeof(out) &&
          out.inline_id == XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 500) && out.parent_id == XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 1) &&
          out.ranges == provider_ranges && out.range_count == 2 && out.depth == 1 && out.call_line.line == 40 &&
          out.call_line.start_va == 0x401008);
    /* No fallback once the provider has the slot: its NOT_FOUND stands. */
    CHECK(xxsym_module_get_inline_frames(module, 0x1030, 0, &stack) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_get_frame_func(module, XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 1), &function) == XXSYM_E_NOT_IMPLEMENTED);
    {
        /* The space form reports the mapping and uses its base. */
        xxsym_space *space = NULL;
        xxsym_mapping_info mapping;
        xxsym_mapping_id id = 0;
        CHECK(xxsym_space_create(&space) == XXSYM_OK);
        CHECK(xxsym_space_add_module(space, module, 0x7000000, 0x10000, "provider", &id) == XXSYM_OK);
        CHECK(xxsym_space_get_inline_frames(space, 0x7001012, 0, &mapping, &stack) == XXSYM_OK && stack.count == 2 &&
              mapping.id == id && mapping.module == module && frames[0].call_line.start_va == 0x7001008 &&
              frames[0].ranges == provider_ranges);
        CHECK(xxsym_space_inline_step_out(space, 0x7001013, XXSYM_PC_RETURN_ADDRESS, &mapping, &out) == XXSYM_OK &&
              mapping.id == id && out.call_line.start_va == 0x7001008 && out.ranges[0].start_rva == 0x1010);
        CHECK(xxsym_space_get_inline_frames(space, 0x100, 0, &mapping, &stack) == XXSYM_E_NOT_FOUND && !mapping.module);
        CHECK(xxsym_space_release(space) == XXSYM_OK);
    }
    CHECK(xxsym_module_release(module) == XXSYM_OK && closed == 2);
    puts("INLINE_PROVIDER_OK: v2 table converted from the plain stack, v3 table with extents, space mapping");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "live"))
        return live(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "dbghelp"))
        return dbghelp(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "dump"))
        return dump(argv[2]);
    if (argc == 4 && !strcmp(argv[1], "split"))
        return split(argv[2], argv[3]);
    if (argc == 2 && !strcmp(argv[1], "provider"))
        return provider();
    fprintf(stderr, "usage: %s live|dbghelp|dump <fixture.dll> | split <plain.dll> <split.dll> | provider\n", argv[0]);
    return 2;
}
