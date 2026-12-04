/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_unwind.h"
#include "../../src/query/xxsym_query_backend.h"
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)
typedef struct check_state {
    xxsym_space *space;
    xxsym_mapping_id id;
    uint64_t base;
    CONTEXT registers;
    size_t callbacks, variables, unique_values, frames, lines, symbols, unwinds, frame_relative, split_bases;
    unsigned failed;
} check_state;
/* Test-only callback bridge; production API has no global state. */
static check_state *active;
static xxsym_status read_memory(void *user, uint64_t address, void *bytes, size_t count)
{
    SIZE_T got;
    (void)user;
    return ReadProcessMemory(GetCurrentProcess(), (const void *)(uintptr_t)address, bytes, count, &got) && got == count
               ? XXSYM_OK : XXSYM_E_UNAVAILABLE;
}
static xxsym_status read_register(void *user, xxsym_reg_desc reg, void *bytes, size_t count)
{
    check_state *state = user;
    uint64_t value;
    size_t i;
    switch (reg.reg)
    {
    case XXSYM_REG_X86_RSP: value = state->registers.Rsp; break;
    case XXSYM_REG_X86_RBP: value = state->registers.Rbp; break;
    case XXSYM_REG_X86_RBX: value = state->registers.Rbx; break;
    case XXSYM_REG_X86_RSI: value = state->registers.Rsi; break;
    case XXSYM_REG_X86_RDI: value = state->registers.Rdi; break;
    case XXSYM_REG_X86_R12: value = state->registers.R12; break;
    case XXSYM_REG_X86_R13: value = state->registers.R13; break;
    case XXSYM_REG_X86_R14: value = state->registers.R14; break;
    case XXSYM_REG_X86_R15: value = state->registers.R15; break;
    default: return XXSYM_E_UNAVAILABLE;
    }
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
static xxsym_status write_register(void *user, xxsym_reg_desc reg, const void *bytes, size_t count)
{
    (void)user; (void)reg; (void)bytes; (void)count;
    return XXSYM_OK;
}
static void inspect(const char *name, int phase, int a, int b, int local)
{
    check_state *state = active;
    CONTEXT context;
    DWORD64 image;
    PRUNTIME_FUNCTION entry;
    PVOID handler;
    DWORD64 establisher;
    xxsym_space_func_info function;
    xxsym_line_info line;
    xxsym_eval_context eval = {0};
    xxsym_status status;
    uint64_t base, local_base;
    size_t i, matched = 0;
    xxsym_unwind_context unwind = {0};
    xxsym_unwind_result step;
    CONTEXT expected_caller;
    RtlCaptureContext(&context);
    entry = RtlLookupFunctionEntry(context.Rip, &image, NULL);
    if (!entry)
    {
        state->failed++;
        return;
    }
    RtlVirtualUnwind(UNW_FLAG_NHANDLER, image, context.Rip, entry, &context, &handler, &establisher, NULL);
    state->registers = context;
    status = xxsym_space_get_func_at_ex(state->space, context.Rip, XXSYM_PC_RETURN_ADDRESS, &function);
    if (status != XXSYM_OK || strcmp(function.function.symbol.name, name))
    {
        fprintf(stderr, "function %s status=%d got=%s pc=%llx\n", name, status,
                status == XXSYM_OK ? function.function.symbol.name : "?", (unsigned long long)context.Rip);
        state->failed++;
        return;
    }
    state->frames++;
    expected_caller = context;
    entry = RtlLookupFunctionEntry(expected_caller.Rip - 1, &image, NULL);
    if (!entry)
        state->failed++;
    else
    {
        RtlVirtualUnwind(UNW_FLAG_NHANDLER, image, expected_caller.Rip - 1, entry, &expected_caller, &handler, &establisher, NULL);
        unwind.struct_size = sizeof(unwind);
        unwind.pc = context.Rip;
        unwind.pc_is_return_address = true;
        unwind.input.machine = unwind.output.machine = XXSYM_MACHINE_X64;
        unwind.input.read = read_register;
        unwind.input.user = state;
        unwind.output.write = write_register;
        unwind.read_memory = read_memory;
        status = xxsym_space_unwind_step(state->space, &unwind, &step);
        if (status != XXSYM_OK || step.caller_pc != expected_caller.Rip || step.caller_sp != expected_caller.Rsp)
        {
            fprintf(stderr, "unwind %s phase=%d status=%d\n", name, phase, status);
            state->failed++;
        }
        else state->unwinds++;
    }
    status = xxsym_space_addr_to_line_ex(state->space, context.Rip, XXSYM_PC_RETURN_ADDRESS, &line);
    if (status != XXSYM_OK || !line.line || line.start_va != state->base + line.range.start_rva)
    {
        fprintf(stderr, "line %s phase=%d status=%d line=%u\n", name, phase, status, line.line);
        state->failed++;
    }
    eval.struct_size = sizeof(eval);
    eval.pc_rva = context.Rip - state->base - 1;
    eval.load_base = state->base;
    eval.read_register = read_register;
    eval.read_memory = read_memory;
    eval.user = state;
    status = xxsym_eval_frame_base(function.mapping.module, &function.function, &eval, &base);
    local_base = base;
    if (status != XXSYM_OK || !base)
    {
        fprintf(stderr, "frame base %s phase=%d status=%d\n", name, phase, status);
        state->failed++;
    }
    if (function.function.symbol.source == XXSYM_SOURCE_PDB)
    {
        status = xxsym_eval_parameter_base(function.mapping.module, &function.function, &eval, &base);
        if (status != XXSYM_OK)
        {
            fprintf(stderr, "parameter base %s phase=%d status=%d\n", name, phase, status);
            state->failed++;
        }
        else if (base != local_base)
            state->split_bases++;
    }
    for (i = 0; i < function.function.variable_count; ++i)
    {
        const xxsym_variable *variable = &function.function.variables[i];
        xxsym_eval_result result = {0};
        int expected, actual = 0;
        size_t mask;
        const xxsym_location *chosen = NULL, *fallback = NULL;
        if (!strcmp(variable->name, "a")) { expected = a; mask = 1; }
        else if (!strcmp(variable->name, "b")) { expected = b; mask = 2; }
        else if (!strcmp(variable->name, "local")) { expected = local; mask = 4; }
        else continue;
        for (size_t j = 0; j < variable->locations.count; ++j)
            if (!variable->locations.items[j].has_range)
                fallback = &variable->locations.items[j].location;
            else if (eval.pc_rva >= variable->locations.items[j].range.start_rva && eval.pc_rva < variable->locations.items[j].range.end_rva)
                chosen = &variable->locations.items[j].location;
        if (!chosen) chosen = fallback;
        if (chosen && chosen->kind == XXSYM_LOC_FRAME_REL) state->frame_relative++;
        status = xxsym_eval_variable(function.mapping.module, &function.function, variable, &eval, &result);
        if (status == XXSYM_OK)
        {
            if (result.kind == XXSYM_EVAL_ADDRESS)
                status = read_memory(state, result.address, &actual, sizeof(actual));
            else if (result.byte_count >= sizeof(actual))
                memcpy(&actual, result.bytes, sizeof(actual));
            else
                status = XXSYM_E_UNAVAILABLE;
        }
        if (status != XXSYM_OK || actual != expected)
        {
            fprintf(stderr, "value %s.%s phase=%d status=%d actual=%d expected=%d\n",
                    name, variable->name, phase, status, actual, expected);
            state->failed++;
        }
        else
        {
            state->variables++;
            if (!(matched & mask)) state->unique_values++;
        }
        matched |= mask;
        (void)xxsym_free(result.bytes);
    }
    if (matched != 7 || local != a * 3 + b * 5 + (phase == 2 ? 13 : 0))
    {
        fprintf(stderr, "matched %s phase=%d variables=%zu a=%d b=%d local=%d\n", name, phase, matched, a, b, local);
        state->failed++;
    }
    state->callbacks++;
}
static xxsym_status mapped_line(void *user, const xxsym_space_line_info *result)
{
    check_state *state = user;
    if (!result->mapping.id || !result->mapping.name || result->line.start_va != result->mapping.load_base + result->line.range.start_rva ||
        result->line.end_va != result->mapping.load_base + result->line.range.end_rva)
        return XXSYM_E_BAD_FORMAT;
    state->lines++;
    return XXSYM_OK;
}
static xxsym_status mapped_symbol(void *user, const xxsym_space_symbol_info *result)
{
    check_state *state = user;
    if (!result->mapping.id || result->symbol.module != result->mapping.module ||
        result->symbol.va != result->mapping.load_base + result->symbol.rva || strcmp(result->symbol.module_name, result->mapping.name))
        return XXSYM_E_BAD_FORMAT;
    state->symbols++;
    return XXSYM_OK;
}
static xxsym_status stop_symbol(void *user, const xxsym_space_symbol_info *result)
{
    (void)mapped_symbol(user, result);
    return XXSYM_E_END;
}
static bool cancel_query(void *user) { (void)user; return true; }
static int live_fixture(check_state *state, const char *path)
{
    typedef int (*outer_fn)(int, int, void (*)(const char *, int, int, int, int));
    HMODULE library = LoadLibraryA(path);
    FARPROC address;
    outer_fn outer;
    xxsym_module_options options;
    xxsym_module_info info;
    xxsym_mapping_info mapping;
    xxsym_status load_status;
    const IMAGE_DOS_HEADER *dos;
    const IMAGE_NT_HEADERS64 *pe;
    uint64_t mapped_size;
    CHECK(library != NULL);
    dos = (const IMAGE_DOS_HEADER *)(const void *)library;
    CHECK(dos->e_magic == IMAGE_DOS_SIGNATURE);
    pe = (const IMAGE_NT_HEADERS64 *)((const unsigned char *)(const void *)library + dos->e_lfanew);
    CHECK(pe->Signature == IMAGE_NT_SIGNATURE);
    mapped_size = pe->OptionalHeader.SizeOfImage;
    state->base = (uint64_t)(uintptr_t)library;
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    options.has_load_base = true;
    options.load_base = state->base;
    load_status = xxsym_space_load_file(state->space, path, &options, &state->id);
    if (load_status != XXSYM_OK)
    {
        xxsym_module *probe = NULL;
        fprintf(stderr, "map %s base=%llx status=%d\n", path, (unsigned long long)state->base, load_status);
        if (xxsym_module_open_file(path, &options, &probe) == XXSYM_OK)
        {
            if (xxsym_module_get_info(probe, &info) == XXSYM_OK)
                fprintf(stderr, " inferred size=%llx preferred=%llx\n", (unsigned long long)info.image_size,
                        (unsigned long long)info.preferred_base);
            (void)xxsym_module_release(probe);
        }
        for (size_t j = 0; xxsym_space_get_module(state->space, j, &mapping) == XXSYM_OK; ++j)
            fprintf(stderr, " existing %s base=%llx size=%llx\n", mapping.name,
                    (unsigned long long)mapping.load_base, (unsigned long long)mapping.image_size);
    }
    CHECK(load_status == XXSYM_OK);
    CHECK(xxsym_space_find_module(state->space, state->base, &mapping) == XXSYM_OK);
    CHECK(xxsym_module_get_info(mapping.module, &info) == XXSYM_OK);
    printf("FIXTURE_EXTENT: %s preferred=%llx inferred=%llx runtime=%llx automatic=1\n", path,
           (unsigned long long)info.preferred_base, (unsigned long long)info.image_size, (unsigned long long)mapped_size);
    CHECK(info.image_size == mapped_size && mapping.image_size == mapped_size);
    CHECK(info.preferred_base == UINT64_C(0x180000000));
    address = GetProcAddress(library, "eval_outer");
    CHECK(address != NULL);
    memcpy(&outer, &address, sizeof(outer));
    active = state;
    CHECK(outer(11, 7, inspect) == 81);
    address = GetProcAddress(library, "eval_optimized");
    CHECK(address != NULL);
    memcpy(&outer, &address, sizeof(outer));
    CHECK(outer(11, 7, inspect) == 81);
    address = GetProcAddress(library, "eval_aligned");
    CHECK(address != NULL);
    memcpy(&outer, &address, sizeof(outer));
    CHECK(outer(11, 7, inspect) == 81);
    CHECK(state->failed == 0);
    /* Keep all DLLs loaded until the process exits, ensuring distinct bases. */
    return 0;
}
static int mapped_queries(check_state *state)
{
    xxsym_mapping_info first, second;
    xxsym_space_address address;
    xxsym_symbol_info symbol, second_symbol;
    xxsym_func_info function;
    xxsym_space_func_info mapped;
    xxsym_space_line_info next;
    xxsym_space_inline_stack stack;
    xxsym_inline_stack inline_module;
    xxsym_line_info line;
    xxsym_query_filter filter = {0};
    xxsym_module_options options;
    xxsym_mapping_id id = 42;
    size_t before;
    unsigned char bytes[] = {1, 2, 3};
    CHECK(xxsym_space_get_module(state->space, 0, &first) == XXSYM_OK);
    CHECK(xxsym_space_get_module(state->space, 1, &second) == XXSYM_OK);
    CHECK(first.load_base != second.load_base);
    CHECK(xxsym_space_rva_to_va(state->space, first.id, 0, &address) == XXSYM_OK && address.va == first.load_base && address.mapping.id == first.id && address.struct_size == sizeof(address));
    CHECK(xxsym_space_rva_to_va(state->space, first.id, first.image_size, &address) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_resolve_name(first.module, "eval_outer", 0, &symbol) == XXSYM_OK);
    CHECK(xxsym_module_addr_to_line(first.module, symbol.rva, &line) == XXSYM_OK);
    before = state->lines;
    CHECK(xxsym_space_line_to_addrs(state->space, first.id, line.file, line.line, 0, mapped_line, state) == XXSYM_OK);
    CHECK(state->lines > before);
    before = state->lines;
    CHECK(xxsym_space_line_to_addrs(state->space, second.id, line.file, line.line, 0, mapped_line, state) == XXSYM_OK);
    CHECK(state->lines > before);
    CHECK(xxsym_space_line_to_addrs(state->space, 0, line.file, line.line, 0, mapped_line, state) == XXSYM_OK);
    CHECK(xxsym_space_enum_lines(state->space, 0, NULL, mapped_line, state) == XXSYM_OK);
    CHECK(xxsym_space_enum_symbols(state->space, 0, NULL, mapped_symbol, state) == XXSYM_OK);
    CHECK(xxsym_space_enum_symbols(state->space, UINT64_MAX, NULL, mapped_symbol, state) == XXSYM_E_NOT_FOUND);
    filter.struct_size = sizeof(filter);
    filter.limit = 2;
    filter.kind_mask = XXSYM_SYM_FUNCTION;
    filter.pattern = "eval_outer";
    before = state->symbols;
    CHECK(xxsym_space_enum_symbols(state->space, 0, &filter, mapped_symbol, state) == XXSYM_OK && state->symbols == before + 2);
    filter.kind_mask = 0;
    filter.pattern = NULL;
    before = state->symbols;
    CHECK(xxsym_space_enum_symbols(state->space, 0, NULL, stop_symbol, state) == XXSYM_OK && state->symbols == before + 1);
    filter.cancel = cancel_query;
    CHECK(xxsym_space_enum_symbols(state->space, 0, &filter, mapped_symbol, state) == XXSYM_E_CANCELLED);
    filter.cancel = NULL;
    filter.has_range = true;
    filter.range.start_rva = first.load_base + symbol.rva;
    filter.range.end_rva = filter.range.start_rva + 1;
    before = state->symbols;
    CHECK(xxsym_space_enum_symbols(state->space, 0, &filter, mapped_symbol, state) == XXSYM_OK && state->symbols > before);
    CHECK(xxsym_space_get_func_at(state->space, first.load_base + symbol.rva, &mapped) == XXSYM_OK);
    CHECK(mapped.function.symbol.va == first.load_base + symbol.rva && mapped.mapping.id == first.id && mapped.struct_size == sizeof(mapped));
    CHECK(xxsym_module_resolve_name(second.module, "eval_outer", 0, &second_symbol) == XXSYM_OK);
    CHECK(xxsym_space_get_func_by_id(state->space, second.id, second_symbol.id, &mapped) == XXSYM_OK);
    CHECK(mapped.function.symbol.va == second.load_base + second_symbol.rva && !strcmp(mapped.function.symbol.name, "eval_outer"));
    CHECK(xxsym_space_enum_aliases(state->space, first.load_base + symbol.rva, mapped_symbol, state) == XXSYM_OK);
    CHECK(xxsym_space_next_step_line(state->space, first.load_base + symbol.rva, &next) == XXSYM_OK);
    CHECK(next.line.start_va == first.load_base + next.line.range.start_rva);
    CHECK(xxsym_space_get_inline_stack(state->space, first.load_base + symbol.rva, &stack) == XXSYM_OK);
    CHECK(stack.count > 0 && stack.frames[0].line.start_va == first.load_base + stack.frames[0].line.range.start_rva);
    (void)xxsym_free(stack.frames);
    CHECK(xxsym_module_get_func_at(first.module, symbol.rva, &function) == XXSYM_OK);
    CHECK(xxsym_module_get_func_at_ex(first.module, function.ranges[0].end_rva, XXSYM_PC_RETURN_ADDRESS, &function) == XXSYM_OK);
    CHECK(xxsym_module_resolve_address_ex(first.module, symbol.rva + 1, XXSYM_PC_RETURN_ADDRESS, NULL, &symbol) == XXSYM_OK);
    CHECK(xxsym_module_addr_to_line_ex(first.module, line.range.end_rva, XXSYM_PC_RETURN_ADDRESS, &line) == XXSYM_OK);
    CHECK(xxsym_module_get_inline_stack_ex(first.module, symbol.rva + 1, XXSYM_PC_RETURN_ADDRESS, &inline_module) == XXSYM_OK);
    CHECK(xxsym_space_get_inline_stack_ex(state->space, first.load_base + symbol.rva + 1, XXSYM_PC_RETURN_ADDRESS, &stack) == XXSYM_OK);
    (void)xxsym_free(stack.frames);
    CHECK(xxsym_space_resolve_address_ex(state->space, first.load_base + symbol.rva + 1, XXSYM_PC_RETURN_ADDRESS, NULL, &symbol) == XXSYM_OK);
    CHECK(xxsym_module_get_func_at_ex(first.module, 0, 2, &function) == XXSYM_E_INVALID_ARGUMENT);
    CHECK(xxsym_space_load_file(state->space, "missing.dll", NULL, &id) == XXSYM_E_INVALID_ARGUMENT && id == 0);
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    CHECK(xxsym_space_load_file(state->space, "missing.dll", &options, &id) == XXSYM_E_INVALID_ARGUMENT && id == 0);
    CHECK(xxsym_space_load_memory(state->space, "missing", bytes, sizeof(bytes), &options, &id) == XXSYM_E_INVALID_ARGUMENT && id == 0);
    return 0;
}
int main(int argc, char **argv)
{
    check_state state = {0};
    CHECK(argc == 4);
    CHECK(xxsym_space_create(&state.space) == XXSYM_OK);
    CHECK(live_fixture(&state, argv[1]) == 0);
    CHECK(live_fixture(&state, argv[2]) == 0);
    CHECK(mapped_queries(&state) == 0);
    CHECK(live_fixture(&state, argv[3]) == 0);
    printf("EXTENSIONS_LIVE_COUNTS: callbacks=%zu frames=%zu unique_values=%zu records=%zu unwinds=%zu frame_rel=%zu split_bases=%zu\n",
           state.callbacks, state.frames, state.unique_values, state.variables, state.unwinds, state.frame_relative, state.split_bases);
    CHECK(state.callbacks == 30 && state.frames == 30 && state.unique_values == 90 && state.variables >= 90 && state.unwinds == 30 && state.frame_relative > 0 && state.split_bases > 0);
    printf("EXTENSIONS_LIVE_OK: 3 DLLs; 30 PCs/frames; %zu/%zu known local/parameter records (90 unique values); 30/30 RtlVirtualUnwind PC/SP matches; %zu PDB FRAME_REL evaluations; %zu distinct local/parameter bases; %zu mapped line rows; %zu mapped symbols\n",
           state.variables, state.variables, state.frame_relative, state.split_bases, state.lines, state.symbols);
    CHECK(xxsym_space_release(state.space) == XXSYM_OK);
    return 0;
}
