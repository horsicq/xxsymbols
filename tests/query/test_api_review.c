/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_adapters.h"
#include "../../src/query/xxsym_sized.h"
#include "../../src/query/symtab/xxsym_native_private.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x) do { ++checks; if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)
static unsigned checks, polls, stop_after;
static bool cancel(void *user) { (void)user; return ++polls >= stop_after; }
static xxsym_status inline_id(void *state, xxsym_symbol_id id, xxsym_inline_frame_ex *out)
{
    (void)state;
    if (id != XXSYM_MAKE_ID(XXSYM_SOURCE_SYMTAB, 123)) return XXSYM_E_NOT_FOUND;
    memset(out, 0, sizeof(*out));
    out->inlined = true; out->inline_id = id;
    out->call_line.struct_size = sizeof(out->call_line);
    out->call_line.range.start_rva = 0x101; out->call_line.range.end_rva = 0x102;
    return XXSYM_OK;
}
static int native_queries(void)
{
    xxsym_module_options options;
    xxsym_module_info info = {0};
    xxsym_module *m = NULL;
    xxsym_space *space = NULL;
    xxsym_backend backend = {0};
    xxsym_s_native *broad = calloc(1, sizeof(*broad));
    xxsym_backend_vtable broad_table = XXSYM_S_VTABLE(XXSYM_SOURCE_DWARF);
    xxsym_func_info function;
    xxsym_backend_vtable vtable = XXSYM_S_VTABLE(XXSYM_SOURCE_SYMTAB);
    xxsym_s_native *native = calloc(1, sizeof(*native));
    xxsym_s_record *record;
    xxsym_query_filter filter = {0};
    xxsym_symbol_info symbol;
    xxsym_mapping_id a, b;
    xxsym_inline_stack_ex stack = {0};
    xxsym_inline_frame_ex frame = {0};
    unsigned i;
    CHECK(native != NULL && broad != NULL);
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    xxsym_s_init(native, XXSYM_SOURCE_SYMTAB, &options);
    for (i = 0; i < 128; ++i)
        CHECK(xxsym_s_add_symbol(native, "overlap", XXSYM_SYM_FUNCTION, 0x100, 0x100, 0, 0x1000, i+1, &record) == XXSYM_OK);
    CHECK(xxsym_s_finish(native) == XXSYM_OK);
    info.struct_size = sizeof(info); info.image_size = 0x1000; info.load_base = 0x300000;
    CHECK(xxsym_module_create(&info, &m) == XXSYM_OK);
    backend.vtable = &vtable; backend.state = native; backend.info = info;
    vtable.inline_by_id = inline_id;
    CHECK(xxsym_query_attach_backend(m, &backend) == XXSYM_OK);
    xxsym_s_init(broad, XXSYM_SOURCE_DWARF, &options);
    CHECK(xxsym_s_add_symbol(broad, "broad_debug", XXSYM_SYM_FUNCTION, 0x80, 0x200, 0, 0x1000, 1, &record) == XXSYM_OK);
    CHECK(xxsym_s_finish(broad) == XXSYM_OK);
    backend.vtable = &broad_table; backend.state = broad;
    CHECK(xxsym_query_attach_backend(m, &backend) == XXSYM_OK);
    CHECK(xxsym_module_resolve_address(m, 0x150, NULL, &symbol) == XXSYM_E_AMBIGUOUS);
    CHECK(symbol.source == XXSYM_SOURCE_SYMTAB);
    /* Round 4: get_func_at uses the resolve_address ranking, so the smaller
     * symtab interval wins over the earlier, broader DWARF function and the
     * provider's folded-alias ambiguity is kept. */
    CHECK(xxsym_module_get_func_at(m, 0x150, &function) == XXSYM_E_AMBIGUOUS &&
          function.symbol.source == XXSYM_SOURCE_SYMTAB && function.symbol.id == symbol.id);
    CHECK(xxsym_module_get_func_by_id(m, symbol.id, &function) == XXSYM_OK && function.symbol.source == XXSYM_SOURCE_SYMTAB);
    /* Outside the symtab interval only the broad DWARF function contains the address. */
    CHECK(xxsym_module_resolve_address(m, 0x90, NULL, &symbol) == XXSYM_OK && symbol.source == XXSYM_SOURCE_DWARF);
    CHECK(xxsym_module_get_func_at(m, 0x90, &function) == XXSYM_OK && function.symbol.id == symbol.id);
    CHECK(xxsym_space_create(&space) == XXSYM_OK);
    CHECK(xxsym_space_add_module(space, m, 0x100000, 0x1000, NULL, &a) == XXSYM_OK);
    CHECK(xxsym_space_add_module(space, m, 0x200000, 0x1000, NULL, &b) == XXSYM_OK);
    filter.struct_size = XXSYM_QUERY_FILTER_SIZE_V3; filter.has_range = true;
    filter.range.start_rva = 0x100100; filter.range.end_rva = 0x100200;
    CHECK(xxsym_space_resolve_address(space, 0x100150, &filter, &symbol) == XXSYM_E_AMBIGUOUS);
    CHECK(symbol.rva == 0x100 && symbol.va == 0x100100);
    filter.range.start_rva = 0; filter.range.end_rva = UINT64_MAX;
    CHECK(xxsym_space_resolve_address(space, 0x100150, &filter, &symbol) == XXSYM_E_AMBIGUOUS);
    filter.range.start_rva = 0x200000; filter.range.end_rva = 0x201000;
    CHECK(xxsym_space_resolve_address(space, 0x100150, &filter, &symbol) == XXSYM_E_NOT_FOUND);
    filter.range.start_rva = filter.range.end_rva = 0x100150;
    CHECK(xxsym_space_resolve_address(space, 0x100150, &filter, &symbol) == XXSYM_E_NOT_FOUND);
    filter.has_range = false; filter.cancel = cancel; stop_after = 1; polls = 0;
    CHECK(xxsym_module_resolve_address(m, 0x150, &filter, &symbol) == XXSYM_E_CANCELLED);
    polls = 0; stop_after = 12;
    CHECK(xxsym_module_resolve_address(m, 0x150, &filter, &symbol) == XXSYM_E_CANCELLED && polls >= 12);
    polls = 0; stop_after = 140;
    CHECK(xxsym_s_resolve_address(native, 0x150, &filter, &symbol) == XXSYM_E_CANCELLED && polls == 140);
    polls = 0; stop_after = 1;
    CHECK(xxsym_space_resolve_address(space, 0x100150, &filter, &symbol) == XXSYM_E_CANCELLED);
    stack.struct_size = sizeof(stack); stack.frame_struct_size = sizeof(frame); stack.count = 123;
    CHECK(xxsym_space_get_inline_frames(space, 0, 0, NULL, &stack) == XXSYM_E_NOT_FOUND && stack.count == 0);
    frame.struct_size = sizeof(frame);
    CHECK(xxsym_module_get_inline_by_id(m, XXSYM_MAKE_ID(XXSYM_SOURCE_SYMTAB,123), &frame) == XXSYM_OK);
    CHECK(frame.call_line.start_va == 0x300101);
    frame.struct_size = sizeof(frame);
    CHECK(xxsym_space_get_inline_by_id(space, a, XXSYM_MAKE_ID(XXSYM_SOURCE_SYMTAB,123), &frame) == XXSYM_OK);
    CHECK(frame.call_line.start_va == 0x100101);
    CHECK(xxsym_space_rebase_module(space, b, 0x400000) == XXSYM_OK);
    frame.struct_size = sizeof(frame);
    CHECK(xxsym_space_get_inline_by_id(space, b, XXSYM_MAKE_ID(XXSYM_SOURCE_SYMTAB,123), &frame) == XXSYM_OK);
    CHECK(frame.call_line.start_va == 0x400101 && frame.call_line.range.start_rva == 0x101);
    CHECK(xxsym_space_release(space) == XXSYM_OK);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    return 0;
}
static int shared_locations(const char *path)
{
    xxsym_module_options options;
    xxsym_module *m = NULL;
    xxsym_func_info a, b;
    xxsym_location_ex extended = {0};
    xxsym_eval_context context = {0};
    xxsym_eval_result result;
    const xxsym_location *first, *second;
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF);
    options.enable_symtab_fallback = false;
    CHECK(xxsym_module_open_file(path, &options, &m) == XXSYM_OK);
    CHECK(xxsym_module_get_func_at(m, 0x100, &a) == XXSYM_OK);
    CHECK(xxsym_module_get_func_at(m, 0x200, &b) == XXSYM_OK);
    CHECK(a.variable_count == 1 && b.variable_count == 1);
    CHECK(a.variables[0].locations.count == 1 && b.variables[0].locations.count == 1);
    first = &a.variables[0].locations.items[0].location;
    second = &b.variables[0].locations.items[0].location;
    CHECK(first->bytes == second->bytes && first->byte_count == 3 && first->bytes[0] == 0x96 && first->bytes[1] == 0xa1);
    extended.struct_size = XXSYM_LOCATION_EX_SIZE_V3;
    CHECK(xxsym_module_get_location_ex(m, first, &extended) == XXSYM_E_UNAVAILABLE && extended.provider_context == NULL);
    extended.struct_size = XXSYM_LOCATION_EX_SIZE_V3;
    CHECK(xxsym_module_get_location_ex(m, second, &extended) == XXSYM_E_UNAVAILABLE && extended.provider_context == NULL);
    context.struct_size = XXSYM_EVAL_CONTEXT_SIZE_V3; context.pc_rva = 0x100;
    CHECK(xxsym_eval_location(m, &a.variables[0].locations, &context, &result) == XXSYM_E_UNAVAILABLE);
    CHECK(result.bytes == NULL);
    CHECK(xxsym_module_get_func_at(m, 0x100, &a) == XXSYM_OK);
    extended.struct_size = XXSYM_LOCATION_EX_SIZE_V3;
    CHECK(xxsym_module_get_location_ex(m, first, &extended) == XXSYM_E_UNAVAILABLE);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    return 0;
}
static int capacities(void)
{
    xxsym_module_info info = {0}; xxsym_module *m = NULL;
    xxsym_unwind_context_ex context = {0};
    xxsym_unwind_result_ex result = {0}, saved;
    xxsym_location_ex location = {0};
    xxsym_inline_stack_ex stack = {0};
    xxsym_inline_frame_ex frame = {0};
    unsigned char *large = malloc(XXSYM_STRUCT_SIZE_MAX + 16);
    CHECK(large != NULL);
    _Static_assert(XXSYM_QUERY_FILTER_SIZE_V3 == sizeof(xxsym_query_filter), "frozen input size");
    _Static_assert(XXSYM_MODULE_OPTIONS_SIZE_V3 == sizeof(xxsym_module_options), "frozen input size");
    _Static_assert(XXSYM_EVAL_CONTEXT_SIZE_V3 == sizeof(xxsym_eval_context), "frozen input size");
    _Static_assert(XXSYM_UNWIND_CONTEXT_SIZE_V3 == sizeof(xxsym_unwind_context), "frozen input size");
    _Static_assert(XXSYM_UNWIND_CONTEXT_EX_SIZE_V3 == sizeof(context), "frozen input size");
    _Static_assert(XXSYM_LOCATION_EX_SIZE_V3 == sizeof(location), "frozen input size");
    info.struct_size = sizeof(info); info.image_size = 0x1000;
    CHECK(xxsym_module_create(&info, &m) == XXSYM_OK);
    memset(large, 0xa5, XXSYM_STRUCT_SIZE_MAX + 16);
    ((xxsym_module_info *)large)->struct_size = XXSYM_STRUCT_SIZE_MAX;
    CHECK(xxsym_module_get_info_sized(m, (xxsym_module_info *)large) == XXSYM_OK);
    CHECK(((xxsym_module_info *)large)->struct_size == sizeof(info));
    CHECK(large[sizeof(info)] == 0 && large[XXSYM_STRUCT_SIZE_MAX-1] == 0 && large[XXSYM_STRUCT_SIZE_MAX] == 0xa5);
    ((xxsym_module_info *)large)->struct_size = UINT32_MAX;
    CHECK(xxsym_module_get_info_sized(m, (xxsym_module_info *)large) == XXSYM_E_INVALID_ARGUMENT);
    CHECK(((xxsym_module_info *)large)->struct_size == UINT32_MAX);
    context.struct_size = XXSYM_UNWIND_CONTEXT_EX_SIZE_V3;
    context.context.struct_size = XXSYM_UNWIND_CONTEXT_SIZE_V3;
    memset(&result, 0xa5, sizeof(result)); result.struct_size = UINT32_MAX; saved = result;
    CHECK(xxsym_unwind_step_ex(m, &context, &result) == XXSYM_E_INVALID_ARGUMENT && !memcmp(&saved, &result, sizeof(result)));
    stack.struct_size = UINT32_MAX; stack.frame_struct_size = sizeof(frame);
    CHECK(xxsym_module_get_inline_frames(m, 0, 0, &stack) == XXSYM_E_INVALID_ARGUMENT);
    stack.struct_size = sizeof(stack); stack.frame_struct_size = XXSYM_STRUCT_SIZE_MAX + 8;
    CHECK(xxsym_module_get_inline_frames(m, 0, 0, &stack) == XXSYM_E_INVALID_ARGUMENT);
    frame.struct_size = UINT32_MAX;
    CHECK(xxsym_module_get_inline_by_id(m, 0, &frame) == XXSYM_E_INVALID_ARGUMENT);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    free(large);
    return 0;
}
/* Round 4 selection agreement: resolve_address and get_func_at rank providers
 * with one rule (kind, smallest containing range, smallest distance, earlier
 * provider PDB < DWARF < symtab on exact ties). */
typedef struct agreement_symbol
{
    xxsym_source source;
    const char *name;
    uint32_t kind;
    uint64_t rva, size;
    const xxsym_range *ranges; /* optional discontiguous ranges */
    size_t range_count;
} agreement_symbol;
static const xxsym_range split_ranges[2] = {{0x900, 0x910}, {0xa00, 0xa40}};
static const agreement_symbol agreement_symbols[] = {
    /* equal ranges in all three providers */
    {XXSYM_SOURCE_SYMTAB, "eq_symtab", XXSYM_SYM_FUNCTION, 0x100, 0x100, NULL, 0},
    {XXSYM_SOURCE_DWARF, "eq_dwarf", XXSYM_SYM_FUNCTION, 0x100, 0x100, NULL, 0},
    {XXSYM_SOURCE_PDB, "eq_pdb", XXSYM_SYM_FUNCTION, 0x100, 0x100, NULL, 0},
    /* equal ranges, DWARF and symtab only */
    {XXSYM_SOURCE_SYMTAB, "eq2_symtab", XXSYM_SYM_FUNCTION, 0x200, 0x80, NULL, 0},
    {XXSYM_SOURCE_DWARF, "eq2_dwarf", XXSYM_SYM_FUNCTION, 0x200, 0x80, NULL, 0},
    /* nested: PDB outer, symtab middle, DWARF inner */
    {XXSYM_SOURCE_PDB, "outer_pdb", XXSYM_SYM_FUNCTION, 0x300, 0x300, NULL, 0},
    {XXSYM_SOURCE_SYMTAB, "mid_symtab", XXSYM_SYM_FUNCTION, 0x380, 0x180, NULL, 0},
    {XXSYM_SOURCE_DWARF, "inner_dwarf", XXSYM_SYM_FUNCTION, 0x400, 0x40, NULL, 0},
    /* same length, different distance into the containing range */
    {XXSYM_SOURCE_PDB, "far_pdb", XXSYM_SYM_FUNCTION, 0x600, 0x80, NULL, 0},
    {XXSYM_SOURCE_DWARF, "near_dwarf", XXSYM_SYM_FUNCTION, 0x640, 0x80, NULL, 0},
    /* kind rank: data/thunk/label in earlier providers lose to a FUNCTION */
    {XXSYM_SOURCE_PDB, "data_pdb", XXSYM_SYM_DATA, 0x700, 0x40, NULL, 0},
    {XXSYM_SOURCE_DWARF, "thunk_dwarf", XXSYM_SYM_THUNK, 0x700, 0x10, NULL, 0},
    {XXSYM_SOURCE_SYMTAB, "wide_symtab", XXSYM_SYM_FUNCTION, 0x700, 0x100, NULL, 0},
    {XXSYM_SOURCE_PDB, "thunk_pdb", XXSYM_SYM_THUNK, 0x800, 0x10, NULL, 0},
    {XXSYM_SOURCE_SYMTAB, "label_symtab", XXSYM_SYM_LABEL, 0x880, 0x10, NULL, 0},
    {XXSYM_SOURCE_DWARF, "data_dwarf", XXSYM_SYM_DATA, 0x8c0, 0x20, NULL, 0},
    /* discontiguous DWARF function vs symtab hot/cold symbols */
    {XXSYM_SOURCE_DWARF, "split_dwarf", XXSYM_SYM_FUNCTION, 0x900, 0x140, split_ranges, 2},
    {XXSYM_SOURCE_SYMTAB, "split_symtab", XXSYM_SYM_FUNCTION, 0x900, 0x10, NULL, 0},
    {XXSYM_SOURCE_SYMTAB, "split_symtab.cold", XXSYM_SYM_FUNCTION, 0xa00, 0x40, NULL, 0},
    {XXSYM_SOURCE_PDB, "gap_pdb", XXSYM_SYM_FUNCTION, 0x980, 0x20, NULL, 0},
};
typedef struct agreement_expect
{
    uint64_t rva;
    xxsym_status func_status; /* XXSYM_OK or XXSYM_E_NOT_FOUND */
    const char *function;     /* expected get_func_at / resolve_address function */
    const char *resolved;     /* expected resolve_address symbol name */
} agreement_expect;
static const agreement_expect agreement_expects[] = {
    {0x100, XXSYM_OK, "eq_pdb", "eq_pdb"},
    {0x1ff, XXSYM_OK, "eq_pdb", "eq_pdb"},
    {0x240, XXSYM_OK, "eq2_dwarf", "eq2_dwarf"},
    {0x310, XXSYM_OK, "outer_pdb", "outer_pdb"},
    {0x390, XXSYM_OK, "mid_symtab", "mid_symtab"},
    {0x410, XXSYM_OK, "inner_dwarf", "inner_dwarf"},
    {0x4f0, XXSYM_OK, "mid_symtab", "mid_symtab"},
    {0x5f0, XXSYM_OK, "outer_pdb", "outer_pdb"},
    {0x650, XXSYM_OK, "near_dwarf", "near_dwarf"},
    {0x620, XXSYM_OK, "far_pdb", "far_pdb"},
    {0x6a0, XXSYM_OK, "near_dwarf", "near_dwarf"},
    {0x700, XXSYM_OK, "wide_symtab", "wide_symtab"},
    {0x7f0, XXSYM_OK, "wide_symtab", "wide_symtab"},
    {0x800, XXSYM_OK, "thunk_pdb", "thunk_pdb"},
    {0x880, XXSYM_E_NOT_FOUND, NULL, "label_symtab"},
    {0x8c0, XXSYM_E_NOT_FOUND, NULL, "data_dwarf"},
    {0x900, XXSYM_OK, "split_dwarf", "split_dwarf"},
    {0xa10, XXSYM_OK, "split_dwarf", "split_dwarf"},
    {0x990, XXSYM_OK, "gap_pdb", "gap_pdb"},
};
static bool agreement_named(const xxsym_symbol_info *s, const char *name)
{
    return s->name && name && strcmp(s->name, name) == 0;
}
static bool agreement_function_kind(const xxsym_symbol_info *s)
{
    return (s->kind & (XXSYM_SYM_FUNCTION | XXSYM_SYM_THUNK)) != 0;
}
static int selection_agreement(void)
{
    static const xxsym_source sources[3] = {XXSYM_SOURCE_SYMTAB, XXSYM_SOURCE_DWARF, XXSYM_SOURCE_PDB};
    xxsym_module_options options;
    xxsym_module_info info = {0};
    xxsym_module *m = NULL;
    xxsym_space *space = NULL;
    xxsym_mapping_id mapping;
    xxsym_backend_vtable tables[3];
    unsigned agreed = 0, function_addresses = 0;
    size_t i, j;
    uint64_t pc;
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    info.struct_size = sizeof(info); info.image_size = 0x1000; info.load_base = 0x500000;
    CHECK(xxsym_module_create(&info, &m) == XXSYM_OK);
    for (i = 0; i < 3; ++i)
    {
        xxsym_backend backend = {0};
        xxsym_backend_vtable table = XXSYM_S_VTABLE(XXSYM_SOURCE_SYMTAB);
        xxsym_s_native *native = calloc(1, sizeof(*native));
        CHECK(native != NULL);
        table.source = sources[i];
        tables[i] = table;
        xxsym_s_init(native, sources[i], &options);
        for (j = 0; j < sizeof(agreement_symbols) / sizeof(agreement_symbols[0]); ++j)
        {
            const agreement_symbol *a = &agreement_symbols[j];
            xxsym_s_record *record;
            if (a->source != sources[i])
                continue;
            CHECK(xxsym_s_add_symbol(native, a->name, a->kind, a->rva, a->size, 0, 0x1000, j + 1, &record) == XXSYM_OK);
            if (a->ranges)
            {
                record->function.ranges = a->ranges;
                record->function.range_count = a->range_count;
            }
        }
        CHECK(xxsym_s_finish(native) == XXSYM_OK);
        backend.vtable = &tables[i]; backend.state = native; backend.info = info;
        CHECK(xxsym_query_attach_backend(m, &backend) == XXSYM_OK);
    }
    CHECK(xxsym_space_create(&space) == XXSYM_OK);
    CHECK(xxsym_space_add_module(space, m, 0x700000, 0x1000, NULL, &mapping) == XXSYM_OK);
    for (i = 0; i < sizeof(agreement_expects) / sizeof(agreement_expects[0]); ++i)
    {
        const agreement_expect *e = &agreement_expects[i];
        xxsym_symbol_info symbol;
        xxsym_func_info function;
        xxsym_status rs = xxsym_module_resolve_address(m, e->rva, NULL, &symbol);
        xxsym_status fs = xxsym_module_get_func_at(m, e->rva, &function);
        CHECK(rs == XXSYM_OK && agreement_named(&symbol, e->resolved));
        CHECK(fs == e->func_status);
        if (e->function)
            CHECK(agreement_named(&function.symbol, e->function) && function.symbol.id == symbol.id);
        else
            CHECK(xxsym_module_get_func_by_id(m, symbol.id, &function) == XXSYM_E_NOT_FOUND);
    }
    /* Exhaustive sweep: every address, module, space and _ex forms. */
    for (pc = 0; pc < 0x1000; ++pc)
    {
        xxsym_symbol_info symbol;
        xxsym_func_info function, by_id;
        xxsym_space_func_info space_function;
        xxsym_status rs = xxsym_module_resolve_address(m, pc, NULL, &symbol);
        xxsym_status fs = xxsym_module_get_func_at(m, pc, &function);
        bool resolved_function = (rs == XXSYM_OK || rs == XXSYM_E_AMBIGUOUS) && agreement_function_kind(&symbol);
        bool have_function = fs == XXSYM_OK || fs == XXSYM_E_AMBIGUOUS;
        CHECK(resolved_function == have_function);
        if (have_function)
        {
            ++function_addresses;
            CHECK(xxsym_module_get_func_by_id(m, symbol.id, &by_id) == XXSYM_OK);
            CHECK(by_id.symbol.id == function.symbol.id && function.symbol.id == symbol.id);
            CHECK(by_id.symbol.name == function.symbol.name);
            ++agreed;
        }
        CHECK(xxsym_module_resolve_address_ex(m, pc + 1, XXSYM_PC_RETURN_ADDRESS, NULL, &symbol) == rs);
        CHECK(xxsym_module_get_func_at_ex(m, pc + 1, XXSYM_PC_RETURN_ADDRESS, &by_id) == fs);
        if (have_function)
            CHECK(by_id.symbol.id == symbol.id);
        rs = xxsym_space_resolve_address(space, 0x700000 + pc, NULL, &symbol);
        fs = xxsym_space_get_func_at(space, 0x700000 + pc, &space_function);
        CHECK(((rs == XXSYM_OK || rs == XXSYM_E_AMBIGUOUS) && agreement_function_kind(&symbol)) ==
              (fs == XXSYM_OK || fs == XXSYM_E_AMBIGUOUS));
        if (fs == XXSYM_OK || fs == XXSYM_E_AMBIGUOUS)
            CHECK(space_function.function.symbol.id == symbol.id && space_function.function.symbol.va == symbol.va);
        fs = xxsym_space_get_func_at_ex(space, 0x700000 + pc + 1, XXSYM_PC_RETURN_ADDRESS, &space_function);
        CHECK(!have_function || (fs == XXSYM_OK || fs == XXSYM_E_AMBIGUOUS));
        if (have_function)
            CHECK(space_function.function.symbol.id == symbol.id);
    }
    CHECK(function_addresses == 0x6c0 && agreed == function_addresses);
    CHECK(xxsym_space_release(space) == XXSYM_OK);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    printf("SELECTION_AGREEMENT: expectations=%u sweep=4096 function_addresses=%u agreed=%u\n",
           (unsigned)(sizeof(agreement_expects) / sizeof(agreement_expects[0])), function_addresses, agreed);
    return 0;
}
int main(int argc, char **argv)
{
    CHECK(capacities() == 0);
    CHECK(native_queries() == 0);
    CHECK(selection_agreement() == 0);
    if (argc == 2) CHECK(shared_locations(argv[1]) == 0);
    printf("API_REVIEW: %u checks, 0 failures; cap=64KiB, filter VA intersection, scan cancellation, mapping inline IDs, shared loclist\n", checks);
    return 0;
}
