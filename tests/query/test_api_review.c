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
    CHECK(xxsym_module_get_func_at(m, 0x150, &function) == XXSYM_OK && function.symbol.source == XXSYM_SOURCE_DWARF);
    CHECK(xxsym_module_get_func_by_id(m, symbol.id, &function) == XXSYM_OK && function.symbol.source == XXSYM_SOURCE_SYMTAB);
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
int main(int argc, char **argv)
{
    CHECK(capacities() == 0);
    CHECK(native_queries() == 0);
    if (argc == 2) CHECK(shared_locations(argv[1]) == 0);
    printf("API_REVIEW: %u checks, 0 failures; cap=64KiB, filter VA intersection, scan cancellation, mapping inline IDs, shared loclist\n", checks);
    return 0;
}
