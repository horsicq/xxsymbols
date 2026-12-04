/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "../../src/query/xxsym_query_backend.h"
#include <windows.h>
#include <string.h>
#include <stdio.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)
/* Frozen pre-extension input layout, independent from the current header. */
typedef struct original_context {
    uint32_t struct_size;
    uint64_t pc_rva, load_base, frame_base, cfa, tls_base;
    bool has_frame_base, has_cfa, has_tls_base;
    uint8_t address_size;
    bool big_endian;
    size_t max_operations, max_stack, max_result_bytes;
    xxsym_read_register_fn read_register;
    xxsym_read_memory_fn read_memory;
    xxsym_read_il_slot_fn read_il_slot;
    void *user;
    xxsym_cancel_fn cancel;
} original_context;
_Static_assert(sizeof(original_context) == offsetof(xxsym_eval_context, context_flags), "original context size");
_Static_assert(offsetof(original_context, cancel) == offsetof(xxsym_eval_context, cancel), "original field offset");
static xxsym_status reg_read(void *user, xxsym_reg_desc reg, void *bytes, size_t count)
{
    uint64_t value = reg.reg == XXSYM_REG_X86_RSP ? 0x8000 : 0x9000;
    size_t i;
    (void)user;
    if (count != 8) return XXSYM_E_UNAVAILABLE;
    for (i = 0; i < count; ++i) ((unsigned char *)bytes)[i] = (unsigned char)(value >> (i * 8));
    return XXSYM_OK;
}
static void no_close(void *state) { (void)state; }
static xxsym_status resolve(void *state, uint64_t pc, const xxsym_query_filter *filter, xxsym_symbol_info *out)
{
    (void)state; (void)filter;
    if (pc < 240 || pc >= 256) return XXSYM_E_NOT_FOUND;
    memset(out, 0, sizeof(*out));
    out->kind = XXSYM_SYM_FUNCTION;
    out->id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 1);
    out->rva = 240;
    out->size = 16;
    out->name = "boundary";
    return XXSYM_OK;
}
static xxsym_status line_at(void *state, uint64_t pc, xxsym_line_info *out)
{
    (void)state;
    if (pc < 240 || pc >= 256) return XXSYM_E_NOT_FOUND;
    memset(out, 0, sizeof(*out));
    out->file = "boundary.c";
    out->line = 1;
    out->range.start_rva = 240;
    out->range.end_rva = 256;
    return XXSYM_OK;
}
static xxsym_status func_at(void *state, uint64_t pc, xxsym_func_info *out)
{
    memset(out, 0, sizeof(*out));
    return resolve(state, pc, NULL, &out->symbol);
}
static xxsym_status inline_at(void *state, uint64_t pc, xxsym_inline_stack *out)
{
    static const xxsym_inline_frame frame = {
        .function_name = "boundary", .line = {.file = "boundary.c", .range = {240, 256}}
    };
    (void)state;
    if (pc < 240 || pc >= 256) return XXSYM_E_NOT_FOUND;
    memset(out, 0, sizeof(*out));
    out->frames = &frame;
    out->count = 1;
    return XXSYM_OK;
}
static xxsym_status enum_late_error(void *state, const xxsym_query_filter *filter, xxsym_symbol_fn cb, void *user)
{
    xxsym_symbol_info symbol;
    xxsym_status status;
    (void)filter;
    status = resolve(state, 240, NULL, &symbol);
    if (status == XXSYM_OK) status = cb(user, &symbol);
    return status == XXSYM_OK ? XXSYM_E_BAD_FORMAT : status;
}
static xxsym_status count_symbol(void *user, const xxsym_space_symbol_info *symbol)
{
    if (symbol->symbol.va != symbol->mapping.load_base + 240) return XXSYM_E_BAD_FORMAT;
    ++*(size_t *)user;
    return XXSYM_OK;
}
static xxsym_status error_symbol(void *user, const xxsym_space_symbol_info *symbol)
{
    (void)user; (void)symbol;
    return XXSYM_E_IO;
}
static int mapping_contract(xxsym_module *module)
{
    xxsym_space *space;
    xxsym_mapping_id first, second;
    xxsym_backend_vtable table = {0};
    xxsym_backend backend = {0};
    xxsym_symbol_info symbol;
    xxsym_line_info line;
    xxsym_func_info function;
    xxsym_space_func_info mapped;
    xxsym_inline_stack inline_module;
    xxsym_space_inline_stack stack;
    xxsym_query_filter filter = {0};
    size_t count = 0;
    table.struct_size = sizeof(table);
    table.abi_version = XXSYM_QUERY_ABI_VERSION;
    table.source = XXSYM_SOURCE_PDB;
    table.close = no_close;
    table.resolve_address = resolve;
    table.addr_to_line = line_at;
    table.func_at = func_at;
    table.inline_stack = inline_at;
    table.enum_symbols = enum_late_error;
    backend.vtable = &table;
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_OK);
    CHECK(xxsym_space_create(&space) == XXSYM_OK);
    CHECK(xxsym_space_add_module(space, module, 0x1000, 256, "first", &first) == XXSYM_OK);
    CHECK(xxsym_space_add_module(space, module, 0x1100, 256, "second", &second) == XXSYM_OK);
    CHECK(xxsym_space_resolve_address(space, 0x1100, NULL, &symbol) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_space_resolve_address_ex(space, 0x1100, XXSYM_PC_RETURN_ADDRESS, NULL, &symbol) == XXSYM_OK && !strcmp(symbol.module_name, "first"));
    CHECK(xxsym_space_addr_to_line_ex(space, 0x1100, XXSYM_PC_RETURN_ADDRESS, &line) == XXSYM_OK && line.start_va == 0x10f0);
    CHECK(xxsym_space_get_func_at_ex(space, 0x1100, XXSYM_PC_RETURN_ADDRESS, &mapped) == XXSYM_OK && mapped.mapping.id == first);
    CHECK(xxsym_space_get_inline_stack_ex(space, 0x1100, XXSYM_PC_RETURN_ADDRESS, &stack) == XXSYM_OK && stack.mapping.id == first && stack.frames[0].line.start_va == 0x10f0);
    xxsym_free(stack.frames);
    CHECK(xxsym_module_resolve_address_ex(module, 0, XXSYM_PC_RETURN_ADDRESS, NULL, &symbol) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_addr_to_line_ex(module, 0, XXSYM_PC_RETURN_ADDRESS, &line) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_get_func_at_ex(module, 0, XXSYM_PC_RETURN_ADDRESS, &function) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_get_inline_stack_ex(module, 0, XXSYM_PC_RETURN_ADDRESS, &inline_module) == XXSYM_E_NOT_FOUND);
    filter.struct_size = sizeof(filter);
    filter.limit = 1;
    CHECK(xxsym_space_enum_symbols(space, 0, &filter, count_symbol, &count) == XXSYM_OK && count == 1);
    CHECK(xxsym_space_enum_symbols(space, 0, NULL, count_symbol, &count) == XXSYM_E_BAD_FORMAT);
    CHECK(xxsym_space_enum_symbols(space, 0, NULL, error_symbol, NULL) == XXSYM_E_IO);
    CHECK(xxsym_space_release(space) == XXSYM_OK);
    return 0;
}
static xxsym_status cfi(void *state, uint64_t pc, xxsym_unwind_info *out)
{
    static const unsigned char expression[] = {0x77, 0x10};
    static const unsigned char recursive[] = {0x9c};
    (void)state;
    memset(out, 0, sizeof(*out));
    out->kind = XXSYM_UNWIND_DWARF_CFI;
    out->cfa_register.reg = pc < 20 ? XXSYM_REG_X86_RSP : XXSYM_REG_X86_RBP;
    out->cfa_register.bit_width = 64;
    out->cfa_offset = 16;
    if (pc >= 40)
    {
        out->cfa_expression = pc >= 60 ? recursive : expression;
        out->cfa_expression_size = pc >= 60 ? sizeof(recursive) : sizeof(expression);
    }
    return XXSYM_OK;
}
int main(void)
{
    xxsym_module_info info = {0};
    xxsym_module *module;
    xxsym_backend backend = {0};
    xxsym_backend_vtable table = {0};
    xxsym_func_info function = {0};
    xxsym_variable local = {0}, parameter;
    xxsym_loc_range frame = {0}, param = {0}, location = {0};
    xxsym_eval_context eval = {0};
    xxsym_eval_result result;
    xxsym_loc_list list;
    uint64_t value;
    unsigned char expression[] = {0x9c};
    SYSTEM_INFO system;
    unsigned char *pages;
    xxsym_eval_context *old;
    DWORD protection;
    size_t old_size = offsetof(xxsym_eval_context, context_flags);
    info.struct_size = sizeof(info);
    info.machine = XXSYM_MACHINE_X64;
    info.address_size = 8;
    info.image_size = 256;
    CHECK(xxsym_module_create(&info, &module) == XXSYM_OK);
    table.struct_size = sizeof(table);
    table.abi_version = XXSYM_QUERY_ABI_VERSION;
    table.source = XXSYM_SOURCE_UNWIND;
    table.close = no_close;
    table.unwind_info = cfi;
    backend.vtable = &table;
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_OK);
    eval.struct_size = sizeof(eval);
    eval.read_register = reg_read;
    frame.location.struct_size = sizeof(frame.location);
    frame.location.kind = XXSYM_LOC_REGISTER;
    frame.location.reg.reg = XXSYM_REG_X86_RBP;
    frame.location.reg.bit_width = 64;
    param = frame;
    param.location.reg.reg = XXSYM_REG_X86_RSP;
    function.frame_base.items = &frame;
    function.frame_base.count = 1;
    function.parameter_base.items = &param;
    function.parameter_base.count = 1;
    location.location.struct_size = sizeof(location.location);
    location.location.kind = XXSYM_LOC_FRAME_REL;
    location.location.offset = 24;
    local.id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 1);
    local.kind = XXSYM_VAR_LOCAL;
    local.locations.items = &location;
    local.locations.count = 1;
    parameter = local;
    parameter.kind = XXSYM_VAR_PARAM;
    CHECK(xxsym_eval_frame_base(module, &function, &eval, &value) == XXSYM_OK && value == 0x9000);
    CHECK(xxsym_eval_parameter_base(module, &function, &eval, &value) == XXSYM_OK && value == 0x8000);
    eval.has_frame_base = true;
    eval.frame_base = 0x9000;
    CHECK(xxsym_eval_variable(module, &function, &local, &eval, &result) == XXSYM_OK && result.address == 0x9018);
    CHECK(xxsym_eval_variable(module, &function, &parameter, &eval, &result) == XXSYM_OK && result.address == 0x8018);
    function.parameter_base.count = 0;
    CHECK(xxsym_eval_variable(module, &function, &parameter, &eval, &result) == XXSYM_E_UNAVAILABLE);
    function.parameter_base.count = 1;
    location.location.kind = XXSYM_LOC_UNAVAILABLE;
    eval.read_register = NULL;
    CHECK(xxsym_eval_variable(module, &function, &local, &eval, &result) == XXSYM_E_UNAVAILABLE);
    eval.read_register = reg_read;
    location.location.kind = XXSYM_LOC_FRAME_REL;
    frame.location.kind = XXSYM_LOC_DWARF_EXPR;
    frame.location.bytes = expression;
    frame.location.byte_count = sizeof(expression);
    CHECK(xxsym_eval_frame_base(module, &function, &eval, &value) == XXSYM_OK && value == 0x8010);
    eval.pc_rva = 20;
    CHECK(xxsym_eval_frame_base(module, &function, &eval, &value) == XXSYM_OK && value == 0x9010);
    eval.pc_rva = 40;
    CHECK(xxsym_eval_frame_base(module, &function, &eval, &value) == XXSYM_OK && value == 0x8010);
    eval.pc_rva = 60;
    CHECK(xxsym_eval_frame_base(module, &function, &eval, &value) == XXSYM_E_BAD_FORMAT);
    eval.pc_rva = 20;
    eval.max_operations = 1;
    CHECK(xxsym_eval_frame_base(module, &function, &eval, &value) == XXSYM_E_LIMIT);
    eval.max_operations = 0;
    GetSystemInfo(&system);
    pages = VirtualAlloc(NULL, (size_t)system.dwPageSize * 2, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    CHECK(pages != NULL);
    CHECK(VirtualProtect(pages + system.dwPageSize, system.dwPageSize, PAGE_NOACCESS, &protection));
    old = (xxsym_eval_context *)(pages + system.dwPageSize - old_size);
    memcpy(old, &eval, old_size);
    old->struct_size = (uint32_t)old_size;
    CHECK(xxsym_eval_frame_base(module, &function, old, &value) == XXSYM_OK && value == 0x9010);
    CHECK(VirtualFree(pages, 0, MEM_RELEASE));
    CHECK(mapping_contract(module) == 0);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    /* Unset endian/width inherit a big-endian target; explicit little endian
     * remains available in the extension. Old-prefix true remains explicit. */
    info.big_endian = true;
    info.address_size = 4;
    CHECK(xxsym_module_create(&info, &module) == XXSYM_OK);
    memset(&eval, 0, sizeof(eval));
    eval.struct_size = sizeof(eval);
    location.location.kind = XXSYM_LOC_ADDRESS;
    location.location.address_rva = 0x12345678;
    location.location.offset = 0;
    location.location.stack_value = true;
    list.items = &location;
    list.count = 1;
    CHECK(xxsym_eval_location(module, &list, &eval, &result) == XXSYM_OK && result.byte_count == 4 && result.bytes[0] == 0x12);
    (void)xxsym_free(result.bytes);
    eval.context_flags = XXSYM_EVAL_EXPLICIT_ENDIAN;
    CHECK(xxsym_eval_location(module, &list, &eval, &result) == XXSYM_OK && result.byte_count == 4 && result.bytes[0] == 0x78);
    (void)xxsym_free(result.bytes);
    eval.context_flags = UINT64_MAX;
    CHECK(xxsym_eval_location(module, &list, &eval, &result) == XXSYM_E_INVALID_ARGUMENT);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    printf("EXTENSIONS_CONTRACT_OK: distinct PDB local/parameter bases; automatic CFA at 3 PCs; recursive CFA rejection; guarded context %zu/%zu bytes; endian/width inheritance; budgets\n",
           sizeof(original_context), sizeof(eval));
    return 0;
}
