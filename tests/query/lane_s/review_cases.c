/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#define main lane_s_original_main
#include "../test_lane_s.c"
#undef main
#include <windows.h>

/* Intercept the production file-open boundary: unsafe-path regressions cannot
 * contact a server, even when running against the vulnerable implementation. */
static size_t remote_attempts;
static xx_io_device *review_open_w(const wchar_t *, const char *);
#define xx_io_file_open_w review_open_w
#include "../../../src/query/symtab/xxsym_native.c"
#undef xx_io_file_open_w
#include "../../../src/query/pdb/xxsym_pdb_query.c"

static const char *fixture_dir;

static xx_io_device *review_open_w(const wchar_t *path, const char *mode)
{
    size_t i;
    bool unsafe = (path[0] == L'\\' || path[0] == L'/') && (path[1] == L'\\' || path[1] == L'/');
    for (i = 0; path[i]; i++)
    {
        if (path[i] == L':' && i != 1)
        {
            unsafe = true;
        }
    }
    if (unsafe)
    {
        remote_attempts++;
        return NULL;
    }
    return xx_io_file_open_w(path, mode);
}

static void fixture_path(char path[4096], const char *name)
{
    (void)snprintf(path, 4096, "%s/%s", fixture_dir, name);
}

static xxsym_status open_fixture(const char *name, uint32_t mask, const char *debug, xxsym_module **module)
{
    char path[4096];
    xxsym_module_options options;
    fixture_path(path, name);
    xxsym_module_default_options(&options);
    options.source_mask = mask;
    options.debug_path = debug;
    options.enable_demangle = false;
    return xxsym_module_open_file(path, &options, module);
}

static void review_macho_guard(test_state *t)
{
    SYSTEM_INFO system;
    uint8_t *allocation;
    uint8_t *bytes;
    xx_query_image image;
    GetSystemInfo(&system);
    allocation = VirtualAlloc(NULL, (size_t)system.dwPageSize * 2, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(allocation != NULL);
    if (!allocation)
    {
        return;
    }
    CHECK(VirtualAlloc(allocation, system.dwPageSize, MEM_COMMIT, PAGE_READWRITE) != NULL);
    bytes = allocation + system.dwPageSize - 48;
    memset(bytes, 0, 48);
    u32(bytes, 0xfeedfacf);
    u32(bytes + 16, 2);
    u32(bytes + 20, 16);
    u32(bytes + 36, 16);
    CHECK(xx_query_macho_open(bytes, 48, 0, &image) == -1);
    VirtualFree(allocation, 0, MEM_RELEASE);
}

static void review_elf_names_guard(test_state *t)
{
    SYSTEM_INFO system;
    uint8_t *allocation;
    uint8_t *bytes;
    xx_query_image image;
    GetSystemInfo(&system);
    allocation = VirtualAlloc(NULL, (size_t)system.dwPageSize * 3, MEM_RESERVE, PAGE_NOACCESS);
    CHECK(allocation != NULL);
    if (!allocation)
    {
        return;
    }
    CHECK(VirtualAlloc(allocation, system.dwPageSize, MEM_COMMIT, PAGE_READWRITE) != NULL);
    bytes = allocation + system.dwPageSize - 192;
    memset(bytes, 0, 192);
    memcpy(bytes, "\177ELF\2\1\1", 7);
    u64(bytes + 40, 64);
    u16(bytes + 58, 64);
    u16(bytes + 60, 2);
    u16(bytes + 62, 1);
    section(bytes + 128, 0, 8, 0, 0, 0x1000, 16, 0, 0);
    CHECK(xx_query_elf_open(bytes, 192, &image) == -1);
    VirtualFree(allocation, 0, MEM_RELEASE);
}

static void review_debuglink_nobits(test_state *t)
{
    uint8_t bytes[1024];
    xx_query_image image;
    xx_query_debuglink link;
    make_elf(bytes);
    memcpy(bytes + 512, "\0.shstrtab\0.strtab\0.gnu_debuglink\0.text\0", 40);
    u64(bytes + 128 + 32, 40);
    section(bytes + 256, 19, 8, 0, 0, 950, 8, 0, 0);
    memcpy(bytes + 950, "x\0\0\0\0\0\0\0", 8);
    CHECK(xx_query_elf_open(bytes, sizeof(bytes), &image) == 0);
    CHECK(xx_query_elf_debuglink(&image, &link) == -1);
}

static void review_split_base(test_state *t)
{
    const char *names[] = {"split.elf", "split_based.elf"};
    size_t i;
    for (i = 0; i < 2; i++)
    {
        xxsym_module *module = NULL;
        xxsym_func_info function;
        xxsym_status status = open_fixture(names[i], XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF), NULL, &module);
        CHECK(status == XXSYM_OK);
        if (!module)
        {
            continue;
        }
        status = xxsym_module_get_func_at(module, 0x1015, &function);
        CHECK(status == XXSYM_OK);
        if (!status)
        {
            CHECK(function.range_count == 1 && function.ranges[0].start_rva == 0x1010 && function.ranges[0].end_rva == 0x1020);
            CHECK(function.variable_count == 1 && function.variables[0].locations.count == 1);
            if (function.variable_count && function.variables[0].locations.count)
            {
                CHECK(function.variables[0].locations.items[0].range.start_rva == 0x1010);
                CHECK(function.variables[0].locations.items[0].range.end_rva == 0x1020);
            }
        }
        xxsym_module_release(module);
    }
}

static void review_width(test_state *t)
{
    static const uint8_t expressions[][10] = {
        {0x0c, 0xff, 0xff, 0xff, 0xff, 0x31, 0x22},
        {0x0c, 0xff, 0xff, 0xff, 0xff, 0x30, 0x2d},
        {0x0c, 0x00, 0x00, 0x00, 0x80, 0x31, 0x26},
        {0x0c, 0xff, 0xff, 0xff, 0xff, 0x19},
        {0x0c, 0xfe, 0xff, 0xff, 0xff, 0x32, 0x1b}};
    const size_t lengths[] = {7, 7, 7, 6, 7};
    const uint64_t expected[] = {0, 1, 0xc0000000, 1, 0xffffffff};
    xxsym_module_info info = {0};
    xxsym_module *module = NULL;
    xxsym_eval_context context = {0};
    xxsym_loc_range range = {0};
    xxsym_loc_list list = {&range, 1};
    size_t i;
    info.struct_size = sizeof(info);
    info.machine = XXSYM_MACHINE_X86;
    info.address_size = 4;
    CHECK(xxsym_module_create(&info, &module) == XXSYM_OK);
    context.struct_size = sizeof(context);
    context.address_size = 4;
    range.location.struct_size = sizeof(range.location);
    range.location.kind = XXSYM_LOC_DWARF_EXPR;
    range.location.address_size = 4;
    for (i = 0; i < sizeof(lengths) / sizeof(lengths[0]); i++)
    {
        xxsym_eval_result result = {0};
        range.location.bytes = expressions[i];
        range.location.byte_count = lengths[i];
        CHECK(xxsym_eval_location(module, &list, &context, &result) == XXSYM_OK);
        CHECK(result.kind == XXSYM_EVAL_ADDRESS && result.address == expected[i]);
        xxsym_free(result.bytes);
    }
    xxsym_module_release(module);
}

static xxsym_status review_be_register(void *user, xxsym_reg_desc reg, void *bytes, size_t count)
{
    static const uint8_t value[] = {0x12, 0x34, 0x56, 0x78};
    (void)user;
    (void)reg;
    if (count != 4)
    {
        return XXSYM_E_UNAVAILABLE;
    }
    memcpy(bytes, value, count);
    return XXSYM_OK;
}

static void review_be_pieces(test_state *t)
{
    const uint8_t expression[] = {0x50, 0x9d, 8, 0};
    xxsym_module_info info = {0};
    xxsym_module *module = NULL;
    xxsym_eval_context context = {0};
    xxsym_location reg = {0};
    xxsym_location_piece piece = {&reg, 0, 0, 8};
    xxsym_loc_range range = {0};
    xxsym_loc_list list = {&range, 1};
    xxsym_eval_result result = {0};
    info.struct_size = sizeof(info);
    info.machine = XXSYM_MACHINE_ARM32;
    info.address_size = 4;
    info.big_endian = true;
    CHECK(xxsym_module_create(&info, &module) == XXSYM_OK);
    context.struct_size = sizeof(context);
    context.address_size = 4;
    context.big_endian = true;
    context.read_register = review_be_register;
    range.location.struct_size = sizeof(range.location);
    range.location.kind = XXSYM_LOC_DWARF_EXPR;
    range.location.address_size = 4;
    range.location.big_endian = true;
    range.location.bytes = expression;
    range.location.byte_count = sizeof(expression);
    CHECK(xxsym_eval_location(module, &list, &context, &result) == XXSYM_OK);
    CHECK(result.byte_count == 1 && result.bytes && result.bytes[0] == 0x78);
    xxsym_free(result.bytes);
    reg.struct_size = sizeof(reg);
    reg.kind = XXSYM_LOC_REGISTER;
    CHECK(xxsym_reg_from_dwarf(XXSYM_MACHINE_ARM32, 0, &reg.reg) == XXSYM_OK);
    range.location.kind = XXSYM_LOC_PIECES;
    range.location.pieces = &piece;
    range.location.piece_count = 1;
    memset(&result, 0, sizeof(result));
    CHECK(xxsym_eval_location(module, &list, &context, &result) == XXSYM_OK);
    CHECK(result.byte_count == 1 && result.bytes && result.bytes[0] == 0x78);
    xxsym_free(result.bytes);
    xxsym_module_release(module);
}

static void review_thumb(test_state *t)
{
    xxsym_module *module = NULL;
    xxsym_symbol_info symbol;
    CHECK(open_fixture("thumb.elf", XXSYM_SOURCE_BIT(XXSYM_SOURCE_SYMTAB), NULL, &module) == XXSYM_OK);
    if (module)
    {
        CHECK(xxsym_module_resolve_address(module, 0x1000, NULL, &symbol) == XXSYM_OK);
        CHECK(xxsym_module_resolve_name(module, "thumb_fn", 0, &symbol) == XXSYM_OK && symbol.rva == 0x1000 && symbol.size == 4);
        CHECK(xxsym_module_resolve_address(module, 0x1003, NULL, &symbol) == XXSYM_OK && symbol.displacement == 3);
        CHECK(xxsym_module_resolve_address(module, 0x1004, NULL, &symbol) == XXSYM_E_NOT_FOUND);
        xxsym_module_release(module);
    }
}

static void review_values(test_state *t)
{
    const char *names[] = {"values.elf", "values_zero.elf"};
    size_t i;
    for (i = 0; i < 2; i++)
    {
        xxsym_module *module = NULL;
        xxsym_symbol_info symbol;
        CHECK(open_fixture(names[i], XXSYM_SOURCE_BIT(XXSYM_SOURCE_SYMTAB), NULL, &module) == XXSYM_OK);
        if (module)
        {
            CHECK(xxsym_module_resolve_name(module, "absolute_seven", 0, &symbol) == XXSYM_OK && symbol.kind == XXSYM_SYM_CONSTANT);
            CHECK(xxsym_module_resolve_address(module, 7, NULL, &symbol) == XXSYM_E_NOT_FOUND);
            CHECK(xxsym_module_resolve_name(module, "thread_local", 0, &symbol) == XXSYM_OK && symbol.kind == XXSYM_SYM_TLS && symbol.rva == 0x2004);
            CHECK(xxsym_module_resolve_address(module, 4, NULL, &symbol) == XXSYM_E_NOT_FOUND);
            xxsym_module_release(module);
        }
        {
            char path[4096];
            xxsym_backend_input input = {0};
            xxsym_backend backend = {0};
            xxsym_module_options options;
            xxsym_loc_list locations = {0};
            fixture_path(path, names[i]);
            input.kind = XXSYM_INPUT_FILE;
            input.path = path;
            xxsym_module_default_options(&options);
            options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_SYMTAB);
            CHECK(xxsym_symtab_query_open(&input, &options, &backend) == XXSYM_OK);
            if (backend.state)
            {
                CHECK(backend.vtable->resolve_name(backend.state, "absolute_seven", 0, &symbol) == XXSYM_OK);
                CHECK(xxsym_s_symbol_location(backend.state, symbol.id, &locations) == XXSYM_OK);
                CHECK(locations.count == 1 && locations.items[0].location.kind == XXSYM_LOC_CONSTANT);
                if (locations.count)
                {
                    CHECK(xx_query_read_uint(locations.items[0].location.bytes,
                                             (unsigned)locations.items[0].location.byte_count, false) == 7);
                }
                CHECK(backend.vtable->resolve_name(backend.state, "thread_local", 0, &symbol) == XXSYM_OK);
                CHECK(xxsym_s_symbol_location(backend.state, symbol.id, &locations) == XXSYM_OK);
                CHECK(locations.count == 1 && locations.items[0].location.kind == XXSYM_LOC_TLS_OFFSET &&
                      locations.items[0].location.offset == 4);
                backend.vtable->close(backend.state);
            }
        }
    }
}

static void review_aliases(test_state *t)
{
    xxsym_module_options options;
    xxsym_s_native *native = xx_mem_calloc(1, sizeof(*native));
    const xxsym_range ranges_f[] = {{0x100, 0x110}, {0x1f0, 0x200}};
    const xxsym_range ranges_g[] = {{0x100, 0x180}, {0x1f0, 0x200}};
    const xxsym_range shifted_g[] = {{0x100, 0x108}, {0x108, 0x118}, {0x1f0, 0x200}};
    xxsym_symbol_info symbol;
    xxsym_query_filter filter = {0};
    xxsym_module_default_options(&options);
    options.enable_demangle = false;
    xxsym_s_init(native, XXSYM_SOURCE_DWARF, &options);
    CHECK(xxsym_s_add_symbol(native, "f", XXSYM_SYM_FUNCTION, 0x100, 0x100, 0x100, 0x200, 1, NULL) == XXSYM_OK);
    CHECK(xxsym_s_add_symbol(native, "g", XXSYM_SYM_FUNCTION, 0x100, 0x100, 0x100, 0x200, 2, NULL) == XXSYM_OK);
    native->records[0].function.ranges = ranges_f;
    native->records[0].function.range_count = 2;
    native->records[1].function.ranges = ranges_g;
    native->records[1].function.range_count = 2;
    CHECK(xxsym_s_finish(native) == XXSYM_OK);
    CHECK(xxsym_s_resolve_address(native, 0x150, NULL, &symbol) == XXSYM_OK && symbol.alias_count == 1 && !strcmp(symbol.raw_name, "g"));
    filter.struct_size = sizeof(filter);
    filter.pattern = "g";
    CHECK(xxsym_s_resolve_address(native, 0x105, &filter, &symbol) == XXSYM_OK && symbol.alias_count == 1);
    CHECK(xxsym_s_resolve_address(native, 0x1f5, NULL, &symbol) == XXSYM_E_AMBIGUOUS && symbol.alias_count == 2);
    native->records[1].function.ranges = shifted_g;
    native->records[1].function.range_count = 3;
    CHECK(xxsym_s_resolve_address(native, 0x10c, NULL, &symbol) == XXSYM_OK && symbol.alias_count == 1);
    xxsym_s_close(native);
}

static void review_parameter_base(test_state *t)
{
    char path[4096];
    xxsym_backend_input input = {0};
    xxsym_backend backend = {0};
    xxsym_module_options options;
    pdb_state *state;
    size_t i;
    bool tested = false;
    fixture_path(path, "fixture.pdb");
    input.kind = XXSYM_INPUT_FILE;
    input.path = path;
    xxsym_module_default_options(&options);
    options.enable_demangle = false;
    CHECK(xxsym_pdb_query_open(&input, &options, &backend) == XXSYM_OK);
    if (!backend.state)
    {
        return;
    }
    state = backend.state;
    for (i = 0; i < state->s.count; i++)
    {
        xxsym_s_record *record = &state->s.records[i];
        size_t mi = (size_t)(record->native_id >> 32);
        size_t pi = (size_t)(record->native_id & UINT32_MAX);
        if (record->symbol.kind == XXSYM_SYM_FUNCTION && mi < state->module_count && pi < state->modules[mi].procs.proc_count)
        {
            xx_ms_pdb_proc_detail *proc = &state->modules[mi].procs.procs[pi];
            proc->frame_local_base_reg = 0;
            proc->frame_param_base_reg = 2;
            CHECK(pdb_function(&state->s, record) == XXSYM_OK);
            CHECK(record->function.frame_base.count == 1 && record->function.frame_base.items[0].location.kind == XXSYM_LOC_UNAVAILABLE);
            CHECK(record->function.parameter_base.count == 1 && record->function.parameter_base.items[0].location.kind == XXSYM_LOC_REGISTER);
            tested = true;
            break;
        }
    }
    CHECK(tested);
    backend.vtable->close(backend.state);
}

static void review_nested(test_state *t)
{
    xxsym_module *module = NULL;
    xxsym_func_info function;
    CHECK(open_fixture("nested.elf", XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF), NULL, &module) == XXSYM_OK);
    if (module)
    {
        CHECK(xxsym_module_get_func_at(module, 0x1001, &function) == XXSYM_OK);
        CHECK(function.variable_count == 1 && !strcmp(function.variables[0].name, "a"));
        CHECK(!(function.flags & XXSYM_FUNC_VARIADIC));
        CHECK(xxsym_module_get_func_at(module, 0x1041, &function) == XXSYM_OK);
        CHECK(function.variable_count == 1 && !strcmp(function.variables[0].name, "b") && (function.flags & XXSYM_FUNC_VARIADIC));
        xxsym_module_release(module);
    }
}

static void review_index(test_state *t)
{
    const char *names[] = {"bad_index.elf", "good_index.elf"};
    size_t i;
    for (i = 0; i < 2; i++)
    {
        xxsym_module *module = NULL;
        xxsym_func_info function;
        CHECK(open_fixture(names[i], XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF), NULL, &module) == XXSYM_OK);
        if (module)
        {
            CHECK(xxsym_module_get_func_at(module, 0x1001, &function) == (i ? XXSYM_OK : XXSYM_E_BAD_FORMAT));
            xxsym_module_release(module);
        }
    }
}

static void review_inline_reuse(test_state *t, const char *name, uint32_t source)
{
    xxsym_module *module = NULL;
    xxsym_symbol_info symbol;
    xxsym_inline_stack first = {0};
    xxsym_inline_stack next = {0};
    size_t i;
    CHECK(open_fixture(name, XXSYM_SOURCE_BIT(source), NULL, &module) == XXSYM_OK);
    if (!module)
    {
        return;
    }
    CHECK(xxsym_module_resolve_name(module, source == XXSYM_SOURCE_PDB ? "main" : "thumb_fn", 0, &symbol) == XXSYM_OK);
    CHECK(xxsym_module_get_inline_stack(module, symbol.rva, &first) == XXSYM_OK);
    for (i = 0; i < 64; i++)
    {
        CHECK(xxsym_module_get_inline_stack(module, symbol.rva, &next) == XXSYM_OK);
        CHECK(first.frames == next.frames && first.count == next.count);
    }
    CHECK(first.frames && first.frames[0].function_name != NULL);
    xxsym_module_release(module);
    {
        xxsym_s_native *native = xx_mem_calloc(1, sizeof(*native));
        xxsym_module_options options;
        xxsym_inline_stack retained = {0};
        xxsym_inline_stack other = {0};
        xxsym_module_default_options(&options);
        options.max_records = 2;
        options.enable_demangle = false;
        xxsym_s_init(native, XXSYM_SOURCE_SYMTAB, &options);
        CHECK(xxsym_s_add_symbol(native, "bounded", XXSYM_SYM_FUNCTION, 10, 10, 0, 40, 0, NULL) == XXSYM_OK);
        CHECK(xxsym_s_finish(native) == XXSYM_OK);
        CHECK(xxsym_s_inlines(native, 10, &retained) == XXSYM_OK);
        CHECK(xxsym_s_inlines(native, 11, &other) == XXSYM_OK);
        CHECK(xxsym_s_inlines(native, 12, &other) == XXSYM_OK);
        CHECK(other.frames == retained.frames && native->inline_cache_count == 1);
        CHECK(xxsym_s_inlines(native, 10, &other) == XXSYM_OK && other.frames == retained.frames);
        CHECK(!strcmp(retained.frames[0].function_name, "bounded"));
        xxsym_s_close(native);
    }
}

static void review_debuglink_status(test_state *t)
{
    xxsym_module *module = NULL;
    CHECK(open_fixture("bad_link.elf", XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF), NULL, &module) == XXSYM_E_BAD_FORMAT);
    if (module)
    {
        xxsym_module_release(module);
    }
}

static void review_cancel_companion(test_state *t)
{
    char path[4096];
    xxsym_backend_input input = {0};
    xxsym_module_options options;
    pdb_state state = {0};
    fixture_path(path, "fixture.exe");
    input.kind = XXSYM_INPUT_FILE;
    input.path = path;
    xxsym_module_default_options(&options);
    xxsym_s_init(&state.s, XXSYM_SOURCE_PDB, &options);
    CHECK(xxsym_s_input(&input, &options, &state.s) == XXSYM_OK);
    options.cancel = cancel_now;
    CHECK(pdb_open_companion(&state, &input, &options) == XXSYM_E_CANCELLED);
    if (state.pdb)
    {
        xx_ms_pdb_close(state.pdb);
    }
    if (state.pdb_device)
    {
        xx_io_close(state.pdb_device);
    }
    xx_io_close(state.s.device);
    xxsym_input_release(state.s.image);
    xx_arena_free(&state.s.arena);
}

static void review_companion_error(test_state *t, bool pdb)
{
    char corrupt[4096];
    xxsym_module *module = NULL;
    fixture_path(corrupt, pdb ? "corrupt.pdb" : "corrupt.elf");
    CHECK(open_fixture(pdb ? "fixture.exe" : "stripped.elf",
                       XXSYM_SOURCE_BIT(pdb ? XXSYM_SOURCE_PDB : XXSYM_SOURCE_DWARF) | XXSYM_SOURCE_BIT(XXSYM_SOURCE_SYMTAB),
                       corrupt, &module) == XXSYM_E_BAD_FORMAT);
    if (module)
    {
        xxsym_module_release(module);
    }
}

static void review_paths(test_state *t)
{
    char path[4096];
    xxsym_backend_input input = {0};
    xxsym_module_options options;
    pdb_state state = {0};
    size_t i;
    static const char *const rejected[] = {
        "\\\\server\\share\\x.pdb", "//server/share/x.pdb", "\\/server/share/x.pdb", "\\\\.\\pipe\\x",
        "\\\\?\\UNC\\server\\share\\x", "\\??\\C:\\x", "https://server/x", "file:///C:/x", "C:\\x:stream",
        "C:\\NUL.pdb", "CON", "C:\\temp\\COM1.dwo"};
    for (i = 0; i < sizeof(rejected) / sizeof(rejected[0]); i++)
    {
        CHECK(!xxsym_s_local_path(rejected[i]));
    }
    CHECK(xxsym_s_local_path("C:\\local\\symbols.pdb"));
    CHECK(xxsym_s_local_path("relative/symbols.dwo"));
    CHECK(xxsym_s_local_path("\\\\?\\C:\\local\\symbols.pdb"));
    fixture_path(path, "fixture.exe");
    input.kind = XXSYM_INPUT_FILE;
    input.path = path;
    xxsym_module_default_options(&options);
    xxsym_s_init(&state.s, XXSYM_SOURCE_PDB, &options);
    CHECK(xxsym_s_input(&input, &options, &state.s) == XXSYM_OK);
    for (i = 0; i + 32 < state.s.input_size; i++)
    {
        if (!memcmp(state.s.input_bytes + i, "RSDS", 4))
        {
            const char *remote = "\\\\review.invalid\\share\\absent.pdb";
            size_t length = strlen((const char *)state.s.input_bytes + i + 24);
            CHECK(length >= strlen(remote));
            if (length >= strlen(remote))
            {
                memset((uint8_t *)state.s.input_bytes + i + 24, 0, length);
                memcpy((uint8_t *)state.s.input_bytes + i + 24, remote, strlen(remote));
            }
            break;
        }
    }
    CHECK(i + 32 < state.s.input_size);
    remote_attempts = 0;
    (void)pdb_open_companion(&state, &input, &options);
    CHECK(remote_attempts == 0);
    xx_io_close(state.s.device);
    xxsym_input_release(state.s.image);
    xx_arena_free(&state.s.arena);
    {
        const char *names[] = {"remote_dwo.elf", "remote_compdir.elf"};
        for (i = 0; i < 2; i++)
        {
            xxsym_module *module = NULL;
            remote_attempts = 0;
            (void)open_fixture(names[i], XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF), NULL, &module);
            CHECK(remote_attempts == 0);
            if (module)
            {
                xxsym_module_release(module);
            }
        }
    }
}

static void review_merge(test_state *t)
{
    char path[4096];
    xxsym_module_options options;
    size_t i;
    fixture_path(path, "mixed.elf");
    for (i = 0; i < 2; i++)
    {
        xxsym_module *module = NULL;
        xxsym_symbol_info symbol;
        xxsym_module_default_options(&options);
        options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF) | XXSYM_SOURCE_BIT(XXSYM_SOURCE_SYMTAB);
        options.merge_symtab_gaps = i != 0;
        CHECK(xxsym_module_open_file(path, &options, &module) == XXSYM_OK);
        if (module)
        {
            CHECK(xxsym_module_resolve_name(module, "gap_fn", 0, &symbol) == (i ? XXSYM_OK : XXSYM_E_NOT_FOUND));
            CHECK(xxsym_module_resolve_address(module, 0x1091, NULL, &symbol) == (i ? XXSYM_OK : XXSYM_E_NOT_FOUND));
            xxsym_module_release(module);
        }
    }
}

int main(int argc, char **argv)
{
    test_state state = {0};
    const char *name;
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    if (argc != 3)
    {
        return 2;
    }
    name = argv[1];
    fixture_dir = argv[2];
    {
        char path[4096];
        FILE *ready;
        fixture_path(path, "generated.stamp");
        ready = fopen(path, "rb");
        if (!ready)
        {
            puts("Review fixtures unavailable (Python3 generation was skipped).");
            return 77;
        }
        fclose(ready);
        if (!strcmp(name, "M7") || !strcmp(name, "M10_pdb") || !strcmp(name, "M11_cancel") ||
            !strcmp(name, "I2") || !strcmp(name, "I6_pdb"))
        {
            fixture_path(path, "compiled.ready");
            ready = fopen(path, "rb");
            if (!ready)
            {
                puts("Review compiled fixture unavailable; see compile.log.");
                return 77;
            }
            fclose(ready);
        }
    }
    if (!strcmp(name, "H1"))
    {
        review_macho_guard(&state);
    }
    else if (!strcmp(name, "H2_names"))
    {
        review_elf_names_guard(&state);
    }
    else if (!strcmp(name, "H2_debuglink"))
    {
        review_debuglink_nobits(&state);
    }
    else if (!strcmp(name, "M1"))
    {
        review_split_base(&state);
    }
    else if (!strcmp(name, "M2"))
    {
        review_width(&state);
    }
    else if (!strcmp(name, "M3"))
    {
        review_be_pieces(&state);
    }
    else if (!strcmp(name, "M4"))
    {
        review_thumb(&state);
    }
    else if (!strcmp(name, "M5"))
    {
        review_values(&state);
    }
    else if (!strcmp(name, "M6"))
    {
        review_aliases(&state);
    }
    else if (!strcmp(name, "M7"))
    {
        review_parameter_base(&state);
    }
    else if (!strcmp(name, "M8"))
    {
        review_nested(&state);
    }
    else if (!strcmp(name, "M9"))
    {
        review_index(&state);
    }
    else if (!strcmp(name, "M10_plain"))
    {
        review_inline_reuse(&state, "thumb.elf", XXSYM_SOURCE_SYMTAB);
    }
    else if (!strcmp(name, "M10_pdb"))
    {
        review_inline_reuse(&state, "fixture.exe", XXSYM_SOURCE_PDB);
    }
    else if (!strcmp(name, "M11_debuglink"))
    {
        review_debuglink_status(&state);
    }
    else if (!strcmp(name, "M11_cancel"))
    {
        review_cancel_companion(&state);
    }
    else if (!strcmp(name, "I2"))
    {
        review_paths(&state);
    }
    else if (!strcmp(name, "I6_pdb"))
    {
        review_companion_error(&state, true);
    }
    else if (!strcmp(name, "I6_dwarf"))
    {
        review_companion_error(&state, false);
    }
    else if (!strcmp(name, "I9"))
    {
        review_merge(&state);
    }
    else
    {
        return 2;
    }
    printf("%s: %d checks, %d failures\n", name, state.checks, state.failures);
    return state.failures ? 1 : 0;
}
