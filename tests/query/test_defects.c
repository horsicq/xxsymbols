/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Include the dispatcher to exercise its private shared enumeration budget.
 * Provider implementations still come from the production library. */
#include "../../src/query/xxsym_query_backend.h"
static xxsym_backend injected_backend;
static xxsym_status injected_open(const xxsym_backend_input *input, const xxsym_module_options *options, xxsym_backend *out)
{
    (void)input;
    (void)options;
    *out = injected_backend;
    return XXSYM_OK;
}
#define xxsym_pdb_query_open injected_open
#include "../../src/query/xxsym_query.c"
#undef xxsym_pdb_query_open
#include "../../src/query/symtab/xxsym_native_private.h"
#include "xxsymbols/xxsym_adapters.h"

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); return 1; } } while (0)

typedef struct defect_fixture
{
    xxsym_symbol_info symbol;
    size_t rows;
} defect_fixture;

static void defect_close(void *state)
{
    (void)state;
}

static xxsym_status defect_address(void *state, uint64_t pc, const xxsym_query_filter *filter, xxsym_symbol_info *out)
{
    (void)pc;
    (void)filter;
    *out = ((defect_fixture *)state)->symbol;
    return XXSYM_OK;
}

static xxsym_status defect_enum(void *state, const xxsym_query_filter *filter, xxsym_symbol_fn cb, void *user)
{
    defect_fixture *f = state;
    size_t i;
    (void)filter;
    for (i = 0; i < f->rows; i++)
    {
        xxsym_status status = cb(user, &f->symbol);
        if (status != XXSYM_OK)
        {
            return status;
        }
    }
    return XXSYM_OK;
}

static xxsym_status defect_count(void *user, const xxsym_symbol_info *symbol)
{
    (void)symbol;
    ++*(size_t *)user;
    return XXSYM_OK;
}

static int defect_create(xxsym_module **module)
{
    xxsym_module_info info = {0};
    info.struct_size = sizeof(info);
    info.name = "defects";
    info.image_size = 0x2000;
    return xxsym_module_create(&info, module) != XXSYM_OK;
}

static int defect_attach(xxsym_module *module, defect_fixture *state, xxsym_source source)
{
    xxsym_backend_vtable table = {0};
    xxsym_backend backend = {0};
    table.struct_size = sizeof(table);
    table.abi_version = XXSYM_QUERY_ABI_VERSION;
    table.source = source;
    table.close = defect_close;
    table.resolve_address = defect_address;
    table.enum_symbols = defect_enum;
    backend.state = state;
    backend.vtable = &table;
    return xxsym_query_attach_backend(module, &backend) != XXSYM_OK;
}

static int defect_native(xxsym_module **module, xxsym_s_native **native, bool cold)
{
    static const xxsym_backend_vtable table = XXSYM_S_VTABLE(XXSYM_SOURCE_DWARF);
    static const xxsym_range ranges[] = {{0x800, 0x810}, {0x1000, 0x1200}};
    xxsym_module_options options;
    xxsym_s_record *record;
    xxsym_backend backend = {0};
    xxsym_s_native *s = xx_mem_calloc(1, sizeof(*s));
    CHECK(s != NULL);
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    options.max_records = 2;
    options.enable_demangle = false;
    xxsym_s_init(s, XXSYM_SOURCE_DWARF, &options);
    CHECK(xxsym_s_add_symbol(s, "function", XXSYM_SYM_FUNCTION, 0x1000, 0x200, 0x800, 0x1200, 0, &record) == XXSYM_OK);
    record->function.ranges = ranges + (cold ? 0 : 1);
    record->function.range_count = cold ? 2 : 1;
    CHECK(xxsym_s_finish(s) == XXSYM_OK);
    CHECK(defect_create(module) == 0);
    backend.state = s;
    backend.vtable = &table;
    CHECK(xxsym_query_attach_backend(*module, &backend) == XXSYM_OK);
    *native = s;
    return 0;
}

static int defect_h1(void)
{
    xxsym_module *module;
    xxsym_s_native *native;
    xxsym_inline_stack stack;
    const xxsym_inline_frame *saved;
    xxsym_adapter *adapter;
    xxsym_mapping_id id;
    uint64_t pc;
    CHECK(defect_native(&module, &native, false) == 0);
    CHECK(xxsym_module_get_inline_stack(module, 0x1000, &stack) == XXSYM_OK);
    saved = stack.frames;
    for (pc = 0x1001; pc < 0x1200; pc++)
    {
        CHECK(xxsym_module_get_inline_stack(module, pc, &stack) == XXSYM_OK);
        CHECK(stack.count == 1 && !strcmp(stack.frames[0].function_name, "function"));
    }
    CHECK(saved->symbol_id == stack.frames[0].symbol_id && !strcmp(saved->function_name, "function"));
    CHECK(native->inline_cache_count <= 2);
    CHECK(xxsym_adapter_create(4, 1024, &adapter) == XXSYM_OK);
    CHECK(xxsym_adapter_map(adapter, module, 0, 0x2000, "defects", &id) == XXSYM_OK);
    for (pc = 0x1000; pc < 0x1200; pc++)
    {
        const char *name = NULL;
        CHECK(xxsym_adapter_name(adapter, pc, false, &name) == XXSYM_OK);
        CHECK(name != NULL && strstr(name, "function") != NULL);
    }
    CHECK(xxsym_adapter_destroy(adapter) == XXSYM_OK);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

static int defect_h2(void)
{
    xxsym_module *module;
    defect_fixture f = {0};
    xxsym_symbol_info symbol;
    CHECK(defect_create(&module) == 0);
    f.symbol.kind = XXSYM_SYM_PUBLIC | XXSYM_SYM_EXPORT;
    f.symbol.rva = 0x1000;
    f.symbol.alias_count = 2;
    CHECK(defect_attach(module, &f, XXSYM_SOURCE_SYMTAB) == 0);
    CHECK(xxsym_module_resolve_address(module, 0x1001, NULL, &symbol) == XXSYM_OK);
    f.symbol.kind = XXSYM_SYM_FUNCTION;
    CHECK(xxsym_module_resolve_address(module, 0x1001, NULL, &symbol) == XXSYM_E_AMBIGUOUS);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

static int defect_h3(void)
{
    xxsym_module *module;
    xxsym_s_native *native;
    xxsym_symbol_info symbol;
    xxsym_func_info function;
    CHECK(defect_native(&module, &native, true) == 0);
    CHECK(xxsym_s_resolve_address(native, 0x805, NULL, &symbol) == XXSYM_OK);
    CHECK(xxsym_module_resolve_address(module, 0x805, NULL, &symbol) == XXSYM_OK);
    CHECK(symbol.rva == 0x1000);
    CHECK(xxsym_module_get_func_at(module, 0x805, &function) == XXSYM_OK);
    CHECK(function.range_count == 2);
    CHECK(xxsym_module_resolve_address(module, 0x900, NULL, &symbol) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

typedef struct defect_symbols
{
    xxsym_symbol_info items[16];
    size_t count;
} defect_symbols;

static xxsym_status defect_collect(void *user, const xxsym_symbol_info *symbol)
{
    defect_symbols *symbols = user;
    if (symbols->count >= sizeof(symbols->items) / sizeof(symbols->items[0]))
    {
        return XXSYM_E_LIMIT;
    }
    symbols->items[symbols->count++] = *symbol;
    return XXSYM_OK;
}

static int defect_review_aliases(void)
{
    xxsym_module *module;
    xxsym_s_native *native;
    defect_symbols symbols = {0};
    CHECK(defect_native(&module, &native, true) == 0);
    CHECK(xxsym_module_enum_aliases(module, 0x805, defect_collect, &symbols) == XXSYM_OK);
    CHECK(symbols.count == 1 && symbols.items[0].rva == 0x1000);
    printf("cold displacement = 0x%llx\n", (unsigned long long)symbols.items[0].displacement);
    CHECK(symbols.items[0].displacement == 0);
    symbols.count = 0;
    CHECK(xxsym_module_enum_aliases(module, 0x1005, defect_collect, &symbols) == XXSYM_OK);
    CHECK(symbols.count == 1 && symbols.items[0].displacement == 5);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

static int defect_review_range(void)
{
    static const xxsym_backend_vtable table = XXSYM_S_VTABLE(XXSYM_SOURCE_DWARF);
    static const xxsym_range ranges[] = {{0x800, 0x810}, {0x1000, 0x1200}};
    xxsym_module_options options;
    xxsym_module *module;
    xxsym_s_native *native = xx_mem_calloc(1, sizeof(*native));
    xxsym_backend backend = {0};
    xxsym_query_filter filter = {0};
    defect_symbols symbols = {0};
    xxsym_symbol_info resolved;
    size_t i;
    CHECK(native != NULL);
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    options.max_records = 16;
    options.enable_demangle = false;
    xxsym_s_init(native, XXSYM_SOURCE_DWARF, &options);
    for (i = 0; i < 10; i++)
    {
        xxsym_s_record *record;
        uint64_t rva = i < 2 ? 0x1000 + i * 0x20 : 0x2000 + i * 0x100;
        CHECK(xxsym_s_add_symbol(native, "function", XXSYM_SYM_FUNCTION, rva, 0x10,
                                 0, 0x4000, i, &record) == XXSYM_OK);
        if (!i)
        {
            record->function.ranges = ranges;
            record->function.range_count = 2;
        }
    }
    CHECK(xxsym_s_finish(native) == XXSYM_OK);
    CHECK(defect_create(&module) == 0);
    backend.state = native;
    backend.vtable = &table;
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_OK);
    filter.struct_size = sizeof(filter);
    filter.has_range = true;
    filter.range.start_rva = 0xf00;
    filter.range.end_rva = 0x1020;
    CHECK(xxsym_module_enum_symbols(module, &filter, defect_collect, &symbols) == XXSYM_OK);
    printf("narrow range count = %zu\n", symbols.count);
    CHECK(symbols.count == 1 && symbols.items[0].rva == 0x1000);
    /* A wide scan and a narrow indexed query agree, including record order. */
    filter.range.end_rva = 0x4000;
    symbols.count = 0;
    CHECK(xxsym_module_enum_symbols(module, &filter, defect_collect, &symbols) == XXSYM_OK);
    CHECK(symbols.count == 10 && symbols.items[0].rva == 0x1000 && symbols.items[1].rva == 0x1020);
    filter.range.start_rva = 0x800;
    filter.range.end_rva = 0x810;
    symbols.count = 0;
    CHECK(xxsym_module_enum_symbols(module, &filter, defect_collect, &symbols) == XXSYM_OK);
    CHECK(symbols.count == 0);
    CHECK(xxsym_module_resolve_address(module, 0x805, NULL, &resolved) == XXSYM_OK);
    CHECK(resolved.rva == 0x1000);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

static xxsym_status defect_later_symbols(void *state, const xxsym_query_filter *filter, xxsym_symbol_fn cb, void *user)
{
    (void)filter;
    (void)cb;
    (void)user;
    ++*(size_t *)state;
    return XXSYM_E_CANCELLED;
}

static xxsym_status defect_later_lines(void *state, const xxsym_query_filter *filter, xxsym_line_fn cb, void *user)
{
    (void)filter;
    (void)cb;
    (void)user;
    ++*(size_t *)state;
    return XXSYM_E_BAD_FORMAT;
}

static xxsym_status defect_count_line(void *user, const xxsym_line_info *line)
{
    (void)line;
    ++*(size_t *)user;
    return XXSYM_OK;
}

static int defect_review_limit(bool lines)
{
    static const xxsym_backend_vtable table = XXSYM_S_VTABLE(XXSYM_SOURCE_PDB);
    xxsym_backend_vtable later = {0};
    xxsym_backend backend = {0};
    xxsym_s_native *native = xx_mem_calloc(1, sizeof(*native));
    xxsym_module_options options;
    xxsym_module *module;
    xxsym_query_filter filter = {0};
    xxsym_status status;
    size_t i, visits = 0, count = 0;
    CHECK(native != NULL);
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    options.max_records = 16;
    options.enable_demangle = false;
    xxsym_s_init(native, XXSYM_SOURCE_PDB, &options);
    for (i = 0; i < 4; i++)
    {
        xxsym_line_info line = {0};
        CHECK(xxsym_s_add_symbol(native, "function", XXSYM_SYM_FUNCTION, 0x1000 + i * 0x10, 0x10,
                                 0x1000, 0x2000, i, NULL) == XXSYM_OK);
        line.file = "fixture.c";
        line.line = (uint32_t)i + 1;
        line.range.start_rva = 0x1000 + i * 0x10;
        line.range.end_rva = line.range.start_rva + 0x10;
        CHECK(xxsym_s_add_line(native, &line) == XXSYM_OK);
    }
    CHECK(xxsym_s_finish(native) == XXSYM_OK);
    CHECK(defect_create(&module) == 0);
    module->max_records = 16;
    backend.state = native;
    backend.vtable = &table;
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_OK);
    later.struct_size = sizeof(later);
    later.abi_version = XXSYM_QUERY_ABI_VERSION;
    later.source = XXSYM_SOURCE_SYMTAB;
    later.close = defect_close;
    later.enum_symbols = defect_later_symbols;
    later.enum_lines = defect_later_lines;
    backend.state = &visits;
    backend.vtable = &later;
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_OK);
    filter.struct_size = sizeof(filter);
    filter.limit = 2;
    status = lines ? xxsym_module_enum_lines(module, &filter, defect_count_line, &count) :
                     xxsym_module_enum_symbols(module, &filter, defect_count, &count);
    printf("limit status = %d, rows = %zu, later provider visits = %zu\n", status, count, visits);
    CHECK(status == XXSYM_OK && count == 2 && visits == 0);
    /* Exactly reaching the caller limit also ends the cross-provider query. */
    filter.limit = 4;
    count = 0;
    status = lines ? xxsym_module_enum_lines(module, &filter, defect_count_line, &count) :
                     xxsym_module_enum_symbols(module, &filter, defect_count, &count);
    CHECK(status == XXSYM_OK && count == 4 && visits == 0);
    /* A larger unsatisfied limit must still visit later providers and report errors. */
    filter.limit = 5;
    count = 0;
    status = lines ? xxsym_module_enum_lines(module, &filter, defect_count_line, &count) :
                     xxsym_module_enum_symbols(module, &filter, defect_count, &count);
    CHECK(status == (lines ? XXSYM_E_BAD_FORMAT : XXSYM_E_CANCELLED) && count == 4 && visits == 1);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

static xxsym_status defect_damaged_types(xxsym_s_native *native, xxsym_s_record *record)
{
    (void)native;
    (void)record;
    return XXSYM_E_BAD_FORMAT;
}

static int defect_m1(void)
{
    xxsym_module *module;
    xxsym_s_native *native;
    xxsym_symbol_info symbol;
    xxsym_func_info function;
    CHECK(defect_native(&module, &native, false) == 0);
    native->build_function = defect_damaged_types;
    CHECK(xxsym_module_resolve_address(module, 0x1010, NULL, &symbol) == XXSYM_OK);
    CHECK(!native->records[0].details);
    CHECK(xxsym_module_get_func_at(module, 0x1010, &function) == XXSYM_E_BAD_FORMAT);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

static int defect_m2(void)
{
    xxsym_module *module;
    defect_fixture a = {0}, b = {0};
    size_t count = 0;
    xxsym_query_filter filter = {0};
    CHECK(defect_create(&module) == 0);
    module->max_records = 2;
    a.rows = 2;
    b.rows = 1;
    CHECK(defect_attach(module, &a, XXSYM_SOURCE_PDB) == 0);
    CHECK(defect_attach(module, &b, XXSYM_SOURCE_SYMTAB) == 0);
    CHECK(xxsym_module_enum_symbols(module, NULL, defect_count, &count) == XXSYM_E_LIMIT && count == 2);
    filter.struct_size = sizeof(filter);
    filter.limit = 1;
    count = 0;
    CHECK(xxsym_module_enum_symbols(module, &filter, defect_count, &count) == XXSYM_OK && count == 1);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

static int defect_l1(void)
{
    xxsym_module *module;
    defect_fixture label = {0}, exported = {0};
    xxsym_symbol_info symbol;
    CHECK(defect_create(&module) == 0);
    label.symbol.kind = XXSYM_SYM_LABEL;
    label.symbol.rva = 0x1010;
    exported.symbol.kind = XXSYM_SYM_PUBLIC;
    exported.symbol.rva = 0x1000;
    CHECK(defect_attach(module, &label, XXSYM_SOURCE_PDB) == 0);
    CHECK(defect_attach(module, &exported, XXSYM_SOURCE_SYMTAB) == 0);
    CHECK(xxsym_module_resolve_address(module, 0x1011, NULL, &symbol) == XXSYM_OK && symbol.kind == XXSYM_SYM_PUBLIC);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

static int defect_l3(void)
{
    xxsym_s_native s;
    xxsym_module_options options;
    xxsym_line_info line = {0};
    size_t count = 0;
    CHECK(!xxsym_s_match("name\\part", "name/part", XXSYM_MATCH_EXACT));
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    xxsym_s_init(&s, XXSYM_SOURCE_DWARF, &options);
    line.file = "dir/barfoo.c";
    line.line = 10;
    CHECK(xxsym_s_add_line(&s, &line) == XXSYM_OK);
    CHECK(xxsym_s_line_addrs(&s, "foo.c", 10, XXSYM_LINE_PATH_SUFFIX, NULL, &count) == XXSYM_E_NOT_FOUND);
    xx_mem_free(s.lines);
    xx_arena_free(&s.arena);
    return 0;
}

static xxsym_status defect_line_count(void *user, const xxsym_line_info *line)
{
    (void)user;
    (void)line;
    return XXSYM_OK;
}

static int defect_l5(void)
{
    xxsym_module *module;
    uint64_t size = 123;
    xxsym_type_id id = 123;
    const xxsym_ctype_type *type = (const xxsym_ctype_type *)(uintptr_t)1;
    CHECK(defect_create(&module) == 0);
    CHECK(xxsym_module_line_to_addrs(module, "file.c", 0, 0, defect_line_count, NULL) == XXSYM_E_INVALID_ARGUMENT);
    CHECK(xxsym_module_get_type(module, 0, &type) == XXSYM_E_NOT_FOUND && type == NULL);
    CHECK(xxsym_module_unwrap_type(module, 0, &id) == XXSYM_E_NOT_FOUND && id == 0);
    CHECK(xxsym_module_type_size(module, 0, &size) == XXSYM_E_NOT_FOUND && size == 0);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

static int defect_l2(void)
{
    xxsym_module *module;
    xxsym_symbol_info symbol = {0};
    char text[64];
    CHECK(defect_create(&module) == 0);
    /* A family-tagged name-match flag must not request line snapping. */
    CHECK(xxsym_module_line_to_addrs(module, "file.c", 1, 0x10001u, defect_line_count, NULL) == XXSYM_E_INVALID_ARGUMENT);
    CHECK(xxsym_module_line_to_addrs(module, "file.c", 1, XXSYM_LINE_SNAP_NEXT_V2, defect_line_count, NULL) == XXSYM_E_NOT_IMPLEMENTED);
    CHECK(xxsym_module_resolve_name(module, "name", XXSYM_LINE_PATH_SUFFIX_V2, &symbol) == XXSYM_E_INVALID_ARGUMENT);
    CHECK(xxsym_format_symbol(&symbol, XXSYM_MATCH_NOCASE_V2, text, sizeof(text), NULL) == XXSYM_E_INVALID_ARGUMENT);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

static int defect_l11(void)
{
    const uint8_t values[] = {7, 9};
    xxsym_loc_range ranges[2] = {0};
    xxsym_loc_list list = {ranges, 2};
    xxsym_eval_context context = {0};
    xxsym_eval_result result;
    size_t i;
    context.struct_size = sizeof(context);
    context.address_size = 8;
    context.pc_rva = 10;
    for (i = 0; i < 2; i++)
    {
        ranges[i].has_range = true;
        ranges[i].range.start_rva = 0;
        ranges[i].range.end_rva = 20;
        ranges[i].location.struct_size = sizeof(ranges[i].location);
        ranges[i].location.kind = XXSYM_LOC_CONSTANT;
        ranges[i].location.bytes = &values[i];
        ranges[i].location.byte_count = 1;
    }
    CHECK(xxsym_eval_location(NULL, &list, &context, &result) == XXSYM_OK);
    CHECK(result.byte_count == 1 && result.bytes[0] == 9);
    xxsym_free(result.bytes);
    ranges[0].has_range = false;
    ranges[1].has_range = false;
    CHECK(xxsym_eval_location(NULL, &list, &context, &result) == XXSYM_OK);
    CHECK(result.byte_count == 1 && result.bytes[0] == 9);
    xxsym_free(result.bytes);
    return 0;
}

static void defect_count_close(void *state)
{
    ++*(size_t *)state;
}

static int defect_guarded_close(void)
{
#ifdef _WIN32
    SYSTEM_INFO system;
    DWORD protection;
    uint8_t *pages;
    uint32_t tiny_size = 4;
    xxsym_module_options options;
    xxsym_module *module = NULL;
    xxsym_backend_vtable table = {0};
    size_t closed = 0;
    const uint8_t bytes[] = {0};
    GetSystemInfo(&system);
    pages = VirtualAlloc(NULL, 2 * (size_t)system.dwPageSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL);
    CHECK(VirtualProtect(pages + system.dwPageSize, system.dwPageSize, PAGE_NOACCESS, &protection));
    memcpy(pages + system.dwPageSize - 4, &tiny_size, 4);
    injected_backend.vtable = (const xxsym_backend_vtable *)(pages + system.dwPageSize - 4);
    injected_backend.state = &closed;
    (void)xxsym_module_default_options(&options);
    options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_PDB);
    CHECK(xxsym_module_open_memory("guard", bytes, sizeof(bytes), &options, &module) == XXSYM_E_INVALID_ARGUMENT);
    CHECK(!module && closed == 0);
    CHECK(VirtualFree(pages, 0, MEM_RELEASE));
    table.struct_size = sizeof(table);
    table.abi_version = 99;
    table.close = defect_count_close;
    injected_backend.vtable = &table;
    CHECK(xxsym_module_open_memory("rejected", bytes, sizeof(bytes), &options, &module) == XXSYM_E_INVALID_ARGUMENT);
    CHECK(!module && closed == 1);
#endif
    return 0;
}

int main(int argc, char **argv)
{
    int result;
    if (argc != 2)
    {
        return 2;
    }
    if (!strcmp(argv[1], "H1"))
    {
        result = defect_h1();
    }
    else if (!strcmp(argv[1], "H2"))
    {
        result = defect_h2();
    }
    else if (!strcmp(argv[1], "H3"))
    {
        result = defect_h3();
    }
    else if (!strcmp(argv[1], "review-2.1"))
    {
        result = defect_review_aliases();
    }
    else if (!strcmp(argv[1], "review-2.2"))
    {
        result = defect_review_range();
    }
    else if (!strcmp(argv[1], "review-2.3-symbols") || !strcmp(argv[1], "review-2.3-lines"))
    {
        result = defect_review_limit(!strcmp(argv[1], "review-2.3-lines"));
    }
    else if (!strcmp(argv[1], "M1"))
    {
        result = defect_m1();
    }
    else if (!strcmp(argv[1], "M2"))
    {
        result = defect_m2();
    }
    else if (!strcmp(argv[1], "L1"))
    {
        result = defect_l1();
    }
    else if (!strcmp(argv[1], "L3"))
    {
        result = defect_l3();
    }
    else if (!strcmp(argv[1], "L5"))
    {
        result = defect_l5();
    }
    else if (!strcmp(argv[1], "L2"))
    {
        result = defect_l2();
    }
    else if (!strcmp(argv[1], "guarded-close"))
    {
        result = defect_guarded_close();
    }
    else if (!strcmp(argv[1], "L11"))
    {
        result = defect_l11();
    }
    else
    {
        return 2;
    }
    if (!result)
    {
        printf("DEFECT_%s_OK\n", argv[1]);
    }
    return result;
}
