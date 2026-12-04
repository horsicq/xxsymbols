/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_adapters.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#include "../../src/query/xxsym_sized.h"
#if defined(_WIN32) && !defined(XXSYMBOLS_STATIC)
#include <windows.h>
#endif
#define CHECK(x) do { ++checks; if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)
static unsigned checks;
static int all_bytes(const void *p, size_t n, unsigned char byte)
{
    const unsigned char *b = p;
    size_t i;
    for (i = 0; i < n; ++i)
        if (b[i] != byte)
            return 0;
    return 1;
}
#include "completion_canaries.h"
#define CAPACITY(type, call) do { \
    struct { type value; unsigned char tail[16]; unsigned char guard[16]; } b; \
    unsigned char saved[sizeof(b)]; \
    memset(&b, 0xa5, sizeof(b)); \
    b.value.struct_size = sizeof(b.value) - 1; \
    memcpy(saved, &b, sizeof(b)); \
    CHECK((call) == XXSYM_E_INVALID_ARGUMENT && !memcmp(saved, &b, sizeof(b))); \
    b.value.struct_size = XXSYM_STRUCT_SIZE_MAX + 1; \
    memcpy(saved, &b, sizeof(b)); \
    CHECK((call) == XXSYM_E_INVALID_ARGUMENT && !memcmp(saved, &b, sizeof(b))); \
    b.value.struct_size = sizeof(b.value); \
    (void)(call); \
    CHECK(b.value.struct_size == sizeof(b.value) && all_bytes(b.tail, sizeof(b.tail), 0xa5)); \
    memset(&b, 0xa5, sizeof(b)); \
    b.value.struct_size = sizeof(b.value) + sizeof(b.tail); \
    (void)(call); \
    CHECK(b.value.struct_size == sizeof(b.value) && all_bytes(b.tail, sizeof(b.tail), 0)); \
    CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5)); \
} while (0)
static int mappings(void)
{
    xxsym_module_info info = {0};
    xxsym_module *m = NULL;
    xxsym_space *space = NULL;
    xxsym_mapping_id a, bid, c, d, cursor = 0;
    xxsym_inline_stack_ex stack = {0};
    xxsym_inline_step_out step = {0};
    struct { xxsym_mapping_info value; unsigned char tail[16]; } out;
    info.struct_size = sizeof(info);
    info.image_size = 0x100;
    CHECK(xxsym_module_create(&info, &m) == XXSYM_OK);
    CHECK(xxsym_space_create(&space) == XXSYM_OK);
    CHECK(xxsym_space_add_module(space, m, 0x3000, 0x100, "a", &a) == XXSYM_OK);
    CHECK(xxsym_space_add_module(space, m, 0x1000, 0x100, "bid", &bid) == XXSYM_OK);
    CHECK(xxsym_space_add_module(space, m, 0x2000, 0x100, "c", &c) == XXSYM_OK);
    CHECK(a < bid && bid < c);
    CAPACITY(xxsym_mapping_info, xxsym_space_get_mapping_by_id(space, a, &b.value));
    CAPACITY(xxsym_mapping_info, xxsym_space_next_mapping_id(space, &cursor, &b.value));
    {
        xxsym_inline_frame_ex frame = {0};
        frame.struct_size = XXSYM_INLINE_FRAME_EX_SIZE_V3;
        CHECK(xxsym_space_get_inline_by_id(space, a, 0, &frame) == XXSYM_E_NOT_FOUND);
    }
    cursor = 0;
    stack.struct_size = sizeof(stack);
    stack.frame_struct_size = sizeof(xxsym_inline_frame_ex);
    step.struct_size = sizeof(step);
    CAPACITY(xxsym_mapping_info, xxsym_space_get_inline_frames_sized(space, 0x3000, 0, &b.value, &stack));
    CAPACITY(xxsym_mapping_info, xxsym_space_inline_step_out_sized(space, 0x3000, 0, &b.value, &step));
    memset(&out, 0xa5, sizeof(out));
    out.value.struct_size = sizeof(out.value) - 1;
    CHECK(xxsym_space_get_mapping_by_id(space, a, &out.value) == XXSYM_E_INVALID_ARGUMENT);
    CHECK(all_bytes(out.tail, sizeof(out.tail), 0xa5));
    out.value.struct_size = sizeof(out);
    CHECK(xxsym_space_get_mapping_by_id(space, a, &out.value) == XXSYM_OK && out.value.id == a);
    CHECK(out.value.struct_size == sizeof(out.value) && all_bytes(out.tail, sizeof(out.tail), 0));
    out.value.struct_size = sizeof(out.value);
    CHECK(xxsym_space_next_mapping_id(space, &cursor, &out.value) == XXSYM_OK && cursor == a);
    CHECK(xxsym_space_rebase_module(space, c, 0) == XXSYM_OK);
    CHECK(xxsym_space_unload_module(space, bid) == XXSYM_OK);
    CHECK(xxsym_space_add_module(space, m, 0x1000, 0x100, "d", &d) == XXSYM_OK && d > c);
    out.value.struct_size = sizeof(out.value);
    CHECK(xxsym_space_next_mapping_id(space, &cursor, &out.value) == XXSYM_OK && cursor == c && out.value.load_base == 0);
    out.value.struct_size = sizeof(out.value);
    CHECK(xxsym_space_next_mapping_id(space, &cursor, &out.value) == XXSYM_OK && cursor == d);
    out.value.struct_size = sizeof(out.value);
    CHECK(xxsym_space_next_mapping_id(space, &cursor, &out.value) == XXSYM_E_END && cursor == d);
    CHECK(xxsym_space_clear(space) == XXSYM_OK);
    CHECK(xxsym_space_add_module(space, m, 0, 0x100, NULL, &bid) == XXSYM_OK && bid > d);
    out.value.struct_size = sizeof(out.value);
    CHECK(xxsym_space_get_mapping_by_id(space, a, &out.value) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_space_next_mapping_id(space, &cursor, &out.value) == XXSYM_OK && cursor == bid);
    CHECK(xxsym_space_release(space) == XXSYM_OK);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    puts("MAPPING_IDS: removal/rebase/clear stable; cursor sees each survivor once");
    return 0;
}
static int aliases(void)
{
    xxsym_module_options options;
    xxsym_unwind_context unwind = {0};
    xxsym_unwind_result result = {0};
    xxsym_register_set_ex registers = {0};
    xxsym_adapter_event_ex event = {0};
    xxsym_name_hint_ex hint = {0};
    xxsym_name_cache *cache = NULL;
    struct { xxsym_names_ex value; unsigned char tail[16]; } names;
    xxsym_adapter *adapter = NULL;
    xxsym_module *m = NULL;
    xxsym_module_info info = {0};
    xxsym_mapping_id id;
    xxsym_function_view *view = NULL;
    xxsym_name_scheme scheme;
    xxsym_il_sequence_point point = {0};
    xxsym_il_location_ex location = {0};
    char *text = NULL;
    uint32_t action;
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    unwind.struct_size = sizeof(unwind);
    registers.struct_size = sizeof(registers) - 1;
    CHECK(xxsym_unwind_context_set_registers_sized(&unwind, &registers, &registers) == XXSYM_E_INVALID_ARGUMENT);
    registers.struct_size = sizeof(registers);
    registers.value.machine = XXSYM_MACHINE_X64;
    CHECK(xxsym_unwind_context_set_registers_sized(&unwind, &registers, &registers) == XXSYM_OK);
    CHECK(unwind.input.machine == XXSYM_MACHINE_X64);
    CAPACITY(xxsym_unwind_result, xxsym_module_unwind_step(NULL, &unwind, &b.value));
    result.struct_size = sizeof(result);
    CHECK(xxsym_module_unwind_step(NULL, &unwind, &result) == xxsym_unwind_step(NULL, &unwind, &result));
    result.struct_size = sizeof(result);
    hint.struct_size = sizeof(hint) - 1;
    CHECK(xxsym_demangle_name_sized("_Z3fooi", &hint, &text, &scheme) == XXSYM_E_INVALID_ARGUMENT);
    hint.struct_size = sizeof(hint);
    hint.value.scheme = XXSYM_NAME_ITANIUM;
    CHECK(xxsym_demangle_name_sized("_Z3fooi", &hint, &text, &scheme) == XXSYM_OK && scheme == XXSYM_NAME_ITANIUM);
    xxsym_free(text);
    {
        struct { xxsym_name_hint_ex value; unsigned char tail[16]; } large_hint;
        struct { xxsym_register_set_ex value; unsigned char tail[16]; } large_regs;
        struct { xxsym_adapter_event_ex value; unsigned char tail[16]; } large_event;
        memset(&large_hint, 0xa5, sizeof(large_hint));
        large_hint.value = hint;
        large_hint.value.struct_size = sizeof(large_hint);
        CHECK(xxsym_demangle_name_sized("_Z3fooi", &large_hint.value, &text, &scheme) == XXSYM_OK);
        CHECK(all_bytes(large_hint.tail, sizeof(large_hint.tail), 0xa5));
        xxsym_free(text);
        memset(&large_regs, 0xa5, sizeof(large_regs));
        large_regs.value = registers;
        large_regs.value.struct_size = sizeof(large_regs);
        CHECK(xxsym_unwind_context_set_registers_sized(&unwind, &large_regs.value, &large_regs.value) == XXSYM_OK);
        CHECK(all_bytes(large_regs.tail, sizeof(large_regs.tail), 0xa5));
        memset(&large_event, 0xa5, sizeof(large_event));
        large_event.value = event;
        large_event.value.struct_size = sizeof(large_event);
        CHECK(xxsym_adapter_handle_event_sized(NULL, &large_event.value, &action) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(all_bytes(large_event.tail, sizeof(large_event.tail), 0xa5));
    }
    CHECK(xxsym_name_cache_create(8, 4096, &cache) == XXSYM_OK);
    memset(&names, 0xa5, sizeof(names));
    names.value.struct_size = sizeof(names);
    CHECK(xxsym_name_cache_get_sized(cache, "_Z3fooi", &hint, &names.value) == XXSYM_OK && names.value.value.demangled != NULL);
    CHECK(names.value.struct_size == sizeof(names.value) && all_bytes(names.tail, sizeof(names.tail), 0));
    CHECK(xxsym_name_cache_destroy(cache) == XXSYM_OK);
    info.struct_size = sizeof(info);
    info.image_size = 256;
    CHECK(xxsym_module_create(&info, &m) == XXSYM_OK);
    CHECK(xxsym_adapter_create(8, 4096, &adapter) == XXSYM_OK);
    CHECK(xxsym_adapter_map(adapter, m, 0x1000, 256, NULL, &id) == XXSYM_OK);
    CHECK(xxsym_adapter_unload_by_id(adapter, id) == XXSYM_OK);
    CHECK(xxsym_adapter_map(adapter, m, 0, 256, NULL, &id) == XXSYM_OK);
    CHECK(xxsym_adapter_unload(adapter, 0) == XXSYM_OK);
    event.struct_size = sizeof(event) - 1;
    CHECK(xxsym_adapter_handle_event_sized(adapter, &event, &action) == XXSYM_E_INVALID_ARGUMENT && action == 0);
    event.struct_size = sizeof(event);
    event.value.kind = XXSYM_ADAPTER_RESET;
    CHECK(xxsym_adapter_handle_event_sized(adapter, &event, &action) == XXSYM_OK && action == 0);
    {
        xxsym_unwind_context_ex c = {0};
        xxsym_unwind_result_ex r = {0};
        c.struct_size = XXSYM_UNWIND_CONTEXT_EX_SIZE_V3;
        c.context.struct_size = XXSYM_UNWIND_CONTEXT_SIZE_V3;
        r.struct_size = XXSYM_UNWIND_RESULT_EX_SIZE_V3;
        CHECK(xxsym_adapter_unwind_step_ex(adapter, &c, &r) == XXSYM_E_NOT_FOUND);
    }
    CHECK(xxsym_adapter_destroy(adapter) == XXSYM_OK);
    CHECK(xxsym_module_function_view_open(m, 0, &view) == XXSYM_E_NOT_IMPLEMENTED);
    CHECK(xxsym_function_view_open(m, 0, 0, &view) == XXSYM_E_NOT_IMPLEMENTED);
    CAPACITY(xxsym_il_sequence_point, xxsym_module_il_offset_to_line(m, 0x06000001, 0, &b.value));
    point.struct_size = sizeof(point);
    CHECK(xxsym_module_il_offset_to_line(m, 0x06000001, 0, &point) == XXSYM_E_NOT_IMPLEMENTED);
    location.struct_size = sizeof(location) - 1;
    CHECK(xxsym_module_il_location_to_line_sized(&location, &point) == XXSYM_E_INVALID_ARGUMENT);
    location.struct_size = sizeof(location);
    location.value.module = m;
    location.value.method_token = 0x06000001;
    point.struct_size = sizeof(point);
    CHECK(xxsym_module_il_location_to_line_sized(&location, &point) == XXSYM_E_NOT_IMPLEMENTED);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    puts("ALIASES: all new names linked and called, legacy exports preserved; new outputs negotiated");
    return 0;
}
static int object(const char *path)
{
    xxsym_module *m = NULL;
    xxsym_module_options options;
    size_t count, i;
    unsigned functions = 0, lines = 0;
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    options.merge_symtab_gaps = true;
    CHECK(xxsym_module_open_file(path, &options, &m) == XXSYM_OK);
    CHECK(xxsym_module_get_section_count(m, &count) == XXSYM_OK && count > 0);
    for (i = 0; i < count; ++i)
    {
        xxsym_section_info section = {0};
        xxsym_section_address address = {0};
        xxsym_symbol_info symbol = {0};
        xxsym_line_info line = {0};
        xxsym_func_info function = {0};
        xxsym_status status;
        section.struct_size = sizeof(section);
        CHECK(xxsym_module_get_section(m, i, &section) == XXSYM_OK);
        if (!i)
            CAPACITY(xxsym_section_info, xxsym_module_get_section(m, i, &b.value));
        if (!section.size)
            continue;
        address.struct_size = sizeof(address);
        address.section_index = section.index;
        symbol.struct_size = sizeof(symbol);
        status = xxsym_module_resolve_section_address(m, &address, NULL, &symbol);
        if (status != XXSYM_OK && status != XXSYM_E_AMBIGUOUS)
            continue;
        if (!(symbol.kind & XXSYM_SYM_FUNCTION))
            continue;
        ++functions;
        CAPACITY(xxsym_symbol_info, xxsym_module_resolve_section_address(m, &address, NULL, &b.value));
        CAPACITY(xxsym_line_info, xxsym_module_section_addr_to_line(m, &address, &b.value));
        CAPACITY(xxsym_func_info, xxsym_module_get_section_func_at(m, &address, &b.value));
        CHECK(symbol.rva == 0 && symbol.va == 0 && symbol.module == m);
        printf("SECTION_SYMBOL: %u %s offset=0 name=%s source=%u\n", section.index, section.name, symbol.raw_name, (unsigned)symbol.source);
        function.struct_size = sizeof(function);
        status = xxsym_module_get_section_func_at(m, &address, &function);
        CHECK(status == XXSYM_OK || status == XXSYM_E_AMBIGUOUS);
        CHECK(function.entry_rva == 0 && function.range_count > 0 && function.ranges[0].start_rva == 0);
        line.struct_size = sizeof(line);
        status = xxsym_module_section_addr_to_line(m, &address, &line);
        if (status == XXSYM_OK)
        {
            CHECK(line.range.start_rva == 0 && (line.line > 0 || line.is_hidden));
            if (line.line)
            {
                ++lines;
                printf("SECTION_LINE: %u %s %s:%u\n", section.index, section.name, line.file, line.line);
            }
        }
        else
            CHECK(status == XXSYM_E_NOT_IMPLEMENTED || status == XXSYM_E_NOT_FOUND);
    }
    CHECK(functions > 0);
    printf("SECTION_OBJECT: %s sections=%zu functions_at_offset_zero=%u lines=%u\n", path, count, functions, lines);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    return 0;
}
static int managed(const char *path)
{
    xxsym_module *m = NULL;
    xxsym_il_metadata metadata;
    xxsym_il_document_info_ex document = {0};
    xxsym_il_local_details_ex local = {0};
    xxsym_il_import_scope_info_ex imports = {0};
    xxsym_il_method_details_ex details = {0};
    xxsym_module_options options;
    size_t i;
    uint32_t token = 0x06000001;
    xxsym_il_location_ex location = {0};
    struct { xxsym_il_sequence_point value; unsigned char tail[16]; } point;
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    CHECK(xxsym_module_open_file(path, &options, &m) == XXSYM_OK);
    CHECK(xxsym_module_il_get_metadata(m, &metadata) == XXSYM_OK);
    CAPACITY(xxsym_il_document_info_ex, xxsym_module_il_get_document_ex(m, 0, &b.value));
    CAPACITY(xxsym_il_local_details_ex, xxsym_module_il_get_local_details_ex(m, 0, &b.value));
    CAPACITY(xxsym_il_import_scope_info_ex, xxsym_module_il_get_import_scope_ex(m, 0, &b.value));
    CAPACITY(xxsym_il_import_ex, xxsym_module_il_get_import_ex(m, 0, 0, &b.value));
    CAPACITY(xxsym_il_method_details_ex, xxsym_module_il_get_method_details_ex(m, 0, &b.value));
    CAPACITY(xxsym_il_hoisted_scope_ex, xxsym_module_il_get_hoisted_scope_ex(m, 0, 0, &b.value));
    CAPACITY(xxsym_il_blob_ex, xxsym_module_il_get_source_link_ex(m, &b.value));
    CHECK(metadata.document_count > 0 && metadata.local_count > 0 && metadata.method_count > 0);
    document.struct_size = sizeof(document);
    local.struct_size = sizeof(local);
    details.struct_size = sizeof(details);
    imports.struct_size = sizeof(imports);
    CHECK(xxsym_module_il_get_document_ex(m, 0, &document) == XXSYM_OK && document.value.file == metadata.documents[0].file);
    CHECK(xxsym_module_il_get_local_details_ex(m, 0, &local) == XXSYM_OK && local.value.id == metadata.locals[0].id);
    CHECK(xxsym_module_il_get_method_details_ex(m, 0, &details) == XXSYM_OK && details.value.method_token == metadata.methods[0].method_token);
    if (metadata.import_scope_count)
        CHECK(xxsym_module_il_get_import_scope_ex(m, 0, &imports) == XXSYM_OK && imports.value.imports == metadata.import_scopes[0].imports);
    for (i = 0; i < metadata.method_count; ++i)
    {
        xxsym_il_method_info method;
        if (xxsym_module_il_get_method(m, metadata.methods[i].method_token, &method) == XXSYM_OK && method.scope_count)
        {
            token = metadata.methods[i].method_token;
            break;
        }
    }
    CAPACITY(xxsym_il_scope_ex, xxsym_module_il_get_scope_ex(m, token, 0, &b.value));
    CAPACITY(xxsym_variable_ex, xxsym_module_il_get_variable_ex(m, token, 0, 0, &b.value));
    CAPACITY(xxsym_il_async_step_ex, xxsym_module_il_get_async_step_ex(m, token, 0, &b.value));
    location.struct_size = sizeof(location);
    location.value.module = m;
    location.value.method_token = token;
    CAPACITY(xxsym_il_sequence_point, xxsym_module_il_location_to_line_sized(&location, &b.value));
    memset(&point, 0xa5, sizeof(point));
    point.value.struct_size = sizeof(point);
    (void)xxsym_module_il_location_to_line_sized(&location, &point.value);
    CHECK(all_bytes(point.tail, sizeof(point.tail), 0));
    printf("MANAGED_CAPACITY: documents=%zu locals=%zu methods=%zu, smaller/exact/larger passed\n",
           metadata.document_count, metadata.local_count, metadata.method_count);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    return 0;
}
static bool same_string(const char *a, const char *b)
{
    return !strcmp(a ? a : "", b ? b : "");
}
static int linked(const char *path, const char *addresses)
{
    xxsym_module *m = NULL;
    xxsym_module_info info;
    xxsym_module_options options;
    xxsym_section_info *sections;
    size_t count, i;
    uint64_t rva;
    unsigned compared = 0;
    bool elf;
    unsigned char magic[4];
    FILE *stream;
    char input_line[256];
    stream = fopen(path, "rb");
    CHECK(stream != NULL && fread(magic, 1, sizeof(magic), stream) == sizeof(magic));
    fclose(stream);
    elf = magic[0] == 0x7f && magic[1] == 'E' && magic[2] == 'L' && magic[3] == 'F';
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    options.merge_symtab_gaps = true;
    CHECK(xxsym_module_open_file(path, &options, &m) == XXSYM_OK);
    CHECK(xxsym_module_get_info(m, &info) == XXSYM_OK);
    CHECK(xxsym_module_get_section_count(m, &count) == XXSYM_OK);
    sections = calloc(count ? count : 1, sizeof(*sections));
    CHECK(sections != NULL);
    for (i = 0; i < count; ++i)
    {
        sections[i].struct_size = sizeof(*sections);
        CHECK(xxsym_module_get_section(m, i, &sections[i]) == XXSYM_OK);
    }
    stream = fopen(addresses, "r");
    CHECK(stream != NULL);
    while (fgets(input_line, sizeof(input_line), stream))
    {
        char tag[4];
        unsigned long long address_value, unused;
        if (sscanf(input_line, "%3s %llu %llu", tag, &address_value, &unused) != 3 ||
            (strcmp(tag, "R") && strcmp(tag, "S")))
            continue;
        rva = (uint64_t)address_value;
        for (i = 0; i < count; ++i)
        {
            xxsym_section_address address;
            xxsym_symbol_info a, b;
            xxsym_line_info la, lb;
            xxsym_func_info fa, fb;
            xxsym_status sa, sb;
            uint64_t start;
            if ((elf && !(sections[i].flags & 2)) || sections[i].address < info.preferred_base ||
                !strcmp(sections[i].name, ".tbss") ||
                !strncmp(sections[i].name, ".debug", 6) ||
                !strncmp(sections[i].name, ".zdebug", 7) ||
                !strcmp(sections[i].name, ".comment"))
                continue;
            start = sections[i].address - info.preferred_base;
            if (rva < start || rva - start >= sections[i].size)
                continue;
            address.struct_size = sizeof(address);
            address.section_index = sections[i].index;
            address.offset = rva - start;
            sa = xxsym_module_resolve_address(m, rva, NULL, &a);
            b.struct_size = sizeof(b);
            sb = xxsym_module_resolve_section_address(m, &address, NULL, &b);
            CHECK(sa == sb);
            if (sa == XXSYM_OK || sa == XXSYM_E_AMBIGUOUS)
                CHECK(a.id == b.id && a.rva == b.rva && a.va == b.va && a.displacement == b.displacement &&
                      a.size == b.size && same_string(a.raw_name, b.raw_name));
            sa = xxsym_module_addr_to_line(m, rva, &la);
            lb.struct_size = sizeof(lb);
            sb = xxsym_module_section_addr_to_line(m, &address, &lb);
            CHECK(sa == sb);
            if (sa == XXSYM_OK)
                CHECK(la.line == lb.line && la.column == lb.column && la.range.start_rva == lb.range.start_rva &&
                      la.range.end_rva == lb.range.end_rva && la.start_va == lb.start_va && same_string(la.file, lb.file));
            sa = xxsym_module_get_func_at(m, rva, &fa);
            fb.struct_size = sizeof(fb);
            sb = xxsym_module_get_section_func_at(m, &address, &fb);
            CHECK(sa == sb);
            if (sa == XXSYM_OK || sa == XXSYM_E_AMBIGUOUS)
                CHECK(fa.symbol.id == fb.symbol.id && fa.entry_rva == fb.entry_rva && fa.range_count == fb.range_count);
            ++compared;
            break;
        }
    }
    fclose(stream);
    free(sections);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    CHECK(compared > 0);
    printf("SECTION_LINKED: %s addresses=%u queries=%u differing=0\n", path, compared, compared * 3);
    return 0;
}
static xxsym_status instance_probe(void *user, const xxsym_inline_frame_ex *frame)
{
    (void)user;
    (void)frame;
    return XXSYM_OK;
}
static int trimmed_exports(void)
{
#if defined(_WIN32) && !defined(XXSYMBOLS_STATIC)
    HMODULE library = GetModuleHandleA("xxsymbols_shared.dll");
    CHECK(library != NULL);
    CHECK(GetProcAddress(library, "xxsym_function_view_open_at_base") == NULL);
    CHECK(GetProcAddress(library, "xxsym_adapter_unload_by_base") == NULL);
    CHECK(GetProcAddress(library, "xxsym_module_unwind_step_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_demangle_with_hint") == NULL);
    CHECK(GetProcAddress(library, "xxsym_module_il_location_to_line_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_unwind_context_set_registers_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_reg_table_entry_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_reg_from_dwarf_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_reg_from_codeview_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_adapter_handle_event_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_adapter_analyze_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_function_view_variable_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_name_cache_get_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_demangle") == NULL);
    CHECK(GetProcAddress(library, "xxsym_eval_context_set_user_data") == NULL);
    CHECK(GetProcAddress(library, "xxsym_eval_variable_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_function_view_callee_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_module_get_frame_func_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_module_get_func_by_id_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_module_get_info_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_module_get_unwind_info_ex_sized") == NULL);
    CHECK(GetProcAddress(library, "xxsym_module_il_addr_to_line_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_module_il_get_metadata_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_module_il_get_method_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_module_next_step_line_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_module_options_set_user_data") == NULL);
    CHECK(GetProcAddress(library, "xxsym_module_resolve_name_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_module_unwind_step_rva") == NULL);
    CHECK(GetProcAddress(library, "xxsym_module_unwind_step_va") == NULL);
    CHECK(GetProcAddress(library, "xxsym_query_filter_set_user_data") == NULL);
    CHECK(GetProcAddress(library, "xxsym_space_find_module_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_space_get_func_by_id_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_space_get_module_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_space_get_unwind_info_ex_sized") == NULL);
    CHECK(GetProcAddress(library, "xxsym_space_next_step_line_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_space_resolve_name_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_space_rva_to_va_ex") == NULL);
    CHECK(GetProcAddress(library, "xxsym_space_unwind_step_ex_sized") == NULL);
    CHECK(GetProcAddress(library, "xxsym_unwind_context_set_user_data") == NULL);
    CHECK(GetProcAddress(library, "xxsym_unwind_step_ex_sized") == NULL);
    puts("EXPORT_TRIM: 40 removed names absent from the loaded DLL");
#endif
    return 0;
}
static bool section_cancel(void *user) { return *(bool *)user; }
static int cancel_section(const char *path)
{
    xxsym_module_options options;
    xxsym_module *m = NULL;
    xxsym_section_address at = {0};
    xxsym_symbol_info symbol = {0};
    bool cancel_now = false;
    size_t i, n;
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    options.cancel = section_cancel;
    options.user = &cancel_now;
    CHECK(xxsym_module_open_file(path, &options, &m) == XXSYM_OK);
    CHECK(xxsym_module_get_section_count(m, &n) == XXSYM_OK);
    for (i = 0; i < n; ++i)
    {
        xxsym_section_info section = {0};
        section.struct_size = XXSYM_SECTION_INFO_SIZE_V3;
        CHECK(xxsym_module_get_section(m, i, &section) == XXSYM_OK);
        if (section.size && !strcmp(section.name, ".text.one"))
        {
            at.struct_size = XXSYM_SECTION_ADDRESS_SIZE_V3;
            at.section_index = section.index;
            cancel_now = true;
            symbol.struct_size = XXSYM_SYMBOL_INFO_SIZE_V3;
            CHECK(xxsym_module_resolve_section_address(m, &at, NULL, &symbol) == XXSYM_E_CANCELLED);
            CHECK(symbol.id == 0 && symbol.rva == 0);
            cancel_now = false;
            symbol.struct_size = XXSYM_SYMBOL_INFO_SIZE_V3;
            CHECK(xxsym_module_resolve_section_address(m, &at, NULL, &symbol) == XXSYM_OK);
            CHECK(xxsym_module_release(m) == XXSYM_OK);
            puts("SECTION_CANCEL: retained options callback, zero error result, successful retry");
            return 0;
        }
    }
    return 1;
}
static int unmapped(const char *path)
{
    xxsym_module *m = NULL;
    xxsym_module_options options;
    xxsym_module_info info;
    size_t i, n;
    unsigned tested = 0, found = 0, queries = 0, alias_guards = 0;
    bool fixture = strstr(path, "tls.so") != NULL;
    xxsym_symbol_info mapped = {0};
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    CHECK(xxsym_module_open_file(path, &options, &m) == XXSYM_OK);
    CHECK(xxsym_module_get_info(m, &info) == XXSYM_OK && info.preferred_base == 0);
    CHECK(xxsym_module_get_section_count(m, &n) == XXSYM_OK);
    if (fixture)
    {
        CHECK(xxsym_module_resolve_name(m, "tls_probe", 0, &mapped) == XXSYM_OK);
        CHECK(mapped.rva > 0 && (mapped.kind & XXSYM_SYM_FUNCTION));
    }
    for (i = 0; i < n; ++i)
    {
        xxsym_section_info section = {0};
        xxsym_section_address at = {0};
        xxsym_symbol_info symbol = {0};
        xxsym_line_info line = {0};
        xxsym_func_info function = {0};
        section.struct_size = XXSYM_SECTION_INFO_SIZE_V3;
        CHECK(xxsym_module_get_section(m, i, &section) == XXSYM_OK);
        if (strcmp(section.name, ".debug_info") && strcmp(section.name, ".comment") && strcmp(section.name, ".tbss"))
            continue;
        at.struct_size = XXSYM_SECTION_ADDRESS_SIZE_V3;
        at.section_index = section.index;
        symbol.struct_size = XXSYM_SYMBOL_INFO_SIZE_V3;
        line.struct_size = XXSYM_LINE_INFO_SIZE_V3;
        function.struct_size = XXSYM_FUNC_INFO_SIZE_V3;
        CHECK(xxsym_module_resolve_section_address(m, &at, NULL, &symbol) == XXSYM_E_NOT_FOUND);
        CHECK(xxsym_module_section_addr_to_line(m, &at, &line) == XXSYM_E_NOT_FOUND);
        CHECK(xxsym_module_get_section_func_at(m, &at, &function) == XXSYM_E_NOT_FOUND);
        CHECK(symbol.rva == 0 && symbol.id == 0 && line.line == 0 && function.entry_rva == 0);
        queries += 3;
        if (fixture && (!strcmp(section.name, ".debug_info") || !strcmp(section.name, ".comment")))
        {
            xxsym_symbol_info flat;
            xxsym_status status = xxsym_module_resolve_address(m, mapped.rva, NULL, &flat);
            CHECK(status == XXSYM_OK || status == XXSYM_E_AMBIGUOUS);
            CHECK(mapped.rva < section.size);
            at.offset = mapped.rva;
            CHECK(xxsym_module_resolve_section_address(m, &at, NULL, &symbol) == XXSYM_E_NOT_FOUND);
            CHECK(xxsym_module_section_addr_to_line(m, &at, &line) == XXSYM_E_NOT_FOUND);
            CHECK(xxsym_module_get_section_func_at(m, &at, &function) == XXSYM_E_NOT_FOUND);
            CHECK(symbol.id == 0 && line.line == 0 && function.entry_rva == 0);
            queries += 3;
            ++alias_guards;
        }
        found |= !strcmp(section.name, ".debug_info") ? 1u : !strcmp(section.name, ".comment") ? 2u : 4u;
        ++tested;
    }
    CHECK(tested >= 2);
    CHECK(!fixture || (found == 7 && alias_guards == 2));
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    printf("UNMAPPED_SECTIONS: %s sections=%u queries=%u alias_guards=%u NOT_FOUND; zero results\n", path, tested, queries, alias_guards);
    return 0;
}
static int frozen_sizes(void)
{
    xxsym_module_info info = {0};
    xxsym_module *m = NULL;
    struct { xxsym_module_info value; unsigned char guard[16]; } out;
    info.struct_size = sizeof(info);
    info.image_size = 16;
    CHECK(xxsym_module_create(&info, &m) == XXSYM_OK);
    memset(&out, 0xa5, sizeof(out));
    out.value.struct_size = XXSYM_MODULE_INFO_SIZE_V3;
    CHECK(xxsym_module_get_info_sized(m, &out.value) == XXSYM_OK);
    CHECK(out.value.struct_size == XXSYM_MODULE_INFO_SIZE_V3 && out.value.image_size == 16);
    CHECK(all_bytes(out.guard, sizeof(out.guard), 0xa5));
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    puts("FROZEN_SIZE: exact V3 caller succeeds and guard remains unchanged");
    return 0;
}
int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "unmapped"))
        return unmapped(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "cancel"))
        return cancel_section(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "managed"))
        return managed(argv[2]);
    if (argc == 3 && !strcmp(argv[1], "object"))
        return object(argv[2]);
    if (argc == 4 && !strcmp(argv[1], "linked"))
        return linked(argv[2], argv[3]);
    CHECK(xxsym_module_get_inline_instances(NULL, 0, NULL, instance_probe, NULL) == XXSYM_E_INVALID_ARGUMENT);
    CHECK(xxsym_space_get_inline_instances(NULL, 0, 0, NULL, instance_probe, NULL) == XXSYM_E_INVALID_ARGUMENT);
    CHECK(trimmed_exports() == 0);
    CHECK(frozen_sizes() == 0);
    CHECK(canaries() == 0);
    CHECK(mappings() == 0);
    CHECK(aliases() == 0);
    printf("COMPLETION_OK: %u checks, 0 failures\n", checks);
    return 0;
}
