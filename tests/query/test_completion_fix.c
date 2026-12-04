/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Fault injection into the isolated section view. Prefix its public symbols
 * so the real library continues providing the ordinary query implementation. */
#define xxsym_sections_open fix_sections_open
#define xxsym_sections_close fix_sections_close
#define xxsym_query_sections fix_query_sections
#define xxsym_query_native_state fix_native_state
#define xxsym_module_get_section_count fix_get_section_count
#define xxsym_module_get_section fix_get_section
#define xxsym_module_resolve_section_address fix_resolve
#define xxsym_module_section_addr_to_line fix_line
#define xxsym_module_get_section_func_at fix_func
#define xx_query_elf_symbols fix_symbols
#define xx_query_elf_section fix_elf_section
#define xxsym_dwarf_query_open fix_dwarf_open
#define XXFC_STATIC
#include "../../src/query/xxsym_sections.c"
static xxsym_sections *active;
static xxsym_s_native original;
static unsigned checks, reads, mode;
static unsigned section_reads;
static bool relocation_checked;
static xxsym_status factory_status = XXSYM_E_NOT_FOUND;
#define CHECK(x) do { ++checks; if (!(x)) { fprintf(stderr, "line %d: %s\n", __LINE__, #x); return 1; } } while (0)
xxsym_status fix_query_sections(xxsym_module *m, xxsym_sections **out)
{
    (void)m;
    *out = active;
    return XXSYM_OK;
}
void *fix_native_state(const xxsym_module *m, xxsym_source source)
{
    (void)m;
    (void)source;
    return &original;
}
int fix_elf_section(const xx_query_image *image, uint64_t index, xx_query_section *out)
{
    (void)image;
    (void)index;
    ++section_reads;
    memset(out, 0, sizeof(*out));
    out->type = 2;
    out->size = 48;
    out->entry_size = 24;
    return 0;
}
xxsym_status fix_dwarf_open(const xxsym_backend_input *input, const xxsym_module_options *options, xxsym_backend *out)
{
    (void)options;
    (void)out;
    relocation_checked = xx_query_read_uint((const uint8_t *)input->bytes + 8, 8, false) == 17 &&
        xx_query_read_uint((const uint8_t *)input->bytes + 32, 8, false) == 0x10000;
    return factory_status;
}
int fix_symbols(const xx_query_image *image, size_t limit, xx_query_symbol_fn cb, void *user)
{
    xx_query_symbol symbol = {0};
    unsigned i;
    (void)image;
    (void)limit;
    ++reads;
    for (i = 1; i <= 2; ++i)
    {
        int status;
        symbol.name = i == 1 ? "one" : "two";
        symbol.section = i;
        symbol.type = 2;
        symbol.index = i + 6;
        symbol.size = 4;
        status = cb(user, &symbol);
        if (status)
            return status;
    }
    return 0;
}
static xxsym_status view_function(void *state, uint64_t pc, xxsym_func_info *out)
{
    static const xxsym_range valid = {0x10000, 0x10004};
    static const xxsym_range invalid = {0xffff, 0x10004};
    (void)state;
    (void)pc;
    memset(out, 0, sizeof(*out));
    if (mode == 3)
        return XXSYM_E_NOT_FOUND;
    out->symbol.rva = 0x10000;
    out->symbol.source = XXSYM_SOURCE_DWARF;
    out->symbol.id = mode + 1;
    out->symbol.size = mode == 2 ? 17 : 4;
    out->entry_rva = mode == 0 ? 0xffff : 0x10000;
    out->ranges = mode == 1 ? &invalid : &valid;
    out->range_count = 1;
    return XXSYM_OK;
}
static xxsym_status view_line(void *state, uint64_t pc, xxsym_line_info *out)
{
    (void)state;
    (void)pc;
    memset(out, 0, sizeof(*out));
    out->line = 42;
    out->range.start_rva = 0xffff;
    out->range.end_rva = 0x10004;
    return XXSYM_OK;
}
static bool cancel(void *user) { return *(bool *)user; }
static bool zero_payload(const void *p, size_t n)
{
    const uint8_t *bytes = p;
    size_t i;
    for (i = 4; i < n; ++i)
        if (bytes[i])
            return false;
    return true;
}
int main(void)
{
    xxsym_sections *s = calloc(1, sizeof(*s));
    xxsym_backend_vtable vtable = {0};
    xxsym_section_address at = {0};
    xxsym_module *module = (xxsym_module *)&original;
    xxsym_func_info f;
    xxsym_line_info line;
    xxsym_symbol_info symbol;
    xxsym_s_record records[3] = {0};
    bool cancelled_now = true;
    unsigned i;
    struct { uint32_t struct_size; uint8_t prefix[12], guard[8]; } old_caller;
    struct { uint32_t struct_size; uint8_t prefix[12], added[8]; } future_library;
    CHECK(s != NULL);
    active = s;
    CHECK(xxsym_module_default_options(&s->options) == XXSYM_OK);
    CHECK(allocate_entries(s, 2) == XXSYM_OK);
    s->format = 1;
    s->object = true;
    s->dwarf_attempted = true;
    s->dwarf_status = XXSYM_OK;
    vtable.func_at = view_function;
    vtable.addr_to_line = view_line;
    s->dwarf.vtable = &vtable;
    s->entries[0].view_base = 0x10000;
    s->entries[0].info.index = 1;
    s->entries[0].info.size = 16;
    s->entries[1].info.index = 2;
    s->entries[1].info.size = 16;
    at.struct_size = XXSYM_SECTION_ADDRESS_SIZE_V3;
    at.section_index = 1;
    mode = 3;
    f.struct_size = XXSYM_FUNC_INFO_SIZE_V3;
    CHECK(fix_func(module, &at, &f) == XXSYM_E_NOT_FOUND);
    CHECK(zero_payload(&f, sizeof(f)));
    for (mode = 0; mode < 3; ++mode)
    {
        memset(&f, 0xa5, sizeof(f));
        f.struct_size = XXSYM_FUNC_INFO_SIZE_V3;
        CHECK(fix_func(module, &at, &f) == XXSYM_E_NOT_IMPLEMENTED);
        CHECK(f.struct_size == XXSYM_FUNC_INFO_SIZE_V3 && zero_payload(&f, sizeof(f)));
    }
    memset(&line, 0xa5, sizeof(line));
    line.struct_size = XXSYM_LINE_INFO_SIZE_V3;
    CHECK(fix_line(module, &at, &line) == XXSYM_E_NOT_IMPLEMENTED);
    CHECK(zero_payload(&line, sizeof(line)));
    s->dwarf.vtable = NULL;
    s->dwarf_status = XXSYM_E_BAD_FORMAT;
    s->module_info.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_SYMTAB);
    original.records = records;
    original.count = 3;
    records[0].native_id = 8; records[0].symbol.id = 101;
    records[1].native_id = 7; records[1].symbol.id = 102;
    records[2].native_id = 7; records[2].symbol.id = 103;
    for (i = 1; i <= 2; ++i)
    {
        at.section_index = i;
        symbol.struct_size = XXSYM_SYMBOL_INFO_SIZE_V3;
        CHECK(fix_resolve(module, &at, NULL, &symbol) == XXSYM_OK);
        CHECK(symbol.id == (i == 1 ? 102u : 101u));
    }
    CHECK(reads == 1); /* Hard DWARF failure falls back; one global symbol pass. */
    s->symbols_attempted = false;
    for (i = 0; i < s->count; ++i)
    {
        xxsym_s_close(s->entries[i].symbols);
        s->entries[i].symbols = NULL;
    }
    s->options.cancel = cancel;
    s->options.user = &cancelled_now;
    CHECK(prepare_symbols(s, &s->entries[0]) == XXSYM_E_CANCELLED);
    CHECK(!s->symbols_attempted && !s->entries[0].symbols && !s->entries[1].symbols);
    cancelled_now = false;
    CHECK(prepare_symbols(s, &s->entries[0]) == XXSYM_OK);
    {
        uint8_t bytes[48] = {0};
        s->dwarf_attempted = false;
        s->module_info.source_mask |= XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF);
        s->options.max_records = 1;
        s->input.bytes = bytes;
        s->input.size = sizeof(bytes);
        s->image.section_count = 1;
        s->image.address_size = 8;
        CHECK(prepare_dwarf(s) == XXSYM_E_LIMIT && s->dwarf_attempted && !s->relocated);
        CHECK(prepare_dwarf(s) == XXSYM_E_LIMIT && section_reads == 1);
        s->dwarf_attempted = false;
        s->options.max_records = 10;
        s->entries[0].info.flags = 2;
        bytes[6] = 1;
        bytes[8] = 17;
        bytes[30] = 1;
        CHECK(prepare_dwarf(s) == XXSYM_E_NOT_FOUND && relocation_checked);
        s->dwarf_attempted = false;
        factory_status = XXSYM_E_CANCELLED;
        CHECK(prepare_dwarf(s) == XXSYM_E_CANCELLED && !s->dwarf_attempted && !s->relocated);
        factory_status = XXSYM_E_NOT_FOUND;
        CHECK(prepare_dwarf(s) == XXSYM_E_NOT_FOUND && s->dwarf_attempted && !s->relocated);
    }
    memset(&old_caller, 0xa5, sizeof(old_caller));
    memset(&future_library, 0x5a, sizeof(future_library));
    old_caller.struct_size = 16;
    CHECK(xxsym_sized_valid(&old_caller, 16));
    xxsym_sized_copy(&old_caller, &future_library, sizeof(future_library));
    CHECK(old_caller.struct_size == 16 && old_caller.prefix[11] == 0x5a && old_caller.guard[0] == 0xa5);
    fix_sections_close(s);
    printf("COMPLETION_FIX: %u checks, translation errors cleared; hard-view fallback; symbols read once; ID ties stable; cancel retry; frozen prefix canary\n", checks);
    return 0;
}
