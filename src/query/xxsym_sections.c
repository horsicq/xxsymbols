/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsym_sections.h"
#include "xxsym_sized.h"
#include "symtab/xxsym_native_private.h"
#include "xxfclib/formats/executable/macho/xx_query_macho_symbols.h"
#include <stdlib.h>
#include <stdio.h>

typedef struct section_entry
{
    xxsym_section_info info;
    char *name;
    uint64_t view_base;
    xxsym_s_native *symbols;
    bool mapped;
    xxsym_s_pc_map ranges;
} section_entry;
typedef struct section_ranges
{
    struct section_ranges *next;
    xxsym_symbol_id id;
    uint32_t section;
    size_t count;
    xxsym_range *ranges;
} section_ranges;
struct xxsym_sections
{
    xxsym_backend_input input;
    xxsym_module_info module_info;
    xxsym_module_options options;
    xx_query_image image;
    section_entry *entries;
    size_t count;
    unsigned format; /* 1 ELF, 2 Mach-O, 3 COFF, 4 PE */
    bool object;
    xxsym_backend dwarf;
    uint8_t *relocated;
    bool dwarf_attempted;
    xxsym_status dwarf_status;
    section_ranges *ranges;
    bool symbols_attempted;
    xxsym_status symbols_status;
    struct symbol_ids *ids[7];
    size_t id_count[7];
};
typedef struct symbol_ids { uint64_t native_id; xxsym_symbol_id id; } symbol_ids;
/* Section tables are read from ELF, Mach-O and COFF/PE images through xxfclib's
 * query readers, compiled only with a native provider (PDB, DWARF, SYMTAB,
 * UNWIND); without one a module has no section table (NOT_IMPLEMENTED). */
#ifdef XXSYMBOLS_WITH_NATIVE_IMAGE
static uint64_t read_value(const xxsym_sections *s, const uint8_t *p, unsigned n)
{
    return xx_query_read_uint(p, n, s->image.big_endian);
}
#ifdef XXSYMBOLS_WITH_DWARF
static void store_value(uint8_t *p, unsigned n, bool be, uint64_t value)
{
    unsigned i;
    for (i = 0; i < n; ++i)
        p[be ? n - 1 - i : i] = (uint8_t)(value >> (i * 8));
}
#endif
static xxsym_status section_name(section_entry *e, const char *name, size_t length)
{
    char *copy;
    if (length == SIZE_MAX)
        return XXSYM_E_LIMIT;
    copy = malloc(length + 1);
    if (!copy)
        return XXSYM_E_OUT_OF_MEMORY;
    free(e->name);
    e->name = copy;
    memcpy(e->name, name, length);
    e->name[length] = 0;
    e->info.name = e->name;
    return XXSYM_OK;
}
static xxsym_status allocate_entries(xxsym_sections *s, uint64_t count)
{
    if (count > s->options.max_records || count > UINT32_MAX || count > SIZE_MAX / sizeof(*s->entries))
        return XXSYM_E_LIMIT;
    s->entries = calloc(count ? (size_t)count : 1, sizeof(*s->entries));
    if (!s->entries)
        return XXSYM_E_OUT_OF_MEMORY;
    s->count = (size_t)count;
    return XXSYM_OK;
}
static xxsym_status inventory(xxsym_sections *s)
{
    const uint8_t *p = s->input.bytes;
    size_t n = s->input.size;
    size_t i;
    int result = xx_query_elf_open(p, n, &s->image);
    xxsym_status status;
    if (!result)
    {
        s->format = 1;
        s->object = s->image.file_type == 1;
        status = allocate_entries(s, s->image.section_count ? s->image.section_count - 1 : 0);
        if (status != XXSYM_OK)
            return status;
        for (i = 0; i < s->count; ++i)
        {
            xx_query_section section;
            section_entry *e = &s->entries[i];
            if (xx_query_elf_section(&s->image, i + 1, &section))
                return XXSYM_E_BAD_FORMAT;
            status = section_name(e, section.name, strlen(section.name));
            if (status != XXSYM_OK)
                return status;
            e->info.index = (uint32_t)i + 1;
            e->info.address = section.address;
            e->info.size = section.size;
            e->info.flags = section.flags;
            e->mapped = (section.flags & 2) != 0 && !(section.type == 8 && (section.flags & 0x400));
        }
        return XXSYM_OK;
    }
    if (result < 0)
        return XXSYM_E_BAD_FORMAT;
    result = xx_query_macho_open(p, n, s->options.fat_slice, &s->image);
    if (!result)
    {
        uint64_t at = s->image.section_offset;
        uint64_t count = 0;
        unsigned pass;
        s->format = 2;
        s->object = s->image.file_type == 1;
        for (pass = 0; pass < 2; ++pass)
        {
            uint64_t c;
            size_t index = 0;
            at = s->image.section_offset;
            for (c = 0; c < s->image.section_count; ++c)
            {
                const uint8_t *command;
                uint64_t length, sections, j, header, stride;
                uint32_t kind;
                bool wide;
                if (!xx_query_span(s->image.size, at, 8))
                    return XXSYM_E_BAD_FORMAT;
                command = s->image.data + (size_t)at;
                kind = (uint32_t)read_value(s, command, 4);
                length = read_value(s, command + 4, 4);
                if (length < 8 || !xx_query_span(s->image.size, at, length))
                    return XXSYM_E_BAD_FORMAT;
                if (kind == 1 || kind == 0x19)
                {
                    wide = kind == 0x19;
                    header = wide ? 72 : 56;
                    stride = wide ? 80 : 68;
                    if (length < header)
                        return XXSYM_E_BAD_FORMAT;
                    sections = read_value(s, command + (wide ? 64 : 48), 4);
                    if (sections > (length - header) / stride)
                        return XXSYM_E_BAD_FORMAT;
                    if (!pass)
                        count += sections;
                    else
                        for (j = 0; j < sections; ++j)
                        {
                            const uint8_t *section = command + (size_t)(header + j * stride);
                            section_entry *e = &s->entries[index];
                            size_t name_length = 0;
                            while (name_length < 16 && section[name_length])
                                ++name_length;
                            status = section_name(e, (const char *)section, name_length);
                            if (status != XXSYM_OK)
                                return status;
                            e->info.index = (uint32_t)++index;
                            e->info.address = read_value(s, section + 32, wide ? 8 : 4);
                            e->info.size = read_value(s, section + (wide ? 40 : 36), wide ? 8 : 4);
                            e->info.flags = read_value(s, section + (wide ? 64 : 56), 4);
                            {
                                uint64_t vmaddr = read_value(s, command + 24, wide ? 8 : 4);
                                uint64_t vmsize = read_value(s, command + (wide ? 32 : 28), wide ? 8 : 4);
                                e->mapped = e->info.address != 0 && e->info.address >= vmaddr &&
                                    e->info.address - vmaddr <= vmsize &&
                                    e->info.size <= vmsize - (e->info.address - vmaddr) &&
                                    read_value(s, command + (wide ? 60 : 44), 4) != 0;
                            }
                        }
                }
                at += length;
            }
            if (!pass)
            {
                status = allocate_entries(s, count);
                if (status != XXSYM_OK)
                    return status;
            }
        }
        return XXSYM_OK;
    }
    if (result < 0)
        return XXSYM_E_BAD_FORMAT;
    result = xx_query_coff_open(p, n, &s->image);
    if (!result || (n >= 64 && p[0] == 'M' && p[1] == 'Z'))
    {
        uint64_t at, count, symbols, records;
        s->format = !result ? 3 : 4;
        s->object = !result;
        if (s->object)
        {
            at = s->image.section_offset;
            count = s->image.section_count;
            symbols = xx_query_read_uint(p + 8, 4, false);
            records = xx_query_read_uint(p + 12, 4, false);
        }
        else
        {
            uint64_t pe = xx_query_read_uint(p + 60, 4, false);
            if (!xx_query_span(n, pe, 24) || memcmp(p + (size_t)pe, "PE\0\0", 4))
                return XXSYM_E_BAD_FORMAT;
            count = xx_query_read_uint(p + (size_t)pe + 6, 2, false);
            at = pe + 24 + xx_query_read_uint(p + (size_t)pe + 20, 2, false);
            symbols = xx_query_read_uint(p + (size_t)pe + 12, 4, false);
            records = xx_query_read_uint(p + (size_t)pe + 16, 4, false);
            s->image.big_endian = false;
        }
        if (!xx_query_span(n, at, count * 40))
            return XXSYM_E_BAD_FORMAT;
        status = allocate_entries(s, count);
        if (status != XXSYM_OK)
            return status;
        for (i = 0; i < s->count; ++i)
        {
            const uint8_t *section = p + (size_t)at + i * 40;
            section_entry *e = &s->entries[i];
            size_t length = 0;
            uint64_t raw = xx_query_read_uint(section + 16, 4, false);
            uint64_t virtual_size = xx_query_read_uint(section + 8, 4, false);
            while (length < 8 && section[length])
                ++length;
            status = section_name(e, (const char *)section, length);
            if (status != XXSYM_OK)
                return status;
            if (symbols && section[0] == '/')
            {
                uint64_t strings = symbols + records * 18;
                char *end;
                uint64_t offset = 0;
                if (e->name[1] == '/')
                {
                    const char *digit = e->name + 2;
                    static const char alphabet[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
                    if (!*digit)
                        return XXSYM_E_BAD_FORMAT;
                    while (*digit)
                    {
                        const char *value = strchr(alphabet, *digit++);
                        if (!value || offset > (UINT64_MAX - (uint64_t)(value - alphabet)) / 64)
                            return XXSYM_E_BAD_FORMAT;
                        offset = offset * 64 + (uint64_t)(value - alphabet);
                    }
                    end = e->name + strlen(e->name);
                }
                else
                    offset = strtoul(e->name + 1, &end, 10);
                if (*end || !xx_query_span(n, strings, 4))
                    return XXSYM_E_BAD_FORMAT;
                if (!xx_query_span(n, strings, xx_query_read_uint(p + (size_t)strings, 4, false)))
                    return XXSYM_E_BAD_FORMAT;
                if (offset >= 4 && offset < xx_query_read_uint(p + (size_t)strings, 4, false) &&
                    xx_query_span(n, strings + offset, 1))
                {
                    const char *name = (const char *)p + (size_t)strings + offset;
                    const char *zero = memchr(name, 0, (size_t)(xx_query_read_uint(p + (size_t)strings, 4, false) - offset));
                    if (!zero)
                        return XXSYM_E_BAD_FORMAT;
                    status = section_name(e, name, (size_t)(zero - name));
                    if (status != XXSYM_OK)
                        return status;
                }
            }
            e->info.index = (uint32_t)i + 1;
            e->info.address = xx_query_read_uint(section + 12, 4, false);
            if (!s->object)
                e->info.address += s->module_info.preferred_base;
            e->info.size = s->object ? raw : virtual_size ? virtual_size : raw;
            e->info.flags = xx_query_read_uint(section + 36, 4, false);
            e->mapped = true;
        }
        return XXSYM_OK;
    }
    return result < 0 ? XXSYM_E_BAD_FORMAT : XXSYM_E_NOT_IMPLEMENTED;
}
#else
static xxsym_status inventory(xxsym_sections *s)
{
    (void)s;
    return XXSYM_E_NOT_IMPLEMENTED;
}
#endif
void xxsym_sections_close(xxsym_sections *s)
{
    size_t i;
    section_ranges *ranges;
    if (!s)
        return;
    for (i = 0; i < s->count; ++i)
    {
        free(s->entries[i].name);
        xxsym_s_pc_map_free(&s->entries[i].ranges);
        if (s->entries[i].symbols)
            xxsym_s_close(s->entries[i].symbols);
    }
    if (s->dwarf.vtable)
        s->dwarf.vtable->close(s->dwarf.state);
    while ((ranges = s->ranges) != NULL)
    {
        s->ranges = ranges->next;
        free(ranges);
    }
    for (i = 0; i < 7; ++i)
        free(s->ids[i]);
    free(s->relocated);
    free(s->entries);
    free(s);
}
xxsym_status xxsym_sections_open(const xxsym_backend_input *input, const xxsym_module_info *info,
                                 const xxsym_module_options *options, xxsym_sections **out)
{
    xxsym_sections *s = calloc(1, sizeof(*s));
    xxsym_status status;
    if (!s)
        return XXSYM_E_OUT_OF_MEMORY;
    s->input = *input;
    s->module_info = *info;
    s->options = *options;
    status = inventory(s);
    if (status == XXSYM_OK && !s->count)
        status = XXSYM_E_NOT_IMPLEMENTED;
    if (status != XXSYM_OK)
    {
        xxsym_sections_close(s);
        return status;
    }
    *out = s;
    return XXSYM_OK;
}
static section_entry *find_section(xxsym_sections *s, uint32_t index)
{
    return index && index <= s->count ? &s->entries[index - 1] : NULL;
}
/* Relocate only the separate DWARF view's ELF symbol values. xxfclib applies
 * its existing relocations to these values. The shared input is immutable;
 * debug section offsets and legacy provider addresses never change. */
static xxsym_status prepare_dwarf(xxsym_sections *s)
{
#ifndef XXSYMBOLS_WITH_DWARF
    /* No DWARF provider: as for a module without DWARF (source bit never set). */
    (void)s;
    return XXSYM_E_NOT_IMPLEMENTED;
#else
    xxsym_backend_input input = {0};
    xxsym_module_options options = s->options;
    size_t i;
    uint64_t base = 0x10000;
    if (s->dwarf_attempted)
        return s->dwarf_status;
    if (!(s->module_info.source_mask & XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF)))
        return XXSYM_E_NOT_IMPLEMENTED;
    if (s->format != 1)
        return XXSYM_E_NOT_IMPLEMENTED;
    if (s->image.section_count >= 0xff00)
        return XXSYM_E_NOT_IMPLEMENTED;
    s->relocated = malloc(s->input.size);
    if (!s->relocated)
        return XXSYM_E_OUT_OF_MEMORY;
    memcpy(s->relocated, s->input.bytes, s->input.size);
    for (i = 0; i < s->count; ++i)
    {
        section_entry *e = &s->entries[i];
        if (s->options.cancel && s->options.cancel(s->options.user))
            goto cancelled;
        if (!(e->info.flags & 2))
            continue;
        if (base >= UINT32_MAX || e->info.size > UINT32_MAX - base - 1)
            goto unsupported;
        e->view_base = base;
        base += e->info.size + 1;
    }
    for (i = 0; i < s->image.section_count; ++i)
    {
        xx_query_section section;
        uint64_t j, stride;
        bool wide = s->image.address_size == 8;
        if (xx_query_elf_section(&s->image, i, &section))
            goto unsupported;
        if (section.type != 2 && section.type != 11)
            continue;
        stride = section.entry_size;
        if (stride < (wide ? 24u : 16u) || section.size % stride ||
            !xx_query_span(s->input.size, section.offset, section.size))
            goto unsupported;
        if (section.size / stride > s->options.max_records)
        {
            free(s->relocated);
            s->relocated = NULL;
            s->dwarf_attempted = true;
            return s->dwarf_status = XXSYM_E_LIMIT;
        }
        for (j = 0; j < section.size / stride; ++j)
        {
            uint8_t *symbol = s->relocated + (size_t)(section.offset + j * stride);
            uint32_t index = (uint32_t)read_value(s, symbol + (wide ? 6 : 14), 2);
            section_entry *e = find_section(s, index);
            uint64_t value = read_value(s, symbol + (wide ? 8 : 4), wide ? 8 : 4);
            if (e && e->view_base)
            {
                if (value > e->info.size || value > UINT32_MAX - e->view_base)
                    continue; /* One unusable symbol must not discard the view. */
                store_value(symbol + (wide ? 8 : 4), wide ? 8 : 4, s->image.big_endian, value + e->view_base);
            }
        }
    }
    input.kind = XXSYM_INPUT_MEMORY;
    input.name = s->input.name;
    input.bytes = s->relocated;
    input.size = s->input.size;
    options.copy_memory = false;
    options.debug_path = NULL;
    options.debug_search_paths = NULL;
    options.debug_search_path_count = 0;
    options.has_load_base = true;
    options.load_base = 0;
    s->dwarf_status = xxsym_dwarf_query_open(&input, &options, &s->dwarf);
    if (s->dwarf_status == XXSYM_OK)
    {
        s->dwarf_status = xxsym_dwarf_section_view_supported(s->dwarf.state);
        if (s->dwarf_status != XXSYM_OK)
        {
            s->dwarf.vtable->close(s->dwarf.state);
            memset(&s->dwarf, 0, sizeof(s->dwarf));
        }
    }
    if (s->dwarf_status == XXSYM_E_OUT_OF_MEMORY || s->dwarf_status == XXSYM_E_CANCELLED)
    {
        free(s->relocated);
        s->relocated = NULL;
        return s->dwarf_status;
    }
    if (s->dwarf_status != XXSYM_OK)
    {
        free(s->relocated);
        s->relocated = NULL;
    }
    s->dwarf_attempted = true;
    return s->dwarf_status;
cancelled:
    free(s->relocated);
    s->relocated = NULL;
    return XXSYM_E_CANCELLED;
unsupported:
    free(s->relocated);
    s->relocated = NULL;
    s->dwarf_attempted = true;
    return s->dwarf_status = XXSYM_E_NOT_IMPLEMENTED;
#endif
}
#ifdef XXSYMBOLS_WITH_SYMTAB
/* Bucket the symbol stream once; readers already provide native section IDs. */
static int add_section_symbol(void *user, const xx_query_symbol *symbol)
{
    xxsym_sections *s = user;
    section_entry *entry = find_section(s, symbol->section);
    xxsym_s_record *record;
    uint32_t kind;
    uint64_t offset;
    xxsym_status status;
    if (s->options.cancel && s->options.cancel(s->options.user))
        return 100 + XXSYM_E_CANCELLED;
    if (symbol->absolute || !entry || symbol->value < entry->info.address)
        return 0;
    offset = symbol->value - entry->info.address;
    if (offset >= entry->info.size || symbol->size > entry->info.size - offset)
        return 0;
    if (!entry->symbols)
    {
        entry->symbols = xx_mem_calloc(1, sizeof(*entry->symbols));
        if (!entry->symbols)
            return 100 + XXSYM_E_OUT_OF_MEMORY;
        xxsym_s_init(entry->symbols, XXSYM_SOURCE_SYMTAB, &s->options);
        entry->symbols->info = s->module_info;
        entry->symbols->info.preferred_base = 0;
    }
    kind = symbol->type == 2 || symbol->type == 10 ? XXSYM_SYM_FUNCTION :
           symbol->type == 1 ? XXSYM_SYM_DATA : symbol->type == 6 ? XXSYM_SYM_TLS : XXSYM_SYM_PUBLIC;
    status = xxsym_s_add_symbol(entry->symbols, symbol->name, kind, offset, symbol->size, 0,
                               entry->info.size, symbol->index, &record);
    return status ? 100 + (int)status : 0;
}
static xxsym_status prepare_symbols(xxsym_sections *s, section_entry *entry)
{
    size_t i, j;
    int result;
    xxsym_status status;
    if (s->symbols_attempted)
        return s->symbols_status == XXSYM_OK && !entry->symbols ? XXSYM_E_NOT_FOUND : s->symbols_status;
    if (!(s->module_info.source_mask & XXSYM_SOURCE_BIT(XXSYM_SOURCE_SYMTAB)) || s->format == 4)
        return XXSYM_E_NOT_IMPLEMENTED;
    result = s->format == 1 ? xx_query_elf_symbols(&s->image, s->options.max_records, add_section_symbol, s) :
             s->format == 2 ? xx_query_macho_symbols(&s->image, s->options.max_records, add_section_symbol, s) :
                              xx_query_coff_symbols(&s->image, s->options.max_records, add_section_symbol, s);
    status = result >= 100 ? (xxsym_status)(result - 100) : result == -2 ? XXSYM_E_LIMIT :
             result ? XXSYM_E_BAD_FORMAT : XXSYM_OK;
    for (i = 0; status == XXSYM_OK && i < s->count; ++i)
    {
        xxsym_s_native *native = s->entries[i].symbols;
        if (!native)
            continue;
        status = xxsym_s_poll(native);
        if (status == XXSYM_OK)
            status = xxsym_s_finish(native);
        for (j = 0; status == XXSYM_OK && j < native->count; ++j)
        {
            xxsym_s_record *record = &native->records[j];
            if ((record->symbol.kind & XXSYM_SYM_FUNCTION) && !record->function.range_count &&
                record->section_end > record->symbol.rva)
            {
                xxsym_range *range = xx_arena_alloc(&native->arena, sizeof(*range));
                if (!range)
                    status = XXSYM_E_OUT_OF_MEMORY;
                else
                {
                    range->start_rva = record->symbol.rva;
                    range->end_rva = record->section_end;
                    record->function.ranges = range;
                    record->function.range_count = 1;
                }
            }
        }
    }
    if (status != XXSYM_OK)
        for (i = 0; i < s->count; ++i)
        {
            if (s->entries[i].symbols)
                xxsym_s_close(s->entries[i].symbols);
            s->entries[i].symbols = NULL;
        }
    s->symbols_attempted = status != XXSYM_E_OUT_OF_MEMORY && status != XXSYM_E_CANCELLED;
    s->symbols_status = status;
    return status == XXSYM_OK && !entry->symbols ? XXSYM_E_NOT_FOUND : status;
}
#else
/* No symbol-table provider: as for a module without SYMTAB (source bit never set). */
static xxsym_status prepare_symbols(xxsym_sections *s, section_entry *entry)
{
    (void)s;
    (void)entry;
    return XXSYM_E_NOT_IMPLEMENTED;
}
#endif
static bool section_soft(xxsym_status status)
{
    return status == XXSYM_E_NOT_FOUND || status == XXSYM_E_NOT_IMPLEMENTED || status == XXSYM_E_UNSUPPORTED;
}
/* Successful fallback wins; supported misses outrank missing capability. */
static xxsym_status section_fallback(xxsym_status first, xxsym_status next)
{
    if (next == XXSYM_OK || next == XXSYM_E_AMBIGUOUS || !section_soft(next))
        return next;
    if (first == XXSYM_E_UNSUPPORTED || next == XXSYM_E_UNSUPPORTED)
        return XXSYM_E_UNSUPPORTED;
    if (first == XXSYM_E_NOT_FOUND || next == XXSYM_E_NOT_FOUND)
        return XXSYM_E_NOT_FOUND;
    return next;
}
static int symbol_id_order(const void *a, const void *b)
{
    const symbol_ids *x = a, *y = b;
    if (x->native_id != y->native_id)
        return x->native_id < y->native_id ? -1 : 1;
    return x->id < y->id ? -1 : x->id > y->id;
}
static xxsym_status original_symbol_id(xxsym_sections *s, xxsym_module *m,
                                       const xxsym_s_native *view, xxsym_symbol_info *symbol)
{
    const xxsym_s_native *original = xxsym_query_native_state(m, symbol->source);
    uint64_t local = XXSYM_ID_LOCAL(symbol->id), native_id;
    unsigned source = (unsigned)symbol->source;
    size_t lo = 0, hi, i;
    symbol->id = 0;
    if (!original || !local || local > view->count || source >= 7)
        return XXSYM_OK;
    native_id = view->records[local - 1].native_id;
    if (!s->ids[source] && original->count)
    {
        if (original->count > SIZE_MAX / sizeof(symbol_ids))
            return XXSYM_E_LIMIT;
        s->ids[source] = malloc(original->count * sizeof(symbol_ids));
        if (!s->ids[source])
            return XXSYM_E_OUT_OF_MEMORY;
        s->id_count[source] = original->count;
        for (i = 0; i < original->count; ++i)
        {
            s->ids[source][i].native_id = original->records[i].native_id;
            s->ids[source][i].id = original->records[i].symbol.id;
        }
        qsort(s->ids[source], original->count, sizeof(symbol_ids), symbol_id_order);
    }
    hi = s->id_count[source];
    while (lo < hi)
    {
        size_t mid = lo + (hi - lo) / 2;
        if (s->ids[source][mid].native_id < native_id)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (lo < s->id_count[source] && s->ids[source][lo].native_id == native_id)
        symbol->id = s->ids[source][lo].id;
    return XXSYM_OK;
}
static xxsym_status translate_ranges(xxsym_sections *s, section_entry *e, xxsym_func_info *f)
{
    section_ranges *r;
    size_t i;
    xxsym_status status;
    r = xxsym_s_pc_map_find(&e->ranges, f->symbol.id);
    if (r)
    {
        f->ranges = r->ranges;
        return XXSYM_OK;
    }
    if (f->range_count > s->options.max_records || f->range_count > (SIZE_MAX - sizeof(*r)) / sizeof(*r->ranges))
        return XXSYM_E_LIMIT;
    r = malloc(sizeof(*r) + f->range_count * sizeof(*r->ranges));
    if (!r)
        return XXSYM_E_OUT_OF_MEMORY;
    r->ranges = (xxsym_range *)(r + 1);
    r->id = f->symbol.id;
    r->section = e->info.index;
    r->count = f->range_count;
    for (i = 0; i < r->count; ++i)
    {
        if (f->ranges[i].start_rva < e->view_base || f->ranges[i].end_rva < e->view_base ||
            f->ranges[i].end_rva - e->view_base > e->info.size)
        {
            free(r);
            return XXSYM_E_NOT_IMPLEMENTED;
        }
        r->ranges[i].start_rva = f->ranges[i].start_rva - e->view_base;
        r->ranges[i].end_rva = f->ranges[i].end_rva - e->view_base;
    }
    status = xxsym_s_pc_map_put(&e->ranges, f->symbol.id, r);
    if (status != XXSYM_OK)
    {
        free(r);
        return status;
    }
    r->next = s->ranges;
    s->ranges = r;
    f->ranges = r->ranges;
    return XXSYM_OK;
}
xxsym_status xxsym_module_get_section_count(xxsym_module *m, size_t *count)
{
    xxsym_sections *s;
    xxsym_status status;
    if (!count)
        return XXSYM_E_INVALID_ARGUMENT;
    *count = 0;
    status = xxsym_query_sections(m, &s);
    if (status == XXSYM_OK)
        *count = s->count;
    return status;
}
xxsym_status xxsym_module_get_section(xxsym_module *m, size_t ordinal, xxsym_section_info *out)
{
    xxsym_sections *s;
    xxsym_section_info value = {0};
    xxsym_status status;
    if (!xxsym_sized_valid(out, XXSYM_SECTION_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_query_sections(m, &s);
    if (status == XXSYM_OK)
    {
        if (ordinal >= s->count)
            status = XXSYM_E_NOT_FOUND;
        else
        {
            value = s->entries[ordinal].info;
            value.is_relocatable = s->object;
        }
    }
    if (status != XXSYM_OK && status != XXSYM_E_AMBIGUOUS)
        memset(&value, 0, sizeof(value));
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}
static xxsym_status query_section(xxsym_module *m, const xxsym_section_address *address,
                                   const xxsym_query_filter *filter, void *out, unsigned kind)
{
    xxsym_sections *s;
    section_entry *e;
    xxsym_status status;
    uint64_t pc;
    if (!xxsym_sized_valid(address, XXSYM_SECTION_ADDRESS_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_query_sections(m, &s);
    if (status != XXSYM_OK)
        return status;
    e = find_section(s, address->section_index);
    if (!e || address->offset >= e->info.size)
        return XXSYM_E_NOT_FOUND;
    if (!s->object)
    {
        if (!e->mapped)
            return XXSYM_E_NOT_FOUND;
        if (e->info.address < s->module_info.preferred_base ||
            address->offset > UINT64_MAX - e->info.address)
            return XXSYM_E_BAD_FORMAT;
        pc = e->info.address - s->module_info.preferred_base + address->offset;
        if (kind == 0)
            return xxsym_module_resolve_address(m, pc, filter, out);
        if (kind == 1)
            return xxsym_module_addr_to_line(m, pc, out);
        return xxsym_module_get_func_at(m, pc, out);
    }
    status = prepare_dwarf(s);
#ifdef XXSYMBOLS_WITH_DWARF
    if (s->format == 2 && (s->module_info.source_mask & XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF)))
    {
        size_t i;
        bool overlap = false;
        for (i = 0; i < s->count; ++i)
        {
            const xxsym_section_info *other = &s->entries[i].info;
            if (other->address > UINT64_MAX - other->size || e->info.address > UINT64_MAX - e->info.size)
                return XXSYM_E_BAD_FORMAT;
            if (other->index != e->info.index && other->size && other->address < e->info.address + e->info.size &&
                e->info.address < other->address + other->size)
                overlap = true;
        }
        if (!overlap && e->info.address >= s->module_info.preferred_base &&
            xxsym_dwarf_section_view_supported(xxsym_query_native_state(m, XXSYM_SOURCE_DWARF)) == XXSYM_OK)
        {
            /* Mach-O MH_OBJECT code sections normally have distinct link
             * addresses already. Reuse that reader only for disjoint extents. */
            e->view_base = e->info.address - s->module_info.preferred_base;
            status = XXSYM_OK;
        }
    }
#endif
    if (status == XXSYM_OK)
    {
        xxsym_query_filter adjusted;
        const xxsym_query_filter *selected = filter;
        pc = e->view_base + address->offset;
        if (filter && filter->has_range)
        {
            adjusted = *filter;
            if (adjusted.range.end_rva > UINT64_MAX - e->view_base)
                return XXSYM_E_INVALID_ARGUMENT;
            adjusted.range.start_rva += e->view_base;
            adjusted.range.end_rva += e->view_base;
            selected = &adjusted;
        }
        if (s->format == 2)
        {
            if (kind == 0)
                status = xxsym_module_resolve_address(m, pc, selected, out);
            else if (kind == 1)
                status = xxsym_module_addr_to_line(m, pc, out);
            else
                status = xxsym_module_get_func_at(m, pc, out);
        }
        else if (!e->view_base)
            status = XXSYM_E_NOT_FOUND;
        else if (kind == 0)
            status = s->dwarf.vtable->resolve_address(s->dwarf.state, pc, selected, out);
        else if (kind == 1)
            status = s->dwarf.vtable->addr_to_line(s->dwarf.state, pc, out);
        else
            status = s->dwarf.vtable->func_at(s->dwarf.state, pc, out);
        if (status == XXSYM_OK || status == XXSYM_E_AMBIGUOUS)
        {
            xxsym_symbol_info *symbol = kind == 2 ? &((xxsym_func_info *)out)->symbol : out;
            if (kind == 1)
            {
                xxsym_line_info *line = out;
                if (line->range.start_rva < e->view_base || line->range.end_rva < e->view_base ||
                    line->range.end_rva - e->view_base > e->info.size)
                    return XXSYM_E_NOT_IMPLEMENTED;
                line->range.start_rva -= e->view_base;
                line->range.end_rva -= e->view_base;
                line->start_va = line->end_va = 0;
            }
            else
            {
                if (symbol->rva < e->view_base || symbol->rva - e->view_base >= e->info.size)
                    return XXSYM_E_NOT_FOUND;
                symbol->rva -= e->view_base;
                if (symbol->size > e->info.size - symbol->rva)
                    return XXSYM_E_NOT_IMPLEMENTED;
                symbol->va = 0;
                symbol->module = m;
                if (kind == 2)
                {
                    xxsym_func_info *function = out;
                    xxsym_status translated = translate_ranges(s, e, function);
                    if (translated != XXSYM_OK)
                        return translated;
                    if (function->entry_rva < e->view_base || function->entry_rva - e->view_base >= e->info.size ||
                        (function->has_prologue_end && (function->prologue_end_rva < e->view_base ||
                         function->prologue_end_rva - e->view_base > e->info.size)) ||
                        (function->has_epilogue_start && (function->epilogue_start_rva < e->view_base ||
                         function->epilogue_start_rva - e->view_base > e->info.size)))
                        return XXSYM_E_NOT_IMPLEMENTED;
                    function->entry_rva -= e->view_base;
                    if (function->has_prologue_end)
                        function->prologue_end_rva -= e->view_base;
                    if (function->has_epilogue_start)
                        function->epilogue_start_rva -= e->view_base;
                    /* Context-bearing locals use the original module API.
                     * Synthetic locations must never escape as image RVAs. */
                    function->variables = NULL;
                    function->variable_count = 0;
                    function->scopes = NULL;
                    function->scope_count = 0;
                    memset(&function->frame_base, 0, sizeof(function->frame_base));
                    memset(&function->parameter_base, 0, sizeof(function->parameter_base));
                }
                if (s->format == 1)
                {
                    xxsym_status mapped = original_symbol_id(s, m, s->dwarf.state, symbol);
                    if (mapped != XXSYM_OK)
                        return mapped;
                }
            }
            return status;
        }
    }
    /* An isolated DWARF view may fail even when the primary symtab works.
     * Resource/cancellation errors still propagate and remain retryable. */
    if (!section_soft(status) && (status == XXSYM_E_OUT_OF_MEMORY || status == XXSYM_E_CANCELLED))
        return status;
    if (kind == 1)
        return status;
    {
        xxsym_status prepared = prepare_symbols(s, e);
        if (prepared != XXSYM_OK)
            return section_fallback(status, prepared);
    }
    {
        xxsym_status fallback = kind == 0 ? xxsym_s_resolve_address(e->symbols, address->offset, filter, out) :
                                            xxsym_s_func_at(e->symbols, address->offset, out);
        status = section_fallback(status, fallback);
    }
    if (status == XXSYM_OK || status == XXSYM_E_AMBIGUOUS)
    {
        xxsym_symbol_info *symbol = kind == 2 ? &((xxsym_func_info *)out)->symbol : out;
        symbol->module = m;
        symbol->va = 0;
        xxsym_status mapped = original_symbol_id(s, m, e->symbols, symbol);
        if (mapped != XXSYM_OK)
            return mapped;
    }
    return status;
}
xxsym_status xxsym_module_resolve_section_address(xxsym_module *m, const xxsym_section_address *address,
                                                   const xxsym_query_filter *filter, xxsym_symbol_info *out)
{
    xxsym_symbol_info value = {0};
    xxsym_status status;
    if (!xxsym_sized_valid(out, XXSYM_SYMBOL_INFO_SIZE_V3) || (filter && (filter->struct_size != sizeof(*filter) ||
        (filter->has_range && filter->range.start_rva > filter->range.end_rva) ||
        (filter->match_flags & ~(XXSYM_MATCH_FLAGS | 15u)) ||
        (filter->resolve_flags & ~(XXSYM_RESOLVE_FLAGS | XXSYM_RESOLVE_ALLOW_OUT_OF_SECTION)))))
        return XXSYM_E_INVALID_ARGUMENT;
    status = filter && filter->cancel && filter->cancel(filter->user) ? XXSYM_E_CANCELLED :
             query_section(m, address, filter, &value, 0);
    if (status != XXSYM_OK && status != XXSYM_E_AMBIGUOUS)
        memset(&value, 0, sizeof(value));
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}
xxsym_status xxsym_module_section_addr_to_line(xxsym_module *m, const xxsym_section_address *address, xxsym_line_info *out)
{
    xxsym_line_info value = {0};
    xxsym_status status;
    if (!xxsym_sized_valid(out, XXSYM_LINE_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = query_section(m, address, NULL, &value, 1);
    if (status != XXSYM_OK && status != XXSYM_E_AMBIGUOUS)
        memset(&value, 0, sizeof(value));
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}
xxsym_status xxsym_module_get_section_func_at(xxsym_module *m, const xxsym_section_address *address, xxsym_func_info *out)
{
    xxsym_func_info value = {0};
    xxsym_status status;
    if (!xxsym_sized_valid(out, XXSYM_FUNC_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = query_section(m, address, NULL, &value, 2);
    if (status != XXSYM_OK && status != XXSYM_E_AMBIGUOUS)
        memset(&value, 0, sizeof(value));
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}
