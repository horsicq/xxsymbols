/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 *
 * Mach-O "__zdebug_*" sections (zlib-gnu: "ZLIB" + big-endian size + zlib).
 * Fixtures come from make_zdebug_macho.py: <stem>.plain.o is a real clang
 * Mach-O DWARF object, <stem>.z.o the same object with its DWARF sections
 * compressed into "__zdebug_*". Every DWARF query answer must be identical:
 * all symbols and line rows; for every function symbol and for the start and
 * the midpoint of every line row: resolve_address, addr_to_line, get_func_at
 * (all ranges, scopes with their ranges, variables with every location-list
 * entry and its full location contents incl. expression bytes and pieces) and
 * the inline stack (ids, names, line and call-line records). The hostile
 * variants must fail with XXSYM_E_BAD_FORMAT; the duplicate-INFO variant
 * checks the reader's keep-first mode.
 *
 * usage: xxsymbols_zdebug_macho <equal|corrupt|keepfirst> <fixture dir> <stem> [fat slice] */
#include "xxsymbols/xxsym_query.h"
#include "xxfclib/formats/executable/dwarf/xx_dwarf.h"
#include "xxfclib/io/xx_io.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); return 1; } } while (0)

typedef struct dump {
    char *data;
    size_t size, capacity;
    bool failed;
    size_t symbols, lines, functions, probes;
    uint64_t *rvas;
    size_t rva_count, rva_capacity;
} dump;

static bool reserve(dump *d, size_t extra)
{
    size_t capacity;
    char *grown;
    if (d->size + extra + 1U <= d->capacity) return true;
    capacity = d->capacity ? d->capacity : 65536U;
    while (capacity < d->size + extra + 1U) capacity *= 2U;
    grown = (char *)realloc(d->data, capacity);
    if (!grown) return false;
    d->data = grown;
    d->capacity = capacity;
    return true;
}

/* No truncation: the record is formatted straight into the growing buffer. */
static void put(dump *d, const char *format, ...)
{
    va_list args;
    int n;
    if (d->failed) return;
    va_start(args, format);
    n = vsnprintf(NULL, 0, format, args);
    va_end(args);
    if (n < 0 || !reserve(d, (size_t)n)) {
        d->failed = true;
        return;
    }
    va_start(args, format);
    (void)vsnprintf(d->data + d->size, (size_t)n + 1U, format, args);
    va_end(args);
    d->size += (size_t)n;
}

static const char *text(const char *s)
{
    return s ? s : "(null)";
}

static bool add_rva(dump *d, uint64_t rva)
{
    if (d->rva_count == d->rva_capacity) {
        size_t capacity = d->rva_capacity ? d->rva_capacity * 2U : 64U;
        uint64_t *grown = (uint64_t *)realloc(d->rvas, capacity * sizeof(*grown));
        if (!grown) {
            d->failed = true;
            return false;
        }
        d->rvas = grown;
        d->rva_capacity = capacity;
    }
    d->rvas[d->rva_count++] = rva;
    return true;
}

static void put_line(dump *d, const char *tag, const xxsym_line_info *line)
{
    size_t i;
    put(d, "%s %s:%u-%u col %u-%u [%llx,%llx) va %llx-%llx d%u s%d p%d e%d h%d ck%u/%zu", tag, text(line->file), line->line, line->line_end,
        line->column, line->column_end, (unsigned long long)line->range.start_rva, (unsigned long long)line->range.end_rva,
        (unsigned long long)line->start_va, (unsigned long long)line->end_va, line->discriminator, line->is_statement,
        line->is_prologue_end, line->is_epilogue_begin, line->is_hidden, line->checksum_kind, line->checksum_size);
    for (i = 0; line->checksum && i < line->checksum_size; ++i) put(d, "%02x", line->checksum[i]);
    put(d, "\n");
}

static void put_symbol(dump *d, const char *tag, const xxsym_symbol_info *symbol)
{
    put(d, "%s %u %x src%d id %llx type %llx %s|%s|%s|%s rva %llx va %llx size %llx disp %llx aliases %zu\n", tag, symbol->kind,
        symbol->flags, (int)symbol->source, (unsigned long long)symbol->id, (unsigned long long)symbol->type_id, text(symbol->name),
        text(symbol->raw_name), text(symbol->qualified_name), text(symbol->demangled_name), (unsigned long long)symbol->rva,
        (unsigned long long)symbol->va, (unsigned long long)symbol->size, (unsigned long long)symbol->displacement, symbol->alias_count);
}

static void put_location(dump *d, const xxsym_location *location, int depth)
{
    size_t i;
    if (depth > 8) {
        put(d, "<too deep>");
        d->failed = true;
        return;
    }
    put(d, "{k%d reg %d/%u/%u off %lld addr %llx as%u be%d sv%d il%u bytes ", (int)location->kind, (int)location->reg.reg,
        location->reg.bit_offset, location->reg.bit_width, (long long)location->offset, (unsigned long long)location->address_rva,
        location->address_size, location->big_endian, location->stack_value, location->il_slot);
    for (i = 0; location->bytes && i < location->byte_count; ++i) put(d, "%02x", location->bytes[i]);
    put(d, " pieces %zu", location->piece_count);
    for (i = 0; location->pieces && i < location->piece_count; ++i) {
        const xxsym_location_piece *piece = &location->pieces[i];
        put(d, " [%llu,%llu,%llu ", (unsigned long long)piece->destination_bit_offset, (unsigned long long)piece->source_bit_offset,
            (unsigned long long)piece->bit_size);
        if (piece->location) put_location(d, piece->location, depth + 1);
        put(d, "]");
    }
    put(d, "}");
}

static void put_loc_list(dump *d, const xxsym_loc_list *list)
{
    size_t i;
    put(d, "  locs %zu\n", list->count);
    for (i = 0; list->items && i < list->count; ++i) {
        const xxsym_loc_range *item = &list->items[i];
        put(d, "   loc %d [%llx,%llx) ", item->has_range, (unsigned long long)item->range.start_rva, (unsigned long long)item->range.end_rva);
        put_location(d, &item->location, 0);
        put(d, "\n");
    }
}

static xxsym_status on_symbol(void *user, const xxsym_symbol_info *symbol)
{
    dump *d = (dump *)user;
    d->symbols++;
    put_symbol(d, "SYM", symbol);
    if ((symbol->kind & XXSYM_SYM_FUNCTION) && !add_rva(d, symbol->rva)) return XXSYM_E_OUT_OF_MEMORY;
    return XXSYM_OK;
}

static xxsym_status on_line(void *user, const xxsym_line_info *line)
{
    dump *d = (dump *)user;
    d->lines++;
    put_line(d, "LINE", line);
    /* Interior probes: the row start and the middle of the row. */
    if (!add_rva(d, line->range.start_rva)) return XXSYM_E_OUT_OF_MEMORY;
    if (line->range.end_rva > line->range.start_rva + 1U && !add_rva(d, line->range.start_rva + (line->range.end_rva - line->range.start_rva) / 2U))
        return XXSYM_E_OUT_OF_MEMORY;
    return XXSYM_OK;
}

static void put_function(dump *d, xxsym_module *module, uint64_t rva)
{
    xxsym_func_info function;
    xxsym_symbol_info symbol;
    xxsym_line_info line;
    xxsym_inline_stack stack;
    xxsym_status status;
    size_t i, j;
    d->probes++;
    memset(&symbol, 0, sizeof(symbol));
    status = xxsym_module_resolve_address(module, rva, NULL, &symbol);
    put(d, "PROBE @%llx resolve %d\n", (unsigned long long)rva, (int)status);
    if (status == XXSYM_OK) put_symbol(d, " sym", &symbol);
    memset(&function, 0, sizeof(function));
    status = xxsym_module_get_func_at(module, rva, &function);
    put(d, " func %d\n", (int)status);
    if (status == XXSYM_OK) {
        d->functions++;
        put_symbol(d, " fsym", &function.symbol);
        put(d, " flags %x entry %llx prologue %d:%llx epilogue %d:%llx frame %d fs %llx sr %llx ps %llx cc %d ret %llx ranges %zu scopes %zu vars %zu\n",
            function.flags, (unsigned long long)function.entry_rva, function.has_prologue_end, (unsigned long long)function.prologue_end_rva,
            function.has_epilogue_start, (unsigned long long)function.epilogue_start_rva, function.has_frame,
            (unsigned long long)function.frame_size, (unsigned long long)function.saved_regs_size, (unsigned long long)function.params_size,
            (int)function.calling_convention, (unsigned long long)function.return_type_id, function.range_count, function.scope_count,
            function.variable_count);
        for (i = 0; i < function.range_count; ++i) {
            put(d, " range [%llx,%llx)\n", (unsigned long long)function.ranges[i].start_rva, (unsigned long long)function.ranges[i].end_rva);
        }
        put(d, " frame_base");
        put_loc_list(d, &function.frame_base);
        put(d, " parameter_base");
        put_loc_list(d, &function.parameter_base);
        for (i = 0; i < function.scope_count; ++i) {
            const xxsym_scope *scope = &function.scopes[i];
            put(d, " scope %zu parent %u depth %u ranges %zu:", i, scope->parent_index, scope->depth, scope->range_count);
            for (j = 0; j < scope->range_count; ++j) {
                put(d, " [%llx,%llx)", (unsigned long long)scope->ranges[j].start_rva, (unsigned long long)scope->ranges[j].end_rva);
            }
            put(d, "\n");
        }
        for (i = 0; i < function.variable_count; ++i) {
            const xxsym_variable *v = &function.variables[i];
            put(d, " var id %llx %s kind %d type %llx param %u scope %u this %d art %d home %d\n", (unsigned long long)v->id, text(v->name),
                (int)v->kind, (unsigned long long)v->type_id, v->parameter_index, v->scope_index, v->is_this, v->is_artificial, v->is_home_copy);
            put_loc_list(d, &v->locations);
        }
    }
    memset(&line, 0, sizeof(line));
    status = xxsym_module_addr_to_line(module, rva, &line);
    put(d, " addr_to_line %d\n", (int)status);
    if (status == XXSYM_OK) put_line(d, " at", &line);
    memset(&stack, 0, sizeof(stack));
    status = xxsym_module_get_inline_stack(module, rva, &stack);
    put(d, " inline %d frames %zu\n", (int)status, status == XXSYM_OK ? stack.count : 0U);
    if (status == XXSYM_OK) {
        for (i = 0; i < stack.count; ++i) {
            put(d, "  frame id %llx %s inlined %d\n", (unsigned long long)stack.frames[i].symbol_id, text(stack.frames[i].function_name),
                stack.frames[i].inlined);
            put_line(d, "   line", &stack.frames[i].line);
            put_line(d, "   call", &stack.frames[i].call_line);
        }
    }
}

static xxsym_status open_fixture(const char *dir, const char *stem, const char *variant, uint32_t slice, xxsym_module **module)
{
    char path[4096];
    xxsym_module_options options;
    (void)xxsym_module_default_options(&options);
    options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF);
    options.fat_slice = slice;
    (void)snprintf(path, sizeof(path), "%s/%s.%s.o", dir, stem, variant);
    return xxsym_module_open_file(path, &options, module);
}

static int dump_module(const char *dir, const char *stem, const char *variant, uint32_t slice, dump *d)
{
    xxsym_module *module = NULL;
    xxsym_status status = open_fixture(dir, stem, variant, slice, &module);
    size_t i;
    if (status != XXSYM_OK) {
        fprintf(stderr, "%s.%s.o slice %u: open status %d\n", stem, variant, slice, (int)status);
        return 1;
    }
    CHECK(xxsym_module_enum_symbols(module, NULL, on_symbol, d) == XXSYM_OK);
    CHECK(xxsym_module_enum_lines(module, NULL, on_line, d) == XXSYM_OK);
    for (i = 0; i < d->rva_count; ++i) {
        put_function(d, module, d->rvas[i]);
    }
    (void)xxsym_module_release(module);
    CHECK(!d->failed);
    return 0;
}

static xx_dwarf *open_reader(const char *dir, const char *stem, const char *variant, bool keep_first)
{
    char path[4096];
    xx_io_device *device;
    xx_dwarf *dwarf;
    (void)snprintf(path, sizeof(path), "%s/%s.%s.o", dir, stem, variant);
    device = xx_io_file_open(path, "rb");
    if (!device) return NULL;
    dwarf = keep_first ? xx_dwarf_open_unrelocated(device, NULL) : xx_dwarf_open(device, NULL);
    xx_io_close(device);
    return dwarf;
}

int main(int argc, char **argv)
{
    static const char *const hostile[] = {"ztrunc", "zbadsize", "zbadmagic", "zeof", "zhuge", "zshort", "zbadstream", "zlinetrunc"};
    uint32_t slice = argc == 5 ? (uint32_t)strtoul(argv[4], NULL, 10) : 0U;
    if (argc != 4 && argc != 5) return 2;
    if (!strcmp(argv[1], "equal")) {
        dump plain, z;
        int rc;
        memset(&plain, 0, sizeof(plain));
        memset(&z, 0, sizeof(z));
        rc = dump_module(argv[2], argv[3], "plain", slice, &plain);
        if (!rc) rc = dump_module(argv[2], argv[3], "z", slice, &z);
        if (!rc) {
            printf("plain: symbols %zu lines %zu probes %zu functions %zu bytes %zu\n", plain.symbols, plain.lines, plain.probes, plain.functions, plain.size);
            printf("zdebug: symbols %zu lines %zu probes %zu functions %zu bytes %zu\n", z.symbols, z.lines, z.probes, z.functions, z.size);
            if (plain.symbols == 0 || plain.lines == 0 || plain.functions == 0) {
                fprintf(stderr, "plain fixture has no DWARF answers\n");
                rc = 1;
            } else if (plain.size != z.size || memcmp(plain.data, z.data, plain.size) != 0) {
                size_t at = 0;
                while (at < plain.size && at < z.size && plain.data[at] == z.data[at]) ++at;
                fprintf(stderr, "answers differ at byte %zu\nplain: %.300s\nzdebug: %.300s\n", at, plain.data + at, z.data + at);
                rc = 1;
            }
        }
        free(plain.data);
        free(plain.rvas);
        free(z.data);
        free(z.rvas);
        return rc;
    }
    if (!strcmp(argv[1], "corrupt")) {
        size_t i;
        int rc = 0;
        for (i = 0; i < sizeof(hostile) / sizeof(hostile[0]); ++i) {
            xxsym_module *module = NULL;
            xxsym_status status = open_fixture(argv[2], argv[3], hostile[i], slice, &module);
            printf("%s: status %d\n", hostile[i], (int)status);
            if (status != XXSYM_E_BAD_FORMAT) {
                fprintf(stderr, "%s.%s.o: expected XXSYM_E_BAD_FORMAT, got %d\n", argv[3], hostile[i], (int)status);
                rc = 1;
            }
            if (module) (void)xxsym_module_release(module);
        }
        return rc;
    }
    if (!strcmp(argv[1], "keepfirst")) {
        /* zdup: a valid __zdebug_info followed by a second __zdebug_info whose
         * payload cannot be decoded. Concatenating mode must reject it;
         * keep-first mode (CDWARFRipper's view) must ignore the duplicate
         * without decoding it and match the single-section reader. */
        xx_dwarf *z_first = open_reader(argv[2], argv[3], "z", true);
        xx_dwarf *dup_first = open_reader(argv[2], argv[3], "zdup", true);
        xx_dwarf *dup_all = open_reader(argv[2], argv[3], "zdup", false);
        int rc = 0;
        printf("keep-first z %p zdup %p; concatenating zdup %p\n", (void *)z_first, (void *)dup_first, (void *)dup_all);
        if (!z_first || !dup_first || dup_all) rc = 1;
        if (!rc && (xx_dwarf_get_number_of_units(z_first) != xx_dwarf_get_number_of_units(dup_first) ||
                    xx_dwarf_get_number_of_dies(z_first) != xx_dwarf_get_number_of_dies(dup_first))) rc = 1;
        if (!rc) printf("units %llu dies %llu\n", (unsigned long long)xx_dwarf_get_number_of_units(dup_first), (unsigned long long)xx_dwarf_get_number_of_dies(dup_first));
        xx_dwarf_free(z_first);
        xx_dwarf_free(dup_first);
        xx_dwarf_free(dup_all);
        return rc;
    }
    return 2;
}
