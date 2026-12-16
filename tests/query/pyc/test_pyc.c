/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* PYC query provider against oracles written by make_oracle.py with the
 * CPython that compiled each fixture (no Python needed at test time).
 *   xxsymbols_pyc check <oracle.txt> <fixture.pyc>
 *   xxsymbols_pyc negative <fixture.pyc> <not a pyc> <PE file>
 *   xxsymbols_pyc oom <fixture.pyc>            (XXSYMBOLS_OOM_TESTS builds) */
#include "xxsymbols/xxsym_query.h"
#include "../../../src/query/xxsym_query_backend.h"
#include "xxbyte/xxbyte_python.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#ifdef PYC_OOM
__declspec(dllimport) void oom_test_arm(size_t);
__declspec(dllimport) size_t oom_test_injected(void);
__declspec(dllimport) ptrdiff_t oom_test_live(void);
#endif

#define CHECK(x)                                                                                                       \
    do                                                                                                                 \
    {                                                                                                                  \
        ++checks;                                                                                                      \
        if (!(x))                                                                                                      \
        {                                                                                                              \
            fprintf(stderr, "FAIL %d: %s\n", __LINE__, #x);                                                           \
            return 1;                                                                                                  \
        }                                                                                                              \
    } while (0)

typedef struct oracle_row
{
    uint32_t start, end;
    int32_t line, end_line, column, end_column;
} oracle_row;
typedef struct oracle_code
{
    char *qualname, *name, *filename, *code_hex;
    int parent;
    uint32_t first_line, code_size;
    oracle_row *lines, *rows; /* co_lines and expected rows */
    size_t line_count, row_count;
    uint64_t rva; /* from xxbyte */
} oracle_code;
typedef struct oracle
{
    char version[16];
    size_t size;
    oracle_code *codes;
    size_t count;
} oracle;
typedef struct collected
{
    xxsym_symbol_info *symbols;
    xxsym_line_info *lines;
    size_t count, capacity;
    size_t stop_after;
} collected;

static size_t checks;
static unsigned polls, stop_at;

static bool cancel_after(void *user)
{
    (void)user;
    return ++polls > stop_at;
}
static bool cancel_now(void *user)
{
    (void)user;
    return true;
}

static uint8_t *read_all(const char *path, size_t *size)
{
    FILE *f = fopen(path, "rb");
    uint8_t *data = NULL;
    long n;
    *size = 0;
    if (!f)
        return NULL;
    if (fseek(f, 0, SEEK_END) == 0 && (n = ftell(f)) >= 0 && fseek(f, 0, SEEK_SET) == 0)
    {
        data = (uint8_t *)malloc((size_t)n + 1);
        if (data && fread(data, 1, (size_t)n, f) == (size_t)n)
        {
            data[n] = 0;
            *size = (size_t)n;
        }
        else
        {
            free(data);
            data = NULL;
        }
    }
    fclose(f);
    return data;
}

static char *field(char **cursor)
{
    char *start = *cursor, *tab;
    if (!start)
        return NULL;
    tab = strchr(start, '\t');
    if (tab)
    {
        *tab = 0;
        *cursor = tab + 1;
    }
    else
        *cursor = NULL;
    return start;
}

static bool add_row(oracle_row **rows, size_t *count, char *rest, bool full)
{
    oracle_row row, *grown;
    char *a = field(&rest), *b = field(&rest), *c = field(&rest);
    memset(&row, 0, sizeof(row));
    if (!a || !b || !c)
        return false;
    row.start = (uint32_t)strtoul(a, NULL, 10);
    row.end = (uint32_t)strtoul(b, NULL, 10);
    row.line = (int32_t)strtol(c, NULL, 10);
    row.end_line = row.column = row.end_column = -1;
    if (full)
    {
        char *d = field(&rest), *e = field(&rest), *f = field(&rest);
        if (!d || !e || !f)
            return false;
        row.end_line = (int32_t)strtol(d, NULL, 10);
        row.column = (int32_t)strtol(e, NULL, 10);
        row.end_column = (int32_t)strtol(f, NULL, 10);
    }
    grown = (oracle_row *)realloc(*rows, (*count + 1) * sizeof(*grown));
    if (!grown)
        return false;
    grown[(*count)++] = row;
    *rows = grown;
    return true;
}

/* The oracle text stays allocated: names point into it. */
static bool load_oracle(const char *path, oracle *o, char **text)
{
    size_t size;
    char *line, *next;
    memset(o, 0, sizeof(*o));
    *text = (char *)read_all(path, &size);
    if (!*text || strncmp(*text, "PYC_ORACLE 1", 12))
        return false;
    for (line = *text; line && *line; line = next)
    {
        char *end = strchr(line, '\n'), *rest;
        next = end ? end + 1 : NULL;
        if (end)
            *end = 0;
        if (end && end > line && end[-1] == '\r')
            end[-1] = 0;
        if (!strncmp(line, "version ", 8))
            snprintf(o->version, sizeof(o->version), "%s", line + 8);
        else if (!strncmp(line, "size ", 5))
            o->size = (size_t)strtoull(line + 5, NULL, 10);
        else if (line[0] == 'C' && line[1] == '\t')
        {
            oracle_code *grown = (oracle_code *)realloc(o->codes, (o->count + 1) * sizeof(*grown)), *c;
            char *index, *parent, *first, *code_size;
            if (!grown)
                return false;
            o->codes = grown;
            c = &o->codes[o->count++];
            memset(c, 0, sizeof(*c));
            rest = line + 2;
            index = field(&rest);
            parent = field(&rest);
            c->parent = parent ? atoi(parent) : -1;
            (void)index;
            c->qualname = field(&rest);
            c->name = field(&rest);
            c->filename = field(&rest);
            first = field(&rest);
            code_size = field(&rest);
            c->code_hex = field(&rest);
            if (!c->qualname || !c->name || !c->filename || !first || !code_size || !c->code_hex)
                return false;
            c->first_line = (uint32_t)strtoul(first, NULL, 10);
            c->code_size = (uint32_t)strtoul(code_size, NULL, 10);
        }
        else if ((line[0] == 'L' || line[0] == 'R') && line[1] == '\t' && o->count)
        {
            oracle_code *c = &o->codes[o->count - 1];
            if (line[0] == 'L' ? !add_row(&c->lines, &c->line_count, line + 2, false)
                               : !add_row(&c->rows, &c->row_count, line + 2, true))
                return false;
        }
    }
    return o->count != 0;
}

static void free_oracle(oracle *o)
{
    size_t i;
    for (i = 0; i < o->count; i++)
    {
        free(o->codes[i].lines);
        free(o->codes[i].rows);
    }
    free(o->codes);
}

static xxsym_status collect_symbol(void *user, const xxsym_symbol_info *s)
{
    collected *c = (collected *)user;
    if (c->count == c->capacity)
    {
        size_t cap = c->capacity ? c->capacity * 2 : 64;
        xxsym_symbol_info *grown = (xxsym_symbol_info *)realloc(c->symbols, cap * sizeof(*grown));
        if (!grown)
            return XXSYM_E_OUT_OF_MEMORY;
        c->symbols = grown;
        c->capacity = cap;
    }
    c->symbols[c->count++] = *s;
    return c->stop_after && c->count >= c->stop_after ? XXSYM_E_END : XXSYM_OK;
}

static xxsym_status collect_line(void *user, const xxsym_line_info *s)
{
    collected *c = (collected *)user;
    if (c->count == c->capacity)
    {
        size_t cap = c->capacity ? c->capacity * 2 : 256;
        xxsym_line_info *grown = (xxsym_line_info *)realloc(c->lines, cap * sizeof(*grown));
        if (!grown)
            return XXSYM_E_OUT_OF_MEMORY;
        c->lines = grown;
        c->capacity = cap;
    }
    c->lines[c->count++] = *s;
    return XXSYM_OK;
}

static void reset(collected *c)
{
    free(c->symbols);
    free(c->lines);
    memset(c, 0, sizeof(*c));
}

static int hex_value(char c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : -1;
}

static bool same_bytes(const uint8_t *bytes, size_t size, uint64_t at, const char *hex, uint32_t count)
{
    uint32_t i;
    if (strlen(hex) != (size_t)count * 2u || at > size || count > size - at)
        return false;
    for (i = 0; i < count; i++)
        if (hex_value(hex[2 * i]) < 0 || hex_value(hex[2 * i + 1]) < 0 ||
            bytes[at + i] != (uint8_t)(hex_value(hex[2 * i]) * 16 + hex_value(hex[2 * i + 1])))
            return false;
    return true;
}

/* Independent address source: xxbyte's walk, deduplicated by code_offset. */
static int xxbyte_addresses(oracle *o, const uint8_t *bytes, size_t size)
{
    xxbyte_python_file *file = NULL;
    size_t i, n, k = 0;
    CHECK(xxbyte_python_open_pyc(0xFFFFFFFFu, bytes, size, &file) == XXBYTE_STATUS_OK);
    n = xxbyte_python_code_count(file);
    for (i = 0; i < n; i++)
    {
        xxbyte_python_code_object code;
        size_t j;
        bool repeated = false;
        CHECK(xxbyte_python_get_code(file, i, &code) == XXBYTE_STATUS_OK);
        for (j = 0; j < k; j++)
            repeated |= o->codes[j].rva == code.code_offset;
        if (repeated)
            continue;
        CHECK(k < o->count);
        CHECK(code.code_size == o->codes[k].code_size);
        o->codes[k++].rva = code.code_offset;
    }
    xxbyte_python_close(file);
    CHECK(k == o->count);
    return 0;
}

static const oracle_row *row_at(const oracle_code *c, const oracle_row *rows, size_t count, uint32_t offset)
{
    size_t i;
    (void)c;
    for (i = 0; i < count; i++)
        if (offset >= rows[i].start && offset < rows[i].end)
            return &rows[i];
    return NULL;
}

static bool row_statement(const oracle_code *c, size_t index)
{
    return index == 0 || c->rows[index - 1].line != c->rows[index].line;
}

static bool line_matches(const xxsym_line_info *l, const oracle_code *c, const oracle_row *r, bool statement)
{
    return l->file && !strcmp(l->file, c->filename) && l->line == (uint32_t)r->line &&
           l->line_end == (r->end_line >= 0 ? (uint32_t)r->end_line : 0u) &&
           l->column == (r->column >= 0 ? (uint32_t)r->column + 1u : 0u) &&
           l->column_end == (r->end_column >= 0 ? (uint32_t)r->end_column + 1u : 0u) &&
           l->range.start_rva == c->rva + r->start && l->range.end_rva == c->rva + r->end &&
           l->is_statement == statement && !l->is_hidden;
}

static int open_module(const char *path, const uint8_t *bytes, size_t size, bool memory, xxsym_module **m)
{
    xxsym_status st = memory ? xxsym_module_open_memory("fixture.pyc", bytes, size, NULL, m)
                             : xxsym_module_open_file(path, NULL, m);
    if (st != XXSYM_OK)
        fprintf(stderr, "open %s: status %u\n", memory ? "memory" : "file", (unsigned)st);
    return st == XXSYM_OK ? 0 : 1;
}

static int check_module(xxsym_module *m, const oracle *o, const uint8_t *bytes, size_t size, size_t *line_checks)
{
    xxsym_module_info info;
    xxsym_query_filter filter;
    collected c;
    size_t i, j, total_rows = 0, row_index;
    memset(&c, 0, sizeof(c));
    memset(&info, 0, sizeof(info));
    CHECK(xxsym_module_get_info(m, &info) == XXSYM_OK);
    CHECK(info.source_mask == XXSYM_SOURCE_BIT(XXSYM_SOURCE_PYC));
    CHECK(info.machine == XXSYM_MACHINE_UNKNOWN && info.address_size == 4);
    CHECK(info.preferred_base == 0 && info.load_base == 0 && info.image_size == size && size == o->size);

    /* enum_symbols: every code object once, in walk order, with its bytes. */
    CHECK(xxsym_module_enum_symbols(m, NULL, collect_symbol, &c) == XXSYM_OK);
    CHECK(c.count == o->count);
    for (i = 0; i < o->count; i++)
    {
        const xxsym_symbol_info *s = &c.symbols[i];
        const oracle_code *code = &o->codes[i];
        CHECK(s->kind == XXSYM_SYM_FUNCTION && s->source == XXSYM_SOURCE_PYC);
        CHECK(XXSYM_ID_SOURCE(s->id) == XXSYM_SOURCE_PYC);
        CHECK(!strcmp(s->name, code->qualname) && !strcmp(s->qualified_name, code->qualname));
        CHECK(!strcmp(s->raw_name, code->name) && !s->demangled_name);
        CHECK(s->rva == code->rva && s->va == code->rva && s->size == code->code_size);
        CHECK(same_bytes(bytes, size, s->rva, code->code_hex, code->code_size));
    }
    reset(&c);

    for (i = 0; i < o->count; i++)
    {
        const oracle_code *code = &o->codes[i];
        uint64_t probes[3];
        xxsym_symbol_info s, by_name;
        xxsym_func_info f, g;
        size_t same = 0, k;
        probes[0] = code->rva;
        probes[1] = code->rva + code->code_size / 2;
        probes[2] = code->rva + code->code_size - 1;
        for (k = 0; k < 3; k++)
        {
            CHECK(xxsym_module_resolve_address(m, probes[k], NULL, &s) == XXSYM_OK);
            CHECK(s.rva == code->rva && s.displacement == probes[k] - code->rva && !strcmp(s.name, code->qualname));
            CHECK(s.alias_count == 1 && s.source == XXSYM_SOURCE_PYC);
            CHECK(xxsym_module_get_func_at(m, probes[k], &f) == XXSYM_OK);
            CHECK(f.symbol.id == s.id && f.range_count == 1 && f.ranges[0].start_rva == code->rva &&
                  f.ranges[0].end_rva == code->rva + code->code_size && f.entry_rva == code->rva);
        }
        CHECK(xxsym_module_get_func_by_id(m, s.id, &g) == XXSYM_OK);
        CHECK(!strcmp(g.symbol.name, code->qualname) && g.symbol.rva == code->rva && g.range_count == 1);
        CHECK(xxsym_module_get_frame_func(m, s.id, &g) == XXSYM_OK && g.symbol.id == s.id);
        for (k = 0; k < o->count; k++)
            same += !strcmp(o->codes[k].qualname, code->qualname);
        CHECK(xxsym_module_resolve_name(m, code->qualname, XXSYM_MATCH_EXACT, &by_name) ==
              (same == 1 ? XXSYM_OK : XXSYM_E_AMBIGUOUS));
        CHECK(by_name.alias_count == same);
        if (same == 1)
            CHECK(by_name.id == s.id && by_name.rva == code->rva);
        total_rows += code->row_count;
    }
    {
        xxsym_symbol_info s;
        xxsym_func_info f;
        CHECK(xxsym_module_resolve_name(m, "no.such.function", XXSYM_MATCH_EXACT, &s) == XXSYM_E_NOT_FOUND);
        CHECK(xxsym_module_get_func_by_id(m, XXSYM_MAKE_ID(XXSYM_SOURCE_PYC, o->count + 1), &f) == XXSYM_E_NOT_FOUND);
        CHECK(xxsym_module_resolve_address(m, size, NULL, &s) == XXSYM_E_NOT_FOUND);
        CHECK(xxsym_module_resolve_address(m, 0, NULL, &s) == XXSYM_E_NOT_FOUND); /* header */
    }

    /* enum_lines == the expected rows of every code object, in walk order. */
    CHECK(xxsym_module_enum_lines(m, NULL, collect_line, &c) == XXSYM_OK);
    CHECK(c.count == total_rows);
    row_index = 0;
    for (i = 0; i < o->count; i++)
        for (j = 0; j < o->codes[i].row_count; j++)
            CHECK(line_matches(&c.lines[row_index++], &o->codes[i], &o->codes[i].rows[j], row_statement(&o->codes[i], j)));
    reset(&c);

    for (i = 0; i < o->count; i++)
    {
        const oracle_code *code = &o->codes[i];
        uint32_t offset;
        /* addr_to_line on every code unit: the co_lines line, the columns of
         * the expected row; no row where co_lines has no line. */
        for (offset = 0; offset < code->code_size; offset += 2)
        {
            const oracle_row *l = row_at(code, code->lines, code->line_count, offset);
            const oracle_row *r = row_at(code, code->rows, code->row_count, offset);
            xxsym_line_info line;
            xxsym_status st = xxsym_module_addr_to_line(m, code->rva + offset, &line);
            ++*line_checks;
            if (!l || l->line < 0)
            {
                CHECK(st == XXSYM_E_NOT_FOUND && !r);
                continue;
            }
            CHECK(st == XXSYM_OK && r && r->line == l->line);
            CHECK(line_matches(&line, code, r, row_statement(code, (size_t)(r - code->rows))));
            CHECK(line.start_va == line.range.start_rva && line.end_va == line.range.end_rva);
        }
        /* next_step_line from every row: the next statement row of the
         * same code object. */
        for (j = 0; j < code->row_count; j++)
        {
            xxsym_line_info line;
            size_t k = j + 1;
            xxsym_status st = xxsym_module_next_step_line(m, code->rva + code->rows[j].start, &line);
            while (k < code->row_count && !row_statement(code, k))
                k++;
            if (k == code->row_count)
                CHECK(st == XXSYM_E_NOT_FOUND);
            else
                CHECK(st == XXSYM_OK && line.range.start_rva == code->rva + code->rows[k].start);
        }
    }

    /* line_to_addrs for every line of the oracle, exact and case-folded. */
    for (i = 0; i < o->count; i++)
        for (j = 0; j < o->codes[i].row_count; j++)
        {
            int32_t want = o->codes[i].rows[j].line;
            size_t expected = 0, a, b, k;
            if (want <= 0)
                continue;
            for (a = 0; a < o->count; a++)
                for (b = 0; b < o->codes[a].row_count; b++)
                    expected += o->codes[a].rows[b].line == want && !strcmp(o->codes[a].filename, o->codes[i].filename);
            CHECK(xxsym_module_line_to_addrs(m, o->codes[i].filename, (uint32_t)want, 0, collect_line, &c) == XXSYM_OK);
            CHECK(c.count == expected);
            for (k = 0; k < c.count; k++)
                CHECK(c.lines[k].line == (uint32_t)want);
            reset(&c);
        }
    CHECK(xxsym_module_line_to_addrs(m, "FIXTURE.PY", (uint32_t)o->codes[0].first_line + 1000u, 0, collect_line, &c) ==
          XXSYM_E_NOT_FOUND);
    {
        /* SNAP_NEXT from line 1 reaches the first line with code; NOCASE. */
        uint32_t first = UINT32_MAX;
        for (i = 0; i < o->count; i++)
            for (j = 0; j < o->codes[i].row_count; j++)
                if (o->codes[i].rows[j].line > 0 && (uint32_t)o->codes[i].rows[j].line < first)
                    first = (uint32_t)o->codes[i].rows[j].line;
        CHECK(xxsym_module_line_to_addrs(m, "FIXTURE.PY", 1, XXSYM_LINE_SNAP_NEXT | XXSYM_LINE_PATH_NOCASE, collect_line,
                                         &c) == XXSYM_OK);
        CHECK(c.count >= 1 && c.lines[0].line == first);
        reset(&c);
    }

    /* Filters, limits and cancellation of enumeration. */
    memset(&filter, 0, sizeof(filter));
    filter.struct_size = sizeof(filter);
    filter.pattern = "*.<locals>.*";
    filter.match_flags = XXSYM_MATCH_GLOB;
    CHECK(xxsym_module_enum_symbols(m, &filter, collect_symbol, &c) == XXSYM_OK);
    {
        size_t expected = 0;
        for (i = 0; i < o->count; i++)
            expected += strstr(o->codes[i].qualname, ".<locals>.") != NULL;
        CHECK(expected > 0 && c.count == expected);
    }
    reset(&c);
    filter.pattern = NULL;
    filter.match_flags = 0;
    filter.limit = 3;
    CHECK(xxsym_module_enum_symbols(m, &filter, collect_symbol, &c) == XXSYM_OK && c.count == 3);
    reset(&c);
    filter.limit = 0;
    filter.has_range = true;
    filter.range.start_rva = o->codes[1].rva;
    filter.range.end_rva = o->codes[1].rva + 1;
    CHECK(xxsym_module_enum_symbols(m, &filter, collect_symbol, &c) == XXSYM_OK && c.count == 1 &&
          c.symbols[0].rva == o->codes[1].rva);
    reset(&c);
    filter.range.end_rva = o->codes[1].rva + o->codes[1].code_size;
    CHECK(xxsym_module_enum_lines(m, &filter, collect_line, &c) == XXSYM_OK);
    CHECK(c.count == o->codes[1].row_count);
    reset(&c);
    filter.has_range = false;
    filter.cancel = cancel_now;
    CHECK(xxsym_module_enum_symbols(m, &filter, collect_symbol, &c) == XXSYM_E_CANCELLED);
    reset(&c);
    CHECK(xxsym_module_enum_lines(m, &filter, collect_line, &c) == XXSYM_E_CANCELLED);
    reset(&c);
    c.stop_after = 2;
    CHECK(xxsym_module_enum_symbols(m, NULL, collect_symbol, &c) == XXSYM_OK && c.count == 2);
    reset(&c);

    /* Capabilities a .pyc does not have. */
    {
        const xxsym_ctype_db *db = NULL;
        xxsym_inline_stack stack;
        xxsym_unwind_info unwind;
        xxsym_il_method_info method;
        memset(&stack, 0, sizeof(stack));
        CHECK(xxsym_module_get_ctype_db(m, XXSYM_SOURCE_PYC, &db) == XXSYM_E_NOT_IMPLEMENTED && !db);
        CHECK(xxsym_module_get_ctype_db(m, XXSYM_SOURCE_PDB, &db) == XXSYM_E_NOT_IMPLEMENTED);
        CHECK(xxsym_module_get_inline_stack(m, o->codes[1].rva, &stack) == XXSYM_OK && stack.count == 1 &&
              !strcmp(stack.frames[0].function_name, o->codes[1].qualname) && !stack.frames[0].inlined);
        memset(&unwind, 0, sizeof(unwind));
        CHECK(xxsym_module_get_unwind_info(m, o->codes[1].rva, &unwind) == XXSYM_E_NOT_IMPLEMENTED);
        CHECK(xxsym_module_il_get_method(m, 0x06000001u, &method) == XXSYM_E_NOT_IMPLEMENTED);
    }
    /* Aliases: one symbol per address; no native section table. */
    {
        size_t sections = 99;
        xxsym_status st;
        c.stop_after = 0;
        CHECK(xxsym_module_enum_aliases(m, o->codes[1].rva + 1, collect_symbol, &c) == XXSYM_OK && c.count == 1 &&
              c.symbols[0].rva == o->codes[1].rva);
        reset(&c);
        st = xxsym_module_get_section_count(m, &sections);
        CHECK(st != XXSYM_OK || sections == 0);
    }
    /* Rebase moves VAs, never RVAs. */
    {
        xxsym_symbol_info s;
        CHECK(xxsym_module_rebase(m, 0x10000) == XXSYM_OK);
        CHECK(xxsym_module_resolve_address(m, o->codes[1].rva, NULL, &s) == XXSYM_OK && s.va == 0x10000 + o->codes[1].rva);
        CHECK(xxsym_module_rebase(m, 0) == XXSYM_OK);
    }
    return 0;
}

static int run_check(const char *oracle_path, const char *pyc_path)
{
    oracle o;
    char *text = NULL;
    uint8_t *bytes;
    size_t size, line_checks = 0;
    int pass;
    xxsym_space *space = NULL;
    xxsym_mapping_id mapping = 0;
    xxsym_module_options options;
    xxsym_symbol_info s;
    xxsym_line_info line;
    CHECK(load_oracle(oracle_path, &o, &text));
    bytes = read_all(pyc_path, &size);
    CHECK(bytes && size == o.size);
    if (xxbyte_addresses(&o, bytes, size))
        return 1;
    for (pass = 0; pass < 2; pass++)
    {
        xxsym_module *m = NULL;
        if (open_module(pyc_path, bytes, size, pass == 1, &m))
            return 1;
        if (check_module(m, &o, bytes, size, &line_checks))
            return 1;
        CHECK(xxsym_module_release(m) == XXSYM_OK);
    }
    /* Space mapping at a load base. */
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    CHECK(options.source_mask & XXSYM_SOURCE_BIT(XXSYM_SOURCE_PYC));
    options.has_load_base = true;
    options.load_base = 0x400000;
    CHECK(xxsym_space_create(&space) == XXSYM_OK);
    CHECK(xxsym_space_load_file(space, pyc_path, &options, &mapping) == XXSYM_OK && mapping);
    CHECK(xxsym_space_resolve_address(space, 0x400000 + o.codes[1].rva + 1, NULL, &s) == XXSYM_OK);
    CHECK(s.rva == o.codes[1].rva && !strcmp(s.name, o.codes[1].qualname) && s.displacement == 1);
    if (o.codes[1].row_count)
    {
        CHECK(xxsym_space_addr_to_line(space, 0x400000 + o.codes[1].rva + o.codes[1].rows[0].start, &line) == XXSYM_OK);
        CHECK(line.line == (uint32_t)o.codes[1].rows[0].line &&
              line.start_va == 0x400000 + o.codes[1].rva + o.codes[1].rows[0].start);
    }
    CHECK(xxsym_space_release(space) == XXSYM_OK);
    /* Limits and cancellation while opening. */
    {
        xxsym_module *m = NULL;
        xxsym_status st;
        size_t rows = 0, i;
        for (i = 0; i < o.count; i++)
            rows += o.codes[i].row_count;
        CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
        options.max_records = o.count - 1;
        CHECK(xxsym_module_open_memory("fixture.pyc", bytes, size, &options, &m) == XXSYM_E_LIMIT && !m);
        options.max_records = rows; /* a single code object has fewer rows; the code count fits */
        st = xxsym_module_open_memory("fixture.pyc", bytes, size, &options, &m);
        CHECK(st == XXSYM_OK || st == XXSYM_E_LIMIT);
        if (m)
            CHECK(xxsym_module_release(m) == XXSYM_OK);
        m = NULL;
        options.max_records = rows - 1; /* every row is kept: one short fails */
        CHECK(xxsym_module_open_memory("fixture.pyc", bytes, size, &options, &m) == XXSYM_E_LIMIT && !m);
        options.max_records = 1000000;
        options.max_input_bytes = size - 1;
        CHECK(xxsym_module_open_memory("fixture.pyc", bytes, size, &options, &m) == XXSYM_E_LIMIT && !m);
        CHECK(xxsym_module_open_file(pyc_path, &options, &m) == XXSYM_E_LIMIT && !m);
        options.max_input_bytes = size;
        options.cancel = cancel_after;
        for (stop_at = 0;; stop_at++)
        {
            polls = 0;
            st = xxsym_module_open_memory("fixture.pyc", bytes, size, &options, &m);
            if (st == XXSYM_OK)
                break;
            CHECK(st == XXSYM_E_CANCELLED && !m);
            CHECK(stop_at < 100000);
        }
        CHECK(stop_at > o.count); /* the provider polls once per code object */
        CHECK(xxsym_module_release(m) == XXSYM_OK);
        /* Only the PYC source requested. */
        options.cancel = NULL;
        options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_PYC);
        m = NULL;
        CHECK(xxsym_module_open_file(pyc_path, &options, &m) == XXSYM_OK);
        CHECK(xxsym_module_release(m) == XXSYM_OK);
        options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_PDB) | XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF);
        CHECK(xxsym_module_open_file(pyc_path, &options, &m) != XXSYM_OK && !m);
    }
    {
        size_t rows = 0, i;
        for (i = 0; i < o.count; i++)
            rows += o.codes[i].row_count;
        printf("PYC_QUERY: python=%s codes=%zu rows=%zu addr_to_line=%zu checks=%zu inputs=file,memory\n", o.version,
               o.count, rows, line_checks, checks);
    }
    free(bytes);
    free_oracle(&o);
    free(text);
    return 0;
}

static int run_negative(const char *pyc_path, const char *text_path, const char *pe_path)
{
    size_t size, text_size, pe_size;
    uint8_t *bytes = read_all(pyc_path, &size), *text = read_all(text_path, &text_size), *pe = read_all(pe_path, &pe_size);
    xxsym_module *m = NULL;
    xxsym_module_options options;
    xxsym_backend backend;
    xxsym_backend_input input;
    xxsym_module_info info;
    CHECK(bytes && text && pe && size > 32 && pe_size > 64 && pe[0] == 'M' && pe[1] == 'Z');
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    /* The provider alone: unrelated inputs are NOT_FOUND. */
    memset(&input, 0, sizeof(input));
    input.kind = XXSYM_INPUT_MEMORY;
    input.name = "input";
    input.bytes = pe;
    input.size = pe_size;
    CHECK(xxsym_pyc_query_open(&input, &options, &backend) == XXSYM_E_NOT_FOUND && !backend.vtable);
    input.bytes = text;
    input.size = text_size;
    CHECK(xxsym_pyc_query_open(&input, &options, &backend) == XXSYM_E_NOT_FOUND && !backend.vtable);
    input.bytes = bytes;
    input.size = 3;
    CHECK(xxsym_pyc_query_open(&input, &options, &backend) == XXSYM_E_NOT_FOUND);
    input.size = size;
    CHECK(xxsym_pyc_query_open(&input, &options, &backend) == XXSYM_OK && backend.vtable &&
          backend.vtable->source == XXSYM_SOURCE_PYC);
    backend.vtable->close(backend.state);
    /* Through the module API. */
    CHECK(xxsym_module_open_memory("fixture.py", text, text_size, NULL, &m) == XXSYM_E_NOT_FOUND && !m);
    CHECK(xxsym_module_open_file(text_path, NULL, &m) == XXSYM_E_NOT_FOUND && !m);
    options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_PYC);
    CHECK(xxsym_module_open_file(pe_path, &options, &m) == XXSYM_E_NOT_FOUND && !m);
#if defined(XXSYMBOLS_WITH_PDB) || defined(XXSYMBOLS_WITH_SYMTAB) || defined(XXSYMBOLS_WITH_UNWIND)
    CHECK(xxsym_module_open_file(pe_path, NULL, &m) == XXSYM_OK);
    CHECK(xxsym_module_get_info(m, &info) == XXSYM_OK && !(info.source_mask & XXSYM_SOURCE_BIT(XXSYM_SOURCE_PYC)));
    CHECK(xxsym_module_release(m) == XXSYM_OK);
#else
    /* No provider of this build (cmake/tests.cmake passes the backend definitions) reads a PE image. */
    CHECK(xxsym_module_open_file(pe_path, NULL, &m) == XXSYM_E_NOT_FOUND && !m);
    (void)info;
#endif
    m = NULL;
    /* Recognized but malformed: truncated marshal data, truncated header. */
    {
        size_t cut;
        for (cut = 4; cut < size; cut += cut < 64 ? 1 : 97)
        {
            xxsym_status st = xxsym_module_open_memory("cut.pyc", bytes, cut, NULL, &m);
            if (st != XXSYM_E_BAD_FORMAT)
                fprintf(stderr, "cut %zu: status %u\n", cut, (unsigned)st);
            CHECK(st == XXSYM_E_BAD_FORMAT && !m);
        }
    }
    {
        uint8_t *broken = (uint8_t *)malloc(size);
        CHECK(broken);
        memcpy(broken, bytes, size);
        broken[16] = 0x00; /* the root object is no longer a code object */
        CHECK(xxsym_module_open_memory("broken.pyc", broken, size, NULL, &m) == XXSYM_E_BAD_FORMAT && !m);
        memcpy(broken, bytes, size);
        broken[0] = 0x01; /* unknown magic: not a .pyc */
        broken[1] = 0x00;
        CHECK(xxsym_module_open_memory("magic.pyc", broken, size, NULL, &m) == XXSYM_E_NOT_FOUND && !m);
        free(broken);
    }
    printf("PYC_NEGATIVE: checks=%zu\n", checks);
    free(bytes);
    free(text);
    free(pe);
    return 0;
}

#ifdef PYC_OOM
static xxsym_status count_line(void *user, const xxsym_line_info *l)
{
    (void)l;
    ++*(size_t *)user;
    return XXSYM_OK;
}
static int run_oom(const char *pyc_path)
{
    size_t size, nth, failures = 0, rows_ok = 0;
    uint8_t *bytes = read_all(pyc_path, &size);
    ptrdiff_t live;
    CHECK(bytes);
    oom_test_arm(0);
    live = oom_test_live();
    for (nth = 1; nth < 100000; nth++)
    {
        xxsym_module *m = NULL;
        xxsym_status st;
        size_t injected, rows = 0;
        oom_test_arm(nth);
        st = xxsym_module_open_memory("fixture.pyc", bytes, size, NULL, &m);
        if (st == XXSYM_OK)
            st = xxsym_module_enum_lines(m, NULL, count_line, &rows);
        injected = oom_test_injected();
        oom_test_arm(0);
        if (injected)
        {
            CHECK(st == XXSYM_E_OUT_OF_MEMORY || st == XXSYM_OK);
            failures += st == XXSYM_E_OUT_OF_MEMORY;
        }
        else
            CHECK(st == XXSYM_OK);
        rows_ok += st == XXSYM_OK && rows;
        if (m)
            CHECK(xxsym_module_release(m) == XXSYM_OK);
        CHECK(oom_test_live() == live);
        if (!injected)
            break;
    }
    CHECK(failures > 0 && rows_ok > 0);
    printf("PYC_OOM: allocations_failed=%zu runs=%zu leaks=0\n", failures, nth);
    free(bytes);
    return 0;
}
#endif

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "check"))
        return run_check(argv[2], argv[3]);
    if (argc == 5 && !strcmp(argv[1], "negative"))
        return run_negative(argv[2], argv[3], argv[4]);
#ifdef PYC_OOM
    if (argc == 3 && !strcmp(argv[1], "oom"))
        return run_oom(argv[2]);
#endif
    fprintf(stderr, "usage: xxsymbols_pyc check <oracle> <pyc> | negative <pyc> <text> <pe> | oom <pyc>\n");
    return 2;
}
