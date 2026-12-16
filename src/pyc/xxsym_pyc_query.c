/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* CPython .pyc query provider (XXSYM_SOURCE_PYC).
 *
 * Parsing is xxbyte's bounded marshal reader. The address space is the file
 * offset of the bytecode inside the .pyc (xxbyte code_offset, counted from the
 * first byte of the file), like xxfclib's xx_pyc and radare2: RVA = offset,
 * preferred base 0, image size = file size. Every code object of dis's walk
 * (module, then depth-first the code objects among co_consts) is one FUNCTION
 * symbol covering [code_offset, code_offset + len(co_code)); shared references
 * listed again by the walk are dropped (one symbol per code_offset). The
 * symbol name is co_qualname (3.11+) or the qualified name CPython's compiler
 * would give it (outer.<locals>.inner, Class.method, <module> for the module),
 * raw_name is co_name. Line rows come from xxbyte_python_positions (the
 * co_positions / co_lines tables): adjacent entries with identical positions
 * are merged, artificial entries (no line) have no row, columns become
 * 1-based, and a row is a statement when its line differs from the previous
 * row of its code object. The lookup machinery is the shared native provider
 * (symtab/xxsym_native.c); only name resolution (co_qualname first) and
 * step-line (within the code object, across artificial gaps) are local. */
#include "../query/symtab/xxsym_native_private.h"
#include "xxbyte/xxbyte_python.h"
#include <string.h>

#ifndef XXBYTE_MODE_AUTO
#define XXBYTE_MODE_AUTO 0xFFFFFFFFu
#endif
#define PYC_CO_NEWLOCALS 0x2u

static xxsym_status pyc_status(xxbyte_status status)
{
    switch (status)
    {
    case XXBYTE_STATUS_OK:
        return XXSYM_OK;
    case XXBYTE_STATUS_OUT_OF_MEMORY:
        return XXSYM_E_OUT_OF_MEMORY;
    case XXBYTE_STATUS_LIMIT_REACHED:
        return XXSYM_E_LIMIT;
    case XXBYTE_STATUS_UNSUPPORTED_MODE:
    case XXBYTE_STATUS_UNSUPPORTED_FORMAT:
    case XXBYTE_STATUS_UNSUPPORTED_FAMILY:
        return XXSYM_E_UNSUPPORTED;
    case XXBYTE_STATUS_INVALID_ARGUMENT:
        return XXSYM_E_INVALID_ARGUMENT;
    default:
        return XXSYM_E_BAD_FORMAT;
    }
}

/* A .pyc starts with a known magic number followed by "\r\n". Anything else
 * belongs to another provider (NOT_FOUND); a recognized header whose marshal
 * data does not parse is BAD_FORMAT. */
static bool pyc_recognized(const uint8_t *bytes, size_t size)
{
    return bytes && size >= 4 && bytes[2] == '\r' && bytes[3] == '\n' &&
           xxbyte_python_mode_from_magic((uint16_t)(bytes[0] | ((unsigned)bytes[1] << 8))) != 0;
}

static uint32_t pyc_budget(size_t value)
{
    return value > UINT32_MAX / 2u ? UINT32_MAX / 2u : (uint32_t)value;
}

static const char *pyc_text(xxsym_s_native *s, uint32_t offset, uint32_t size)
{
    if (!size || (uint64_t)offset + size > s->input_size)
    {
        return xx_arena_strdup(&s->arena, "");
    }
    return xx_arena_strndup(&s->arena, (const char *)s->input_bytes + offset, size);
}

static bool pyc_comprehension(const char *name)
{
    return !strcmp(name, "<listcomp>") || !strcmp(name, "<setcomp>") || !strcmp(name, "<dictcomp>") ||
           !strcmp(name, "<genexpr>");
}

/* CPython's compiler_set_qualname for releases without co_qualname: a code
 * object nested in a function or lambda is parent.<locals>.name, in a class
 * body or comprehension parent.name, at module level its name. Names that the
 * parent declares global cannot be told from the bytecode and keep the nested
 * form. */
static const char *pyc_qualname(xxsym_s_native *s, const char *parent_qualname, const char *parent_name,
                                uint32_t parent_flags, const char *name)
{
    const char *middle;
    size_t a, b, c;
    char *text;
    if (!parent_qualname)
    {
        return name;
    }
    middle = (parent_flags & PYC_CO_NEWLOCALS) && !pyc_comprehension(parent_name) ? ".<locals>." : ".";
    a = strlen(parent_qualname);
    b = strlen(middle);
    c = strlen(name);
    if (a > SIZE_MAX - b - c - 1)
    {
        return NULL;
    }
    text = (char *)xx_arena_alloc(&s->arena, a + b + c + 1);
    if (!text)
    {
        return NULL;
    }
    memcpy(text, parent_qualname, a);
    memcpy(text + a, middle, b);
    memcpy(text + a + b, name, c + 1);
    return text;
}

typedef struct pyc_row
{
    bool open, has_previous;
    int32_t previous_line;
    xxbyte_python_position position;
} pyc_row;

static xxsym_status pyc_flush(xxsym_s_native *s, pyc_row *row, uint64_t base, const char *file)
{
    xxsym_line_info line;
    if (!row->open)
    {
        return XXSYM_OK;
    }
    row->open = false;
    memset(&line, 0, sizeof(line));
    line.struct_size = sizeof(line);
    line.file = file;
    line.line = (uint32_t)row->position.line;
    line.line_end = row->position.end_line >= 0 ? (uint32_t)row->position.end_line : 0;
    line.column = row->position.column >= 0 ? (uint32_t)row->position.column + 1u : 0;
    line.column_end = row->position.end_column >= 0 ? (uint32_t)row->position.end_column + 1u : 0;
    line.range.start_rva = base + row->position.start;
    line.range.end_rva = base + row->position.end;
    line.is_statement = !row->has_previous || row->previous_line != row->position.line;
    row->has_previous = true;
    row->previous_line = row->position.line;
    return xxsym_s_add_line(s, &line);
}

static xxsym_status pyc_lines(xxsym_s_native *s, const xxbyte_python_file *file, size_t index,
                              const xxbyte_python_code_object *code, const char *filename)
{
    xxbyte_python_position *entries;
    size_t count = 0, filled = 0, i;
    pyc_row row;
    xxsym_status status = XXSYM_OK;
    xxbyte_status bs = xxbyte_python_positions(file, index, NULL, 0, &count);
    if (bs == XXBYTE_STATUS_UNSUPPORTED_MODE)
    {
        return XXSYM_OK; /* releases without a decoded line table: symbols only */
    }
    if (bs != XXBYTE_STATUS_OK)
    {
        return pyc_status(bs);
    }
    if (!count)
    {
        return XXSYM_OK;
    }
    if (count > s->options.max_records)
    {
        return XXSYM_E_LIMIT;
    }
    entries = (xxbyte_python_position *)xx_mem_alloc(count * sizeof(*entries));
    if (!entries)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    bs = xxbyte_python_positions(file, index, entries, count, &filled);
    if (bs != XXBYTE_STATUS_OK || filled != count)
    {
        xx_mem_free(entries);
        return bs != XXBYTE_STATUS_OK ? pyc_status(bs) : XXSYM_E_BAD_FORMAT;
    }
    memset(&row, 0, sizeof(row));
    for (i = 0; i < count && status == XXSYM_OK; i++)
    {
        const xxbyte_python_position *p = &entries[i];
        if (p->end <= p->start || p->end > code->code_size)
        {
            status = XXSYM_E_BAD_FORMAT;
            break;
        }
        if (p->line < 0)
        {
            /* Artificial instruction: no row, and the next row starts anew. */
            status = pyc_flush(s, &row, code->code_offset, filename);
            continue;
        }
        if (row.open && row.position.end == p->start && row.position.line == p->line &&
            row.position.end_line == p->end_line && row.position.column == p->column &&
            row.position.end_column == p->end_column)
        {
            row.position.end = p->end;
            continue;
        }
        status = pyc_flush(s, &row, code->code_offset, filename);
        row.open = true;
        row.position = *p;
    }
    if (status == XXSYM_OK)
    {
        status = pyc_flush(s, &row, code->code_offset, filename);
    }
    xx_mem_free(entries);
    return status;
}

static xxsym_status pyc_build(xxsym_s_native *s, const xxbyte_python_file *file)
{
    size_t count = xxbyte_python_code_count(file);
    size_t i;
    const char **qualnames;
    xxsym_s_pc_map seen;
    xxsym_status status = XXSYM_OK;
    bool has_qualname = xxbyte_python_file_mode(file) >= XXBYTE_PYTHON_MODE(3, 11);
    if (xxbyte_python_walk_truncated(file))
    {
        return XXSYM_E_LIMIT;
    }
    if (!count)
    {
        return XXSYM_OK;
    }
    qualnames = (const char **)xx_mem_calloc(count, sizeof(*qualnames));
    if (!qualnames)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    memset(&seen, 0, sizeof(seen));
    for (i = 0; i < count && status == XXSYM_OK; i++)
    {
        xxbyte_python_code_object code;
        const char *name, *qualname, *filename;
        xxsym_s_record *record = NULL;
        status = xxsym_s_poll(s);
        if (status)
        {
            break;
        }
        status = pyc_status(xxbyte_python_get_code(file, i, &code));
        if (status)
        {
            break;
        }
        if ((uint64_t)code.code_offset + code.code_size > s->input_size)
        {
            status = XXSYM_E_BAD_FORMAT;
            break;
        }
        name = pyc_text(s, code.name_offset, code.name_size);
        filename = pyc_text(s, code.filename_offset, code.filename_size);
        if (has_qualname)
        {
            qualname = pyc_text(s, code.qualname_offset, code.qualname_size);
        }
        else if (code.parent != XXBYTE_PYTHON_NO_PARENT && code.parent < i)
        {
            xxbyte_python_code_object parent;
            status = pyc_status(xxbyte_python_get_code(file, code.parent, &parent));
            if (status)
            {
                break;
            }
            /* Children of the module code object are top level. */
            qualname = name ? pyc_qualname(s, parent.depth ? qualnames[code.parent] : NULL,
                                           pyc_text(s, parent.name_offset, parent.name_size), parent.flags, name)
                            : NULL;
        }
        else
        {
            qualname = name;
        }
        if (!name || !qualname || !filename)
        {
            status = XXSYM_E_OUT_OF_MEMORY;
            break;
        }
        qualnames[i] = qualname;
        if (xxsym_s_pc_map_find(&seen, code.code_offset))
        {
            continue; /* the walk lists a shared code object again */
        }
        status = xxsym_s_pc_map_put(&seen, code.code_offset, (void *)&qualnames[i]);
        if (status)
        {
            break;
        }
        status = xxsym_s_add_symbol(s, qualname, XXSYM_SYM_FUNCTION, code.code_offset, code.code_size, code.code_offset,
                                    (uint64_t)code.code_offset + code.code_size, i, &record);
        if (status)
        {
            break;
        }
        record->symbol.raw_name = name;
        record->function.symbol = record->symbol;
        status = pyc_lines(s, file, i, &code, filename);
    }
    xxsym_s_pc_map_free(&seen);
    xx_mem_free((void *)qualnames);
    return status;
}

/* co_qualname matches win over co_name matches, so a qualified name stays
 * unique while a bare co_name may still find (or be ambiguous among) them. */
static xxsym_status pyc_resolve_name(void *state, const char *name, uint32_t flags, xxsym_symbol_info *out)
{
    xxsym_s_native *s = (xxsym_s_native *)state;
    const xxsym_s_record *best = NULL;
    size_t i, count = 0;
    xxsym_status status = xxsym_s_poll(s);
    if (status)
    {
        return status;
    }
    for (i = 0; i < s->count; i++)
    {
        if (xxsym_s_match(s->records[i].symbol.name, name, flags))
        {
            if (!best)
            {
                best = &s->records[i];
            }
            count++;
        }
    }
    if (!best)
    {
        return xxsym_s_resolve_name(state, name, flags, out);
    }
    *out = best->symbol;
    out->alias_count = count;
    return count > 1 ? XXSYM_E_AMBIGUOUS : XXSYM_OK;
}

/* The first statement row after pc inside the same code object. Artificial
 * instructions between rows have no row; they do not stop the step. */
static xxsym_status pyc_next(void *state, uint64_t pc, xxsym_line_info *out)
{
    xxsym_s_native *s = (xxsym_s_native *)state;
    xxsym_line_info current;
    xxsym_symbol_info symbol;
    uint64_t end;
    size_t i;
    xxsym_status status = xxsym_s_line(s, pc, &current);
    if (status)
    {
        return status;
    }
    status = xxsym_s_resolve_address(s, pc, NULL, &symbol);
    if (status != XXSYM_OK && status != XXSYM_E_AMBIGUOUS)
    {
        return status;
    }
    end = symbol.rva + symbol.size;
    for (i = xxsym_s_line_upper(s, pc); i < s->line_count; i++)
    {
        const xxsym_line_info *line = &s->lines[s->line_index[i].index];
        if (line->range.start_rva >= end)
        {
            break;
        }
        if (line->range.start_rva >= current.range.end_rva && line->is_statement)
        {
            *out = *line;
            return XXSYM_OK;
        }
    }
    return XXSYM_E_NOT_FOUND;
}

xxsym_status xxsym_pyc_query_open(const xxsym_backend_input *in, const xxsym_module_options *o, xxsym_backend *out)
{
    static const xxsym_backend_vtable vtable = {sizeof(xxsym_backend_vtable),
                                                XXSYM_QUERY_ABI_VERSION,
                                                XXSYM_SOURCE_PYC,
                                                xxsym_s_close,
                                                xxsym_s_resolve_address,
                                                pyc_resolve_name,
                                                xxsym_s_enum_symbols,
                                                xxsym_s_aliases,
                                                xxsym_s_line,
                                                xxsym_s_inlines,
                                                xxsym_s_enum_lines,
                                                xxsym_s_line_addrs,
                                                pyc_next,
                                                xxsym_s_func_at,
                                                xxsym_s_func_id,
                                                NULL,
                                                NULL,
                                                NULL,
                                                NULL,
                                                NULL,
                                                NULL,
                                                NULL,
                                                NULL,
                                                NULL,
                                                NULL,
                                                NULL,
                                                xxsym_s_inline_frames,
                                                xxsym_s_inline_by_id,
                                                xxsym_s_frame_func};
    xxsym_s_native *s;
    xxbyte_python_file *file = NULL;
    xxbyte_python_reader_limits limits;
    xxsym_status st;
    if (!in || !o || !out)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    s = (xxsym_s_native *)xx_mem_calloc(1, sizeof(*s));
    if (!s)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    xxsym_s_init(s, XXSYM_SOURCE_PYC, o);
    s->options.enable_demangle = false; /* Python names are never mangled C++ */
    st = xxsym_s_input(in, o, s);
    if (st)
    {
        goto fail;
    }
    if (!pyc_recognized(s->input_bytes, s->input_size))
    {
        st = XXSYM_E_NOT_FOUND;
        goto fail;
    }
    if (s->input_size > UINT32_MAX)
    {
        st = XXSYM_E_LIMIT;
        goto fail;
    }
    /* Node, child and reference counts cannot exceed the input size; code
     * objects are records. Depth keeps xxbyte's marshal limit. */
    memset(&limits, 0, sizeof(limits));
    limits.max_nodes = pyc_budget(s->input_size + 6u);
    limits.max_children = pyc_budget(s->input_size + 1u);
    limits.max_references = pyc_budget(s->input_size + 1u);
    limits.max_codes = pyc_budget(s->options.max_records);
    limits.max_depth = XXBYTE_PYTHON_MAX_MARSHAL_DEPTH;
    st = pyc_status(xxbyte_python_open_pyc_bounded(XXBYTE_MODE_AUTO, s->input_bytes, s->input_size, &limits, &file));
    if (st)
    {
        goto fail;
    }
    s->info.machine = XXSYM_MACHINE_UNKNOWN;
    s->info.address_size = 4;
    s->info.preferred_base = 0;
    s->info.image_size = s->input_size;
    s->image_size_limit = s->input_size;
    st = pyc_build(s, file);
    xxbyte_python_close(file);
    file = NULL;
    if (st)
    {
        goto fail;
    }
    if (s->arena.failed)
    {
        st = XXSYM_E_OUT_OF_MEMORY;
        goto fail;
    }
    st = xxsym_s_finish(s);
    if (st)
    {
        goto fail;
    }
    out->state = s;
    out->vtable = &vtable;
    out->info = s->info;
    s->options.cancel = NULL;
    s->options.user = NULL;
    return XXSYM_OK;
fail:
    xxsym_s_close(s);
    return st;
}
