/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsym_native_private.h"
#include "../../adapters/xxsym_adapters_private.h"
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#ifdef _WIN32
#include <windows.h>
#endif
void xxsym_s_init(xxsym_s_native *s, xxsym_source source, const xxsym_module_options *o)
{
    memset(s, 0, sizeof(*s));
    xx_arena_init(&s->arena);
    xx_arena_init_ex(&s->inline_scratch, 4096);
    s->source = source;
    s->options = *o;
    s->info.struct_size = sizeof(s->info);
    s->info.source_mask = XXSYM_SOURCE_BIT(source);
    if (!s->options.max_records)
    {
        s->options.max_records = 1000000;
    }
    if (!s->options.max_input_bytes)
    {
        s->options.max_input_bytes = 512u * 1024u * 1024u;
    }
}

xxsym_status xxsym_s_poll(const xxsym_s_native *s)
{
    return s->options.cancel && s->options.cancel(s->options.user) ? XXSYM_E_CANCELLED : XXSYM_OK;
}

bool xxsym_s_local_path(const char *path)
{
    size_t i;
    size_t n;
    if (!path || !*path)
    {
        return false;
    }
    /* Match the Portable PDB provider's explicit extended-drive exception. */
    if (!strncmp(path, "\\\\?\\", 4))
    {
        path += 4;
        if (!((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z')) || path[1] != ':' ||
            (path[2] != '\\' && path[2] != '/'))
        {
            return false;
        }
    }
    n = strlen(path);
    if (n > 32760 || (n > 1 && (path[0] == '\\' || path[0] == '/') && (path[1] == '\\' || path[1] == '/')) ||
        !strncmp(path, "\\??\\", 4) || !strncmp(path, "\\Device\\", 8))
    {
        return false;
    }
    for (i = 0; i < n; i++)
    {
        if (path[i] == ':' && (i != 1 || !((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z'))))
        {
            return false;
        }
    }
    {
        size_t start = 0;
        for (i = 0; i <= n; i++)
        {
            if (i == n || path[i] == '/' || path[i] == '\\' || path[i] == ':')
            {
                char component[8];
                size_t end = start;
                size_t j;
                while (end < i && path[end] != '.')
                {
                    end++;
                }
                while (end > start && path[end - 1] == ' ')
                {
                    end--;
                }
                if (end - start < sizeof(component))
                {
                    for (j = start; j < end; j++)
                    {
                        char c = path[j];
                        component[j - start] = c >= 'a' && c <= 'z' ? (char)(c - 'a' + 'A') : c;
                    }
                    component[end - start] = 0;
                    if (!strcmp(component, "CON") || !strcmp(component, "PRN") || !strcmp(component, "AUX") ||
                        !strcmp(component, "NUL") || !strcmp(component, "CONIN$") || !strcmp(component, "CONOUT$") ||
                        (end - start == 4 && (!strncmp(component, "COM", 3) || !strncmp(component, "LPT", 3)) &&
                         component[3] >= '1' && component[3] <= '9'))
                    {
                        return false;
                    }
                }
                start = i + 1;
            }
        }
    }
    return true;
}

bool xxsym_s_companion_path(const char *path, const xxsym_module_options *options)
{
    return path && *path && (options->allow_symbol_server || xxsym_s_local_path(path));
}

xxsym_status xxsym_s_input(const xxsym_backend_input *in, const xxsym_module_options *o, xxsym_s_native *s)
{
    xxsym_status status = xxsym_input_acquire(in, o, &s->image);
    if (status)
        return status;
    if (!in->parent_image)
        xxsym_input_provider_open(s->image, (unsigned)s->source);
    s->input_bytes = xxsym_input_bytes(s->image);
    s->input_size = xxsym_input_size(s->image);
    s->device = xx_io_mem_open_ro(s->input_bytes, s->input_size);
    return s->device ? XXSYM_OK : XXSYM_E_OUT_OF_MEMORY;
}

void xxsym_s_close(void *state)
{
    xxsym_s_native *s = state;
    if (!s)
    {
        return;
    }
    if (s->destroy)
    {
        s->destroy(s);
    }
    if (s->device)
    {
        xx_io_close(s->device);
    }
    xxsym_input_release(s->image);
    xx_mem_free(s->records);
    xx_mem_free(s->lines);
    xx_mem_free(s->symbol_index);
    xx_mem_free(s->rva_index);
    xx_mem_free(s->line_index);
    xxsym_s_pc_map_free(&s->inline_map);
    xxsym_s_pc_map_free(&s->inline_records);
    xxsym_s_pc_map_free(&s->frame_views);
    xx_arena_free(&s->arena);
    xx_arena_free(&s->inline_scratch);
    xx_mem_free(s);
}

static int interval_order(const void *a, const void *b)
{
    const xxsym_s_interval *x = a;
    const xxsym_s_interval *y = b;
    if (x->start != y->start)
    {
        return x->start < y->start ? -1 : 1;
    }
    return x->index < y->index ? -1 : x->index > y->index;
}

static size_t interval_upper(const xxsym_s_interval *p, size_t n, uint64_t pc)
{
    size_t lo = 0;
    while (lo < n)
    {
        size_t mid = lo + (n - lo) / 2;
        if (p[mid].start <= pc)
        {
            lo = mid + 1;
        }
        else
        {
            n = mid;
        }
    }
    return lo;
}

/* Index in line_index of the first line starting after pc. */
size_t xxsym_s_line_upper(const xxsym_s_native *s, uint64_t pc)
{
    if (!s->line_index)
    {
        return s->line_count;
    }
    return interval_upper(s->line_index, s->line_count, pc);
}

static size_t pc_map_slot(uint64_t pc, size_t mask)
{
    uint64_t hash = pc * UINT64_C(0x9e3779b97f4a7c15);
    return (size_t)(hash >> 29) & mask;
}

void *xxsym_s_pc_map_find(const xxsym_s_pc_map *map, uint64_t pc)
{
    size_t mask;
    size_t slot;
    if (!map->capacity)
    {
        return NULL;
    }
    mask = map->capacity - 1;
    slot = pc_map_slot(pc, mask);
    while (map->values[slot])
    {
        if (map->keys[slot] == pc)
        {
            return map->values[slot];
        }
        slot = (slot + 1) & mask;
    }
    return NULL;
}

static void pc_map_place(uint64_t *keys, void **values, size_t mask, uint64_t pc, void *value)
{
    size_t slot = pc_map_slot(pc, mask);
    while (values[slot] && keys[slot] != pc)
    {
        slot = (slot + 1) & mask;
    }
    keys[slot] = pc;
    values[slot] = value;
}

/* Inserts or replaces; the newest value for a pc wins, as in the cache lists. */
xxsym_status xxsym_s_pc_map_put(xxsym_s_pc_map *map, uint64_t pc, void *value)
{
    if (!value)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    if ((map->count + 1) * 2 > map->capacity)
    {
        size_t capacity = map->capacity ? map->capacity * 2 : 64;
        uint64_t *keys = (uint64_t *)xx_mem_calloc(capacity, sizeof(*keys));
        void **values = (void **)xx_mem_calloc(capacity, sizeof(*values));
        size_t i;
        if (!keys || !values)
        {
            xx_mem_free(keys);
            xx_mem_free(values);
            return XXSYM_E_OUT_OF_MEMORY;
        }
        for (i = 0; i < map->capacity; i++)
        {
            if (map->values[i])
            {
                pc_map_place(keys, values, capacity - 1, map->keys[i], map->values[i]);
            }
        }
        xx_mem_free(map->keys);
        xx_mem_free(map->values);
        map->keys = keys;
        map->values = values;
        map->capacity = capacity;
    }
    if (!xxsym_s_pc_map_find(map, pc))
    {
        map->count++;
    }
    pc_map_place(map->keys, map->values, map->capacity - 1, pc, value);
    return XXSYM_OK;
}

void xxsym_s_pc_map_free(xxsym_s_pc_map *map)
{
    xx_mem_free(map->keys);
    xx_mem_free(map->values);
    memset(map, 0, sizeof(*map));
}

#define DEMANGLE_CHUNK 16384u

/* Fills demangled_name/name/qualified_name exactly as an immediate
 * xxsym_demangle_name call per added symbol would, but runs the parser for a
 * whole chunk on one large-stack worker. */
static xxsym_status demangle_records(xxsym_s_native *s)
{
    const char **raw;
    char **demangled;
    xxsym_status *status;
    size_t base;
    size_t chunk;
    xxsym_status result = XXSYM_OK;
    if (!s->options.enable_demangle || !s->count)
    {
        return XXSYM_OK;
    }
    chunk = s->count < DEMANGLE_CHUNK ? s->count : DEMANGLE_CHUNK;
    raw = (const char **)xx_mem_calloc(chunk, sizeof(*raw));
    demangled = (char **)xx_mem_calloc(chunk, sizeof(*demangled));
    status = (xxsym_status *)xx_mem_calloc(chunk, sizeof(*status));
    if (!raw || !demangled || !status)
    {
        result = XXSYM_E_OUT_OF_MEMORY;
        goto done;
    }
    for (base = 0; base < s->count && result == XXSYM_OK; base += DEMANGLE_CHUNK)
    {
        size_t n = s->count - base;
        size_t k;
        if (n > DEMANGLE_CHUNK)
        {
            n = DEMANGLE_CHUNK;
        }
        for (k = 0; k < n; k++)
        {
            raw[k] = s->records[base + k].symbol.raw_name;
            demangled[k] = NULL;
        }
        xxsym_demangle_names(raw, n, demangled, status);
        for (k = 0; k < n; k++)
        {
            xxsym_s_record *r = &s->records[base + k];
            if (status[k] == XXSYM_OK && result == XXSYM_OK)
            {
                r->symbol.demangled_name = xx_arena_strdup(&s->arena, demangled[k]);
                if (!r->symbol.demangled_name)
                {
                    result = XXSYM_E_OUT_OF_MEMORY;
                }
                else
                {
                    r->symbol.name = r->symbol.demangled_name;
                    r->symbol.qualified_name = r->symbol.name;
                    r->function.symbol.demangled_name = r->symbol.demangled_name;
                    r->function.symbol.name = r->symbol.name;
                    r->function.symbol.qualified_name = r->symbol.qualified_name;
                }
            }
            if (status[k] == XXSYM_OK)
            {
                xxsym_free(demangled[k]);
            }
        }
    }
done:
    xx_mem_free(raw);
    xx_mem_free(demangled);
    xx_mem_free(status);
    return result;
}

xxsym_status xxsym_s_finish(xxsym_s_native *s)
{
    size_t i;
    size_t j;
    bool separate_rvas = false;
    uint64_t prefix = 0;
    xxsym_status status = demangle_records(s);
    if (status != XXSYM_OK)
    {
        return status;
    }
    s->symbol_index = s->count ? xx_mem_calloc(s->count, sizeof(*s->symbol_index)) : NULL;
    s->line_index = s->line_count ? xx_mem_calloc(s->line_count, sizeof(*s->line_index)) : NULL;
    if ((s->count && !s->symbol_index) || (s->line_count && !s->line_index))
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    for (i = 0; i < s->count; i++)
    {
        xxsym_s_record *r = &s->records[i];
        xxsym_s_interval *x = &s->symbol_index[i];
        x->start = r->symbol.rva;
        x->end = r->symbol.size ? r->symbol.rva + r->symbol.size : r->section_end;
        x->index = i;
        for (j = 0; j < r->function.range_count; j++)
        {
            if (r->function.ranges[j].start_rva < x->start)
            {
                x->start = r->function.ranges[j].start_rva;
            }
            if (r->function.ranges[j].end_rva > x->end)
            {
                x->end = r->function.ranges[j].end_rva;
            }
        }
        if (x->end == x->start && x->end < UINT64_MAX)
        {
            x->end++;
        }
        if (x->start != r->symbol.rva)
        {
            separate_rvas = true;
        }
    }
    if (separate_rvas)
    {
        /* Containment uses the earliest range; enumeration filters entry RVAs. */
        s->rva_index = xx_mem_calloc(s->count, sizeof(*s->rva_index));
        if (!s->rva_index)
        {
            return XXSYM_E_OUT_OF_MEMORY;
        }
        for (i = 0; i < s->count; i++)
        {
            s->rva_index[i].start = s->records[i].symbol.rva;
            s->rva_index[i].index = i;
        }
        qsort(s->rva_index, s->count, sizeof(*s->rva_index), interval_order);
    }
    qsort(s->symbol_index, s->count, sizeof(*s->symbol_index), interval_order);
    {
        size_t group_end = s->count;
        uint64_t next_address = UINT64_MAX;
        uint64_t next_native_address = UINT64_MAX;
        /* Local code labels remain enumerable without partitioning PUBLIC
         * or DATA fallback ranges. Walk address groups once, backwards, so
         * many folded aliases followed by many labels still take O(n). */
        while (group_end)
        {
            size_t group_start = group_end - 1;
            uint64_t address = s->symbol_index[group_start].start;
            bool has_native_symbol = false;
            while (group_start && s->symbol_index[group_start - 1].start == address)
            {
                group_start--;
            }
            for (j = group_start; j < group_end; j++)
            {
                xxsym_s_interval *interval = &s->symbol_index[j];
                xxsym_s_record *record = &s->records[interval->index];
                bool label = (record->symbol.kind & XXSYM_SYM_LABEL) != 0;
                uint64_t boundary = label ? next_address : next_native_address;
                if (!label)
                {
                    has_native_symbol = true;
                }
                if (!record->symbol.size && !(record->symbol.kind & XXSYM_SYM_FUNCTION))
                {
                    if (boundary < interval->end)
                    {
                        interval->end = boundary;
                    }
                    record->section_end = interval->end;
                }
            }
            next_address = address;
            if (has_native_symbol)
            {
                next_native_address = address;
            }
            group_end = group_start;
        }
    }
    for (i = 0; i < s->count; i++)
    {
        xxsym_s_interval *x = &s->symbol_index[i];
        if (x->end > prefix)
        {
            prefix = x->end;
        }
        x->prefix_end = prefix;
    }
    prefix = 0;
    for (i = 0; i < s->line_count; i++)
    {
        s->line_index[i].start = s->lines[i].range.start_rva;
        s->line_index[i].end = s->lines[i].range.end_rva;
        s->line_index[i].index = i;
    }
    qsort(s->line_index, s->line_count, sizeof(*s->line_index), interval_order);
    if (s->source == XXSYM_SOURCE_PDB)
    {
        for (i = 0; i < s->line_count;)
        {
            size_t end = i + 1;
            uint64_t last = s->line_index[i].end;
            while (end < s->line_count && s->line_index[end].start == s->line_index[i].start)
            {
                if (s->line_index[end].end > last)
                {
                    last = s->line_index[end].end;
                }
                end++;
            }
            for (j = i; j < end; j++)
            {
                if (s->line_index[j].end == s->line_index[j].start && last > s->line_index[j].start)
                {
                    s->line_index[j].end = s->line_index[j].start + 1;
                    s->lines[s->line_index[j].index].range.end_rva = s->line_index[j].end;
                }
            }
            i = end;
        }
    }
    for (i = 0; i < s->line_count; i++)
    {
        if (s->line_index[i].end > prefix)
        {
            prefix = s->line_index[i].end;
        }
        s->line_index[i].prefix_end = prefix;
    }
    return XXSYM_OK;
}

xxsym_machine xxsym_s_machine(uint32_t m)
{
    switch (m)
    {
    case 3:
    case 0x14c:
    case 7:
        return XXSYM_MACHINE_X86;
    case 62:
    case 0x8664:
    case 0x1000007:
        return XXSYM_MACHINE_X64;
    case 40:
    case 0x1c0:
    case 0x1c4:
    case 12:
        return XXSYM_MACHINE_ARM32;
    case 8: /* EM_MIPS; callers must distinguish Mach-O CPU types. */
    case 10: /* EM_MIPS_RS3_LE */
    case 0x160: /* R3000 */
    case 0x162:
    case 0x166:
    case 0x168:
    case 0x169:
    case 0x266:
    case 0x366:
    case 0x466:
        return XXSYM_MACHINE_MIPS32;
    case 183:
    case 0xaa64:
    case 0x100000c:
        return XXSYM_MACHINE_ARM64;
    default:
        return XXSYM_MACHINE_UNKNOWN;
    }
}

xxsym_status xxsym_s_add_symbol(xxsym_s_native *s, const char *name, uint32_t kind, uint64_t rva, uint64_t size, uint64_t lo, uint64_t hi,
                                uint64_t native_id, xxsym_s_record **out)
{
    xxsym_s_record *r;
    size_t cap;
    if (out)
    {
        *out = NULL;
    }
    if (size > UINT64_MAX - rva || lo > hi)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if ((s->info.machine == XXSYM_MACHINE_MIPS32 || s->info.machine == XXSYM_MACHINE_MIPS64) &&
        (kind & (XXSYM_SYM_FUNCTION | XXSYM_SYM_THUNK)) && (rva & 1))
    {
        /* MIPS16e/microMIPS ISA bit (e.g. .dynsym values): code addresses
         * are reported without it; the size keeps the same extent. */
        rva &= ~UINT64_C(1);
    }
    if (s->count >= s->options.max_records)
    {
        return XXSYM_E_LIMIT;
    }
    if (s->count == s->capacity)
    {
        cap = s->capacity ? s->capacity * 2 : 128;
        if (cap > s->options.max_records)
        {
            cap = s->options.max_records;
        }
        r = (xxsym_s_record *)xx_mem_realloc(s->records, cap * sizeof(*r));
        if (!r)
        {
            return XXSYM_E_OUT_OF_MEMORY;
        }
        s->records = r;
        s->capacity = cap;
    }
    r = &s->records[s->count];
    memset(r, 0, sizeof(*r));
    r->symbol.struct_size = sizeof(r->symbol);
    r->symbol.source = s->source;
    r->symbol.kind = kind;
    r->symbol.id = XXSYM_MAKE_ID(s->source, s->count + 1);
    r->symbol.rva = rva;
    r->symbol.size = size;
    r->symbol.raw_name = xx_arena_strdup(&s->arena, name ? name : "");
    if (!r->symbol.raw_name)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    /* Demangled names are filled by xxsym_s_finish in one batch. */
    r->symbol.name = r->symbol.raw_name;
    r->symbol.qualified_name = r->symbol.name;
    r->native_id = native_id;
    r->section_start = lo;
    r->section_end = hi;
    r->function.struct_size = sizeof(r->function);
    r->function.symbol = r->symbol;
    r->function.entry_rva = rva;
    r->function.calling_convention = xxsym_s_mips_cc(s);
    if (kind & (XXSYM_SYM_FUNCTION | XXSYM_SYM_THUNK))
    {
        xxsym_range *range = (xxsym_range *)xx_arena_alloc(&s->arena, sizeof(*range));
        if (!range)
        {
            return XXSYM_E_OUT_OF_MEMORY;
        }
        range->start_rva = rva;
        range->end_rva = rva + size;
        r->function.ranges = range;
        r->function.range_count = size ? 1 : 0;
    }
    if (!s->image_size_limit && rva + size > s->info.image_size)
    {
        s->info.image_size = rva + size;
    }
    s->count++;
    if (out)
    {
        *out = r;
    }
    return XXSYM_OK;
}

xxsym_status xxsym_s_add_line(xxsym_s_native *s, const xxsym_line_info *line)
{
    xxsym_line_info *p;
    size_t cap;
    if (line->range.end_rva < line->range.start_rva)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if (s->line_count >= s->options.max_records)
    {
        return XXSYM_E_LIMIT;
    }
    if (s->line_count == s->line_capacity)
    {
        cap = s->line_capacity ? s->line_capacity * 2 : 256;
        if (cap > s->options.max_records)
        {
            cap = s->options.max_records;
        }
        p = (xxsym_line_info *)xx_mem_realloc(s->lines, cap * sizeof(*p));
        if (!p)
        {
            return XXSYM_E_OUT_OF_MEMORY;
        }
        s->lines = p;
        s->line_capacity = cap;
    }
    s->lines[s->line_count] = *line;
    if ((s->info.machine == XXSYM_MACHINE_MIPS32 || s->info.machine == XXSYM_MACHINE_MIPS64) &&
        (line->range.start_rva & 1))
    {
        /* LLVM microMIPS line programs carry the ISA bit in every address;
         * rows are kept at instruction (even) addresses. */
        xxsym_line_info *row = &s->lines[s->line_count];
        row->range.start_rva &= ~UINT64_C(1);
        row->range.end_rva &= ~UINT64_C(1);
        row->start_va &= ~UINT64_C(1);
        row->end_va &= ~UINT64_C(1);
    }
    s->line_count++;
    return XXSYM_OK;
}

static unsigned fold(unsigned ch, bool no)
{
    return no && ch >= 'A' && ch <= 'Z' ? ch + 32 : ch;
}

bool xxsym_s_match(const char *text, const char *pattern, uint32_t flags)
{
    const char *star = NULL;
    const char *retry = NULL;
    bool no = (flags & XXSYM_MATCH_NOCASE) != 0;
    if (!text)
    {
        text = "";
    }
    if (!pattern)
    {
        return true;
    }
    while (*text)
    {
        if ((flags & XXSYM_MATCH_GLOB) && *pattern == '*')
        {
            star = ++pattern;
            retry = text;
            continue;
        }
        if ((flags & XXSYM_MATCH_GLOB) && *pattern == '?')
        {
            text++;
            pattern++;
            continue;
        }
        if (*pattern && fold((unsigned char)*text, no) == fold((unsigned char)*pattern, no))
        {
            text++;
            pattern++;
            continue;
        }
        if (!*pattern && (flags & XXSYM_MATCH_PREFIX))
        {
            return true;
        }
        if (star)
        {
            pattern = star;
            text = ++retry;
            continue;
        }
        return false;
    }
    while ((flags & XXSYM_MATCH_GLOB) && *pattern == '*')
    {
        pattern++;
    }
    return !*pattern;
}

bool xxsym_s_contains(const xxsym_s_record *r, uint64_t pc)
{
    size_t j;
    if (r->non_address || (r->symbol.kind & XXSYM_SYM_CONSTANT))
    {
        return false;
    }
    if (r->symbol.kind & (XXSYM_SYM_FUNCTION | XXSYM_SYM_THUNK))
    {
        for (j = 0; j < r->function.range_count; j++)
        {
            if (pc >= r->function.ranges[j].start_rva && pc < r->function.ranges[j].end_rva)
            {
                return true;
            }
        }
        return !r->function.range_count && pc == r->symbol.rva;
    }
    return pc >= r->symbol.rva && (r->symbol.size ? pc - r->symbol.rva < r->symbol.size : pc < r->section_end);
}

static unsigned rank(uint32_t kind)
{
    if (kind & XXSYM_SYM_FUNCTION)
    {
        return 0;
    }
    if (kind & XXSYM_SYM_THUNK)
    {
        return 1;
    }
    if (kind & (XXSYM_SYM_DATA | XXSYM_SYM_TLS))
    {
        return 2;
    }
    return kind & XXSYM_SYM_LABEL ? 4 : 3;
}

static uint64_t containing_size(const xxsym_s_record *r, uint64_t pc)
{
    uint64_t best = UINT64_MAX;
    size_t i;
    for (i = 0; i < r->function.range_count; i++)
    {
        const xxsym_range *p = &r->function.ranges[i];
        if (pc >= p->start_rva && pc < p->end_rva && p->end_rva - p->start_rva < best)
        {
            best = p->end_rva - p->start_rva;
        }
    }
    return best == UINT64_MAX ? (r->symbol.size ? r->symbol.size : r->section_end - r->symbol.rva) : best;
}

static bool same_containing_range(const xxsym_s_record *a, const xxsym_s_record *b, uint64_t pc)
{
    const xxsym_range *selected_a = NULL;
    const xxsym_range *selected_b = NULL;
    const xxsym_s_record *records[2] = {a, b};
    const xxsym_range **selected_ranges[2] = {&selected_a, &selected_b};
    size_t i;
    for (i = 0; i < 2; i++)
    {
        size_t j;
        uint64_t size = containing_size(records[i], pc);
        for (j = 0; j < records[i]->function.range_count; j++)
        {
            const xxsym_range *range = &records[i]->function.ranges[j];
            if (pc >= range->start_rva && pc < range->end_rva && range->end_rva - range->start_rva == size &&
                (!*selected_ranges[i] || range->start_rva < (*selected_ranges[i])->start_rva))
            {
                *selected_ranges[i] = range;
            }
        }
    }
    if (selected_a && selected_b)
    {
        return selected_a->start_rva == selected_b->start_rva && selected_a->end_rva == selected_b->end_rva;
    }
    return !selected_a && !selected_b;
}

static bool selected(const xxsym_symbol_info *r, const xxsym_query_filter *f)
{
    return !f ||
           ((!f->kind_mask || (r->kind & f->kind_mask)) && (!f->has_range || (r->rva >= f->range.start_rva && r->rva < f->range.end_rva)) &&
            (!f->pattern || xxsym_s_match(r->raw_name, f->pattern, f->match_flags) || xxsym_s_match(r->name, f->pattern, f->match_flags)));
}

xxsym_status xxsym_s_resolve_address(void *state, uint64_t pc, const xxsym_query_filter *f, xxsym_symbol_info *out)
{
    xxsym_s_native *s = state;
    xxsym_s_record *best = NULL;
    size_t i;
    size_t aliases = 0;
    xxsym_status st = xxsym_s_poll(s);
    if (f && f->cancel && f->cancel(f->user))
        return XXSYM_E_CANCELLED;
    if (st)
    {
        return st;
    }
    i = s->symbol_index ? interval_upper(s->symbol_index, s->count, pc) : s->count;
    while (i)
    {
        xxsym_s_record *r;
        if (f && f->cancel && f->cancel(f->user))
            return XXSYM_E_CANCELLED;
        --i;
        if (s->symbol_index && s->symbol_index[i].prefix_end <= pc)
        {
            break;
        }
        r = &s->records[s->symbol_index ? s->symbol_index[i].index : i];
        if (!selected(&r->symbol, f) || !xxsym_s_contains(r, pc))
        {
            continue;
        }
        if (f && f->max_distance && pc >= r->symbol.rva && pc - r->symbol.rva > f->max_distance)
        {
            continue;
        }
        if (!best || rank(r->symbol.kind) < rank(best->symbol.kind) ||
            (rank(r->symbol.kind) == rank(best->symbol.kind) &&
             (containing_size(r, pc) < containing_size(best, pc) ||
              (containing_size(r, pc) == containing_size(best, pc) && r->symbol.id < best->symbol.id))))
        {
            best = r;
        }
    }
    if (!best)
    {
        return XXSYM_E_NOT_FOUND;
    }
    i = s->symbol_index ? interval_upper(s->symbol_index, s->count, pc) : s->count;
    while (i)
    {
        xxsym_s_record *r;
        if (f && f->cancel && f->cancel(f->user))
            return XXSYM_E_CANCELLED;
        --i;
        r = &s->records[s->symbol_index ? s->symbol_index[i].index : i];
        if (s->symbol_index && s->symbol_index[i].prefix_end <= pc)
        {
            break;
        }
        if (r->symbol.rva == best->symbol.rva && r->symbol.size == best->symbol.size &&
            rank(r->symbol.kind) == rank(best->symbol.kind) && selected(&r->symbol, f) && xxsym_s_contains(r, pc) &&
            containing_size(r, pc) == containing_size(best, pc) &&
            same_containing_range(r, best, pc) &&
            (!f || !f->max_distance || pc < r->symbol.rva || pc - r->symbol.rva <= f->max_distance))
        {
            aliases++;
        }
    }
    *out = best->symbol;
    out->displacement = pc >= best->symbol.rva ? pc - best->symbol.rva : 0;
    out->alias_count = aliases;
    return aliases > 1 && (best->symbol.kind & XXSYM_SYM_FUNCTION) ? XXSYM_E_AMBIGUOUS : XXSYM_OK;
}

xxsym_status xxsym_s_resolve_name(void *state, const char *name, uint32_t flags, xxsym_symbol_info *out)
{
    xxsym_s_native *s = state;
    xxsym_s_record *best = NULL;
    size_t i;
    size_t count = 0;
    xxsym_status st = xxsym_s_poll(s);
    if (st)
    {
        return st;
    }
    for (i = 0; i < s->count; i++)
    {
        xxsym_s_record *r = &s->records[i];
        if (!xxsym_s_match(r->symbol.raw_name, name, flags) && !xxsym_s_match(r->symbol.name, name, flags))
        {
            continue;
        }
        if (!best || rank(r->symbol.kind) < rank(best->symbol.kind))
        {
            best = r;
            count = 1;
        }
        else if (rank(r->symbol.kind) == rank(best->symbol.kind))
        {
            count++;
        }
    }
    if (!best)
    {
        return XXSYM_E_NOT_FOUND;
    }
    *out = best->symbol;
    out->alias_count = count;
    return count > 1 ? XXSYM_E_AMBIGUOUS : XXSYM_OK;
}

static int compare_size(const void *a, const void *b)
{
    size_t x = *(const size_t *)a;
    size_t y = *(const size_t *)b;
    if (x != y)
    {
        return x < y ? -1 : 1;
    }
    return 0;
}

/* Record indices whose rva lies in [range.start, range.end), ascending, so
 * a range filter visits only those records, in the original record order.
 * Returns false when no index can be used (caller scans every record). */
static bool range_candidates(const xxsym_s_native *s, const xxsym_range *range, size_t **out, size_t *count)
{
    const xxsym_s_interval *index = s->rva_index ? s->rva_index : s->symbol_index;
    size_t first;
    size_t last;
    size_t k;
    size_t *items;
    *out = NULL;
    *count = 0;
    if (!index)
    {
        return false;
    }
    first = range->start_rva ? interval_upper(index, s->count, range->start_rva - 1) : 0;
    last = range->end_rva ? interval_upper(index, s->count, range->end_rva - 1) : 0;
    if (last <= first)
    {
        return true;
    }
    if ((last - first) * 4 > s->count)
    {
        /* Wide range: sorting the candidates costs more than the scan. */
        return false;
    }
    items = (size_t *)xx_mem_alloc((last - first) * sizeof(*items));
    if (!items)
    {
        return false;
    }
    for (k = first; k < last; k++)
    {
        items[k - first] = index[k].index;
    }
    qsort(items, last - first, sizeof(*items), compare_size);
    *out = items;
    *count = last - first;
    return true;
}

xxsym_status xxsym_s_enum_symbols(void *state, const xxsym_query_filter *f, xxsym_symbol_fn fn, void *user)
{
    xxsym_s_native *s = state;
    size_t k;
    size_t n = 0;
    size_t limit = f && f->limit ? f->limit : s->options.max_records;
    size_t *candidates = NULL;
    size_t total = s->count;
    bool indexed = false;
    xxsym_status result = XXSYM_OK;
    if (limit > s->options.max_records)
    {
        limit = s->options.max_records;
    }
    if (f && f->has_range)
    {
        indexed = range_candidates(s, &f->range, &candidates, &total);
        if (!indexed)
        {
            total = s->count;
        }
    }
    for (k = 0; k < total; k++)
    {
        size_t i = indexed ? candidates[k] : k;
        xxsym_status st = xxsym_s_poll(s);
        if (!st && f && f->cancel && f->cancel(f->user))
        {
            st = XXSYM_E_CANCELLED;
        }
        if (st)
        {
            result = st;
            break;
        }
        if (!selected(&s->records[i].symbol, f))
        {
            continue;
        }
        if (n++ >= limit)
        {
            result = f && f->limit && f->limit < s->options.max_records ? XXSYM_OK : XXSYM_E_LIMIT;
            break;
        }
        st = fn(user, &s->records[i].symbol);
        if (st == XXSYM_E_END)
        {
            result = XXSYM_OK;
            break;
        }
        if (st)
        {
            result = st;
            break;
        }
    }
    xx_mem_free(candidates);
    return result;
}

xxsym_status xxsym_s_aliases(void *state, uint64_t pc, xxsym_symbol_fn fn, void *user)
{
    xxsym_s_native *s = state;
    xxsym_symbol_info best;
    size_t i;
    xxsym_status st = xxsym_s_resolve_address(s, pc, NULL, &best);
    if (st != XXSYM_OK && st != XXSYM_E_AMBIGUOUS)
    {
        return st;
    }
    for (i = 0; i < s->count; i++)
    {
        xxsym_symbol_info r = s->records[i].symbol;
        if (r.rva != best.rva)
        {
            continue;
        }
        r.displacement = pc >= r.rva ? pc - r.rva : 0;
        st = fn(user, &r);
        if (st == XXSYM_E_END)
        {
            return XXSYM_OK;
        }
        if (st)
        {
            return st;
        }
    }
    return XXSYM_OK;
}

xxsym_status xxsym_s_line(void *state, uint64_t pc, xxsym_line_info *out)
{
    xxsym_s_native *s = state;
    const xxsym_line_info *best = NULL;
    size_t i;
    xxsym_status st = xxsym_s_poll(s);
    if (st)
    {
        return st;
    }
    if (s->line_status)
    {
        return s->line_status;
    }
    i = s->line_index ? interval_upper(s->line_index, s->line_count, pc) : s->line_count;
    while (i)
    {
        const xxsym_line_info *p;
        --i;
        if (s->line_index && s->line_index[i].prefix_end <= pc)
        {
            break;
        }
        p = &s->lines[s->line_index ? s->line_index[i].index : i];
        if (pc >= p->range.start_rva && pc < p->range.end_rva &&
            (!best || p->range.start_rva > best->range.start_rva ||
             (s->source == XXSYM_SOURCE_PDB && p->range.start_rva == best->range.start_rva && p < best)))
        {
            best = p;
        }
    }
    if (!best)
    {
        return XXSYM_E_NOT_FOUND;
    }
    *out = *best;
    return XXSYM_OK;
}

xxsym_status xxsym_s_enum_lines(void *state, const xxsym_query_filter *f, xxsym_line_fn fn, void *user)
{
    xxsym_s_native *s = state;
    size_t i;
    size_t n = 0;
    size_t limit = f && f->limit ? f->limit : s->options.max_records;
    if (limit > s->options.max_records)
    {
        limit = s->options.max_records;
    }
    if (s->line_status)
    {
        return s->line_status;
    }
    for (i = 0; i < s->line_count; i++)
    {
        const xxsym_line_info *p = &s->lines[i];
        xxsym_status st = xxsym_s_poll(s);
        if (!st && f && f->cancel && f->cancel(f->user))
        {
            st = XXSYM_E_CANCELLED;
        }
        if (st)
        {
            return st;
        }
        if (f && ((f->has_range && (p->range.end_rva <= f->range.start_rva || p->range.start_rva >= f->range.end_rva)) ||
                  (f->pattern && !xxsym_s_match(p->file, f->pattern, f->match_flags))))
        {
            continue;
        }
        if (n++ >= limit)
        {
            return f && f->limit && f->limit < s->options.max_records ? XXSYM_OK : XXSYM_E_LIMIT;
        }
        st = fn(user, p);
        if (st == XXSYM_E_END)
        {
            return XXSYM_OK;
        }
        if (st)
        {
            return st;
        }
    }
    return XXSYM_OK;
}

static bool line_path_match(const char *path, const char *file, uint32_t flags)
{
    size_t a = strlen(path);
    size_t b = strlen(file);
    if ((flags & XXSYM_LINE_PATH_SUFFIX) && a > b)
    {
        if (path[a - b - 1] != '/' && path[a - b - 1] != '\\')
        {
            return false;
        }
        path += a - b;
    }
    while (*path && *file)
    {
        unsigned x = (unsigned char)*path++;
        unsigned y = (unsigned char)*file++;
        if (x == '\\')
        {
            x = '/';
        }
        if (y == '\\')
        {
            y = '/';
        }
        if (fold(x, (flags & XXSYM_LINE_PATH_NOCASE) != 0) != fold(y, (flags & XXSYM_LINE_PATH_NOCASE) != 0))
        {
            return false;
        }
    }
    return !*path && !*file;
}

xxsym_status xxsym_s_line_addrs(void *state, const char *file, uint32_t line, uint32_t flags, xxsym_line_fn fn, void *user)
{
    xxsym_s_native *s = state;
    size_t i;
    size_t found = 0;
    uint32_t target = line;
    if (s->line_status)
    {
        return s->line_status;
    }
    if (flags & XXSYM_LINE_SNAP_NEXT)
    {
        target = UINT32_MAX;
        for (i = 0; i < s->line_count; i++)
        {
            const char *path = s->lines[i].file ? s->lines[i].file : "";
            if (s->lines[i].line >= line && s->lines[i].line < target &&
                line_path_match(path, file, flags))
            {
                target = s->lines[i].line;
            }
        }
    }
    for (i = 0; i < s->line_count; i++)
    {
        const xxsym_line_info *p = &s->lines[i];
        const char *path = p->file ? p->file : "";
        xxsym_status st;
        if (p->line != target)
        {
            continue;
        }
        if (!line_path_match(path, file, flags))
        {
            continue;
        }
        st = xxsym_s_poll(s);
        if (st)
        {
            return st;
        }
        found++;
        st = fn(user, p);
        if (st == XXSYM_E_END)
        {
            return XXSYM_OK;
        }
        if (st)
        {
            return st;
        }
    }
    return found ? XXSYM_OK : XXSYM_E_NOT_FOUND;
}

/* Exclusive upper bound of every address xxsym_s_contains accepts for r. */
static uint64_t next_line_limit(const xxsym_s_record *r)
{
    uint64_t limit = 0;
    size_t j;
    if (r->non_address || (r->symbol.kind & XXSYM_SYM_CONSTANT))
    {
        return 0;
    }
    if (r->symbol.kind & (XXSYM_SYM_FUNCTION | XXSYM_SYM_THUNK))
    {
        if (!r->function.range_count)
        {
            return r->symbol.rva < UINT64_MAX ? r->symbol.rva + 1 : UINT64_MAX;
        }
        for (j = 0; j < r->function.range_count; j++)
        {
            if (r->function.ranges[j].end_rva > limit)
            {
                limit = r->function.ranges[j].end_rva;
            }
        }
        return limit;
    }
    if (r->symbol.size)
    {
        return r->symbol.rva + r->symbol.size;
    }
    return r->section_end;
}

xxsym_status xxsym_s_next(void *state, uint64_t pc, xxsym_line_info *out)
{
    xxsym_s_native *s = state;
    const xxsym_line_info *best = NULL;
    size_t i;
    xxsym_line_info current;
    xxsym_symbol_info symbol;
    xxsym_s_record *function = NULL;
    xxsym_status st = xxsym_s_line(s, pc, &current);
    if (st)
    {
        return st;
    }
    st = xxsym_s_resolve_address(s, pc, NULL, &symbol);
    if ((st == XXSYM_OK || st == XXSYM_E_AMBIGUOUS) && (symbol.kind & XXSYM_SYM_FUNCTION))
    {
        function = &s->records[XXSYM_ID_LOCAL(symbol.id) - 1];
    }
    /* line_index is ordered by (start, array position), so the first
     * qualifying entry after pc is the line with the lowest start and, among
     * equal starts, the earliest in array order. */
    {
        uint64_t limit = UINT64_MAX;
        if (function)
        {
            limit = next_line_limit(function);
        }
        for (i = xxsym_s_line_upper(s, pc); i < s->line_count; i++)
        {
            const xxsym_line_info *p = &s->lines[s->line_index[i].index];
            if (p->range.start_rva >= limit)
            {
                break;
            }
            if (function && !xxsym_s_contains(function, p->range.start_rva))
            {
                continue;
            }
            if (p->is_statement && !p->is_hidden)
            {
                best = p;
                break;
            }
        }
    }
    if (!best)
    {
        return XXSYM_E_NOT_FOUND;
    }
    if (best->range.start_rva > current.range.end_rva)
    {
        uint64_t reach = current.range.end_rva;
        size_t pass;
        /* Every line starting at or before the initial reach is absorbed;
         * its furthest end is the prefix maximum. Continue from there. */
        pass = xxsym_s_line_upper(s, reach);
        if (pass && s->line_index[pass - 1].prefix_end > reach)
        {
            reach = s->line_index[pass - 1].prefix_end;
        }
        for (; pass < s->line_count && reach < best->range.start_rva; pass++)
        {
            const xxsym_line_info *line = &s->lines[s->line_index ? s->line_index[pass].index : pass];
            if (line->range.start_rva > reach)
            {
                break;
            }
            if (line->range.end_rva > reach)
            {
                reach = line->range.end_rva;
            }
        }
        if (reach < best->range.start_rva)
        {
            return XXSYM_E_NOT_FOUND;
        }
    }
    *out = *best;
    return XXSYM_OK;
}

xxsym_status xxsym_s_func_ranges(void *state, xxsym_symbol_id id, xxsym_func_info *out)
{
    xxsym_s_native *s = state;
    uint64_t n = XXSYM_ID_LOCAL(id);
    if (XXSYM_ID_SOURCE(id) != s->source || !n || n > s->count)
    {
        return XXSYM_E_NOT_FOUND;
    }
    *out = s->records[n - 1].function;
    return XXSYM_OK;
}

xxsym_status xxsym_s_func_id(void *state, xxsym_symbol_id id, xxsym_func_info *out)
{
    xxsym_s_native *s = state;
    uint64_t n = XXSYM_ID_LOCAL(id);
    xxsym_s_record *r;
    xxsym_status st;
    if (XXSYM_ID_SOURCE(id) == s->source && n > s->count && s->frame_view)
    {
        /* Not a record: an inline instance id, answered by its frame view. */
        return xxsym_s_frame_func(state, id, out);
    }
    if (XXSYM_ID_SOURCE(id) != s->source || !n || n > s->count)
    {
        return XXSYM_E_NOT_FOUND;
    }
    r = &s->records[n - 1];
    if (!(r->symbol.kind & (XXSYM_SYM_FUNCTION | XXSYM_SYM_THUNK)))
    {
        return XXSYM_E_NOT_FOUND;
    }
    if (!r->details && s->build_function)
    {
        st = s->build_function(s, r);
        if (st)
        {
            return st;
        }
        r->details = true;
    }
    r->function.symbol = r->symbol;
    *out = r->function;
    return XXSYM_OK;
}

xxsym_status xxsym_s_func_at(void *state, uint64_t pc, xxsym_func_info *out)
{
    xxsym_query_filter f = {0};
    xxsym_symbol_info r;
    xxsym_status st;
    xxsym_status result;
    f.struct_size = sizeof(f);
    f.kind_mask = XXSYM_SYM_FUNCTION | XXSYM_SYM_THUNK;
    st = xxsym_s_resolve_address(state, pc, &f, &r);
    if (st != XXSYM_OK && st != XXSYM_E_AMBIGUOUS)
    {
        return st;
    }
    result = xxsym_s_func_id(state, r.id, out);
    return result ? result : st;
}

static bool inline_line_equal(const xxsym_line_info *a, const xxsym_line_info *b)
{
    return a->file == b->file && a->line == b->line && a->line_end == b->line_end &&
           a->column == b->column && a->column_end == b->column_end &&
           a->range.start_rva == b->range.start_rva && a->range.end_rva == b->range.end_rva &&
           a->start_va == b->start_va && a->end_va == b->end_va && a->discriminator == b->discriminator &&
           a->checksum_kind == b->checksum_kind && a->checksum == b->checksum && a->checksum_size == b->checksum_size &&
           a->is_statement == b->is_statement && a->is_prologue_end == b->is_prologue_end &&
           a->is_epilogue_begin == b->is_epilogue_begin && a->is_hidden == b->is_hidden;
}

static bool inline_equal(const xxsym_inline_stack *a, const xxsym_inline_stack *b)
{
    size_t i;
    if (a->count != b->count)
    {
        return false;
    }
    for (i = 0; i < a->count; i++)
    {
        const xxsym_inline_frame *x = &a->frames[i];
        const xxsym_inline_frame *y = &b->frames[i];
        if (x->symbol_id != y->symbol_id || x->function_name != y->function_name || x->inlined != y->inlined ||
            !inline_line_equal(&x->line, &y->line) || !inline_line_equal(&x->call_line, &y->call_line))
        {
            return false;
        }
    }
    return true;
}

/* Intern complete answers, not query PCs. Each answer changes only at an
 * input symbol/line/inline-range boundary. Thus storage is bounded by the
 * loaded records and ranges, even if every byte is queried, and every handed
 * out array remains immutable until module release. Hash collisions compare
 * complete frames; temporary frames never accumulate in the module arena. */
xxsym_status xxsym_s_inlines(void *state, uint64_t pc, xxsym_inline_stack *out)
{
    xxsym_s_native *s = state;
    xxsym_s_inline_cache *cache;
    xxsym_inline_frame *frame;
    xxsym_symbol_info sym;
    xxsym_status st;
    uint64_t hash = UINT64_C(14695981039346656037);
    size_t i;
    xxsym_s_inline_cache *bucket;
    st = xxsym_s_poll(s);
    if (st)
    {
        return st;
    }
    xx_arena_reset(&s->inline_scratch);
    if (s->build_inline)
    {
        st = s->build_inline(s, pc, out);
        if (st)
        {
            return st;
        }
        goto cache_result;
    }
    st = xxsym_s_resolve_address(s, pc, NULL, &sym);
    if (st != XXSYM_OK && st != XXSYM_E_AMBIGUOUS)
    {
        return st;
    }
    frame = (xxsym_inline_frame *)xx_arena_alloc(&s->inline_scratch, sizeof(*frame));
    if (!frame)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    memset(frame, 0, sizeof(*frame));
    frame->symbol_id = sym.id;
    frame->function_name = sym.name;
    (void)xxsym_s_line(s, pc, &frame->line);
    out->struct_size = sizeof(*out);
    out->frames = frame;
    out->count = 1;
cache_result:
    for (i = 0; i < out->count; i++)
    {
        const xxsym_inline_frame *f = &out->frames[i];
        hash = (hash ^ f->symbol_id) * UINT64_C(1099511628211);
        hash = (hash ^ f->line.line ^ ((uint64_t)f->line.column << 32)) * UINT64_C(1099511628211);
        hash = (hash ^ f->line.range.start_rva ^ f->line.range.end_rva) * UINT64_C(1099511628211);
        hash = (hash ^ f->call_line.line ^ ((uint64_t)f->call_line.column << 32)) * UINT64_C(1099511628211);
    }
    bucket = xxsym_s_pc_map_find(&s->inline_map, hash);
    for (cache = bucket; cache; cache = cache->next)
    {
        if (inline_equal(&cache->stack, out))
        {
            *out = cache->stack;
            return XXSYM_OK;
        }
    }
    cache = xx_arena_alloc(&s->arena, sizeof(*cache));
    frame = xx_arena_alloc_array(&s->arena, out->count, sizeof(*frame));
    if (!cache || (out->count && !frame))
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    if (out->count)
    {
        memcpy(frame, out->frames, out->count * sizeof(*frame));
    }
    cache->pc = hash;
    cache->stack = *out;
    cache->stack.frames = frame;
    cache->next = bucket;
    st = xxsym_s_pc_map_put(&s->inline_map, hash, cache);
    if (st)
    {
        return st;
    }
    s->inline_cache = cache;
    s->inline_cache_count++;
    *out = cache->stack;
    return XXSYM_OK;
}

void xxsym_s_physical_frame(const xxsym_s_record *record, xxsym_inline_frame_ex *out)
{
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    out->inline_id = record->symbol.id;
    out->symbol_id = record->symbol.id;
    out->function_id = record->symbol.id;
    out->function_name = record->symbol.name;
    out->entry_rva = record->function.entry_rva;
    out->ranges = record->function.ranges;
    out->range_count = record->function.range_count;
}

static int range_order(const void *a, const void *b)
{
    const xxsym_range *x = a;
    const xxsym_range *y = b;
    if (x->start_rva != y->start_rva)
    {
        return x->start_rva < y->start_rva ? -1 : 1;
    }
    return x->end_rva < y->end_rva ? -1 : x->end_rva > y->end_rva;
}

xxsym_status xxsym_s_merge_ranges(xxsym_s_native *s, const xxsym_range *in, size_t count, const xxsym_range **out,
                                  size_t *out_count)
{
    xxsym_range *ranges;
    size_t i;
    size_t n = 0;
    *out = NULL;
    *out_count = 0;
    if (!count)
    {
        return XXSYM_OK;
    }
    ranges = xx_arena_alloc_array(&s->arena, count, sizeof(*ranges));
    if (!ranges)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    memcpy(ranges, in, count * sizeof(*ranges));
    qsort(ranges, count, sizeof(*ranges), range_order);
    for (i = 0; i < count; i++)
    {
        if (ranges[i].end_rva <= ranges[i].start_rva)
        {
            continue;
        }
        if (n && ranges[i].start_rva <= ranges[n - 1].end_rva)
        {
            if (ranges[i].end_rva > ranges[n - 1].end_rva)
            {
                ranges[n - 1].end_rva = ranges[i].end_rva;
            }
            continue;
        }
        ranges[n++] = ranges[i];
    }
    *out = n ? ranges : NULL;
    *out_count = n;
    return XXSYM_OK;
}

xxsym_status xxsym_s_inline_frames(void *state, uint64_t pc, const xxsym_inline_frame_ex **frames, size_t *count)
{
    xxsym_s_native *s = state;
    xxsym_inline_frame_ex *frame;
    xxsym_symbol_info symbol;
    xxsym_status st = xxsym_s_poll(s);
    if (st)
    {
        return st;
    }
    *frames = NULL;
    *count = 0;
    xx_arena_reset(&s->inline_scratch);
    if (s->build_inline_frames)
    {
        return s->build_inline_frames(s, pc, frames, count);
    }
    st = xxsym_s_resolve_address(s, pc, NULL, &symbol);
    if (st != XXSYM_OK && st != XXSYM_E_AMBIGUOUS)
    {
        return st;
    }
    frame = (xxsym_inline_frame_ex *)xx_arena_alloc(&s->inline_scratch, sizeof(*frame));
    if (!frame)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    xxsym_s_physical_frame(&s->records[XXSYM_ID_LOCAL(symbol.id) - 1], frame);
    frame->function_name = symbol.name;
    (void)xxsym_s_line(s, pc, &frame->line);
    *frames = frame;
    *count = 1;
    return XXSYM_OK;
}

xxsym_status xxsym_s_inline_by_id(void *state, xxsym_symbol_id id, xxsym_inline_frame_ex *out)
{
    xxsym_s_native *s = state;
    xxsym_status st = xxsym_s_poll(s);
    if (st)
    {
        return st;
    }
    if (XXSYM_ID_SOURCE(id) != s->source || !s->inline_by_id)
    {
        return XXSYM_E_NOT_FOUND;
    }
    return s->inline_by_id(s, id, out);
}

xxsym_status xxsym_s_frame_func(void *state, xxsym_symbol_id id, xxsym_func_info *out)
{
    xxsym_s_native *s = state;
    const xxsym_func_info *view;
    xxsym_status st = xxsym_s_poll(s);
    if (st)
    {
        return st;
    }
    if (XXSYM_ID_SOURCE(id) != s->source)
    {
        return XXSYM_E_NOT_FOUND;
    }
    view = xxsym_s_pc_map_find(&s->frame_views, XXSYM_ID_LOCAL(id));
    if (view)
    {
        *out = *view;
        return XXSYM_OK;
    }
    if (s->frame_view)
    {
        return s->frame_view(s, id, out);
    }
    /* A provider without frame ownership has one frame per function. */
    return XXSYM_ID_LOCAL(id) && XXSYM_ID_LOCAL(id) <= s->count ? xxsym_s_func_id(state, id, out) : XXSYM_E_NOT_FOUND;
}

xxsym_status xxsym_s_frame_view(xxsym_s_native *s, const xxsym_s_record *physical, xxsym_symbol_id id, uint32_t frame,
                                const xxsym_func_info *header, xxsym_func_info *out)
{
    const xxsym_func_info *full = &physical->function;
    xxsym_func_info *view = xxsym_s_pc_map_find(&s->frame_views, XXSYM_ID_LOCAL(id));
    xxsym_variable *variables = NULL;
    xxsym_scope *scopes;
    uint32_t *map = NULL;
    uint32_t parameter = 0;
    size_t variable_count = 0;
    size_t scope_count = 1;
    size_t i;
    xxsym_status st;
    if (view)
    {
        *out = *view;
        return XXSYM_OK;
    }
    view = xx_arena_alloc(&s->arena, sizeof(*view));
    if (!view)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    *view = *header;
    view->variables = NULL;
    view->variable_count = 0;
    if (physical->var_frame && physical->scope_frame && physical->scope_root)
    {
        for (i = 0; i < full->variable_count; i++)
        {
            variable_count += physical->var_frame[i] == frame;
        }
        for (i = 0; i < full->scope_count; i++)
        {
            scope_count += physical->scope_frame[i] == frame && !physical->scope_root[i];
        }
        if (full->scope_count)
        {
            map = xx_mem_calloc(full->scope_count, sizeof(*map));
        }
        if (variable_count)
        {
            variables = xx_arena_alloc_array(&s->arena, variable_count, sizeof(*variables));
        }
        if ((full->scope_count && !map) || (variable_count && !variables))
        {
            xx_mem_free(map);
            return XXSYM_E_OUT_OF_MEMORY;
        }
    }
    else if (header->symbol.id == physical->symbol.id)
    {
        /* No ownership data: the function is its only frame. */
        *out = *header;
        return XXSYM_OK;
    }
    scopes = xx_arena_alloc_array(&s->arena, scope_count, sizeof(*scopes));
    if (!scopes)
    {
        xx_mem_free(map);
        return XXSYM_E_OUT_OF_MEMORY;
    }
    memset(scopes, 0, scope_count * sizeof(*scopes));
    scopes[0].parent_index = UINT32_MAX;
    scopes[0].ranges = header->ranges;
    scopes[0].range_count = header->range_count;
    scope_count = 1;
    for (i = 0; map && i < full->scope_count; i++)
    {
        uint32_t parent = full->scopes[i].parent_index;
        if (physical->scope_frame[i] != frame || physical->scope_root[i])
        {
            continue;
        }
        parent = parent < i && physical->scope_frame[parent] == frame ? map[parent] : 0;
        scopes[scope_count] = full->scopes[i];
        scopes[scope_count].parent_index = parent;
        scopes[scope_count].depth = scopes[parent].depth + 1;
        map[i] = (uint32_t)scope_count++;
    }
    variable_count = 0;
    for (i = 0; map && i < full->variable_count; i++)
    {
        xxsym_variable *v;
        if (physical->var_frame[i] != frame)
        {
            continue;
        }
        v = &variables[variable_count++];
        *v = full->variables[i];
        v->scope_index = v->scope_index < full->scope_count && physical->scope_frame[v->scope_index] == frame
                             ? map[v->scope_index] : 0;
        if (v->kind == XXSYM_VAR_PARAM)
        {
            v->parameter_index = parameter++;
        }
    }
    xx_mem_free(map);
    view->variables = variables;
    view->variable_count = variable_count;
    view->scopes = scopes;
    view->scope_count = scope_count;
    st = xxsym_s_pc_map_put(&s->frame_views, XXSYM_ID_LOCAL(id), view);
    if (st)
    {
        return st;
    }
    *out = *view;
    return XXSYM_OK;
}

/* Private bridge until the frozen public API can expose symbol locations. */
xxsym_status xxsym_s_symbol_location(void *state, xxsym_symbol_id id, xxsym_loc_list *out)
{
    xxsym_s_native *s = state;
    uint64_t index = XXSYM_ID_LOCAL(id);
    if (!out || XXSYM_ID_SOURCE(id) != s->source || !index || index > s->count)
    {
        return XXSYM_E_NOT_FOUND;
    }
    if (!s->records[index - 1].has_value_location)
    {
        return XXSYM_E_NOT_FOUND;
    }
    out->items = &s->records[index - 1].value_location;
    out->count = 1;
    return XXSYM_OK;
}

xxsym_status xxsym_s_db(void *state, const xxsym_ctype_db **out)
{
    xxsym_s_native *s = state;
    xxsym_status st = xxsym_s_poll(s);
    if (st)
    {
        return st;
    }
    if (!s->types)
    {
        if (!s->build_types)
        {
            return XXSYM_E_NOT_IMPLEMENTED;
        }
        st = s->build_types(s);
        if (st)
        {
            return st;
        }
    }
    *out = s->types;
    return XXSYM_OK;
}

xxsym_status xxsym_s_type(void *state, xxsym_type_id id, const xxsym_ctype_type **out)
{
    xxsym_s_native *s = state;
    const xxsym_ctype_db *db;
    xxsym_status st;
    if (XXSYM_ID_SOURCE(id) != s->source || XXSYM_ID_LOCAL(id) > UINT32_MAX)
    {
        return XXSYM_E_NOT_FOUND;
    }
    st = xxsym_s_db(s, &db);
    if (st)
    {
        return st;
    }
    *out = xxsym_ctype_find(db, (uint32_t)XXSYM_ID_LOCAL(id));
    return *out && (*out)->is_valid ? XXSYM_OK : XXSYM_E_NOT_FOUND;
}

xxsym_status xxsym_s_unwrap(void *state, xxsym_type_id id, xxsym_type_id *out)
{
    size_t i;
    for (i = 0; i < 256; i++)
    {
        const xxsym_ctype_type *t;
        xxsym_status st = xxsym_s_type(state, id, &t);
        if (st)
        {
            return st;
        }
        if (t->is_forward_ref && t->definition && t->definition != t->id)
        {
            id = XXSYM_MAKE_ID(XXSYM_ID_SOURCE(id), t->definition);
        }
        else if (t->kind == XXSYM_CTYPE_MODIFIER)
        {
            id = XXSYM_MAKE_ID(XXSYM_ID_SOURCE(id), t->element);
        }
        else
        {
            *out = id;
            return XXSYM_OK;
        }
    }
    return XXSYM_E_LIMIT;
}

xxsym_status xxsym_s_size(void *state, xxsym_type_id id, uint64_t *out)
{
    size_t depth;
    for (depth = 0; depth < 256; depth++)
    {
        const xxsym_ctype_type *t;
        xxsym_status st = xxsym_s_unwrap(state, id, &id);
        if (st)
        {
            return st;
        }
        st = xxsym_s_type(state, id, &t);
        if (st)
        {
            return st;
        }
        if (t->kind == XXSYM_CTYPE_ENUM || t->kind == XXSYM_CTYPE_BITFIELD)
        {
            id = XXSYM_MAKE_ID(XXSYM_ID_SOURCE(id), t->element);
            continue;
        }
        *out = t->pointer_size ? t->pointer_size : t->size;
        return XXSYM_OK;
    }
    return XXSYM_E_LIMIT;
}

static xxsym_status type_text(xxsym_s_native *s, uint32_t id, const char *name, char *buf, size_t cap, unsigned depth)
{
    static const char *const primitive[] = {
        "unsigned char",  "void",   "bool",          "char",     "signed char",  "unsigned char", "short",
        "unsigned short", "long",   "unsigned long", "int",      "unsigned int", "long long",     "unsigned long long",
        "float",          "double", "wchar_t",       "char16_t", "char32_t"};
    const xxsym_ctype_type *t = xxsym_ctype_find(s->types, id);
    char inner[2048];
    char declarator[2048];
    int n;
    xxsym_status st;
    const char *base;
    if (depth > 64)
    {
        return XXSYM_E_LIMIT;
    }
    if (!t || !t->is_valid)
    {
        return XXSYM_E_NOT_FOUND;
    }
    if (!name)
    {
        name = "";
    }
    if (t->name && *t->name)
    {
        base = t->name;
    }
    else if (t->kind == XXSYM_CTYPE_PRIMITIVE)
    {
        base = t->c_spelling ? t->c_spelling : primitive[t->primitive <= XXSYM_CTYPE_PRIM_CHAR32 ? t->primitive : 0];
    }
    else
    {
        switch (t->kind)
        {
        case XXSYM_CTYPE_MODIFIER:
            st = type_text(s, t->element, name, inner, sizeof(inner), depth + 1);
            if (st)
            {
                return st;
            }
            n = snprintf(buf, cap, "%s%s%s", t->is_const ? "const " : "", t->is_volatile ? "volatile " : "", inner);
            break;
        case XXSYM_CTYPE_POINTER:
        case XXSYM_CTYPE_LVALUE_REFERENCE:
        case XXSYM_CTYPE_RVALUE_REFERENCE:
        {
            const xxsym_ctype_type *element = xxsym_ctype_find(s->types, t->element);
            const char *op = t->kind == XXSYM_CTYPE_POINTER ? "*" : t->kind == XXSYM_CTYPE_LVALUE_REFERENCE ? "&" : "&&";
            bool paren = element && (element->kind == XXSYM_CTYPE_ARRAY || element->kind == XXSYM_CTYPE_FUNCTION ||
                                     element->kind == XXSYM_CTYPE_MEMBER_FUNCTION);
            n = snprintf(declarator, sizeof(declarator), "%s%s%s%s%s%s", paren ? "(" : "", op, t->is_const ? " const " : "",
                         t->is_volatile ? " volatile " : "", name, paren ? ")" : "");
            if (n < 0 || (size_t)n >= sizeof(declarator))
            {
                return XXSYM_E_LIMIT;
            }
            return type_text(s, t->element, declarator, buf, cap, depth + 1);
        }
        case XXSYM_CTYPE_ARRAY:
        {
            uint64_t count = t->element_count;
            uint64_t stride = t->stride;
            if (!count && t->size)
            {
                if (!stride)
                {
                    st = xxsym_s_size(s, XXSYM_MAKE_ID(s->source, t->element), &stride);
                    if (st)
                    {
                        return st;
                    }
                }
                if (stride && t->size % stride == 0)
                {
                    count = t->size / stride;
                }
            }
            n = count ? snprintf(declarator, sizeof(declarator), "%s[%llu]", name, (unsigned long long)count)
                      : snprintf(declarator, sizeof(declarator), "%s[]", name);
            if (n < 0 || (size_t)n >= sizeof(declarator))
            {
                return XXSYM_E_LIMIT;
            }
            return type_text(s, t->element, declarator, buf, cap, depth + 1);
        }
        case XXSYM_CTYPE_FUNCTION:
        case XXSYM_CTYPE_MEMBER_FUNCTION:
        {
            size_t i;
            size_t at;
            const char *cc = t->calling_convention == XXSYM_CTYPE_CALL_STDCALL      ? "__stdcall "
                             : t->calling_convention == XXSYM_CTYPE_CALL_FASTCALL   ? "__fastcall "
                             : t->calling_convention == XXSYM_CTYPE_CALL_THISCALL   ? "__thiscall "
                             : t->calling_convention == XXSYM_CTYPE_CALL_VECTORCALL ? "__vectorcall "
                                                                                    : "";
            n = snprintf(declarator, sizeof(declarator), "%s%s(", cc, name);
            if (n < 0 || (size_t)n >= sizeof(declarator))
            {
                return XXSYM_E_LIMIT;
            }
            at = (size_t)n;
            if (t->arg_count > 128)
            {
                return XXSYM_E_LIMIT;
            }
            for (i = 0; i < t->arg_count; i++)
            {
                st = type_text(s, t->args[i], "", inner, sizeof(inner), depth + 1);
                if (st)
                {
                    return st;
                }
                n = snprintf(declarator + at, sizeof(declarator) - at, "%s%s", i ? ", " : "", inner);
                if (n < 0 || (size_t)n >= sizeof(declarator) - at)
                {
                    return XXSYM_E_LIMIT;
                }
                at += (size_t)n;
            }
            n = snprintf(declarator + at, sizeof(declarator) - at, "%s)",
                         t->variadic                             ? (t->arg_count ? ", ..." : "...")
                         : !t->arg_count && !t->args_unspecified ? "void"
                                                                 : "");
            if (n < 0 || (size_t)n >= sizeof(declarator) - at)
            {
                return XXSYM_E_LIMIT;
            }
            return type_text(s, t->element, declarator, buf, cap, depth + 1);
        }
        default:
            st = type_text(s, t->element, name, buf, cap, depth + 1);
            return st;
        }
        return n < 0 || (size_t)n >= cap ? XXSYM_E_LIMIT : XXSYM_OK;
    }
    n = snprintf(buf, cap, "%s%s%s", base, *name ? " " : "", name);
    return n < 0 || (size_t)n >= cap ? XXSYM_E_LIMIT : XXSYM_OK;
}

xxsym_status xxsym_s_format(void *state, xxsym_type_id id, const char *name, char **out)
{
    xxsym_s_native *s = state;
    const xxsym_ctype_type *t;
    char text[2048];
    size_t a;
    xxsym_status st = xxsym_s_type(s, id, &t);
    (void)t;
    if (st)
    {
        return st;
    }
    st = type_text(s, (uint32_t)XXSYM_ID_LOCAL(id), name, text, sizeof(text), 0);
    if (st)
    {
        return st;
    }
    a = strlen(text);
    *out = (char *)xx_mem_alloc(a + 1);
    if (!*out)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    memcpy(*out, text, a + 1);
    return XXSYM_OK;
}

/* Pure: no image access, so it stays with the shared native store. */
xxsym_calling_convention xxsym_s_mips_cc(const xxsym_s_native *s)
{
    if (s->info.machine != XXSYM_MACHINE_MIPS32 && s->info.machine != XXSYM_MACHINE_MIPS64)
    {
        return XXSYM_CC_UNKNOWN;
    }
    if (s->mips_cc != XXSYM_CC_UNKNOWN)
    {
        return s->mips_cc;
    }
    /* PE/PDB MIPS follows the o32 convention; ELF always sets mips_cc. */
    return s->info.machine == XXSYM_MACHINE_MIPS32 ? XXSYM_CC_MIPS_O32
           : s->info.address_size == 8           ? XXSYM_CC_MIPS_N64
                                                 : XXSYM_CC_MIPS_N32;
}
