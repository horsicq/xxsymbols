/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Query latency harness for debugger-style workloads (Windows, QPC).
 *
 *   query_perf addrs <input> <address-file> <count>
 *       Opens the module once and writes deterministic query inputs:
 *       random code addresses (90% inside random functions, 10% anywhere in
 *       the image), sequential addresses (every byte of consecutive functions)
 *       and, for Portable PDB, real (method token, IL offset) pairs.
 *   query_perf run <input> <op> <pattern> <address-file> <dump-file|->
 *       Opens the module (timed), runs one operation over one input pattern
 *       and prints one CSV row. The first query after open is reported
 *       separately because it pays for lazy indexes. Each (op, pattern) runs
 *       in a fresh process, so no run is warmed by another and the peak
 *       working set is open + that operation only.
 *
 * Every answer is serialized to the dump (outside the timed region) so a
 * before/after pair of dumps can be compared byte for byte. */
#include "xxsymbols/xxsym_unwind.h"
#include <windows.h>
#include <psapi.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MAX_INPUTS 200000u
#define MAX_RECORDS 256u
#define MAX_WRITES 512u

typedef enum perf_op
{
    OP_RESOLVE,
    OP_LINE,
    OP_INLINE,
    OP_FUNC,
    OP_NEXT,
    OP_UNWIND_INFO,
    OP_UNWIND_STEP,
    OP_ENUM_RANGE,
    OP_ENUM_ALL,
    OP_IL_LINE,
    OP_COUNT
} perf_op;

static const char *const g_op_names[OP_COUNT] = {"resolve_address", "addr_to_line", "inline_stack", "func_at", "next_step_line",
                                                 "unwind_info",     "unwind_step",  "enum_range",   "enum_all", "il_addr_to_line"};

typedef struct perf_input
{
    uint64_t a;
    uint64_t b;
} perf_input;

typedef struct record_buffer
{
    xxsym_symbol_info records[MAX_RECORDS];
    size_t count;
    size_t total;
    uint64_t hash;
} record_buffer;

typedef struct register_write
{
    xxsym_reg_desc reg;
    size_t size;
    uint8_t bytes[64];
} register_write;

typedef struct register_writes
{
    register_write items[MAX_WRITES];
    size_t count;
} register_writes;

typedef struct function_range
{
    uint64_t start;
    uint64_t size;
} function_range;

typedef struct function_list
{
    function_range *items;
    size_t count;
    size_t capacity;
} function_list;

typedef struct il_point
{
    uint32_t token;
    uint32_t offset;
    uint32_t end_offset;
} il_point;

typedef struct il_list
{
    il_point *items;
    size_t count;
    size_t capacity;
    uint32_t token;
} il_list;

/* ---------- serialization ---------- */

static void string_field(FILE *f, const char *s)
{
    size_t n = s ? strlen(s) : 0;
    fprintf(f, "%zu:", n);
    if (n)
    {
        fwrite(s, 1, n, f);
    }
    fputc(' ', f);
}

static void bytes_field(FILE *f, const uint8_t *bytes, size_t count)
{
    size_t i;
    fprintf(f, "%zu:", count);
    for (i = 0; bytes && i < count; ++i)
    {
        fprintf(f, "%02x", bytes[i]);
    }
    fputc(' ', f);
}

static void symbol_field(FILE *f, const xxsym_symbol_info *s)
{
    fprintf(f, "%u %u %u %u %" PRIx64 " %" PRIx64 " %" PRIx64 " %" PRIx64 " %" PRIx64 " %" PRIx64 " %zu ", s->struct_size, s->kind, s->flags,
            (unsigned)s->source, s->id, s->type_id, s->rva, s->va, s->size, s->displacement, s->alias_count);
    string_field(f, s->name);
    string_field(f, s->raw_name);
    string_field(f, s->qualified_name);
    string_field(f, s->demangled_name);
    string_field(f, s->module_name);
}

static void line_field(FILE *f, const xxsym_line_info *l)
{
    fprintf(f, "%u ", l->struct_size);
    string_field(f, l->file);
    fprintf(f, "%u %u %u %u %" PRIx64 " %" PRIx64 " %" PRIx64 " %" PRIx64 " %u %u %u %u %u %u ", l->line, l->line_end, l->column, l->column_end,
            l->range.start_rva, l->range.end_rva, l->start_va, l->end_va, l->discriminator, l->checksum_kind, (unsigned)l->is_statement,
            (unsigned)l->is_prologue_end, (unsigned)l->is_epilogue_begin, (unsigned)l->is_hidden);
    bytes_field(f, l->checksum, l->checksum_size);
}

static void reg_field(FILE *f, xxsym_reg_desc reg)
{
    fprintf(f, "%u.%u.%u ", (unsigned)reg.reg, (unsigned)reg.bit_offset, (unsigned)reg.bit_width);
}

static void location_field(FILE *f, const xxsym_location *location, unsigned depth)
{
    size_t i;
    fprintf(f, "L%u %u ", location->struct_size, (unsigned)location->kind);
    reg_field(f, location->reg);
    fprintf(f, "%" PRId64 " %" PRIx64 " %u %u %u %u ", location->offset, location->address_rva, (unsigned)location->address_size,
            (unsigned)location->big_endian, (unsigned)location->stack_value, location->il_slot);
    bytes_field(f, location->bytes, location->byte_count);
    fprintf(f, "%zu ", location->piece_count);
    for (i = 0; location->pieces && i < location->piece_count; ++i)
    {
        const xxsym_location_piece *piece = &location->pieces[i];
        fprintf(f, "%" PRIu64 " %" PRIu64 " %" PRIu64 " %u ", piece->destination_bit_offset, piece->source_bit_offset, piece->bit_size,
                (unsigned)(piece->location != NULL));
        if (piece->location && depth < 16)
        {
            location_field(f, piece->location, depth + 1);
        }
    }
}

static void locations_field(FILE *f, const xxsym_loc_list *list)
{
    size_t i;
    fprintf(f, "%zu ", list->count);
    for (i = 0; list->items && i < list->count; ++i)
    {
        const xxsym_loc_range *item = &list->items[i];
        fprintf(f, "%u %" PRIx64 " %" PRIx64 " ", (unsigned)item->has_range, item->range.start_rva, item->range.end_rva);
        location_field(f, &item->location, 0);
    }
}

static void function_field(FILE *f, const xxsym_func_info *func)
{
    size_t i;
    size_t j;
    symbol_field(f, &func->symbol);
    fprintf(f, "%u %u %zu %" PRIx64 " %" PRIx64 " %" PRIx64 " %u %u %u %" PRIu64 " %" PRIu64 " %" PRIu64 " %u %" PRIx64 " ", func->struct_size,
            func->flags, func->range_count, func->entry_rva, func->prologue_end_rva, func->epilogue_start_rva, (unsigned)func->has_prologue_end,
            (unsigned)func->has_epilogue_start, (unsigned)func->has_frame, func->frame_size, func->saved_regs_size, func->params_size,
            (unsigned)func->calling_convention, func->return_type_id);
    for (i = 0; func->ranges && i < func->range_count; ++i)
    {
        fprintf(f, "%" PRIx64 "-%" PRIx64 " ", func->ranges[i].start_rva, func->ranges[i].end_rva);
    }
    locations_field(f, &func->frame_base);
    locations_field(f, &func->parameter_base);
    fprintf(f, "S%zu ", func->scope_count);
    for (i = 0; func->scopes && i < func->scope_count; ++i)
    {
        const xxsym_scope *scope = &func->scopes[i];
        fprintf(f, "%u %u %zu ", scope->parent_index, scope->depth, scope->range_count);
        for (j = 0; scope->ranges && j < scope->range_count; ++j)
        {
            fprintf(f, "%" PRIx64 "-%" PRIx64 " ", scope->ranges[j].start_rva, scope->ranges[j].end_rva);
        }
    }
    fprintf(f, "V%zu ", func->variable_count);
    for (i = 0; func->variables && i < func->variable_count; ++i)
    {
        const xxsym_variable *v = &func->variables[i];
        fprintf(f, "%" PRIx64 " %" PRIx64 " %u %u %u %u %u %u ", v->id, v->type_id, (unsigned)v->kind, v->parameter_index, v->scope_index,
                (unsigned)v->is_this, (unsigned)v->is_artificial, (unsigned)v->is_home_copy);
        string_field(f, v->name);
        locations_field(f, &v->locations);
    }
}

static void unwind_field(FILE *f, const xxsym_unwind_info *u)
{
    size_t i;
    fprintf(f, "%u %u %" PRIx64 " %" PRIx64 " %u ", u->struct_size, (unsigned)u->kind, u->range.start_rva, u->range.end_rva, (unsigned)u->machine);
    reg_field(f, u->cfa_register);
    reg_field(f, u->return_register);
    fprintf(f, "%" PRId64 " ", u->cfa_offset);
    bytes_field(f, u->cfa_expression, u->cfa_expression_size);
    fprintf(f, "R%zu ", u->rule_count);
    for (i = 0; u->rules && i < u->rule_count; ++i)
    {
        const xxsym_unwind_rule *r = &u->rules[i];
        reg_field(f, r->target);
        reg_field(f, r->source);
        fprintf(f, "%u %" PRId64 " ", (unsigned)r->kind, r->offset);
        bytes_field(f, r->expression, r->expression_size);
    }
    bytes_field(f, u->cie, u->cie_size);
    bytes_field(f, u->fde, u->fde_size);
    bytes_field(f, u->unwind_bytes, u->unwind_size);
    fprintf(f, "%" PRIx64 " %" PRIx64 " %" PRIx64 " %u %u %u %u %u %" PRIu64 " %" PRIu64 " %" PRIu64 " %" PRIu64 " %u %u %u %u %u ",
            u->personality_rva, u->lsda_rva, u->handler_rva, (unsigned)u->has_personality, (unsigned)u->has_lsda, (unsigned)u->has_handler,
            (unsigned)u->signal_frame, (unsigned)u->eh_frame, u->locals_size, u->params_size, u->saved_regs_size, u->frame_size,
            u->prologue_size, u->frame_type, (unsigned)u->use_bp, (unsigned)u->chained, (unsigned)u->packed);
    string_field(f, u->frame_program);
}

static void inline_field(FILE *f, const xxsym_inline_stack *stack)
{
    size_t j;
    fprintf(f, "%u %zu ", stack->struct_size, stack->count);
    for (j = 0; stack->frames && j < stack->count; ++j)
    {
        const xxsym_inline_frame *frame = &stack->frames[j];
        fprintf(f, "[%" PRIx64 " %u ", frame->symbol_id, (unsigned)frame->inlined);
        string_field(f, frame->function_name);
        line_field(f, &frame->line);
        line_field(f, &frame->call_line);
        fputs("] ", f);
    }
}

/* ---------- callbacks ---------- */

static uint64_t fnv_bytes(uint64_t hash, const void *data, size_t size)
{
    const uint8_t *p = (const uint8_t *)data;
    size_t i;
    for (i = 0; i < size; ++i)
    {
        hash ^= p[i];
        hash *= UINT64_C(0x100000001b3);
    }
    return hash;
}

static uint64_t fnv_string(uint64_t hash, const char *s)
{
    if (!s)
    {
        return fnv_bytes(hash, "\xff", 1);
    }
    return fnv_bytes(hash, s, strlen(s) + 1);
}

static xxsym_status keep_symbol(void *user, const xxsym_symbol_info *symbol)
{
    record_buffer *buffer = (record_buffer *)user;
    if (buffer->count < MAX_RECORDS)
    {
        buffer->records[buffer->count] = *symbol;
        buffer->count++;
    }
    buffer->total++;
    return XXSYM_OK;
}

static xxsym_status hash_symbol(void *user, const xxsym_symbol_info *symbol)
{
    record_buffer *buffer = (record_buffer *)user;
    uint64_t numbers[8];
    numbers[0] = symbol->kind;
    numbers[1] = symbol->id;
    numbers[2] = symbol->type_id;
    numbers[3] = symbol->rva;
    numbers[4] = symbol->va;
    numbers[5] = symbol->size;
    numbers[6] = symbol->displacement;
    numbers[7] = symbol->alias_count;
    buffer->hash = fnv_bytes(buffer->hash, numbers, sizeof(numbers));
    buffer->hash = fnv_string(buffer->hash, symbol->name);
    buffer->hash = fnv_string(buffer->hash, symbol->raw_name);
    buffer->hash = fnv_string(buffer->hash, symbol->qualified_name);
    buffer->hash = fnv_string(buffer->hash, symbol->demangled_name);
    buffer->total++;
    return XXSYM_OK;
}

static void fill_value(uint64_t seed, void *out, size_t size)
{
    uint8_t *p = (uint8_t *)out;
    size_t i;
    for (i = 0; i < size; ++i)
    {
        uint64_t x = (seed + i) * UINT64_C(0x9e3779b97f4a7c15);
        p[i] = (uint8_t)(x >> 56);
    }
}

static xxsym_status read_reg(void *user, xxsym_reg_desc reg, void *out, size_t size)
{
    uint64_t value = UINT64_C(0x7ff00000) + (uint64_t)reg.reg * 0x40u;
    (void)user;
    memset(out, 0, size);
    if (size >= 8)
    {
        memcpy(out, &value, 8);
    }
    else
    {
        memcpy(out, &value, size);
    }
    return XXSYM_OK;
}

static xxsym_status write_reg(void *user, xxsym_reg_desc reg, const void *data, size_t size)
{
    register_writes *writes = (register_writes *)user;
    register_write *item;
    if (writes->count == MAX_WRITES || size > sizeof(writes->items[0].bytes))
    {
        return XXSYM_E_LIMIT;
    }
    item = &writes->items[writes->count];
    writes->count++;
    item->reg = reg;
    item->size = size;
    memcpy(item->bytes, data, size);
    return XXSYM_OK;
}

static xxsym_status read_mem(void *user, uint64_t address, void *out, size_t size)
{
    (void)user;
    fill_value(address, out, size);
    return XXSYM_OK;
}

/* ---------- input generation ---------- */

static uint64_t next_random(uint64_t *state)
{
    *state = *state * UINT64_C(6364136223846793005) + UINT64_C(1442695040888963407);
    return *state >> 17;
}

static xxsym_status collect_function(void *user, const xxsym_symbol_info *symbol)
{
    function_list *list = (function_list *)user;
    if (list->count == list->capacity)
    {
        size_t capacity = list->capacity ? list->capacity * 2 : 1024;
        function_range *items = (function_range *)realloc(list->items, capacity * sizeof(*items));
        if (!items)
        {
            return XXSYM_E_OUT_OF_MEMORY;
        }
        list->items = items;
        list->capacity = capacity;
    }
    list->items[list->count].start = symbol->rva;
    list->items[list->count].size = symbol->size;
    list->count++;
    return XXSYM_OK;
}

static int compare_functions(const void *a, const void *b)
{
    const function_range *x = (const function_range *)a;
    const function_range *y = (const function_range *)b;
    if (x->start != y->start)
    {
        return x->start < y->start ? -1 : 1;
    }
    if (x->size != y->size)
    {
        return x->size > y->size ? -1 : 1;
    }
    return 0;
}

static xxsym_status collect_point(void *user, const xxsym_il_sequence_point *point)
{
    il_list *list = (il_list *)user;
    if (list->count == list->capacity)
    {
        size_t capacity = list->capacity ? list->capacity * 2 : 1024;
        il_point *items = (il_point *)realloc(list->items, capacity * sizeof(*items));
        if (!items)
        {
            return XXSYM_E_OUT_OF_MEMORY;
        }
        list->items = items;
        list->capacity = capacity;
    }
    list->items[list->count].token = list->token;
    list->items[list->count].offset = point->il_offset;
    list->items[list->count].end_offset = point->end_il_offset;
    list->count++;
    return XXSYM_OK;
}

static int make_inputs(const char *input, const char *path, size_t count)
{
    xxsym_module *module = NULL;
    xxsym_module_info info;
    xxsym_query_filter filter;
    function_list functions;
    il_list points;
    xxsym_il_metadata metadata;
    FILE *out;
    size_t i;
    size_t kept;
    uint64_t state = UINT64_C(0x5eed1234);
    xxsym_status status = xxsym_module_open_file(input, NULL, &module);
    if (status != XXSYM_OK)
    {
        fprintf(stderr, "open failed: %d\n", (int)status);
        return 1;
    }
    memset(&info, 0, sizeof(info));
    xxsym_module_get_info(module, &info);
    memset(&functions, 0, sizeof(functions));
    memset(&points, 0, sizeof(points));
    memset(&filter, 0, sizeof(filter));
    filter.struct_size = sizeof(filter);
    filter.kind_mask = XXSYM_SYM_FUNCTION | XXSYM_SYM_THUNK;
    xxsym_module_enum_symbols(module, &filter, collect_function, &functions);
    if (!functions.count)
    {
        filter.kind_mask = 0;
        xxsym_module_enum_symbols(module, &filter, collect_function, &functions);
    }
    qsort(functions.items, functions.count, sizeof(functions.items[0]), compare_functions);
    kept = 0;
    for (i = 0; i < functions.count; ++i)
    {
        if (kept && functions.items[kept - 1].start == functions.items[i].start)
        {
            continue;
        }
        functions.items[kept] = functions.items[i];
        kept++;
    }
    functions.count = kept;
    memset(&metadata, 0, sizeof(metadata));
    metadata.struct_size = sizeof(metadata);
    if (xxsym_module_il_get_metadata(module, &metadata) == XXSYM_OK)
    {
        for (i = 0; i < metadata.method_count; ++i)
        {
            points.token = metadata.methods[i].method_token;
            xxsym_module_il_enum_sequence_points(module, points.token, collect_point, &points);
        }
    }
    out = fopen(path, "w");
    if (!out)
    {
        xxsym_module_release(module);
        return 1;
    }
    fprintf(out, "# functions %zu il_points %zu image_size %" PRIu64 "\n", functions.count, points.count, info.image_size);
    if (functions.count)
    {
        size_t produced = 0;
        size_t index;
        for (i = 0; i < count; ++i)
        {
            uint64_t pick = next_random(&state);
            uint64_t address;
            if (info.image_size && pick % 10u == 0)
            {
                address = next_random(&state) % info.image_size;
            }
            else
            {
                const function_range *fn = &functions.items[next_random(&state) % functions.count];
                address = fn->start + (fn->size ? next_random(&state) % fn->size : 0);
            }
            fprintf(out, "R %" PRIu64 " 0\n", address);
        }
        index = functions.count / 3;
        while (produced < count)
        {
            const function_range *fn = &functions.items[index % functions.count];
            uint64_t size = fn->size ? fn->size : 1;
            uint64_t offset;
            if (size > 4096)
            {
                size = 4096;
            }
            for (offset = 0; offset < size && produced < count; ++offset)
            {
                fprintf(out, "S %" PRIu64 " 0\n", fn->start + offset);
                produced++;
            }
            index++;
        }
    }
    if (points.count)
    {
        size_t produced = 0;
        size_t index = 0;
        for (i = 0; i < count; ++i)
        {
            const il_point *p = &points.items[next_random(&state) % points.count];
            uint32_t span = p->end_offset > p->offset ? p->end_offset - p->offset : 1;
            fprintf(out, "IR %u %u\n", p->token, p->offset + (uint32_t)(next_random(&state) % span));
        }
        while (produced < count)
        {
            const il_point *p = &points.items[index % points.count];
            uint32_t span = p->end_offset > p->offset ? p->end_offset - p->offset : 1;
            uint32_t offset;
            for (offset = 0; offset < span && produced < count; ++offset)
            {
                fprintf(out, "IS %u %u\n", p->token, p->offset + offset);
                produced++;
            }
            index++;
        }
    }
    fclose(out);
    printf("functions,%zu,il_points,%zu,image_size,%" PRIu64 ",machine,%u,sources,0x%x\n", functions.count, points.count, info.image_size,
           (unsigned)info.machine, info.source_mask);
    free(functions.items);
    free(points.items);
    xxsym_module_release(module);
    return 0;
}

static size_t load_inputs(const char *path, const char *tag, perf_input *inputs, size_t capacity)
{
    FILE *in = fopen(path, "r");
    char line[256];
    size_t count = 0;
    size_t tag_size = strlen(tag);
    if (!in)
    {
        return 0;
    }
    while (count < capacity && fgets(line, sizeof(line), in))
    {
        unsigned long long a;
        unsigned long long b;
        if (strncmp(line, tag, tag_size) != 0 || line[tag_size] != ' ')
        {
            continue;
        }
        if (sscanf(line + tag_size + 1, "%llu %llu", &a, &b) != 2)
        {
            continue;
        }
        inputs[count].a = a;
        inputs[count].b = b;
        count++;
    }
    fclose(in);
    return count;
}

/* ---------- timing ---------- */

static int compare_ticks(const void *a, const void *b)
{
    int64_t x = *(const int64_t *)a;
    int64_t y = *(const int64_t *)b;
    if (x != y)
    {
        return x < y ? -1 : 1;
    }
    return 0;
}

static double to_ns(int64_t ticks, int64_t frequency)
{
    return (double)ticks * 1000000000.0 / (double)frequency;
}

static int find_op(const char *name)
{
    int i;
    for (i = 0; i < OP_COUNT; ++i)
    {
        if (strcmp(name, g_op_names[i]) == 0)
        {
            return i;
        }
    }
    return -1;
}

/* shared: an already opened module (multi mode) whose open time is
 * shared_open_ticks; NULL opens the module here and releases it after. */
static int run(const char *input, const char *op_name, const char *pattern, const char *address_path, const char *dump_path,
               xxsym_module *shared, int64_t shared_open_ticks)
{
    static perf_input inputs[MAX_INPUTS];
    static int64_t ticks[MAX_INPUTS];
    static record_buffer buffer;
    static register_writes writes;
    xxsym_module *module = NULL;
    xxsym_module_info info;
    LARGE_INTEGER frequency;
    LARGE_INTEGER start;
    LARGE_INTEGER stop;
    PROCESS_MEMORY_COUNTERS memory;
    FILE *dump = NULL;
    size_t count;
    size_t i;
    size_t ok = 0;
    int64_t open_ticks;
    int64_t total = 0;
    int op = find_op(op_name);
    xxsym_status status;
    char tag[4];
    if (op < 0)
    {
        fprintf(stderr, "unknown op %s\n", op_name);
        return 2;
    }
    if (op == OP_IL_LINE)
    {
        tag[0] = 'I';
        tag[1] = pattern[0] == 'r' ? 'R' : 'S';
        tag[2] = 0;
    }
    else
    {
        tag[0] = pattern[0] == 'r' ? 'R' : 'S';
        tag[1] = 0;
    }
    if (op == OP_ENUM_ALL)
    {
        count = 5;
        for (i = 0; i < count; ++i)
        {
            inputs[i].a = i;
            inputs[i].b = 0;
        }
    }
    else
    {
        count = load_inputs(address_path, tag, inputs, MAX_INPUTS);
    }
    if (strcmp(dump_path, "-") != 0)
    {
        dump = fopen(dump_path, "wb");
        if (!dump)
        {
            return 2;
        }
    }
    QueryPerformanceFrequency(&frequency);
    if (shared)
    {
        module = shared;
        status = XXSYM_OK;
        open_ticks = shared_open_ticks;
    }
    else
    {
        QueryPerformanceCounter(&start);
        status = xxsym_module_open_file(input, NULL, &module);
        QueryPerformanceCounter(&stop);
        open_ticks = stop.QuadPart - start.QuadPart;
    }
    if (dump)
    {
        fprintf(dump, "open %d\n", (int)status);
    }
    if (status != XXSYM_OK || !count)
    {
        printf("%s,%s,open_status,%d,count,%zu\n", op_name, pattern, (int)status, count);
        if (dump)
        {
            fclose(dump);
        }
        if (module && !shared)
        {
            xxsym_module_release(module);
        }
        return 0;
    }
    memset(&info, 0, sizeof(info));
    xxsym_module_get_info(module, &info);
    for (i = 0; i < count; ++i)
    {
        xxsym_symbol_info sym;
        xxsym_line_info line;
        xxsym_inline_stack stack;
        xxsym_func_info func;
        xxsym_unwind_info unwind;
        xxsym_unwind_context ctx;
        xxsym_unwind_result result;
        xxsym_il_location il;
        xxsym_il_sequence_point point;
        xxsym_query_filter filter;
        uint64_t address = inputs[i].a;
        size_t j;
        memset(&sym, 0, sizeof(sym));
        memset(&line, 0, sizeof(line));
        memset(&stack, 0, sizeof(stack));
        memset(&func, 0, sizeof(func));
        memset(&unwind, 0, sizeof(unwind));
        memset(&ctx, 0, sizeof(ctx));
        memset(&result, 0, sizeof(result));
        memset(&point, 0, sizeof(point));
        memset(&filter, 0, sizeof(filter));
        memset(&il, 0, sizeof(il));
        writes.count = 0;
        buffer.count = 0;
        buffer.total = 0;
        buffer.hash = UINT64_C(0xcbf29ce484222325);
        ctx.struct_size = sizeof(ctx);
        ctx.pc = address + info.load_base;
        ctx.load_base = info.load_base;
        ctx.input.machine = info.machine;
        ctx.input.read = read_reg;
        ctx.output.machine = info.machine;
        ctx.output.write = write_reg;
        ctx.output.user = &writes;
        ctx.read_memory = read_mem;
        filter.struct_size = sizeof(filter);
        if (op == OP_ENUM_RANGE)
        {
            filter.has_range = true;
            filter.range.start_rva = address;
            filter.range.end_rva = address + 0x1000;
            filter.limit = 64;
        }
        il.module = module;
        il.method_token = (uint32_t)inputs[i].a;
        il.il_offset = (uint32_t)inputs[i].b;
        QueryPerformanceCounter(&start);
        switch (op)
        {
        case OP_RESOLVE:
            status = xxsym_module_resolve_address(module, address, NULL, &sym);
            break;
        case OP_LINE:
            status = xxsym_module_addr_to_line(module, address, &line);
            break;
        case OP_INLINE:
            status = xxsym_module_get_inline_stack(module, address, &stack);
            break;
        case OP_FUNC:
            status = xxsym_module_get_func_at(module, address, &func);
            break;
        case OP_NEXT:
            status = xxsym_module_next_step_line(module, address, &line);
            break;
        case OP_UNWIND_INFO:
            status = xxsym_module_get_unwind_info(module, address, &unwind);
            break;
        case OP_UNWIND_STEP:
            status = xxsym_unwind_step(module, &ctx, &result);
            break;
        case OP_ENUM_RANGE:
            status = xxsym_module_enum_symbols(module, &filter, keep_symbol, &buffer);
            break;
        case OP_ENUM_ALL:
            status = xxsym_module_enum_symbols(module, NULL, hash_symbol, &buffer);
            break;
        default:
            status = xxsym_module_il_addr_to_line(&il, &point);
            break;
        }
        QueryPerformanceCounter(&stop);
        ticks[i] = stop.QuadPart - start.QuadPart;
        total += ticks[i];
        if (status == XXSYM_OK || status == XXSYM_E_AMBIGUOUS)
        {
            ok++;
        }
        if (!dump)
        {
            continue;
        }
        fprintf(dump, "%zu %" PRIx64 " %" PRIx64 " st=%d ", i, inputs[i].a, inputs[i].b, (int)status);
        if (op == OP_UNWIND_STEP)
        {
            fprintf(dump, "W%zu ", writes.count);
            for (j = 0; j < writes.count; ++j)
            {
                reg_field(dump, writes.items[j].reg);
                bytes_field(dump, writes.items[j].bytes, writes.items[j].size);
            }
            fprintf(dump, "%u %" PRIx64 " %" PRIx64 " %" PRIx64 " %u %zu ", result.struct_size, result.caller_pc, result.caller_sp, result.cfa,
                    (unsigned)result.signal_frame, result.registers_written);
        }
        if (op == OP_ENUM_RANGE)
        {
            fprintf(dump, "N%zu ", buffer.total);
            for (j = 0; j < buffer.count; ++j)
            {
                symbol_field(dump, &buffer.records[j]);
            }
        }
        if (op == OP_ENUM_ALL)
        {
            fprintf(dump, "N%zu H%016" PRIx64 " ", buffer.total, buffer.hash);
        }
        if (status == XXSYM_OK || status == XXSYM_E_AMBIGUOUS)
        {
            switch (op)
            {
            case OP_RESOLVE:
                symbol_field(dump, &sym);
                break;
            case OP_LINE:
            case OP_NEXT:
                line_field(dump, &line);
                break;
            case OP_INLINE:
                inline_field(dump, &stack);
                break;
            case OP_FUNC:
                function_field(dump, &func);
                break;
            case OP_UNWIND_INFO:
                unwind_field(dump, &unwind);
                break;
            case OP_IL_LINE:
                fprintf(dump, "%u %u %u %u ", point.struct_size, point.method_token, point.il_offset, point.end_il_offset);
                line_field(dump, &point.line);
                break;
            default:
                break;
            }
        }
        fputc('\n', dump);
    }
    memset(&memory, 0, sizeof(memory));
    memory.cb = sizeof(memory);
    GetProcessMemoryInfo(GetCurrentProcess(), &memory, sizeof(memory));
    {
        int64_t first = ticks[0];
        qsort(ticks, count, sizeof(ticks[0]), compare_ticks);
        printf("%s,%s,open_ns,%.0f,first_ns,%.0f,p50_ns,%.0f,p99_ns,%.0f,qps,%.1f,count,%zu,ok,%zu,peak_ws,%zu\n", op_name, pattern,
               to_ns(open_ticks, frequency.QuadPart), to_ns(first, frequency.QuadPart), to_ns(ticks[count / 2], frequency.QuadPart),
               to_ns(ticks[(count * 99) / 100], frequency.QuadPart), total ? (double)count * (double)frequency.QuadPart / (double)total : 0.0,
               count, ok, (size_t)memory.PeakWorkingSetSize);
    }
    if (dump)
    {
        fclose(dump);
    }
    if (!shared)
    {
        xxsym_module_release(module);
    }
    return 0;
}

/* One process, one open, every op and pattern in sequence (warm after the
 * first op); used for timing reps of inputs whose open takes minutes. */
static int multi(const char *input, const char *address_path)
{
    static const char *const patterns[2] = {"random", "sequential"};
    xxsym_module *module = NULL;
    LARGE_INTEGER start;
    LARGE_INTEGER stop;
    xxsym_status status;
    int op;
    int pattern;
    QueryPerformanceCounter(&start);
    status = xxsym_module_open_file(input, NULL, &module);
    QueryPerformanceCounter(&stop);
    if (status != XXSYM_OK)
    {
        printf("open_status,%d\n", (int)status);
        return 0;
    }
    for (op = 0; op < OP_COUNT; ++op)
    {
        for (pattern = 0; pattern < 2; ++pattern)
        {
            if (op == OP_ENUM_ALL && pattern)
            {
                continue;
            }
            run(input, g_op_names[op], op == OP_ENUM_ALL ? "full" : patterns[pattern], address_path, "-", module,
                stop.QuadPart - start.QuadPart);
        }
    }
    xxsym_module_release(module);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 5 && strcmp(argv[1], "addrs") == 0)
    {
        return make_inputs(argv[2], argv[3], (size_t)strtoul(argv[4], NULL, 10));
    }
    if (argc == 7 && strcmp(argv[1], "run") == 0)
    {
        return run(argv[2], argv[3], argv[4], argv[5], argv[6], NULL, 0);
    }
    if (argc == 4 && strcmp(argv[1], "multi") == 0)
    {
        return multi(argv[2], argv[3]);
    }
    fprintf(stderr, "usage: query_perf addrs <input> <address-file> <count>\n"
                    "       query_perf run <input> <op> random|sequential <address-file> <dump|->\n");
    return 2;
}
