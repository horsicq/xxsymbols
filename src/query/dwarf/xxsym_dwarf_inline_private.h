/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Inline instances (DW_TAG_inlined_subroutine) as frames with identity,
 * ranges and their own variables, and the unit contexts DWARF expressions
 * need. Included by xxsym_dwarf_query.c only. */

#define DW_ID_INLINE UINT64_C(0x4000000000)
#define DW_ID_ORIGIN UINT64_C(0x2000000000)
#define DW_ID_PART_SHIFT 40

static char dw_ambiguous_context;

bool xxsym_dw_expr_ambiguous(const void *context)
{
    return context == &dw_ambiguous_context;
}

/* ---- unit contexts of expressions ---------------------------------- */

static xxsym_status dw_expr_contexts(dw_state *s)
{
    uint64_t units = xx_dwarf_get_number_of_units(s->dwarf);
    uint64_t i;
    if (s->expr_contexts || !units)
    {
        return XXSYM_OK;
    }
    if (units > UINT32_MAX)
    {
        return XXSYM_E_LIMIT;
    }
    s->expr_contexts = xx_mem_calloc((size_t)units, sizeof(*s->expr_contexts));
    if (!s->expr_contexts)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    for (i = 0; i < units; i++)
    {
        s->expr_contexts[i].state = s;
        s->expr_contexts[i].unit_index = (uint32_t)i;
    }
    s->expr_context_count = (size_t)units;
    return XXSYM_OK;
}

/* Remember which unit these expression bytes belong to. */
static xxsym_status dw_expr_register(dw_state *s, uint32_t unit_index, const uint8_t *bytes)
{
    xxsym_status st;
    void *old;
    if (!bytes)
    {
        return XXSYM_OK;
    }
    st = dw_expr_contexts(s);
    if (st || unit_index >= s->expr_context_count)
    {
        return st;
    }
    old = xxsym_s_pc_map_find(&s->expr_map, (uint64_t)(uintptr_t)bytes);
    if (old && old != &s->expr_contexts[unit_index])
        return xxsym_s_pc_map_put(&s->expr_map, (uint64_t)(uintptr_t)bytes, &dw_ambiguous_context);
    return xxsym_s_pc_map_put(&s->expr_map, (uint64_t)(uintptr_t)bytes, &s->expr_contexts[unit_index]);
}

const void *xxsym_dw_expr_find(void *state, const uint8_t *bytes)
{
    dw_state *s = state;
    dw_state *part;
    void *found;
    if (!s || !bytes)
    {
        return NULL;
    }
    found = xxsym_s_pc_map_find(&s->expr_map, (uint64_t)(uintptr_t)bytes);
    for (part = s->parts; part; part = part->next)
    {
        void *other = xxsym_s_pc_map_find(&part->expr_map, (uint64_t)(uintptr_t)bytes);
        if (found && other && found != other)
            return &dw_ambiguous_context;
        if (other)
            found = other;
    }
    return found;
}

static bool dw_expr_owned(const dw_state *s, const void *context)
{
    uintptr_t at = (uintptr_t)context;
    uintptr_t first = (uintptr_t)s->expr_contexts;
    return s->expr_contexts && at >= first && at < first + s->expr_context_count * sizeof(*s->expr_contexts) &&
           (at - first) % sizeof(*s->expr_contexts) == 0;
}

bool xxsym_dw_expr_owns(void *state, const void *context)
{
    const dw_state *s = state;
    const dw_state *part;
    if (!s || !context)
    {
        return false;
    }
    if (dw_expr_owned(s, context))
    {
        return true;
    }
    for (part = s->parts; part; part = part->next)
    {
        if (dw_expr_owned(part, context))
        {
            return true;
        }
    }
    return false;
}

void xxsym_dw_expr_unit(const void *context, uint64_t *unit_offset, uint32_t *version, uint8_t *offset_size,
                        uint8_t *address_size)
{
    const dw_expr_context *c = context;
    const xx_dwarf_unit *u = c ? xx_dwarf_get_unit(c->state->dwarf, c->unit_index) : NULL;
    if (unit_offset)
    {
        *unit_offset = u ? u->offset : 0;
    }
    if (version)
    {
        *version = u ? u->version : 0;
    }
    if (offset_size)
    {
        *offset_size = u && u->offset_size ? u->offset_size : 4;
    }
    if (address_size)
    {
        *address_size = u ? u->address_size : 0;
    }
}

xxsym_status xxsym_dw_expr_base_type(const void *context, uint64_t offset, uint32_t *byte_size, uint32_t *encoding)
{
    const dw_expr_context *c = context;
    dw_state *s;
    const xx_dwarf_unit *u;
    const xx_dwarf_die *d;
    const xx_dwarf_attribute *size;
    const xx_dwarf_attribute *kind;
    if (!c || !byte_size || !encoding)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    s = c->state;
    u = xx_dwarf_get_unit(s->dwarf, c->unit_index);
    if (!u || offset > UINT64_MAX - u->offset)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    d = xx_dwarf_find_die_at_offset(s->dwarf, u->section, u->offset + offset);
    if (!d || d->unit_index != c->unit_index || d->tag != XX_DW_TAG_BASE_TYPE)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    size = xx_dwarf_find_die_attribute(s->dwarf, d, XX_DW_AT_BYTE_SIZE);
    kind = xx_dwarf_find_die_attribute(s->dwarf, d, XX_DW_AT_ENCODING);
    if (!size || !kind || size->unsigned_value > UINT32_MAX || kind->unsigned_value > UINT32_MAX)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    *byte_size = (uint32_t)size->unsigned_value;
    *encoding = (uint32_t)kind->unsigned_value;
    return XXSYM_OK;
}

xxsym_status xxsym_dw_expr_address(const void *context, uint64_t index, uint64_t *address)
{
    const dw_expr_context *c = context;
    dw_address lookup;
    if (!c || !address)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    lookup.state = c->state;
    lookup.unit = xx_dwarf_get_unit(c->state->dwarf, c->unit_index);
    lookup.unresolved = false;
    if (!lookup.unit || !lookup.unit->address_size)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if (!dw_addr(&lookup, index, address))
    {
        return lookup.unresolved ? XXSYM_E_UNAVAILABLE : XXSYM_E_BAD_FORMAT;
    }
    return XXSYM_OK;
}

/* Same selection as the evaluator: the last explicit range holding pc wins,
 * otherwise the last default entry. */
static const xxsym_location *dw_select_location(const xxsym_loc_list *list, uint64_t pc)
{
    const xxsym_location *chosen = NULL;
    const xxsym_location *fallback = NULL;
    size_t i;
    for (i = 0; i < list->count; i++)
    {
        const xxsym_loc_range *r = &list->items[i];
        if (!r->has_range)
        {
            fallback = &r->location;
        }
        else if (pc >= r->range.start_rva && pc < r->range.end_rva)
        {
            chosen = &r->location;
        }
    }
    return chosen ? chosen : fallback;
}

xxsym_status xxsym_dw_expr_call(const void *context, uint64_t offset, bool info_offset, uint64_t pc_rva,
                                xxsym_location *out, const void **out_context)
{
    const dw_expr_context *c = context;
    dw_state *s;
    const xx_dwarf_unit *u;
    const xx_dwarf_die *d;
    const xxsym_location *chosen;
    xxsym_loc_list *list;
    size_t index;
    xxsym_status st;
    if (!c || !out || !out_context)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    *out_context = NULL;
    s = c->state;
    u = xx_dwarf_get_unit(s->dwarf, c->unit_index);
    if (!u || (!info_offset && offset > UINT64_MAX - u->offset))
    {
        return XXSYM_E_BAD_FORMAT;
    }
    d = xx_dwarf_find_die_at_offset(s->dwarf, info_offset ? XX_DWARF_SECTION_INFO : u->section,
                                    info_offset ? offset : u->offset + offset);
    index = dw_index(s, d);
    if (!d || index >= s->die_count)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    /* A location list is decoded once per target DIE and then kept. */
    list = xxsym_s_pc_map_find(&s->call_map, index);
    if (!list)
    {
        list = xx_arena_alloc(&s->s.arena, sizeof(*list));
        if (!list)
        {
            return XXSYM_E_OUT_OF_MEMORY;
        }
        st = dw_locations(s, d, XX_DW_AT_LOCATION, list);
        if (st == XXSYM_OK)
        {
            st = xxsym_s_pc_map_put(&s->call_map, index, list);
        }
        if (st)
        {
            return st;
        }
    }
    chosen = dw_select_location(list, pc_rva);
    if (chosen && chosen->kind == XXSYM_LOC_DWARF_EXPR)
    {
        *out = *chosen;
        if (d->unit_index < s->expr_context_count)
        {
            *out_context = &s->expr_contexts[d->unit_index];
        }
    }
    return XXSYM_OK;
}

void xxsym_dw_expr_stats(void *state, size_t *contexts, size_t *cached)
{
    const dw_state *s = state;
    const dw_state *part;
    *contexts = 0;
    *cached = 0;
    if (!s)
    {
        return;
    }
    *contexts = s->expr_map.count;
    *cached = s->site_map.count + s->call_map.count;
    for (part = s->parts; part; part = part->next)
    {
        *contexts += part->expr_map.count;
        *cached += part->site_map.count + part->call_map.count;
    }
}

/* ---- inline instances ---------------------------------------------- */

static dw_state *dw_part(dw_state *top, uint64_t part)
{
    dw_state *s = top;
    if (part)
    {
        for (s = top->parts; s; s = s->next)
        {
            if (s->id_base == part << DW_ID_PART_SHIFT)
            {
                break;
            }
        }
    }
    return s;
}

static dw_state *dw_record_state(dw_state *top, const xxsym_s_record *record)
{
    return record->owner ? (dw_state *)record->owner : top;
}

/* End of the DIE's subtree: DIEs are stored in pre-order. */
static size_t dw_subtree_end(dw_state *s, size_t die)
{
    const xx_dwarf_die *root = xx_dwarf_get_die(s->dwarf, die);
    size_t end = die + 1;
    while (root && end < s->die_count && xx_dwarf_get_die(s->dwarf, end)->depth > root->depth)
    {
        end++;
    }
    return end;
}

/* Final DIE of an abstract-origin / specification chain, or the DIE itself. */
static const xx_dwarf_die *dw_origin(dw_state *s, const xx_dwarf_die *d)
{
    unsigned depth;
    for (depth = 0; d && depth < 64; depth++)
    {
        const xx_dwarf_attribute *ref = xx_dwarf_find_die_attribute(s->dwarf, d, XX_DW_AT_ABSTRACT_ORIGIN);
        const xx_dwarf_die *next;
        if (!ref)
        {
            ref = xx_dwarf_find_die_attribute(s->dwarf, d, XX_DW_AT_SPECIFICATION);
        }
        if (!ref || ref->kind != XX_DWARF_VALUE_REFERENCE)
        {
            break;
        }
        next = xx_dwarf_find_die_at_offset(s->dwarf, ref->form == XX_DW_FORM_REF_ADDR ? XX_DWARF_SECTION_INFO : d->section,
                                           ref->unsigned_value);
        if (!next || next == d)
        {
            break;
        }
        d = next;
    }
    return d;
}

/* Once per module: function DIE -> record and inlined function -> its
 * out-of-line record. Keys join the owning part with the DIE index. */
static xxsym_status dw_function_maps(dw_state *top)
{
    size_t i;
    if (top->function_maps)
    {
        return XXSYM_OK;
    }
    for (i = 0; i < top->s.count; i++)
    {
        const xxsym_s_record *record = &top->s.records[i];
        dw_state *s = dw_record_state(top, record);
        const xx_dwarf_die *d;
        const xx_dwarf_die *origin;
        xxsym_status st;
        if (!(record->symbol.kind & XXSYM_SYM_FUNCTION) || record->native_id >= s->die_count)
        {
            continue;
        }
        d = xx_dwarf_get_die(s->dwarf, record->native_id);
        if (!d || d->tag != XX_DW_TAG_SUBPROGRAM)
        {
            continue;
        }
        st = xxsym_s_pc_map_put(&top->die_records, s->id_base + record->native_id, (void *)(uintptr_t)(i + 1));
        if (st)
        {
            return st;
        }
        origin = dw_origin(s, d);
        if (origin && dw_index(s, origin) < s->die_count &&
            !xxsym_s_pc_map_find(&top->origin_records, s->id_base + dw_index(s, origin)))
        {
            st = xxsym_s_pc_map_put(&top->origin_records, s->id_base + dw_index(s, origin), (void *)(uintptr_t)(i + 1));
            if (st)
            {
                return st;
            }
        }
    }
    top->function_maps = true;
    return XXSYM_OK;
}

static uint64_t dw_entry_pc(dw_state *s, const xx_dwarf_die *d, const xxsym_range *ranges, size_t count)
{
    const xx_dwarf_attribute *entry = xx_dwarf_find_die_attribute(s->dwarf, d, XX_DW_AT_ENTRY_PC);
    uint64_t base = s->s.info.preferred_base;
    uint64_t fallback = count ? ranges[0].start_rva : 0;
    uint64_t address;
    size_t i;
    if (!entry || (entry->kind != XX_DWARF_VALUE_UNSIGNED && entry->kind != XX_DWARF_VALUE_SIGNED))
    {
        return fallback;
    }
    address = entry->kind == XX_DWARF_VALUE_SIGNED ? (uint64_t)entry->signed_value : entry->unsigned_value;
    if (!dw_address_form(entry->form))
    {
        /* DWARF 5 constant class: an offset from the DIE's own low_pc, or
         * from the unit base address when the DIE has ranges instead. */
        const xx_dwarf_attribute *low = xx_dwarf_find_die_attribute(s->dwarf, d, XX_DW_AT_LOW_PC);
        const xx_dwarf_unit *u = xx_dwarf_get_unit(s->dwarf, d->unit_index);
        uint64_t origin = low && low->kind == XX_DWARF_VALUE_UNSIGNED ? low->unsigned_value : u ? dw_initial_base(s, u) : 0;
        if (address > UINT64_MAX - origin)
        {
            return fallback;
        }
        address += origin;
    }
    if (address < base)
    {
        return fallback;
    }
    address -= base;
    for (i = 0; i < count; i++)
    {
        if (address >= ranges[i].start_rva && address < ranges[i].end_rva)
        {
            return address;
        }
    }
    return fallback;
}

static xxsym_symbol_id dw_inline_id(const dw_state *s, size_t die)
{
    return XXSYM_MAKE_ID(XXSYM_SOURCE_DWARF, s->id_base + DW_ID_INLINE + die);
}

/* The pc-independent description of one inline instance, built once and
 * kept for the module lifetime. physical is the containing function record. */
static xxsym_status dw_inline_record(dw_state *top, dw_state *s, size_t die, const xxsym_s_record *physical,
                                     const xxsym_inline_frame_ex **out)
{
    uint64_t key = s->id_base + DW_ID_INLINE + die;
    xxsym_inline_frame_ex *f = xxsym_s_pc_map_find(&top->s.inline_records, key);
    const xx_dwarf_die *d = xx_dwarf_get_die(s->dwarf, die);
    const xx_dwarf_die *origin;
    const xx_dwarf_die *parent;
    const xxsym_range *ranges;
    size_t count;
    unsigned guard = 0;
    xxsym_status st;
    *out = f;
    if (f)
    {
        return XXSYM_OK;
    }
    if (!d || d->tag != XX_DW_TAG_INLINED_SUBROUTINE)
    {
        return XXSYM_E_NOT_FOUND;
    }
    st = dw_function_maps(top);
    if (st)
    {
        return st;
    }
    st = dw_ranges(s, d, &ranges, &count);
    if (st)
    {
        return st;
    }
    f = xx_arena_alloc(&top->s.arena, sizeof(*f));
    if (!f)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    memset(f, 0, sizeof(*f));
    f->struct_size = sizeof(*f);
    f->inlined = true;
    f->depth = 1;
    f->inline_id = dw_inline_id(s, die);
    f->symbol_id = f->inline_id;
    f->function_id = physical->symbol.id;
    f->parent_id = physical->symbol.id;
    f->function_name = dw_name(s, d, false);
    st = xxsym_s_merge_ranges(&top->s, ranges, count, &f->ranges, &f->range_count);
    if (st)
    {
        return st;
    }
    f->entry_rva = dw_entry_pc(s, d, f->ranges, f->range_count);
    origin = dw_origin(s, d);
    if (origin && origin != d && dw_index(s, origin) < s->die_count)
    {
        uint64_t origin_key = s->id_base + dw_index(s, origin);
        f->origin_id = XXSYM_MAKE_ID(XXSYM_SOURCE_DWARF, s->id_base + DW_ID_ORIGIN + dw_index(s, origin));
        f->origin_function_id =
            XXSYM_MAKE_ID(XXSYM_SOURCE_DWARF, (uint64_t)(uintptr_t)xxsym_s_pc_map_find(&top->origin_records, origin_key));
        if (!XXSYM_ID_LOCAL(f->origin_function_id))
        {
            f->origin_function_id = 0;
        }
    }
    for (parent = xx_dwarf_get_die_parent(s->dwarf, d); parent && parent->tag != XX_DW_TAG_SUBPROGRAM && guard++ < 256;
         parent = xx_dwarf_get_die_parent(s->dwarf, parent))
    {
        if (parent->tag == XX_DW_TAG_INLINED_SUBROUTINE)
        {
            if (f->depth == 1)
            {
                f->parent_id = dw_inline_id(s, dw_index(s, parent));
            }
            f->depth++;
        }
    }
    f->call_line.struct_size = sizeof(f->call_line);
    f->call_line.file = dw_call_file(s, d, dw_uint(s, d, XX_DW_AT_CALL_FILE, 0));
    f->call_line.line = (uint32_t)dw_uint(s, d, XX_DW_AT_CALL_LINE, 0);
    f->call_line.column = (uint32_t)dw_uint(s, d, XX_DW_AT_CALL_COLUMN, 0);
    st = xxsym_s_pc_map_put(&top->s.inline_records, key, f);
    if (st)
    {
        return st;
    }
    *out = f;
    return XXSYM_OK;
}

/* Innermost first, like the plain inline stack; the last frame is the
 * physical function. Frames live in the per-query scratch arena. */
static xxsym_status dw_inline_frames(xxsym_s_native *native, uint64_t pc, const xxsym_inline_frame_ex **out, size_t *out_count)
{
    dw_state *top = (dw_state *)native;
    dw_state *s;
    xxsym_query_filter filter = {0};
    xxsym_symbol_info symbol;
    xxsym_s_record *record;
    const xx_dwarf_die *deep = NULL;
    const xx_dwarf_die *d;
    xxsym_inline_frame_ex *frames;
    xxsym_line_info executing = {0};
    size_t count = 1;
    size_t used = 0;
    xxsym_status st;
    filter.struct_size = sizeof(filter);
    filter.kind_mask = XXSYM_SYM_FUNCTION;
    st = xxsym_s_resolve_address(native, pc, &filter, &symbol);
    if (st != XXSYM_OK && st != XXSYM_E_AMBIGUOUS)
    {
        return st;
    }
    record = &native->records[XXSYM_ID_LOCAL(symbol.id) - 1];
    s = dw_record_state(top, record);
    st = dw_inline_deepest(s, record->native_id, pc, &deep);
    if (st)
    {
        return st;
    }
    for (d = deep; d; d = xx_dwarf_get_die_parent(s->dwarf, d))
    {
        if (d->tag == XX_DW_TAG_INLINED_SUBROUTINE && ++count > 256)
        {
            return XXSYM_E_LIMIT;
        }
    }
    frames = xx_arena_alloc_array(&native->inline_scratch, count, sizeof(*frames));
    if (!frames)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    memset(frames, 0, count * sizeof(*frames));
    (void)xxsym_s_line(native, pc, &executing);
    for (d = deep; d; d = xx_dwarf_get_die_parent(s->dwarf, d))
    {
        const xxsym_inline_frame_ex *fixed;
        if (d->tag != XX_DW_TAG_INLINED_SUBROUTINE)
        {
            continue;
        }
        st = dw_inline_record(top, s, dw_index(s, d), record, &fixed);
        if (st)
        {
            return st;
        }
        frames[used] = *fixed;
        frames[used].line = executing;
        executing = fixed->call_line;
        used++;
    }
    xxsym_s_physical_frame(record, &frames[used]);
    frames[used].function_name = symbol.name;
    frames[used++].line = executing;
    *out = frames;
    *out_count = used;
    return XXSYM_OK;
}

/* Splits a frame id into its part and DIE; false for other ids. */
static bool dw_inline_decode(dw_state *top, xxsym_symbol_id id, dw_state **state, size_t *die)
{
    uint64_t local = XXSYM_ID_LOCAL(id);
    uint64_t rest = local & ((UINT64_C(1) << DW_ID_PART_SHIFT) - 1);
    dw_state *s;
    if (XXSYM_ID_SOURCE(id) != XXSYM_SOURCE_DWARF || rest < DW_ID_INLINE || rest >= DW_ID_INLINE * 2)
    {
        return false;
    }
    s = dw_part(top, local >> DW_ID_PART_SHIFT);
    if (!s || rest - DW_ID_INLINE >= s->die_count)
    {
        return false;
    }
    *state = s;
    *die = (size_t)(rest - DW_ID_INLINE);
    return true;
}

static xxsym_status dw_inline_lookup(dw_state *top, xxsym_symbol_id id, dw_state **state, size_t *die,
                                     xxsym_s_record **physical, const xxsym_inline_frame_ex **out)
{
    const xx_dwarf_die *d;
    const xx_dwarf_die *function;
    unsigned guard = 0;
    size_t index;
    xxsym_status st;
    if (!dw_inline_decode(top, id, state, die))
    {
        return XXSYM_E_NOT_FOUND;
    }
    d = xx_dwarf_get_die((*state)->dwarf, *die);
    if (!d || d->tag != XX_DW_TAG_INLINED_SUBROUTINE)
    {
        return XXSYM_E_NOT_FOUND;
    }
    for (function = xx_dwarf_get_die_parent((*state)->dwarf, d); function && function->tag != XX_DW_TAG_SUBPROGRAM;
         function = xx_dwarf_get_die_parent((*state)->dwarf, function))
    {
        if (guard++ > 256)
        {
            return XXSYM_E_NOT_FOUND;
        }
    }
    if (!function)
    {
        return XXSYM_E_NOT_FOUND;
    }
    st = dw_function_maps(top);
    if (st)
    {
        return st;
    }
    index = (size_t)(uintptr_t)xxsym_s_pc_map_find(&top->die_records, (*state)->id_base + dw_index(*state, function));
    if (!index || index > top->s.count)
    {
        return XXSYM_E_NOT_FOUND;
    }
    *physical = &top->s.records[index - 1];
    return dw_inline_record(top, *state, *die, *physical, out);
}

static xxsym_status dw_inline_by_id(xxsym_s_native *native, xxsym_symbol_id id, xxsym_inline_frame_ex *out)
{
    dw_state *top = (dw_state *)native;
    dw_state *s;
    size_t die;
    xxsym_s_record *physical;
    const xxsym_inline_frame_ex *fixed;
    xxsym_status st = dw_inline_lookup(top, id, &s, &die, &physical, &fixed);
    if (st)
    {
        return st;
    }
    *out = *fixed;
    return XXSYM_OK;
}


/* Walk every non-type unit, including each retained dwo/dwp part. The same
 * lookup as by_id supplies identity, nesting, physical owner and ranges. */
static xxsym_status dw_all_inline_instances(xxsym_s_native *native, const xxsym_query_filter *filter,
                                            xxsym_inline_instance_fn callback, void *user)
{
    dw_state *top = (dw_state *)native;
    dw_state *s;
    for (s = top; s; s = s == top ? top->parts : s->next)
    {
        size_t i;
        for (i = 0; i < s->die_count; i++)
        {
            const xx_dwarf_die *d = xx_dwarf_get_die(s->dwarf, i);
            const xx_dwarf_unit *unit;
            xxsym_inline_frame_ex frame;
            xxsym_status st = xxsym_s_poll(native);
            if (st)
                return st;
            if (filter && filter->cancel && filter->cancel(filter->user))
                return XXSYM_E_CANCELLED;
            if (!d || d->tag != XX_DW_TAG_INLINED_SUBROUTINE)
                continue;
            unit = xx_dwarf_get_unit(s->dwarf, d->unit_index);
            if (!unit || unit->unit_type == 2 || unit->unit_type == 6 || d->section != XX_DWARF_SECTION_INFO)
                continue;
            st = dw_inline_by_id(native, dw_inline_id(s, i), &frame);
            if (st)
                return st;
            st = callback(user, &frame);
            if (st)
                return st;
        }
    }
    return XXSYM_OK;
}

static xxsym_status dw_inline_origin(xxsym_s_native *native, xxsym_symbol_id id,
                                     xxsym_symbol_id *out, bool *known, bool validate)
{
    dw_state *top = (dw_state *)native;
    dw_state *s;
    uint64_t local = XXSYM_ID_LOCAL(id);
    uint64_t rest = local & ((UINT64_C(1) << DW_ID_PART_SHIFT) - 1);
    const xx_dwarf_die *d;
    const xx_dwarf_unit *unit;
    (void)validate;
    *known = false;
    if (local && local <= native->count)
    {
        const xxsym_s_record *r = &native->records[local - 1];
        if (!(r->symbol.kind & XXSYM_SYM_FUNCTION))
            return XXSYM_E_NOT_FOUND;
        s = dw_record_state(top, r);
        d = xx_dwarf_get_die(s->dwarf, r->native_id);
        d = d ? dw_origin(s, d) : NULL;
    }
    else
    {
        s = dw_part(top, local >> DW_ID_PART_SHIFT);
        if (!s || rest < DW_ID_ORIGIN || rest >= DW_ID_INLINE || rest - DW_ID_ORIGIN >= s->die_count)
            return XXSYM_E_NOT_FOUND;
        d = xx_dwarf_get_die(s->dwarf, (size_t)(rest - DW_ID_ORIGIN));
        if (d && dw_origin(s, d) != d)
            return XXSYM_E_NOT_FOUND;
    }
    if (!d || d->tag != XX_DW_TAG_SUBPROGRAM)
        return XXSYM_E_NOT_FOUND;
    unit = xx_dwarf_get_unit(s->dwarf, d->unit_index);
    if (!unit || unit->unit_type == 2 || unit->unit_type == 6 || d->section != XX_DWARF_SECTION_INFO)
        return XXSYM_E_NOT_FOUND;
    *out = XXSYM_MAKE_ID(XXSYM_SOURCE_DWARF, s->id_base + DW_ID_ORIGIN + dw_index(s, d));
    *known = true;
    return XXSYM_OK;
}

/* A frame's own function view: an inline instance (its parameters, locals
 * and lexical blocks, evaluated against the physical frame) or a physical
 * function without the variables of the instances inlined into it. */
static xxsym_status dw_frame_view(xxsym_s_native *native, xxsym_symbol_id id, xxsym_func_info *out)
{
    dw_state *top = (dw_state *)native;
    dw_state *s;
    size_t die;
    xxsym_s_record *physical;
    const xxsym_inline_frame_ex *fixed;
    xxsym_func_info header;
    uint64_t local = XXSYM_ID_LOCAL(id);
    xxsym_status st;
    size_t i;
    if (XXSYM_ID_SOURCE(id) == XXSYM_SOURCE_DWARF && local && local <= native->count)
    {
        physical = &native->records[local - 1];
        st = xxsym_s_func_id(native, id, &header);
        if (st)
        {
            return st;
        }
        if (physical->native_id > UINT32_MAX)
        {
            return XXSYM_E_LIMIT;
        }
        return xxsym_s_frame_view(native, physical, id, (uint32_t)physical->native_id, &header, out);
    }
    st = dw_inline_lookup(top, id, &s, &die, &physical, &fixed);
    if (st)
    {
        return st;
    }
    st = xxsym_s_func_id(native, physical->symbol.id, &header);
    if (st)
    {
        return st;
    }
    /* Frame, calling convention and both bases stay those of the physical
     * function; identity, extent and return type are the instance's. */
    memset(&header.symbol, 0, sizeof(header.symbol));
    header.symbol.struct_size = sizeof(header.symbol);
    header.symbol.kind = XXSYM_SYM_FUNCTION;
    header.symbol.source = XXSYM_SOURCE_DWARF;
    header.symbol.id = fixed->inline_id;
    header.symbol.name = fixed->function_name;
    header.symbol.raw_name = dw_name(s, xx_dwarf_get_die(s->dwarf, die), true);
    header.symbol.qualified_name = fixed->function_name;
    header.symbol.rva = fixed->entry_rva;
    for (i = 0; i < fixed->range_count; i++)
    {
        header.symbol.size += fixed->ranges[i].end_rva - fixed->ranges[i].start_rva;
    }
    header.flags = 0;
    header.ranges = fixed->ranges;
    header.range_count = fixed->range_count;
    header.entry_rva = fixed->entry_rva;
    header.has_prologue_end = false;
    header.prologue_end_rva = 0;
    header.has_epilogue_start = false;
    header.epilogue_start_rva = 0;
    header.return_type_id = dw_type(s, xx_dwarf_get_die(s->dwarf, die));
    return xxsym_s_frame_view(native, physical, id, (uint32_t)die, &header, out);
}

/* ---- call-site parameters (entry values) --------------------------- */

static bool dw_block_register(dw_state *s, const xx_dwarf_attribute *a, uint64_t *number)
{
    const uint8_t *p;
    size_t at = 1;
    if (!a || a->kind != XX_DWARF_VALUE_BLOCK || !a->data_size || a->data_size > SIZE_MAX)
    {
        return false;
    }
    p = xx_dwarf_get_attribute_block(s->dwarf, a);
    if (!p)
    {
        return false;
    }
    if (p[0] >= 0x50 && p[0] <= 0x6f)
    {
        *number = (uint64_t)(p[0] - 0x50);
        return a->data_size == 1;
    }
    return p[0] == 0x90 && xxsym_s_uleb(p, (size_t)a->data_size, &at, number) && at == a->data_size;
}

xxsym_status xxsym_dw_call_site_value(void *state, uint64_t return_rva, uint32_t dwarf_register, const char *callee,
                                      xxsym_location *out, const void **out_context)
{
    dw_state *top = state;
    dw_state *s;
    xxsym_query_filter filter = {0};
    xxsym_symbol_info symbol;
    const xxsym_s_record *record;
    uint64_t base;
    size_t i;
    size_t end;
    xxsym_status st;
    if (!top || !out || !out_context || !return_rva)
    {
        return XXSYM_E_UNAVAILABLE;
    }
    memset(out, 0, sizeof(*out));
    *out_context = NULL;
    filter.struct_size = sizeof(filter);
    filter.kind_mask = XXSYM_SYM_FUNCTION;
    st = xxsym_s_resolve_address(&top->s, return_rva - 1, &filter, &symbol);
    if (st != XXSYM_OK && st != XXSYM_E_AMBIGUOUS)
    {
        return st == XXSYM_E_NOT_FOUND ? XXSYM_E_UNAVAILABLE : st;
    }
    record = &top->s.records[XXSYM_ID_LOCAL(symbol.id) - 1];
    s = dw_record_state(top, record);
    base = s->s.info.preferred_base;
    if (record->native_id >= s->die_count)
    {
        return XXSYM_E_UNAVAILABLE;
    }
    end = dw_subtree_end(s, (size_t)record->native_id);
    for (i = (size_t)record->native_id + 1; i < end; i++)
    {
        const xx_dwarf_die *d = xx_dwarf_get_die(s->dwarf, i);
        const xx_dwarf_attribute *pc;
        const xx_dwarf_attribute *target;
        const xx_dwarf_die *child;
        bool gnu = d->tag == UINT64_C(0x4109);
        if (d->tag != XX_DW_TAG_CALL_SITE && !gnu)
        {
            continue;
        }
        /* DWARF 5 names the return address; the GNU form stores it as low_pc. */
        pc = xx_dwarf_find_die_attribute(s->dwarf, d, XX_DW_AT_CALL_RETURN_PC);
        if (!pc && gnu)
        {
            pc = xx_dwarf_find_die_attribute(s->dwarf, d, XX_DW_AT_LOW_PC);
        }
        if (!pc || pc->kind != XX_DWARF_VALUE_UNSIGNED || pc->unsigned_value < base || pc->unsigned_value - base != return_rva)
        {
            continue;
        }
        st = xxsym_s_poll(&top->s);
        if (st)
        {
            return st;
        }
        target = xx_dwarf_find_die_attribute(s->dwarf, d, XX_DW_AT_CALL_ORIGIN);
        if (!target)
        {
            target = xx_dwarf_find_die_attribute(s->dwarf, d, XX_DW_AT_ABSTRACT_ORIGIN);
        }
        if (target && target->kind == XX_DWARF_VALUE_REFERENCE && callee && *callee)
        {
            const xx_dwarf_die *called = xx_dwarf_find_die_at_offset(
                s->dwarf, target->form == XX_DW_FORM_REF_ADDR ? XX_DWARF_SECTION_INFO : d->section, target->unsigned_value);
            const char *name = called ? dw_name(s, called, true) : "";
            if (*name && strcmp(name, callee))
            {
                /* The frame was not entered by this call (a tail call lies between). */
                return XXSYM_E_UNAVAILABLE;
            }
        }
        for (child = xx_dwarf_get_die_first_child(s->dwarf, d); child; child = xx_dwarf_get_die_next_sibling(s->dwarf, child))
        {
            const xx_dwarf_attribute *value;
            const xx_dwarf_unit *u;
            const uint8_t *bytes;
            xxsym_location *decoded;
            uint64_t number = 0;
            if (child->tag != XX_DW_TAG_CALL_SITE_PARAMETER && child->tag != UINT64_C(0x410a))
            {
                continue;
            }
            if (!dw_block_register(s, xx_dwarf_find_die_attribute(s->dwarf, child, XX_DW_AT_LOCATION), &number) ||
                number != dwarf_register)
            {
                continue;
            }
            value = xx_dwarf_find_die_attribute(s->dwarf, child, XX_DW_AT_CALL_VALUE);
            if (!value)
            {
                value = xx_dwarf_find_die_attribute(s->dwarf, child, UINT64_C(0x2111));
            }
            u = xx_dwarf_get_unit(s->dwarf, child->unit_index);
            if (!value || value->kind != XX_DWARF_VALUE_BLOCK || !value->data_size || value->data_size > SIZE_MAX || !u)
            {
                return XXSYM_E_UNAVAILABLE;
            }
            /* Decoded once per parameter DIE: an indexed address is rewritten
             * into an arena copy, which must not repeat on every evaluation. */
            decoded = xxsym_s_pc_map_find(&s->site_map, dw_index(s, child));
            if (!decoded)
            {
                bytes = xx_dwarf_get_attribute_block(s->dwarf, value);
                if (!bytes)
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                decoded = xx_arena_alloc(&s->s.arena, sizeof(*decoded));
                if (!decoded)
                {
                    return XXSYM_E_OUT_OF_MEMORY;
                }
                st = dw_expression(s, u, child->unit_index, bytes, (size_t)value->data_size, decoded);
                if (st == XXSYM_OK)
                {
                    st = xxsym_s_pc_map_put(&s->site_map, dw_index(s, child), decoded);
                }
                if (st)
                {
                    return st;
                }
            }
            *out = *decoded;
            if (child->unit_index < s->expr_context_count)
            {
                *out_context = &s->expr_contexts[child->unit_index];
            }
            return XXSYM_OK;
        }
        return XXSYM_E_UNAVAILABLE;
    }
    return XXSYM_E_UNAVAILABLE;
}
