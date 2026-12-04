/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Inline sites (S_INLINESITE / S_INLINESITE2) as frames with identity,
 * ranges and their own variables. Included by xxsym_pdb_query.c only. */

/* Local id of one inline site: the function record and the site's index in
 * stream order. The inlinee id of the older frames names the inlined
 * function, not one instance of it. */
#define PDB_ID_SITE UINT64_C(0x20000000000000)
#define PDB_ID_INLINEE UINT64_C(0x40000000000000)
#define PDB_SITE_BITS 20

static xxsym_symbol_id pdb_site_id(const xxsym_s_record *record, size_t site)
{
    uint64_t index = XXSYM_ID_LOCAL(record->symbol.id);
    if (site >= ((size_t)1 << PDB_SITE_BITS) || index >= (UINT64_C(1) << 33))
    {
        return 0;
    }
    return XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, PDB_ID_SITE | (index << PDB_SITE_BITS) | site);
}

static bool pdb_record_proc(pdb_state *s, const xxsym_s_record *record, const pdb_module **module,
                            const xx_ms_pdb_proc_detail **proc)
{
    size_t mi = (size_t)(record->native_id >> 32);
    size_t pi = (size_t)(record->native_id & UINT32_MAX);
    if (record->native_id == UINT64_MAX || mi >= s->module_count || pi >= s->modules[mi].procs.proc_count)
    {
        return false;
    }
    *module = &s->modules[mi];
    *proc = &s->modules[mi].procs.procs[pi];
    return true;
}

static bool pdb_site_decode(pdb_state *s, xxsym_symbol_id id, xxsym_s_record **record, const pdb_module **module,
                            const xx_ms_pdb_proc_detail **proc, size_t *site)
{
    uint64_t local = XXSYM_ID_LOCAL(id);
    uint64_t index;
    if (XXSYM_ID_SOURCE(id) != XXSYM_SOURCE_PDB || local < PDB_ID_SITE || local >= PDB_ID_SITE * 2)
    {
        return false;
    }
    index = (local - PDB_ID_SITE) >> PDB_SITE_BITS;
    *site = (size_t)((local - PDB_ID_SITE) & ((UINT64_C(1) << PDB_SITE_BITS) - 1));
    if (!index || index > s->s.count)
    {
        return false;
    }
    *record = &s->s.records[index - 1];
    return pdb_record_proc(s, *record, module, proc) && *site < (*proc)->inline_count;
}

/* Once per module: inlinee id (LF_FUNC_ID / LF_MFUNC_ID) -> the record of
 * the function's out-of-line copy, when the module has one. */
static xxsym_status pdb_origin_records(pdb_state *s)
{
    size_t i;
    if (s->origin_ready)
    {
        return XXSYM_OK;
    }
    for (i = 0; i < s->s.count; i++)
    {
        const pdb_module *m;
        const xx_ms_pdb_proc_detail *p;
        if (!(s->s.records[i].symbol.kind & XXSYM_SYM_FUNCTION) || !pdb_record_proc(s, &s->s.records[i], &m, &p) ||
            !p->id_index || xxsym_s_pc_map_find(&s->origin_records, p->id_index))
        {
            continue;
        }
        if (xxsym_s_pc_map_put(&s->origin_records, p->id_index, (void *)(uintptr_t)(i + 1)))
        {
            return XXSYM_E_OUT_OF_MEMORY;
        }
    }
    s->origin_ready = true;
    return XXSYM_OK;
}

/* The line of the enclosing frame that the site was inlined at, for pc. */
static xxsym_line_info pdb_site_call_line(const pdb_module *m, const xx_ms_pdb_proc_detail *p,
                                          const xx_ms_pdb_inline_site *site, uint64_t pc, const xxsym_line_info *outer)
{
    xxsym_line_info none = {0};
    size_t j;
    if (site->parent < 0)
    {
        return *outer;
    }
    if ((size_t)site->parent < p->inline_count)
    {
        const xx_ms_pdb_inline_site *parent = &p->inlines[site->parent];
        for (j = 0; j < parent->range_count; j++)
        {
            if (pc >= parent->ranges[j].rva && pc - parent->ranges[j].rva < parent->ranges[j].length)
            {
                return pdb_inline_line(m, parent, &parent->ranges[j]);
            }
        }
    }
    return none;
}

/* The pc-independent description of one inline site, built once and kept
 * for the module lifetime. Its call line is the one at the site's entry. */
static xxsym_status pdb_site_record(pdb_state *s, const xxsym_s_record *record, const pdb_module *m,
                                    const xx_ms_pdb_proc_detail *p, size_t index, const xxsym_inline_frame_ex **out)
{
    const xx_ms_pdb_inline_site *site = &p->inlines[index];
    xxsym_symbol_id id = pdb_site_id(record, index);
    xxsym_inline_frame_ex *f;
    xxsym_range *ranges = NULL;
    xxsym_line_info outer = {0};
    size_t count = 0;
    size_t j;
    bool has_entry = false;
    xxsym_status st;
    *out = NULL;
    if (!id)
    {
        return XXSYM_E_LIMIT;
    }
    f = xxsym_s_pc_map_find(&s->s.inline_records, XXSYM_ID_LOCAL(id));
    if (f)
    {
        *out = f;
        return XXSYM_OK;
    }
    st = pdb_origin_records(s);
    if (st)
    {
        return st;
    }
    if (site->range_count > SIZE_MAX / sizeof(*ranges))
        return XXSYM_E_LIMIT;
    f = xx_arena_alloc(&s->s.arena, sizeof(*f));
    if (site->range_count)
    {
        ranges = xx_mem_alloc(site->range_count * sizeof(*ranges));
    }
    if (!f || (site->range_count && !ranges))
    {
        xx_mem_free(ranges);
        return XXSYM_E_OUT_OF_MEMORY;
    }
    memset(f, 0, sizeof(*f));
    f->struct_size = sizeof(*f);
    f->inlined = true;
    f->depth = (uint32_t)site->depth + 1;
    f->inline_id = id;
    f->symbol_id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, PDB_ID_INLINEE + site->inlinee);
    f->origin_id = f->symbol_id;
    f->function_id = record->symbol.id;
    f->parent_id = site->parent >= 0 ? pdb_site_id(record, (size_t)site->parent) : record->symbol.id;
    f->function_name = site->name;
    {
        size_t origin = (size_t)(uintptr_t)xxsym_s_pc_map_find(&s->origin_records, site->inlinee);
        f->origin_function_id = origin ? s->s.records[origin - 1].symbol.id : 0;
    }
    for (j = 0; j < site->range_count; j++)
    {
        const xx_ms_pdb_inline_range *r = &site->ranges[j];
        if (r->rva == XX_MS_PDB_NO_RVA || !r->length)
        {
            continue;
        }
        if (!has_entry)
        {
            /* The first annotated code range in stream order. */
            f->entry_rva = r->rva;
            has_entry = true;
        }
        ranges[count].start_rva = r->rva;
        ranges[count++].end_rva = r->rva + r->length;
    }
    st = xxsym_s_merge_ranges(&s->s, ranges, count, &f->ranges, &f->range_count);
    xx_mem_free(ranges);
    if (st)
    {
        return st;
    }
    (void)xxsym_s_line(&s->s, f->entry_rva, &outer);
    f->call_line = pdb_site_call_line(m, p, site, f->entry_rva, &outer);
    st = xxsym_s_pc_map_put(&s->s.inline_records, XXSYM_ID_LOCAL(id), f);
    if (st)
    {
        return st;
    }
    *out = f;
    return XXSYM_OK;
}

/* Innermost first, like the plain inline stack; the last frame is the
 * physical function. Frames live in the per-query scratch arena. */
static xxsym_status pdb_inline_frames(xxsym_s_native *native, uint64_t pc, const xxsym_inline_frame_ex **out, size_t *out_count)
{
    pdb_state *s = (pdb_state *)native;
    xxsym_symbol_info symbol;
    xxsym_status st = xxsym_s_resolve_address(native, pc, NULL, &symbol);
    xxsym_s_record *record;
    const pdb_module *m = NULL;
    const xx_ms_pdb_proc_detail *p = NULL;
    xxsym_inline_frame_ex *frames;
    xxsym_line_info outer = {0};
    size_t count = 1;
    size_t used = 0;
    size_t i;
    size_t j;
    int32_t deep = -1;
    int32_t k;
    if (st != XXSYM_OK && st != XXSYM_E_AMBIGUOUS)
    {
        return st;
    }
    record = &native->records[XXSYM_ID_LOCAL(symbol.id) - 1];
    if (record->native_id != UINT64_MAX)
    {
        if (!pdb_record_proc(s, record, &m, &p))
        {
            return XXSYM_E_NOT_FOUND;
        }
        for (i = 0; i < p->inline_count; i++)
        {
            for (j = 0; j < p->inlines[i].range_count; j++)
            {
                const xx_ms_pdb_inline_range *r = &p->inlines[i].ranges[j];
                if (r->rva != XX_MS_PDB_NO_RVA && pc >= r->rva && pc - r->rva < r->length &&
                    (deep < 0 || p->inlines[i].depth > p->inlines[deep].depth))
                {
                    deep = (int32_t)i;
                }
            }
        }
        for (k = deep; k >= 0; k = p->inlines[k].parent)
        {
            if ((size_t)k >= p->inline_count || count > 256)
            {
                return XXSYM_E_BAD_FORMAT;
            }
            count++;
        }
    }
    frames = xx_arena_alloc_array(&native->inline_scratch, count, sizeof(*frames));
    if (!frames)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    memset(frames, 0, count * sizeof(*frames));
    (void)xxsym_s_line(native, pc, &outer);
    while (deep >= 0)
    {
        const xx_ms_pdb_inline_site *site = &p->inlines[deep];
        const xxsym_inline_frame_ex *fixed;
        xxsym_inline_frame_ex *f = &frames[used++];
        st = pdb_site_record(s, record, m, p, (size_t)deep, &fixed);
        if (st)
        {
            return st;
        }
        *f = *fixed;
        for (j = 0; j < site->range_count; j++)
        {
            if (pc >= site->ranges[j].rva && pc - site->ranges[j].rva < site->ranges[j].length)
            {
                f->line = pdb_inline_line(m, site, &site->ranges[j]);
                break;
            }
        }
        f->call_line = pdb_site_call_line(m, p, site, pc, &outer);
        deep = site->parent;
    }
    xxsym_s_physical_frame(record, &frames[used]);
    frames[used].function_name = symbol.name;
    frames[used++].line = outer;
    *out = frames;
    *out_count = used;
    return XXSYM_OK;
}

static xxsym_status pdb_inline_by_id(xxsym_s_native *native, xxsym_symbol_id id, xxsym_inline_frame_ex *out)
{
    pdb_state *s = (pdb_state *)native;
    xxsym_s_record *record;
    const pdb_module *m;
    const xx_ms_pdb_proc_detail *p;
    const xxsym_inline_frame_ex *fixed;
    size_t site;
    xxsym_status st;
    if (!pdb_site_decode(s, id, &record, &m, &p, &site))
    {
        return XXSYM_E_NOT_FOUND;
    }
    st = pdb_site_record(s, record, m, p, site, &fixed);
    if (st)
    {
        return st;
    }
    *out = *fixed;
    return XXSYM_OK;
}


/* Procedure records already retain all sites in stream order, including
 * C1 overflow sites whose parent/depth use the last stored stack frame. */
static xxsym_status pdb_all_inline_instances(xxsym_s_native *native, const xxsym_query_filter *filter,
                                             xxsym_inline_instance_fn callback, void *user)
{
    pdb_state *s = (pdb_state *)native;
    size_t i;
    for (i = 0; i < native->count; i++)
    {
        const xxsym_s_record *r = &native->records[i];
        const pdb_module *m;
        const xx_ms_pdb_proc_detail *p;
        size_t j;
        xxsym_status st = xxsym_s_poll(native);
        if (st)
            return st;
        if (filter && filter->cancel && filter->cancel(filter->user))
            return XXSYM_E_CANCELLED;
        if (!(r->symbol.kind & XXSYM_SYM_FUNCTION) || !pdb_record_proc(s, r, &m, &p))
            continue;
        for (j = 0; j < p->inline_count; j++)
        {
            const xxsym_inline_frame_ex *frame;
            st = xxsym_s_poll(native);
            if (st)
                return st;
            if (filter && filter->cancel && filter->cancel(filter->user))
                return XXSYM_E_CANCELLED;
            st = pdb_site_record(s, r, m, p, j, &frame);
            if (st)
                return st;
            st = callback(user, frame);
            if (st)
                return st;
        }
    }
    return XXSYM_OK;
}

static xxsym_status pdb_inline_origin(xxsym_s_native *native, xxsym_symbol_id id,
                                      xxsym_symbol_id *out, bool *known, bool validate)
{
    pdb_state *s = (pdb_state *)native;
    uint64_t local = XXSYM_ID_LOCAL(id);
    xx_ms_pdb_tpi_info ipi;
    *known = false;
    if (local && local <= native->count)
    {
        const pdb_module *m;
        const xx_ms_pdb_proc_detail *p;
        const xxsym_s_record *r = &native->records[local - 1];
        if (!(r->symbol.kind & XXSYM_SYM_FUNCTION) || !pdb_record_proc(s, r, &m, &p) || !p->id_index)
            return XXSYM_E_NOT_FOUND;
        local = PDB_ID_INLINEE + p->id_index;
        *known = true;
    }
    if (local < PDB_ID_INLINEE || local - PDB_ID_INLINEE > UINT32_MAX || local == PDB_ID_INLINEE)
        return XXSYM_E_NOT_FOUND;
    *out = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, local);
    /* Only unused origins need validation. Read record headers directly:
     * the reader's named-IPI helper would allocate another name and can only
     * return bool, hiding allocation failure as an unknown identity. */
    if (validate && !*known && s->pdb)
    {
        uint32_t wanted = (uint32_t)(local - PDB_ID_INLINEE);
        uint32_t index;
        uint64_t at, end;
        ipi = xx_ms_pdb_get_ipi_info(s->pdb);
        if (!ipi.is_valid || wanted < ipi.type_index_begin || wanted >= ipi.type_index_end)
            return XXSYM_OK;
        at = ipi.header_size;
        end = at + (uint64_t)ipi.type_record_bytes;
        for (index = ipi.type_index_begin; index <= wanted; index++)
        {
            uint8_t bytes[4];
            uint16_t length, kind;
            xxsym_status st = xxsym_s_poll(native);
            if (st)
                return st;
            if (at > end || end - at < 4 || at > INT64_MAX ||
                xx_ms_pdb_read_stream(s->pdb, 4, (int64_t)at, bytes, 4) != 4)
                return XXSYM_E_BAD_FORMAT;
            length = (uint16_t)(bytes[0] | (uint16_t)bytes[1] << 8);
            kind = (uint16_t)(bytes[2] | (uint16_t)bytes[3] << 8);
            if (length < 2 || (uint64_t)length + 2 > end - at)
                return XXSYM_E_BAD_FORMAT;
            if (index == wanted)
                *known = kind == XX_MS_PDB_LF_FUNC_ID || kind == XX_MS_PDB_LF_MFUNC_ID;
            at += (uint64_t)length + 2;
        }
    }
    return XXSYM_OK;
}

/* A frame's own function view: an inline site (its parameters, locals and
 * blocks, evaluated against the physical frame) or a physical function
 * without the variables of the sites inlined into it. */
static xxsym_status pdb_frame_view(xxsym_s_native *native, xxsym_symbol_id id, xxsym_func_info *out)
{
    pdb_state *s = (pdb_state *)native;
    xxsym_s_record *record;
    const pdb_module *m;
    const xx_ms_pdb_proc_detail *p;
    const xxsym_inline_frame_ex *fixed;
    xxsym_func_info header;
    uint64_t local = XXSYM_ID_LOCAL(id);
    size_t site;
    size_t i;
    xxsym_status st;
    if (XXSYM_ID_SOURCE(id) == XXSYM_SOURCE_PDB && local && local <= native->count)
    {
        st = xxsym_s_func_id(native, id, &header);
        if (st)
        {
            return st;
        }
        return xxsym_s_frame_view(native, &native->records[local - 1], id, 0, &header, out);
    }
    if (!pdb_site_decode(s, id, &record, &m, &p, &site))
    {
        return XXSYM_E_NOT_FOUND;
    }
    st = pdb_site_record(s, record, m, p, site, &fixed);
    if (st)
    {
        return st;
    }
    st = xxsym_s_func_id(native, record->symbol.id, &header);
    if (st)
    {
        return st;
    }
    /* Frame, calling convention and both bases stay those of the physical
     * function; identity and extent are the site's. */
    memset(&header.symbol, 0, sizeof(header.symbol));
    header.symbol.struct_size = sizeof(header.symbol);
    header.symbol.kind = XXSYM_SYM_FUNCTION;
    header.symbol.source = XXSYM_SOURCE_PDB;
    header.symbol.id = fixed->inline_id;
    header.symbol.name = fixed->function_name;
    header.symbol.raw_name = fixed->function_name;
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
    header.return_type_id = 0;
    return xxsym_s_frame_view(native, record, id, (uint32_t)site + 1, &header, out);
}
