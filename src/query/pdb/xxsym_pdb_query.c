/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "../symtab/xxsym_native_private.h"
#include "xxfclib/formats/executable/microsoft_pdb/xx_microsoft_pdb_debug.h"
#include "xxfclib/formats/executable/pe/xx_pe.h"
#include "xxsym_pdb_legacy.h"
#include <string.h>
#include <stdio.h>
bool xxsym_s_pdb_model(xx_ms_pdb *, xxsym_ctype_db *, xxsym_cancel_fn, void *);

typedef struct pdb_module
{
    xx_ms_pdb_module_procs procs;
    xx_ms_pdb_module_lines lines;
    uint8_t *raw;
    size_t raw_size;
    xx_ms_pdb_module header;
} pdb_module;

typedef struct pdb_state
{
    xxsym_s_native s;
    xx_ms_pdb *pdb;
    xx_ms_pdb_names *names;
    xx_ms_pdb_addr_map *map;
    xx_io_device *pdb_device;
    xxsym_input_image *pdb_image; /* shared companion backing pdb_device */
    xxsym_ctype_db model;
    pdb_module *modules;
    size_t module_count;
    xx_ms_pdb_module_list module_headers;
    xx_ms_pdb_section_header_list sections;
    uint64_t next_variable_id;
    xxsym_s_pc_map origin_records; /* inlinee id -> out-of-line record index + 1 */
    bool origin_ready;
} pdb_state;
static bool pdb_site_decode(pdb_state *, xxsym_symbol_id, xxsym_s_record **, const pdb_module **,
                            const xx_ms_pdb_proc_detail **, size_t *);

static xxsym_status pdb_types(xxsym_s_native *native)
{
    pdb_state *s = (pdb_state *)native;
    if (!xx_ms_pdb_load_types(s->pdb))
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if ((uint64_t)xx_ms_pdb_get_type_index_end(s->pdb) - xx_ms_pdb_get_type_index_begin(s->pdb) > native->options.max_records)
    {
        return XXSYM_E_LIMIT;
    }
    if (!xxsym_s_pdb_model(s->pdb, &s->model, native->options.cancel, native->options.user))
    {
        return xxsym_s_poll(native) == XXSYM_E_CANCELLED ? XXSYM_E_CANCELLED : XXSYM_E_OUT_OF_MEMORY;
    }
    native->types = &s->model;
    return XXSYM_OK;
}

static xxsym_location pdb_location(xxsym_location_kind kind)
{
    xxsym_location l = {0};
    l.struct_size = sizeof(l);
    l.kind = kind;
    return l;
}

static xxsym_reg_desc pdb_frame_register(xxsym_machine m, uint16_t code)
{
    xxsym_reg_desc r = {0};
    r.bit_width = m == XXSYM_MACHINE_X86 || m == XXSYM_MACHINE_ARM32 ? 32 : 64;
    if (m == XXSYM_MACHINE_X64)
    {
        r.reg = code == 1 ? XXSYM_REG_X86_RSP : code == 2 ? XXSYM_REG_X86_RBP : code == 3 ? XXSYM_REG_X86_R13 : XXSYM_REG_NONE;
    }
    else if (m == XXSYM_MACHINE_X86)
    {
        r.reg = code == 2 ? XXSYM_REG_X86_RBP : code == 3 ? XXSYM_REG_X86_RBX : XXSYM_REG_NONE;
    }
    else if (m == XXSYM_MACHINE_ARM64)
    {
        r.reg = code == 1 ? XXSYM_REG_ARM64_SP : code == 2 ? XXSYM_REG_ARM64_X29 : XXSYM_REG_NONE;
    }
    else if (m == XXSYM_MACHINE_ARM32)
    {
        r.reg = code == 1 ? XXSYM_REG_ARM32_R13 : code == 2 ? XXSYM_REG_ARM32_R11 : XXSYM_REG_NONE;
    }
    return r;
}

static xxsym_status pdb_procedure_frame_location(const pdb_state *s, const xx_ms_pdb_proc_detail *procedure,
                                                 bool parameter, xxsym_loc_range *out)
{
    uint16_t code;
    size_t i;
    xxsym_status status;
    memset(out, 0, sizeof(*out));
    out->location = pdb_location(XXSYM_LOC_REGISTER);
    if (!procedure->has_frame)
    {
        /* S_BPREL32 is explicitly relative to the architectural BP. Older
         * producers can emit it without an S_FRAMEPROC record. */
        if (s->s.info.machine != XXSYM_MACHINE_X86 && s->s.info.machine != XXSYM_MACHINE_X64)
            return XXSYM_E_UNAVAILABLE;
        for (i = 0; i < procedure->local_count; ++i)
            if (procedure->locals[i].location == XX_MS_PDB_LOC_BPREL)
            {
                out->location.reg.reg = XXSYM_REG_X86_RBP;
                out->location.reg.bit_width = s->s.info.machine == XXSYM_MACHINE_X86 ? 32 : 64;
                return XXSYM_OK;
            }
        return XXSYM_E_UNAVAILABLE;
    }
    code = parameter ? procedure->frame_param_base_reg : procedure->frame_local_base_reg;
    /* xxfclib already decoded x86/x64 selectors to CodeView numbers. ARM
     * retains selectors in frame_flags and has zero decoded register fields. */
    if (s->s.info.machine == XXSYM_MACHINE_X64 || s->s.info.machine == XXSYM_MACHINE_X86)
    {
        status = xxsym_reg_from_codeview(s->s.info.machine, code, &out->location.reg);
        if (status != XXSYM_OK)
            return status;
    }
    else
        out->location.reg = pdb_frame_register(s->s.info.machine,
            (uint16_t)((procedure->frame_flags >> (parameter ? 16 : 14)) & 3));
    return out->location.reg.reg ? XXSYM_OK : XXSYM_E_UNAVAILABLE;
}
xxsym_status xxsym_s_pdb_frame_location(void *state, xxsym_symbol_id id, bool parameter, xxsym_loc_range *out)
{
    pdb_state *s = state;
    uint64_t index = XXSYM_ID_LOCAL(id), native_id;
    size_t module_index, procedure_index;
    const xx_ms_pdb_proc_detail *procedure;
    if (out && XXSYM_ID_SOURCE(id) == XXSYM_SOURCE_PDB && index > s->s.count)
    {
        /* An inline site lives in its physical function's frame. */
        xxsym_s_record *record;
        const pdb_module *module;
        size_t site;
        if (!pdb_site_decode(s, id, &record, &module, &procedure, &site))
            return XXSYM_E_UNAVAILABLE;
        return pdb_procedure_frame_location(s, procedure, parameter, out);
    }
    if (!out || XXSYM_ID_SOURCE(id) != XXSYM_SOURCE_PDB || !index || index > s->s.count)
        return XXSYM_E_UNAVAILABLE;
    native_id = s->s.records[index - 1].native_id;
    module_index = (size_t)(native_id >> 32);
    procedure_index = (size_t)(native_id & UINT32_MAX);
    if (module_index >= s->module_count || procedure_index >= s->modules[module_index].procs.proc_count)
        return XXSYM_E_UNAVAILABLE;
    procedure = &s->modules[module_index].procs.procs[procedure_index];
    return pdb_procedure_frame_location(s, procedure, parameter, out);
}

static xxsym_status pdb_single_location(pdb_state *s, xxsym_loc_list *list, xxsym_location location)
{
    xxsym_loc_range *r = xx_arena_alloc(&s->s.arena, sizeof(*r));
    if (!r)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    memset(r, 0, sizeof(*r));
    r->location = location;
    list->items = r;
    list->count = 1;
    return XXSYM_OK;
}

static xxsym_status pdb_local_location(pdb_state *s, const xx_ms_pdb_local *src, xxsym_loc_list *list)
{
    xxsym_location loc = pdb_location(XXSYM_LOC_UNAVAILABLE);
    xxsym_status st;
    size_t i;
    xxsym_loc_range *ranges;
    switch (src->location)
    {
    case XX_MS_PDB_LOC_REGREL:
    case XX_MS_PDB_LOC_REGISTER:
        loc.kind = src->location == XX_MS_PDB_LOC_REGISTER ? XXSYM_LOC_REGISTER : XXSYM_LOC_REG_REL;
        if (xxsym_reg_from_codeview(s->s.info.machine, src->reg, &loc.reg))
        {
            loc.kind = XXSYM_LOC_UNAVAILABLE;
        }
        loc.offset = src->offset;
        break;
    case XX_MS_PDB_LOC_BPREL:
        loc.kind = XXSYM_LOC_FRAME_REL;
        loc.offset = src->offset;
        break;
    case XX_MS_PDB_LOC_STATIC:
        if (src->rva != XX_MS_PDB_NO_RVA)
        {
            loc.kind = XXSYM_LOC_ADDRESS;
            loc.address_rva = src->rva;
        }
        break;
    case XX_MS_PDB_LOC_CONSTANT:
    {
        uint8_t *bytes = xx_arena_alloc(&s->s.arena, 8);
        unsigned j;
        if (!bytes)
        {
            return XXSYM_E_OUT_OF_MEMORY;
        }
        for (j = 0; j < 8; j++)
        {
            bytes[j] = (uint8_t)((uint64_t)src->value >> (j * 8));
        }
        loc.kind = XXSYM_LOC_CONSTANT;
        loc.bytes = bytes;
        loc.byte_count = 8;
        break;
    }
    default:
        break;
    }
    if (src->location != XX_MS_PDB_LOC_LOCAL)
    {
        return pdb_single_location(s, list, loc);
    }
    if (src->range_count > s->s.options.max_records)
    {
        return XXSYM_E_LIMIT;
    }
    ranges = src->range_count ? xx_arena_alloc_array(&s->s.arena, src->range_count, sizeof(*ranges)) : NULL;
    if (src->range_count && !ranges)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    for (i = 0; i < src->range_count; i++)
    {
        const xx_ms_pdb_def_range *r = &src->ranges[i];
        memset(&ranges[i], 0, sizeof(ranges[i]));
        loc = pdb_location(XXSYM_LOC_UNAVAILABLE);
        if (r->kind == 0x1141)
        {
            loc.kind = XXSYM_LOC_REGISTER;
        }
        else if (r->kind == 0x1142 || r->kind == 0x1144)
        {
            loc.kind = XXSYM_LOC_FRAME_REL;
        }
        else if (r->kind == 0x1145)
        {
            loc.kind = XXSYM_LOC_REG_REL;
        }
        if (loc.kind == XXSYM_LOC_REGISTER || loc.kind == XXSYM_LOC_REG_REL)
        {
            st = xxsym_reg_from_codeview(s->s.info.machine, r->reg, &loc.reg);
            if (st)
            {
                loc.kind = XXSYM_LOC_UNAVAILABLE;
            }
        }
        loc.offset = r->offset;
        ranges[i].location = loc;
        ranges[i].has_range = r->rva_start != XX_MS_PDB_NO_RVA;
        ranges[i].range.start_rva = ranges[i].has_range ? r->rva_start : 0;
        ranges[i].range.end_rva = ranges[i].has_range ? r->rva_start + r->length : 0;
    }
    list->items = ranges;
    list->count = src->range_count;
    return XXSYM_OK;
}

/* Recover the gap records that the legacy public reader deliberately omits.
 * Explicit UNAVAILABLE ranges override the live range and its full-scope
 * default. No decoder or legacy ripping behavior is changed. */
static xxsym_status pdb_raw_locations(pdb_state *s, const pdb_module *m, const xx_ms_pdb_proc_detail *proc, xxsym_variable *vars,
                                      const uint32_t *var_map, xxsym_scope *scopes, size_t *scope_count, uint32_t *var_site,
                                      uint32_t *scope_site)
{
    size_t at = (size_t)proc->record_offset;
    size_t current = SIZE_MAX;
    size_t steps = 0;
    size_t local_cursor = 0;
    size_t stack_depth = 0;
    uint32_t depth = 0;
    uint32_t scope_stack[256];
    uint64_t scope_ends[256];
    /* Enclosing inline sites as index + 1, counted and nested exactly as the
     * reader builds proc->inlines; zero is the procedure itself. */
    uint32_t site_stack[256];
    size_t site_depth = 0;
    size_t site_overflow = 0; /* sites nested beyond the stack: their ends pop nothing */
    uint32_t next_site = 0;
    if (at >= m->raw_size)
    {
        return XXSYM_OK;
    }
    while (at + 4 <= m->raw_size)
    {
        const uint8_t *p = m->raw + at;
        size_t length = (size_t)xx_query_read_uint(p, 2, false) + 2;
        uint16_t kind = (uint16_t)xx_query_read_uint(p + 2, 2, false);
        if (length < 4 || length > m->raw_size - at)
        {
            return XXSYM_E_BAD_FORMAT;
        }
        if (steps++ >= s->s.options.max_records)
        {
            return XXSYM_E_LIMIT;
        }
        while (stack_depth && at >= scope_ends[stack_depth - 1])
        {
            stack_depth--;
        }
        if (kind == 0x1103)
        {
            uint64_t rva;
            uint64_t end_record;
            xxsym_range *range;
            size_t index = *scope_count;
            if (length < 22 || index > proc->block_count || stack_depth == 256)
            {
                return XXSYM_E_BAD_FORMAT;
            }
            end_record = xx_query_read_uint(p + 8, 4, false);
            if (end_record <= at || end_record >= m->raw_size)
            {
                return XXSYM_E_BAD_FORMAT;
            }
            rva = xxsym_s_pdb_rva(s->map, &s->sections, (uint16_t)xx_query_read_uint(p + 20, 2, false),
                                  (uint32_t)xx_query_read_uint(p + 16, 4, false));
            if (rva != XX_MS_PDB_NO_RVA)
            {
                range = xx_arena_alloc(&s->s.arena, sizeof(*range));
                if (!range)
                {
                    return XXSYM_E_OUT_OF_MEMORY;
                }
                range->start_rva = rva;
                range->end_rva = rva + xx_query_read_uint(p + 12, 4, false);
                scopes[index].ranges = range;
                scopes[index].range_count = 1;
            }
            scopes[index].parent_index = stack_depth ? scope_stack[stack_depth - 1] : 0;
            scopes[index].depth = (uint32_t)stack_depth + 1;
            scope_site[index] = site_depth ? site_stack[site_depth - 1] : 0;
            scope_stack[stack_depth] = (uint32_t)index;
            scope_ends[stack_depth++] = end_record;
            (*scope_count)++;
        }
        /* xxfclib counts both site kinds when rec_len >= 14; length
         * includes the two-byte record-length field here. */
        if ((kind == 0x114d || kind == 0x115d) && length >= 16)
        {
            uint32_t site = ++next_site;
            if (site_depth < 256)
            {
                site_stack[site_depth++] = site;
            }
            else
            {
                site_overflow++;
            }
        }
        else if (kind == 0x114e)
        {
            if (site_overflow)
            {
                site_overflow--;
            }
            else if (site_depth)
            {
                site_depth--;
            }
        }
        if (kind == 0x110f || kind == 0x1110 || kind == 0x1146 || kind == 0x1147 || kind == 0x1103 || kind == 0x114d || kind == 0x115d)
        {
            depth++;
        }
        if (kind == 6 || kind == 0x114f || kind == 0x114e)
        {
            if (depth)
            {
                depth--;
            }
            if (!depth)
            {
                break;
            }
        }
        if (kind == 0x113e || kind == 0x1111 || kind == 0x110b || kind == 0x1106 || kind == 0x110c || kind == 0x110d || kind == 0x1112 ||
            kind == 0x1113)
        {
            size_t name_offset = kind == 0x113e || kind == 0x1106 ? 10 : kind == 0x110b ? 12 : 14;
            const char *name;
            size_t i;
            if (length <= name_offset)
            {
                return XXSYM_E_BAD_FORMAT;
            }
            name = (const char *)p + name_offset;
            if (!memchr(name, 0, length - name_offset))
            {
                return XXSYM_E_BAD_FORMAT;
            }
            current = SIZE_MAX;
            for (i = local_cursor; i < proc->local_count; i++)
            {
                if (!strcmp(proc->locals[i].name, name))
                {
                    current = i;
                    local_cursor = i + 1;
                    break;
                }
            }
            if (current != SIZE_MAX && var_map[current] != UINT32_MAX)
            {
                vars[var_map[current]].scope_index = stack_depth ? scope_stack[stack_depth - 1] : 0;
                var_site[var_map[current]] = site_depth ? site_stack[site_depth - 1] : 0;
            }
        }
        else if (kind >= 0x113f && kind <= 0x1145 && current != SIZE_MAX && var_map[current] != UINT32_MAX)
        {
            size_t off = (kind == 0x1143 || kind == 0x1145 || kind == 0x1140) ? 12 : 8;
            size_t gap_count = 0;
            size_t old_count;
            xxsym_loc_range *list;
            xxsym_variable *v = &vars[var_map[current]];
            xxsym_location loc = pdb_location(XXSYM_LOC_UNAVAILABLE);
            xxsym_loc_range live = {0};
            uint64_t begin = 0;
            if (kind == 0x1144)
            {
                if (length < 8)
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                loc.kind = XXSYM_LOC_FRAME_REL;
                loc.offset = (int32_t)xx_query_read_uint(p + 4, 4, false);
            }
            else
            {
                uint16_t segment;
                uint32_t offset;
                uint16_t size;
                if (length < off + 8 || (length - off - 8) % 4)
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                offset = (uint32_t)xx_query_read_uint(p + off, 4, false);
                segment = (uint16_t)xx_query_read_uint(p + off + 4, 2, false);
                size = (uint16_t)xx_query_read_uint(p + off + 6, 2, false);
                begin = xxsym_s_pdb_rva(s->map, &s->sections, segment, offset);
                if (begin == XX_MS_PDB_NO_RVA)
                {
                    at += length;
                    continue;
                }
                live.has_range = true;
                live.range.start_rva = begin;
                live.range.end_rva = begin + size;
                gap_count = (length - off - 8) / 4;
                if (kind == 0x1141 || kind == 0x1143)
                {
                    loc.kind = XXSYM_LOC_REGISTER;
                }
                else if (kind == 0x1142)
                {
                    loc.kind = XXSYM_LOC_FRAME_REL;
                }
                else if (kind == 0x1145)
                {
                    loc.kind = XXSYM_LOC_REG_REL;
                }
                if (kind == 0x1141 || kind == 0x1143 || kind == 0x1145)
                {
                    if (xxsym_reg_from_codeview(s->s.info.machine, (uint32_t)xx_query_read_uint(p + 4, 2, false), &loc.reg))
                    {
                        loc.kind = XXSYM_LOC_UNAVAILABLE;
                    }
                }
                if (kind == 0x1142)
                {
                    loc.offset = (int32_t)xx_query_read_uint(p + 4, 4, false);
                }
                else if (kind == 0x1145)
                {
                    loc.offset = (int32_t)xx_query_read_uint(p + 8, 4, false);
                }
                if (kind == 0x1143 || (kind == 0x1145 && (xx_query_read_uint(p + 6, 2, false) & 1)))
                {
                    /* A subfield alone is not a complete object. Preserve the
                     * slice and its missing leading bytes as explicit pieces. */
                    uint64_t destination = kind == 0x1143 ? xx_query_read_uint(p + 8, 4, false) : xx_query_read_uint(p + 6, 2, false) >> 4;
                    xxsym_location_piece *pieces = xx_arena_alloc_array(&s->s.arena, 2, sizeof(*pieces));
                    xxsym_location *locations = xx_arena_alloc_array(&s->s.arena, 2, sizeof(*locations));
                    if (!pieces || !locations)
                    {
                        return XXSYM_E_OUT_OF_MEMORY;
                    }
                    memset(pieces, 0, 2 * sizeof(*pieces));
                    locations[0] = pdb_location(XXSYM_LOC_UNAVAILABLE);
                    locations[1] = loc;
                    pieces[0].location = &locations[0];
                    pieces[0].bit_size = destination * 8;
                    pieces[1].location = &locations[1];
                    pieces[1].destination_bit_offset = destination * 8;
                    pieces[1].bit_size = loc.reg.bit_width;
                    loc = pdb_location(XXSYM_LOC_PIECES);
                    loc.pieces = destination ? pieces : pieces + 1;
                    loc.piece_count = destination ? 2 : 1;
                }
            }
            old_count = v->locations.count;
            if (old_count + gap_count + 1 > s->s.options.max_records)
            {
                return XXSYM_E_LIMIT;
            }
            list = xx_arena_alloc_array(&s->s.arena, old_count + gap_count + 1, sizeof(*list));
            if (!list)
            {
                return XXSYM_E_OUT_OF_MEMORY;
            }
            if (old_count)
            {
                memcpy(list, v->locations.items, old_count * sizeof(*list));
            }
            live.location = loc;
            list[old_count++] = live;
            {
                size_t j;
                for (j = 0; j < gap_count; j++)
                {
                    uint64_t a = xx_query_read_uint(p + off + 8 + j * 4, 2, false);
                    uint64_t b = xx_query_read_uint(p + off + 10 + j * 4, 2, false);
                    if (a > live.range.end_rva - begin || b > live.range.end_rva - begin - a)
                    {
                        return XXSYM_E_BAD_FORMAT;
                    }
                    list[old_count] = live;
                    list[old_count].range.start_rva = begin + a;
                    list[old_count].range.end_rva = begin + a + b;
                    list[old_count++].location = pdb_location(XXSYM_LOC_UNAVAILABLE);
                }
            }
            v->locations.items = list;
            v->locations.count = old_count;
        }
        at += length;
    }
    return XXSYM_OK;
}

static xxsym_status pdb_function(xxsym_s_native *native, xxsym_s_record *record)
{
    pdb_state *s = (pdb_state *)native;
    size_t mi = (size_t)(record->native_id >> 32);
    size_t pi = (size_t)(record->native_id & UINT32_MAX);
    size_t i;
    size_t n = 0;
    uint32_t parameter = 0;
    pdb_module *m;
    const xx_ms_pdb_proc_detail *p;
    xxsym_variable *variables;
    uint32_t *map;
    xxsym_func_info f = record->function;
    xxsym_scope *scope;
    uint32_t *var_site;
    uint32_t *scope_site;
    uint8_t *scope_root;
    xxsym_status st;
    uint32_t legacy_parameter = 0;
    uint32_t parameter_count = 0;
    size_t modern_parameters = 0;
    if (mi >= s->module_count || pi >= s->modules[mi].procs.proc_count)
    {
        return XXSYM_OK;
    }
    m = &s->modules[mi];
    p = &m->procs.procs[pi];
    if (p->local_count > native->options.max_records || p->block_count >= native->options.max_records)
    {
        return XXSYM_E_LIMIT;
    }
    if (!xx_ms_pdb_load_types(s->pdb))
    {
        return XXSYM_E_BAD_FORMAT;
    }
    {
        xx_ms_pdb_cvtype type = xx_ms_pdb_get_type_by_index(s->pdb, p->type_index);
        if (type.is_valid && (type.kind == XX_MS_PDB_LF_PROCEDURE || type.kind == XX_MS_PDB_LF_MFUNCTION))
        {
            parameter_count = type.count;
            if (type.kind == XX_MS_PDB_LF_MFUNCTION && type.this_type_index)
            {
                if (parameter_count == UINT32_MAX)
                    return XXSYM_E_BAD_FORMAT;
                ++parameter_count;
            }
        }
    }
    for (i = 0; i < p->local_count; ++i)
        if (p->locals[i].location == XX_MS_PDB_LOC_LOCAL && p->locals[i].is_param && p->locals[i].depth == 0)
            ++modern_parameters;
    parameter_count = modern_parameters < parameter_count ? parameter_count - (uint32_t)modern_parameters : 0;
    variables = p->local_count ? xx_arena_alloc_array(&native->arena, p->local_count, sizeof(*variables)) : NULL;
    map = p->local_count ? xx_mem_alloc(p->local_count * sizeof(*map)) : NULL;
    if (p->local_count > native->options.max_records || p->block_count >= native->options.max_records)
    {
        xx_mem_free(map);
        return XXSYM_E_LIMIT;
    }
    scope = xx_arena_alloc_array(&native->arena, p->block_count + 1, sizeof(*scope));
    /* Which frame each variable and block belongs to: the procedure (zero)
     * or the inline site (index + 1) enclosing it. */
    var_site = p->local_count ? xx_arena_alloc_array(&native->arena, p->local_count, sizeof(*var_site)) : NULL;
    scope_site = xx_arena_alloc_array(&native->arena, p->block_count + 1, sizeof(*scope_site));
    scope_root = xx_arena_alloc_array(&native->arena, p->block_count + 1, sizeof(*scope_root));
    if ((p->local_count && (!variables || !map || !var_site)) || !scope || !scope_site || !scope_root)
    {
        xx_mem_free(map);
        return XXSYM_E_OUT_OF_MEMORY;
    }
    if (p->local_count)
    {
        memset(var_site, 0, p->local_count * sizeof(*var_site));
    }
    memset(scope_site, 0, (p->block_count + 1) * sizeof(*scope_site));
    memset(scope_root, 0, (p->block_count + 1) * sizeof(*scope_root));
    scope_root[0] = 1;
    if (p->local_count)
    {
        memset(variables, 0, p->local_count * sizeof(*variables));
    }
    memset(scope, 0, (p->block_count + 1) * sizeof(*scope));
    scope->parent_index = UINT32_MAX;
    scope->ranges = f.ranges;
    scope->range_count = f.range_count;
    for (i = 0; i < p->local_count; i++)
    {
        const xx_ms_pdb_local *local = &p->locals[i];
        size_t j;
        bool home = false, is_parameter = local->is_param;
        xxsym_variable *v;
        if (local->location == XX_MS_PDB_LOC_REGREL || local->location == XX_MS_PDB_LOC_BPREL || local->location == XX_MS_PDB_LOC_REGISTER)
        {
            /* Legacy is_param is itself inferred by the reader. Recompute
             * after accounting for explicitly flagged S_LOCAL parameters. */
            is_parameter = false;
            for (j = 0; j < p->local_count; j++)
            {
                if (p->locals[j].location == XX_MS_PDB_LOC_LOCAL && p->locals[j].is_param && p->locals[j].type_index == local->type_index &&
                    !strcmp(p->locals[j].name, local->name))
                {
                    home = true;
                    break;
                }
            }
            if (!home && local->depth == 0 && legacy_parameter < parameter_count)
            {
                ++legacy_parameter;
                is_parameter = true;
            }
        }
        if (home)
        {
            map[i] = UINT32_MAX;
            continue;
        }
        if (s->next_variable_id >= UINT64_C(0x80000000000000))
        {
            xx_mem_free(map);
            return XXSYM_E_LIMIT;
        }
        map[i] = (uint32_t)n;
        v = &variables[n++];
        v->id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, UINT64_C(0x80000000000000) + s->next_variable_id++);
        v->name = local->name;
        v->type_id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, local->type_index);
        v->kind = is_parameter                                ? XXSYM_VAR_PARAM
                  : local->location == XX_MS_PDB_LOC_CONSTANT ? XXSYM_VAR_CONSTANT
                  : local->location == XX_MS_PDB_LOC_STATIC   ? XXSYM_VAR_STATIC
                                                              : XXSYM_VAR_LOCAL;
        v->parameter_index = is_parameter ? parameter++ : UINT32_MAX;
        v->is_this = !strcmp(local->name, "this");
        v->is_artificial = (local->local_flags & 4) != 0;
        st = pdb_local_location(s, local, &v->locations);
        if (st)
        {
            xx_mem_free(map);
            return st;
        }
        if (local->location == XX_MS_PDB_LOC_LOCAL)
        {
            v->locations.items = NULL;
            v->locations.count = 0;
        }
    }
    f.scope_count = 1;
    st = pdb_raw_locations(s, m, p, variables, map, scope, &f.scope_count, var_site, scope_site);
    xx_mem_free(map);
    if (st)
    {
        return st;
    }
    f.variables = variables;
    f.variable_count = n;
    f.scopes = scope;
    f.has_frame = p->has_frame;
    f.frame_size = p->frame_size;
    f.saved_regs_size = p->saved_regs_size;
    f.has_prologue_end = p->debug_start != 0;
    f.prologue_end_rva = p->rva + p->debug_start;
    f.has_epilogue_start = p->debug_end != 0;
    f.epilogue_start_rva = p->rva + p->debug_end;
    {
        xxsym_loc_range decoded;
        xxsym_location loc;
        st = pdb_procedure_frame_location(s, p, false, &decoded);
        loc = decoded.location;
        if (st != XXSYM_OK)
        {
            loc.kind = XXSYM_LOC_UNAVAILABLE;
        }
        st = pdb_single_location(s, &f.frame_base, loc);
        if (st)
        {
            return st;
        }
        st = pdb_procedure_frame_location(s, p, true, &decoded);
        loc = decoded.location;
        if (st != XXSYM_OK)
        {
            loc.kind = XXSYM_LOC_UNAVAILABLE;
        }
        st = pdb_single_location(s, &f.parameter_base, loc);
        if (st)
        {
            return st;
        }
    }
    if (!xx_ms_pdb_load_types(s->pdb))
    {
        return XXSYM_E_BAD_FORMAT;
    }
    {
        xx_ms_pdb_cvtype type = xx_ms_pdb_get_type_by_index(s->pdb, p->type_index);
        f.return_type_id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, type.element_type_index);
        switch (type.calling_convention)
        {
        case 0:
            f.calling_convention = XXSYM_CC_CDECL;
            break;
        case 4:
            f.calling_convention = XXSYM_CC_FASTCALL;
            break;
        case 7:
            f.calling_convention = XXSYM_CC_STDCALL;
            break;
        case 11:
            f.calling_convention = XXSYM_CC_THISCALL;
            break;
        case 22:
            f.calling_convention = XXSYM_CC_CLRCALL;
            break;
        case 24:
            f.calling_convention = XXSYM_CC_VECTORCALL;
            break;
        default:
            break;
        }
        if (native->info.machine == XXSYM_MACHINE_MIPS32 || native->info.machine == XXSYM_MACHINE_MIPS64)
        {
            f.calling_convention = xxsym_s_mips_cc(native);
        }
        else if (native->info.machine == XXSYM_MACHINE_X64)
        {
            f.calling_convention = XXSYM_CC_WIN64;
        }
        else if (native->info.machine == XXSYM_MACHINE_ARM64)
        {
            f.calling_convention = XXSYM_CC_AAPCS64;
        }
        else if (native->info.machine == XXSYM_MACHINE_ARM32)
        {
            f.calling_convention = XXSYM_CC_AAPCS;
        }
    }
    record->function = f;
    record->var_frame = var_site;
    record->scope_frame = scope_site;
    record->scope_root = scope_root;
    return XXSYM_OK;
}

static xxsym_line_info pdb_inline_line(const pdb_module *m, const xx_ms_pdb_inline_site *site, const xx_ms_pdb_inline_range *range)
{
    xxsym_line_info line = {0};
    size_t i;
    const xx_ms_pdb_inlinee_line *inlinee = NULL;
    int32_t file = -1;
    line.struct_size = sizeof(line);
    for (i = 0; i < m->lines.inlinee_count; i++)
    {
        if (m->lines.inlinees[i].inlinee == site->inlinee)
        {
            inlinee = &m->lines.inlinees[i];
            break;
        }
    }
    if (inlinee)
    {
        file = inlinee->file;
        line.line = (uint32_t)((int64_t)inlinee->line + range->line_offset);
    }
    if (range->file_id != UINT32_MAX)
    {
        for (i = 0; i < m->lines.file_count; i++)
        {
            if (m->lines.files[i].checksum_offset == range->file_id)
            {
                file = (int32_t)i;
                break;
            }
        }
    }
    if (file >= 0 && (size_t)file < m->lines.file_count)
    {
        line.file = m->lines.files[file].name;
    }
    line.range.start_rva = range->rva;
    line.range.end_rva = range->rva + range->length;
    return line;
}

static xxsym_status pdb_inline(xxsym_s_native *native, uint64_t pc, xxsym_inline_stack *out)
{
    pdb_state *s = (pdb_state *)native;
    xxsym_symbol_info symbol;
    xxsym_status st = xxsym_s_resolve_address(native, pc, NULL, &symbol);
    xxsym_s_record *record;
    const pdb_module *m;
    const xx_ms_pdb_proc_detail *p;
    size_t i;
    size_t j;
    size_t count = 1;
    size_t used = 0;
    int32_t deep = -1;
    xxsym_inline_frame *frames;
    xxsym_line_info outer = {0};
    if (st != XXSYM_OK && st != XXSYM_E_AMBIGUOUS)
    {
        return st;
    }
    record = &native->records[XXSYM_ID_LOCAL(symbol.id) - 1];
    if (record->native_id == UINT64_MAX)
    {
        frames = xx_arena_alloc(&native->inline_scratch, sizeof(*frames));
        if (!frames)
        {
            return XXSYM_E_OUT_OF_MEMORY;
        }
        memset(frames, 0, sizeof(*frames));
        frames->symbol_id = symbol.id;
        frames->function_name = symbol.name;
        (void)xxsym_s_line(native, pc, &frames->line);
        out->struct_size = sizeof(*out);
        out->frames = frames;
        out->count = 1;
        return XXSYM_OK;
    }
    if ((record->native_id >> 32) >= s->module_count)
    {
        return XXSYM_E_NOT_FOUND;
    }
    m = &s->modules[record->native_id >> 32];
    if ((record->native_id & UINT32_MAX) >= m->procs.proc_count)
    {
        return XXSYM_E_NOT_FOUND;
    }
    p = &m->procs.procs[record->native_id & UINT32_MAX];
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
    {
        int32_t k = deep;
        while (k >= 0)
        {
            if ((size_t)k >= p->inline_count || count > 256)
            {
                return XXSYM_E_BAD_FORMAT;
            }
            count++;
            k = p->inlines[k].parent;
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
        xxsym_inline_frame *f = &frames[used++];
        f->function_name = site->name;
        f->inlined = true;
        f->symbol_id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, UINT64_C(0x40000000000000) + site->inlinee);
        for (j = 0; j < site->range_count; j++)
        {
            if (pc >= site->ranges[j].rva && pc - site->ranges[j].rva < site->ranges[j].length)
            {
                f->line = pdb_inline_line(m, site, &site->ranges[j]);
                break;
            }
        }
        deep = site->parent;
        if (deep >= 0)
        {
            const xx_ms_pdb_inline_site *parent = &p->inlines[deep];
            for (j = 0; j < parent->range_count; j++)
            {
                if (pc >= parent->ranges[j].rva && pc - parent->ranges[j].rva < parent->ranges[j].length)
                {
                    f->call_line = pdb_inline_line(m, parent, &parent->ranges[j]);
                    break;
                }
            }
        }
        else
        {
            f->call_line = outer;
        }
    }
    frames[used].function_name = symbol.name;
    frames[used].symbol_id = symbol.id;
    frames[used++].line = outer;
    out->struct_size = sizeof(*out);
    out->frames = frames;
    out->count = used;
    return XXSYM_OK;
}

#include "xxsym_pdb_inline_private.h"

/* One C13 DEBUG_S_LINES (0xf2) block header, in subsection order. */
typedef struct pdb_line_block
{
    uint64_t offset;
    uint64_t segment;
    uint64_t size;
    bool columns;
} pdb_line_block;

/* Collects the line block headers once per module, stopping where the
 * subsection walk stops, so a per-line lookup no longer re-parses every
 * subsection of the module. *out is NULL when there are no blocks. */
static xxsym_status pdb_line_blocks(const pdb_module *m, pdb_line_block **out, size_t *count)
{
    size_t at = (size_t)m->header.sym_byte_size + m->header.c11_byte_size;
    size_t end = at + m->header.c13_byte_size;
    size_t capacity = 0;
    pdb_line_block *blocks = NULL;
    *out = NULL;
    *count = 0;
    if (end > m->raw_size)
    {
        return XXSYM_OK;
    }
    while (at + 8 <= end)
    {
        const uint8_t *p = m->raw + at;
        uint64_t kind = xx_query_read_uint(p, 4, false) & UINT32_C(0x7fffffff);
        uint64_t length = xx_query_read_uint(p + 4, 4, false);
        at += 8;
        if (length > end - at)
        {
            break;
        }
        if (kind == 0xf2 && length >= 12)
        {
            pdb_line_block *block;
            if (*count == capacity)
            {
                size_t grown = capacity ? capacity * 2 : 16;
                pdb_line_block *items = (pdb_line_block *)xx_mem_realloc(blocks, grown * sizeof(*items));
                if (!items)
                {
                    xx_mem_free(blocks);
                    *count = 0;
                    return XXSYM_E_OUT_OF_MEMORY;
                }
                blocks = items;
                capacity = grown;
            }
            block = &blocks[*count];
            block->offset = xx_query_read_uint(p + 8, 4, false);
            block->segment = xx_query_read_uint(p + 12, 2, false);
            block->size = xx_query_read_uint(p + 16, 4, false);
            block->columns = (xx_query_read_uint(p + 14, 2, false) & 1) != 0;
            *count += 1;
        }
        at += ((size_t)length + 3) & ~(size_t)3;
    }
    *out = blocks;
    return XXSYM_OK;
}

/* The first block (in subsection order) containing the line decides. */
static bool pdb_has_columns(const pdb_line_block *blocks, size_t count, const xx_ms_pdb_line *line)
{
    size_t i;
    for (i = 0; i < count; i++)
    {
        const pdb_line_block *block = &blocks[i];
        if (block->segment == line->segment && line->offset >= block->offset && line->offset - block->offset < block->size)
        {
            return block->columns;
        }
    }
    return false;
}

static xxsym_status pdb_separated_ranges(pdb_state *s, const pdb_module *m, const xx_ms_pdb_proc_detail *proc, xxsym_s_record *record)
{
    size_t at = (size_t)proc->record_offset;
    size_t end = m->header.sym_byte_size;
    size_t n = 1;
    size_t cap = 0;
    size_t steps = 0;
    xxsym_range *temporary = NULL;
    xxsym_range *ranges;
    uint64_t low = proc->rva;
    uint64_t high = proc->rva + proc->code_size;
    if (at + 12 <= m->raw_size)
    {
        uint64_t stop = xx_query_read_uint(m->raw + at + 8, 4, false);
        if (stop > at && stop < end)
        {
            end = (size_t)stop;
        }
    }
    if (end > m->raw_size)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    while (at + 4 <= end)
    {
        const uint8_t *p = m->raw + at;
        size_t length = (size_t)xx_query_read_uint(p, 2, false) + 2;
        uint64_t kind = xx_query_read_uint(p + 2, 2, false);
        if (length < 4 || length > end - at)
        {
            break;
        }
        if (steps++ >= s->s.options.max_records)
        {
            xx_mem_free(temporary);
            return XXSYM_E_LIMIT;
        }
        if (kind == 0x1132 && length >= 32 && xx_query_read_uint(p + 4, 4, false) == (uint64_t)proc->record_offset)
        {
            uint64_t address = xxsym_s_pdb_rva(s->map, &s->sections, (uint16_t)xx_query_read_uint(p + 28, 2, false),
                                               (uint32_t)xx_query_read_uint(p + 20, 4, false));
            uint64_t size = xx_query_read_uint(p + 12, 4, false);
            if (address != XX_MS_PDB_NO_RVA && size && size <= UINT64_MAX - address)
            {
                if (n >= s->s.options.max_records)
                {
                    xx_mem_free(temporary);
                    return XXSYM_E_LIMIT;
                }
                if (n >= cap)
                {
                    xxsym_range *grown;
                    cap = cap ? cap * 2 : 8;
                    grown = xx_mem_realloc(temporary, cap * sizeof(*temporary));
                    if (!grown)
                    {
                        xx_mem_free(temporary);
                        return XXSYM_E_OUT_OF_MEMORY;
                    }
                    temporary = grown;
                }
                temporary[n].start_rva = address;
                temporary[n++].end_rva = address + size;
                if (address < low)
                {
                    low = address;
                }
                if (address + size > high)
                {
                    high = address + size;
                }
            }
        }
        at += length;
    }
    if (n > 1)
    {
        temporary[0].start_rva = proc->rva;
        temporary[0].end_rva = proc->rva + proc->code_size;
        ranges = xx_arena_alloc_array(&s->s.arena, n, sizeof(*ranges));
        if (!ranges)
        {
            xx_mem_free(temporary);
            return XXSYM_E_OUT_OF_MEMORY;
        }
        memcpy(ranges, temporary, n * sizeof(*ranges));
        record->function.ranges = ranges;
        record->function.range_count = n;
        record->symbol.rva = low;
        record->symbol.size = high - low;
        record->section_start = low;
        record->section_end = high;
        if (!s->s.image_size_limit && high > s->s.info.image_size)
        {
            s->s.info.image_size = high;
        }
    }
    record->function.entry_rva = proc->rva;
    xx_mem_free(temporary);
    return XXSYM_OK;
}

static void pdb_destroy(xxsym_s_native *native)
{
    pdb_state *s = (pdb_state *)native;
    size_t i;
    for (i = 0; s->modules && i < s->module_count; i++)
    {
        xx_ms_pdb_module_procs_free(&s->modules[i].procs);
        xx_ms_pdb_module_lines_free(&s->modules[i].lines);
        xx_mem_free(s->modules[i].raw);
    }
    xx_mem_free(s->modules);
    xx_ms_pdb_module_list_free(&s->module_headers);
    xx_ms_pdb_section_header_list_free(&s->sections);
    xxsym_s_pc_map_free(&s->origin_records);
    xxsym_ctype_db_free(&s->model);
    xx_ms_pdb_names_close(s->names);
    xx_ms_pdb_addr_map_close(s->map);
    xx_ms_pdb_close(s->pdb);
    if (s->pdb_device)
    {
        xx_io_close(s->pdb_device);
    }
    xxsym_input_release(s->pdb_image);
}

static void pdb_bound_symbol(pdb_state *s, xxsym_s_record *record)
{
    size_t i;
    for (i = 0; i < s->sections.count; i++)
    {
        const xx_ms_pdb_section_header *section = &s->sections.items[i];
        uint64_t start = section->virtual_address;
        uint64_t size = section->virtual_size > section->size_of_raw_data ? section->virtual_size : section->size_of_raw_data;
        if (record->symbol.rva >= start && record->symbol.rva - start < size)
        {
            record->section_start = start;
            record->section_end = start + size;
            return;
        }
    }
    record->section_start = record->symbol.rva;
    record->section_end = record->symbol.rva < UINT64_MAX ? record->symbol.rva + 1 : record->symbol.rva;
}

static const char *pdb_basename(const char *p)
{
    const char *result = p;
    for (; *p; p++)
    {
        if (*p == '/' || *p == '\\')
        {
            result = p + 1;
        }
    }
    return result;
}

static xxsym_status pdb_module_symbols(pdb_state *s, const pdb_module *module)
{
    xx_ms_pdb_symbol_list symbols = {0};
    size_t i;
    xxsym_status status = XXSYM_OK;
    bool legacy = module->header.c11_byte_size != 0;
    int32_t limit = s->s.options.max_records > INT32_MAX ? INT32_MAX : (int32_t)s->s.options.max_records;
    {
        uint16_t machine = xx_ms_pdb_get_dbi_info(s->pdb).machine;
        if (machine == 0x162 || machine == 0x166 || machine == 0x168 || machine == 0x169 || machine == 0x266 || machine == 0x366 ||
            machine == 0x466)
        {
            status = xxsym_s_pdb_mips(&s->s, s->map, &s->sections, module->raw, module->header.sym_byte_size);
        }
    }
    if (status)
    {
        return status;
    }
    if (!xx_ms_pdb_get_module_symbols(s->pdb, module->header.index, limit, &symbols))
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    for (i = 0; i < symbols.count; i++)
    {
        const xx_ms_pdb_symbol *symbol = &symbols.items[i];
        const char *kind_name = symbol->kind_string ? symbol->kind_string : "";
        uint32_t kind = 0;
        uint64_t rva;
        uint64_t size = symbol->code_size;
        xxsym_s_record *record;
        if (strstr(kind_name, "PROC") && !strstr(kind_name, "FRAME") && !strstr(kind_name, "END") && !module->procs.proc_count)
        {
            kind = XXSYM_SYM_FUNCTION;
        }
        else if (strstr(kind_name, "THUNK"))
        {
            kind = XXSYM_SYM_THUNK;
            if (symbol->record_offset >= 0 && (uint64_t)symbol->record_offset + 24 <= module->raw_size)
            {
                size = xx_query_read_uint(module->raw + (size_t)symbol->record_offset + 22, 2, false);
            }
        }
        else if (strstr(kind_name, "LABEL"))
        {
            kind = XXSYM_SYM_LABEL;
        }
        else if (legacy && strstr(kind_name, "DATA"))
        {
            kind = XXSYM_SYM_DATA;
        }
        if (!kind || !symbol->name || !*symbol->name)
        {
            continue;
        }
        rva = xxsym_s_pdb_rva(s->map, &s->sections, symbol->segment, symbol->offset);
        if (rva == XX_MS_PDB_NO_RVA)
        {
            continue;
        }
        status = xxsym_s_add_symbol(&s->s, symbol->name, kind, rva, size, rva, s->s.info.image_size > rva ? s->s.info.image_size : rva + 1,
                                    UINT64_MAX, &record);
        if (status)
        {
            break;
        }
        pdb_bound_symbol(s, record);
        record->symbol.type_id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, symbol->type_index);
        record->function.has_prologue_end = symbol->debug_start != 0;
        record->function.prologue_end_rva = rva + symbol->debug_start;
        record->function.has_epilogue_start = symbol->debug_end != 0;
        record->function.epilogue_start_rva = rva + symbol->debug_end;
    }
    xx_ms_pdb_symbol_list_free(&symbols);
    return status;
}

static xxsym_status pdb_open_companion(pdb_state *s, const xxsym_backend_input *in, const xxsym_module_options *o)
{
    xx_pe pe;
    xx_pe_codeview_info cv;
    char candidate[4096];
    const char *base;
    size_t prefix;
    size_t i;
    xxsym_backend_input input = {0};
    xxsym_s_native temporary;
    xxsym_status st = XXSYM_E_NOT_FOUND;
    xxsym_status pending = XXSYM_OK;
    xx_pe_init(&pe, s->s.device, 0);
    xx_pe_handle_base_info(&pe.format, NULL);
    if (!xx_pe_get_codeview_info(&pe, &cv))
    {
        xx_pe_destroy(&pe);
        return XXSYM_E_NOT_FOUND;
    }
    xx_pe_destroy(&pe);
    base = pdb_basename(cv.pdb_path);
    prefix = in->path ? (size_t)(pdb_basename(in->path) - in->path) : 0;
    for (i = 0; i < o->debug_search_path_count + 3; i++)
    {
        if (i == 0)
        {
            if (!o->debug_path)
            {
                continue;
            }
            (void)snprintf(candidate, sizeof(candidate), "%s", o->debug_path);
        }
        else if (i == 1)
        {
            if (!in->path || prefix > 3000)
            {
                continue;
            }
            (void)snprintf(candidate, sizeof(candidate), "%.*s%s", (int)prefix, in->path, base);
        }
        else if (i == 2)
        {
            (void)snprintf(candidate, sizeof(candidate), "%s", cv.pdb_path);
        }
        else
        {
            (void)snprintf(candidate, sizeof(candidate), "%s/%s", o->debug_search_paths[i - 3], base);
        }
        input.kind = XXSYM_INPUT_FILE;
        input.path = candidate;
        input.parent_image = s->s.image;
        if (!xxsym_s_companion_path(candidate, o))
        {
            continue;
        }
        xxsym_s_init(&temporary, XXSYM_SOURCE_PDB, o);
        st = xxsym_s_input(&input, o, &temporary);
        if (st == XXSYM_OK)
        {
            bool native_signature = temporary.input_size >= 14 && !memcmp(temporary.input_bytes, "Microsoft C/C++", 14);
            xx_ms_pdb *pdb = native_signature ? xx_ms_pdb_open(temporary.device, NULL) : NULL;
            if (pdb)
            {
                xx_ms_pdb_info info = xx_ms_pdb_get_pdb_info(pdb);
                xx_ms_pdb_dbi_info dbi = xx_ms_pdb_get_dbi_info(pdb);
                char guid[40];
                bool matches;
                (void)xx_pe_codeview_guid_to_string(cv.guid, true, guid, sizeof(guid));
                matches = cv.signature == XX_PE_CODEVIEW_SIGNATURE_RSDS ? (info.guid && !strcmp(info.guid, guid))
                                                                        : info.signature == cv.nb10_signature;
                if (matches && dbi.age == cv.age)
                {
                    s->pdb = pdb;
                    s->pdb_device = temporary.device;
                    temporary.device = NULL;
                    s->pdb_image = temporary.image;
                    temporary.image = NULL;
                    st = XXSYM_OK;
                }
                else
                {
                    xx_ms_pdb_close(pdb);
                    st = XXSYM_E_NOT_FOUND;
                }
            }
            else
            {
                st = native_signature ? XXSYM_E_BAD_FORMAT : XXSYM_E_NOT_FOUND;
            }
        }
        if (temporary.device)
        {
            xx_io_close(temporary.device);
        }
        xxsym_input_release(temporary.image);
        xx_arena_free(&temporary.arena);
        if (st == XXSYM_OK || st == XXSYM_E_OUT_OF_MEMORY || st == XXSYM_E_CANCELLED)
        {
            return st;
        }
        /* Explicit fails, implicit continues. The caller's debug_path must be
         * usable: when it cannot be read or is oversized or corrupt, open
         * fails with that error. An oversized or corrupt implicit candidate
         * must not hide a valid one later in the search order: its error (the
         * first one) is reported only if no candidate matches. A candidate
         * that is not a PDB, or is the PDB of another image, is skipped. */
        if (i == 0)
        {
            if (st != XXSYM_E_NOT_FOUND)
            {
                return st;
            }
        }
        else if ((st == XXSYM_E_LIMIT || st == XXSYM_E_BAD_FORMAT) && pending == XXSYM_OK)
        {
            pending = st;
        }
    }
    return pending != XXSYM_OK ? pending : XXSYM_E_NOT_FOUND;
}

xxsym_status xxsym_pdb_query_open(const xxsym_backend_input *in, const xxsym_module_options *o, xxsym_backend *out)
{
    static const xxsym_backend_vtable vtable = XXSYM_S_VTABLE(XXSYM_SOURCE_PDB);
    pdb_state *s;
    xxsym_status st;
    const uint8_t *bytes;
    size_t i;
    size_t j;
    xx_ms_pdb_symbol_list symbols = {0};
    pdb_line_block *line_blocks = NULL;
    size_t line_block_count = 0;
    if (!in || !o || !out)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    s = xx_mem_calloc(1, sizeof(*s));
    if (!s)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    xxsym_s_init(&s->s, XXSYM_SOURCE_PDB, o);
    xxsym_ctype_db_init(&s->model);
    s->s.destroy = pdb_destroy;
    s->s.build_types = pdb_types;
    s->s.build_function = pdb_function;
    s->s.build_inline = pdb_inline;
    s->s.build_inline_frames = pdb_inline_frames;
    s->s.inline_by_id = pdb_inline_by_id;
    s->s.all_inline_instances = pdb_all_inline_instances;
    s->s.inline_origin = pdb_inline_origin;
    s->s.frame_view = pdb_frame_view;
    st = xxsym_s_input(in, o, &s->s);
    if (st)
    {
        goto fail;
    }
    bytes = s->s.input_bytes;
    if (s->s.input_size >= 2 && !memcmp(bytes, "MZ", 2))
    {
        st = xxsym_s_metadata(&s->s, bytes, s->s.input_size, o->fat_slice);
        if (st)
        {
            goto fail;
        }
        st = pdb_open_companion(s, in, o);
        if (st)
        {
            goto fail;
        }
    }
    else
    {
        if (s->s.input_size < 14 || memcmp(bytes, "Microsoft C/C++", 14))
        {
            st = XXSYM_E_NOT_FOUND;
            goto fail;
        }
        if (s->s.input_size < 32)
        {
            st = XXSYM_E_BAD_FORMAT;
            goto fail;
        }
        s->pdb = xx_ms_pdb_open(s->s.device, NULL);
        if (!s->pdb)
        {
            st = XXSYM_E_BAD_FORMAT;
            goto fail;
        }
    }
    xx_ms_pdb_set_strict(s->pdb, true);
    s->map = xx_ms_pdb_addr_map_open(s->pdb);
    s->names = xx_ms_pdb_names_open(s->pdb);
    if (!s->map)
    {
        st = XXSYM_E_OUT_OF_MEMORY;
        goto fail;
    }
    if (!xx_ms_pdb_get_section_headers(s->pdb, &s->sections))
    {
        st = XXSYM_E_OUT_OF_MEMORY;
        goto fail;
    }
    if (s->sections.count > 4096)
    {
        st = XXSYM_E_LIMIT;
        goto fail;
    }
    if (!s->s.info.image_size)
    {
        for (i = 0; i < s->sections.count; i++)
        {
            const xx_ms_pdb_section_header *section = &s->sections.items[i];
            uint64_t end = (uint64_t)section->virtual_address +
                           (section->virtual_size > section->size_of_raw_data ? section->virtual_size : section->size_of_raw_data);
            if (end > s->s.info.image_size)
            {
                s->s.info.image_size = end;
            }
        }
    }
    if (!s->s.info.address_size)
    {
        xx_ms_pdb_dbi_info dbi = xx_ms_pdb_get_dbi_info(s->pdb);
        s->s.info.machine = xxsym_s_machine(dbi.machine);
        s->s.info.address_size = s->s.info.machine == XXSYM_MACHINE_X64 || s->s.info.machine == XXSYM_MACHINE_ARM64 ? 8 : 4;
    }
    if (!xx_ms_pdb_get_modules(s->pdb, &s->module_headers))
    {
        st = XXSYM_E_OUT_OF_MEMORY;
        goto fail;
    }
    s->module_count = s->module_headers.count;
    if (s->module_count > s->s.options.max_records)
    {
        st = XXSYM_E_LIMIT;
        goto fail;
    }
    s->modules = xx_mem_calloc(s->module_count ? s->module_count : 1, sizeof(*s->modules));
    if (!s->modules)
    {
        s->module_count = 0;
        st = XXSYM_E_OUT_OF_MEMORY;
        goto fail;
    }
    for (i = 0; i < s->module_count; i++)
    {
        pdb_module *m = &s->modules[i];
        m->header = s->module_headers.items[i];
        st = xxsym_s_poll(&s->s);
        if (st)
        {
            goto fail;
        }
        if (!xx_ms_pdb_get_module_procs(s->pdb, m->header.index, s->map, &m->procs) ||
            !xx_ms_pdb_get_module_lines(s->pdb, m->header.index, s->names, s->map, &m->lines))
        {
            st = XXSYM_E_OUT_OF_MEMORY;
            goto fail;
        }
        m->raw_size = (size_t)m->header.sym_byte_size + m->header.c11_byte_size + m->header.c13_byte_size;
        if (m->raw_size > s->s.options.max_input_bytes)
        {
            st = XXSYM_E_LIMIT;
            goto fail;
        }
        if (m->raw_size)
        {
            m->raw = xx_mem_alloc(m->raw_size);
            if (!m->raw)
            {
                st = XXSYM_E_OUT_OF_MEMORY;
                goto fail;
            }
            if (xx_ms_pdb_read_stream(s->pdb, m->header.stream_index, 0, m->raw, (int64_t)m->raw_size) != (int64_t)m->raw_size)
            {
                st = XXSYM_E_BAD_FORMAT;
                goto fail;
            }
        }
        for (j = 0; j < m->procs.proc_count; j++)
        {
            const xx_ms_pdb_proc_detail *p = &m->procs.procs[j];
            xxsym_s_record *record;
            if (p->rva == XX_MS_PDB_NO_RVA)
            {
                continue;
            }
            st = xxsym_s_add_symbol(&s->s, p->name, XXSYM_SYM_FUNCTION, p->rva, p->code_size, p->rva, p->rva + p->code_size,
                                    ((uint64_t)i << 32) | j, &record);
            if (st)
            {
                goto fail;
            }
            record->symbol.type_id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, p->type_index);
            st = pdb_separated_ranges(s, m, p, record);
            if (st)
            {
                goto fail;
            }
        }
        st = pdb_module_symbols(s, m);
        if (st)
        {
            goto fail;
        }
        if (m->header.c11_byte_size)
        {
            st = xxsym_s_pdb_c11(&s->s, s->map, &s->sections, m->raw + m->header.sym_byte_size, m->header.c11_byte_size);
            if (st)
            {
                goto fail;
            }
        }
        xx_mem_free(line_blocks);
        st = pdb_line_blocks(m, &line_blocks, &line_block_count);
        if (st)
        {
            goto fail;
        }
        for (j = 0; j < m->lines.line_count; j++)
        {
            const xx_ms_pdb_line *p = &m->lines.lines[j];
            xxsym_line_info line = {0};
            bool columns = pdb_has_columns(line_blocks, line_block_count, p);
            if (p->rva == XX_MS_PDB_NO_RVA)
            {
                continue;
            }
            line.struct_size = sizeof(line);
            line.range.start_rva = p->rva;
            line.range.end_rva = p->rva + p->length;
            line.line = p->line;
            line.line_end = p->line_end;
            line.column = columns ? (uint32_t)p->column + 1 : 0;
            line.column_end = columns ? (uint32_t)p->column_end + 1 : 0;
            line.is_hidden = p->line == 0xfeefee || p->line == 0xf00f00;
            line.is_statement = p->is_statement;
            if (p->file >= 0 && (size_t)p->file < m->lines.file_count)
            {
                const xx_ms_pdb_source_file *f = &m->lines.files[p->file];
                line.file = f->name;
                line.checksum = f->checksum;
                line.checksum_kind = f->checksum_kind;
                line.checksum_size = f->checksum_size;
            }
            st = xxsym_s_add_line(&s->s, &line);
            if (st)
            {
                goto fail;
            }
        }
    }
    xx_mem_free(line_blocks);
    line_blocks = NULL;
    if (!xx_ms_pdb_get_symbols(s->pdb, (int32_t)(s->s.options.max_records > INT32_MAX ? INT32_MAX : s->s.options.max_records), &symbols))
    {
        st = XXSYM_E_OUT_OF_MEMORY;
        goto fail;
    }
    for (i = 0; i < symbols.count; i++)
    {
        const xx_ms_pdb_symbol *p = &symbols.items[i];
        uint64_t rva;
        uint32_t kind = 0;
        xxsym_s_record *record;
        const char *k = p->kind_string ? p->kind_string : "";
        if (strstr(k, "THREAD"))
        {
            kind = XXSYM_SYM_TLS;
        }
        else if (strstr(k, "DATA"))
        {
            kind = XXSYM_SYM_DATA;
        }
        else if (strstr(k, "PUB"))
        {
            kind = XXSYM_SYM_PUBLIC;
        }
        else if (strstr(k, "CONSTANT"))
        {
            kind = XXSYM_SYM_CONSTANT;
        }
        if (!kind || kind == XXSYM_SYM_PUBLIC)
        {
            continue;
        }
        rva = xxsym_s_pdb_rva(s->map, &s->sections, p->segment, p->offset);
        if (rva == XX_MS_PDB_NO_RVA && kind != XXSYM_SYM_CONSTANT)
        {
            continue;
        }
        if (kind == XXSYM_SYM_CONSTANT)
        {
            rva = 0;
        }
        st = xxsym_s_add_symbol(&s->s, p->name, kind, rva, 0, rva, s->s.info.image_size > rva ? s->s.info.image_size : rva + 1, UINT64_MAX,
                                &record);
        if (st)
        {
            goto fail;
        }
        pdb_bound_symbol(s, record);
        record->symbol.type_id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, p->type_index);
    }
    xx_ms_pdb_symbol_list_free(&symbols);
    if (!xx_ms_pdb_get_public_symbols(s->pdb, (int32_t)(s->s.options.max_records > INT32_MAX ? INT32_MAX : s->s.options.max_records),
                                      &symbols))
    {
        st = XXSYM_E_OUT_OF_MEMORY;
        goto fail;
    }
    for (i = 0; i < symbols.count; i++)
    {
        const xx_ms_pdb_symbol *p = &symbols.items[i];
        uint64_t rva = xxsym_s_pdb_rva(s->map, &s->sections, p->segment, p->offset);
        xxsym_s_record *record;
        if (rva == XX_MS_PDB_NO_RVA)
        {
            continue;
        }
        st = xxsym_s_add_symbol(&s->s, p->name, XXSYM_SYM_PUBLIC, rva, 0, rva, s->s.info.image_size > rva ? s->s.info.image_size : rva + 1,
                                UINT64_MAX, &record);
        if (st)
        {
            goto fail;
        }
        pdb_bound_symbol(s, record);
    }
    xx_ms_pdb_symbol_list_free(&symbols);
    st = xxsym_s_finish(&s->s);
    if (st)
    {
        goto fail;
    }
    out->state = s;
    out->vtable = &vtable;
    out->info = s->s.info;
    s->s.options.cancel = NULL;
    s->s.options.user = NULL;
    return XXSYM_OK;
fail:
    xx_ms_pdb_symbol_list_free(&symbols);
    xx_mem_free(line_blocks);
    xxsym_s_close(s);
    return st;
}
