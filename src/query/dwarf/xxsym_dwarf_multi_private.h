/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Split CUs retain independent section/abbreviation/string/address contexts.
 * Only provider records and type IDs are joined, never raw DWARF offsets. */
static uint32_t dw_shift_type(uint32_t id, uint32_t base)
{
    return id ? id + base : 0;
}

static xxsym_status dw_merge_types(dw_state *s)
{
    dw_state *part;
    xxsym_ctype_db *db = &s->model.db;
    for (part = s->parts; part; part = part->next)
    {
        size_t i;
        xxsym_status status = dw_build_types(&part->s);
        if (status)
        {
            return status;
        }
        if (part->model.db.max_id > part->die_count * 4 + 31 || db->max_id >= part->type_base)
        {
            return XXSYM_E_LIMIT;
        }
        for (i = 0; i < part->model.db.count; i++)
        {
            const xxsym_ctype_type *source = &part->model.db.items[i];
            xxsym_ctype_type *type;
            uint32_t *args;
            xxsym_ctype_field *fields;
            size_t j;
            if (!source->id)
            {
                continue;
            }
            type = xxsym_ctype_add_type(db, source->id + part->type_base);
            if (!type)
            {
                return XXSYM_E_OUT_OF_MEMORY;
            }
            *type = *source;
            type->id += part->type_base;
            type->element = dw_shift_type(type->element, part->type_base);
            type->this_type = dw_shift_type(type->this_type, part->type_base);
            type->definition = dw_shift_type(type->definition, part->type_base);
            type->containing_type = dw_shift_type(type->containing_type, part->type_base);
            type->declared_type = dw_shift_type(type->declared_type, part->type_base);
            args = xxsym_ctype_copy_args(db, source->args, source->arg_count);
            fields = xxsym_ctype_copy_fields(db, source->fields.items, source->fields.count);
            if ((source->arg_count && !args) || (source->fields.count && !fields))
            {
                return XXSYM_E_OUT_OF_MEMORY;
            }
            type->args = args;
            type->fields.items = fields;
            for (j = 0; j < source->arg_count; j++)
            {
                args[j] = dw_shift_type(args[j], part->type_base);
            }
            for (j = 0; j < source->fields.count; j++)
            {
                size_t k;
                xxsym_ctype_method *methods;
                fields[j].type = dw_shift_type(fields[j].type, part->type_base);
                fields[j].vbptr_type = dw_shift_type(fields[j].vbptr_type, part->type_base);
                methods = xxsym_ctype_copy_methods(db, fields[j].methods, fields[j].method_count);
                if (fields[j].method_count && !methods)
                {
                    return XXSYM_E_OUT_OF_MEMORY;
                }
                fields[j].methods = methods;
                for (k = 0; k < fields[j].method_count; k++)
                {
                    methods[k].type = dw_shift_type(methods[k].type, part->type_base);
                }
            }
        }
    }
    return XXSYM_OK;
}

static xxsym_status dw_split_multi(dw_state *s, const xxsym_backend_input *input, const xxsym_module_options *options)
{
    xxsym_backend_input shared_input = *input;
    uint64_t units = s->line_dwarf ? 0 : xx_dwarf_get_number_of_units(s->dwarf);
    uint64_t unit_index;
    uint64_t type_base = 0;
    size_t total_dies = 0;
    dw_state *part;
    xxsym_status status;
    size_t part_count = 0;
    size_t legacy_count;
    dw_state **tail = &s->parts;
    shared_input.image = s->s.image;
    for (unit_index = 0; unit_index < units; unit_index++)
    {

        const xx_dwarf_unit *unit = xx_dwarf_get_unit(s->dwarf, unit_index);
        if (!dw_unit_signature(s->dwarf, unit) || unit->unit_type == 5 || unit->unit_type == 6)
        {
            continue;
        }
        if (type_base > UINT32_MAX - 32u || part_count >= 65535)
        {
            return XXSYM_E_LIMIT;
        }
        part = xx_mem_calloc(1, sizeof(*part));
        if (!part)
        {
            return XXSYM_E_OUT_OF_MEMORY;
        }
        xxsym_s_init(&part->s, XXSYM_SOURCE_DWARF, options);
        part->s.info = s->s.info;
        part->s.mips_cc = s->s.mips_cc; /* ABI facts the unit header cannot give */
        part->s.mips_fp64 = s->s.mips_fp64;
        part->s.destroy = dw_destroy;
        part->s.build_types = dw_build_types;
        part->s.build_function = dw_function;
        part->s.build_inline = dw_inline;
        xxsym_dwarf_ctype_init(&part->model);
        part->package_owner = s;
        part->windows_abi = s->windows_abi;
        part->type_base = 0;
        part->id_base = (uint64_t)(part_count + 1) << 40;
        part->borrowed_line_dwarf = true;
        part->dwarf = s->dwarf;
        status = dw_split(part, &shared_input, options, unit_index);
        if (status || part->dwarf == s->dwarf)
        {
            if (part->dwarf == s->dwarf)
            {
                part->dwarf = NULL;
            }
            xxsym_s_close(&part->s);
            if (status)
            {
                return status;
            }
            continue;
        }
        *tail = part;
        tail = &part->next;
        part_count++;
    }
    if (s->document_only)
    {
        bool types = false;
        dw_state *context = s;
        do {
            uint64_t n;
            for (n = 0; n < xx_dwarf_get_number_of_units(context->dwarf); n++) {
                const xx_dwarf_unit *u = xx_dwarf_get_unit(context->dwarf, n);
                if (u->unit_type == 2 || u->unit_type == 6) { types = true; break; }
            }
            context = context == s ? s->parts : context->next;
        } while (!types && context);
        if (!types) {
            dw_package *pkg;
            for (pkg = s->packages; pkg; pkg = pkg->next) {
                xx_query_section index = {0};
                bool compressed;
                if (!pkg->status && !dw_dwp_find(pkg, ".debug_tu_index", &index, &compressed) && index.size) {
                    types = true;
                    break;
                }
            }
        }
        /* CU-only documents never run query population or type completion. */
        if (!types) return XXSYM_OK;
    }
    status = dw_resolve_types(s, s->dwarf);
    if (status) return status;
    for (part = s->parts; part; part = part->next)
    {
        status = dw_resolve_types(part, part->dwarf);
        if (status) return status;
    }
    if (s->document_only) return XXSYM_OK;
    status = dw_populate(s, s->s.input_bytes, false);
    if (status) return status;
    total_dies = s->die_count;
    type_base = s->die_count * 4 + 32;
    for (part = s->parts; part; part = part->next)
    {
        size_t i;
        if (type_base > UINT32_MAX - 32u) return XXSYM_E_LIMIT;
        part->type_base = (uint32_t)type_base;
        status = dw_populate(part, NULL, true);
        if (status)
        {
            return status;
        }
        if (part->die_count > options->max_records - total_dies ||
            part->die_count > (UINT32_MAX - type_base - 32) / 4)
        {
            return XXSYM_E_LIMIT;
        }
        total_dies += part->die_count;
        type_base += part->die_count * 4 + 32;
        /* Every split CU uses its skeleton's original line context. The
         * native line index is shared and remains owned by the primary. */
        part->s.lines = s->s.lines;
        part->s.line_count = s->s.line_count;
        part->s.line_index = s->s.line_index;
        part->s.line_status = s->s.line_status;
        part->s.options.cancel = NULL;
        part->s.options.user = NULL;
        for (i = 0; i < part->s.count; i++)
        {
            const xxsym_s_record *source = &part->s.records[i];
            xxsym_s_record *record;
            status = xxsym_s_add_symbol(&s->s, source->symbol.raw_name, source->symbol.kind, source->symbol.rva,
                                       source->symbol.size, source->section_start, source->section_end, source->native_id, &record);
            if (status)
            {
                return status;
            }
            record->function = source->function;
            record->function.symbol = record->symbol;
            record->symbol.type_id = source->symbol.type_id;
            record->owner = &part->s;
        }
    }
    legacy_count = s->s.count;
    status = dw_append_indexed(s, s);
    if (status) return status;
    for (part = s->parts; part; part = part->next)
    {
        status = dw_append_indexed(part, s);
        if (status) return status;
    }
    status = dw_data_sizes(s, legacy_count);
    if (status) return status;
    if (s->parts || s->s.count != legacy_count)
    {
        /* Rebuild after adding split and indexed data records. Lines retain their existing
         * index, which the children borrow. */
        xxsym_s_interval *line_index = s->s.line_index;
        xxsym_s_interval *rebuilt_lines;
        xx_mem_free(s->s.symbol_index);
        xx_mem_free(s->s.rva_index);
        s->s.symbol_index = NULL;
        s->s.rva_index = NULL;
        s->s.line_index = NULL;
        status = xxsym_s_finish(&s->s);
        rebuilt_lines = s->s.line_index;
        s->s.line_index = line_index;
        xx_mem_free(rebuilt_lines);
        return status;
    }
    return XXSYM_OK;
}
