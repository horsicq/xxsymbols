/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Type contributions are resolved before publishing provider records. Imports
 * own decoded contexts; offsets from different DWO files are never conflated. */
static bool dw_has_type_units(const xx_dwarf *reader)
{
    uint64_t i;
    for (i = 0; i < xx_dwarf_get_number_of_units(reader); i++) {
        const xx_dwarf_unit *u = xx_dwarf_get_unit(reader, i);
        if (u->unit_type == 2 || u->unit_type == 6) return true;
    }
    return false;
}

static xxsym_status dw_import_type(dw_state *s, xx_dwarf *dst, const xx_dwarf *src, uint64_t index, const char *path)
{
    dw_state *owner = s->package_owner ? s->package_owner : s;
    const xx_dwarf_unit *unit = xx_dwarf_get_unit(src, index);
    uint64_t bytes, i;
    int result;
    xxsym_status st = xxsym_s_poll(&owner->s);
    if (st) return st;
    if (!unit) return XXSYM_E_BAD_FORMAT;
    if ((unit->unit_type == 2 || unit->unit_type == 6) && !xx_dwarf_resolve_type_signature(src, unit->type_signature))
        return dw_note(owner, path, "unusable type contribution: signature 0x%016llx has an invalid type_offset",
                       (unsigned long long)unit->type_signature);
    if (unit->type_signature && xx_dwarf_resolve_type_signature(dst, unit->type_signature)) return XXSYM_OK;
    bytes = unit->length + (unit->offset_size == 8 ? 12U : 4U);
    if (bytes < unit->length) return XXSYM_E_BAD_FORMAT;
    for (i = unit->die_index; i < (uint64_t)unit->die_index + unit->die_count; i++)
    {
        const xx_dwarf_die *die = xx_dwarf_get_die(src, i);
        uint64_t j;
        if (((i - unit->die_index) & 255U) == 0 && (st = xxsym_s_poll(&owner->s)) != XXSYM_OK) return st;
        for (j = 0; j < die->attribute_count; j++)
        {
            const xx_dwarf_attribute *a = xx_dwarf_get_die_attribute(src, die, j);
            size_t n = a->string_value ? strlen(a->string_value) + 1U : 0;
            if (n > UINT64_MAX - bytes) return XXSYM_E_LIMIT;
            bytes += n;
        }
    }
    if (owner->package_bytes > s->s.options.max_input_bytes ||
        owner->type_bytes > s->s.options.max_input_bytes - owner->package_bytes ||
        bytes > s->s.options.max_input_bytes - owner->package_bytes - owner->type_bytes)
        return XXSYM_E_LIMIT;
    result = xx_dwarf_import_unit(dst, src, index, s->s.options.max_records, s->s.options.max_input_bytes);
    if (result == 1) return XXSYM_E_OUT_OF_MEMORY;
    if (result == 3) return XXSYM_E_LIMIT;
    if (result)
    {
        st = dw_note(owner, path, "unusable type contribution for signature 0x%016llx", (unsigned long long)unit->type_signature);
        return st ? st : XXSYM_E_BAD_FORMAT;
    }
    owner->type_bytes += bytes;
    return XXSYM_OK;
}

/* The TU index and section views are cached once; only the selected row's
 * DIEs/abbreviations are decoded. The CU and TU index may list different
 * section columns, so each has an independent validated context. */
static xxsym_status dw_dwp_type_reader(dw_state *s, dw_package *pkg, uint64_t signature, xx_dwarf **out)
{
    dw_state *owner = s->package_owner ? s->package_owner : s;
    dw_package *tu;
    xx_dwarf_section sections[10] = {{0}};
    xx_dwarf_section_set set = {0};
    xx_dwarf_open_status rs;
    size_t lo = 0, hi, count = 0;
    uint64_t column, row;
    xxsym_status st;
    *out = NULL;
    if (!pkg->types_loaded)
    {
        xxsym_s_native view;
        pkg->types = xx_mem_calloc(1, sizeof(*pkg->types));
        if (!pkg->types) return XXSYM_E_OUT_OF_MEMORY;
        tu = pkg->types;
        tu->parent_views = pkg;
        xxsym_s_init(&view, XXSYM_SOURCE_DWARF, &s->s.options);
        view.input_bytes = xxsym_input_bytes(pkg->image);
        view.input_size = xxsym_input_size(pkg->image);
        pkg->types_status = dw_dwp_index(tu, &view, s->s.options.max_input_bytes - owner->package_bytes - owner->type_bytes, true);
        pkg->types_loaded = true;
        if (!pkg->types_status) owner->package_bytes += tu->decoded_bytes;
        else
        {
            dw_state failed = {0};
            failed.packages = tu;
            dw_packages_free(&failed);
            pkg->types = NULL; /* Keep only the failure status, no uncharged views. */
        }
        if (pkg->types_status == XXSYM_E_BAD_FORMAT || pkg->types_status == XXSYM_E_LIMIT)
        {
            st = dw_note(owner, pkg->path, "unusable .debug_tu_index or type sections (%s)",
                         pkg->types_status == XXSYM_E_LIMIT ? "budget/record limit" : "corrupt contribution");
            if (st) return st;
        }
    }
    if (pkg->types_status) return pkg->types_status;
    tu = pkg->types;
    hi = tu->entry_count;
    while (lo < hi)
    {
        size_t mid = lo + (hi - lo) / 2;
        if (tu->entries[mid].signature < signature) lo = mid + 1;
        else hi = mid;
    }
    if (lo == tu->entry_count || tu->entries[lo].signature != signature) return XXSYM_E_NOT_FOUND;
    row = tu->entries[lo].row - 1;
    for (column = 0; column < tu->columns; column++)
    {
        uint64_t cell = row * tu->columns + column;
        uint64_t begin = xx_query_read_uint(tu->index + (size_t)(tu->offsets + cell * 4), 4, tu->elf.big_endian);
        uint64_t length = xx_query_read_uint(tu->index + (size_t)(tu->sizes + cell * 4), 4, tu->elf.big_endian);
        if (!length || !tu->names[column] || !tu->data[column]) continue;
        /* Package offsets are relative to the selected contribution, as in
         * the CU reader. Abbrev and string-offset tables stay row-local. */
        sections[count].name = tu->names[column];
        sections[count].data = tu->data[column] + (size_t)begin;
        sections[count++].size = length;
    }
    sections[count].name = ".debug_str.dwo";
    sections[count].data = tu->data[9];
    sections[count++].size = tu->sections[9].size;
    set.sections = sections; set.section_count = count;
    set.big_endian = tu->elf.big_endian; set.address_size = tu->elf.address_size;
    *out = xx_dwarf_open_sections_shared(&set, NULL, UINT32_MAX, &rs);
    if (rs == XX_DWARF_OPEN_OUT_OF_MEMORY) return XXSYM_E_OUT_OF_MEMORY;
    if (*out && xx_dwarf_resolve_type_signature(*out, signature)) return XXSYM_OK;
    xx_dwarf_free(*out); *out = NULL;
    st = dw_note(owner, pkg->path, "unusable type contribution for signature 0x%016llx", (unsigned long long)signature);
    return st ? st : XXSYM_E_BAD_FORMAT;
}

static xxsym_status dw_resolve_types(dw_state *s, xx_dwarf *reader)
{
    dw_state *owner = s->package_owner ? s->package_owner : s;
    uint64_t i;
    /* A growing work list also resolves signatures referenced by imported
     * types. Existing signature entries break cycles without recursion. */
    for (i = 0; i < xx_dwarf_get_number_of_dies(reader); i++)
    {
        uint64_t j, count = xx_dwarf_get_die(reader, i)->attribute_count;
        xxsym_status polled;
        if ((i & 255U) == 0 && (polled = xxsym_s_poll(&owner->s)) != XXSYM_OK) return polled;
        for (j = 0; j < count; j++)
        {
            const xx_dwarf_attribute *a = xx_dwarf_get_die_attribute(reader, xx_dwarf_get_die(reader, i), j);
            const xx_dwarf *source = NULL;
            const xx_dwarf_unit *unit = NULL;
            xx_dwarf *temporary = NULL;
            dw_type_source *loose;
            dw_package *pkg;
            uint64_t signature, n;
            const char *path = "main image";
            xxsym_status st;
            if (a->kind != XX_DWARF_VALUE_TYPE_SIGNATURE) continue;
            signature = a->unsigned_value;
            if (xx_dwarf_resolve_type_signature(reader, signature)) continue;
            st = xxsym_s_poll(&owner->s);
            if (st) return st;
            source = owner->line_dwarf ? owner->line_dwarf : owner->dwarf;
            unit = xx_dwarf_resolve_type_signature(source, signature) ? xx_dwarf_find_unit_by_signature(source, signature) : NULL;
            for (loose = owner->type_sources; !unit && loose; loose = loose->next)
            {
                source = loose->reader; path = loose->path;
                unit = xx_dwarf_resolve_type_signature(source, signature) ? xx_dwarf_find_unit_by_signature(source, signature) : NULL;
            }
            for (pkg = owner->packages; !unit && pkg; pkg = pkg->next)
            {
                if (pkg->status || !pkg->image) continue;
                st = dw_dwp_type_reader(s, pkg, signature, &temporary);
                if (st == XXSYM_E_OUT_OF_MEMORY || st == XXSYM_E_CANCELLED || st == XXSYM_E_LIMIT) return st;
                if (!st)
                {
                    source = temporary; path = pkg->path;
                    unit = xx_dwarf_find_unit_by_signature(source, signature);
                }
            }
            if (!unit) continue;
            for (n = 0; n < xx_dwarf_get_number_of_units(source); n++)
                if (xx_dwarf_get_unit(source, n) == unit) break;
            st = dw_import_type(s, reader, source, n, path);
            xx_dwarf_free(temporary);
            if (st) return st;
        }
    }
    return XXSYM_OK;
}
