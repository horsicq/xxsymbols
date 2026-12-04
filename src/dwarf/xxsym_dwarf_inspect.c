/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_dwarf_inspect.h"
#include "xxsymbols/xxsym_dwarf.h"
#include "xxfclib/memory/xx_memory.h"
#include <stdio.h>
#include <string.h>
static bool index_cancelled(const xxsym_dwarf_index_options *options)
{
    return options && options->cancelled && options->cancelled(options->user);
}
static bool index_progress(const xxsym_dwarf_index_options *options, const char *status, size_t current, size_t total)
{
    return !index_cancelled(options) && (!options || !options->progress || options->progress(options->user, status, current, total));
}
/* Open-addressed offset -> program index map. No repeated linear searches. */
typedef struct lp_slot { uint64_t offset; size_t value; } lp_slot;
typedef struct lp_map { const xxsym_dwarf_index_options *options; lp_slot *slots; size_t capacity; size_t count; } lp_map;

static size_t lp_hash(uint64_t value)
{
    value ^= value >> 33;
    value *= UINT64_C(0xff51afd7ed558ccd);
    value ^= value >> 33;
    return (size_t)value;
}

static size_t lp_find(const lp_map *map, uint64_t offset)
{
    size_t i;
    if (!map->capacity) return (size_t)-1;
    i = lp_hash(offset) & (map->capacity - 1u);
    while (map->slots[i].value) {
        if (map->slots[i].offset == offset) return map->slots[i].value - 1u;
        i = (i + 1u) & (map->capacity - 1u);
    }
    return (size_t)-1;
}

static bool lp_insert(lp_map *map, uint64_t offset, size_t index)
{
    size_t i;
    if ((map->count + 1u) * 2u >= map->capacity) {
        size_t capacity = map->capacity ? map->capacity * 2u : 32u;
        lp_slot *slots = (lp_slot *)xx_mem_calloc(capacity, sizeof(*slots));
        if (!slots) return false;
        for (i = 0; i < map->capacity; i++) {
            if ((i & 1023u) == 0u && index_cancelled(map->options)) { xx_mem_free(slots); return false; }
            if (map->slots[i].value) {
                size_t j = lp_hash(map->slots[i].offset) & (capacity - 1u);
                while (slots[j].value) j = (j + 1u) & (capacity - 1u);
                slots[j] = map->slots[i];
            }
        }
        xx_mem_free(map->slots); map->slots = slots; map->capacity = capacity;
    }
    i = lp_hash(offset) & (map->capacity - 1u);
    while (map->slots[i].value) i = (i + 1u) & (map->capacity - 1u);
    map->slots[i].offset = offset; map->slots[i].value = index + 1u; map->count++;
    return true;
}

static size_t lp_add(xxsym_dwarf_index *doc, lp_map *map, size_t *capacity, uint64_t offset)
{
    size_t index = lp_find(map, offset);
    xxsym_dwarf_line_program *program;
    if (index != (size_t)-1) return index;
    if (doc->line_program_count == *capacity) {
        size_t grown = *capacity ? *capacity * 2u : 16u;
        xxsym_dwarf_line_program *bigger = (xxsym_dwarf_line_program *)xx_mem_realloc(doc->line_programs, grown * sizeof(*bigger));
        if (!bigger) return (size_t)-1;
        doc->line_programs = bigger; *capacity = grown;
    }
    index = doc->line_program_count;
    if (!lp_insert(map, offset, index)) return (size_t)-1;
    program = &doc->line_programs[index];
    memset(program, 0, sizeof(*program));
    program->offset = offset; program->unit_index = (size_t)-1;
    doc->line_program_count++;
    return index;
}

static bool build_index(const xx_dwarf *dwarf, xxsym_dwarf_index *doc, const xxsym_dwarf_index_options *options)
{
    xxsym_dwarf_info summary;
    lp_map map = {0};
    size_t capacity = 0, i, lp, files, rows, dies, parents, pos;
    size_t *file_cursor = NULL, *row_cursor = NULL, *child_cursor = NULL;
    uint32_t sec;
    bool ok = false;

    map.options = options;
    xxsym_dwarf_get_info(dwarf, &summary);
    doc->section_count = summary.section_count;
    doc->total_size = summary.section_bytes;
    doc->max_version = summary.max_version;
    doc->tu_count = summary.type_units;
    doc->cu_count = summary.compile_units;
    for (sec = 0; sec < XX_DWARF_SECTION_COUNT; sec++) {
        if (!index_progress(options, "Counting sections", sec, XX_DWARF_SECTION_COUNT)) goto cleanup;
    }
    doc->unit_count = xx_dwarf_get_number_of_units(dwarf);
    doc->abbrev_count = xx_dwarf_get_number_of_abbreviations(dwarf);
    doc->die_count = xx_dwarf_get_number_of_dies(dwarf);
    doc->line_file_count = xx_dwarf_get_number_of_line_files(dwarf);
    doc->line_row_count = xx_dwarf_get_number_of_line_rows(dwarf);
    doc->source_file_count = xx_dwarf_get_number_of_source_files(dwarf);
    doc->unhandled_relocs = xx_dwarf_get_number_of_unhandled_relocations(dwarf);
    doc->has_valid_lines = xx_dwarf_has_valid_line_table(dwarf);
    doc->big_endian = xx_dwarf_is_big_endian(dwarf);
    for (i = 0; i < (size_t)doc->unit_count; i++) {
        if ((i & 1023u) == 0u && !index_progress(options, "Counting units", i, (size_t)doc->unit_count)) goto cleanup;
    }

    files = (size_t)doc->line_file_count; rows = (size_t)doc->line_row_count; dies = (size_t)doc->die_count;
    if ((uint64_t)files != doc->line_file_count || (uint64_t)rows != doc->line_row_count ||
        (uint64_t)dies != doc->die_count || doc->unit_count > SIZE_MAX - dies - 1u) goto oom;
    /* Count and fill a CSR child index. Each UI page is an O(page size) slice. */
    parents = dies + (size_t)doc->unit_count;
    doc->child_starts = (size_t *)xx_mem_calloc(parents + 1u, sizeof(size_t));
    doc->child_indices = dies ? (uint32_t *)xx_mem_alloc(dies * sizeof(uint32_t)) : NULL;
    child_cursor = parents ? (size_t *)xx_mem_calloc(parents, sizeof(size_t)) : NULL;
    if (!doc->child_starts || (dies && !doc->child_indices) || (parents && !child_cursor)) goto oom;
    for (i = 0; i < dies; i++) {
        const xx_dwarf_die *die = xx_dwarf_get_die(dwarf, (uint64_t)i);
        size_t parent;
        if ((i & 1023u) == 0u && !index_progress(options, "Counting DIE children", i, dies)) goto cleanup;
        if (!die || die->unit_index >= doc->unit_count) continue;
        parent = die->parent_index == XX_DWARF_INDEX_NONE ? dies + die->unit_index : (size_t)die->parent_index;
        if (parent < parents) doc->child_starts[parent + 1u]++;
    }
    for (i = 0; i < parents; i++) {
        if ((i & 1023u) == 0u && !index_progress(options, "Indexing DIE pages", i, parents)) goto cleanup;
        doc->child_starts[i + 1u] += doc->child_starts[i];
    }
    for (i = 0; i < dies; i++) {
        const xx_dwarf_die *die = xx_dwarf_get_die(dwarf, (uint64_t)i);
        size_t parent;
        if ((i & 1023u) == 0u && !index_progress(options, "Filling DIE pages", i, dies)) goto cleanup;
        if (!die || die->unit_index >= doc->unit_count) continue;
        parent = die->parent_index == XX_DWARF_INDEX_NONE ? dies + die->unit_index : (size_t)die->parent_index;
        if (parent < parents) doc->child_indices[doc->child_starts[parent] + child_cursor[parent]++] = (uint32_t)i;
    }
    for (i = 0; i < files; i++) {
        const xx_dwarf_line_file *file = xx_dwarf_get_line_file(dwarf, (uint64_t)i);
        if ((i & 1023u) == 0u && !index_progress(options, "Counting line files", i, files)) goto cleanup;
        if (!file) continue;
        lp = lp_add(doc, &map, &capacity, file->line_program_offset);
        if (lp == (size_t)-1) goto oom;
        doc->line_programs[lp].file_count++;
    }
    for (i = 0; i < rows; i++) {
        const xx_dwarf_line_row *row = xx_dwarf_get_line_row(dwarf, (uint64_t)i);
        if ((i & 1023u) == 0u && !index_progress(options, "Counting line rows", i, rows)) goto cleanup;
        if (!row) continue;
        lp = lp_add(doc, &map, &capacity, row->line_program_offset);
        if (lp == (size_t)-1) goto oom;
        doc->line_programs[lp].row_count++;
    }
    file_cursor = (size_t *)xx_mem_calloc(doc->line_program_count + 1u, sizeof(size_t));
    row_cursor = (size_t *)xx_mem_calloc(doc->line_program_count + 1u, sizeof(size_t));
    doc->lp_file_indices = files ? (size_t *)xx_mem_alloc(files * sizeof(size_t)) : NULL;
    doc->lp_file_numbers = files ? (uint64_t *)xx_mem_alloc(files * sizeof(uint64_t)) : NULL;
    doc->lp_row_indices = rows ? (size_t *)xx_mem_alloc(rows * sizeof(size_t)) : NULL;
    if (!file_cursor || !row_cursor || (files && (!doc->lp_file_indices || !doc->lp_file_numbers)) || (rows && !doc->lp_row_indices)) goto oom;
    pos = 0;
    for (i = 0; i < doc->line_program_count; i++) {
        if ((i & 1023u) == 0u && !index_progress(options, "Indexing file pages", i, doc->line_program_count)) goto cleanup;
        doc->line_programs[i].file_start = pos; pos += doc->line_programs[i].file_count;
        doc->line_programs[i].version = xxsym_dwarf_line_program_version(dwarf, doc->line_programs[i].offset);
    }
    pos = 0;
    for (i = 0; i < doc->line_program_count; i++) {
        if ((i & 1023u) == 0u && !index_progress(options, "Indexing row pages", i, doc->line_program_count)) goto cleanup;
        doc->line_programs[i].row_start = pos; pos += doc->line_programs[i].row_count;
    }
    for (i = 0; i < files; i++) {
        const xx_dwarf_line_file *file = xx_dwarf_get_line_file(dwarf, (uint64_t)i);
        size_t local;
        if ((i & 1023u) == 0u && !index_progress(options, "Filling file pages", i, files)) goto cleanup;
        if (!file) continue;
        lp = lp_find(&map, file->line_program_offset);
        if (lp == (size_t)-1) goto oom;
        local = file_cursor[lp]++;
        pos = doc->line_programs[lp].file_start + local;
        doc->lp_file_indices[pos] = i;
        doc->lp_file_numbers[pos] = (uint64_t)local + (doc->line_programs[lp].version >= 5u ? 0u : 1u);
    }
    for (i = 0; i < rows; i++) {
        const xx_dwarf_line_row *row = xx_dwarf_get_line_row(dwarf, (uint64_t)i);
        if ((i & 1023u) == 0u && !index_progress(options, "Filling row pages", i, rows)) goto cleanup;
        if (!row) continue;
        lp = lp_find(&map, row->line_program_offset);
        if (lp == (size_t)-1) goto oom;
        doc->lp_row_indices[doc->line_programs[lp].row_start + row_cursor[lp]++] = i;
    }
    for (i = 0; i < (size_t)doc->unit_count; i++) {
        const xx_dwarf_unit *unit = xx_dwarf_get_unit(dwarf, (uint64_t)i);
        if ((i & 1023u) == 0u && !index_progress(options, "Associating line programs", i, (size_t)doc->unit_count)) goto cleanup;
        if (!unit || unit->statement_list == UINT64_MAX) continue;
        lp = lp_find(&map, unit->statement_list);
        if (lp != (size_t)-1 && doc->line_programs[lp].unit_index == (size_t)-1) doc->line_programs[lp].unit_index = i;
    }
    ok = index_progress(options, "Index complete", 1u, 1u);
    goto cleanup;
oom:
    /* Allocation failure; caller presents the diagnostic. */
cleanup:
    xx_mem_free(map.slots); xx_mem_free(file_cursor); xx_mem_free(row_cursor); xx_mem_free(child_cursor);
    return ok;
}
void xxsym_dwarf_index_free(xxsym_dwarf_index *index)
{
    if (!index) return;
    xx_mem_free(index->line_programs); xx_mem_free(index->lp_file_indices);
    xx_mem_free(index->lp_row_indices); xx_mem_free(index->lp_file_numbers);
    xx_mem_free(index->child_starts); xx_mem_free(index->child_indices);
    memset(index, 0, sizeof(*index));
}
bool xxsym_dwarf_index_build(const xx_dwarf *dwarf, xxsym_dwarf_index *index, const xxsym_dwarf_index_options *options)
{
    if (!index || !dwarf) return false;
    xxsym_dwarf_index_free(index);
    if (build_index(dwarf, index, options)) return true;
    xxsym_dwarf_index_free(index);
    return false;
}

static size_t utf8_sequence(const unsigned char *text)
{
    unsigned char c = text[0];

    if (c < 0x80) {
        return 1;
    } else if ((c >= 0xC2) && (c <= 0xDF)) {
        return ((text[1] & 0xC0) == 0x80) ? 2 : 0;
    } else if ((c >= 0xE0) && (c <= 0xEF)) {
        unsigned char low = (c == 0xE0) ? 0xA0 : 0x80;
        unsigned char high = (c == 0xED) ? 0x9F : 0xBF;

        return ((text[1] >= low) && (text[1] <= high) && ((text[2] & 0xC0) == 0x80)) ? 3 : 0;
    } else if ((c >= 0xF0) && (c <= 0xF4)) {
        unsigned char low = (c == 0xF0) ? 0x90 : 0x80;
        unsigned char high = (c == 0xF4) ? 0x8F : 0xBF;

        return ((text[1] >= low) && (text[1] <= high) && ((text[2] & 0xC0) == 0x80) && ((text[3] & 0xC0) == 0x80)) ? 4 : 0;
    }

    return 0;
}
static char *display_text(const char *text)
{
    const unsigned char *cursor = (const unsigned char *)(text ? text : "");
    size_t invalid = 0;
    size_t length = 0;
    char *result;
    char *out;

    while (cursor[length]) {
        size_t step = utf8_sequence(cursor + length);

        invalid += (step == 0) ? 1u : 0u;
        length += step ? step : 1u;
    }

    result = (char *)xx_mem_alloc(length + invalid * 3u + 1u);

    if (!result) {
        return NULL;
    }

    out = result;

    while (*cursor) {
        size_t step = utf8_sequence(cursor);

        if (step) {
            memcpy(out, cursor, step);
            out += step;
            cursor += step;
        } else {
            static const char digits[] = "0123456789ABCDEF";
            unsigned char byte = *cursor++;

            *out++ = '\\';
            *out++ = 'x';
            *out++ = digits[byte >> 4];
            *out++ = digits[byte & 0x0F];
        }
    }

    *out = '\0';
    return result;
}
/* ---- DWARF name lookup tables -------------------------------------------- */

typedef struct name_entry {
    uint64_t id;
    const char *name;
} name_entry;

static const char *lookup_name(const name_entry *table, size_t count, uint64_t id, const char *prefix, char *buf, size_t cap)
{
    size_t i;

    for (i = 0; i < count; i++) {
        if (table[i].id == id) {
            return table[i].name;
        }
    }
    snprintf(buf, cap, "%s0x%llx", prefix, (unsigned long long)id);
    return buf;
}

const char *xxsym_dwarf_tag_name(uint64_t tag, char *buf, size_t cap)
{
    static const name_entry table[] = {
        {XX_DW_TAG_ARRAY_TYPE, "DW_TAG_array_type"},
        {XX_DW_TAG_CLASS_TYPE, "DW_TAG_class_type"},
        {XX_DW_TAG_ENTRY_POINT, "DW_TAG_entry_point"},
        {XX_DW_TAG_ENUMERATION_TYPE, "DW_TAG_enumeration_type"},
        {XX_DW_TAG_FORMAL_PARAMETER, "DW_TAG_formal_parameter"},
        {XX_DW_TAG_GLOBAL_SUBROUTINE, "DW_TAG_global_subroutine"},
        {XX_DW_TAG_GLOBAL_VARIABLE, "DW_TAG_global_variable"},
        {XX_DW_TAG_IMPORTED_DECLARATION, "DW_TAG_imported_declaration"},
        {XX_DW_TAG_LABEL, "DW_TAG_label"},
        {XX_DW_TAG_LEXICAL_BLOCK, "DW_TAG_lexical_block"},
        {XX_DW_TAG_LOCAL_VARIABLE, "DW_TAG_local_variable"},
        {XX_DW_TAG_MEMBER, "DW_TAG_member"},
        {XX_DW_TAG_POINTER_TYPE, "DW_TAG_pointer_type"},
        {XX_DW_TAG_REFERENCE_TYPE, "DW_TAG_reference_type"},
        {XX_DW_TAG_COMPILE_UNIT, "DW_TAG_compile_unit"},
        {XX_DW_TAG_STRING_TYPE, "DW_TAG_string_type"},
        {XX_DW_TAG_STRUCTURE_TYPE, "DW_TAG_structure_type"},
        {XX_DW_TAG_SUBROUTINE, "DW_TAG_subroutine"},
        {XX_DW_TAG_SUBROUTINE_TYPE, "DW_TAG_subroutine_type"},
        {XX_DW_TAG_TYPEDEF, "DW_TAG_typedef"},
        {XX_DW_TAG_UNION_TYPE, "DW_TAG_union_type"},
        {XX_DW_TAG_UNSPECIFIED_PARAMETERS, "DW_TAG_unspecified_parameters"},
        {XX_DW_TAG_VARIANT, "DW_TAG_variant"},
        {XX_DW_TAG_COMMON_BLOCK, "DW_TAG_common_block"},
        {XX_DW_TAG_COMMON_INCLUSION, "DW_TAG_common_inclusion"},
        {XX_DW_TAG_INHERITANCE, "DW_TAG_inheritance"},
        {XX_DW_TAG_INLINED_SUBROUTINE, "DW_TAG_inlined_subroutine"},
        {XX_DW_TAG_MODULE, "DW_TAG_module"},
        {XX_DW_TAG_PTR_TO_MEMBER_TYPE, "DW_TAG_ptr_to_member_type"},
        {XX_DW_TAG_SET_TYPE, "DW_TAG_set_type"},
        {XX_DW_TAG_SUBRANGE_TYPE, "DW_TAG_subrange_type"},
        {XX_DW_TAG_WITH_STMT, "DW_TAG_with_stmt"},
        {XX_DW_TAG_ACCESS_DECLARATION, "DW_TAG_access_declaration"},
        {XX_DW_TAG_BASE_TYPE, "DW_TAG_base_type"},
        {XX_DW_TAG_CATCH_BLOCK, "DW_TAG_catch_block"},
        {XX_DW_TAG_CONST_TYPE, "DW_TAG_const_type"},
        {XX_DW_TAG_CONSTANT, "DW_TAG_constant"},
        {XX_DW_TAG_ENUMERATOR, "DW_TAG_enumerator"},
        {XX_DW_TAG_FILE_TYPE, "DW_TAG_file_type"},
        {XX_DW_TAG_FRIEND, "DW_TAG_friend"},
        {XX_DW_TAG_NAMELIST, "DW_TAG_namelist"},
        {XX_DW_TAG_NAMELIST_ITEM, "DW_TAG_namelist_item"},
        {XX_DW_TAG_PACKED_TYPE, "DW_TAG_packed_type"},
        {XX_DW_TAG_SUBPROGRAM, "DW_TAG_subprogram"},
        {XX_DW_TAG_TEMPLATE_TYPE_PARAM, "DW_TAG_template_type_parameter"},
        {XX_DW_TAG_TEMPLATE_VALUE_PARAM, "DW_TAG_template_value_parameter"},
        {XX_DW_TAG_THROWN_TYPE, "DW_TAG_thrown_type"},
        {XX_DW_TAG_TRY_BLOCK, "DW_TAG_try_block"},
        {XX_DW_TAG_VARIANT_PART, "DW_TAG_variant_part"},
        {XX_DW_TAG_VARIABLE, "DW_TAG_variable"},
        {XX_DW_TAG_VOLATILE_TYPE, "DW_TAG_volatile_type"},
        {XX_DW_TAG_DWARF_PROCEDURE, "DW_TAG_dwarf_procedure"},
        {XX_DW_TAG_RESTRICT_TYPE, "DW_TAG_restrict_type"},
        {XX_DW_TAG_INTERFACE_TYPE, "DW_TAG_interface_type"},
        {XX_DW_TAG_NAMESPACE, "DW_TAG_namespace"},
        {XX_DW_TAG_IMPORTED_MODULE, "DW_TAG_imported_module"},
        {XX_DW_TAG_UNSPECIFIED_TYPE, "DW_TAG_unspecified_type"},
        {XX_DW_TAG_PARTIAL_UNIT, "DW_TAG_partial_unit"},
        {XX_DW_TAG_IMPORTED_UNIT, "DW_TAG_imported_unit"},
        {XX_DW_TAG_MUTABLE_TYPE, "DW_TAG_mutable_type"},
        {XX_DW_TAG_CONDITION, "DW_TAG_condition"},
        {XX_DW_TAG_SHARED_TYPE, "DW_TAG_shared_type"},
        {XX_DW_TAG_TYPE_UNIT, "DW_TAG_type_unit"},
        {XX_DW_TAG_RVALUE_REFERENCE_TYPE, "DW_TAG_rvalue_reference_type"},
        {XX_DW_TAG_TEMPLATE_ALIAS, "DW_TAG_template_alias"},
        {XX_DW_TAG_COARRAY_TYPE, "DW_TAG_coarray_type"},
        {XX_DW_TAG_GENERIC_SUBRANGE, "DW_TAG_generic_subrange"},
        {XX_DW_TAG_DYNAMIC_TYPE, "DW_TAG_dynamic_type"},
        {XX_DW_TAG_ATOMIC_TYPE, "DW_TAG_atomic_type"},
        {XX_DW_TAG_CALL_SITE, "DW_TAG_call_site"},
        {XX_DW_TAG_CALL_SITE_PARAMETER, "DW_TAG_call_site_parameter"},
        {XX_DW_TAG_SKELETON_UNIT, "DW_TAG_skeleton_unit"},
        {XX_DW_TAG_IMMUTABLE_TYPE, "DW_TAG_immutable_type"},
    };
    return lookup_name(table, sizeof(table) / sizeof(table[0]), tag, "DW_TAG_", buf, cap);
}

const char *xxsym_dwarf_attr_name(uint64_t attr, char *buf, size_t cap)
{
    static const name_entry table[] = {
        {XX_DW_AT_SIBLING, "DW_AT_sibling"},
        {XX_DW_AT_LOCATION, "DW_AT_location"},
        {XX_DW_AT_NAME, "DW_AT_name"},
        {XX_DW_AT_FUND_TYPE, "DW_AT_fund_type"},
        {XX_DW_AT_MOD_FUND_TYPE, "DW_AT_mod_fund_type"},
        {XX_DW_AT_USER_DEF_TYPE, "DW_AT_user_def_type"},
        {XX_DW_AT_MOD_U_D_TYPE, "DW_AT_mod_u_d_type"},
        {XX_DW_AT_ORDERING, "DW_AT_ordering"},
        {XX_DW_AT_SUBSCR_DATA, "DW_AT_subscr_data"},
        {XX_DW_AT_BYTE_SIZE, "DW_AT_byte_size"},
        {XX_DW_AT_BIT_OFFSET, "DW_AT_bit_offset"},
        {XX_DW_AT_BIT_SIZE, "DW_AT_bit_size"},
        {XX_DW_AT_ELEMENT_LIST, "DW_AT_element_list"},
        {XX_DW_AT_STMT_LIST, "DW_AT_stmt_list"},
        {XX_DW_AT_LOW_PC, "DW_AT_low_pc"},
        {XX_DW_AT_HIGH_PC, "DW_AT_high_pc"},
        {XX_DW_AT_LANGUAGE, "DW_AT_language"},
        {XX_DW_AT_MEMBER, "DW_AT_member"},
        {XX_DW_AT_DISCR, "DW_AT_discr"},
        {XX_DW_AT_DISCR_VALUE, "DW_AT_discr_value"},
        {XX_DW_AT_VISIBILITY, "DW_AT_visibility"},
        {XX_DW_AT_IMPORT, "DW_AT_import"},
        {XX_DW_AT_STRING_LENGTH, "DW_AT_string_length"},
        {XX_DW_AT_COMMON_REFERENCE, "DW_AT_common_reference"},
        {XX_DW_AT_COMP_DIR, "DW_AT_comp_dir"},
        {XX_DW_AT_CONST_VALUE, "DW_AT_const_value"},
        {XX_DW_AT_CONTAINING_TYPE, "DW_AT_containing_type"},
        {XX_DW_AT_DEFAULT_VALUE, "DW_AT_default_value"},
        {XX_DW_AT_INLINE, "DW_AT_inline"},
        {XX_DW_AT_IS_OPTIONAL, "DW_AT_is_optional"},
        {XX_DW_AT_LOWER_BOUND, "DW_AT_lower_bound"},
        {XX_DW_AT_PRODUCER, "DW_AT_producer"},
        {XX_DW_AT_PROTOTYPED, "DW_AT_prototyped"},
        {XX_DW_AT_RETURN_ADDR, "DW_AT_return_addr"},
        {XX_DW_AT_START_SCOPE, "DW_AT_start_scope"},
        {XX_DW_AT_BIT_STRIDE, "DW_AT_bit_stride"},
        {XX_DW_AT_UPPER_BOUND, "DW_AT_upper_bound"},
        {XX_DW_AT_ABSTRACT_ORIGIN, "DW_AT_abstract_origin"},
        {XX_DW_AT_ACCESSIBILITY, "DW_AT_accessibility"},
        {XX_DW_AT_ADDRESS_CLASS, "DW_AT_address_class"},
        {XX_DW_AT_ARTIFICIAL, "DW_AT_artificial"},
        {XX_DW_AT_BASE_TYPES, "DW_AT_base_types"},
        {XX_DW_AT_CALLING_CONVENTION, "DW_AT_calling_convention"},
        {XX_DW_AT_COUNT, "DW_AT_count"},
        {XX_DW_AT_DATA_MEMBER_LOCATION, "DW_AT_data_member_location"},
        {XX_DW_AT_DECL_COLUMN, "DW_AT_decl_column"},
        {XX_DW_AT_DECL_FILE, "DW_AT_decl_file"},
        {XX_DW_AT_DECL_LINE, "DW_AT_decl_line"},
        {XX_DW_AT_DECLARATION, "DW_AT_declaration"},
        {XX_DW_AT_DISCR_LIST, "DW_AT_discr_list"},
        {XX_DW_AT_ENCODING, "DW_AT_encoding"},
        {XX_DW_AT_EXTERNAL, "DW_AT_external"},
        {XX_DW_AT_FRAME_BASE, "DW_AT_frame_base"},
        {XX_DW_AT_FRIEND, "DW_AT_friend"},
        {XX_DW_AT_IDENTIFIER_CASE, "DW_AT_identifier_case"},
        {XX_DW_AT_MACRO_INFO, "DW_AT_macro_info"},
        {XX_DW_AT_NAMELIST_ITEM, "DW_AT_namelist_item"},
        {XX_DW_AT_PRIORITY, "DW_AT_priority"},
        {XX_DW_AT_SEGMENT, "DW_AT_segment"},
        {XX_DW_AT_SPECIFICATION, "DW_AT_specification"},
        {XX_DW_AT_STATIC_LINK, "DW_AT_static_link"},
        {XX_DW_AT_TYPE, "DW_AT_type"},
        {XX_DW_AT_USE_LOCATION, "DW_AT_use_location"},
        {XX_DW_AT_VARIABLE_PARAMETER, "DW_AT_variable_parameter"},
        {XX_DW_AT_VIRTUALITY, "DW_AT_virtuality"},
        {XX_DW_AT_VTABLE_ELEM_LOCATION, "DW_AT_vtable_elem_location"},
        {XX_DW_AT_ALLOCATED, "DW_AT_allocated"},
        {XX_DW_AT_ASSOCIATED, "DW_AT_associated"},
        {XX_DW_AT_DATA_LOCATION, "DW_AT_data_location"},
        {XX_DW_AT_BYTE_STRIDE, "DW_AT_byte_stride"},
        {XX_DW_AT_ENTRY_PC, "DW_AT_entry_pc"},
        {XX_DW_AT_USE_UTF8, "DW_AT_use_utf8"},
        {XX_DW_AT_EXTENSION, "DW_AT_extension"},
        {XX_DW_AT_RANGES, "DW_AT_ranges"},
        {XX_DW_AT_TRAMPOLINE, "DW_AT_trampoline"},
        {XX_DW_AT_CALL_COLUMN, "DW_AT_call_column"},
        {XX_DW_AT_CALL_FILE, "DW_AT_call_file"},
        {XX_DW_AT_CALL_LINE, "DW_AT_call_line"},
        {XX_DW_AT_DESCRIPTION, "DW_AT_description"},
        {XX_DW_AT_BINARY_SCALE, "DW_AT_binary_scale"},
        {XX_DW_AT_DECIMAL_SCALE, "DW_AT_decimal_scale"},
        {XX_DW_AT_SMALL, "DW_AT_small"},
        {XX_DW_AT_DECIMAL_SIGN, "DW_AT_decimal_sign"},
        {XX_DW_AT_DIGIT_COUNT, "DW_AT_digit_count"},
        {XX_DW_AT_PICTURE_STRING, "DW_AT_picture_string"},
        {XX_DW_AT_MUTABLE, "DW_AT_mutable"},
        {XX_DW_AT_THREADS_SCALED, "DW_AT_threads_scaled"},
        {XX_DW_AT_EXPLICIT, "DW_AT_explicit"},
        {XX_DW_AT_OBJECT_POINTER, "DW_AT_object_pointer"},
        {XX_DW_AT_ENDIANITY, "DW_AT_endianity"},
        {XX_DW_AT_ELEMENTAL, "DW_AT_elemental"},
        {XX_DW_AT_PURE, "DW_AT_pure"},
        {XX_DW_AT_RECURSIVE, "DW_AT_recursive"},
        {XX_DW_AT_SIGNATURE, "DW_AT_signature"},
        {XX_DW_AT_MAIN_SUBPROGRAM, "DW_AT_main_subprogram"},
        {XX_DW_AT_DATA_BIT_OFFSET, "DW_AT_data_bit_offset"},
        {XX_DW_AT_CONST_EXPR, "DW_AT_const_expr"},
        {XX_DW_AT_ENUM_CLASS, "DW_AT_enum_class"},
        {XX_DW_AT_LINKAGE_NAME, "DW_AT_linkage_name"},
        {XX_DW_AT_STRING_LENGTH_BIT_SIZE, "DW_AT_string_length_bit_size"},
        {XX_DW_AT_STRING_LENGTH_BYTE_SIZE, "DW_AT_string_length_byte_size"},
        {XX_DW_AT_RANK, "DW_AT_rank"},
        {XX_DW_AT_STR_OFFSETS_BASE, "DW_AT_str_offsets_base"},
        {XX_DW_AT_ADDR_BASE, "DW_AT_addr_base"},
        {XX_DW_AT_RNGLISTS_BASE, "DW_AT_rnglists_base"},
        {XX_DW_AT_DWO_NAME, "DW_AT_dwo_name"},
        {XX_DW_AT_REFERENCE, "DW_AT_reference"},
        {XX_DW_AT_RVALUE_REFERENCE, "DW_AT_rvalue_reference"},
        {XX_DW_AT_MACROS, "DW_AT_macros"},
        {XX_DW_AT_CALL_ALL_CALLS, "DW_AT_call_all_calls"},
        {XX_DW_AT_CALL_ALL_SOURCE_CALLS, "DW_AT_call_all_source_calls"},
        {XX_DW_AT_CALL_ALL_TAIL_CALLS, "DW_AT_call_all_tail_calls"},
        {XX_DW_AT_CALL_RETURN_PC, "DW_AT_call_return_pc"},
        {XX_DW_AT_CALL_VALUE, "DW_AT_call_value"},
        {XX_DW_AT_CALL_ORIGIN, "DW_AT_call_origin"},
        {XX_DW_AT_CALL_PARAMETER, "DW_AT_call_parameter"},
        {XX_DW_AT_CALL_PC, "DW_AT_call_pc"},
        {XX_DW_AT_CALL_TAIL_CALL, "DW_AT_call_tail_call"},
        {XX_DW_AT_CALL_TARGET, "DW_AT_call_target"},
        {XX_DW_AT_CALL_TARGET_CLOBBERED, "DW_AT_call_target_clobbered"},
        {XX_DW_AT_CALL_DATA_LOCATION, "DW_AT_call_data_location"},
        {XX_DW_AT_CALL_DATA_VALUE, "DW_AT_call_data_value"},
        {XX_DW_AT_NORETURN, "DW_AT_noreturn"},
        {XX_DW_AT_ALIGNMENT, "DW_AT_alignment"},
        {XX_DW_AT_EXPORT_SYMBOLS, "DW_AT_export_symbols"},
        {XX_DW_AT_DELETED, "DW_AT_deleted"},
        {XX_DW_AT_DEFAULTED, "DW_AT_defaulted"},
        {XX_DW_AT_LOCLISTS_BASE, "DW_AT_loclists_base"},
        {XX_DW_AT_MIPS_LINKAGE_NAME, "DW_AT_MIPS_linkage_name"},
        {XX_DW_AT_GNU_DWO_NAME, "DW_AT_GNU_dwo_name"},
        {XX_DW_AT_GNU_DWO_ID, "DW_AT_GNU_dwo_id"},
    };
    return lookup_name(table, sizeof(table) / sizeof(table[0]), attr, "DW_AT_", buf, cap);
}

const char *xxsym_dwarf_form_name(uint64_t form, char *buf, size_t cap)
{
    static const name_entry table[] = {
        {XX_DW_FORM_ADDR, "DW_FORM_addr"},
        {XX_DW_FORM_REF, "DW_FORM_ref"},
        {XX_DW_FORM_BLOCK2, "DW_FORM_block2"},
        {XX_DW_FORM_BLOCK4, "DW_FORM_block4"},
        {XX_DW_FORM_DATA2, "DW_FORM_data2"},
        {XX_DW_FORM_DATA4, "DW_FORM_data4"},
        {XX_DW_FORM_DATA8, "DW_FORM_data8"},
        {XX_DW_FORM_STRING, "DW_FORM_string"},
        {XX_DW_FORM_BLOCK, "DW_FORM_block"},
        {XX_DW_FORM_BLOCK1, "DW_FORM_block1"},
        {XX_DW_FORM_DATA1, "DW_FORM_data1"},
        {XX_DW_FORM_FLAG, "DW_FORM_flag"},
        {XX_DW_FORM_SDATA, "DW_FORM_sdata"},
        {XX_DW_FORM_STRP, "DW_FORM_strp"},
        {XX_DW_FORM_UDATA, "DW_FORM_udata"},
        {XX_DW_FORM_REF_ADDR, "DW_FORM_ref_addr"},
        {XX_DW_FORM_REF1, "DW_FORM_ref1"},
        {XX_DW_FORM_REF2, "DW_FORM_ref2"},
        {XX_DW_FORM_REF4, "DW_FORM_ref4"},
        {XX_DW_FORM_REF8, "DW_FORM_ref8"},
        {XX_DW_FORM_REF_UDATA, "DW_FORM_ref_udata"},
        {XX_DW_FORM_INDIRECT, "DW_FORM_indirect"},
        {XX_DW_FORM_SEC_OFFSET, "DW_FORM_sec_offset"},
        {XX_DW_FORM_EXPRLOC, "DW_FORM_exprloc"},
        {XX_DW_FORM_FLAG_PRESENT, "DW_FORM_flag_present"},
        {XX_DW_FORM_STRX, "DW_FORM_strx"},
        {XX_DW_FORM_ADDRX, "DW_FORM_addrx"},
        {XX_DW_FORM_REF_SUP4, "DW_FORM_ref_sup4"},
        {XX_DW_FORM_STRP_SUP, "DW_FORM_strp_sup"},
        {XX_DW_FORM_DATA16, "DW_FORM_data16"},
        {XX_DW_FORM_LINE_STRP, "DW_FORM_line_strp"},
        {XX_DW_FORM_REF_SIG8, "DW_FORM_ref_sig8"},
        {XX_DW_FORM_IMPLICIT_CONST, "DW_FORM_implicit_const"},
        {XX_DW_FORM_LOCLISTX, "DW_FORM_loclistx"},
        {XX_DW_FORM_RNGLISTX, "DW_FORM_rnglistx"},
        {XX_DW_FORM_REF_SUP8, "DW_FORM_ref_sup8"},
        {XX_DW_FORM_STRX1, "DW_FORM_strx1"},
        {XX_DW_FORM_STRX2, "DW_FORM_strx2"},
        {XX_DW_FORM_STRX3, "DW_FORM_strx3"},
        {XX_DW_FORM_STRX4, "DW_FORM_strx4"},
        {XX_DW_FORM_ADDRX1, "DW_FORM_addrx1"},
        {XX_DW_AT_LOCLISTS_BASE, "DW_AT_loclists_base"},
        {XX_DW_FORM_ADDRX2, "DW_FORM_addrx2"},
        {XX_DW_FORM_ADDRX3, "DW_FORM_addrx3"},
        {XX_DW_FORM_ADDRX4, "DW_FORM_addrx4"},
        {XX_DW_FORM_GNU_ADDR_INDEX, "DW_FORM_GNU_addr_index"},
        {XX_DW_FORM_GNU_STR_INDEX, "DW_FORM_GNU_str_index"},
        {XX_DW_FORM_GNU_REF_ALT, "DW_FORM_GNU_ref_alt"},
        {XX_DW_FORM_GNU_STRP_ALT, "DW_FORM_GNU_strp_alt"},
    };
    return lookup_name(table, sizeof(table) / sizeof(table[0]), form, "DW_FORM_", buf, cap);
}

const char *xxsym_dwarf_lang_name(uint64_t lang, char *buf, size_t cap)
{
    static const name_entry table[] = {
        {XX_DW_LANG_C89, "DW_LANG_C89"},
        {XX_DW_LANG_C, "DW_LANG_C"},
        {XX_DW_LANG_ADA83, "DW_LANG_Ada83"},
        {XX_DW_LANG_C_PLUS_PLUS, "DW_LANG_C_plus_plus"},
        {XX_DW_LANG_COBOL74, "DW_LANG_Cobol74"},
        {XX_DW_LANG_COBOL85, "DW_LANG_Cobol85"},
        {XX_DW_LANG_FORTRAN77, "DW_LANG_Fortran77"},
        {XX_DW_LANG_FORTRAN90, "DW_LANG_Fortran90"},
        {XX_DW_LANG_PASCAL83, "DW_LANG_Pascal83"},
        {XX_DW_LANG_MODULA2, "DW_LANG_Modula2"},
        {XX_DW_LANG_JAVA, "DW_LANG_Java"},
        {XX_DW_LANG_C99, "DW_LANG_C99"},
        {XX_DW_LANG_ADA95, "DW_LANG_Ada95"},
        {XX_DW_LANG_FORTRAN95, "DW_LANG_Fortran95"},
        {XX_DW_LANG_PLI, "DW_LANG_PLI"},
        {XX_DW_LANG_OBJC, "DW_LANG_ObjC"},
        {XX_DW_LANG_OBJC_PLUS_PLUS, "DW_LANG_ObjC_plus_plus"},
        {XX_DW_LANG_UPC, "DW_LANG_UPC"},
        {XX_DW_LANG_D, "DW_LANG_D"},
        {XX_DW_LANG_PYTHON, "DW_LANG_Python"},
        {XX_DW_LANG_OPENCL, "DW_LANG_OpenCL"},
        {XX_DW_LANG_GO, "DW_LANG_Go"},
        {XX_DW_LANG_MODULA3, "DW_LANG_Modula3"},
        {XX_DW_LANG_HASKELL, "DW_LANG_Haskell"},
        {XX_DW_LANG_C_PLUS_PLUS_03, "DW_LANG_C_plus_plus_03"},
        {XX_DW_LANG_C_PLUS_PLUS_11, "DW_LANG_C_plus_plus_11"},
        {XX_DW_LANG_OCAML, "DW_LANG_OCaml"},
        {XX_DW_LANG_RUST, "DW_LANG_Rust"},
        {XX_DW_LANG_C11, "DW_LANG_C11"},
        {XX_DW_LANG_SWIFT, "DW_LANG_Swift"},
        {XX_DW_LANG_JULIA, "DW_LANG_Julia"},
        {XX_DW_LANG_DYLAN, "DW_LANG_Dylan"},
        {XX_DW_LANG_C_PLUS_PLUS_14, "DW_LANG_C_plus_plus_14"},
        {XX_DW_LANG_FORTRAN03, "DW_LANG_Fortran03"},
        {XX_DW_LANG_FORTRAN08, "DW_LANG_Fortran08"},
        {XX_DW_LANG_RENDERSCRIPT, "DW_LANG_RenderScript"},
        {XX_DW_LANG_BLISS, "DW_LANG_BLISS"},
        {XX_DW_LANG_C_PLUS_PLUS_17, "DW_LANG_C_plus_plus_17"},
        {XX_DW_LANG_C_PLUS_PLUS_20, "DW_LANG_C_plus_plus_20"},
        {XX_DW_LANG_C17, "DW_LANG_C17"},
        {XX_DW_LANG_FORTRAN18, "DW_LANG_Fortran18"},
        {XX_DW_LANG_ADA2005, "DW_LANG_Ada2005"},
        {XX_DW_LANG_ADA2012, "DW_LANG_Ada2012"},
        {XX_DW_LANG_C_PLUS_PLUS_23, "DW_LANG_C_plus_plus_23"},
        {XX_DW_LANG_C23, "DW_LANG_C23"},
        {0x8001ULL, "DW_LANG_Mips_Assembler"},
        {0x8e57ULL, "DW_LANG_GOOGLE_RenderScript"},
        {0xb000ULL, "DW_LANG_BORLAND_Delphi"},
    };
    return lookup_name(table, sizeof(table) / sizeof(table[0]), lang, "DW_LANG_", buf, cap);
}

const char *xxsym_dwarf_encoding_name(uint64_t enc, char *buf, size_t cap)
{
    static const name_entry table[] = {
        {XX_DW_ATE_ADDRESS, "DW_ATE_address"},
        {XX_DW_ATE_BOOLEAN, "DW_ATE_boolean"},
        {XX_DW_ATE_COMPLEX_FLOAT, "DW_ATE_complex_float"},
        {XX_DW_ATE_FLOAT, "DW_ATE_float"},
        {XX_DW_ATE_SIGNED, "DW_ATE_signed"},
        {XX_DW_ATE_SIGNED_CHAR, "DW_ATE_signed_char"},
        {XX_DW_ATE_UNSIGNED, "DW_ATE_unsigned"},
        {XX_DW_ATE_UNSIGNED_CHAR, "DW_ATE_unsigned_char"},
        {XX_DW_ATE_IMAGINARY_FLOAT, "DW_ATE_imaginary_float"},
        {XX_DW_ATE_PACKED_DECIMAL, "DW_ATE_packed_decimal"},
        {XX_DW_ATE_NUMERIC_STRING, "DW_ATE_numeric_string"},
        {XX_DW_ATE_EDITED, "DW_ATE_edited"},
        {XX_DW_ATE_SIGNED_FIXED, "DW_ATE_signed_fixed"},
        {XX_DW_ATE_UNSIGNED_FIXED, "DW_ATE_unsigned_fixed"},
        {XX_DW_ATE_DECIMAL_FLOAT, "DW_ATE_decimal_float"},
        {XX_DW_ATE_UTF, "DW_ATE_UTF"},
        {XX_DW_ATE_UCS, "DW_ATE_UCS"},
        {XX_DW_ATE_ASCII, "DW_ATE_ASCII"},
    };
    return lookup_name(table, sizeof(table) / sizeof(table[0]), enc, "DW_ATE_", buf, cap);
}

const char *xxsym_dwarf_unit_type_name(uint16_t version, uint8_t ut)
{
    if (version < 5u && (ut == 0u)) {
        return "DW_UT_compile (pre-v5)";
    }
    switch (ut) {
        case 1: return "DW_UT_compile";
        case 2: return "DW_UT_type";
        case 3: return "DW_UT_partial";
        case 4: return "DW_UT_skeleton";
        case 5: return "DW_UT_split_compile";
        case 6: return "DW_UT_split_type";
        default: return "DW_UT_unknown";
    }
}

const char *xxsym_dwarf_section_name(uint32_t section_id)
{
    switch (section_id) {
        case XX_DWARF_SECTION_INFO: return ".debug_info";
        case XX_DWARF_SECTION_TYPES: return ".debug_types";
        case XX_DWARF_SECTION_ABBREV: return ".debug_abbrev";
        case XX_DWARF_SECTION_STR: return ".debug_str";
        case XX_DWARF_SECTION_LINE: return ".debug_line";
        case XX_DWARF_SECTION_LINE_STR: return ".debug_line_str";
        case XX_DWARF_SECTION_STR_OFFSETS: return ".debug_str_offsets";
        case XX_DWARF_SECTION_ADDR: return ".debug_addr";
        case XX_DWARF_SECTION_LOC: return ".debug_loc";
        case XX_DWARF_SECTION_LOCLISTS: return ".debug_loclists";
        case XX_DWARF_SECTION_RANGES: return ".debug_ranges";
        case XX_DWARF_SECTION_RNGLISTS: return ".debug_rnglists";
        case XX_DWARF_SECTION_FRAME: return ".debug_frame";
        default: return ".debug_unknown";
    }
}

const char *xxsym_dwarf_value_kind_name(xx_dwarf_value_kind_t kind)
{
    switch (kind) {
        case XX_DWARF_VALUE_NONE: return "none";
        case XX_DWARF_VALUE_UNSIGNED: return "unsigned";
        case XX_DWARF_VALUE_SIGNED: return "signed";
        case XX_DWARF_VALUE_STRING: return "string";
        case XX_DWARF_VALUE_REFERENCE: return "reference";
        case XX_DWARF_VALUE_BLOCK: return "block";
        case XX_DWARF_VALUE_ADDRESS_INDEX: return "addr_index";
        case XX_DWARF_VALUE_STRING_INDEX: return "str_index";
        case XX_DWARF_VALUE_LOCLIST_INDEX: return "loclist_index";
        case XX_DWARF_VALUE_RNGLIST_INDEX: return "rnglist_index";
        case XX_DWARF_VALUE_TYPE_SIGNATURE: return "type_sig";
        default: return "unknown";
    }
}

/* ---- Expression / block decoding ----------------------------------------- */

static bool read_uleb(const uint8_t *data, size_t size, size_t *pos, uint64_t *out)
{
    uint64_t val = 0;
    unsigned shift = 0;

    while (*pos < size) {
        uint8_t byte = data[(*pos)++];

        if (shift < 64u) {
            val |= (uint64_t)(byte & 0x7fu) << shift;
        }
        if ((byte & 0x80u) == 0u) {
            *out = val;
            return true;
        }
        shift += 7u;
        if (shift > 70u) {
            return false;
        }
    }
    return false;
}

static bool read_sleb(const uint8_t *data, size_t size, size_t *pos, int64_t *out)
{
    uint64_t val = 0;
    unsigned shift = 0;
    uint8_t byte = 0;

    while (*pos < size) {
        byte = data[(*pos)++];
        if (shift < 64u) {
            val |= (uint64_t)(byte & 0x7fu) << shift;
        }
        shift += 7u;
        if ((byte & 0x80u) == 0u) {
            if ((shift < 64u) && (byte & 0x40u)) {
                val |= (~UINT64_C(0)) << shift;
            }
            *out = (int64_t)val;
            return true;
        }
        if (shift > 70u) {
            return false;
        }
    }
    return false;
}

static uint64_t read_u_bytes(const uint8_t *data, size_t len, bool big_endian)
{
    uint64_t v = 0;
    size_t i;

    for (i = 0; i < len; i++) {
        size_t idx = big_endian ? i : (len - 1u - i);
        v = (v << 8) | (uint64_t)data[idx];
    }
    return v;
}

static void format_expr_or_block(const xx_dwarf *dwarf, const xx_dwarf_attribute *attr, char *buf, size_t cap)
{
    const uint8_t *bytes = xx_dwarf_get_attribute_block(dwarf, attr);
    size_t size = (size_t)attr->data_size;
    bool big = xx_dwarf_is_big_endian(dwarf);
    bool is_expr = (attr->form == XX_DW_FORM_EXPRLOC) || (attr->name == XX_DW_AT_LOCATION) ||
                   (attr->name == XX_DW_AT_DATA_MEMBER_LOCATION) || (attr->name == XX_DW_AT_FRAME_BASE) ||
                   (attr->name == XX_DW_AT_VTABLE_ELEM_LOCATION) || (attr->name == XX_DW_AT_STRING_LENGTH);
    size_t pos = 0;
    size_t used = 0;

    if (!bytes || (size == 0)) {
        snprintf(buf, cap, "[0 bytes]");
        return;
    }

    if (is_expr && (size <= 64u)) {
        const xx_dwarf_unit *unit = xx_dwarf_get_unit(dwarf, attr->unit_index);
        size_t addr_size = (unit && unit->address_size) ? unit->address_size : 8u;

        while ((pos < size) && (used + 16u < cap)) {
            uint8_t op = bytes[pos++];
            char piece[96];

            piece[0] = '\0';
            if (op == 0x03u) { /* DW_OP_addr */
                if (pos + addr_size <= size) {
                    snprintf(piece, sizeof(piece), "DW_OP_addr 0x%llx",
                             (unsigned long long)read_u_bytes(bytes + pos, addr_size, big));
                    pos += addr_size;
                }
            } else if ((op >= 0x30u) && (op <= 0x4fu)) {
                snprintf(piece, sizeof(piece), "DW_OP_lit%u", (unsigned)(op - 0x30u));
            } else if ((op >= 0x50u) && (op <= 0x6fu)) {
                snprintf(piece, sizeof(piece), "DW_OP_reg%u", (unsigned)(op - 0x50u));
            } else if ((op >= 0x70u) && (op <= 0x8fu)) {
                int64_t off = 0;
                if (read_sleb(bytes, size, &pos, &off)) {
                    snprintf(piece, sizeof(piece), "DW_OP_breg%u %+lld", (unsigned)(op - 0x70u), (long long)off);
                }
            } else if (op == 0x91u) { /* DW_OP_fbreg */
                int64_t off = 0;
                if (read_sleb(bytes, size, &pos, &off)) {
                    snprintf(piece, sizeof(piece), "DW_OP_fbreg %+lld", (long long)off);
                }
            } else if (op == 0x97u) {
                snprintf(piece, sizeof(piece), "DW_OP_push_object_address");
            } else if (op == 0x9cu) {
                snprintf(piece, sizeof(piece), "DW_OP_call_frame_cfa");
            } else if (op == 0x9fu) {
                snprintf(piece, sizeof(piece), "DW_OP_stack_value");
            } else if (op == 0x22u) {
                snprintf(piece, sizeof(piece), "DW_OP_plus");
            } else if (op == 0x23u) {
                uint64_t val = 0;
                if (read_uleb(bytes, size, &pos, &val)) {
                    snprintf(piece, sizeof(piece), "DW_OP_plus_uconst %llu", (unsigned long long)val);
                }
            } else if ((op == 0x08u) && (pos + 1u <= size)) {
                snprintf(piece, sizeof(piece), "DW_OP_const1u %u", (unsigned)bytes[pos++]);
            } else if ((op == 0x0au) && (pos + 2u <= size)) {
                snprintf(piece, sizeof(piece), "DW_OP_const2u %llu", (unsigned long long)read_u_bytes(bytes + pos, 2u, big));
                pos += 2u;
            } else if ((op == 0x0cu) && (pos + 4u <= size)) {
                snprintf(piece, sizeof(piece), "DW_OP_const4u 0x%llx", (unsigned long long)read_u_bytes(bytes + pos, 4u, big));
                pos += 4u;
            } else if ((op == 0x0eu) && (pos + 8u <= size)) {
                snprintf(piece, sizeof(piece), "DW_OP_const8u 0x%llx", (unsigned long long)read_u_bytes(bytes + pos, 8u, big));
                pos += 8u;
            } else if (op == 0x10u) {
                uint64_t val = 0;
                if (read_uleb(bytes, size, &pos, &val)) {
                    snprintf(piece, sizeof(piece), "DW_OP_constu %llu", (unsigned long long)val);
                }
            } else if (op == 0x11u) {
                int64_t val = 0;
                if (read_sleb(bytes, size, &pos, &val)) {
                    snprintf(piece, sizeof(piece), "DW_OP_consts %lld", (long long)val);
                }
            } else if ((op == 0x90u) || (op == 0x93u)) {
                uint64_t val = 0;
                if (read_uleb(bytes, size, &pos, &val)) {
                    snprintf(piece, sizeof(piece), (op == 0x90u) ? "DW_OP_regx %llu" : "DW_OP_piece %llu", (unsigned long long)val);
                }
            } else {
                snprintf(piece, sizeof(piece), "DW_OP_0x%02x", (unsigned)op);
                pos = size; /* stop decoding unknown variable-length opcode */
            }

            if (!piece[0]) {
                break;
            }
            used += (size_t)snprintf(buf + used, cap - used, "%s%s", used ? "; " : "", piece);
        }

        if (used > 0) {
            return;
        }
    }

    used = (size_t)snprintf(buf, cap, "[%zu byte%s]", size, (size == 1u) ? "" : "s");
    for (pos = 0; (pos < size) && (pos < 24u) && (used + 4u < cap); pos++) {
        used += (size_t)snprintf(buf + used, cap - used, " %02x", (unsigned)bytes[pos]);
    }
    if (size > 24u && (used + 5u < cap)) {
        snprintf(buf + used, cap - used, " ...");
    }
}

void xxsym_dwarf_format_attr_value(const xx_dwarf *dwarf, const xx_dwarf_attribute *attr, char *buf, size_t cap)
{
    char helper[64];

    buf[0] = '\0';
    switch (attr->kind) {
        case XX_DWARF_VALUE_STRING:
        case XX_DWARF_VALUE_STRING_INDEX: {
            char *clean = display_text(attr->string_value ? attr->string_value : "");
            if (attr->kind == XX_DWARF_VALUE_STRING_INDEX) {
                snprintf(buf, cap, "[%llu] %s", (unsigned long long)attr->unsigned_value, clean ? clean : "");
            } else {
                snprintf(buf, cap, "%s", clean ? clean : "");
            }
            xx_mem_free(clean);
            break;
        }
        case XX_DWARF_VALUE_UNSIGNED:
            if (attr->name == XX_DW_AT_LANGUAGE) {
                snprintf(buf, cap, "%s (0x%llx)", xxsym_dwarf_lang_name(attr->unsigned_value, helper, sizeof(helper)),
                         (unsigned long long)attr->unsigned_value);
            } else if (attr->name == XX_DW_AT_ENCODING) {
                snprintf(buf, cap, "%s (0x%llx)", xxsym_dwarf_encoding_name(attr->unsigned_value, helper, sizeof(helper)),
                         (unsigned long long)attr->unsigned_value);
            } else if (attr->name == XX_DW_AT_ACCESSIBILITY) {
                const char *acc = (attr->unsigned_value == XX_DW_ACCESS_PUBLIC)    ? "DW_ACCESS_public" :
                                  (attr->unsigned_value == XX_DW_ACCESS_PROTECTED) ? "DW_ACCESS_protected" :
                                  (attr->unsigned_value == XX_DW_ACCESS_PRIVATE)   ? "DW_ACCESS_private" :
                                                                                     "DW_ACCESS_unknown";
                snprintf(buf, cap, "%s (%llu)", acc, (unsigned long long)attr->unsigned_value);
            } else if (attr->name == XX_DW_AT_VIRTUALITY) {
                const char *v = (attr->unsigned_value == XX_DW_VIRTUALITY_VIRTUAL)      ? "DW_VIRTUALITY_virtual" :
                                (attr->unsigned_value == XX_DW_VIRTUALITY_PURE_VIRTUAL) ? "DW_VIRTUALITY_pure_virtual" :
                                                                                          "DW_VIRTUALITY_none";
                snprintf(buf, cap, "%s (%llu)", v, (unsigned long long)attr->unsigned_value);
            } else if ((attr->form == XX_DW_FORM_FLAG) || (attr->form == XX_DW_FORM_FLAG_PRESENT)) {
                snprintf(buf, cap, "%s", attr->unsigned_value ? "true" : "false");
            } else {
                snprintf(buf, cap, "0x%llx (%llu)", (unsigned long long)attr->unsigned_value,
                         (unsigned long long)attr->unsigned_value);
            }
            break;
        case XX_DWARF_VALUE_SIGNED:
            snprintf(buf, cap, "%lld (0x%llx)", (long long)attr->signed_value, (unsigned long long)attr->signed_value);
            break;
        case XX_DWARF_VALUE_REFERENCE: {
            uint32_t target_sec = (attr->form == XX_DW_FORM_REF_ADDR) ? XX_DWARF_SECTION_INFO : (uint32_t)attr->section;
            const xx_dwarf_die *ref_die = xx_dwarf_find_die_at_offset(dwarf, target_sec, attr->unsigned_value);
            if (ref_die) {
                const xx_dwarf_attribute *name_attr = xx_dwarf_find_die_attribute(dwarf, ref_die, XX_DW_AT_NAME);
                char *clean = (name_attr && name_attr->string_value) ? display_text(name_attr->string_value) : NULL;
                snprintf(buf, cap, "0x%llx -> %s%s%s", (unsigned long long)attr->unsigned_value,
                         xxsym_dwarf_tag_name(ref_die->tag, helper, sizeof(helper)), clean ? " " : "", clean ? clean : "");
                xx_mem_free(clean);
            } else {
                snprintf(buf, cap, "0x%llx", (unsigned long long)attr->unsigned_value);
            }
            break;
        }
        case XX_DWARF_VALUE_TYPE_SIGNATURE: {
            const xx_dwarf_die *ref_die = xx_dwarf_resolve_type_signature(dwarf, attr->unsigned_value);
            if (ref_die) {
                const xx_dwarf_attribute *name_attr = xx_dwarf_find_die_attribute(dwarf, ref_die, XX_DW_AT_NAME);
                char *clean = (name_attr && name_attr->string_value) ? display_text(name_attr->string_value) : NULL;
                snprintf(buf, cap, "sig 0x%016llx -> %s%s%s", (unsigned long long)attr->unsigned_value,
                         xxsym_dwarf_tag_name(ref_die->tag, helper, sizeof(helper)), clean ? " " : "", clean ? clean : "");
                xx_mem_free(clean);
            } else {
                snprintf(buf, cap, "sig 0x%016llx", (unsigned long long)attr->unsigned_value);
            }
            break;
        }
        case XX_DWARF_VALUE_BLOCK:
            format_expr_or_block(dwarf, attr, buf, cap);
            break;
        case XX_DWARF_VALUE_ADDRESS_INDEX:
            snprintf(buf, cap, "addrx[%llu]", (unsigned long long)attr->unsigned_value);
            break;
        case XX_DWARF_VALUE_LOCLIST_INDEX:
            snprintf(buf, cap, "loclistx[%llu]", (unsigned long long)attr->unsigned_value);
            break;
        case XX_DWARF_VALUE_RNGLIST_INDEX:
            snprintf(buf, cap, "rnglistx[%llu]", (unsigned long long)attr->unsigned_value);
            break;
        default:
            snprintf(buf, cap, "-");
            break;
    }
}


uint64_t xxsym_dwarf_unit_language(const xx_dwarf *dwarf, const xx_dwarf_unit *unit)
{
    const xx_dwarf_die *root;
    const xx_dwarf_attribute *attr;

    if (!dwarf || !unit || (unit->die_index == XX_DWARF_INDEX_NONE)) {
        return 0;
    }
    root = xx_dwarf_get_die(dwarf, unit->die_index);
    if (!root) {
        return 0;
    }
    attr = xx_dwarf_find_die_attribute(dwarf, root, XX_DW_AT_LANGUAGE);
    if (attr && (attr->kind == XX_DWARF_VALUE_UNSIGNED)) {
        return attr->unsigned_value;
    }
    return 0;
}