/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "../symtab/xxsym_native_private.h"
#include "../symtab/xxsym_leb_private.h"
#include "xxsym_dwarf_expr_private.h"
#include "xxsymbols/xxsym_dwarf_ctype.h"
#include "xxfclib/formats/executable/dwarf/xx_query_ranges.h"
#include "xxfclib/formats/executable/dwarf/xx_dwarf_loclists.h"
#include "xxfclib/formats/executable/elf/xx_query_debuglink.h"
#include "xxfclib/formats/executable/macho/xx_query_uuid.h"
#include "xxfclib/algo/deflate/xx_deflate.h"
#include "xxfclib/algo/zstd/xx_zstd.h"
#include "xxsym_dwarf_probe_private.h"
#include "../../../../xxfclib/src/formats/executable/dwarf/xx_dwarf_import_private.h"
#include <stdarg.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>

typedef struct dw_range_cache
{
    const xxsym_range *ranges;
    size_t count;
    xxsym_status status;
    bool ready;
} dw_range_cache;

/* One per unit: what an expression's bytes need beyond the bytes. */
typedef struct dw_expr_context
{
    struct dw_state *state;
    uint32_t unit_index;
} dw_expr_context;

typedef struct dw_type_source
{
    struct dw_type_source *next;
    xx_dwarf *reader;
    char path[4096];
} dw_type_source;

typedef struct dw_state
{
    xxsym_s_native s;
    xx_dwarf *dwarf;
    xx_dwarf *line_dwarf;
    xxsym_dwarf_ctype model;
    uint32_t *type_ids;
    size_t die_count;
    dw_range_cache *range_cache;
    xx_io_device *debug_device;
    xxsym_input_image *debug_image;
    bool windows_abi;
    bool document_only; /* discover type contexts without query record population */
    bool has_skeleton_base;
    uint64_t skeleton_base;
    uint64_t skeleton_unit, id_base;
    uint32_t type_base;
    bool borrowed_line_dwarf;
    struct dw_state *parts, *next;
    struct dw_state *package_owner;
    struct dw_package *packages;
    uint64_t package_bytes;
    dw_type_source *type_sources, **type_tail;
    uint64_t type_bytes;
    uint64_t gnu_ranges_base;

    dw_expr_context *expr_contexts; /* lazily, one per unit */
    size_t expr_context_count;
    xxsym_s_pc_map expr_map;       /* expression bytes -> unit context */
    xxsym_s_pc_map call_map;       /* DW_OP_call target DIE -> location list */
    xxsym_s_pc_map site_map;       /* call-site parameter DIE -> decoded call value */
    xxsym_s_pc_map die_records;    /* function DIE -> record index + 1 */
    xxsym_s_pc_map origin_records; /* inlined function DIE -> out-of-line record index + 1 */
    bool function_maps;
    char **messages; /* owner only: one diagnostic per companion file */
    char **message_keys; /* normalized path of each message (deduplication) */
    size_t message_count, message_capacity;
    struct dw_probe *probe; /* owner only, during open: split-DWARF probe cache */
} dw_state;
static void dw_packages_free(dw_state *);
static void dw_probe_free(struct dw_probe *);
static xxsym_status dw_merge_types(dw_state *);
static xxsym_status dw_expr_register(dw_state *, uint32_t, const uint8_t *);

typedef struct dw_address
{
    dw_state *state;
    const xx_dwarf_unit *unit;
    bool unresolved;
} dw_address;

static const xx_dwarf_attribute *dw_attr(dw_state *s, const xx_dwarf_die *d, uint64_t name)
{
    unsigned depth;
    for (depth = 0; d && depth < 64; depth++)
    {
        const xx_dwarf_attribute *a = xx_dwarf_find_die_attribute(s->dwarf, d, name);
        const xx_dwarf_attribute *ref;
        if (a)
        {
            return a;
        }
        ref = xx_dwarf_find_die_attribute(s->dwarf, d, XX_DW_AT_ABSTRACT_ORIGIN);
        if (!ref)
        {
            ref = xx_dwarf_find_die_attribute(s->dwarf, d, XX_DW_AT_SPECIFICATION);
        }
        if (!ref || ref->kind != XX_DWARF_VALUE_REFERENCE)
        {
            break;
        }
        d = xx_dwarf_find_die_at_offset(s->dwarf, ref->form == XX_DW_FORM_REF_ADDR ? XX_DWARF_SECTION_INFO : d->section,
                                        ref->unsigned_value);
    }
    return NULL;
}

static uint64_t dw_uint(dw_state *s, const xx_dwarf_die *d, uint64_t name, uint64_t fallback)
{
    const xx_dwarf_attribute *a = dw_attr(s, d, name);
    return a ? (a->kind == XX_DWARF_VALUE_SIGNED ? (uint64_t)a->signed_value : a->unsigned_value) : fallback;
}

static uint64_t dw_initial_base(dw_state *s, const xx_dwarf_unit *unit)
{
    const xx_dwarf_die *root = xx_dwarf_get_die(s->dwarf, unit->die_index);
    const xx_dwarf_attribute *low = xx_dwarf_find_die_attribute(s->dwarf, root, XX_DW_AT_LOW_PC);
    if (low)
    {
        return low->unsigned_value;
    }
    if (s->has_skeleton_base)
    {
        return s->skeleton_base;
    }
    return 0;
}

static const char *dw_name(dw_state *s, const xx_dwarf_die *d, bool linkage)
{
    const xx_dwarf_attribute *a = linkage ? dw_attr(s, d, XX_DW_AT_LINKAGE_NAME) : NULL;
    if (!a && linkage)
    {
        a = dw_attr(s, d, UINT64_C(0x2007));
    }
    if (!a)
    {
        a = dw_attr(s, d, XX_DW_AT_NAME);
    }
    return a && a->string_value ? a->string_value : "";
}

static size_t dw_index(dw_state *s, const xx_dwarf_die *d)
{
    const xx_dwarf_die *first = xx_dwarf_get_die(s->dwarf, 0);
    return d && first ? (size_t)(d - first) : SIZE_MAX;
}

static bool dw_addr(void *user, uint64_t index, uint64_t *address)
{
    dw_address *c = user;
    uint64_t n;
    uint64_t off;
    uint64_t base = c->unit->address_base;
    const uint8_t *p = xx_dwarf_get_section_data(c->state->dwarf, XX_DWARF_SECTION_ADDR, &n);
    if (!p)
    {
        c->unresolved = true;
        return false;
    }
    if (index > (UINT64_MAX - base) / c->unit->address_size)
    {
        return false;
    }
    off = base + index * c->unit->address_size;
    if (off > n || c->unit->address_size > n - off)
    {
        return false;
    }
    *address = xx_query_read_uint(p + (size_t)off, c->unit->address_size, c->state->s.info.big_endian);
    return true;
}

static bool dw_address_form(uint64_t f)
{
    return f == XX_DW_FORM_ADDR || f == XX_DW_FORM_ADDRX || (f >= XX_DW_FORM_ADDRX1 && f <= XX_DW_FORM_ADDRX4) || f == UINT64_C(0x1f01);
}

/* A new indexed data record needs one address operation, never a value or a general
 * expression. Use the attribute's CU, including its inherited skeleton view. */
static bool dw_static_address(dw_state *s, const xx_dwarf_attribute *loc, uint64_t *address)
{
    const xx_dwarf_unit *u;
    const uint8_t *p;
    uint64_t index;
    size_t at = 1;
    dw_address context;
    xx_dwarf_unit unit;
    if (!loc || loc->kind != XX_DWARF_VALUE_BLOCK || !loc->data_size || loc->data_size > SIZE_MAX)
        return false;
    u = xx_dwarf_get_unit(s->dwarf, loc->unit_index);
    p = xx_dwarf_get_attribute_block(s->dwarf, loc);
    if (!u || !u->address_size || u->address_size > 8 || !p)
        return false;
    /* constx/GNU_const_index are constants. TLS operations (and stack_value,
     * pieces, arithmetic, dereferences, etc.) are not static data addresses;
     * the existing DW_OP_addr record path does not accept TLS either. */
    if ((p[0] != 0xa1 && p[0] != 0xfb) ||
        !xxsym_s_uleb(p, (size_t)loc->data_size, &at, &index) || at != (size_t)loc->data_size)
        return false;
    unit = *u;
    if (!unit.address_base)
    {
        const xx_dwarf_die *root = xx_dwarf_get_die(s->dwarf, unit.die_index);
        const xx_dwarf_attribute *gnu = xx_dwarf_find_die_attribute(s->dwarf, root, UINT64_C(0x2133));
        if (gnu && gnu->kind == XX_DWARF_VALUE_UNSIGNED) unit.address_base = gnu->unsigned_value;
    }
    if (index > (UINT64_MAX - unit.address_base) / unit.address_size ||
        unit.address_base + index * unit.address_size > SIZE_MAX) return false;
    context.state = s;
    context.unit = &unit;
    context.unresolved = false;
    return dw_addr(&context, index, address);
}

/* Read a known object extent without building the lazy ctype database. A
 * bounded walk handles qualifiers, pointers, signatures and fixed arrays;
 * dynamic, incomplete, cyclic or overflowing types retain unknown size (0). */
static const xx_dwarf_die *dw_type_die(dw_state *s, const xx_dwarf_die *d)
{
    const xx_dwarf_attribute *a = dw_attr(s, d, XX_DW_AT_TYPE);
    if (a && a->kind == XX_DWARF_VALUE_TYPE_SIGNATURE)
        return xx_dwarf_resolve_type_signature(s->dwarf, a->unsigned_value);
    if (a && a->kind == XX_DWARF_VALUE_REFERENCE)
        return xx_dwarf_find_die_at_offset(s->dwarf, a->form == XX_DW_FORM_REF_ADDR ? XX_DWARF_SECTION_INFO : a->section,
                                          a->unsigned_value);
    return NULL;
}

static bool dw_size_constant(const xx_dwarf_attribute *a, uint64_t *value)
{
    if (!a || (a->kind != XX_DWARF_VALUE_UNSIGNED && a->kind != XX_DWARF_VALUE_SIGNED) ||
        (a->kind == XX_DWARF_VALUE_SIGNED && a->signed_value < 0))
        return false;
    *value = a->kind == XX_DWARF_VALUE_SIGNED ? (uint64_t)a->signed_value : a->unsigned_value;
    return true;
}

static uint64_t dw_object_size(dw_state *s, const xx_dwarf_die *d, unsigned depth)
{
    const xx_dwarf_attribute *a;
    const xx_dwarf_die *child;
    uint64_t size;
    if (!d || depth >= 64) return 0;
    a = dw_attr(s, d, XX_DW_AT_BYTE_SIZE);
    if (dw_size_constant(a, &size)) return size;
    switch (d->tag)
    {
    case XX_DW_TAG_POINTER_TYPE:
    case XX_DW_TAG_REFERENCE_TYPE:
    case XX_DW_TAG_RVALUE_REFERENCE_TYPE:
    {
        const xx_dwarf_unit *u = xx_dwarf_get_unit(s->dwarf, d->unit_index);
        return u ? u->address_size : 0;
    }
    case XX_DW_TAG_ARRAY_TYPE:
    {
        unsigned dimensions = 0, budget = 64;
        if (dw_attr(s, d, XX_DW_AT_BYTE_STRIDE) || dw_attr(s, d, XX_DW_AT_BIT_STRIDE)) return 0;
        size = dw_object_size(s, dw_type_die(s, d), depth + 1);
        if (!size) return 0;
        child = xx_dwarf_get_die_first_child(s->dwarf, d);
        if (!child) return 0;
        for (; child; child = xx_dwarf_get_die_next_sibling(s->dwarf, child))
        {
            uint64_t count, upper, lower = 0;
            if (!budget--) return 0;
            if (child->tag != XX_DW_TAG_SUBRANGE_TYPE) continue;
            if (dw_attr(s, child, XX_DW_AT_BYTE_STRIDE) || dw_attr(s, child, XX_DW_AT_BIT_STRIDE)) return 0;
            if (++dimensions > 64) return 0;
            a = dw_attr(s, child, XX_DW_AT_COUNT);
            if (a)
            {
                if (!dw_size_constant(a, &count)) return 0;
            }
            else
            {
                a = dw_attr(s, child, XX_DW_AT_LOWER_BOUND);
                /* A missing lower bound is zero only for the C family. */
                if (!a)
                {
                    const xx_dwarf_unit *u = xx_dwarf_get_unit(s->dwarf, child->unit_index);
                    const xx_dwarf_die *root = u ? xx_dwarf_get_die(s->dwarf, u->die_index) : NULL;
                    uint64_t lang = root ? dw_uint(s, root, XX_DW_AT_LANGUAGE, 0) : 0;
                    if (lang != XX_DW_LANG_C89 && lang != XX_DW_LANG_C && lang != XX_DW_LANG_C_PLUS_PLUS &&
                        lang != XX_DW_LANG_C99 && lang != XX_DW_LANG_C_PLUS_PLUS_03 && lang != XX_DW_LANG_C_PLUS_PLUS_11 &&
                        lang != XX_DW_LANG_C11 && lang != XX_DW_LANG_C_PLUS_PLUS_14 && lang != XX_DW_LANG_C_PLUS_PLUS_17 &&
                        lang != XX_DW_LANG_C_PLUS_PLUS_20 && lang != XX_DW_LANG_C17 && lang != XX_DW_LANG_C_PLUS_PLUS_23 &&
                        lang != XX_DW_LANG_C23) return 0;
                }
                else if (!dw_size_constant(a, &lower)) return 0;
                if (!dw_size_constant(dw_attr(s, child, XX_DW_AT_UPPER_BOUND), &upper) || upper < lower ||
                    upper - lower == UINT64_MAX) return 0;
                count = upper - lower + 1;
            }
            if (count && size > UINT64_MAX / count) return 0;
            size *= count;
        }
        return dimensions ? size : 0;
    }
    case XX_DW_TAG_VARIABLE:
    case XX_DW_TAG_CONST_TYPE:
    case XX_DW_TAG_VOLATILE_TYPE:
    case XX_DW_TAG_RESTRICT_TYPE:
    case XX_DW_TAG_ATOMIC_TYPE:
    case XX_DW_TAG_TYPEDEF:
    case XX_DW_TAG_PACKED_TYPE:
    case XX_DW_TAG_IMMUTABLE_TYPE:
    case XX_DW_TAG_ENUMERATION_TYPE:
        return dw_object_size(s, dw_type_die(s, d), depth + 1);
    default:
        return 0;
    }
}

static xxsym_status dw_ranges_decode(dw_state *s, const xx_dwarf_die *d, const xxsym_range **out, size_t *count)
{
    const xx_dwarf_unit *u = xx_dwarf_get_unit(s->dwarf, d->unit_index);
    const xx_dwarf_attribute *ranges = xx_dwarf_find_die_attribute(s->dwarf, d, XX_DW_AT_RANGES);
    const xx_dwarf_attribute *low = xx_dwarf_find_die_attribute(s->dwarf, d, XX_DW_AT_LOW_PC);
    const xx_dwarf_attribute *high = xx_dwarf_find_die_attribute(s->dwarf, d, XX_DW_AT_HIGH_PC);
    xxsym_range *tmp = NULL;
    xxsym_range *result;
    size_t n = 0;
    size_t cap = 0;
    uint64_t a;
    uint64_t b;
    uint64_t base = s->s.info.preferred_base;
    *out = NULL;
    *count = 0;
    if (!u)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if (ranges)
    {
        bool legacy = u->version < 5;
        uint64_t bytes;
        uint64_t offset = ranges->unsigned_value;
        const uint8_t *p = xx_dwarf_get_section_data(s->dwarf, legacy ? XX_DWARF_SECTION_RANGES : XX_DWARF_SECTION_RNGLISTS, &bytes);
        uint64_t initial = dw_initial_base(s, u);
        uint64_t range_base = u->range_lists_base;
        xx_query_ranges cursor;
        dw_address address = {s, u, false};
        int r;
        if (!p || bytes > SIZE_MAX)
        {
            return XXSYM_E_BAD_FORMAT;
        }
        if (!range_base && (u->unit_type == 5 || u->unit_type == 6) && bytes >= 12)
        {
            range_base = xx_query_read_uint(p, 4, s->s.info.big_endian) == UINT32_MAX ? 20 : 12;
        }
        if (ranges->kind == XX_DWARF_VALUE_RNGLIST_INDEX &&
            xx_query_rnglist_offset(p, (size_t)bytes, s->s.info.big_endian, range_base, offset, &offset))
        {
            return XXSYM_E_BAD_FORMAT;
        }
        if (legacy)
        {
            if (offset > UINT64_MAX - s->gnu_ranges_base) return XXSYM_E_BAD_FORMAT;
            offset += s->gnu_ranges_base;
        }
        if (xx_query_ranges_init(&cursor, p, (size_t)bytes, s->s.info.big_endian, legacy, u->address_size, offset, initial, dw_addr,
                                 &address))
        {
            return XXSYM_E_BAD_FORMAT;
        }
        while ((r = xx_query_ranges_next(&cursor, &a, &b)) == 0)
        {
            if (a < base || b < base)
            {
                xx_mem_free(tmp);
                return XXSYM_E_BAD_FORMAT;
            }
            if (n >= s->s.options.max_records)
            {
                xx_mem_free(tmp);
                return XXSYM_E_LIMIT;
            }
            if (n == cap)
            {
                xxsym_range *grown;
                cap = cap ? cap * 2 : 8;
                grown = xx_mem_realloc(tmp, cap * sizeof(*tmp));
                if (!grown)
                {
                    xx_mem_free(tmp);
                    return XXSYM_E_OUT_OF_MEMORY;
                }
                tmp = grown;
            }
            tmp[n].start_rva = a - base;
            tmp[n++].end_rva = b - base;
        }
        if (r < 0)
        {
            xx_mem_free(tmp);
            return address.unresolved && (u->unit_type == 5 || u->unit_type == 6) ? XXSYM_OK : XXSYM_E_BAD_FORMAT;
        }
    }
    else if (low && high && low->kind == XX_DWARF_VALUE_UNSIGNED)
    {
        a = low->unsigned_value;
        b = high->kind == XX_DWARF_VALUE_SIGNED ? (uint64_t)high->signed_value : high->unsigned_value;
        if (!dw_address_form(high->form))
        {
            if (b > UINT64_MAX - a)
            {
                return XXSYM_E_BAD_FORMAT;
            }
            b += a;
        }
        if (b < a || a < base || (u->address_size < 8 && b > (UINT64_C(1) << (u->address_size * 8)) - 1))
        {
            return XXSYM_E_BAD_FORMAT;
        }
        if (b > a)
        {
            tmp = xx_mem_alloc(sizeof(*tmp));
            if (!tmp)
            {
                return XXSYM_E_OUT_OF_MEMORY;
            }
            tmp[0].start_rva = a - base;
            tmp[0].end_rva = b - base;
            n = 1;
        }
    }
    result = n ? xx_arena_alloc_array(&s->s.arena, n, sizeof(*result)) : NULL;
    if (n && !result)
    {
        xx_mem_free(tmp);
        return XXSYM_E_OUT_OF_MEMORY;
    }
    if (n)
    {
        memcpy(result, tmp, n * sizeof(*result));
    }
    xx_mem_free(tmp);
    *out = result;
    *count = n;
    return XXSYM_OK;
}

static xxsym_status dw_ranges(dw_state *s, const xx_dwarf_die *d, const xxsym_range **out, size_t *count)
{
    size_t i = dw_index(s, d);
    dw_range_cache *c;
    xxsym_status status;
    if (i >= s->die_count)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    c = &s->range_cache[i];
    if (!c->ready)
    {
        status = xxsym_s_poll(&s->s);
        if (status)
        {
            return status;
        }
        c->status = dw_ranges_decode(s, d, &c->ranges, &c->count);
        /* Transient failures must not poison a later inline-index retry. */
        c->ready = c->status != XXSYM_E_OUT_OF_MEMORY && c->status != XXSYM_E_CANCELLED && c->status != XXSYM_E_LIMIT;
    }
    *out = c->ranges;
    *count = c->count;
    return c->status;
}

static bool dw_udt(uint64_t t)
{
    return t == XX_DW_TAG_STRUCTURE_TYPE || t == XX_DW_TAG_CLASS_TYPE || t == XX_DW_TAG_UNION_TYPE || t == XX_DW_TAG_INTERFACE_TYPE;
}

static bool dw_type_tag(uint64_t t)
{
    switch (t)
    {
    case XX_DW_TAG_BASE_TYPE:
    case XX_DW_TAG_ARRAY_TYPE:
    case XX_DW_TAG_POINTER_TYPE:
    case XX_DW_TAG_REFERENCE_TYPE:
    case XX_DW_TAG_RVALUE_REFERENCE_TYPE:
    case XX_DW_TAG_PTR_TO_MEMBER_TYPE:
    case XX_DW_TAG_CONST_TYPE:
    case XX_DW_TAG_VOLATILE_TYPE:
    case XX_DW_TAG_RESTRICT_TYPE:
    case XX_DW_TAG_ATOMIC_TYPE:
    case XX_DW_TAG_TYPEDEF:
    case XX_DW_TAG_ENUMERATION_TYPE:
    case XX_DW_TAG_SUBROUTINE_TYPE:
    case XX_DW_TAG_UNSPECIFIED_TYPE:
    case XX_DW_TAG_STRING_TYPE:
    case XX_DW_TAG_SET_TYPE:
    case XX_DW_TAG_SUBRANGE_TYPE:
    case XX_DW_TAG_FILE_TYPE:
    case XX_DW_TAG_PACKED_TYPE:
    case XX_DW_TAG_MUTABLE_TYPE:
    case XX_DW_TAG_SHARED_TYPE:
    case XX_DW_TAG_TEMPLATE_ALIAS:
    case XX_DW_TAG_COARRAY_TYPE:
    case XX_DW_TAG_GENERIC_SUBRANGE:
    case XX_DW_TAG_DYNAMIC_TYPE:
    case XX_DW_TAG_IMMUTABLE_TYPE:
        return true;
    default:
        return dw_udt(t);
    }
}

static xxsym_type_id dw_type(dw_state *s, const xx_dwarf_die *d)
{
    const xx_dwarf_attribute *a = dw_attr(s, d, XX_DW_AT_TYPE);
    const xx_dwarf_die *target = NULL;
    size_t i;
    if (a && a->kind == XX_DWARF_VALUE_TYPE_SIGNATURE)
    {
        target = xx_dwarf_resolve_type_signature(s->dwarf, a->unsigned_value);
    }
    else if (a && a->kind == XX_DWARF_VALUE_REFERENCE)
    {
        target =
            xx_dwarf_find_die_at_offset(s->dwarf, a->form == XX_DW_FORM_REF_ADDR ? XX_DWARF_SECTION_INFO : a->section, a->unsigned_value);
    }
    i = dw_index(s, target);
    return XXSYM_MAKE_ID(XXSYM_SOURCE_DWARF, i < s->die_count ? s->type_ids[i] : 0);
}

static xxsym_status dw_build_types(xxsym_s_native *native)
{
    dw_state *s = (dw_state *)native;
    if (!xxsym_dwarf_ctype_build(s->dwarf, NULL, &s->model))
    {
        return s->model.db.arena.failed ? XXSYM_E_OUT_OF_MEMORY : XXSYM_E_BAD_FORMAT;
    }
    if (s->parts)
    {
        xxsym_status status = dw_merge_types(s);
        if (status)
        {
            xxsym_dwarf_ctype_free(&s->model);
            xxsym_dwarf_ctype_init(&s->model);
            return status;
        }
    }
    native->types = &s->model.db;
    return XXSYM_OK;
}

static xxsym_status dw_expression(dw_state *s, const xx_dwarf_unit *u, uint32_t unit_index, const uint8_t *bytes, size_t n,
                                  xxsym_location *out)
{
    xxsym_location l = {0};
    l.struct_size = sizeof(l);
    l.kind = n ? XXSYM_LOC_DWARF_EXPR : XXSYM_LOC_UNAVAILABLE;
    l.address_size = u->address_size;
    l.big_endian = s->s.info.big_endian;
    l.bytes = bytes;
    l.byte_count = n;
    if (n && (bytes[0] == 0xa1 || bytes[0] == 0xa2 || bytes[0] == 0xfb || bytes[0] == 0xfc))
    {
        uint64_t index = 0;
        uint64_t address;
        size_t at = 1;
        dw_address context = {s, u, false};
        if (!xxsym_s_uleb(bytes, n, &at, &index))
        {
            return XXSYM_E_BAD_FORMAT;
        }
        if ((at == n || (at + 1 == n && bytes[at] == 0x9f)) && dw_addr(&context, index, &address))
        {
            uint8_t *copy = xx_arena_alloc(&s->s.arena, (size_t)u->address_size + 1 + n - at);
            unsigned j;
            if (copy)
            {
                copy[0] = (bytes[0] == 0xa1 || bytes[0] == 0xfb) ? 3
                          : u->address_size == 8                 ? 0x0e
                          : u->address_size == 4                 ? 0x0c
                          : u->address_size == 2                 ? 0x0a
                                                                 : 8;
                for (j = 0; j < u->address_size; j++)
                {
                    copy[1 + (l.big_endian ? u->address_size - 1 - j : j)] = (uint8_t)(address >> (j * 8));
                }
                if (n > at)
                {
                    memcpy(copy + 1 + u->address_size, bytes + at, n - at);
                }
                l.bytes = copy;
                l.byte_count = (size_t)u->address_size + 1 + n - at;
            }
            else
            {
                return XXSYM_E_OUT_OF_MEMORY;
            }
        }
    }
    if (l.kind == XXSYM_LOC_DWARF_EXPR)
    {
        xxsym_status status = dw_expr_register(s, unit_index, l.bytes);
        if (status)
        {
            return status;
        }
    }
    *out = l;
    return XXSYM_OK;
}

#include "xxsym_dwarf_gnu_loc_private.h"

static xxsym_status dw_locations(dw_state *s, const xx_dwarf_die *d, uint64_t attribute, xxsym_loc_list *out)
{
    const xx_dwarf_attribute *a = dw_attr(s, d, attribute);
    const xx_dwarf_unit *u;
    xxsym_loc_range *tmp = NULL;
    xxsym_loc_range *items;
    size_t n = 0;
    size_t cap = 0;
    uint64_t initial;
    uint64_t base = s->s.info.preferred_base;
    xx_dwarf_loclists_section section;
    dw_address address;
    xxsym_status status;
    out->count = 0;
    out->items = NULL;
    if (!a)
    {
        return XXSYM_OK;
    }
    u = xx_dwarf_get_unit(s->dwarf, a->unit_index);
    if (!u)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if (a->kind == XX_DWARF_VALUE_BLOCK)
    {
        const uint8_t *p = xx_dwarf_get_attribute_block(s->dwarf, a);
        if (!p && a->data_size)
        {
            return XXSYM_E_BAD_FORMAT;
        }
        items = xx_arena_alloc(&s->s.arena, sizeof(*items));
        if (!items)
        {
            return XXSYM_E_OUT_OF_MEMORY;
        }
        memset(items, 0, sizeof(*items));
        status = dw_expression(s, u, a->unit_index, p, (size_t)a->data_size, &items->location);
        if (status)
        {
            return status;
        }
        out->items = items;
        out->count = 1;
        return XXSYM_OK;
    }
    initial = dw_initial_base(s, u);
    address.state = s;
    address.unit = u;
    address.unresolved = false;
    {
        bool modern = u->version >= 5;
        bool gnu_split = !modern && s->line_dwarf != NULL;
        size_t gnu_at;
        uint64_t size;
        uint64_t offset = a->unsigned_value;
        const uint8_t *p = xx_dwarf_get_section_data(s->dwarf, modern ? XX_DWARF_SECTION_LOCLISTS : XX_DWARF_SECTION_LOC, &size);
        xx_dwarf_loclists_cursor cursor;
        xx_dwarf_loc_cursor old;
        xx_dwarf_loclists_contribution contribution;
        int r = 0;
        if (!p || size > SIZE_MAX || offset > SIZE_MAX || !xx_dwarf_loclists_section_init(&section, p, (size_t)size, s->s.info.big_endian))
        {
            return XXSYM_E_BAD_FORMAT;
        }
        gnu_at = (size_t)offset;
        if (modern)
        {
            if (a->kind == XX_DWARF_VALUE_LOCLIST_INDEX)
            {
                size_t resolved;
                uint64_t list_base = u->location_lists_base;
                if (!list_base && (u->unit_type == 5 || u->unit_type == 6) && size >= 12)
                {
                    list_base = xx_query_read_uint(p, 4, s->s.info.big_endian) == UINT32_MAX ? 20 : 12;
                }
                if (list_base > SIZE_MAX || !xx_dwarf_loclists_find_contribution_by_base(&section, (size_t)list_base, &contribution) ||
                    !xx_dwarf_loclists_resolve_index(&section, &contribution, offset, &resolved))
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                offset = resolved;
            }
            else if (!xx_dwarf_loclists_find_contribution_containing(&section, (size_t)offset, &contribution))
            {
                return XXSYM_E_BAD_FORMAT;
            }
            if (!xx_dwarf_loclists_cursor_init(&cursor, &section, &contribution, (size_t)offset, initial, dw_addr, &address))
            {
                return XXSYM_E_BAD_FORMAT;
            }
        }
        else if (!gnu_split && !xx_dwarf_loc_cursor_init(&old, &section, (size_t)offset, u->address_size, initial))
        {
            return XXSYM_E_BAD_FORMAT;
        }
        for (;;)
        {
            xxsym_loc_range entry = {0};
            const uint8_t *expression = NULL;
            size_t length = 0;
            uint64_t lo = 0;
            uint64_t hi = 0;
            bool has_range = true;
            if (gnu_split)
            {
                r = dw_gnu_loc_next(&address, p, (size_t)size, &gnu_at, &lo, &hi, &expression, &length);
                if (r != XX_DWARF_LOCLISTS_ENTRY) break;
            }
            else if (modern)
            {
                xx_dwarf_loclists_entry e;
                r = xx_dwarf_loclists_cursor_next(&cursor, &e);
                if (r != XX_DWARF_LOCLISTS_ENTRY)
                {
                    break;
                }
                if (!e.has_range && !e.is_default)
                {
                    continue;
                }
                lo = e.start_address;
                hi = e.end_address;
                has_range = e.has_range;
                expression = e.expression;
                length = e.expression_size;
            }
            else
            {
                xx_dwarf_loc_entry e;
                r = xx_dwarf_loc_cursor_next(&old, &e);
                if (r != XX_DWARF_LOCLISTS_ENTRY)
                {
                    break;
                }
                if (e.kind != XX_DWARF_LOC_RANGE)
                {
                    continue;
                }
                lo = e.start_address;
                hi = e.end_address;
                expression = e.expression;
                length = e.expression_size;
            }
            if (has_range && (lo < base || hi < lo))
            {
                xx_mem_free(tmp);
                return XXSYM_E_BAD_FORMAT;
            }
            if (n >= s->s.options.max_records)
            {
                xx_mem_free(tmp);
                return XXSYM_E_LIMIT;
            }
            if (n == cap)
            {
                xxsym_loc_range *grown;
                cap = cap ? cap * 2 : 8;
                grown = xx_mem_realloc(tmp, cap * sizeof(*tmp));
                if (!grown)
                {
                    xx_mem_free(tmp);
                    return XXSYM_E_OUT_OF_MEMORY;
                }
                tmp = grown;
            }
            entry.has_range = has_range;
            entry.range.start_rva = has_range ? lo - base : 0;
            entry.range.end_rva = has_range ? hi - base : 0;
            status = dw_expression(s, u, a->unit_index, expression, length, &entry.location);
            if (status)
            {
                xx_mem_free(tmp);
                return status;
            }
            tmp[n++] = entry;
        }
        if (r < 0)
        {
            xx_mem_free(tmp);
            return XXSYM_E_BAD_FORMAT;
        }
    }
    items = n ? xx_arena_alloc_array(&s->s.arena, n, sizeof(*items)) : NULL;
    if (n && !items)
    {
        xx_mem_free(tmp);
        return XXSYM_E_OUT_OF_MEMORY;
    }
    if (n)
    {
        memcpy(items, tmp, n * sizeof(*items));
    }
    xx_mem_free(tmp);
    out->items = items;
    out->count = n;
    return XXSYM_OK;
}

static xxsym_status dw_function(xxsym_s_native *native, xxsym_s_record *record)
{
    if (record->owner)
    {
        native = record->owner;
    }
    dw_state *s = (dw_state *)native;
    const xx_dwarf_die *d = xx_dwarf_get_die(s->dwarf, record->native_id);
    xxsym_func_info f = record->function;
    size_t i;
    size_t start = (size_t)record->native_id + 1;
    size_t end = start;
    size_t vars = 0;
    size_t scopes = 1;
    uint32_t param = 0;
    xxsym_variable *v;
    xxsym_scope *scope;
    uint32_t *scope_map;
    uint32_t *var_frame;
    uint32_t *scope_frame;
    uint8_t *scope_root;
    xxsym_status st;
    if (!d)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    while (end < s->die_count && xx_dwarf_get_die(s->dwarf, end)->depth > d->depth)
    {
        end++;
    }
    for (i = start; i < end; i++)
    {
        const xx_dwarf_die *child = xx_dwarf_get_die(s->dwarf, i);
        if (child->tag == XX_DW_TAG_SUBPROGRAM)
        {
            while (i + 1 < end && xx_dwarf_get_die(s->dwarf, i + 1)->depth > child->depth)
            {
                i++;
            }
            continue;
        }
        if (child->tag == XX_DW_TAG_FORMAL_PARAMETER || child->tag == XX_DW_TAG_VARIABLE || child->tag == XX_DW_TAG_CONSTANT)
        {
            vars++;
        }
        if (child->tag == XX_DW_TAG_LEXICAL_BLOCK || child->tag == XX_DW_TAG_INLINED_SUBROUTINE)
        {
            scopes++;
        }
        if (child->tag == XX_DW_TAG_UNSPECIFIED_PARAMETERS && child->parent_index == record->native_id)
        {
            f.flags |= XXSYM_FUNC_VARIADIC;
        }
    }
    v = vars ? xx_arena_alloc_array(&native->arena, vars, sizeof(*v)) : NULL;
    scope = xx_arena_alloc_array(&native->arena, scopes, sizeof(*scope));
    scope_map = xx_mem_calloc(end - start + 1, sizeof(*scope_map));
    /* Which frame each variable and scope belongs to: the function DIE or
     * the DW_TAG_inlined_subroutine DIE enclosing it. */
    var_frame = vars ? xx_arena_alloc_array(&native->arena, vars, sizeof(*var_frame)) : NULL;
    scope_frame = xx_arena_alloc_array(&native->arena, scopes, sizeof(*scope_frame));
    scope_root = xx_arena_alloc_array(&native->arena, scopes, sizeof(*scope_root));
    if ((vars && (!v || !var_frame)) || !scope || !scope_map || !scope_frame || !scope_root)
    {
        xx_mem_free(scope_map);
        return XXSYM_E_OUT_OF_MEMORY;
    }
    memset(scope_frame, 0, scopes * sizeof(*scope_frame));
    memset(scope_root, 0, scopes * sizeof(*scope_root));
    scope_frame[0] = (uint32_t)record->native_id;
    scope_root[0] = 1;
    if (vars)
    {
        memset(v, 0, vars * sizeof(*v));
    }
    memset(scope, 0, scopes * sizeof(*scope));
    scope[0].parent_index = UINT32_MAX;
    scope[0].ranges = f.ranges;
    scope[0].range_count = f.range_count;
    vars = 0;
    scopes = 1;
    for (i = start; i < end; i++)
    {
        const xx_dwarf_die *c = xx_dwarf_get_die(s->dwarf, i);
        uint32_t parent = 0;
        if (c->tag == XX_DW_TAG_SUBPROGRAM)
        {
            while (i + 1 < end && xx_dwarf_get_die(s->dwarf, i + 1)->depth > c->depth)
            {
                i++;
            }
            continue;
        }
        if (c->parent_index >= start && c->parent_index < i)
        {
            parent = scope_map[c->parent_index - start + 1];
        }
        scope_map[i - start + 1] = parent;
        if (c->tag == XX_DW_TAG_LEXICAL_BLOCK || c->tag == XX_DW_TAG_INLINED_SUBROUTINE)
        {
            scope[scopes].parent_index = parent;
            scope[scopes].depth = scope[parent].depth + 1;
            st = dw_ranges(s, c, &scope[scopes].ranges, &scope[scopes].range_count);
            if (st)
            {
                xx_mem_free(scope_map);
                return st;
            }
            scope_frame[scopes] = c->tag == XX_DW_TAG_INLINED_SUBROUTINE ? (uint32_t)i : scope_frame[parent];
            scope_root[scopes] = c->tag == XX_DW_TAG_INLINED_SUBROUTINE;
            scope_map[i - start + 1] = (uint32_t)scopes++;
            continue;
        }
        if (c->tag == XX_DW_TAG_FORMAL_PARAMETER || c->tag == XX_DW_TAG_VARIABLE || c->tag == XX_DW_TAG_CONSTANT)
        {
            xxsym_variable *x = &v[vars++];
            const xx_dwarf_attribute *constant = dw_attr(s, c, XX_DW_AT_CONST_VALUE);
            var_frame[vars - 1] = scope_frame[parent];
            x->id = XXSYM_MAKE_ID(XXSYM_SOURCE_DWARF, s->id_base + UINT64_C(0x8000000000) + i);
            x->name = dw_name(s, c, false);
            x->type_id = dw_type(s, c);
            x->scope_index = parent;
            x->kind = c->tag == XX_DW_TAG_FORMAL_PARAMETER ? XXSYM_VAR_PARAM
                      : c->tag == XX_DW_TAG_CONSTANT       ? XXSYM_VAR_CONSTANT
                                                           : XXSYM_VAR_LOCAL;
            x->parameter_index = x->kind == XXSYM_VAR_PARAM ? param++ : UINT32_MAX;
            x->is_artificial = dw_uint(s, c, XX_DW_AT_ARTIFICIAL, 0) != 0;
            x->is_this = !strcmp(x->name, "this");
            st = dw_locations(s, c, XX_DW_AT_LOCATION, &x->locations);
            if (st)
            {
                xx_mem_free(scope_map);
                return st;
            }
            if (!x->locations.count && constant)
            {
                xxsym_loc_range *loc = xx_arena_alloc(&native->arena, sizeof(*loc));
                uint8_t *bytes;
                if (!loc)
                {
                    xx_mem_free(scope_map);
                    return XXSYM_E_OUT_OF_MEMORY;
                }
                memset(loc, 0, sizeof(*loc));
                loc->location.struct_size = sizeof(loc->location);
                loc->location.kind = XXSYM_LOC_CONSTANT;
                if (constant->kind == XX_DWARF_VALUE_BLOCK)
                {
                    loc->location.bytes = xx_dwarf_get_attribute_block(s->dwarf, constant);
                    loc->location.byte_count = (size_t)constant->data_size;
                }
                else
                {
                    uint64_t val = constant->kind == XX_DWARF_VALUE_SIGNED ? (uint64_t)constant->signed_value : constant->unsigned_value;
                    unsigned j;
                    bytes = xx_arena_alloc(&native->arena, 8);
                    if (!bytes)
                    {
                        xx_mem_free(scope_map);
                        return XXSYM_E_OUT_OF_MEMORY;
                    }
                    for (j = 0; j < 8; j++)
                    {
                        bytes[native->info.big_endian ? 7 - j : j] = (uint8_t)(val >> (j * 8));
                    }
                    loc->location.bytes = bytes;
                    loc->location.byte_count = 8;
                }
                x->locations.items = loc;
                x->locations.count = 1;
            }
        }
    }
    xx_mem_free(scope_map);
    f.variables = v;
    f.variable_count = vars;
    f.scopes = scope;
    f.scope_count = scopes;
    f.return_type_id = dw_type(s, d);
    f.calling_convention = native->info.machine == XXSYM_MACHINE_X64     ? (s->windows_abi ? XXSYM_CC_WIN64 : XXSYM_CC_SYSV_AMD64)
                           : native->info.machine == XXSYM_MACHINE_ARM64 ? XXSYM_CC_AAPCS64
                           : native->info.machine == XXSYM_MACHINE_ARM32 ? XXSYM_CC_AAPCS
                           : native->info.machine == XXSYM_MACHINE_MIPS32 || native->info.machine == XXSYM_MACHINE_MIPS64 ? xxsym_s_mips_cc(native)
                                                                         : XXSYM_CC_CDECL;
    if (dw_uint(s, d, XX_DW_AT_NORETURN, 0))
    {
        f.flags |= XXSYM_FUNC_NORETURN;
    }
    st = dw_locations(s, d, XX_DW_AT_FRAME_BASE, &f.frame_base);
    if (st)
    {
        return st;
    }
    f.has_frame = f.frame_base.count != 0;
    {
        /* The first prologue_end line in line-array order whose start lies
         * in the function. Only lines starting inside the function's span
         * can qualify, so walk that window of the sorted line index. */
        size_t first = SIZE_MAX;
        uint64_t low = UINT64_MAX;
        uint64_t high = 0;
        size_t k;
        for (k = 0; k < record->function.range_count; k++)
        {
            if (record->function.ranges[k].start_rva < low)
            {
                low = record->function.ranges[k].start_rva;
            }
            if (record->function.ranges[k].end_rva > high)
            {
                high = record->function.ranges[k].end_rva;
            }
        }
        if (!record->function.range_count)
        {
            low = record->symbol.rva;
            high = record->symbol.rva < UINT64_MAX ? record->symbol.rva + 1 : UINT64_MAX;
        }
        k = low ? xxsym_s_line_upper(native, low - 1) : 0;
        for (; native->line_index && k < native->line_count; k++)
        {
            const xxsym_s_interval *entry = &native->line_index[k];
            const xxsym_line_info *line = &native->lines[entry->index];
            if (entry->start >= high)
            {
                break;
            }
            if (entry->index < first && line->is_prologue_end && xxsym_s_contains(record, line->range.start_rva))
            {
                first = entry->index;
            }
        }
        if (first != SIZE_MAX)
        {
            f.has_prologue_end = true;
            f.prologue_end_rva = native->lines[first].range.start_rva;
        }
    }
    record->function = f;
    record->var_frame = var_frame;
    record->scope_frame = scope_frame;
    record->scope_root = scope_root;
    return XXSYM_OK;
}

static const char *dw_call_file(dw_state *s, const xx_dwarf_die *d, uint64_t file)
{
    const xx_dwarf_unit *u = xx_dwarf_get_unit(s->dwarf, d->unit_index);
    xx_dwarf *reader = s->line_dwarf ? s->line_dwarf : s->dwarf;
    if (s->line_dwarf)
    {
        u = xx_dwarf_get_unit(s->line_dwarf, s->skeleton_unit);
    }
    uint64_t i;
    uint64_t index = u->version >= 5 ? 0 : 1;
    uint64_t n = xx_dwarf_get_number_of_line_files(reader);
    for (i = 0; i < n; i++)
    {
        const xx_dwarf_line_file *f = xx_dwarf_get_line_file(reader, i);
        if (f->line_program_offset == u->statement_list)
        {
            if (index++ == file)
            {
                return f->path ? f->path : f->name;
            }
        }
    }
    return "";
}

/* The innermost DW_TAG_inlined_subroutine of the physical function whose
 * ranges hold pc, or NULL. */
static xxsym_status dw_inline_deepest(dw_state *s, uint64_t physical_die, uint64_t pc, const xx_dwarf_die **out)
{
    const xx_dwarf_die *deep = NULL;
    size_t subtree_start;
    size_t subtree_end;
    size_t i;
    xxsym_status st;
    *out = NULL;
    /* DIEs are stored in pre-order, so every DIE whose nearest subprogram
     * ancestor is the physical function lies in that function's contiguous
     * subtree: the run after it whose depth is greater than its own. */
    subtree_start = s->die_count;
    subtree_end = s->die_count;
    if (physical_die < s->die_count)
    {
        const xx_dwarf_die *root = xx_dwarf_get_die(s->dwarf, (size_t)physical_die);
        subtree_start = (size_t)physical_die + 1;
        subtree_end = subtree_start;
        while (subtree_end < s->die_count && xx_dwarf_get_die(s->dwarf, subtree_end)->depth > root->depth)
        {
            subtree_end++;
        }
    }
    for (i = subtree_start; i < subtree_end; i++)
    {
        const xx_dwarf_die *d = xx_dwarf_get_die(s->dwarf, i);
        const xxsym_range *ranges;
        size_t n;
        size_t j;
        if (d->tag != XX_DW_TAG_INLINED_SUBROUTINE)
        {
            continue;
        }
        {
            const xx_dwarf_die *parent = xx_dwarf_get_die_parent(s->dwarf, d);
            unsigned depth = 0;
            while (parent && parent->tag != XX_DW_TAG_SUBPROGRAM && depth++ < 256)
            {
                parent = xx_dwarf_get_die_parent(s->dwarf, parent);
            }
            if (!parent || dw_index(s, parent) != physical_die)
            {
                continue;
            }
        }
        st = dw_ranges(s, d, &ranges, &n);
        if (st)
        {
            return st;
        }
        for (j = 0; j < n; j++)
        {
            if (pc >= ranges[j].start_rva && pc < ranges[j].end_rva && (!deep || d->depth > deep->depth))
            {
                deep = d;
            }
        }
    }
    *out = deep;
    return XXSYM_OK;
}

static xxsym_status dw_inline(xxsym_s_native *native, uint64_t pc, xxsym_inline_stack *out)
{
    dw_state *s = (dw_state *)native;
    const xx_dwarf_die *deep = NULL;
    size_t count = 1;
    size_t used = 0;
    xxsym_func_info function;
    xxsym_status st;
    xxsym_inline_frame *frames;
    xxsym_line_info executing = {0};
    uint64_t physical_die;
    {
        xxsym_query_filter filter = {0};
        xxsym_symbol_info symbol;
        filter.struct_size = sizeof(filter);
        filter.kind_mask = XXSYM_SYM_FUNCTION;
        st = xxsym_s_resolve_address(native, pc, &filter, &symbol);
        if (st != XXSYM_OK && st != XXSYM_E_AMBIGUOUS)
        {
            return st;
        }
        function = native->records[XXSYM_ID_LOCAL(symbol.id) - 1].function;
        function.symbol = symbol;
        if (native->records[XXSYM_ID_LOCAL(symbol.id) - 1].owner)
        {
            xxsym_s_native *part = native->records[XXSYM_ID_LOCAL(symbol.id) - 1].owner;
            xxsym_inline_frame *physical;
            xx_arena_reset(&part->inline_scratch);
            st = dw_inline(part, pc, out);
            if (st)
            {
                return st;
            }
            physical = (xxsym_inline_frame *)&out->frames[out->count - 1];
            physical->symbol_id = symbol.id;
            physical->function_name = symbol.name;
            return XXSYM_OK;
        }
        physical_die = native->records[XXSYM_ID_LOCAL(symbol.id) - 1].native_id;
    }
    st = dw_inline_deepest(s, physical_die, pc, &deep);
    if (st)
    {
        return st;
    }
    {
        const xx_dwarf_die *d = deep;
        while (d)
        {
            if (d->tag == XX_DW_TAG_INLINED_SUBROUTINE)
            {
                count++;
            }
            d = xx_dwarf_get_die_parent(s->dwarf, d);
            if (count > 256)
            {
                return XXSYM_E_LIMIT;
            }
        }
    }
    frames = xx_arena_alloc_array(&native->inline_scratch, count, sizeof(*frames));
    if (!frames)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    memset(frames, 0, count * sizeof(*frames));
    (void)xxsym_s_line(native, pc, &executing);
    while (deep)
    {
        if (deep->tag == XX_DW_TAG_INLINED_SUBROUTINE)
        {
            xxsym_inline_frame *f = &frames[used++];
            f->inlined = true;
            f->function_name = dw_name(s, deep, false);
            f->symbol_id = XXSYM_MAKE_ID(XXSYM_SOURCE_DWARF, s->id_base + UINT64_C(0x4000000000) + dw_index(s, deep));
            f->line = executing;
            f->call_line.struct_size = sizeof(f->call_line);
            f->call_line.file = dw_call_file(s, deep, dw_uint(s, deep, XX_DW_AT_CALL_FILE, 0));
            f->call_line.line = (uint32_t)dw_uint(s, deep, XX_DW_AT_CALL_LINE, 0);
            f->call_line.column = (uint32_t)dw_uint(s, deep, XX_DW_AT_CALL_COLUMN, 0);
            executing = f->call_line;
        }
        deep = xx_dwarf_get_die_parent(s->dwarf, deep);
    }
    frames[used].function_name = function.symbol.name;
    frames[used].symbol_id = function.symbol.id;
    frames[used++].line = executing;
    out->struct_size = sizeof(*out);
    out->frames = frames;
    out->count = used;
    return XXSYM_OK;
}

#include "xxsym_dwarf_inline_private.h"

static void dw_destroy(xxsym_s_native *native)
{
    dw_state *s = (dw_state *)native;
    dw_state *part = s->parts;
    while (part)
    {
        dw_state *next = part->next;
        part->s.lines = NULL;
        part->s.line_index = NULL;
        xxsym_s_close(&part->s);
        part = next;
    }
    xxsym_dwarf_ctype_free(&s->model);
    xx_dwarf_free(s->dwarf);
    dw_packages_free(s);
    while (s->type_sources)
    {
        dw_type_source *next = s->type_sources->next;
        xx_dwarf_free(s->type_sources->reader);
        xx_mem_free(s->type_sources);
        s->type_sources = next;
    }
    if (!s->borrowed_line_dwarf)
    {
        xx_dwarf_free(s->line_dwarf);
    }
    if (s->debug_device)
    {
        xx_io_close(s->debug_device);
    }
    xxsym_input_release(s->debug_image);
    xx_mem_free(s->type_ids);
    xx_mem_free(s->range_cache);
    xx_mem_free(s->expr_contexts);
    xxsym_s_pc_map_free(&s->expr_map);
    xxsym_s_pc_map_free(&s->call_map);
    xxsym_s_pc_map_free(&s->site_map);
    xxsym_s_pc_map_free(&s->die_records);
    xxsym_s_pc_map_free(&s->origin_records);
    dw_probe_free(s->probe);
    s->probe = NULL;
    while (s->message_count)
    {
        --s->message_count;
        xx_mem_free(s->messages[s->message_count]);
        xx_mem_free(s->message_keys[s->message_count]);
    }
    xx_mem_free(s->messages);
    xx_mem_free(s->message_keys);
}

static const char *dw_basename(const char *p)
{
    const char *name = p;
    for (; *p; p++)
    {
        if (*p == '/' || *p == '\\')
        {
            name = p + 1;
        }
    }
    return name;
}

/* A reader failure is corruption only for a recognized container with debug
 * payload, or a malformed recognized container. Identity misses stay misses. */
static bool dw_usable_reader(const xx_dwarf *reader)
{
    uint64_t size = 0;
    if (xx_dwarf_get_number_of_units(reader) || xx_dwarf_get_number_of_line_rows(reader))
    {
        return true;
    }
    (void)xx_dwarf_get_section_data(reader, XX_DWARF_SECTION_LINE, &size);
    return size != 0 && xx_dwarf_has_valid_line_table(reader);
}

static xxsym_status dw_failed_reader(const void *bytes, size_t size, uint32_t slice)
{
    xx_query_image image;
    uint64_t i;
    int format = xx_query_elf_open(bytes, size, &image);
    if (format < 0)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if (!format)
    {
        for (i = 0; i < image.section_count; i++)
        {
            xx_query_section section;
            if (xx_query_elf_section(&image, i, &section))
            {
                return XXSYM_E_BAD_FORMAT;
            }
            if (section.size && (!strcmp(section.name, ".debug_info") || !strcmp(section.name, ".debug_info.dwo") ||
                                 !strcmp(section.name, ".zdebug_info") || !strcmp(section.name, ".zdebug_info.dwo") ||
                                 !strcmp(section.name, ".debug_types") || !strcmp(section.name, ".debug_types.dwo") ||
                                 !strcmp(section.name, ".debug_line") || !strcmp(section.name, ".zdebug_line")))
            {
                return XXSYM_E_BAD_FORMAT;
            }
        }
        return XXSYM_E_NOT_FOUND;
    }
    format = xx_query_macho_open(bytes, size, slice, &image);
    if (format < 0)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if (!format)
    {
        uint64_t at = image.section_offset;
        for (i = 0; i < image.section_count; i++)
        {
            const uint8_t *command = image.data + (size_t)at;
            uint64_t kind = xx_query_read_uint(command, 4, image.big_endian);
            uint64_t length = xx_query_read_uint(command + 4, 4, image.big_endian);
            if (kind == 1 || kind == 0x19)
            {
                bool wide = kind == 0x19;
                size_t header = wide ? 72 : 56;
                size_t stride = wide ? 80 : 68;
                uint64_t count = xx_query_read_uint(command + (wide ? 64 : 48), 4, image.big_endian);
                uint64_t j;
                if (count > (length - header) / stride)
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                for (j = 0; j < count; j++)
                {
                    const uint8_t *section = command + header + (size_t)j * stride;
                    uint64_t payload = xx_query_read_uint(section + (wide ? 40 : 36), wide ? 8 : 4, image.big_endian);
                    if (payload && (!strncmp((const char *)section, "__debug_info", 16) ||
                                    !strncmp((const char *)section, "__debug_types", 16) ||
                                    !strncmp((const char *)section, "__zdebug_info", 16) ||
                                    !strncmp((const char *)section, "__debug_line", 16) ||
                                    !strncmp((const char *)section, "__zdebug_line", 16)))
                    {
                        return XXSYM_E_BAD_FORMAT;
                    }
                }
            }
            at += length;
        }
    }
    return XXSYM_E_NOT_FOUND;
}

static uint64_t dw_unit_signature(const xx_dwarf *reader, const xx_dwarf_unit *unit)
{
    const xx_dwarf_die *root;
    const xx_dwarf_attribute *id;
    if (!unit) return 0;
    if (unit->version >= 5) return unit->dwo_id;
    root = xx_dwarf_get_die(reader, unit->die_index);
    id = root ? xx_dwarf_find_die_attribute(reader, root, UINT64_C(0x2131)) : NULL;
    return id ? id->unsigned_value : 0; /* DW_AT_GNU_dwo_id (DWARF 4). */
}

static bool dw_split_kind(const xx_dwarf *reader)
{
    const xx_dwarf_unit *unit = xx_dwarf_get_unit(reader, 0);
    const xx_dwarf_die *root = unit ? xx_dwarf_get_die(reader, unit->die_index) : NULL;
    return unit && root && root->tag == XX_DW_TAG_COMPILE_UNIT &&
           (unit->version >= 5 ? unit->unit_type == 5 : unit->unit_type == 1);
}

/* Diagnostics: at most one message per companion file, kept on the owning
 * (primary) state and enumerated by xxsym_module_enum_diagnostics(). They
 * never change answers. */
#define DW_MAX_MESSAGES 256u
static xxsym_status dw_note(dw_state *s, const char *path, const char *format, ...)
{
    dw_state *owner = s->package_owner ? s->package_owner : s;
    size_t i, length = strlen(path), prefix, total, key_length;
    int body;
    char *text, *key_copy;
    char key[4200];
    va_list args;
    if (length > SIZE_MAX - 16)
        return XXSYM_OK;
    /* One message per file: compare spelling-independent keys. */
    if (!xxsym_dwarf_path_key(path, key, sizeof(key)))
    {
        if (length >= sizeof(key))
            return XXSYM_OK;
        memcpy(key, path, length + 1);
    }
    key_length = strlen(key);
    for (i = 0; i < owner->message_count; i++)
        if (!strcmp(owner->message_keys[i], key))
            return XXSYM_OK;
    if (owner->message_count >= DW_MAX_MESSAGES)
        return XXSYM_OK;
    prefix = length + 9; /* "DWARF: " + path + ": " */
    va_start(args, format);
    body = vsnprintf(NULL, 0, format, args);
    va_end(args);
    if (body < 0 || (size_t)body > SIZE_MAX - prefix - 1)
        return XXSYM_OK;
    total = prefix + (size_t)body + 1;
    if (owner->message_count == owner->message_capacity)
    {
        size_t capacity = owner->message_capacity ? owner->message_capacity * 2 : 8;
        char **grown = xx_mem_realloc(owner->messages, capacity * sizeof(*grown));
        if (!grown)
            return XXSYM_E_OUT_OF_MEMORY;
        owner->messages = grown;
        grown = xx_mem_realloc(owner->message_keys, capacity * sizeof(*grown));
        if (!grown)
            return XXSYM_E_OUT_OF_MEMORY;
        owner->message_keys = grown;
        owner->message_capacity = capacity;
    }
    text = xx_mem_alloc(total);
    key_copy = text ? xx_mem_alloc(key_length + 1) : NULL;
    if (!key_copy)
    {
        xx_mem_free(text);
        return XXSYM_E_OUT_OF_MEMORY;
    }
    memcpy(key_copy, key, key_length + 1);
    memcpy(text, "DWARF: ", 7);
    memcpy(text + 7, path, length);
    memcpy(text + 7 + length, ": ", 2);
    va_start(args, format);
    (void)vsnprintf(text + prefix, (size_t)body + 1, format, args);
    va_end(args);
    text[total - 1] = 0;
    owner->messages[owner->message_count] = text;
    owner->message_keys[owner->message_count++] = key_copy;
    return XXSYM_OK;
}

/* Split-DWARF candidate probe cache, owned by the primary state for the
 * duration of the open. 'F' entries are exact paths whose open failed
 * with XXSYM_E_IO and that the file system then reports as not existing. 'D' entries count failed opens per directory; after
 * DW_PROBE_LIST_AFTER of them the directory is listed once and a later
 * candidate whose name the complete listing cannot contain is not opened.
 * Every doubtful case (non-ASCII, special or 8.3 names, remote paths,
 * incomplete listings) opens the candidate as before, so the search order
 * and answers do not change; only provably failing opens are skipped. */
#define DW_PROBE_LIST_AFTER 4u
#define DW_PROBE_MAX_ENTRIES 65536u
#ifndef DW_PROBE_CACHE
#define DW_PROBE_CACHE(owner) ((void)(owner), true)
#endif
#ifndef DW_LIST_DIR
#define DW_LIST_DIR xxsym_dwarf_list_dir
#endif
#ifndef DW_PATH_ABSENT
#define DW_PATH_ABSENT xxsym_dwarf_path_absent
#endif
typedef struct dw_probe_entry
{
    char *key; /* kind byte + text */
    size_t length;
    uint32_t misses;
    int state; /* D entries: 0 not listed yet, XXSYM_DWARF_DIR_LISTED or XXSYM_DWARF_DIR_UNKNOWN */
    xxsym_dwarf_dir_names names;
} dw_probe_entry;
typedef struct dw_probe
{
    dw_probe_entry *slots;
    size_t capacity, count;
} dw_probe;

static void dw_probe_free(dw_probe *p)
{
    size_t i;
    if (!p)
        return;
    for (i = 0; i < p->capacity; i++)
    {
        xx_mem_free(p->slots[i].key);
        xxsym_dwarf_dir_names_free(&p->slots[i].names);
    }
    xx_mem_free(p->slots);
    xx_mem_free(p);
}

static size_t dw_probe_hash(char kind, const char *text, size_t length)
{
    uint64_t h = (UINT64_C(1469598103934665603) ^ (unsigned char)kind) * UINT64_C(1099511628211);
    size_t i;
    for (i = 0; i < length; i++)
        h = (h ^ (unsigned char)text[i]) * UINT64_C(1099511628211);
    return (size_t)(h ^ (h >> 32));
}

static dw_probe_entry *dw_probe_slot(dw_probe_entry *slots, size_t capacity, char kind, const char *text, size_t length)
{
    size_t mask = capacity - 1, i = dw_probe_hash(kind, text, length) & mask;
    while (slots[i].key && !(slots[i].key[0] == kind && slots[i].length == length && !memcmp(slots[i].key + 1, text, length)))
        i = (i + 1) & mask;
    return &slots[i];
}

/* Entry for kind + text[0, length), created when create is set; *out stays
 * NULL when absent or when the table is full (then nothing is cached). */
static xxsym_status dw_probe_entry_get(dw_state *owner, char kind, const char *text, size_t length, bool create,
                                       dw_probe_entry **out)
{
    dw_probe *p = owner->probe;
    dw_probe_entry *e;
    *out = NULL;
    if (length > SIZE_MAX - 2)
        return XXSYM_OK;
    if (!p)
    {
        if (!create)
            return XXSYM_OK;
        p = xx_mem_calloc(1, sizeof(*p));
        if (!p)
            return XXSYM_E_OUT_OF_MEMORY;
        owner->probe = p;
    }
    if (create && p->count < DW_PROBE_MAX_ENTRIES && (p->count + 1) * 2 > p->capacity)
    {
        size_t capacity = p->capacity ? p->capacity * 2 : 64, i;
        dw_probe_entry *slots = xx_mem_calloc(capacity, sizeof(*slots));
        if (!slots)
            return XXSYM_E_OUT_OF_MEMORY;
        for (i = 0; i < p->capacity; i++)
            if (p->slots[i].key)
                *dw_probe_slot(slots, capacity, p->slots[i].key[0], p->slots[i].key + 1, p->slots[i].length) = p->slots[i];
        xx_mem_free(p->slots);
        p->slots = slots;
        p->capacity = capacity;
    }
    if (!p->capacity)
        return XXSYM_OK;
    e = dw_probe_slot(p->slots, p->capacity, kind, text, length);
    if (e->key)
    {
        *out = e;
        return XXSYM_OK;
    }
    if (!create || p->count >= DW_PROBE_MAX_ENTRIES)
        return XXSYM_OK;
    e->key = xx_mem_alloc(length + 2);
    if (!e->key)
        return XXSYM_E_OUT_OF_MEMORY;
    e->key[0] = kind;
    memcpy(e->key + 1, text, length);
    e->key[length + 1] = 0;
    e->length = length;
    p->count++;
    *out = e;
    return XXSYM_OK;
}

/* File names a listing can rule out: printable ASCII without characters the
 * Windows path parser treats specially, no 8.3 alias marker, no space, no
 * trailing dot and no reserved device name. */
static bool dw_probe_plain_name(const char *name)
{
    static const char *const devices[] = {"con", "prn", "aux", "nul", "conin$", "conout$", "clock$"};
    size_t i, j, n = strlen(name), stem = n;
    if (!n || n > 240 || name[n - 1] == '.')
        return false;
    for (i = 0; i < n; i++)
    {
        unsigned char c = (unsigned char)name[i];
        if (c <= 0x20 || c > 0x7e || strchr(":*?\"<>|~", c))
            return false;
        if (c == '.' && stem == n)
            stem = i;
    }
    for (i = 0; i < sizeof(devices) / sizeof(devices[0]); i++)
    {
        if (strlen(devices[i]) != stem)
            continue;
        for (j = 0; j < stem && (name[j] | 0x20) == devices[i][j]; j++) {}
        if (j == stem)
            return false;
    }
    if (stem == 4 && name[3] >= '0' && name[3] <= '9' &&
        (((name[0] | 0x20) == 'c' && (name[1] | 0x20) == 'o' && (name[2] | 0x20) == 'm') ||
         ((name[0] | 0x20) == 'l' && (name[1] | 0x20) == 'p' && (name[2] | 0x20) == 't')))
        return false;
    return true;
}

static xxsym_status dw_probe_skip(dw_state *owner, const char *path, bool *skip)
{
    dw_probe_entry *e;
    size_t dir = xxsym_dwarf_dir_length(path);
    xxsym_status st;
    *skip = false;
    /* Special, non-ASCII and remote candidates are never cached: always opened. */
    if (!DW_PROBE_CACHE(owner) || !dw_probe_plain_name(path + dir) || !xxsym_s_local_path(path))
        return XXSYM_OK;
    st = dw_probe_entry_get(owner, 'F', path, strlen(path), false, &e);
    if (st || e)
    {
        *skip = e != NULL;
        return st;
    }
    st = dw_probe_entry_get(owner, 'D', path, dir, false, &e);
    if (st || !e)
        return st;
    if (!e->state && e->misses >= DW_PROBE_LIST_AFTER)
    {
        char folder[2048];
        int listed = XXSYM_DWARF_DIR_UNKNOWN;
        if (dir < sizeof(folder))
        {
            memcpy(folder, path, dir);
            folder[dir] = 0;
            listed = DW_LIST_DIR(folder, &e->names);
        }
        if (listed == XXSYM_DWARF_DIR_NOMEM)
            return XXSYM_E_OUT_OF_MEMORY;
        e->state = listed;
    }
    if (e->state == XXSYM_DWARF_DIR_LISTED)
        *skip = !xxsym_dwarf_dir_may_have(&e->names, path + dir);
    return XXSYM_OK;
}

static xxsym_status dw_probe_miss(dw_state *owner, const char *path)
{
    dw_probe_entry *e;
    size_t dir = xxsym_dwarf_dir_length(path);
    xxsym_status st;
    /* Only positively identified absence is cached (file or path not found);
     * any other open failure (sharing violation, read error) is retried. */
    if (!DW_PROBE_CACHE(owner) || !dw_probe_plain_name(path + dir) || !xxsym_s_local_path(path) || !DW_PATH_ABSENT(path))
        return XXSYM_OK;
    st = dw_probe_entry_get(owner, 'F', path, strlen(path), true, &e);
    if (st)
        return st;
    st = dw_probe_entry_get(owner, 'D', path, dir, true, &e);
    if (!st && e && e->misses < UINT32_MAX)
        e->misses++;
    return st;
}

/* The only split compile unit of a multi-unit loose .dwo whose DWO id is
 * signature. Type units never match. NULL when none or several match. */
static const xx_dwarf_unit *dw_loose_unit(const xx_dwarf *reader, uint64_t signature, uint64_t *matches)
{
    const xx_dwarf_unit *found = NULL;
    uint64_t i, n = xx_dwarf_get_number_of_units(reader);
    *matches = 0;
    for (i = 0; i < n; i++)
    {
        const xx_dwarf_unit *unit = xx_dwarf_get_unit(reader, i);
        const xx_dwarf_die *root = unit ? xx_dwarf_get_die(reader, unit->die_index) : NULL;
        if (!unit || !root || unit->section != XX_DWARF_SECTION_INFO || root->tag != XX_DW_TAG_COMPILE_UNIT ||
            !(unit->version >= 5 ? unit->unit_type == 5 : unit->unit_type == 1) || dw_unit_signature(reader, unit) != signature)
            continue;
        found = unit;
        ++*matches;
    }
    return *matches == 1 ? found : NULL;
}

#include "xxsym_dwarf_dwp_private.h"
#include "xxsym_dwarf_types_private.h"

static xxsym_status dw_split(dw_state *s, const xxsym_backend_input *input, const xxsym_module_options *options, uint64_t unit_index)
{
    static const char *const section_names[XX_DWARF_SECTION_COUNT] = {
        ".debug_info.dwo",   ".debug_types.dwo",       ".debug_abbrev.dwo", ".debug_str.dwo", ".debug_line",
        ".debug_line_str",   ".debug_str_offsets.dwo", ".debug_addr",       ".debug_loc.dwo", ".debug_loclists.dwo",
        ".debug_ranges.dwo", ".debug_rnglists.dwo",    ".debug_frame"};
    const xx_dwarf_unit *skeleton;
    const xx_dwarf_die *root;
    const xx_dwarf_attribute *name;
    size_t attempt;
    uint64_t signature, address_base, ranges_base;
    xxsym_status pending = XXSYM_OK;
    dw_state *owner = s->package_owner ? s->package_owner : s;
    skeleton = xx_dwarf_get_unit(s->dwarf, unit_index);
    if (!skeleton)
    {
        return XXSYM_OK;
    }
    signature = dw_unit_signature(s->dwarf, skeleton);
    root = xx_dwarf_get_die(s->dwarf, skeleton->die_index);
    address_base = skeleton->address_base ? skeleton->address_base : dw_uint(s, root, UINT64_C(0x2133), 0);
    ranges_base = dw_uint(s, root, UINT64_C(0x2132), 0); /* DW_AT_GNU_ranges_base */
    name = xx_dwarf_find_die_attribute(s->dwarf, root, XX_DW_AT_DWO_NAME);
    if (!name)
    {
        name = xx_dwarf_find_die_attribute(s->dwarf, root, XX_DW_AT_GNU_DWO_NAME);
    }
    if (!name || !name->string_value || !signature ||
        (skeleton->version >= 5 ? skeleton->unit_type != 4 : skeleton->unit_type != 1))
    {
        return XXSYM_OK;
    }
    if (options->debug_search_path_count > (SIZE_MAX - 4) / 2)
        return XXSYM_E_LIMIT;
    for (attempt = 0; attempt < options->debug_search_path_count * 2 + 4; attempt++)
    {
        char path[4096];
        int length;
        xxsym_backend_input companion_input = {0};
        xxsym_s_native companion;
        xx_dwarf *split = NULL;
        xx_dwarf *combined = NULL;
        xxsym_status status;
        xx_dwarf_open_status reader_status = XX_DWARF_OPEN_OK;
        bool type_limit = false;
        bool package = attempt >= options->debug_search_path_count + 3;
        if (package)
        {
            if (!input->path)
                continue;
            if (attempt == options->debug_search_path_count + 3)
                length = snprintf(path, sizeof(path), "%s.dwp", input->path);
            else
                length = snprintf(path, sizeof(path), "%s/%s.dwp",
                    options->debug_search_paths[attempt - options->debug_search_path_count - 4], dw_basename(input->path));
        }
        else if (attempt == 0)
        {
            length = snprintf(path, sizeof(path), "%s", name->string_value);
        }
        else if (attempt == 1)
        {
            size_t prefix = input->path ? (size_t)(dw_basename(input->path) - input->path) : 0;
            if (!prefix || prefix > 3000)
            {
                continue;
            }
            length = snprintf(path, sizeof(path), "%.*s%s", (int)prefix, input->path, dw_basename(name->string_value));
        }
        else if (attempt == 2)
        {
            if (!skeleton->compilation_directory || !xxsym_s_companion_path(skeleton->compilation_directory, options) ||
                !xxsym_s_companion_path(name->string_value, options))
            {
                continue;
            }
            length = snprintf(path, sizeof(path), "%s/%s", skeleton->compilation_directory, name->string_value);
        }
        else
        {
            length = snprintf(path, sizeof(path), "%s/%s", options->debug_search_paths[attempt - 3], dw_basename(name->string_value));
        }
        if (length < 0 || (size_t)length >= sizeof(path))
        {
            continue;
        }
        if (!xxsym_s_companion_path(path, options))
        {
            continue;
        }
        if (!package)
        {
            bool skip;
            status = dw_probe_skip(owner, path, &skip);
            if (status)
                return status;
            if (skip)
                continue; /* provably absent: the open would fail with XXSYM_E_IO */
        }
        companion_input.kind = XXSYM_INPUT_FILE;
        companion_input.path = path;
        companion_input.parent_image = s->s.image ? s->s.image : input->image;
        xxsym_s_init(&companion, XXSYM_SOURCE_DWARF, options);
        status = package ? dw_dwp_reader(s, path, input, options, signature, &split)
                         : xxsym_s_input(&companion_input, options, &companion);
        if (!package && status == XXSYM_E_IO)
        {
            xxsym_status noted = dw_probe_miss(owner, path);
            if (noted)
                status = noted;
        }
        if (!status)
        {
            /* Select exactly one split CU. Type units retain their original
             * contexts and are imported below; other CUs cannot contribute
             * records to this skeleton. Ambiguous CU matches are diagnosed. */
            const xx_dwarf_unit *only = NULL;
            bool attach = false;
            if (!package)
            {
                split = xx_dwarf_open_fat_slice_checked(companion.device, 0, NULL, &reader_status);
                if (!split && reader_status != XX_DWARF_OPEN_OUT_OF_MEMORY)
                {
                    split = xx_dwarf_open_compile_units_checked(companion.device, &reader_status);
                    if (split)
                        status = dw_note(owner, path, "unusable loose type contributions; compile-unit data retained, signatures may resolve from other files");
                }
                if (!split || !xx_dwarf_get_number_of_units(split))
                    status = reader_status == XX_DWARF_OPEN_OUT_OF_MEMORY ? XXSYM_E_OUT_OF_MEMORY : dw_failed_reader(companion.input_bytes, companion.input_size, options->fat_slice);
            }
            if (!status && split && !xx_dwarf_type_units_valid(split))
                status = dw_note(owner, path, "unusable loose type contributions; compile-unit data retained, signatures may resolve from other files");
            if (!status && split)
            {
                uint64_t units = xx_dwarf_get_number_of_units(split);
                if (units == 1)
                {
                    only = xx_dwarf_get_unit(split, 0);
                    attach = dw_unit_signature(split, only) == signature && dw_split_kind(split);
                }
                else if (units > 1 && !package)
                {
                    uint64_t matches = 0;
                    only = dw_loose_unit(split, signature, &matches);
                    attach = only != NULL;
                    if (!attach)
                        status = dw_note(s, path, "split DWARF file with %llu units has %llu split compile units with DWO id "
                                                  "0x%016llx (one is required); not attached",
                                         (unsigned long long)units, (unsigned long long)matches, (unsigned long long)signature);
                }
            }
            if (attach)
            {
                xx_dwarf_section sections[XX_DWARF_SECTION_COUNT] = {{0}};
                xx_dwarf_section_set set = {0};
                size_t id;
                size_t count = 0;
                uint32_t borrowed = 0;
                for (id = 0; id < XX_DWARF_SECTION_COUNT; id++)
                {
                    bool from_skeleton = id == XX_DWARF_SECTION_ADDR || id == XX_DWARF_SECTION_LINE || id == XX_DWARF_SECTION_LINE_STR ||
                                         id == XX_DWARF_SECTION_FRAME ||
                                         (id == XX_DWARF_SECTION_RANGES && !xx_dwarf_get_section_data(split, (uint32_t)id, NULL));
                    uint64_t size;
                    const uint8_t *bytes;
                    if (id == XX_DWARF_SECTION_TYPES)
                        continue; /* Imported with its own decoded context below. */
                    bytes = xx_dwarf_get_section_data(from_skeleton ? s->dwarf : split, (uint8_t)id, &size);
                    if (only && id == XX_DWARF_SECTION_INFO)
                    {
                        /* Present just the selected unit (header included). */
                        uint64_t span = (only->offset_size == 8 ? 12u : 4u) + only->length;
                        if (!bytes || span < only->length || only->offset > size || span > size - only->offset)
                        {
                            status = XXSYM_E_BAD_FORMAT;
                            break;
                        }
                        bytes += only->offset;
                        size = span;
                    }
                    if (id == XX_DWARF_SECTION_ADDR)
                    {
                        if (address_base > size)
                        {
                            status = XXSYM_E_BAD_FORMAT;
                            break;
                        }
                        /* A split CU inherits the skeleton's address base.
                         * Present just that contribution to the standalone reader. */
                        if (bytes)
                        {
                            bytes += address_base;
                        }
                        size -= address_base;
                    }
                    if (bytes && size)
                    {
                        if (from_skeleton || package) borrowed |= UINT32_C(1) << id;
                        sections[count].name = section_names[id];
                        sections[count].data = bytes;
                        sections[count].size = size;
                        count++;
                    }
                }
                set.sections = sections;
                set.section_count = count;
                set.big_endian = xx_dwarf_is_big_endian(split);
                set.address_size = skeleton->address_size;
                if (!status)
                {
                    combined = xx_dwarf_open_sections_shared_lines(&set, NULL, borrowed, s->dwarf, &reader_status);
                    status = reader_status == XX_DWARF_OPEN_OUT_OF_MEMORY ? XXSYM_E_OUT_OF_MEMORY : combined ? XXSYM_OK : XXSYM_E_BAD_FORMAT;
                }
            }
        }
        if (combined && !package && (!owner->document_only || dw_has_type_units(split)))
        {
            uint64_t n, previous_bytes = owner->type_bytes;
            dw_type_source *source = NULL;
            if (companion.input_size > options->max_input_bytes - owner->package_bytes - owner->type_bytes)
                status = XXSYM_E_LIMIT;
            if (!status) owner->type_bytes += companion.input_size;
            for (n = 0; !status && n < xx_dwarf_get_number_of_units(split); n++)
            {
                const xx_dwarf_unit *u = xx_dwarf_get_unit(split, n);
                if (u->unit_type == 2 || u->unit_type == 6)
                    status = dw_import_type(s, combined, split, n, path);
            }
            if (!status)
            {
                source = xx_mem_calloc(1, sizeof(*source));
                if (!source) status = XXSYM_E_OUT_OF_MEMORY;
            }
            if (!status)
            {
                source->reader = split;
                memcpy(source->path, path, strlen(path) + 1);
                if (!owner->type_tail) owner->type_tail = &owner->type_sources;
                *owner->type_tail = source;
                owner->type_tail = &source->next;
                split = NULL;
            }
            else
            {
                type_limit = status == XXSYM_E_LIMIT;
                owner->type_bytes = previous_bytes;
                xx_dwarf_free(combined);
                combined = NULL;
            }
        }
        xx_dwarf_free(split);
        if (companion.device)
        {
            xx_io_close(companion.device);
        }
        xxsym_input_release(companion.image);
        xx_arena_free(&companion.arena);
        if (combined)
        {
            const xx_dwarf_attribute *low = xx_dwarf_find_die_attribute(s->dwarf, root, XX_DW_AT_LOW_PC);
            s->gnu_ranges_base = xx_dwarf_get_section_data(s->dwarf, XX_DWARF_SECTION_RANGES, NULL) ==
                xx_dwarf_get_section_data(combined, XX_DWARF_SECTION_RANGES, NULL) ? ranges_base : 0;
            s->has_skeleton_base = low != NULL;
            s->skeleton_base = low ? low->unsigned_value : 0;
            /* A split CU inherits the skeleton's line-program context,
             * including its compilation directory and statement-list offset. */
            s->line_dwarf = s->dwarf;
            s->skeleton_unit = unit_index;
            s->dwarf = combined;
            return XXSYM_OK;
        }
        if (status == XXSYM_E_OUT_OF_MEMORY || status == XXSYM_E_CANCELLED || type_limit)
        {
            return status;
        }
        /* Every .dwo candidate is implicit (its name comes from the image),
         * so the search continues past an oversized or corrupt one and
         * reports the first such error only when no candidate matches. */
        if (!package && (status == XXSYM_E_LIMIT || status == XXSYM_E_BAD_FORMAT) && pending == XXSYM_OK)
        {
            pending = status;
        }
    }
    /* No matching .dwo: a missing one degrades to the skeleton unit (its
     * line table and ranges stay usable). An oversized or corrupt one fails
     * the open: the query API has no per-unit diagnostic, and recognized
     * malformed debug data is never silently hidden. */
    /* A document already has a usable raw reader. Failed implicit CU-only
     * companions must retain that historical success. OOM/cancellation and
     * known TU import limits were returned above, before reaching this point. */
    return owner->document_only ? XXSYM_OK : pending;
}

static xxsym_status dw_companion(dw_state *s, const xxsym_backend_input *in, const xxsym_module_options *o, const void *bytes)
{
    xx_query_image image;
    xx_query_debuglink link = {0};
    uint8_t uuid[16];
    bool has_link = false, has_uuid = false;
    bool image_elf;
    bool image_macho = false;
    size_t i;
    xxsym_status pending = XXSYM_OK;
    size_t prefix = in->path ? (size_t)(dw_basename(in->path) - in->path) : 0;
    int format = xx_query_elf_open(bytes, s->s.input_size, &image);
    char path[4096];
    image_elf = format == 0;
    if (!format)
    {
        int metadata = xx_query_elf_debuglink(&image, &link);
        if (metadata < 0)
        {
            return XXSYM_E_BAD_FORMAT;
        }
        has_link = metadata == 0;
    }
    else if (xx_query_macho_open(bytes, s->s.input_size, o->fat_slice, &image) == 0)
    {
        image_macho = true;
        int metadata = xx_query_macho_uuid(&image, uuid);
        if (metadata < 0)
        {
            return XXSYM_E_BAD_FORMAT;
        }
        has_uuid = metadata == 0;
    }
    if (!o->debug_path && !has_link && !has_uuid)
    {
        return XXSYM_E_NOT_FOUND;
    }
    if (has_link && (strchr(link.name, '/') || strchr(link.name, '\\') || strchr(link.name, ':')))
    {
        return XXSYM_E_BAD_FORMAT;
    }
    for (i = 0; i < o->debug_search_path_count + 4; i++)
    {
        xxsym_s_native temp;
        xxsym_backend_input input = {0};
        xxsym_status st;
        bool identity = true;
        bool malformed_identity = false;
        bool wrong_format = false;
        xx_dwarf *reader;
        xx_dwarf_open_status reader_status = XX_DWARF_OPEN_OK;
        int length = 0;
        if (i == 0)
        {
            if (!o->debug_path)
            {
                continue;
            }
            input.path = o->debug_path;
        }
        else if (i == 1)
        {
            if (!has_link || !in->path || prefix > 3000)
            {
                continue;
            }
            length = snprintf(path, sizeof(path), "%.*s%s", (int)prefix, in->path, link.name);
        }
        else if (i == 2)
        {
            if (!has_link || !in->path || prefix > 3000)
            {
                continue;
            }
            length = snprintf(path, sizeof(path), "%.*s.debug/%s", (int)prefix, in->path, link.name);
        }
        else if (i == 3)
        {
            if (!has_uuid || !in->path)
            {
                continue;
            }
            length = snprintf(path, sizeof(path), "%s.dSYM/Contents/Resources/DWARF/%s", in->path, dw_basename(in->path));
        }
        else
        {
            if (!has_link)
            {
                continue;
            }
            length = snprintf(path, sizeof(path), "%s/%s", o->debug_search_paths[i - 4], link.name);
        }
        if (length < 0 || (size_t)length >= sizeof(path))
        {
            continue;
        }
        input.kind = XXSYM_INPUT_FILE;
        input.parent_image = s->s.image;
        if (!input.path)
        {
            input.path = path;
        }
        if (!xxsym_s_companion_path(input.path, o))
        {
            continue;
        }
        xxsym_s_init(&temp, XXSYM_SOURCE_DWARF, o);
        st = xxsym_s_input(&input, o, &temp);
        if (!st)
        {
            xx_query_image other_image;
            int other_format = image_elf ? xx_query_elf_open(temp.input_bytes, temp.input_size, &other_image)
                               : image_macho ? xx_query_macho_open(temp.input_bytes, temp.input_size, o->fat_slice, &other_image)
                                             : 0;
            wrong_format = other_format > 0;
            malformed_identity = other_format < 0;
            if (has_link)
            {
                xx_query_image other;
                int container = xx_query_elf_open(temp.input_bytes, temp.input_size, &other);
                malformed_identity = container < 0;
                identity = xx_query_debuglink_crc(temp.input_bytes, temp.input_size) == link.crc;
            }
            if (has_uuid)
            {
                xx_query_image other;
                uint8_t other_uuid[16];
                int container = xx_query_macho_open(temp.input_bytes, temp.input_size, o->fat_slice, &other);
                int metadata = container == 0 ? xx_query_macho_uuid(&other, other_uuid) : 1;
                malformed_identity = container < 0 || metadata < 0;
                identity = container == 0 && metadata == 0 && !memcmp(uuid, other_uuid, 16);
            }
            reader = NULL;
            if (!malformed_identity && !wrong_format)
            {
                reader = xx_dwarf_open_fat_slice_checked(temp.device, o->fat_slice, NULL, &reader_status);
                /* A reader without units or line rows carries no DWARF for
                 * this module, the same test the primary image passes. */
                if (reader && !dw_usable_reader(reader))
                {
                    xx_dwarf_free(reader);
                    reader = NULL;
                }
            }
            if (reader_status == XX_DWARF_OPEN_OUT_OF_MEMORY)
            {
                st = XXSYM_E_OUT_OF_MEMORY;
            }
            else if (wrong_format)
            {
                st = XXSYM_E_NOT_FOUND;
            }
            else if (malformed_identity)
            {
                st = XXSYM_E_BAD_FORMAT;
            }
            else if (reader && identity)
            {
                /* Retain the reader and its original backing storage. No
                 * second fallible reader open can disguise allocation failure. */
                s->dwarf = reader;
                reader = NULL;
                s->debug_device = temp.device;
                temp.device = NULL;
                s->debug_image = temp.image;
                temp.image = NULL;
                st = XXSYM_OK;
            }
            else
            {
                st = reader ? XXSYM_E_NOT_FOUND : dw_failed_reader(temp.input_bytes, temp.input_size, o->fat_slice);
            }
            xx_dwarf_free(reader);
        }
        if (temp.device)
        {
            xx_io_close(temp.device);
        }
        xxsym_input_release(temp.image);
        xx_arena_free(&temp.arena);
        if (st == XXSYM_OK || st == XXSYM_E_OUT_OF_MEMORY || st == XXSYM_E_CANCELLED)
        {
            return st;
        }
        /* Explicit fails, implicit continues (the PDB companion rule). The
         * caller's debug_path must be usable: when it cannot be read, is
         * oversized or is corrupt, open fails with that error. An oversized
         * or corrupt implicit candidate (debuglink next to the image, in
         * .debug/, the dSYM bundle or a search directory) must not hide a
         * valid one later in the order: the first such error is reported
         * only if no candidate matches. A file without DWARF, or the debug
         * file of another image (CRC or UUID mismatch), is skipped. */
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

/* Clang describes an artificial vtable variable with a pointer type, not
 * the complete table type. Some usable CUs also have unresolved type signatures.
 * Where the original ELF has an exact name/address match, its object extent is
 * authoritative. The address and the set of records still come only from DWARF.
 * Index only new indexed-address records, so existing extents stay unchanged. */
typedef struct dw_data_extent
{
    struct dw_data_extent *next;
    xxsym_s_record *record;
    uint64_t size;
    bool ambiguous;
} dw_data_extent;

typedef struct dw_data_extents
{
    dw_state *state;
    xxsym_s_pc_map names;
    xxsym_status status;
    size_t visited;
} dw_data_extents;

static uint64_t dw_data_hash(const char *name, uint64_t rva)
{
    uint64_t hash = UINT64_C(1469598103934665603);
    const unsigned char *p = (const unsigned char *)name;
    while (*p) { hash ^= *p++; hash *= UINT64_C(1099511628211); }
    return hash ^ (rva * UINT64_C(0x9e3779b97f4a7c15));
}

static int dw_native_data_extent(void *user, const xx_query_symbol *symbol)
{
    dw_data_extents *c = user;
    dw_data_extent *entry;
    uint64_t base = c->state->s.info.preferred_base;
    if (!(c->visited++ & 255U))
    {
        c->status = xxsym_s_poll(&c->state->s);
        if (c->status) return -1;
    }
    if (symbol->type != 1 || !symbol->size || symbol->value < base || symbol->absolute ||
        symbol->value < symbol->section_start || symbol->value > symbol->section_end ||
        symbol->size > symbol->section_end - symbol->value) return 0;
    entry = xxsym_s_pc_map_find(&c->names, dw_data_hash(symbol->name, symbol->value - base));
    for (; entry; entry = entry->next)
    {
        xxsym_s_record *r = entry->record;
        if (r->symbol.rva == symbol->value - base && !strcmp(r->symbol.raw_name, symbol->name) &&
            symbol->size <= UINT64_MAX - r->symbol.rva)
        {
            if (entry->size && entry->size != symbol->size) entry->ambiguous = true;
            entry->size = symbol->size;
        }
    }
    return 0;
}

static xxsym_status dw_data_sizes(dw_state *s, size_t first)
{
    const xxsym_s_native *image = s->package_owner ? &s->package_owner->s : &s->s;
    xx_query_image elf;
    dw_data_extents context = {0};
    dw_data_extent *entries;
    size_t i, n = 0;
    bool table = false;
    if (!image->input_bytes || xx_query_elf_open(image->input_bytes, image->input_size, &elf)) return XXSYM_OK;
    for (i = 0; i < elf.section_count; i++)
    {
        xx_query_section section;
        if (xx_query_elf_section(&elf, i, &section)) return XXSYM_OK;
        if (section.type == 2 || section.type == 11) { table = true; break; }
    }
    if (!table) return XXSYM_OK;
    for (i = first; i < s->s.count; i++)
        if (s->s.records[i].symbol.kind == XXSYM_SYM_DATA) n++;
    if (!n) return XXSYM_OK;
    if (n > SIZE_MAX / sizeof(*entries) || n > SIZE_MAX / (4U * (sizeof(uint64_t) + sizeof(void *))))
        return XXSYM_E_LIMIT;
    entries = xx_mem_calloc(n, sizeof(*entries));
    if (!entries) return XXSYM_E_OUT_OF_MEMORY;
    context.state = s;
    n = 0;
    for (i = first; i < s->s.count; i++)
    {
        xxsym_s_record *r = &s->s.records[i];
        uint64_t hash;
        if (!(i & 255U) && (context.status = xxsym_s_poll(&s->s)) != XXSYM_OK) break;
        if (r->symbol.kind != XXSYM_SYM_DATA) continue;
        hash = dw_data_hash(r->symbol.raw_name, r->symbol.rva);
        entries[n].record = r;
        entries[n].next = xxsym_s_pc_map_find(&context.names, hash);
        context.status = xxsym_s_pc_map_put(&context.names, hash, &entries[n++]);
        if (context.status) break;
    }
    if (!context.status)
    {
        /* Malformed/absent symbol tables are optional: retain DWARF extents.
         * This walk is allocation-free and bounded by the validated ELF bytes. */
        if (!xx_query_elf_symbols(&elf, image->input_size / (elf.address_size == 8 ? 24U : 16U),
                                  dw_native_data_extent, &context))
        {
            for (i = 0; i < n; i++)
            {
                xxsym_s_record *r = entries[i].record;
                if (!(i & 255U) && (context.status = xxsym_s_poll(&s->s)) != XXSYM_OK) break;
                if (entries[i].size && !entries[i].ambiguous)
                {
                    r->symbol.size = entries[i].size;
                    r->section_end = r->symbol.rva + entries[i].size;
                    /* As xxsym_s_add_symbol does for a record added with this size. */
                    if (!s->s.image_size_limit && r->section_end > s->s.info.image_size)
                        s->s.info.image_size = r->section_end;
                }
            }
        }
    }
    xxsym_s_pc_map_free(&context.names);
    xx_mem_free(entries);
    return context.status;
}

static xxsym_status dw_populate(dw_state *s, const void *bytes, bool skip_lines)
{
    xxsym_status st;
    size_t i;
    uint32_t type_id = s->type_base + 1;
    uint64_t rows;
    xx_dwarf *line_reader;
    line_reader = s->line_dwarf ? s->line_dwarf : s->dwarf;
    s->die_count = (size_t)xx_dwarf_get_number_of_dies(s->dwarf);
    if (s->die_count > s->s.options.max_records || s->die_count >= UINT32_MAX)
    {
        st = XXSYM_E_LIMIT;
        goto fail;
    }
    s->type_ids = xx_mem_calloc(s->die_count ? s->die_count : 1, sizeof(*s->type_ids));
    s->range_cache = xx_mem_calloc(s->die_count ? s->die_count : 1, sizeof(*s->range_cache));
    if (!s->type_ids || !s->range_cache)
    {
        st = XXSYM_E_OUT_OF_MEMORY;
        goto fail;
    }
    if (!s->s.info.address_size && xx_dwarf_get_number_of_units(s->dwarf))
    {
        s->s.info.address_size = xx_dwarf_get_unit(s->dwarf, 0)->address_size;
    }
    s->s.info.big_endian = xx_dwarf_is_big_endian(s->dwarf);
    if (!xx_dwarf_has_valid_line_table(line_reader))
    {
        s->s.line_status = XXSYM_E_BAD_FORMAT;
    }
    if (s->s.info.machine == XXSYM_MACHINE_UNKNOWN && s->s.input_size >= 2)
    {
        s->s.info.machine = xxsym_s_machine((uint32_t)xx_query_read_uint(bytes, 2, s->s.info.big_endian));
    }
    for (i = 0; i < s->die_count; i++)
    {
        const xx_dwarf_die *d = xx_dwarf_get_die(s->dwarf, i);
        const xx_dwarf_die *p = xx_dwarf_get_die_parent(s->dwarf, d);
        if (dw_type_tag(d->tag) || ((d->tag == XX_DW_TAG_SUBPROGRAM || d->tag == XX_DW_TAG_SUBROUTINE) && p && dw_udt(p->tag)))
        {
            s->type_ids[i] = type_id++;
        }
    }
    for (i = 0; i < s->die_count; i++)
    {
        const xx_dwarf_die *d = xx_dwarf_get_die(s->dwarf, i);
        st = xxsym_s_poll(&s->s);
        if (st)
        {
            goto fail;
        }
        if (d->tag == XX_DW_TAG_SUBPROGRAM)
        {
            const xxsym_range *ranges;
            size_t n;
            size_t j;
            xxsym_s_record *record;
            uint64_t lo = UINT64_MAX;
            uint64_t hi = 0;
            st = dw_ranges(s, d, &ranges, &n);
            if (st)
            {
                goto fail;
            }
            if (!n)
            {
                continue;
            }
            for (j = 0; j < n; j++)
            {
                if (ranges[j].start_rva < lo)
                {
                    lo = ranges[j].start_rva;
                }
                if (ranges[j].end_rva > hi)
                {
                    hi = ranges[j].end_rva;
                }
            }
            st = xxsym_s_add_symbol(&s->s, dw_name(s, d, true), XXSYM_SYM_FUNCTION, lo, hi - lo, lo, hi, i, &record);
            if (st)
            {
                goto fail;
            }
            record->function.ranges = ranges;
            record->function.range_count = n;
            record->symbol.type_id = s->type_ids[i] ? XXSYM_MAKE_ID(XXSYM_SOURCE_DWARF, s->type_ids[i]) : 0;
        }
        else if (d->tag == XX_DW_TAG_VARIABLE)
        {
            const xx_dwarf_die *parent = xx_dwarf_get_die_parent(s->dwarf, d);
            const xx_dwarf_attribute *loc;
            bool local = false;
            unsigned depth = 0;
            while (parent && depth++ < 256)
            {
                if (parent->tag == XX_DW_TAG_SUBPROGRAM || parent->tag == XX_DW_TAG_INLINED_SUBROUTINE)
                {
                    local = true;
                    break;
                }
                parent = xx_dwarf_get_die_parent(s->dwarf, parent);
            }
            if (local)
            {
                continue;
            }
            loc = dw_attr(s, d, XX_DW_AT_LOCATION);
            if (loc && loc->kind == XX_DWARF_VALUE_BLOCK)
            {
                const uint8_t *p = xx_dwarf_get_attribute_block(s->dwarf, loc);
                const xx_dwarf_unit *u = xx_dwarf_get_unit(s->dwarf, d->unit_index);
                xxsym_s_record *record;
                uint64_t a;
                if (!p || loc->data_size != (uint64_t)u->address_size + 1 || p[0] != 3)
                {
                    continue;
                }
                a = xx_query_read_uint(p + 1, u->address_size, s->s.info.big_endian);
                if (a < s->s.info.preferred_base)
                {
                    continue;
                }
                a -= s->s.info.preferred_base;
                st = xxsym_s_add_symbol(&s->s, dw_name(s, d, true), XXSYM_SYM_DATA, a, 0, a, a < UINT64_MAX ? a + 1 : a, i, &record);
                if (st)
                {
                    goto fail;
                }
                record->symbol.type_id = dw_type(s, d);
            }
        }
    }
    rows = skip_lines ? 0 : xx_dwarf_get_number_of_line_rows(line_reader);
    if (rows > s->s.options.max_records)
    {
        st = XXSYM_E_LIMIT;
        goto fail;
    }
    for (i = 0; i < (size_t)rows; i++)
    {
        const xx_dwarf_line_row *row = xx_dwarf_get_line_row(line_reader, i);
        const xx_dwarf_line_row *next;
        const xx_dwarf_line_file *file;
        xxsym_line_info line = {0};
        if (row->end_sequence || i + 1 >= rows)
        {
            continue;
        }
        next = xx_dwarf_get_line_row(line_reader, i + 1);
        if (next->line_program_offset != row->line_program_offset || next->address < row->address ||
            row->address < s->s.info.preferred_base)
        {
            continue;
        }
        file = xx_dwarf_get_line_file(line_reader, row->file_index);
        line.struct_size = sizeof(line);
        line.file = file ? (file->path ? file->path : file->name) : "";
        line.line = row->line;
        line.line_end = row->line;
        line.column = row->column;
        line.range.start_rva = row->address - s->s.info.preferred_base;
        line.range.end_rva = next->address - s->s.info.preferred_base;
        line.is_statement = row->is_statement;
        line.is_hidden = !row->line;
        line.is_prologue_end = row->prologue_end;
        line.is_epilogue_begin = row->epilogue_begin;
        line.discriminator = (uint32_t)row->discriminator;
        if (file && file->has_md5)
        {
            line.checksum = file->md5;
            line.checksum_size = 16;
            line.checksum_kind = 1;
        }
        st = xxsym_s_add_line(&s->s, &line);
        if (st)
        {
            goto fail;
        }
        if (!s->s.image_size_limit && line.range.end_rva > s->s.info.image_size)
        {
            s->s.info.image_size = line.range.end_rva;
        }
    }
    st = xxsym_s_finish(&s->s);
    if (st)
    {
        goto fail;
    }
    return XXSYM_OK;
fail:
    return st;
}

/* Append after ALL primary and split-CU legacy records have been joined.
 * IDs encode record index + 1; preserving the legacy prefix preserves IDs. */
static xxsym_status dw_append_indexed(dw_state *context, dw_state *owner)
{
    size_t i;
    for (i = 0; i < context->die_count; i++)
    {
        const xx_dwarf_die *d = xx_dwarf_get_die(context->dwarf, i);
        const xx_dwarf_die *parent;
        const xx_dwarf_attribute *loc;
        xxsym_s_record *record;
        uint64_t address, size;
        unsigned depth = 0;
        xxsym_status st = xxsym_s_poll(&owner->s);
        if (st) return st;
        if (d->tag != XX_DW_TAG_VARIABLE) continue;
        parent = xx_dwarf_get_die_parent(context->dwarf, d);
        while (parent && depth++ < 256)
        {
            if (parent->tag == XX_DW_TAG_SUBPROGRAM || parent->tag == XX_DW_TAG_INLINED_SUBROUTINE) break;
            parent = xx_dwarf_get_die_parent(context->dwarf, parent);
        }
        if (parent) continue;
        loc = dw_attr(context, d, XX_DW_AT_LOCATION);
        if (!dw_static_address(context, loc, &address) || address < owner->s.info.preferred_base) continue;
        address -= owner->s.info.preferred_base;
        size = dw_object_size(context, d, 0);
        if (size > UINT64_MAX - address) size = 0;
        st = xxsym_s_add_symbol(&owner->s, dw_name(context, d, true), XXSYM_SYM_DATA, address, size, address,
                               size ? address + size : address < UINT64_MAX ? address + 1 : address, i, &record);
        if (st) return st;
        record->symbol.type_id = dw_type(context, d);
        if (context != owner) record->owner = &context->s;
    }
    return XXSYM_OK;
}

#include "xxsym_dwarf_multi_private.h"

static xxsym_status dw_open_context(const xxsym_backend_input *in, const xxsym_module_options *o, xxsym_backend *out, bool document_only)
{
    static const xxsym_backend_vtable vtable = XXSYM_S_VTABLE(XXSYM_SOURCE_DWARF);
    dw_state *s;
    xxsym_status st;
    const void *bytes;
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
    s->document_only = document_only;
    xxsym_s_init(&s->s, XXSYM_SOURCE_DWARF, o);
    xxsym_dwarf_ctype_init(&s->model);
    s->s.destroy = dw_destroy;
    s->s.build_types = dw_build_types;
    s->s.build_function = dw_function;
    s->s.build_inline = dw_inline;
    s->s.build_inline_frames = dw_inline_frames;
    s->s.inline_by_id = dw_inline_by_id;
    s->s.all_inline_instances = dw_all_inline_instances;
    s->s.inline_origin = dw_inline_origin;
    s->s.frame_view = dw_frame_view;
    st = xxsym_s_input(in, o, &s->s);
    if (st)
    {
        goto fail;
    }
    bytes = s->s.input_bytes;
    if (s->s.input_size >= 2)
    {
        uint64_t magic = xx_query_read_uint(bytes, 2, false);
        s->windows_abi = magic == 0x5a4d || magic == 0x14c || magic == 0x8664 || magic == 0xaa64 || magic == 0x1c4;
    }
    st = xxsym_s_metadata(&s->s, bytes, s->s.input_size, o->fat_slice);
    if (st != XXSYM_OK && st != XXSYM_E_NOT_FOUND)
    {
        goto fail;
    }
    {
        xx_dwarf_open_status reader_status = XX_DWARF_OPEN_OK;
        s->dwarf = xx_dwarf_open_fat_slice_checked(s->s.device, o->fat_slice, NULL, &reader_status);
        if (reader_status == XX_DWARF_OPEN_OUT_OF_MEMORY) { st = XXSYM_E_OUT_OF_MEMORY; goto fail; }
    }
    if (!s->dwarf || !dw_usable_reader(s->dwarf))
    {
        st = dw_failed_reader(bytes, s->s.input_size, o->fat_slice);
        if (st != XXSYM_E_NOT_FOUND)
        {
            goto fail;
        }
        xx_dwarf_free(s->dwarf);
        s->dwarf = NULL;
        st = dw_companion(s, in, o, bytes);
        if (st)
        {
            goto fail;
        }
    }
    st = xx_dwarf_get_number_of_units(s->dwarf) == 1 ? dw_split(s, in, o, 0) : XXSYM_OK;
    if (st)
    {
        goto fail;
    }
    st = dw_split_multi(s, in, o);
    if (st)
    {
        goto fail;
    }
    dw_probe_free(s->probe);
    s->probe = NULL;
    out->vtable = &vtable;
    out->state = s;
    out->info = s->s.info;
    s->s.options.cancel = NULL;
    s->s.options.user = NULL;
    return XXSYM_OK;
fail:
    xxsym_s_close(s);
    return st;
}

xxsym_status xxsym_dwarf_query_open(const xxsym_backend_input *in, const xxsym_module_options *o, xxsym_backend *out)
{
    return dw_open_context(in, o, out, false);
}

/* Diagnostics of the DWARF provider (one per skipped companion file). */
xxsym_status xxsym_module_enum_diagnostics(xxsym_module *module, xxsym_message_fn fn, void *user)
{
    const dw_state *s;
    size_t i;
    if (!module || !fn)
        return XXSYM_E_INVALID_ARGUMENT;
    s = xxsym_query_native_state(module, XXSYM_SOURCE_DWARF);
    for (i = 0; s && i < s->message_count; i++)
        fn(user, false, s->messages[i]);
    return XXSYM_OK;
}

/* A section-qualified view must never guess after an unhandled relocation. */
xxsym_status xxsym_dwarf_section_view_supported(void *state)
{
    dw_state *s = state;
    if (!s)
        return XXSYM_E_NOT_IMPLEMENTED;
    return xx_dwarf_get_number_of_unhandled_relocations(s->dwarf) ? XXSYM_E_NOT_IMPLEMENTED : XXSYM_OK;
}
#include "xxsym_dwarf_document_private.inc"
