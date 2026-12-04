/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 *
 * CPDBRipper core: element trees. Port of QStaticPDB (qstaticpdb.cpp); the
 * functions keep the order and the quirks of the original, because the
 * renderer output has to stay byte-identical.
 */
#include "xxsym_pdb_int.h"

#include <string.h>

#include "xxfclib/memory/xx_memory.h"

/* Data members and functions have no identity of their own in CodeView.
 * Synthetic ids start here (g_nSyntheticIDBase). */
#define XXSYM_PDB_SYNTHETIC_ID_BASE 0x40000000u
/* g_nMaxTypeDepth */
#define XXSYM_PDB_MAX_TYPE_DEPTH 64

static const char *str_or_empty(const char *text)
{
    return text ? text : "";
}

/* A name of the parser. It is already what the Qt reader holds: xxfclib
 * returns QString::fromUtf8(bytes).toUtf8() (bad bytes are U+FFFD, a leading
 * BOM is gone), so it must not be decoded a second time here: that would
 * drop a second BOM that Qt keeps. */
static const char *intake_name(xx_arena_t *arena, const char *text)
{
    (void)arena;

    return str_or_empty(text);
}

/* ---- _leafToVariant ----------------------------------------------------------- */

static cpdbr_value_kind leaf_to_variant(uint16_t leaf, int64_t value, int64_t *out)
{
    if (leaf < XX_MS_PDB_LF_NUMERIC) {
        *out = (int64_t)(uint32_t)value;
        return XXSYM_PDB_VALUE_UINT;
    } else if (leaf == XX_MS_PDB_LF_CHAR) {
        *out = (int64_t)(int8_t)value;
        return XXSYM_PDB_VALUE_INT;
    } else if (leaf == XX_MS_PDB_LF_SHORT) {
        *out = (int64_t)(int16_t)value;
        return XXSYM_PDB_VALUE_INT;
    } else if (leaf == XX_MS_PDB_LF_USHORT) {
        *out = (int64_t)(uint16_t)value;
        return XXSYM_PDB_VALUE_UINT;
    } else if (leaf == XX_MS_PDB_LF_LONG) {
        *out = (int64_t)(int32_t)value;
        return XXSYM_PDB_VALUE_INT;
    } else if (leaf == XX_MS_PDB_LF_ULONG) {
        *out = (int64_t)(uint32_t)value;
        return XXSYM_PDB_VALUE_UINT;
    }

    /* A wider value ends up as an invalid QVariant */
    *out = 0;

    return XXSYM_PDB_VALUE_NONE;
}

/* ---- _loadProcNames ------------------------------------------------------------ */

static bool proc_table_grow(xxsym_pdb_context *context)
{
    size_t capacity = context->proc_capacity ? context->proc_capacity * 2 : 1024;
    cpdbr_proc_entry *entries = (capacity > context->proc_capacity) ? (cpdbr_proc_entry *)xx_mem_calloc(capacity, sizeof(cpdbr_proc_entry)) : NULL;
    size_t index;

    if (!entries) {
        context->failed = true;
        return false;
    }

    for (index = 0; index < context->proc_capacity; index++) {
        const cpdbr_proc_entry *entry = &context->procs[index];

        if (entry->name) {
            size_t position = (size_t)xx_hash_bytes64(entry->name, strlen(entry->name), entry->type_index) & (capacity - 1);

            while (entries[position].name) {
                position = (position + 1) & (capacity - 1);
            }

            entries[position] = *entry;
        }
    }

    xx_mem_free(context->procs);
    context->procs = entries;
    context->proc_capacity = capacity;

    return true;
}

static bool proc_contains(const xxsym_pdb_context *context, uint32_t type_index, const char *name)
{
    size_t mask;
    size_t position;

    if (!context->proc_capacity) {
        return false;
    }

    mask = context->proc_capacity - 1;
    position = (size_t)xx_hash_bytes64(name, strlen(name), type_index) & mask;

    while (context->procs[position].name) {
        if ((context->procs[position].type_index == type_index) && (strcmp(context->procs[position].name, name) == 0)) {
            return true;
        }

        position = (position + 1) & mask;
    }

    return false;
}

/* g_mapProcNames is a multi hash that is only ever asked whether a type index
 * has a given name, so a set of (type index, name) pairs holds the same. */
static void proc_insert(xxsym_pdb_context *context, uint32_t type_index, const char *name)
{
    size_t mask;
    size_t position;

    if (proc_contains(context, type_index, name)) {
        return;
    }

    if ((context->proc_count + 1) * 2 > context->proc_capacity) {
        if (!proc_table_grow(context)) {
            return;
        }
    }

    mask = context->proc_capacity - 1;
    position = (size_t)xx_hash_bytes64(name, strlen(name), type_index) & mask;

    while (context->procs[position].name) {
        position = (position + 1) & mask;
    }

    context->procs[position].type_index = type_index;
    context->procs[position].name = xx_arena_strdup(&context->names_arena, name);

    if (context->procs[position].name) {
        context->proc_count++;
    } else {
        context->failed = true;
    }
}

static bool const_table_grow(xxsym_pdb_context *context)
{
    size_t capacity = context->const_capacity ? context->const_capacity * 2 : 1024;
    cpdbr_const_entry *entries = (capacity > context->const_capacity) ? (cpdbr_const_entry *)xx_mem_calloc(capacity, sizeof(cpdbr_const_entry)) : NULL;
    size_t index;

    if (!entries) {
        context->failed = true;
        return false;
    }

    for (index = 0; index < context->const_capacity; index++) {
        const cpdbr_const_entry *entry = &context->consts[index];

        if (entry->name) {
            size_t position = (size_t)xx_hash_bytes64(entry->name, strlen(entry->name), 0) & (capacity - 1);

            while (entries[position].name) {
                position = (position + 1) & (capacity - 1);
            }

            entries[position] = *entry;
        }
    }

    xx_mem_free(context->consts);
    context->consts = entries;
    context->const_capacity = capacity;

    return true;
}

static const cpdbr_const_entry *const_find(const xxsym_pdb_context *context, const char *name)
{
    size_t mask;
    size_t position;

    if (!context->const_capacity) {
        return NULL;
    }

    mask = context->const_capacity - 1;
    position = (size_t)xx_hash_bytes64(name, strlen(name), 0) & mask;

    while (context->consts[position].name) {
        if (strcmp(context->consts[position].name, name) == 0) {
            return &context->consts[position];
        }

        position = (position + 1) & mask;
    }

    return NULL;
}

/* The first constant of a name wins */
static void const_insert(xxsym_pdb_context *context, const char *name, int64_t value, uint16_t leaf)
{
    size_t mask;
    size_t position;

    if (const_find(context, name)) {
        return;
    }

    if ((context->const_count + 1) * 2 > context->const_capacity) {
        if (!const_table_grow(context)) {
            return;
        }
    }

    mask = context->const_capacity - 1;
    position = (size_t)xx_hash_bytes64(name, strlen(name), 0) & mask;

    while (context->consts[position].name) {
        position = (position + 1) & mask;
    }

    context->consts[position].name = xx_arena_strdup(&context->names_arena, name);
    context->consts[position].value = value;
    context->consts[position].leaf = leaf;

    if (context->consts[position].name) {
        context->const_count++;
    } else {
        context->failed = true;
    }
}

static void load_symbol_list(xxsym_pdb_context *context, const xx_ms_pdb_symbol_list *list, bool with_procs)
{
    xx_arena_t scratch;
    size_t index;

    xx_arena_init(&scratch);

    for (index = 0; index < list->count; index++) {
        const xx_ms_pdb_symbol *symbol = &list->items[index];
        uint16_t kind = symbol->kind;

        if (scratch.head) {
            xx_arena_reset(&scratch);
        }

        if (with_procs && ((kind == XX_MS_PDB_S_GPROC32) || (kind == XX_MS_PDB_S_LPROC32) || (kind == XX_MS_PDB_S_GPROC32_ID) || (kind == XX_MS_PDB_S_LPROC32_ID))) {
            const char *name = str_or_empty(symbol->name);

            if (name[0]) {
                proc_insert(context, symbol->type_index, name);
            }
        } else if ((kind == XX_MS_PDB_S_CONSTANT) && symbol->is_value_valid) {
            const_insert(context, str_or_empty(symbol->name), symbol->value, symbol->value_leaf);
        }
    }

    xx_arena_free(&scratch);
}

static void load_proc_names(xxsym_pdb_context *context)
{
    xx_ms_pdb_symbol_list symbols;
    xx_ms_pdb_module_list modules;
    size_t index;

    if (context->proc_names_loaded) {
        return;
    }

    context->proc_names_loaded = true;

    xxsym_int_pdb_info(context, "Load procedures");

    /* A static data member has no value in the type record, its value is
     * stored as a constant symbol under the scoped name of the member */
    memset(&symbols, 0, sizeof(symbols));

    if (xx_ms_pdb_get_symbols(context->pdb, -1, &symbols)) {
        load_symbol_list(context, &symbols, false);
    }

    xx_ms_pdb_symbol_list_free(&symbols);

    /* The procedure symbols of every module carry the scoped name of the
     * function together with the index of its function type */
    memset(&modules, 0, sizeof(modules));

    if (xx_ms_pdb_get_modules(context->pdb, &modules)) {
        for (index = 0; index < modules.count; index++) {
            memset(&symbols, 0, sizeof(symbols));

            if (xx_ms_pdb_get_module_symbols(context->pdb, (int32_t)index, -1, &symbols)) {
                load_symbol_list(context, &symbols, true);
            }

            xx_ms_pdb_symbol_list_free(&symbols);
        }
    }

    xx_ms_pdb_module_list_free(&modules);
    if (xxsym_int_pdb_oom(context)) {
        /* These tables persist across operations; reset_cancel must not make
         * a partial name cache usable after table growth failed. */
        context->names_arena.failed = true;
    }
}

/* QStaticPDB::_getMethodName */
static const char *get_method_name(cpdbr_build *build, const char *parent_name, const char *method_name, uint32_t type_index)
{
    xxsym_pdb_context *context = build->context;
    xx_buf_t *scratch = &context->scratch;
    const char *tag = NULL;
    const char *cursor;

    load_proc_names(context);

    if (!context->proc_count) {
        return method_name;
    }

    xx_buf_clear(scratch);
    xx_buf_append_str(scratch, parent_name);
    xx_buf_append_str(scratch, "::");
    xx_buf_append_str(scratch, method_name);

    if (proc_contains(context, type_index, xx_buf_cstr(scratch))) {
        return xx_arena_strdup(&context->arena, xx_buf_cstr(scratch));
    }

    /* The call operator of a lambda is scoped by the lambda tag alone, not by
     * the enclosing function the tag lives in */
    for (cursor = parent_name; *cursor; cursor++) {
        if ((cursor[0] == ':') && (cursor[1] == ':')) {
            tag = cursor + 2; /* ends up as the last "::" */
        }
    }

    if (tag && (strncmp(tag, "<lambda", 7) == 0)) {
        xx_buf_clear(scratch);
        xx_buf_append_str(scratch, tag);
        xx_buf_append_str(scratch, "::");
        xx_buf_append_str(scratch, method_name);

        if (proc_contains(context, type_index, xx_buf_cstr(scratch))) {
            return xx_arena_strdup(&context->arena, xx_buf_cstr(scratch));
        }
    }

    return method_name;
}

/* ---- names ----------------------------------------------------------------------- */

static const char *replace_all(xx_arena_t *arena, const char *text, const char *before, const char *after)
{
    size_t before_length = strlen(before);
    size_t after_length = strlen(after);
    size_t count = 0;
    size_t extra = 0;
    const char *cursor = text;
    const char *found;
    char *result;
    char *out;

    while ((found = strstr(cursor, before)) != NULL) {
        count++;
        cursor = found + before_length;
    }

    if ((!xx_size_mul(count, after_length, &extra)) || (extra > ((size_t)-1) - strlen(text) - 1)) {
        arena->failed = true;
        return text;
    }

    result = (char *)xx_arena_alloc(arena, strlen(text) + extra + 1);

    if (!result) {
        return text;
    }

    out = result;
    cursor = text;

    while ((found = strstr(cursor, before)) != NULL) {
        memcpy(out, cursor, (size_t)(found - cursor));
        out += found - cursor;
        memcpy(out, after, after_length);
        out += after_length;
        cursor = found + before_length;
    }

    strcpy(out, cursor);

    return result;
}

static void u32_to_text(uint32_t value, char *out)
{
    char digits[12];
    size_t position = sizeof(digits);

    digits[--position] = 0;

    do {
        digits[--position] = (char)('0' + (value % 10));
        value /= 10;
    } while (value);

    strcpy(out, digits + position);
}

/* QStaticPDB::_fixTagName */
const char *xxsym_int_pdb_fix_tag_name(xx_arena_t *arena, const char *name, uint32_t id)
{
    char replacement[40];

    name = str_or_empty(name);

    if (!strchr(name, '<')) {
        return name;
    }

    if (strstr(name, "<unnamed-tag>")) {
        strcpy(replacement, "_unnamed_");
        u32_to_text(id, replacement + strlen(replacement));

        return replace_all(arena, name, "<unnamed-tag>", replacement);
    } else if (strstr(name, "<anonymous-tag>")) {
        strcpy(replacement, "_anonymous_");
        u32_to_text(id, replacement + strlen(replacement));

        return replace_all(arena, name, "<anonymous-tag>", replacement);
    }

    return name;
}

/* QStaticPDB::_getUDTTypeName */
static const char *udt_type_name(xxsym_pdb_context *context, const xx_ms_pdb_cvtype *cv_type)
{
    return xxsym_int_pdb_fix_tag_name(&context->arena, intake_name(&context->arena, cv_type->name), cv_type->type_index);
}

/* QStaticPDB::_udtKindToString; NULL stands for the empty string */
static const char *udt_kind_to_string(uint8_t udt_kind)
{
    if (udt_kind == XX_MS_PDB_UDT_KIND_STRUCT) return "struct";
    else if (udt_kind == XX_MS_PDB_UDT_KIND_CLASS) return "class";
    else if (udt_kind == XX_MS_PDB_UDT_KIND_UNION) return "union";
    else if (udt_kind == XX_MS_PDB_UDT_KIND_INTERFACE) return "interface";

    return NULL;
}

static const char *concat3(xx_arena_t *arena, const char *first, const char *second, const char *third)
{
    size_t first_length = strlen(first);
    size_t second_length = strlen(second);
    size_t third_length = strlen(third);
    char *result = (char *)xx_arena_alloc(arena, first_length + second_length + third_length + 1);

    if (!result) {
        return "";
    }

    memcpy(result, first, first_length);
    memcpy(result + first_length, second, second_length);
    memcpy(result + first_length + second_length, third, third_length + 1);

    return result;
}

/* QStaticPDB::_resolve: the definition record, a forward reference has no members */
static uint32_t resolve(xxsym_pdb_context *context, uint32_t type_index, xx_ms_pdb_cvtype *out)
{
    uint32_t result = type_index;
    xx_ms_pdb_cvtype cv_type = xx_ms_pdb_get_type_by_index(context->pdb, type_index);

    if (cv_type.is_forward_ref) {
        uint32_t def_index = xx_ms_pdb_resolve_forward_ref_type(context->pdb, &cv_type);

        if (def_index != type_index) {
            result = def_index;
            cv_type = xx_ms_pdb_get_type_by_index(context->pdb, def_index);
        }
    }

    *out = cv_type;

    return result;
}

/* ---- element lists ------------------------------------------------------------------ */

bool xxsym_int_pdb_elem_append(xx_arena_t *arena, cpdbr_elem *parent, const cpdbr_elem *child)
{
    if (parent->child_count == parent->child_capacity) {
        int capacity = parent->child_capacity ? parent->child_capacity * 2 : 8;
        cpdbr_elem *children;

        if (parent->child_capacity > (1 << 28)) {
            arena->failed = true;
            return false;
        }

        children = (cpdbr_elem *)xx_arena_alloc_array(arena, (size_t)capacity, sizeof(cpdbr_elem));

        if (!children) {
            return false;
        }

        if (parent->child_count) {
            memcpy(children, parent->children, (size_t)parent->child_count * sizeof(cpdbr_elem));
        }

        parent->children = children;
        parent->child_capacity = capacity;
    }

    parent->children[parent->child_count++] = *child;

    return true;
}

/* ---- _getRType ------------------------------------------------------------------------ */

static void rtype_append_array_count(xx_arena_t *arena, cpdbr_rtype *rtype, int count)
{
    int *counts = (int *)xx_arena_alloc_array(arena, (size_t)rtype->array_count_size + 1, sizeof(int));

    if (!counts) {
        return;
    }

    if (rtype->array_count_size) {
        memcpy(counts, rtype->array_counts, (size_t)rtype->array_count_size * sizeof(int));
    }

    counts[rtype->array_count_size] = count;
    rtype->array_counts = counts;
    rtype->array_count_size++;
}

static cpdbr_rtype get_rtype(cpdbr_build *build, uint32_t type_index, int depth)
{
    xxsym_pdb_context *context = build->context;
    xx_arena_t *arena = &context->arena;
    cpdbr_rtype result;
    xx_ms_pdb_cvtype cv_type;
    uint16_t kind;

    memset(&result, 0, sizeof(result));

    if (depth > XXSYM_PDB_MAX_TYPE_DEPTH) {
        return result;
    }

    if (xx_ms_pdb_is_primitive_type(type_index)) {
        if (xx_ms_pdb_is_primitive_pointer(type_index)) {
            /* A pointer to a base type is encoded in the index itself */
            result = get_rtype(build, xx_ms_pdb_primitive_type_strip_pointer(type_index), depth + 1);

            result.is_pointer = true;
            result.pointer_deep++;
            result.size = xx_ms_pdb_primitive_pointer_size(type_index);
        } else {
            result.type = XXSYM_PDB_RD_BASETYPE;
            result.base_type = xx_ms_pdb_primitive_type_to_basic_type(type_index);
            result.size = xx_ms_pdb_primitive_type_size(type_index);
            result.type_name = xxsym_int_pdb_base_type_to_string(result.base_type, result.size, build->options->fix_types);

            if (context->ext_names && (result.base_type == 8)) {
                /* btFloat of every size is "float" in PDBRipper */
                if (result.size == 8) {
                    result.type_name = "double";
                } else if (result.size > 8) {
                    result.type_name = "long double";
                }
            }
        }

        return result;
    }

    cv_type = xx_ms_pdb_get_type_by_index(context->pdb, type_index);

    if (!cv_type.is_valid) {
        return result;
    }

    kind = cv_type.kind;

    if (kind == XX_MS_PDB_LF_MODIFIER) {
        /* MSDIA does not expose a modifier symbol, it sets the flags on the type */
        result = get_rtype(build, cv_type.element_type_index, depth + 1);

        result.is_const = cv_type.is_const;
        result.is_volatile = cv_type.is_volatile;
        result.is_unaligned = cv_type.is_unaligned;
    } else if (kind == XX_MS_PDB_LF_POINTER) {
        result = get_rtype(build, cv_type.element_type_index, depth + 1);

        if (cv_type.is_reference) {
            result.is_reference = true;
        } else {
            result.is_pointer = true;
        }

        result.pointer_deep++;
        result.size = (int)cv_type.size;
        /* PDBRipper keeps only the pointer's own const; the extensions keep
         * the pointee's too ("const char *") */
        result.is_const = cv_type.is_const || (context->ext_names && result.is_const);
        result.is_volatile = cv_type.is_volatile;
        result.is_unaligned = cv_type.is_unaligned;
    } else if (kind == XX_MS_PDB_LF_ARRAY) {
        int element_size;
        int count = 0;

        result = get_rtype(build, cv_type.element_type_index, depth + 1);

        element_size = result.size;

        if (element_size > 0) {
            count = (int)(cv_type.size / (uint64_t)element_size);
        }

        result.is_array = true;
        rtype_append_array_count(arena, &result, count);
        result.size = (int)((uint32_t)element_size * (uint32_t)count);

        /* The qualifiers belong to the element type, not to the array itself */
        result.is_const = false;
        result.is_volatile = false;
        result.is_unaligned = false;
    } else if (xx_ms_pdb_is_udt_leaf(kind)) {
        xx_ms_pdb_cvtype cv_def;
        const char *kind_name;

        resolve(context, type_index, &cv_def);

        result.type = XXSYM_PDB_RD_UDT;
        result.size = (int)cv_def.size;
        kind_name = udt_kind_to_string(cv_def.udt_kind);
        result.type_name = concat3(arena, kind_name ? kind_name : "", " ", udt_type_name(context, &cv_def));
    } else if (kind == XX_MS_PDB_LF_ENUM) {
        xx_ms_pdb_cvtype cv_def;

        resolve(context, type_index, &cv_def);

        result.type = XXSYM_PDB_RD_ENUM;
        result.size = (int)cv_def.size;
        result.type_name = concat3(arena, "enum ", udt_type_name(context, &cv_def), "");
    } else if ((kind == XX_MS_PDB_LF_PROCEDURE) || (kind == XX_MS_PDB_LF_MFUNCTION)) {
        cpdbr_rtype ret_type;
        xx_buf_t text;
        xx_ms_pdb_u32_list args;
        size_t index;

        result.type = XXSYM_PDB_RD_FUNCTION;

        xx_buf_init(&text);

        ret_type = get_rtype(build, cv_type.element_type_index, depth + 1);
        xxsym_int_pdb_rtype_to_string(&ret_type, false, &text);
        result.function_ret = xx_arena_strdup(arena, xx_buf_cstr(&text));

        memset(&args, 0, sizeof(args));

        if (xx_ms_pdb_get_arg_list(context->pdb, cv_type.arg_list_index, &args) && args.count && (args.count <= (size_t)0x7FFFFFFF)) {
            result.function_args = (const char **)xx_arena_alloc_array(arena, args.count, sizeof(const char *));

            if (result.function_args) {
                for (index = 0; index < args.count; index++) {
                    cpdbr_rtype arg_type = get_rtype(build, args.items[index], depth + 1);

                    xx_buf_clear(&text);
                    xxsym_int_pdb_rtype_to_string(&arg_type, false, &text);
                    result.function_args[index] = xx_arena_strdup(arena, xx_buf_cstr(&text));
                    if (!result.function_args[index]) {
                        context->failed = true;
                        break;
                    }
                    result.function_arg_count++;
                }
            }
        }

        xx_ms_pdb_u32_list_free(&args);

        if (text.failed) {
            context->failed = true;
        }

        xx_buf_free(&text);
    } else if (kind == XX_MS_PDB_LF_BITFIELD) {
        result = get_rtype(build, cv_type.element_type_index, depth + 1);
        result.bit_offset = cv_type.bit_position;
        result.bit_size = cv_type.bit_size;
    }

    return result;
}

/* ---- elements --------------------------------------------------------------------------- */

static uint64_t type_key(uint32_t type_index)
{
    return (UINT64_C(1) << 62) | type_index;
}

static uint64_t field_key(uint32_t type_index, int field_index, int sub_index)
{
    return (UINT64_C(2) << 62) | (((uint64_t)type_index) << 32) | (((uint64_t)(field_index & 0xFFFFFF)) << 8) | ((uint64_t)(sub_index & 0xFF));
}

static void add_type_hash(cpdbr_build *build, const char *type_name)
{
    if (build->type_hashes) {
        if (type_name && type_name[0]) {
            uint32_t hash = xxsym_int_pdb_string_hash(type_name);

            if (!xx_list_append(build->type_hashes, &hash)) {
                build->context->failed = true;
            }
        }
    }
}

static cpdbr_elem get_udt_elem(cpdbr_build *build, uint32_t type_index, int level, const char *name_override);
static cpdbr_elem get_enum_elem(cpdbr_build *build, uint32_t type_index, int level, const char *name_override);

/* QStaticPDB::_getRefTypeName: only user defined types have a name */
static const char *get_ref_type_name(cpdbr_build *build, uint32_t type_index)
{
    if (!xx_ms_pdb_is_primitive_type(type_index)) {
        xx_ms_pdb_cvtype cv_type = xx_ms_pdb_get_type_by_index(build->context->pdb, type_index);

        if (cv_type.is_valid) {
            if (xx_ms_pdb_is_udt_leaf(cv_type.kind) || (cv_type.kind == XX_MS_PDB_LF_ENUM)) {
                return udt_type_name(build->context, &cv_type);
            }
        }
    }

    return "";
}

static cpdbr_elem get_base_class_elem(cpdbr_build *build, const xx_ms_pdb_cvfield *cv_field)
{
    cpdbr_elem result;
    xx_ms_pdb_cvtype cv_base;

    memset(&result, 0, sizeof(result));

    resolve(build->context, cv_field->type_index, &cv_base);

    result.id = build->synthetic_id++;
    result.name = udt_type_name(build->context, &cv_base);
    result.type_id = cv_base.type_index;
    result.type_name = result.name;

    result.elem_type = XXSYM_PDB_ELEM_BASECLASS;
    result.base_name = result.name;
    result.base_access = cv_field->access;
    result.field_kind = cv_field->kind;
    result.base_offset = cv_field->offset;

    add_type_hash(build, result.type_name);

    return result;
}

static cpdbr_elem get_member_elem(cpdbr_build *build, const xx_ms_pdb_cvfield *cv_field, const char *parent_name)
{
    xxsym_pdb_context *context = build->context;
    cpdbr_elem result;
    cpdbr_rtype rtype;
    xx_ms_pdb_cvtype cv_bit_field;
    uint32_t type_index = cv_field->type_index;
    const char *name = intake_name(&context->arena, cv_field->name);

    memset(&result, 0, sizeof(result));
    memset(&cv_bit_field, 0, sizeof(cv_bit_field));

    result.id = build->synthetic_id++;
    result.name = name;
    result.type_id = cv_field->type_index;
    result.type_name = get_ref_type_name(build, cv_field->type_index);

    result.elem_type = XXSYM_PDB_ELEM_DATA;

    /* A bit field wraps the real type and carries the bit position and width */
    if (!xx_ms_pdb_is_primitive_type(type_index)) {
        cv_bit_field = xx_ms_pdb_get_type_by_index(context->pdb, type_index);
    }

    if (cv_bit_field.is_valid && (cv_bit_field.kind == XX_MS_PDB_LF_BITFIELD)) {
        rtype = get_rtype(build, cv_bit_field.element_type_index, 0);
        rtype.bit_offset = cv_bit_field.bit_position;
        rtype.bit_size = cv_bit_field.bit_size;
    } else {
        rtype = get_rtype(build, type_index, 0);
    }

    rtype.name = name;
    rtype.offset = (int)cv_field->offset;
    rtype.access = cv_field->access;

    result.data_name = name;
    result.rtype = rtype;
    result.field_kind = cv_field->kind;
    result.is_static_member = cv_field->is_static;

    if (cv_field->is_static) {
        /* The value of a static data member lives in a constant symbol */
        const cpdbr_const_entry *entry;

        load_proc_names(context);

        xx_buf_clear(&context->scratch);
        xx_buf_append_str(&context->scratch, parent_name);
        xx_buf_append_str(&context->scratch, "::");
        xx_buf_append_str(&context->scratch, name);

        entry = const_find(context, xx_buf_cstr(&context->scratch));

        if (entry) {
            result.value_valid = true;
            result.value_kind = leaf_to_variant(entry->leaf, entry->value, &result.value);
        }
    }

    result.size = (uint32_t)rtype.size;
    result.offset = (uint32_t)rtype.offset;
    result.bit_offset = (uint32_t)rtype.bit_offset;
    result.bit_size = (uint32_t)rtype.bit_size;

    add_type_hash(build, result.type_name);

    return result;
}

static cpdbr_elem get_method_elem(cpdbr_build *build, const xx_ms_pdb_cvfield *cv_field, const char *name)
{
    cpdbr_elem result;
    cpdbr_rtype rtype;

    memset(&result, 0, sizeof(result));

    result.id = build->synthetic_id++;
    result.name = name;
    result.type_id = cv_field->type_index;

    result.elem_type = XXSYM_PDB_ELEM_FUNCTION;

    rtype = get_rtype(build, cv_field->type_index, 0);

    rtype.name = name;
    rtype.access = cv_field->access;

    result.data_name = name;
    result.rtype = rtype;
    result.field_kind = cv_field->kind;
    result.method_property = cv_field->method_property;

    return result;
}

/* QStaticPDB::_appendFields */
static void append_fields(cpdbr_elem *elem, const xx_ms_pdb_cvtype *cv_type, cpdbr_build *build, int level)
{
    xxsym_pdb_context *context = build->context;
    xx_arena_t *arena = &context->arena;
    xx_ms_pdb_cvfield_list fields;
    uint32_t own_type_index = cv_type->type_index;
    /* Procedure symbols use the fully scoped name of the class, which is not
     * the name a nested type is rendered with */
    const char *parent_name = udt_type_name(context, cv_type);
    int64_t current_offset = 0;
    int align_count = 0;
    int count;
    int i;

    memset(&fields, 0, sizeof(fields));

    if (!xx_ms_pdb_get_field_list(context->pdb, cv_type->field_list_index, &fields)) {
        xx_ms_pdb_cvfield_list_free(&fields);
        return;
    }

    count = (int)fields.count;

    for (i = 0; i < count; i++) {
        const xx_ms_pdb_cvfield *cv_field = &fields.items[i];
        cpdbr_elem elem_child;
        bool add = true;
        /* Every entry is handled once per element tree */
        uint64_t key = field_key(own_type_index, i, 0);

        memset(&elem_child, 0, sizeof(elem_child));

        if (cv_field->kind != XX_MS_PDB_LF_METHOD) {
            if (!xx_u64_set_insert(&context->uniq, key)) {
                if (context->uniq.failed) {
                    context->failed = true;
                    break;
                }

                continue;
            }
        }

        if ((cv_field->kind == XX_MS_PDB_LF_BCLASS) || (cv_field->kind == XX_MS_PDB_LF_VBCLASS) || (cv_field->kind == XX_MS_PDB_LF_IVBCLASS)) {
            elem_child = get_base_class_elem(build, cv_field);
        } else if ((cv_field->kind == XX_MS_PDB_LF_MEMBER) || (cv_field->kind == XX_MS_PDB_LF_STMEMBER)) {
            elem_child = get_member_elem(build, cv_field, parent_name);
        } else if (cv_field->kind == XX_MS_PDB_LF_ONEMETHOD) {
            const char *field_name = intake_name(arena, cv_field->name);

            elem_child = get_method_elem(build, cv_field, get_method_name(build, parent_name, field_name, cv_field->type_index));
        } else if (cv_field->kind == XX_MS_PDB_LF_METHOD) {
            /* An overloaded method: every overload lives in the method list */
            xx_ms_pdb_cvfield_list methods;
            const char *field_name = intake_name(arena, cv_field->name);
            int method_count;
            int j;

            memset(&methods, 0, sizeof(methods));

            if (xx_ms_pdb_get_method_list(context->pdb, cv_field->method_list_index, cv_field->method_count, &methods)) {
                method_count = (int)methods.count;

                for (j = 0; j < method_count; j++) {
                    uint64_t method_key = field_key(own_type_index, i, j);
                    const char *method_name;
                    cpdbr_elem elem_method;

                    if (!xx_u64_set_insert(&context->uniq, method_key)) {
                        continue;
                    }

                    method_name = get_method_name(build, parent_name, field_name, methods.items[j].type_index);
                    elem_method = get_method_elem(build, &methods.items[j], method_name);

                    xxsym_int_pdb_elem_append(arena, elem, &elem_method);
                }
            }

            xx_ms_pdb_cvfield_list_free(&methods);

            add = false;
        } else if (cv_field->kind == XX_MS_PDB_LF_NESTTYPE) {
            /* Only a type that is really declared inside this one is rendered
             * inline; an entry that just names another type is a typedef.
             * A const nested type is reached through a modifier record. */
            uint32_t nested_index = cv_field->type_index;
            xx_ms_pdb_cvtype cv_nested = xx_ms_pdb_get_type_by_index(context->pdb, nested_index);
            int depth;

            for (depth = 0; cv_nested.is_valid && (cv_nested.kind == XX_MS_PDB_LF_MODIFIER) && (depth < XXSYM_PDB_MAX_TYPE_DEPTH); depth++) {
                nested_index = cv_nested.element_type_index;
                cv_nested = xx_ms_pdb_get_type_by_index(context->pdb, nested_index);
            }

            /* The flag has to be read from the definition: MSVC emits forward
             * references of one type both with and without it */
            if (cv_nested.is_valid && (!cv_nested.is_nested)) {
                xx_ms_pdb_cvtype cv_nested_def;

                resolve(context, nested_index, &cv_nested_def);

                if (cv_nested_def.is_valid && cv_nested_def.is_nested) {
                    cv_nested.is_nested = true;
                }
            }

            add = false;

            if ((level + 1) > context->max_nest_level) {
                context->max_nest_level = level + 1;
            }

            /* A type inside a type inside a type...: the original has no
             * bound and dies of it; past the bound the entry is left out the
             * way a typedef is */
            if (cv_nested.is_valid && cv_nested.is_nested && (level < XXSYM_PDB_MAX_NEST_LEVEL)) {
                const char *nested_name = xxsym_int_pdb_fix_tag_name(arena, intake_name(arena, cv_field->name), nested_index);

                if (xx_ms_pdb_is_udt_leaf(cv_nested.kind)) {
                    elem_child = get_udt_elem(build, nested_index, level + 1, nested_name);
                    add = true;
                } else if (cv_nested.kind == XX_MS_PDB_LF_ENUM) {
                    elem_child = get_enum_elem(build, nested_index, level + 1, nested_name);
                    add = true;
                }
            }
        } else {
            /* LF_VFUNCTAB is a vtable pointer, dropped */
            add = false;
        }

        if (add && elem_child.invalid) {
            add = false;
        }

        if (add) {
            if (build->options->add_alignment) {
                if ((elem_child.offset) && ((int64_t)elem_child.offset > current_offset)) {
                    cpdbr_elem align_elem;
                    xx_buf_t *scratch = &context->scratch;

                    memset(&align_elem, 0, sizeof(align_elem));

                    align_elem.elem_type = XXSYM_PDB_ELEM_FAKEDATA;
                    align_elem.offset = (uint32_t)current_offset;
                    align_elem.size = elem_child.offset - (uint32_t)current_offset;
                    align_elem.rtype.is_array = true;

                    xx_buf_clear(scratch);
                    xx_buf_append_str(scratch, "__align");
                    xx_buf_append_i64(scratch, align_count);
                    align_elem.rtype.name = xx_arena_strdup(arena, xx_buf_cstr(scratch));

                    /* QList<int>::append(DWORD) */
                    rtype_append_array_count(arena, &align_elem.rtype, (int)align_elem.size);
                    align_elem.rtype.type = XXSYM_PDB_RD_BASETYPE;
                    align_elem.rtype.type_name = "unsigned char";
                    align_elem.rtype.base_type = 5; /* unsigned char */
                    align_elem.rtype.access = 1;    /* private */

                    xxsym_int_pdb_elem_append(arena, elem, &align_elem);

                    align_count++;
                }
            }

            xxsym_int_pdb_elem_append(arena, elem, &elem_child);

            if (elem_child.size) {
                /* DWORD arithmetic */
                current_offset = (int64_t)(uint32_t)(elem_child.offset + elem_child.size);
            }
        }

        if (arena->failed) {
            context->failed = true;
            break;
        }
    }

    xx_ms_pdb_cvfield_list_free(&fields);
}

/* QStaticPDB::_getUDTElem */
static cpdbr_elem get_udt_elem(cpdbr_build *build, uint32_t type_index, int level, const char *name_override)
{
    xxsym_pdb_context *context = build->context;
    cpdbr_elem result;
    xx_ms_pdb_cvtype cv_type;
    bool has_override = (name_override && name_override[0]);

    memset(&result, 0, sizeof(result));

    resolve(context, type_index, &cv_type);

    result.id = cv_type.type_index;
    result.name = has_override ? name_override : udt_type_name(context, &cv_type);

    if (!has_override) {
        /* Only the root is keyed by the type itself; a nested type is keyed
         * by the entry it is reached through */
        if (!xx_u64_set_insert(&context->uniq, type_key(cv_type.type_index))) {
            result.invalid = true;

            return result;
        }
    }

    result.elem_type = XXSYM_PDB_ELEM_UDT;
    result.udt_name = result.name;
    result.udt_kind = cv_type.udt_kind;
    result.udt_type = udt_kind_to_string(cv_type.udt_kind);
    result.size = (uint32_t)cv_type.size;

    add_type_hash(build, result.name);

    append_fields(&result, &cv_type, build, level);

    return result;
}

/* QStaticPDB::_getEnumElem */
static cpdbr_elem get_enum_elem(cpdbr_build *build, uint32_t type_index, int level, const char *name_override)
{
    xxsym_pdb_context *context = build->context;
    xx_arena_t *arena = &context->arena;
    cpdbr_elem result;
    xx_ms_pdb_cvtype cv_type;
    xx_ms_pdb_cvfield_list fields;
    bool has_override = (name_override && name_override[0]);
    uint32_t own_type_index;
    int count;
    int i;

    (void)level;

    memset(&result, 0, sizeof(result));

    resolve(context, type_index, &cv_type);

    own_type_index = cv_type.type_index;

    result.id = cv_type.type_index;
    result.name = has_override ? name_override : udt_type_name(context, &cv_type);

    if (!has_override) {
        if (!xx_u64_set_insert(&context->uniq, type_key(cv_type.type_index))) {
            result.invalid = true;

            return result;
        }
    }

    result.elem_type = XXSYM_PDB_ELEM_ENUM;
    result.enum_name = result.name;
    result.size = (uint32_t)cv_type.size;

    add_type_hash(build, result.name);

    memset(&fields, 0, sizeof(fields));

    if (xx_ms_pdb_get_field_list(context->pdb, cv_type.field_list_index, &fields)) {
        count = (int)fields.count;

        for (i = 0; i < count; i++) {
            const xx_ms_pdb_cvfield *cv_field = &fields.items[i];

            if (cv_field->kind == XX_MS_PDB_LF_ENUMERATE) {
                /* The enumerators belong to the enum, not to the entry it is
                 * reached through: a second entry naming the same enum
                 * renders it empty */
                cpdbr_elem elem_child;

                if (!xx_u64_set_insert(&context->uniq, field_key(own_type_index, i, 0))) {
                    continue;
                }

                memset(&elem_child, 0, sizeof(elem_child));

                elem_child.id = build->synthetic_id++;
                elem_child.name = intake_name(arena, cv_field->name);
                elem_child.elem_type = XXSYM_PDB_ELEM_DATA;
                elem_child.data_name = elem_child.name;
                elem_child.value_valid = true;
                elem_child.value_kind = leaf_to_variant(cv_field->value_leaf, cv_field->value, &elem_child.value);
                elem_child.rtype.name = elem_child.name;

                if (!xxsym_int_pdb_elem_append(arena, &result, &elem_child)) {
                    context->failed = true;
                    break;
                }
            }
        }
    }

    xx_ms_pdb_cvfield_list_free(&fields);

    return result;
}

/* QStaticPDB::getElemWithHashes */
cpdbr_elem xxsym_int_pdb_get_elem(xxsym_pdb_context *context, uint32_t id, const xxsym_pdb_options *options, xx_list_t *type_hashes)
{
    cpdbr_elem result;
    cpdbr_build build;
    xx_ms_pdb_cvtype cv_type;

    memset(&result, 0, sizeof(result));

    xx_arena_reset(&context->arena);
    xx_u64_set_clear(&context->uniq);

    build.context = context;
    build.options = options;
    build.type_hashes = type_hashes;
    build.synthetic_id = XXSYM_PDB_SYNTHETIC_ID_BASE;

    resolve(context, id, &cv_type);

    if (cv_type.is_valid) {
        if (cv_type.kind == XX_MS_PDB_LF_ENUM) {
            result = get_enum_elem(&build, id, 0, NULL);
        } else if (xx_ms_pdb_is_udt_leaf(cv_type.kind)) {
            result = get_udt_elem(&build, id, 0, NULL);
        }
    }

    if (context->arena.failed || context->uniq.failed || context->scratch.failed || (context->pdb && xx_ms_pdb_oom(context->pdb))) {
        context->failed = true;
    }

    return result;
}

/* ---- extensions ---------------------------------------------------------------------------- */

cpdbr_rtype xxsym_int_pdb_get_rtype(xxsym_pdb_context *context, uint32_t type_index, bool fix_types)
{
    xxsym_pdb_options options;
    cpdbr_build build;
    cpdbr_rtype result;
    bool ext_names = context->ext_names;

    xxsym_pdb_default_options(&options);
    options.fix_types = fix_types;

    build.context = context;
    build.options = &options;
    build.type_hashes = NULL;
    build.synthetic_id = XXSYM_PDB_SYNTHETIC_ID_BASE;

    context->ext_names = true;
    result = get_rtype(&build, type_index, 0);
    context->ext_names = ext_names;
    xxsym_int_pdb_oom(context);

    return result;
}

void xxsym_int_pdb_type_index_to_string(xxsym_pdb_context *context, uint32_t type_index, const char *name, bool fix_types, xx_buf_t *out)
{
    cpdbr_rtype rtype = xxsym_int_pdb_get_rtype(context, type_index, fix_types);
    size_t start = out->size;
    size_t length;
    const char *trimmed;

    rtype.name = name ? name : "";
    xxsym_int_pdb_rtype_to_string(&rtype, false, out);

    if (out->data && (out->size > start)) {
        length = out->size - start;
        trimmed = xxsym_int_pdb_qt_trim(out->data + start, &length);
        memmove(out->data + start, trimmed, length);
        out->size = start + length;
        out->data[out->size] = 0;
    }
}
