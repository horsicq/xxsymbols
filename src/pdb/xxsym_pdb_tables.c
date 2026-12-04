/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 *
 * CPDBRipper core: the tables besides the types (--functions, --globals,
 * --publics, --modules) and the PDB identity. Not in PDBRipper.
 *
 * Types are rendered with PDBRipper's own renderer (_getRType +
 * rtypeToString), so a function argument reads the way a member of the
 * same type does in the type export.
 */
#include "xxsym_pdb_int.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "xxfclib/formats/executable/microsoft_pdb/xx_microsoft_pdb_portable.h"
#include "xxfclib/memory/xx_memory.h"

/* Symbol kinds the definition header does not name */
#define XXSYM_PDB_S_WITH32 0x1104
#define XXSYM_PDB_S_GMANPROC 0x112A
#define XXSYM_PDB_S_LMANPROC 0x112B
#define XXSYM_PDB_S_LPROC32_DPC 0x1155
#define XXSYM_PDB_S_LPROC32_DPC_ID 0x1156
#define XXSYM_PDB_S_INLINESITE2 0x115D

#define IMAGE_SCN_CNT_CODE 0x00000020u
#define IMAGE_SCN_CNT_INITIALIZED_DATA 0x00000040u
#define IMAGE_SCN_CNT_UNINITIALIZED_DATA 0x00000080u

/* ---- identity ------------------------------------------------------------------------------ */

bool xxsym_pdb_get_identity(xxsym_pdb_context *context, xxsym_pdb_identity *identity)
{
    xx_ms_pdb_info info;
    xx_ms_pdb_dbi_info dbi;
    xx_ms_pdb_type type;

    memset(identity, 0, sizeof(*identity));

    if ((!context) || (!context->pdb)) {
        return false;
    }

    type = xx_ms_pdb_get_type(context->pdb);
    snprintf(identity->kind, sizeof(identity->kind), "%s",
             (type == XX_MS_PDB_TYPE_PDB7)       ? "PDB7"
             : (type == XX_MS_PDB_TYPE_PDB2)     ? "PDB2"
             : (type == XX_MS_PDB_TYPE_PORTABLE) ? "portable"
                                                 : "unknown");

    info = xx_ms_pdb_get_pdb_info(context->pdb);

    if (info.is_valid) {
        snprintf(identity->guid, sizeof(identity->guid), "%s", info.guid ? info.guid : "");
        identity->age = info.age;
        identity->signature = info.signature;
    }

    dbi = xx_ms_pdb_get_dbi_info(context->pdb);

    if (dbi.is_valid) {
        identity->dbi_age = dbi.age;
        identity->machine = dbi.machine;
        snprintf(identity->machine_name, sizeof(identity->machine_name), "%s", dbi.machine_string ? dbi.machine_string : "");
    }

    return !xxsym_int_pdb_oom(context) && info.is_valid;
}

/* ---- helpers --------------------------------------------------------------------------------- */

typedef struct tables_state {
    xxsym_pdb_context *context;
    xx_arena_t *arena;
    bool fix_types;
    size_t function_capacity;
    size_t global_capacity;
    size_t public_capacity;
    xxsym_pdb_tables *out;
    xx_buf_t text;
    bool failed;
} tables_state;

static bool grow(void **items, size_t *capacity, size_t count, size_t item_size)
{
    if (count == *capacity) {
        size_t new_capacity = *capacity ? *capacity * 2 : 256;
        void *grown = (new_capacity > *capacity) ? xx_mem_realloc_array(*items, new_capacity, item_size) : NULL;

        if (!grown) {
            return false;
        }

        *items = grown;
        *capacity = new_capacity;
    }

    return true;
}

static const char *keep(tables_state *state, const char *text)
{
    const char *result = xx_arena_strdup(state->arena, text ? text : "");

    if (!result) {
        state->failed = true;
        return "";
    }

    return result;
}

/* The type of a type index as text ("" name), in the result arena */
static const char *type_text(tables_state *state, uint32_t type_index, const char *name)
{
    xx_buf_clear(&state->text);
    xx_arena_reset(&state->context->arena);
    xxsym_int_pdb_type_index_to_string(state->context, type_index, name, state->fix_types, &state->text);
    xxsym_int_pdb_type_tidy(&state->text);

    if (state->text.failed || state->context->arena.failed) {
        state->failed = true;
    }

    return keep(state, xx_buf_cstr(&state->text));
}

static const char *udt_name_of(tables_state *state, uint32_t type_index)
{
    xx_ms_pdb_cvtype cv_type;

    if (xx_ms_pdb_is_primitive_type(type_index)) {
        return "";
    }

    cv_type = xx_ms_pdb_get_type_by_index(state->context->pdb, type_index);

    if (!cv_type.is_valid) {
        return "";
    }

    xx_arena_reset(&state->context->arena);

    {
        const char *name = xxsym_int_pdb_fix_tag_name(&state->context->arena, cv_type.name ? cv_type.name : "", cv_type.type_index);
        if (xxsym_int_pdb_oom(state->context)) {
            state->failed = true;
        }
        return keep(state, name);
    }
}

static bool is_proc_kind(uint16_t kind)
{
    return (kind == XX_MS_PDB_S_GPROC32) || (kind == XX_MS_PDB_S_LPROC32) || (kind == XX_MS_PDB_S_GPROC32_ID) || (kind == XX_MS_PDB_S_LPROC32_ID);
}

/* Symbols that open a scope closed by S_END / S_PROC_ID_END / S_INLINESITE_END */
static bool opens_scope(uint16_t kind)
{
    return is_proc_kind(kind) || (kind == XX_MS_PDB_S_BLOCK32) || (kind == XX_MS_PDB_S_THUNK32) || (kind == XX_MS_PDB_S_INLINESITE) || (kind == XXSYM_PDB_S_INLINESITE2) ||
           (kind == XX_MS_PDB_S_SEPCODE) || (kind == XXSYM_PDB_S_WITH32) || (kind == XXSYM_PDB_S_GMANPROC) || (kind == XXSYM_PDB_S_LMANPROC) || (kind == XXSYM_PDB_S_LPROC32_DPC) ||
           (kind == XXSYM_PDB_S_LPROC32_DPC_ID);
}

static bool closes_scope(uint16_t kind)
{
    return (kind == XX_MS_PDB_S_END) || (kind == XX_MS_PDB_S_PROC_ID_END) || (kind == XX_MS_PDB_S_INLINESITE_END);
}

static bool is_data_kind(uint16_t kind)
{
    return (kind == XX_MS_PDB_S_GDATA32) || (kind == XX_MS_PDB_S_LDATA32) || (kind == XX_MS_PDB_S_GTHREAD32) || (kind == XX_MS_PDB_S_LTHREAD32);
}

/* LF_FUNC_ID {scope, type, name} / LF_MFUNC_ID {parent type, type, name}:
 * the function type and (LF_MFUNC_ID) the class of an _ID symbol */
static bool resolve_id(tables_state *state, uint32_t id_index, uint32_t *type_index, uint32_t *class_index)
{
    xx_ms_pdb_id_record record;

    *type_index = 0;
    *class_index = 0;

    if ((!xx_ms_pdb_get_id_by_index(state->context->pdb, id_index, &record)) || ((record.kind != XX_MS_PDB_LF_FUNC_ID) && (record.kind != XX_MS_PDB_LF_MFUNC_ID))) {
        return false;
    }

    *type_index = record.type_index;

    if (record.kind == XX_MS_PDB_LF_MFUNC_ID) {
        *class_index = record.parent_type_index;
    }

    return true;
}

static void fill_signature(tables_state *state, xxsym_pdb_function *function, uint32_t class_index)
{
    xxsym_pdb_context *context = state->context;
    xx_ms_pdb_cvtype cv_type;
    xx_buf_t declaration;
    xx_ms_pdb_u32_list args;
    size_t index;

    function->return_type = "";
    function->calling_convention = "";
    function->class_name = "";
    function->arg_types = NULL;
    function->arg_count = 0;

    cv_type = xx_ms_pdb_is_primitive_type(function->type_index) ? (xx_ms_pdb_cvtype){0} : xx_ms_pdb_get_type_by_index(context->pdb, function->type_index);

    xx_buf_init(&declaration);

    if (cv_type.is_valid && ((cv_type.kind == XX_MS_PDB_LF_PROCEDURE) || (cv_type.kind == XX_MS_PDB_LF_MFUNCTION))) {
        function->return_type = type_text(state, cv_type.element_type_index, "");
        function->calling_convention = xxsym_int_pdb_calling_convention_name(cv_type.calling_convention);

        if (cv_type.kind == XX_MS_PDB_LF_MFUNCTION) {
            function->is_member = true;
            function->is_static_member = (cv_type.this_type_index == 0);
            function->class_name = udt_name_of(state, cv_type.class_type_index);
        } else if (class_index) {
            function->class_name = udt_name_of(state, class_index);
        }

        memset(&args, 0, sizeof(args));

        if (xx_ms_pdb_get_arg_list(context->pdb, cv_type.arg_list_index, &args) && args.count) {
            size_t count = args.count;

            /* A trailing T_NOTYPE is the ellipsis */
            if (args.items[count - 1] == 0) {
                function->is_variadic = true;
                count--;
            }

            if (count) {
                function->arg_types = (const char **)xx_arena_alloc_array(state->arena, count, sizeof(const char *));

                if (function->arg_types) {
                    for (index = 0; index < count; index++) {
                        function->arg_types[index] = type_text(state, args.items[index], "");
                    }

                    function->arg_count = count;
                } else {
                    state->failed = true;
                }
            }
        }

        xx_ms_pdb_u32_list_free(&args);

        xx_buf_append_str(&declaration, function->return_type);
        xx_buf_append_char(&declaration, ' ');

        if (function->calling_convention[0]) {
            xx_buf_append_str(&declaration, function->calling_convention);
            xx_buf_append_char(&declaration, ' ');
        }

        xx_buf_append_str(&declaration, function->name);
        xx_buf_append_char(&declaration, '(');

        for (index = 0; index < function->arg_count; index++) {
            if (index) {
                xx_buf_append_str(&declaration, ", ");
            }

            xx_buf_append_str(&declaration, function->arg_types[index]);
        }

        if (function->is_variadic) {
            xx_buf_append_str(&declaration, function->arg_count ? ", ..." : "...");
        } else if (!function->arg_count) {
            xx_buf_append_str(&declaration, "void");
        }

        xx_buf_append_char(&declaration, ')');
    } else {
        /* No function type (stripped or a type server PDB) */
        xx_buf_append_str(&declaration, function->name);
        xx_buf_append_str(&declaration, "()");
    }

    function->declaration = keep(state, xx_buf_cstr(&declaration));

    if (declaration.failed) {
        state->failed = true;
    }

    xx_buf_free(&declaration);
}

static void add_function(tables_state *state, const xx_ms_pdb_symbol *symbol, const xx_ms_pdb_module *module)
{
    xxsym_pdb_tables *out = state->out;
    xxsym_pdb_function *function;
    uint32_t class_index = 0;

    if (!grow((void **)&out->functions, &state->function_capacity, out->function_count, sizeof(xxsym_pdb_function))) {
        state->failed = true;
        return;
    }

    function = &out->functions[out->function_count++];
    memset(function, 0, sizeof(*function));

    function->name = keep(state, symbol->name);
    function->is_global = (symbol->kind == XX_MS_PDB_S_GPROC32) || (symbol->kind == XX_MS_PDB_S_GPROC32_ID);
    function->segment = symbol->segment;
    function->offset = symbol->offset;
    function->has_rva = (symbol->address != (uint64_t)-1);
    function->rva = function->has_rva ? symbol->address : 0;
    function->module_index = module->index;

    if ((symbol->kind == XX_MS_PDB_S_GPROC32_ID) || (symbol->kind == XX_MS_PDB_S_LPROC32_ID)) {
        uint32_t type_index = 0;

        function->id_index = symbol->type_index;

        if (resolve_id(state, symbol->type_index, &type_index, &class_index)) {
            function->type_index = type_index;
        }
    } else {
        function->type_index = symbol->type_index;
    }

    /* PROCSYM32 len */
    function->code_size = symbol->code_size;

    fill_signature(state, function, class_index);
}

static int compare_text(const char *left, const char *right)
{
    return strcmp(left ? left : "", right ? right : "");
}

static int compare_location(bool left_has, uint64_t left_rva, uint16_t left_segment, uint32_t left_offset, bool right_has, uint64_t right_rva, uint16_t right_segment,
                            uint32_t right_offset)
{
    if (left_has != right_has) {
        return left_has ? -1 : 1;
    }

    if (left_has && (left_rva != right_rva)) {
        return (left_rva < right_rva) ? -1 : 1;
    }

    if (left_segment != right_segment) {
        return (left_segment < right_segment) ? -1 : 1;
    }

    if (left_offset != right_offset) {
        return (left_offset < right_offset) ? -1 : 1;
    }

    return 0;
}

static int compare_functions(const void *a, const void *b)
{
    const xxsym_pdb_function *left = (const xxsym_pdb_function *)a;
    const xxsym_pdb_function *right = (const xxsym_pdb_function *)b;
    int result = compare_location(left->has_rva, left->rva, left->segment, left->offset, right->has_rva, right->rva, right->segment, right->offset);

    if (!result) result = compare_text(left->name, right->name);
    if (!result) result = (left->module_index < right->module_index) ? -1 : (left->module_index > right->module_index) ? 1 : 0;
    if (!result) result = compare_text(left->declaration, right->declaration);

    return result;
}

static int compare_globals(const void *a, const void *b)
{
    const xxsym_pdb_global *left = (const xxsym_pdb_global *)a;
    const xxsym_pdb_global *right = (const xxsym_pdb_global *)b;
    int result = compare_location(left->has_rva, left->rva, left->segment, left->offset, right->has_rva, right->rva, right->segment, right->offset);

    if (!result) result = compare_text(left->name, right->name);
    if (!result) result = (left->module_index < right->module_index) ? -1 : (left->module_index > right->module_index) ? 1 : 0;
    if (!result) result = compare_text(left->declaration, right->declaration);

    return result;
}

static int compare_publics(const void *a, const void *b)
{
    const xxsym_pdb_public *left = (const xxsym_pdb_public *)a;
    const xxsym_pdb_public *right = (const xxsym_pdb_public *)b;
    int result = compare_location(left->has_rva, left->rva, left->segment, left->offset, right->has_rva, right->rva, right->segment, right->offset);

    if (!result) result = compare_text(left->name, right->name);
    if (!result) result = (left->flags < right->flags) ? -1 : (left->flags > right->flags) ? 1 : 0;

    return result;
}

static const char *data_kind_name(uint16_t kind)
{
    switch (kind) {
        case XX_MS_PDB_S_GDATA32: return "S_GDATA32";
        case XX_MS_PDB_S_LDATA32: return "S_LDATA32";
        case XX_MS_PDB_S_GTHREAD32: return "S_GTHREAD32";
        case XX_MS_PDB_S_LTHREAD32: return "S_LTHREAD32";
        default: break;
    }

    return "";
}

static uint64_t global_key(const xx_ms_pdb_symbol *symbol)
{
    const char *name = symbol->name ? symbol->name : "";

    return xx_hash_bytes64(name, strlen(name), ((uint64_t)symbol->segment << 32) | symbol->offset) ^ symbol->kind;
}

static void add_global(tables_state *state, const xx_ms_pdb_symbol *symbol, int32_t module_index, xx_u64_set_t *seen)
{
    xxsym_pdb_tables *out = state->out;
    xxsym_pdb_global *global;
    cpdbr_rtype rtype;

    if (!xx_u64_set_insert(seen, global_key(symbol))) {
        if (seen->failed) {
            state->failed = true;
        }

        return;
    }

    if (!grow((void **)&out->globals, &state->global_capacity, out->global_count, sizeof(xxsym_pdb_global))) {
        state->failed = true;
        return;
    }

    global = &out->globals[out->global_count++];
    memset(global, 0, sizeof(*global));

    global->name = keep(state, symbol->name);
    global->kind = data_kind_name(symbol->kind);
    global->is_global = (symbol->kind == XX_MS_PDB_S_GDATA32) || (symbol->kind == XX_MS_PDB_S_GTHREAD32);
    global->is_thread_local = (symbol->kind == XX_MS_PDB_S_GTHREAD32) || (symbol->kind == XX_MS_PDB_S_LTHREAD32);
    global->type_index = symbol->type_index;
    global->segment = symbol->segment;
    global->offset = symbol->offset;
    global->has_rva = (symbol->address != (uint64_t)-1);
    global->rva = global->has_rva ? symbol->address : 0;
    global->module_index = module_index;
    global->declaration = type_text(state, symbol->type_index, global->name);

    xx_arena_reset(&state->context->arena);
    rtype = xxsym_int_pdb_get_rtype(state->context, symbol->type_index, state->fix_types);
    xx_buf_clear(&state->text);
    xxsym_int_pdb_rtype_type_string(&rtype, &state->text);
    xxsym_int_pdb_type_tidy(&state->text);
    global->type = keep(state, xx_buf_cstr(&state->text));
}

/* ---- collection ------------------------------------------------------------------------------- */

static void collect_modules(tables_state *state, const xx_ms_pdb_module_list *modules)
{
    xxsym_pdb_tables *out = state->out;
    xx_ms_pdb_section_header_list headers;
    xx_ms_pdb_section_contrib_list contribs;
    size_t i;

    memset(&headers, 0, sizeof(headers));
    memset(&contribs, 0, sizeof(contribs));

    xx_ms_pdb_get_section_headers(state->context->pdb, &headers);
    xx_ms_pdb_get_section_contribs(state->context->pdb, -1, &contribs);

    if (modules->count) {
        out->modules = (xxsym_pdb_module_info *)xx_arena_alloc_array(state->arena, modules->count, sizeof(xxsym_pdb_module_info));

        if (!out->modules) {
            state->failed = true;
        } else {
            out->module_count = modules->count;
        }
    }

    for (i = 0; i < out->module_count; i++) {
        const xx_ms_pdb_module *module = &modules->items[i];
        xxsym_pdb_module_info *info = &out->modules[i];

        info->index = module->index;
        info->module_name = keep(state, module->module_name);
        info->object_name = keep(state, module->object_name);
        info->symbol_bytes = module->sym_byte_size;
        info->source_file_count = module->source_file_count;
    }

    if (headers.count) {
        out->sections = (xxsym_pdb_section_info *)xx_arena_alloc_array(state->arena, headers.count, sizeof(xxsym_pdb_section_info));

        if (!out->sections) {
            state->failed = true;
        } else {
            out->section_count = headers.count;
        }
    }

    for (i = 0; i < out->section_count; i++) {
        xxsym_pdb_section_info *section = &out->sections[i];

        section->number = (uint16_t)(i + 1);
        section->name = keep(state, headers.items[i].name);
        section->rva = headers.items[i].virtual_address;
        section->virtual_size = headers.items[i].virtual_size;
        section->characteristics = headers.items[i].characteristics;
    }

    for (i = 0; i < contribs.count; i++) {
        const xx_ms_pdb_section_contrib *contrib = &contribs.items[i];
        uint64_t size = (contrib->size > 0) ? (uint64_t)contrib->size : 0;
        bool has_rva = (contrib->section >= 1) && ((size_t)contrib->section <= out->section_count);
        uint64_t rva = has_rva ? (uint64_t)out->sections[contrib->section - 1].rva + (uint32_t)contrib->offset : 0;

        if (has_rva) {
            out->sections[contrib->section - 1].contribution_count++;
            out->sections[contrib->section - 1].contribution_bytes += size;
        }

        if ((size_t)contrib->module_index < out->module_count) {
            xxsym_pdb_module_info *info = &out->modules[contrib->module_index];
            bool first = false;

            info->contribution_count++;
            info->contribution_bytes += size;

            if (contrib->characteristics & IMAGE_SCN_CNT_CODE) {
                info->code_bytes += size;
            } else if (contrib->characteristics & IMAGE_SCN_CNT_INITIALIZED_DATA) {
                info->data_bytes += size;
            } else if (contrib->characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA) {
                info->bss_bytes += size;
            }

            if (!info->has_first) {
                first = true;
            } else if (compare_location(has_rva, rva, contrib->section, (uint32_t)contrib->offset, info->first_has_rva, info->first_rva, info->first_section,
                                        info->first_offset) < 0) {
                first = true;
            }

            if (first) {
                info->has_first = true;
                info->first_section = contrib->section;
                info->first_offset = (uint32_t)contrib->offset;
                info->first_has_rva = has_rva;
                info->first_rva = rva;
            }
        }
    }

    xx_ms_pdb_section_header_list_free(&headers);
    xx_ms_pdb_section_contrib_list_free(&contribs);
}

bool xxsym_pdb_get_tables(xxsym_pdb_context *context, unsigned tables, bool fix_types, xxsym_pdb_tables *out)
{
    tables_state state;
    xx_ms_pdb_module_list modules;
    xx_ms_pdb_symbol_list symbols;
    xx_u64_set_t seen;
    size_t i;
    size_t j;

    memset(out, 0, sizeof(*out));
    memset(&state, 0, sizeof(state));
    memset(&modules, 0, sizeof(modules));
    memset(&seen, 0, sizeof(seen));

    state.arena = (xx_arena_t *)xx_mem_calloc(1, sizeof(xx_arena_t));

    if (!state.arena) {
        context->failed = true;
        return false;
    }

    xx_arena_init(state.arena);
    out->internal = state.arena;
    state.context = context;
    state.fix_types = fix_types;
    state.out = out;
    xx_buf_init(&state.text);

    if (tables & (XXSYM_PDB_TABLE_FUNCTIONS | XXSYM_PDB_TABLE_GLOBALS | XXSYM_PDB_TABLE_MODULES)) {
        xx_ms_pdb_get_modules(context->pdb, &modules);
    }

    if (tables & XXSYM_PDB_TABLE_MODULES) {
        collect_modules(&state, &modules);
    }

    if (tables & XXSYM_PDB_TABLE_GLOBALS) {
        memset(&symbols, 0, sizeof(symbols));

        if (xx_ms_pdb_get_symbols(context->pdb, -1, &symbols)) {
            for (i = 0; (i < symbols.count) && (!state.failed); i++) {
                if (is_data_kind(symbols.items[i].kind)) {
                    add_global(&state, &symbols.items[i], -1, &seen);
                }
            }
        }

        xx_ms_pdb_symbol_list_free(&symbols);
    }

    if (tables & (XXSYM_PDB_TABLE_FUNCTIONS | XXSYM_PDB_TABLE_GLOBALS)) {
        for (i = 0; (i < modules.count) && (!state.failed); i++) {
            int depth = 0;

            if (xxsym_int_pdb_poll_cancel(context)) {
                state.failed = true;
                break;
            }

            xxsym_int_pdb_progress(context, XXSYM_PDB_STAGE_EXPORT, i, modules.count);

            memset(&symbols, 0, sizeof(symbols));

            if (xx_ms_pdb_get_module_symbols(context->pdb, (int32_t)i, -1, &symbols)) {
                for (j = 0; (j < symbols.count) && (!state.failed); j++) {
                    const xx_ms_pdb_symbol *symbol = &symbols.items[j];

                    if (is_proc_kind(symbol->kind) && (tables & XXSYM_PDB_TABLE_FUNCTIONS)) {
                        add_function(&state, symbol, &modules.items[i]);
                    } else if ((depth == 0) && is_data_kind(symbol->kind) && (tables & XXSYM_PDB_TABLE_GLOBALS)) {
                        /* Module level data the global stream does not list
                         * (statics inside functions are left out) */
                        add_global(&state, symbol, (int32_t)i, &seen);
                    }

                    if (opens_scope(symbol->kind)) {
                        depth++;
                    } else if (closes_scope(symbol->kind) && (depth > 0)) {
                        depth--;
                    }
                }
            }

            xx_ms_pdb_symbol_list_free(&symbols);
        }
    }

    if (tables & XXSYM_PDB_TABLE_PUBLICS) {
        memset(&symbols, 0, sizeof(symbols));

        if (xx_ms_pdb_get_public_symbols(context->pdb, -1, &symbols)) {
            for (i = 0; (i < symbols.count) && (!state.failed); i++) {
                const xx_ms_pdb_symbol *symbol = &symbols.items[i];
                xxsym_pdb_public *item;

                if (!grow((void **)&out->publics, &state.public_capacity, out->public_count, sizeof(xxsym_pdb_public))) {
                    state.failed = true;
                    break;
                }

                item = &out->publics[out->public_count++];
                memset(item, 0, sizeof(*item));
                item->name = keep(&state, symbol->name);
                item->flags = symbol->flags;
                item->is_code = (symbol->flags & XX_MS_PDB_PUB_FLAG_CODE) != 0;
                item->is_function = (symbol->flags & XX_MS_PDB_PUB_FLAG_FUNCTION) != 0;
                item->is_managed = (symbol->flags & XX_MS_PDB_PUB_FLAG_MANAGED) != 0;
                item->is_msil = (symbol->flags & XX_MS_PDB_PUB_FLAG_MSIL) != 0;
                item->segment = symbol->segment;
                item->offset = symbol->offset;
                item->has_rva = (symbol->address != (uint64_t)-1);
                item->rva = item->has_rva ? symbol->address : 0;
            }
        }

        xx_ms_pdb_symbol_list_free(&symbols);
    }

    if (out->function_count) {
        qsort(out->functions, out->function_count, sizeof(xxsym_pdb_function), compare_functions);
    }

    if (out->global_count) {
        qsort(out->globals, out->global_count, sizeof(xxsym_pdb_global), compare_globals);
    }

    if (out->public_count) {
        qsort(out->publics, out->public_count, sizeof(xxsym_pdb_public), compare_publics);
    }

    xx_ms_pdb_module_list_free(&modules);

    if (state.text.failed || state.arena->failed || seen.failed || xxsym_int_pdb_oom(context)) {
        state.failed = true;
    }

    xx_u64_set_free(&seen);
    xx_buf_free(&state.text);
    xx_arena_reset(&context->arena);

    if (state.failed) {
        context->failed = true;
    }

    return !state.failed;
}

void xxsym_pdb_tables_free(xxsym_pdb_tables *tables)
{
    if (!tables) {
        return;
    }

    xx_mem_free(tables->functions);
    xx_mem_free(tables->globals);
    xx_mem_free(tables->publics);

    if (tables->internal) {
        xx_arena_free((xx_arena_t *)tables->internal);
        xx_mem_free(tables->internal);
    }

    memset(tables, 0, sizeof(*tables));
}

/* ---- text export ------------------------------------------------------------------------------ */

static void append_hex8(xx_buf_t *out, uint64_t value)
{
    char text[24];

    snprintf(text, sizeof(text), "0x%08llx", (unsigned long long)value);
    xx_buf_append_str(out, text);
}

static void append_location(xx_buf_t *out, bool has_rva, uint64_t rva, uint16_t segment, uint32_t offset)
{
    char text[48];

    if (has_rva) {
        xx_buf_append_str(out, "RVA ");
        append_hex8(out, rva);
    } else {
        snprintf(text, sizeof(text), "%04x:%08x", (unsigned)segment, (unsigned)offset);
        xx_buf_append_str(out, "Address ");
        xx_buf_append_str(out, text);
    }
}

static bool write_buf(xx_io_device *device, xx_buf_t *buf)
{
    size_t done = 0;

    while (done < buf->size) {
        ssize_t written = xx_io_write(device, buf->data + done, buf->size - done);

        if (written <= 0) {
            return false;
        }

        done += (size_t)written;
    }

    xx_buf_clear(buf);

    return true;
}

static const char *module_name_of(const xxsym_pdb_tables *tables, int32_t index)
{
    if ((index >= 0) && ((size_t)index < tables->module_count)) {
        return tables->modules[index].module_name;
    }

    return NULL;
}

bool xxsym_int_pdb_write_tables_text(xxsym_pdb_context *context, xx_io_device *device, const xxsym_pdb_tables *tables, const xxsym_pdb_options *options)
{
    xxsym_pdb_identity identity;
    xx_buf_t out;
    size_t i;
    bool ok = true;
    unsigned which = options->extra_tables;

    xxsym_pdb_get_identity(context, &identity);
    xx_buf_init(&out);

    xx_buf_append_str(&out, "// File generated by pdbripperc ");
    xx_buf_append_str(&out, xxsym_pdb_version());
    xx_buf_append_str(&out, " (CPDBRipper)\r\n// PDB ");
    xx_buf_append_str(&out, identity.kind);

    if (identity.guid[0]) {
        xx_buf_append_str(&out, " GUID ");
        xx_buf_append_str(&out, identity.guid);
        xx_buf_append_str(&out, " Age ");
        xx_buf_append_u64(&out, identity.dbi_age ? identity.dbi_age : identity.age);
    }

    if (identity.machine_name[0]) {
        xx_buf_append_str(&out, " Machine ");
        xx_buf_append_str(&out, identity.machine_name);
    }

    xx_buf_append_str(&out, "\r\n");

    if (which & XXSYM_PDB_TABLE_FUNCTIONS) {
        xx_buf_append_str(&out, "\r\n// ---- Functions (");
        xx_buf_append_u64(&out, tables->function_count);
        xx_buf_append_str(&out, ") ----\r\n\r\n");

        for (i = 0; (i < tables->function_count) && ok; i++) {
            const xxsym_pdb_function *function = &tables->functions[i];
            const char *module = module_name_of(tables, function->module_index);

            if (!function->is_global) {
                xx_buf_append_str(&out, "static ");
            }

            xx_buf_append_str(&out, function->declaration);
            xx_buf_append_str(&out, "; // ");
            append_location(&out, function->has_rva, function->rva, function->segment, function->offset);
            xx_buf_append_str(&out, " Size ");
            append_hex8(&out, function->code_size);

            if (module) {
                xx_buf_append_str(&out, " Module ");
                xx_buf_append_str(&out, module);
            }

            xx_buf_append_str(&out, "\r\n");

            if (out.size > (1u << 20)) {
                ok = write_buf(device, &out);
            }
        }
    }

    if (which & XXSYM_PDB_TABLE_GLOBALS) {
        xx_buf_append_str(&out, "\r\n// ---- Globals (");
        xx_buf_append_u64(&out, tables->global_count);
        xx_buf_append_str(&out, ") ----\r\n\r\n");

        for (i = 0; (i < tables->global_count) && ok; i++) {
            const xxsym_pdb_global *global = &tables->globals[i];

            if (!global->is_global) {
                xx_buf_append_str(&out, "static ");
            }

            if (global->is_thread_local) {
                xx_buf_append_str(&out, "__declspec(thread) ");
            }

            xx_buf_append_str(&out, global->declaration);
            xx_buf_append_str(&out, "; // ");
            append_location(&out, global->has_rva, global->rva, global->segment, global->offset);
            xx_buf_append_str(&out, " ");
            xx_buf_append_str(&out, global->kind);
            xx_buf_append_str(&out, "\r\n");

            if (out.size > (1u << 20)) {
                ok = write_buf(device, &out);
            }
        }
    }

    if (which & XXSYM_PDB_TABLE_PUBLICS) {
        xx_buf_append_str(&out, "\r\n// ---- Publics (");
        xx_buf_append_u64(&out, tables->public_count);
        xx_buf_append_str(&out, ") ----\r\n\r\n");

        for (i = 0; (i < tables->public_count) && ok; i++) {
            const xxsym_pdb_public *symbol = &tables->publics[i];

            xx_buf_append_str(&out, "// ");
            append_location(&out, symbol->has_rva, symbol->rva, symbol->segment, symbol->offset);
            xx_buf_append_str(&out, " Flags ");
            append_hex8(&out, symbol->flags);
            xx_buf_append_str(&out, symbol->is_function ? " function" : (symbol->is_code ? " code" : " data"));

            if (symbol->is_managed) {
                xx_buf_append_str(&out, " managed");
            }

            if (symbol->is_msil) {
                xx_buf_append_str(&out, " msil");
            }

            xx_buf_append_str(&out, " ");
            xx_buf_append_str(&out, symbol->name);
            xx_buf_append_str(&out, "\r\n");

            if (out.size > (1u << 20)) {
                ok = write_buf(device, &out);
            }
        }
    }

    if (which & XXSYM_PDB_TABLE_MODULES) {
        xx_buf_append_str(&out, "\r\n// ---- Sections (");
        xx_buf_append_u64(&out, tables->section_count);
        xx_buf_append_str(&out, ") ----\r\n\r\n");

        for (i = 0; i < tables->section_count; i++) {
            const xxsym_pdb_section_info *section = &tables->sections[i];

            xx_buf_append_str(&out, "// #");
            xx_buf_append_u64(&out, section->number);
            xx_buf_append_str(&out, " ");
            xx_buf_append_str(&out, section->name);
            xx_buf_append_str(&out, " RVA ");
            append_hex8(&out, section->rva);
            xx_buf_append_str(&out, " VirtualSize ");
            append_hex8(&out, section->virtual_size);
            xx_buf_append_str(&out, " Characteristics ");
            append_hex8(&out, section->characteristics);
            xx_buf_append_str(&out, " Contributions ");
            xx_buf_append_u64(&out, section->contribution_count);
            xx_buf_append_str(&out, " (");
            append_hex8(&out, section->contribution_bytes);
            xx_buf_append_str(&out, " bytes)\r\n");
        }

        xx_buf_append_str(&out, "\r\n// ---- Modules (");
        xx_buf_append_u64(&out, tables->module_count);
        xx_buf_append_str(&out, ") ----\r\n\r\n");

        for (i = 0; (i < tables->module_count) && ok; i++) {
            const xxsym_pdb_module_info *module = &tables->modules[i];

            xx_buf_append_str(&out, "// [");
            xx_buf_append_i64(&out, module->index);
            xx_buf_append_str(&out, "] ");
            xx_buf_append_str(&out, module->module_name);

            if (module->object_name[0] && strcmp(module->object_name, module->module_name)) {
                xx_buf_append_str(&out, " (");
                xx_buf_append_str(&out, module->object_name);
                xx_buf_append_str(&out, ")");
            }

            xx_buf_append_str(&out, "\r\n//     Contributions ");
            xx_buf_append_u64(&out, module->contribution_count);
            xx_buf_append_str(&out, " Bytes ");
            append_hex8(&out, module->contribution_bytes);
            xx_buf_append_str(&out, " Code ");
            append_hex8(&out, module->code_bytes);
            xx_buf_append_str(&out, " Data ");
            append_hex8(&out, module->data_bytes);
            xx_buf_append_str(&out, " Bss ");
            append_hex8(&out, module->bss_bytes);

            if (module->has_first) {
                xx_buf_append_str(&out, " First ");
                append_location(&out, module->first_has_rva, module->first_rva, module->first_section, module->first_offset);
            }

            xx_buf_append_str(&out, " Symbols ");
            xx_buf_append_u64(&out, module->symbol_bytes);
            xx_buf_append_str(&out, " SourceFiles ");
            xx_buf_append_u64(&out, module->source_file_count);
            xx_buf_append_str(&out, "\r\n");

            if (out.size > (1u << 20)) {
                ok = write_buf(device, &out);
            }
        }

        /* A portable PDB has no DBI modules: its metadata and documents instead */
        if (xx_ms_pdb_get_type(context->pdb) == XX_MS_PDB_TYPE_PORTABLE) {
            xx_buf_append_str(&out, "\r\n// ---- Portable PDB ----\r\n\r\n");
            xxsym_int_pdb_portable_describe(context->device, "// ", "\r\n", &out);
        }
    }

    if (out.failed) {
        context->failed = true;
        ok = false;
    }

    if (ok) {
        ok = write_buf(device, &out);
    }

    xx_buf_free(&out);

    return ok;
}

/* ---- portable PDB ---------------------------------------------------------------------- */

static void append_hex8_0x(xx_buf_t *out, uint32_t value)
{
    char text[16];

    snprintf(text, sizeof(text), "0x%08X", (unsigned)value);
    xx_buf_append_str(out, text);
}

bool xxsym_int_pdb_portable_describe(xx_io_device *device, const char *prefix, const char *newline, xx_buf_t *out)
{
    xx_ms_pdb_portable_details details;
    char **documents = NULL;
    size_t document_count = 0;
    size_t i;
    bool first = true;

    if ((!device) || (!xx_ms_pdb_portable_read_info(device, &details))) {
        return false;
    }

    if (!details.is_valid) {
        xx_ms_pdb_portable_details_free(&details);
        return false;
    }

    xx_buf_append_str(out, prefix);
    xx_buf_append_str(out, "Portable PDB Version ");
    xx_buf_append_str(out, details.version ? details.version : "");
    xx_buf_append_str(out, " Metadata ");
    xx_buf_append_u64(out, details.major_version);
    xx_buf_append_char(out, '.');
    xx_buf_append_u64(out, details.minor_version);
    xx_buf_append_str(out, newline);

    if (details.pdb_stream_valid) {
        xx_buf_append_str(out, prefix);
        xx_buf_append_str(out, "Id ");
        xx_buf_append_str(out, details.pdb_id ? details.pdb_id : "");
        xx_buf_append_str(out, " Stamp ");
        append_hex8_0x(out, details.pdb_stamp);
        xx_buf_append_str(out, " EntryPoint ");
        append_hex8_0x(out, details.entry_point);
        xx_buf_append_str(out, newline);
    }

    if (details.tables_valid) {
        xx_buf_append_str(out, prefix);
        xx_buf_append_str(out, "Tables");

        for (i = 0; i < 64; i++) {
            if ((details.valid_tables >> i) & 1u) {
                xx_buf_append_str(out, first ? " " : ", ");
                xx_buf_append_str(out, xx_ms_pdb_portable_table_name((uint32_t)i));
                xx_buf_append_char(out, ' ');
                xx_buf_append_u64(out, details.table_rows[i]);
                first = false;
            }
        }

        xx_buf_append_str(out, newline);
    }

    xx_ms_pdb_portable_details_free(&details);

    if (!xx_ms_pdb_portable_get_documents(device, -1, &documents, &document_count)) {
        documents = NULL;
        document_count = 0;
    }

    xx_buf_append_str(out, prefix);
    xx_buf_append_str(out, "Documents ");
    xx_buf_append_u64(out, document_count);
    xx_buf_append_str(out, newline);

    for (i = 0; i < document_count; i++) {
        xx_buf_append_str(out, prefix);
        xx_buf_append_str(out, "  ");
        xx_buf_append_str(out, documents[i] ? documents[i] : "");
        xx_buf_append_str(out, newline);
    }

    xx_ms_pdb_portable_documents_free(documents, document_count);

    return true;
}

char *xxsym_pdb_portable_text(const char *path)
{
    xx_io_device *device = xx_io_file_open(path, "rb");
    xx_buf_t text;
    char *result = NULL;

    if (!device) {
        return NULL;
    }

    xx_buf_init(&text);

    if (xxsym_int_pdb_portable_describe(device, "", "\n", &text) && (!text.failed)) {
        result = (char *)xx_mem_alloc(text.size + 1);

        if (result) {
            memcpy(result, xx_buf_cstr(&text), text.size + 1);
        }
    }

    xx_buf_free(&text);
    xx_io_close(device);

    return result;
}

bool xxsym_pdb_export_tables(xxsym_pdb_context *context, const xxsym_pdb_options *options)
{
    xxsym_pdb_tables tables;
    xx_io_device *device;
    xx_buf_t line;
    bool result = false;

    if ((!options->result_file_name) || (!options->result_file_name[0])) {
        return false;
    }

    xxsym_pdb_reset_cancel(context);
    xx_buf_init(&line);
    xxsym_int_pdb_info(context, "Load symbols");

    /* The text names the module of every function */
    /* Types are named by their size (-f): "unsigned char", not "unsigned int" */
    if (!xxsym_pdb_get_tables(context, options->extra_tables | ((options->extra_tables & XXSYM_PDB_TABLE_FUNCTIONS) ? XXSYM_PDB_TABLE_MODULES : 0), true, &tables)) {
        xxsym_pdb_tables_free(&tables);
        xxsym_int_pdb_error(context, context->cancelled ? "Cancelled" : "Out of memory");
        return false;
    }

    device = xx_io_file_open(options->result_file_name, "wb");

    if (device) {
        result = xxsym_int_pdb_write_tables_text(context, device, &tables, options);
        xx_io_close(device);
    }

    if (xxsym_int_pdb_oom(context)) {
        result = false;
    }

    xx_buf_append_str(&line, result ? "File saved: " : "Cannot save file: ");
    xx_buf_append_str(&line, options->result_file_name);

    if (line.failed) {
        context->failed = true;
        result = false;
        xxsym_int_pdb_error(context, "Out of memory");
    } else if (result) {
        xxsym_int_pdb_info(context, xx_buf_cstr(&line));
    } else {
        xxsym_int_pdb_error(context, xx_buf_cstr(&line));
    }

    xx_buf_free(&line);
    xxsym_pdb_tables_free(&tables);

    return result;
}
