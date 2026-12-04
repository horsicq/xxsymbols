/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 *
 * CPDBRipper core: opening a PDB and listing its types
 * (QStaticPDB::loadFromFile / getStats).
 */
#include "xxsym_pdb_int.h"

#include <stdio.h>
#include <string.h>

#include "xxfclib/formats/xx_format.h"
#include "xxfclib/memory/xx_memory.h"

#ifndef CPDBRIPPER_VERSION_STRING
#define CPDBRIPPER_VERSION_STRING "0.0.0"
#endif

const char *xxsym_pdb_version(void)
{
    return CPDBRIPPER_VERSION_STRING;
}

void xxsym_pdb_default_options(xxsym_pdb_options *options)
{
    /* QWinPDB::getDefaultHandleOptions */
    memset(options, 0, sizeof(*options));
    options->show_comments = false;
    options->fix_types = false;
    options->add_alignment = false;
    options->fix_offsets = XXSYM_PDB_FO_NO;
    options->sort_type = XXSYM_PDB_ST_NO;
    options->export_type = XXSYM_PDB_ET_CPLUSPLUS;
    options->result_file_name = NULL;
}

bool xxsym_pdb_probe_file(const char *path, xxsym_pdb_file_info *info, char *error, size_t error_size)
{
    xx_io_device *device;
    xx_file_type_t type;
    const char *name;

    memset(info, 0, sizeof(*info));
    device = xx_io_file_open(path, "rb");
    if (!device) {
        snprintf(error, error_size, "Cannot open file: %s", path);
        return false;
    }
    info->file_size = xx_io_size(device);
    type = xx_format_get_file_type_device(device);
    name = xx_format_file_type_to_string(type);
    snprintf(info->file_type, sizeof(info->file_type), "%s", name ? name : "unknown");
    xx_io_close(device);
    return true;
}

void xxsym_free(void *pointer)
{
    xx_mem_free(pointer);
}

void xxsym_int_pdb_info(xxsym_pdb_context *context, const char *text)
{
    if (context->message) {
        context->message(context->message_user, false, text);
    }
}

void xxsym_int_pdb_error(xxsym_pdb_context *context, const char *text)
{
    if (context->message) {
        context->message(context->message_user, true, text);
    }
}

static void report_with_path(xxsym_pdb_message_fn message, void *user, const char *what, const char *path)
{
    xx_buf_t text;

    if (!message) {
        return;
    }

    xx_buf_init(&text);
    xx_buf_append_str(&text, what);
    xx_buf_append_str(&text, ": ");
    xx_buf_append_str(&text, path);
    message(user, true, xx_buf_cstr(&text));
    xx_buf_free(&text);
}

bool xxsym_pdb_strict_supported(void)
{
#ifdef XXSYM_PDB_HAVE_PDB_STRICT
    return true;
#else
    return false;
#endif
}

xxsym_pdb_context *xxsym_pdb_open(const char *path, xxsym_pdb_message_fn message, void *user)
{
    return xxsym_pdb_open_ex(path, 0, message, user);
}

bool xxsym_int_pdb_oom(xxsym_pdb_context *context)
{
    if (!context) {
        return true;
    }

    if (context->failed || context->arena.failed || context->names_arena.failed || context->scratch.failed || context->uniq.failed ||
        (context->pdb && xx_ms_pdb_oom(context->pdb))) {
        context->failed = true;
        return true;
    }

    return false;
}

xxsym_pdb_context *xxsym_pdb_open_ex(const char *path, unsigned flags, xxsym_pdb_message_fn message, void *user)
{
    xxsym_pdb_context *context;
    bool reader_oom = false;

    if (!path) {
        return NULL;
    }

    context = (xxsym_pdb_context *)xx_mem_calloc(1, sizeof(xxsym_pdb_context));

    if (!context) {
        return NULL;
    }

    context->message = message;
    context->message_user = user;
    xx_arena_init(&context->arena);
    xx_arena_init(&context->names_arena);
    xx_buf_init(&context->scratch);
    context->path = xx_arena_strdup(&context->names_arena, path);

    if (context->names_arena.failed) {
        report_with_path(message, user, "Out of memory", path);
        xxsym_pdb_close(context);
        return NULL;
    }

    context->device = xx_io_file_open(path, "rb");

    if (!context->device) {
        report_with_path(message, user, "Cannot open file", path);
        xxsym_pdb_close(context);
        return NULL;
    }

    context->pdb = xx_ms_pdb_open_status(context->device, NULL, &reader_oom);

    if (!context->pdb || xx_ms_pdb_oom(context->pdb)) {
        report_with_path(message, user, reader_oom ? "Out of memory" : "Invalid file", path);
        xxsym_pdb_close(context);
        return NULL;
    }

    if (flags & XXSYM_PDB_OPEN_STRICT) {
        /* Before the types are loaded: the mode decides how they decode */
#ifdef XXSYM_PDB_HAVE_PDB_STRICT
        xx_ms_pdb_set_strict(context->pdb, true);
#else
        xxsym_int_pdb_info(context, "Strict mode is not available in this xxfclib");
#endif
    }

    if (!(flags & XXSYM_PDB_OPEN_DEFER_TYPES)) {
        if (!xxsym_pdb_load_types(context)) {
            xxsym_pdb_close(context);
            return NULL;
        }
    }

    return context;
}

void xxsym_pdb_set_cancel(xxsym_pdb_context *context, xxsym_pdb_cancel_fn cancelled, void *user)
{
    if (context) {
        context->cancel_fn = cancelled;
        context->cancel_user = user;
    }
}

bool xxsym_pdb_is_cancelled(const xxsym_pdb_context *context)
{
    return context && context->cancelled;
}

void xxsym_pdb_reset_cancel(xxsym_pdb_context *context)
{
    if (context) {
        context->cancelled = false;
        context->failed = false;
    }
}

void xxsym_pdb_set_progress(xxsym_pdb_context *context, xxsym_pdb_progress_fn progress, void *user)
{
    if (context) {
        context->progress_fn = progress;
        context->progress_user = user;
    }
}

bool xxsym_int_pdb_poll_cancel(xxsym_pdb_context *context)
{
    if (context->cancelled) {
        return true;
    }

    if (context->cancel_fn && context->cancel_fn(context->cancel_user)) {
        context->cancelled = true;
        context->failed = true;
        xxsym_int_pdb_error(context, "Cancelled");
        return true;
    }

    return false;
}

void xxsym_int_pdb_progress(xxsym_pdb_context *context, int stage, uint64_t current, uint64_t total)
{
    if (context->progress_fn) {
        context->progress_fn(context->progress_user, stage, current, total);
    }
}

/* xx_pd observer while the types load: progress out, cancel in */
static bool load_observer(const xx_pd_struct *pd, void *user)
{
    xxsym_pdb_context *context = (xxsym_pdb_context *)user;

    if (context->progress_fn) {
        context->progress_fn(context->progress_user, XXSYM_PDB_STAGE_LOAD, pd->records[0].current, pd->records[0].total);
    }

    return context->cancel_fn ? context->cancel_fn(context->cancel_user) : false;
}

bool xxsym_pdb_load_types(xxsym_pdb_context *context)
{
    bool result;

    if (!context) {
        return false;
    }

    if (context->types_loaded) {
        return true;
    }

    xxsym_pdb_reset_cancel(context);

    if (context->cancel_fn || context->progress_fn) {
        xx_pd_observer previous;

        context->pd = xx_pd_init();
        previous = xx_pd_set_observer(&context->pd, load_observer, context);
        xx_ms_pdb_set_pd(context->pdb, &context->pd);
        result = xx_ms_pdb_load_types(context->pdb);
        xx_ms_pdb_set_pd(context->pdb, NULL);
        xx_pd_set_observer(previous.progress, previous.callback, previous.user_data);

        if (xx_pd_is_stopped(&context->pd) || (context->cancel_fn && context->cancel_fn(context->cancel_user))) {
            /* a stopped load returns what it has: not usable */
            xx_ms_pdb_unload_types(context->pdb);
            context->cancelled = true;
            context->failed = true;
            xxsym_int_pdb_error(context, "Cancelled");
            return false;
        }
    } else {
        result = xx_ms_pdb_load_types(context->pdb);
    }

    if (!result || xxsym_int_pdb_oom(context)) {
        xxsym_int_pdb_error(context, "Cannot load types");
        return false;
    }

    context->types_loaded = true;

    return true;
}

void xxsym_pdb_close(xxsym_pdb_context *context)
{
    if (!context) {
        return;
    }

    if (context->pdb) {
        xx_ms_pdb_close(context->pdb);
    }

    if (context->device) {
        xx_io_close(context->device);
    }

    xx_mem_free(context->procs);
    xx_mem_free(context->consts);
    xx_arena_free(&context->names_arena);
    xx_arena_free(&context->arena);
    xx_u64_set_free(&context->uniq);
    xx_buf_free(&context->scratch);
    xx_mem_free(context);
}

bool xxsym_pdb_get_stats(xxsym_pdb_context *context, xxsym_pdb_stats *stats)
{
    uint32_t index_begin;
    uint32_t index_end;
    uint32_t type_index;
    size_t capacity = 0;

    stats->symbols = NULL;
    stats->count = 0;

    /* A cancelled (or failed) earlier call does not stop this one */
    xxsym_pdb_reset_cancel(context);

    if (!xxsym_pdb_load_types(context)) {
        return false;
    }

    xxsym_int_pdb_info(context, "Get stats");

    index_begin = xx_ms_pdb_get_type_index_begin(context->pdb);
    index_end = xx_ms_pdb_get_type_index_end(context->pdb);

    for (type_index = index_begin; type_index < index_end; type_index++) {
        xx_ms_pdb_cvtype cv_type;

        if (((type_index - index_begin) & 0xFFF) == 0) {
            xxsym_int_pdb_progress(context, XXSYM_PDB_STAGE_STATS, type_index - index_begin, index_end - index_begin);

            if (xxsym_int_pdb_poll_cancel(context)) {
                xxsym_pdb_stats_free(stats);
                return false;
            }
        }

        cv_type = xx_ms_pdb_get_type_by_index(context->pdb, type_index);

        if (cv_type.is_valid) {
            bool is_udt = xx_ms_pdb_is_udt_leaf(cv_type.kind);
            bool is_enum = (cv_type.kind == XX_MS_PDB_LF_ENUM);
            bool add = (is_udt || is_enum);

            if (add && cv_type.is_forward_ref) {
                /* A forward reference is the same type as its definition, so
                 * it is listed only when the PDB has no definition for it */
                add = (xx_ms_pdb_resolve_forward_ref_type(context->pdb, &cv_type) == type_index);
            }

            if (add) {
                xxsym_pdb_symbol_record *record;

                if (stats->count == capacity) {
                    size_t new_capacity = capacity ? capacity * 2 : 1024;
                    xxsym_pdb_symbol_record *symbols =
                        (new_capacity > capacity) ? (xxsym_pdb_symbol_record *)xx_mem_realloc_array(stats->symbols, new_capacity, sizeof(xxsym_pdb_symbol_record)) : NULL;

                    if (!symbols) {
                        context->failed = true;
                        xxsym_int_pdb_error(context, "Out of memory");
                        xxsym_pdb_stats_free(stats);
                        return false;
                    }

                    stats->symbols = symbols;
                    capacity = new_capacity;
                }

                record = &stats->symbols[stats->count++];
                record->id = type_index;

                if (is_enum) {
                    record->type = XXSYM_PDB_SYMBOL_TYPE_ENUM;
                } else if (cv_type.udt_kind == XX_MS_PDB_UDT_KIND_CLASS) {
                    record->type = XXSYM_PDB_SYMBOL_TYPE_CLASS;
                } else if (cv_type.udt_kind == XX_MS_PDB_UDT_KIND_UNION) {
                    record->type = XXSYM_PDB_SYMBOL_TYPE_UNION;
                } else if (cv_type.udt_kind == XX_MS_PDB_UDT_KIND_INTERFACE) {
                    record->type = XXSYM_PDB_SYMBOL_TYPE_INTERFACE;
                } else {
                    record->type = XXSYM_PDB_SYMBOL_TYPE_STRUCT;
                }
            }
        }
    }

    if (xxsym_int_pdb_oom(context)) {
        xxsym_int_pdb_error(context, "Out of memory");
        xxsym_pdb_stats_free(stats);
        return false;
    }

    return true;
}

void xxsym_pdb_stats_free(xxsym_pdb_stats *stats)
{
    xx_mem_free(stats->symbols);
    stats->symbols = NULL;
    stats->count = 0;
}

char *xxsym_pdb_symbol_name(xxsym_pdb_context *context, uint32_t id)
{
    /* SYMBOL_RECORD::sName: the name of the record itself, not of its definition */
    xx_ms_pdb_cvtype cv_type = xx_ms_pdb_get_type_by_index(context->pdb, id);
    xx_arena_t arena;
    const char *name;
    size_t length;
    char *result;

    /* Not context->arena: that one holds the element tree a caller may still use */
    xx_arena_init(&arena);

    name = xxsym_int_pdb_fix_tag_name(&arena, cv_type.name ? cv_type.name : "", cv_type.type_index);
    if (arena.failed || xxsym_int_pdb_oom(context)) {
        context->failed = true;
        xx_arena_free(&arena);
        return NULL;
    }

    length = strlen(name);
    result = (char *)xx_mem_alloc(length + 1);

    if (result) {
        memcpy(result, name, length + 1);
    }

    if (!result) {
        context->failed = true;
    }

    xx_arena_free(&arena);

    return result;
}

char *xxsym_pdb_element_text(xxsym_pdb_context *context, uint32_t id, const xxsym_pdb_options *options)
{
    cpdbr_elem elem;
    xx_buf_t text;

    xxsym_pdb_reset_cancel(context);
    elem = xxsym_int_pdb_get_elem(context, id, options, NULL);

    if ((options->fix_offsets == XXSYM_PDB_FO_ALL) || ((options->fix_offsets == XXSYM_PDB_FO_STRUCTSANDUNIONS) && ((elem.udt_kind == 0) || (elem.udt_kind == 2)))) {
        xxsym_int_pdb_elem_fix_offsets(context, &elem);
    }

    xx_buf_init(&text);
    xxsym_int_pdb_elem_info_cpp(context, &elem, options, 0, false, &text, NULL);

    if (!text.data) {
        xx_buf_append_str(&text, "");
    }

    if (text.failed) {
        context->failed = true;
    }
    if (xxsym_int_pdb_oom(context)) {
        xx_buf_free(&text);
        return NULL;
    }

    return text.data;
}

const char *xxsym_version(void) { return XXSYMBOLS_VERSION_STRING; }
