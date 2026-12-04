/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_session.h"
#include "xxsym_internal.h"
#include "xxsymbols/xxsym_target.h"
#include "xxfclib/memory/xx_memory.h"
#include "xxfclib/buf/xx_buf.h"
#include "xxfclib/buf/xx_buf_text.h"
#include "xxfclib/formats/xx_format.h"
#include "xxfclib/threads/xx_threads.h"
#include <stdio.h>
#include <string.h>

struct xxsym_session {
    xxsym_format format;
    char *path;
    xxsym_open_options options;
    xxsym_pdb_context *pdb;
    xxsym_pdb_symbol_index *symbols;
    xx_mutex_t *mutex;
    xx_dwarf *dwarf;
    xxsym_dwarf_ctype model;
    xx_pd_struct pd;
    bool model_ready, cancelled;
};
static bool session_cancelled(void *user);
static bool session_observer(const xx_pd_struct *pd, void *user)
{
    xxsym_session *session = (xxsym_session *)user;
    int i;
    if (session->options.progress && pd) {
        for (i = XX_PD_LEVELS - 1; i >= 0; i--) {
            if (pd->records[i].is_busy) {
                session->options.progress(session->options.progress_user, i, pd->records[i].current, pd->records[i].total);
                break;
            }
        }
    }
    return session_cancelled(user);
}
static char *copy_text(const char *text)
{
    size_t size = strlen(text) + 1;
    char *result = (char *)xx_mem_alloc(size);
    if (result) memcpy(result, text, size);
    return result;
}
void xxsym_open_default_options(xxsym_open_options *options)
{
    if (options) memset(options, 0, sizeof(*options));
}
void xxsym_export_default_options(xxsym_export_mode mode, xxsym_format fmt, xxsym_export_options *options)
{
    if (!options) return;
    memset(options, 0, sizeof(*options));
    options->mode = mode;
    if (fmt == XXSYM_FORMAT_PDB) {
        options->generator_name = "pdbripperc";
        options->generator_version = xxsym_pdb_version();
        options->macro_prefix = "CPDBR";
        options->ident_prefix = "cpdbr";
    } else if (fmt == XXSYM_FORMAT_DWARF) {
        options->generator_name = "dwarfripperc";
        options->generator_version = XXFCLIB_VERSION_STRING;
        options->macro_prefix = "XXDW";
        options->ident_prefix = "xxdw";
    }
    options->layout_checks = true;
    options->auto_pdb_symbols = true;
    xxsym_dwarf_export_default_options(&options->dwarf_decl);
}
void xxsym_export_result_free(xxsym_export_result *result)
{
    size_t i;
    if (!result) return;
    for (i = 0; i < result->file_count; i++) xx_mem_free(result->file_names[i]);
    xx_mem_free(result->file_names);
    xx_mem_free(result->languages);
    xx_mem_free(result->error_string);
    memset(result, 0, sizeof(*result));
}
static void set_error(char *error, size_t capacity, const char *text)
{
    if (error && capacity) snprintf(error, capacity, "%s", text);
}
bool xxsym_probe_file(const char *path, xxsym_probe_info *info, char *error, size_t error_size)
{
    xx_io_device *device;
    unsigned char magic[32] = {0};
    size_t count;
    xx_dwarf *dwarf;
    xxsym_pdb_context *pdb;
    const char *type_name;
    char detail[512];
    set_error(error, error_size, "");
    if (info) memset(info, 0, sizeof(*info));
    if (!path || !info) { set_error(error, error_size, "Invalid probe arguments"); return false; }
    device = xx_io_file_open(path, "rb");
    if (!device) { set_error(error, error_size, "Cannot open file"); return false; }
    info->file_size = xx_io_size(device);
    type_name = xx_format_file_type_to_string(xx_format_get_file_type_device(device));
    snprintf(info->file_type, sizeof(info->file_type), "%s", type_name ? type_name : "unknown");
    xx_io_seek64(device, 0, SEEK_SET);
    count = xx_io_read(device, magic, sizeof(magic));
    if (count >= 4 && !memcmp(magic, "BSJB", 4)) {
        info->detected_format = XXSYM_FORMAT_PORTABLE_PDB;
    } else if (count >= 24 && (!memcmp(magic, "Microsoft C/C++ MSF", 18) || !memcmp(magic, "Microsoft C/C++ program", 22))) {
        info->detected_format = XXSYM_FORMAT_PDB;
        pdb = xxsym_pdb_open_ex(path, XXSYM_PDB_OPEN_DEFER_TYPES, NULL, NULL);
        if (pdb) {
            info->has_pdb_identity = xxsym_pdb_get_identity(pdb, &info->pdb_identity);
            xxsym_pdb_close(pdb);
        }
    } else {
        if (count >= 2 && magic[0] == 'M' && magic[1] == 'Z')
            info->has_pe_codeview = xxsym_int_pe_read_codeview_device(device, path, &info->pe_codeview, detail, sizeof(detail));
        dwarf = xxsym_dwarf_open_device(device, false, NULL);
        if (dwarf) {
            info->detected_format = XXSYM_FORMAT_DWARF;
            info->has_dwarf_info = true;
            xxsym_dwarf_get_info(dwarf, &info->dwarf_info);
            info->dwarf_info.producer = NULL;
            info->dwarf_info.display_producer = NULL;
            xx_dwarf_free(dwarf);
        }
    }
    xx_io_close(device);
    return true;
}

xxsym_session *xxsym_open_ex(const char *path, const xxsym_open_options *options, char *resolved_path, size_t resolved_cap,
                            char *error, size_t error_size)
{
    xxsym_session *session;
    xxsym_probe_info probe;
    char detail[512] = "", resolved[4096];
    unsigned flags = 0;
    set_error(error, error_size, "");
    if (resolved_path && resolved_cap) resolved_path[0] = 0;
    if (!path) { set_error(error, error_size, "Invalid path"); return NULL; }
    session = (xxsym_session *)xx_mem_calloc(1, sizeof(*session));
    if (!session) { set_error(error, error_size, "Out of memory"); return NULL; }
    session->mutex = xx_mutex_create();
    if (!session->mutex) { xx_mem_free(session); set_error(error, error_size, "Out of memory"); return NULL; }
    xxsym_dwarf_ctype_init(&session->model);
    session->pd = xx_pd_init();
    if (options) session->options = *options;
    session->format = session->options.expected_format;
    if (session->format == XXSYM_FORMAT_UNKNOWN) {
        if (!xxsym_probe_file(path, &probe, detail, sizeof(detail))) goto failure;
        session->format = probe.detected_format;
    }
    if (session->options.resolve_pe_pdb && xxsym_pe_is_file(path) && session->format != XXSYM_FORMAT_DWARF) {
        xxsym_pe_codeview cv;
        if (!xxsym_pe_read_codeview(path, &cv, detail, sizeof(detail))) goto failure;
        bool found = session->options.symbol_search ?
            xxsym_pe_find_pdb(path, &cv, session->options.symbol_search, session->options.message,
                             session->options.message_user, resolved, sizeof(resolved)) :
            xxsym_pe_resolve_pdb(path, NULL, &cv, NULL, session->options.message,
                                session->options.message_user, resolved, sizeof(resolved));
        if (!found) { snprintf(detail, sizeof(detail), "PDB not found: %s %s age %u", cv.pdb_name, cv.guid, (unsigned)cv.age); goto failure; }
        path = resolved;
        session->format = XXSYM_FORMAT_PDB;
    }
    session->path = copy_text(path);
    if (!session->path) { set_error(detail, sizeof(detail), "Out of memory"); goto failure; }
    if (session->format == XXSYM_FORMAT_PDB) {
        if (session->options.pdb_strict) flags |= XXSYM_PDB_OPEN_STRICT;
        flags |= XXSYM_PDB_OPEN_DEFER_TYPES;
        session->pdb = xxsym_pdb_open_ex(path, flags, session->options.message, session->options.message_user);
        if (!session->pdb) { set_error(detail, sizeof(detail), "Cannot open PDB"); goto failure; }
        xxsym_set_cancel(session, session->options.cancelled, session->options.cancel_user);
        xxsym_set_progress(session, session->options.progress, session->options.progress_user);
        if (!session->options.pdb_defer_types && !xxsym_pdb_load_types(session->pdb)) goto failure;
    } else if (session->format == XXSYM_FORMAT_DWARF) {
        xx_pd_observer previous = xx_pd_set_observer(&session->pd, session_observer, session);
        xx_io_device *device = xx_io_file_open(path, "rb");
        if (!device) set_error(detail, sizeof(detail), "Cannot open file");
        else {
            session->dwarf = xxsym_dwarf_open_device(device, session->options.dwarf_qt_compat, &session->pd);
            xx_io_close(device);
            if (!session->dwarf) set_error(detail, sizeof(detail), "No DWARF debug information");
        }
        (void)xx_pd_set_observer(previous.progress, previous.callback, previous.user_data);
        if (!session->dwarf) goto failure;
    } else goto failure; /* portable PDB uses the file-level debug API */
    if (resolved_path && resolved_cap) {
        if (strlen(path) >= resolved_cap) { set_error(detail, sizeof(detail), "Resolved path buffer too small"); goto failure; }
        memcpy(resolved_path, path, strlen(path) + 1);
    }
    return session;
failure:
    set_error(error, error_size, detail[0] ? detail : "Cannot open symbol session");
    xxsym_close(session);
    return NULL;
}
xxsym_session *xxsym_open(const char *path, const xxsym_open_options *options, char *resolved_path, size_t resolved_cap)
{
    return xxsym_open_ex(path, options, resolved_path, resolved_cap, NULL, 0);
}
void xxsym_close(xxsym_session *session)
{
    if (!session) return;
    xxsym_pdb_symbol_index_free(session->symbols);
    xxsym_pdb_close(session->pdb);
    xx_dwarf_free(session->dwarf);
    xxsym_dwarf_ctype_free(&session->model);
    xx_mutex_destroy(session->mutex);
    xx_mem_free(session->path);
    xx_mem_free(session);
}
xxsym_format xxsym_get_format(const xxsym_session *session) { return session ? session->format : XXSYM_FORMAT_UNKNOWN; }
const char *xxsym_get_path(const xxsym_session *session) { return session ? session->path : NULL; }
xxsym_pdb_context *xxsym_session_pdb(xxsym_session *session) { return session ? session->pdb : NULL; }
const xx_dwarf *xxsym_session_dwarf(const xxsym_session *session) { return session ? session->dwarf : NULL; }
bool xxsym_load_types(xxsym_session *session) { return session && (session->pdb ? xxsym_pdb_load_types(session->pdb) : session->dwarf != NULL); }
void xxsym_set_cancel(xxsym_session *session, xxsym_cancel_fn fn, void *user)
{
    if (!session) return;
    session->options.cancelled = fn; session->options.cancel_user = user;
    if (session->pdb) xxsym_pdb_set_cancel(session->pdb, fn, user);
}
void xxsym_set_progress(xxsym_session *session, xxsym_progress_fn fn, void *user)
{
    if (!session) return;
    session->options.progress = fn; session->options.progress_user = user;
    if (session->pdb) xxsym_pdb_set_progress(session->pdb, fn, user);
}
bool xxsym_is_cancelled(const xxsym_session *session)
{
    return session && (session->pdb ? xxsym_pdb_is_cancelled(session->pdb) : session->cancelled);
}
void xxsym_reset_cancel(xxsym_session *session)
{
    if (!session) return;
    session->cancelled = false;
    session->pd = xx_pd_init();
    if (session->pdb) xxsym_pdb_reset_cancel(session->pdb);
}
static bool session_cancelled(void *user)
{
    xxsym_session *s = (xxsym_session *)user;
    if (s->options.cancelled && s->options.cancelled(s->options.cancel_user)) s->cancelled = true;
    return s->cancelled;
}
static void session_progress(void *user, int stage, uint64_t current, uint64_t total)
{
    xxsym_session *s = (xxsym_session *)user;
    if (s->options.progress) s->options.progress(s->options.progress_user, stage, current, total);
}
static void session_report(void *user, const char *text)
{
    xxsym_session *s = (xxsym_session *)user;
    if (s->options.message) s->options.message(s->options.message_user, false, text);
}
static xxsym_type_kind type_kind(xxsym_ctype_kind kind)
{
    switch (kind) {
        case XXSYM_CTYPE_STRUCT: return XXSYM_TYPE_STRUCT;
        case XXSYM_CTYPE_INTERFACE: return XXSYM_TYPE_INTERFACE;
        case XXSYM_CTYPE_CLASS: return XXSYM_TYPE_CLASS;
        case XXSYM_CTYPE_UNION: return XXSYM_TYPE_UNION;
        case XXSYM_CTYPE_ENUM: return XXSYM_TYPE_ENUM;
        default: return XXSYM_TYPE_UNKNOWN;
    }
}
static bool ensure_model(xxsym_session *s)
{
    if (!s->model_ready) {
        if (session_cancelled(s) || !xxsym_dwarf_ctype_build(s->dwarf, NULL, &s->model)) return false;
        s->model_ready = true;
    }
    return true;
}
static bool xxsym_list_types_locked(xxsym_session *session, xxsym_type_list *out)
{
    size_t i, count;
    xxsym_pdb_stats stats = {0};
    if (!out || !session) return false;
    memset(out, 0, sizeof(*out));
    if (session->pdb) {
        if (!xxsym_pdb_get_stats(session->pdb, &stats)) return false;
        count = stats.count;
    } else {
        if (!ensure_model(session)) return false;
        count = session->model.root_count;
    }
    out->items = count ? (xxsym_type_entry *)xx_mem_calloc(count, sizeof(*out->items)) : NULL;
    if (count && !out->items) { xxsym_pdb_stats_free(&stats); return false; }
    for (i = 0; i < count; i++) {
        if (session->pdb) {
            out->items[i].id = stats.symbols[i].id;
            out->items[i].kind = (xxsym_type_kind)stats.symbols[i].type;
        } else {
            xxsym_ctype_type type = xxsym_ctype_get(&session->model.db, session->model.roots[i]);
            out->items[i].id = type.id;
            out->items[i].kind = type_kind(type.kind);
        }
    }
    out->count = count;
    xxsym_pdb_stats_free(&stats);
    return true;
}
bool xxsym_list_types(xxsym_session *session, xxsym_type_list *out)
{
    bool result;
    if (!session) return false;
    xx_mutex_lock(session->mutex);
    result = xxsym_list_types_locked(session, out);
    xx_mutex_unlock(session->mutex);
    return result;
}

void xxsym_type_list_free(xxsym_type_list *list)
{
    if (!list) return;
    xx_mem_free(list->items); memset(list, 0, sizeof(*list));
}
static char *xxsym_type_name_locked(xxsym_session *session, uint64_t id)
{
    const xxsym_ctype_type *type;
    if (!session || id > UINT32_MAX) return NULL;
    if (session->pdb) return xxsym_pdb_symbol_name(session->pdb, (uint32_t)id);
    if (!ensure_model(session)) return NULL;
    type = xxsym_ctype_find(&session->model.db, (uint32_t)id);
    return type ? copy_text(type->name ? type->name : "") : NULL;
}
char * xxsym_type_name(xxsym_session *session, uint64_t id)
{
    char * result;
    if (!session) return NULL;
    xx_mutex_lock(session->mutex);
    result = xxsym_type_name_locked(session, id);
    xx_mutex_unlock(session->mutex);
    return result;
}

static void pdb_options(const xxsym_export_options *in, xxsym_pdb_options *out)
{
    xxsym_pdb_default_options(out);
    out->export_type = in->mode == XXSYM_EXPORT_COMPILABLE_C ? XXSYM_PDB_ET_COMPILABLE_C :
                       in->mode == XXSYM_EXPORT_COMPILABLE_CPP ? XXSYM_PDB_ET_COMPILABLE_CPP :
                       in->mode == XXSYM_EXPORT_CLASSES ? XXSYM_PDB_ET_CLASSES :
                       in->mode == XXSYM_EXPORT_PDB_XNTSV ? XXSYM_PDB_ET_XNTSV :
                       in->mode == XXSYM_EXPORT_PDB_JSON ? XXSYM_PDB_ET_JSON : XXSYM_PDB_ET_CPLUSPLUS;
    out->show_comments = in->pdb_show_comments; out->fix_types = in->pdb_fix_types;
    out->add_alignment = in->pdb_add_alignment; out->fix_offsets = in->pdb_fix_offsets;
    out->sort_type = in->pdb_sort_type; out->extra_tables = in->pdb_extra_tables;
    out->layout_checks = in->layout_checks; out->result_file_name = in->output_path;
    out->symbols = in->pdb_symbols_override;
    out->no_auto_symbols = !in->auto_pdb_symbols;
    if (in->pdb_annotate) out->annotate = in->pdb_symbols_override;
    out->generator_name = in->generator_name; out->generator_version = in->generator_version;
    out->guard = in->guard; out->macro_prefix = in->macro_prefix; out->ident_prefix = in->ident_prefix;
}
static ssize_t buffer_write(xx_io_device *device, const void *data, size_t size)
{
    xx_buf_t *buffer = (xx_buf_t *)device->priv;
    xx_buf_append(buffer, data, size);
    return buffer->failed ? -1 : (ssize_t)size;
}
static char *xxsym_element_text_locked(xxsym_session *session, uint64_t id, const xxsym_export_options *options)
{
    xxsym_export_options defaults;
    xxsym_ctype_header_options writer;
    xxsym_dwarf_ctype_options adapter = {0};
    xxsym_dwarf_ctype model;
    xxsym_pdb_options pdb;
    xx_buf_t buffer;
    xx_io_device device = {0};
    const xxsym_ctype_type *type;
    uint32_t type_id = (uint32_t)id;
    char *result = NULL;
    if (!session || id > UINT32_MAX) return NULL;
    if (!options) { xxsym_export_default_options(XXSYM_EXPORT_COMPILABLE_C, session->format, &defaults); options = &defaults; }
    if (session->pdb) { pdb_options(options, &pdb); return xxsym_pdb_element_text(session->pdb, type_id, &pdb); }
    if (options->mode > XXSYM_EXPORT_CLASSES || options->unit_lang > XXSYM_DWARF_CTYPE_CPP) return NULL;
    if (options->mode == XXSYM_EXPORT_CLASSES && options->unit_lang == XXSYM_DWARF_CTYPE_C) return NULL;
    adapter.language = options->mode == XXSYM_EXPORT_CLASSES ? XXSYM_DWARF_CTYPE_CPP : options->unit_lang;
    adapter.native_classes = options->mode == XXSYM_EXPORT_CLASSES;
    xxsym_dwarf_header_default_options(options->mode == XXSYM_EXPORT_CLASSES ? XXSYM_CTYPE_LANGUAGE_CLASSES :
        options->mode == XXSYM_EXPORT_COMPILABLE_C ? XXSYM_CTYPE_LANGUAGE_C : XXSYM_CTYPE_LANGUAGE_CPP, &writer);
    writer.target_triple = options->target_triple ? options->target_triple : xxsym_target_detect_file(session->path);
    if (adapter.native_classes && !writer.target_triple) return NULL;
    xxsym_dwarf_ctype_init(&model);
    xx_buf_init(&buffer);
    if (!xxsym_dwarf_ctype_build(session->dwarf, &adapter, &model)) goto cleanup;
    type = xxsym_ctype_find(&model.db, type_id);
    if (!type || !type->is_valid) goto cleanup;
    device.write = buffer_write; device.priv = &buffer;
    writer.pointer_size = model.pointer_size; writer.big_endian = model.big_endian;
    writer.layout_checks = options->layout_checks;
    if (options->generator_name) writer.generator_name = options->generator_name;
    if (options->generator_version) writer.generator_version = options->generator_version;
    if (options->guard) writer.guard = options->guard;
    if (options->macro_prefix) writer.names.macro_prefix = options->macro_prefix;
    if (options->ident_prefix) writer.names.ident_prefix = options->ident_prefix;
    writer.cancelled = session_cancelled; writer.progress = session_progress; writer.report = session_report; writer.callback_user = session;
    if (xxsym_ctype_write_header(&model.db, &device, &type_id, 1, &writer)) result = copy_text(xx_buf_cstr(&buffer));
cleanup:
    xx_buf_free(&buffer); xxsym_dwarf_ctype_free(&model); return result;
}
char * xxsym_element_text(xxsym_session *session, uint64_t id, const xxsym_export_options *options)
{
    char * result;
    if (!session) return NULL;
    xx_mutex_lock(session->mutex);
    result = xxsym_element_text_locked(session, id, options);
    xx_mutex_unlock(session->mutex);
    return result;
}


static bool fail_result(xxsym_export_result *result, const char *message)
{
    result->error_string = copy_text(message); return false;
}
static bool export_impl(xxsym_session *session, const xxsym_export_options *options, xx_io_device *device, xxsym_export_result *result)
{
    xxsym_pdb_stats stats = {0};
    xxsym_pdb_options pdb;
    bool ok;
    if (!session || !options || !result) return false;
    memset(result, 0, sizeof(*result));
    if (options->mode < XXSYM_EXPORT_COMPILABLE_C || options->mode > XXSYM_EXPORT_DWARF_DECL)
        return fail_result(result, "Unknown export mode");
    xxsym_reset_cancel(session);
    if (session_cancelled(session)) return fail_result(result, "Cancelled");
    if (session->pdb) {
        if (options->mode == XXSYM_EXPORT_DWARF_DECL) return fail_result(result, "DWARF export requires DWARF input");
        pdb_options(options, &pdb);
        if (options->auto_pdb_symbols && !pdb.symbols && (options->pdb_annotate || options->mode == XXSYM_EXPORT_CLASSES)) {
            if (!session->symbols) {
                session_progress(session, XXSYM_PDB_STAGE_SYMBOLS, 0, 0);
                session->symbols = xxsym_pdb_symbol_index_build(session->pdb);
            }
            if (!session->symbols) return fail_result(result, "Cannot build symbol index");
            pdb.symbols = session->symbols;
            if (options->pdb_annotate) pdb.annotate = session->symbols;
        }
        if (!xxsym_pdb_get_stats(session->pdb, &stats)) { return fail_result(result, "Cannot list PDB types"); }
        result->type_count = stats.count;
        ok = device ? xxsym_pdb_export_to_device(session->pdb, &stats, &pdb, device) : xxsym_pdb_export(session->pdb, &stats, &pdb);
        xxsym_pdb_stats_free(&stats);
    } else if (options->mode == XXSYM_EXPORT_DWARF_DECL) {
        xxsym_dwarf_export_result_t output;
        xxsym_dwarf_export_result_init(&output);
        if (device) {
            uint64_t counts[3];
            xxsym_dwarf_export_lang_t lang = options->dwarf_decl.langForced;
            if (lang == XXSYM_DWARF_EXPORT_LANG_UNKNOWN) {
                if (xxsym_dwarf_export_get_languages(session->dwarf, &lang, 1, &session->pd) != 1)
                    return fail_result(result, "Select one language for device export");
            }
            ok = xxsym_int_dwarf_export_device_counts(session->dwarf, lang, &options->dwarf_decl, device, &session->pd, counts);
            result->type_count = counts[0];
            result->function_count = counts[1];
            result->variable_count = counts[2];
        } else {
            ok = xxsym_dwarf_export_to_files(session->dwarf, options->output_path, &options->dwarf_decl, &output, &session->pd);
            result->file_names = output.listFileNames; result->file_count = output.fileNameCount;
            result->languages = output.listLanguages; result->language_count = output.languageCount;
            result->type_count = output.nNumberOfTypes; result->function_count = output.nNumberOfFunctions;
            result->variable_count = output.nNumberOfVariables; result->error_string = output.sErrorString;
        }
    } else if (options->mode <= XXSYM_EXPORT_CLASSES) {
        xxsym_dwarf_ctype model;
        xxsym_dwarf_ctype_options adapter = {0};
        xxsym_ctype_header_options writer;
        if (options->unit_lang > XXSYM_DWARF_CTYPE_CPP) return fail_result(result, "Unknown unit language");
        if (options->mode == XXSYM_EXPORT_CLASSES && options->unit_lang == XXSYM_DWARF_CTYPE_C)
            return fail_result(result, "--classes requires C++ source units (--lang cpp)");
        if (options->mode == XXSYM_EXPORT_CLASSES && !options->target_triple && !xxsym_target_detect_file(session->path))
            return fail_result(result, "Unknown Itanium target; supply --target <triple>");
        xxsym_dwarf_ctype_init(&model);
        adapter.language = options->mode == XXSYM_EXPORT_CLASSES ? XXSYM_DWARF_CTYPE_CPP : options->unit_lang;
        adapter.native_classes = options->mode == XXSYM_EXPORT_CLASSES;
        if (!xxsym_dwarf_prepare_header(session->dwarf, &adapter, &model, &result->dwarf_metrics)) {
            fail_result(result, model.error ? model.error : "Cannot build type model");
            xxsym_dwarf_ctype_free(&model); return false;
        }
        result->empty_selection = result->dwarf_metrics.mapped == 0;
        result->type_count = result->dwarf_metrics.roots;
        if (result->empty_selection) { xxsym_dwarf_ctype_free(&model); return fail_result(result, "no DWARF types in selected units"); }
        xxsym_dwarf_header_default_options(options->mode == XXSYM_EXPORT_CLASSES ? XXSYM_CTYPE_LANGUAGE_CLASSES :
            options->mode == XXSYM_EXPORT_COMPILABLE_CPP ? XXSYM_CTYPE_LANGUAGE_CPP : XXSYM_CTYPE_LANGUAGE_C, &writer);
        writer.layout_checks = options->layout_checks;
        writer.target_triple = options->target_triple ? options->target_triple : xxsym_target_detect_file(session->path);
        if (options->generator_name) writer.generator_name = options->generator_name;
        if (options->generator_version) writer.generator_version = options->generator_version;
        if (options->guard) writer.guard = options->guard;
        if (options->macro_prefix) writer.names.macro_prefix = options->macro_prefix;
        if (options->ident_prefix) writer.names.ident_prefix = options->ident_prefix;
        writer.cancelled = session_cancelled; writer.progress = session_progress; writer.report = session_report; writer.callback_user = session;
        if (!device) {
            xx_io_device *file = options->output_path ? xx_io_file_open(options->output_path, "wb") : NULL;
            ok = file && xxsym_dwarf_write_header(&model, file, &writer);
            if (file && xx_io_close(file)) ok = false;
        } else ok = xxsym_dwarf_write_header(&model, device, &writer);
        xxsym_dwarf_ctype_free(&model);
    } else return fail_result(result, "PDB export requires PDB input");
    if (ok && !device && !result->file_count && options->output_path) {
        result->file_names = (char **)xx_mem_calloc(1, sizeof(char *));
        if (!result->file_names || !(result->file_names[0] = copy_text(options->output_path))) ok = false;
        else result->file_count = 1;
    }
    result->ok = ok;
    if (!ok && !result->error_string) fail_result(result, xxsym_is_cancelled(session) ? "Cancelled" : "Export failed");
    return ok;
}
static bool export_internal(xxsym_session *session, const xxsym_export_options *options, xx_io_device *device, xxsym_export_result *result)
{
    xx_pd_observer previous;
    bool ok;
    if (!session) return false;
    xx_mutex_lock(session->mutex);
    previous = xx_pd_set_observer(&session->pd, session_observer, session);
    ok = export_impl(session, options, device, result);
    (void)xx_pd_set_observer(previous.progress, previous.callback, previous.user_data);
    xx_mutex_unlock(session->mutex);
    return ok;
}
bool xxsym_export(xxsym_session *session, const xxsym_export_options *options, xxsym_export_result *result)
{
    return export_internal(session, options, NULL, result);
}
bool xxsym_export_to_device(xxsym_session *session, const xxsym_export_options *options, xx_io_device *device, xxsym_export_result *result)
{
    if (!device) return false;
    return export_internal(session, options, device, result);
}
