/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsymbols.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "session check failed line %d: %s\n", __LINE__, #x); return 1; } } while (0)
static bool cancel(void *user) { return *(bool *)user; }
static ssize_t sink(xx_io_device *device, const void *data, size_t size)
{
    size_t *written = (size_t *)device->priv;
    (void)data; *written += size; return (ssize_t)size;
}
int main(void)
{
    xxsym_open_options open;
    xxsym_export_options options;
    xxsym_export_result result;
    xxsym_session *session;
    xxsym_type_list list;
    xxsym_probe_info probe;
    xx_io_device device = {0};
    size_t written = 0;
    char error[512], resolved[4096];
    char *name, *preview;
    bool cancelled = false;
    const char *path = XXSYM_TEST_DATA "/bom2.pdb";
    CHECK(!strcmp(xxsym_version(), "0.1.0"));
    CHECK(xxsym_probe_file(path, &probe, error, sizeof(error)));
    CHECK(probe.detected_format == XXSYM_FORMAT_PDB && probe.has_pdb_identity);
    xxsym_open_default_options(&open);
    open.pdb_defer_types = true;
    session = xxsym_open(path, &open, resolved, sizeof(resolved));
    CHECK(session && !strcmp(resolved, path));
    CHECK(xxsym_get_format(session) == XXSYM_FORMAT_PDB && xxsym_session_pdb(session));
    CHECK(xxsym_load_types(session));
    CHECK(xxsym_list_types(session, &list) && list.count > 0);
    name = xxsym_type_name(session, list.items[0].id); CHECK(name); xxsym_free(name);
    xxsym_export_default_options(XXSYM_EXPORT_PDB_CPP, XXSYM_FORMAT_PDB, &options);
    preview = xxsym_element_text(session, list.items[0].id, &options); CHECK(preview); xxsym_free(preview);
    options.mode = XXSYM_EXPORT_PDB_JSON;
    device.write = sink; device.priv = &written;
    CHECK(xxsym_export_to_device(session, &options, &device, &result));
    CHECK(result.ok && written > 100 && result.type_count == list.count);
    xxsym_export_result_free(&result);
    xxsym_set_cancel(session, cancel, &cancelled); cancelled = true;
    CHECK(!xxsym_list_types(session, &(xxsym_type_list){0}));
    CHECK(xxsym_is_cancelled(session));
    cancelled = false; xxsym_reset_cancel(session);
    CHECK(!xxsym_is_cancelled(session));
    xxsym_type_list_free(&list); xxsym_close(session);
    xxsym_close(NULL); xxsym_free(NULL);
    open.expected_format = XXSYM_FORMAT_DWARF;
    CHECK(!xxsym_open(path, &open, NULL, 0));
#ifdef XXSYM_TEST_DWARF
    open.expected_format = XXSYM_FORMAT_DWARF;
    session = xxsym_open(XXSYM_TEST_DWARF, &open, NULL, 0);
    CHECK(session && xxsym_session_dwarf(session));
    CHECK(xxsym_list_types(session, &list) && list.count > 0);
    name = xxsym_type_name(session, list.items[0].id); CHECK(name); xxsym_free(name);
    xxsym_export_default_options(XXSYM_EXPORT_COMPILABLE_C, XXSYM_FORMAT_DWARF, &options);
    written = 0;
    CHECK(xxsym_export_to_device(session, &options, &device, &result));
    CHECK(result.ok && result.dwarf_metrics.mapped > 0 && result.dwarf_metrics.pointer_size == 8 && written > 100);
    xxsym_export_result_free(&result);
    options.mode = XXSYM_EXPORT_DWARF_DECL;
    written = 0;
    CHECK(xxsym_export_to_device(session, &options, &device, &result) && written > 100);
    CHECK(result.type_count > 0 && result.function_count > 0 && result.variable_count > 0);
    xxsym_export_result_free(&result);
    {
        const xx_dwarf *dwarf = xxsym_session_dwarf(session);
        size_t size;
        char *text = xxsym_dwarf_export_to_string(dwarf, XXSYM_DWARF_EXPORT_LANG_C, &options.dwarf_decl, NULL, &size);
        CHECK(text && size > 100); xxsym_free(text);
    }
    xxsym_type_list_free(&list); xxsym_close(session);
#endif
    puts("SESSION PASS probe, deferred open, types, name, preview, device export, cancellation, ownership");
    return 0;
}
