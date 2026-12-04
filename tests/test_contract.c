/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsymbols.h"
#include "xxfclib/threads/xx_threads.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "contract check failed line %d: %s\n", __LINE__, #x); return 1; } } while (0)
static ssize_t discard(xx_io_device *device, const void *data, size_t size)
{ (void)device; (void)data; return (ssize_t)size; }
static void progress(void *user, int stage, uint64_t current, uint64_t total)
{ (void)current; (void)total; if (stage == XXSYM_PDB_STAGE_SYMBOLS) (*(unsigned *)user)++; }
static bool stop(void *user) { (void)user; return true; }
#ifdef XXSYM_TEST_DWARF
static int query_thread(void *user)
{
    xxsym_session *session = (xxsym_session *)user;
    unsigned i;
    for (i = 0; i < 12; i++) {
        xxsym_type_list list;
        char *text;
        if (!xxsym_list_types(session, &list) || !list.count) return 1;
        text = xxsym_type_name(session, list.items[0].id);
        xxsym_type_list_free(&list);
        if (!text) return 1;
        xxsym_free(text);
    }
    return 0;
}
#endif
int main(void)
{
    xxsym_open_options open;
    xxsym_export_options options;
    xxsym_export_result result;
    xxsym_session *session;
    xxsym_probe_info probe;
    xx_io_device device = {0};
    char error[512] = "stale", resolved[4096] = "stale";
    unsigned builds = 0;
    device.write = discard;
    CHECK(!xxsym_probe_file(NULL, &probe, error, sizeof(error)) && error[0]);
    CHECK(!xxsym_probe_file("missing-contract-file", &probe, error, sizeof(error)) && error[0]);
    CHECK(xxsym_probe_file(XXSYM_TEST_DATA "/bom2.pdb", &probe, error, sizeof(error)) && !error[0]);
    xxsym_open_default_options(&open);
    CHECK(!xxsym_open_ex(NULL, &open, resolved, sizeof(resolved), error, sizeof(error)) && error[0] && !resolved[0]);
    CHECK(!xxsym_open_ex("missing-contract-file", &open, NULL, 0, error, sizeof(error)) && error[0]);
    session = xxsym_open_ex(XXSYM_TEST_DATA "/dbg_x64.pdb", &open, resolved, sizeof(resolved), error, sizeof(error));
    CHECK(session && !error[0] && resolved[0]);
    xxsym_set_progress(session, progress, &builds);
    xxsym_export_default_options(XXSYM_EXPORT_CLASSES, XXSYM_FORMAT_PDB, &options);
    CHECK(!strcmp(options.generator_name, "pdbripperc") && !strcmp(options.macro_prefix, "CPDBR"));
    options.auto_pdb_symbols = false;
    CHECK(xxsym_export_to_device(session, &options, &device, &result));
    xxsym_export_result_free(&result); CHECK(builds == 0);
    options.auto_pdb_symbols = true;
    CHECK(xxsym_export_to_device(session, &options, &device, &result));
    xxsym_export_result_free(&result); CHECK(builds == 1);
    CHECK(xxsym_export_to_device(session, &options, &device, &result));
    xxsym_export_result_free(&result); CHECK(builds == 1);
    xxsym_close(session);
#ifdef XXSYM_TEST_DWARF
    {
        xxsym_type_list list;
        xxsym_dwarf_index index = {0};
        xxsym_dwarf_index_options indexing = {0};
        const xx_dwarf *dwarf;
        xx_thread_t *a, *b;
        int ac = -1, bc = -1;
        char *text;
        FILE *input, *copy;
        unsigned char bytes[4096];
        size_t count;
        open.expected_format = XXSYM_FORMAT_DWARF;
        session = xxsym_open_ex(XXSYM_TEST_DWARF, &open, NULL, 0, error, sizeof(error));
        CHECK(session && !error[0]);
        a = xx_thread_create(query_thread, session); b = xx_thread_create(query_thread, session);
        CHECK(a && b && xx_thread_join(a, &ac) && xx_thread_join(b, &bc) && !ac && !bc);
        CHECK(xxsym_list_types(session, &list) && list.count);
        xxsym_export_default_options(XXSYM_EXPORT_COMPILABLE_CPP, XXSYM_FORMAT_DWARF, &options);
        CHECK(!strcmp(options.generator_name, "dwarfripperc") && !strcmp(options.macro_prefix, "XXDW"));
        text = xxsym_element_text(session, list.items[0].id, &options); CHECK(text); xxsym_free(text);
        options.unit_lang = XXSYM_DWARF_CTYPE_CPP;
        CHECK(!xxsym_element_text(session, list.items[0].id, &options));
        options.mode = XXSYM_EXPORT_CLASSES; options.unit_lang = XXSYM_DWARF_CTYPE_C;
        CHECK(!xxsym_element_text(session, list.items[0].id, &options));
        CHECK(!xxsym_export_to_device(session, &options, &device, &result));
        CHECK(result.error_string && strstr(result.error_string, "C++ source units")); xxsym_export_result_free(&result);
        dwarf = xxsym_session_dwarf(session);
        CHECK(xxsym_dwarf_index_build(dwarf, &index, NULL));
        CHECK(index.die_count && index.child_starts && index.child_starts[index.die_count + index.unit_count] == index.die_count);
        CHECK(xxsym_dwarf_unit_language(dwarf, xx_dwarf_get_unit(dwarf, 0)) != 0);
        CHECK(!strcmp(xxsym_dwarf_tag_name(XX_DW_TAG_STRUCTURE_TYPE, error, sizeof(error)), "DW_TAG_structure_type"));
        indexing.cancelled = stop;
        CHECK(!xxsym_dwarf_index_build(dwarf, &index, &indexing) && !index.child_starts && !index.line_programs);
        xxsym_dwarf_index_free(&index);
        xxsym_type_list_free(&list); xxsym_close(session);
        /* Change the container target after opening, keeping a valid loaded model. */
        input = fopen(XXSYM_TEST_DWARF, "rb"); copy = fopen("contract_unknown.o", "wb"); CHECK(input && copy);
        while ((count = fread(bytes, 1, sizeof(bytes), input)) != 0) CHECK(fwrite(bytes, 1, count, copy) == count);
        fclose(input); CHECK(!fclose(copy));
        session = xxsym_open("contract_unknown.o", &open, NULL, 0); CHECK(session);
        copy = fopen("contract_unknown.o", "r+b"); CHECK(copy && !fseek(copy, 18, SEEK_SET));
        CHECK(fputc(0, copy) != EOF && fputc(0, copy) != EOF && !fclose(copy));
        xxsym_export_default_options(XXSYM_EXPORT_CLASSES, XXSYM_FORMAT_DWARF, &options);
        CHECK(!xxsym_export_to_device(session, &options, &device, &result));
        CHECK(result.error_string && strstr(result.error_string, "Unknown Itanium target")); xxsym_export_result_free(&result);
        xxsym_close(session); remove("contract_unknown.o");
    }
#endif
#ifdef XXSYM_TEST_CPP
    {
        xxsym_type_list list;
        size_t i;
        bool rendered = false;
        open.expected_format = XXSYM_FORMAT_DWARF;
        session = xxsym_open(XXSYM_TEST_CPP, &open, NULL, 0); CHECK(session);
        CHECK(xxsym_list_types(session, &list) && list.count);
        xxsym_export_default_options(XXSYM_EXPORT_CLASSES, XXSYM_FORMAT_DWARF, &options);
        options.target_triple = "x86_64-linux-gnu";
        for (i = 0; i < list.count; i++) {
            char *text = xxsym_element_text(session, list.items[i].id, &options);
            if (text) { CHECK(strstr(text, "Native Itanium classes")); rendered = true; xxsym_free(text); }
        }
        CHECK(rendered); xxsym_type_list_free(&list); xxsym_close(session);
    }
#endif
    CHECK(xxsym_dwarf_export_lang_from_string("C++") == XXSYM_DWARF_EXPORT_LANG_CPP);
    CHECK(xxsym_dwarf_export_lang_from_string(NULL) == XXSYM_DWARF_EXPORT_LANG_UNKNOWN);
    puts("CONTRACT PASS diagnostics, format defaults, symbol policy/cache, target failure, preview options, concurrent queries, inspector ownership/cancel");
    return 0;
}
