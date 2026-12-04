/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 *
 * Unit tests of the CPDBRipper core for what the oracle comparison cannot
 * reach: the dependency sort against a literal port of the original loop
 * (and its behaviour where the original never finishes), the recursion
 * bound, and the Qt string helpers.
 *
 *   cpdbr_core_test <tests/data>
 */
#include <stdio.h>
#include <time.h>
#include <stdlib.h>
#include <string.h>

#include "xxsym_pdb_int.h"
#include "xxfclib/fs/xx_fs.h"

static int g_failures = 0;

static void check_failed(const char *file, int line, const char *text)
{
    printf("FAILED %s:%d: %s\n", file, line, text);
    g_failures++;
}

#define CHECK(condition) ((condition) ? (void)0 : check_failed(__FILE__, __LINE__, #condition))

/* ---- dependency sort ------------------------------------------------------------- */

#define MAX_ITEMS 48

typedef struct ref_item {
    uint32_t id;
    uint32_t hash;
    uint32_t type_hashes[MAX_ITEMS];
    size_t type_hash_count;
} ref_item;

static bool ref_contains(const ref_item *item, uint32_t hash)
{
    size_t index;

    for (index = 0; index < item->type_hash_count; index++) {
        if (item->type_hashes[index] == hash) {
            return true;
        }
    }

    return false;
}

/* The loop of QWinPDB::handleExport as it is written there. Returns false
 * when it is still moving after move_limit moves. */
static bool ref_dep_sort(ref_item *items, int count, long move_limit)
{
    long moves = 0;

    for (;;) {
        bool found = false;
        int i;
        int j;

        for (i = 0; i < count; i++) {
            for (j = i + 1; j < count; j++) {
                if (ref_contains(&items[i], items[j].hash) && (items[i].hash != items[j].hash) && (!ref_contains(&items[j], items[i].hash))) {
                    ref_item moved = items[j];

                    memmove(&items[i + 1], &items[i], (size_t)(j - i) * sizeof(ref_item));
                    items[i] = moved;
                    found = true;

                    break;
                }
            }

            if (found) {
                break;
            }
        }

        if (!found) {
            return true;
        }

        if (++moves > move_limit) {
            return false;
        }
    }
}

static uint32_t g_random_state = 12345;

static uint32_t next_random(void)
{
    g_random_state = g_random_state * 1664525u + 1013904223u;

    return g_random_state >> 8;
}

/* acyclic = references only go to later items (plus the self reference every
 * type has), which is what a real PDB gives */
static void run_random_case(int count, int density, bool acyclic, int *terminated, int *rings)
{
    ref_item reference[MAX_ITEMS];
    cpdbr_export_symbol symbols[MAX_ITEMS];
    xx_list_t vectors[MAX_ITEMS];
    bool cycle = true;
    bool reference_done;
    int i;
    int j;

    memset(symbols, 0, sizeof(symbols));

    for (i = 0; i < MAX_ITEMS; i++) {
        xx_list_init(&vectors[i], sizeof(uint32_t), NULL);
    }

    for (i = 0; i < count; i++) {
        reference[i].id = (uint32_t)(1000 + i);
        reference[i].hash = (uint32_t)(i * 2654435761u + 17u);
        reference[i].type_hash_count = 0;
    }

    for (i = 0; i < count; i++) {
        reference[i].type_hashes[reference[i].type_hash_count++] = reference[i].hash;

        for (j = 0; j < count; j++) {
            if ((j != i) && ((!acyclic) || (j > i)) && ((int)(next_random() % 100) < density)) {
                reference[i].type_hashes[reference[i].type_hash_count++] = reference[j].hash;
            }
        }

        if ((next_random() % 4) == 0) {
            /* a name no listed type has */
            reference[i].type_hashes[reference[i].type_hash_count++] = 0xDEAD0000u + (uint32_t)i;
        }
    }

    /* shuffle, so the dependencies point both ways in the list */
    for (i = count - 1; i > 0; i--) {
        ref_item swap;

        j = (int)(next_random() % (uint32_t)(i + 1));
        swap = reference[i];
        reference[i] = reference[j];
        reference[j] = swap;
    }

    for (i = 0; i < count; i++) {
        size_t k;

        for (k = 0; k < reference[i].type_hash_count; k++) {
            CHECK(xx_list_append(&vectors[i], &reference[i].type_hashes[k]));
        }

        vectors[i].count = xx_sort_u32_unique((uint32_t *)vectors[i].data, vectors[i].count);
        symbols[i].id = reference[i].id;
        symbols[i].hash = reference[i].hash;
        symbols[i].type_hashes = (uint32_t *)vectors[i].data;
        symbols[i].type_hash_count = vectors[i].count;
    }

    reference_done = ref_dep_sort(reference, count, 20000);

    CHECK(xxsym_int_pdb_dep_sort(symbols, (size_t)count, &cycle));

    if (reference_done) {
        /* Where the original finishes, the order is its order */
        (*terminated)++;
        CHECK(!cycle);

        for (i = 0; i < count; i++) {
            CHECK(symbols[i].id == reference[i].id);
        }
    } else {
        (*rings)++;
        CHECK(cycle);
    }

    if (acyclic) {
        CHECK(reference_done);
    }

    for (i = 0; i < count; i++) {
        xx_list_cleanup(&vectors[i]);
    }
}

static void test_dep_sort(void)
{
    int terminated = 0;
    int rings = 0;
    int round;

    /* a ring of three: A has a B, B has a C, C has an A */
    {
        uint32_t a[] = {1, 2};
        uint32_t b[] = {2, 3};
        uint32_t c[] = {1, 3};
        cpdbr_export_symbol symbols[3];
        bool cycle = false;

        memset(symbols, 0, sizeof(symbols));
        symbols[0].id = 10; symbols[0].hash = 1; symbols[0].type_hashes = a; symbols[0].type_hash_count = 2;
        symbols[1].id = 11; symbols[1].hash = 2; symbols[1].type_hashes = b; symbols[1].type_hash_count = 2;
        symbols[2].id = 12; symbols[2].hash = 3; symbols[2].type_hashes = c; symbols[2].type_hash_count = 2;

        CHECK(xxsym_int_pdb_dep_sort(symbols, 3, &cycle));
        CHECK(cycle);
        CHECK((symbols[0].id + symbols[1].id + symbols[2].id) == 33);
    }

    /* a ring of two is left alone by the original ("Circle") */
    {
        uint32_t a[] = {1, 2};
        uint32_t b[] = {1, 2};
        cpdbr_export_symbol symbols[2];
        bool cycle = true;

        memset(symbols, 0, sizeof(symbols));
        symbols[0].id = 10; symbols[0].hash = 1; symbols[0].type_hashes = a; symbols[0].type_hash_count = 2;
        symbols[1].id = 11; symbols[1].hash = 2; symbols[1].type_hashes = b; symbols[1].type_hash_count = 2;

        CHECK(xxsym_int_pdb_dep_sort(symbols, 2, &cycle));
        CHECK(!cycle);
        CHECK(symbols[0].id == 10);
    }

    for (round = 0; round < 3000; round++) {
        int count = 2 + (int)(next_random() % (MAX_ITEMS - 2));

        run_random_case(count, 3 + (int)(next_random() % 20), true, &terminated, &rings);
    }

    CHECK(rings == 0);

    for (round = 0; round < 3000; round++) {
        int count = 2 + (int)(next_random() % 14);

        run_random_case(count, 2 + (int)(next_random() % 25), false, &terminated, &rings);
    }

    printf("dep sort: %d cases the original finishes (same order), %d rings (stopped)\n", terminated, rings);
    CHECK(terminated > 3000);
    CHECK(rings > 100);
}

/* ---- Qt helpers ------------------------------------------------------------------ */

static void check_upper(const char *text, const char *expected)
{
    xx_buf_t out;

    xx_buf_init(&out);
    xxsym_int_pdb_qt_to_upper(&out, text);

    if (strcmp(xx_buf_cstr(&out), expected) != 0) {
        printf("FAILED toUpper(%s): got %s, expected %s\n", text, xx_buf_cstr(&out), expected);
        g_failures++;
    }

    xx_buf_free(&out);
}

static void test_qt_helpers(void)
{
    xx_buf_t out;
    uint16_t units[16];
    size_t length;
    const char *trimmed;
    char *base;

    /* QString::toUpper of Qt 5.15 (values read from the PDBRipper console) */
    check_upper("out.name-1", "OUT.NAME-1");
    check_upper("stra\xC3\x9F" "e", "STRASSE");                                       /* sharp s -> SS */
    check_upper("\xC3\xA9t\xC3\xA9", "\xC3\x89T\xC3\x89");                            /* e acute */
    check_upper("\xD0\xB2\xD1\x8B\xD0\xB2\xD0\xBE\xD0\xB4", "\xD0\x92\xD0\xAB\xD0\x92\xD0\x9E\xD0\x94"); /* Cyrillic */
    check_upper("\xCF\x83\xCF\x82", "\xCE\xA3\xCE\xA3");                              /* sigma, final sigma */
    check_upper("\xC5\x89", "\xCA\xBC" "N");                                          /* n preceded by apostrophe */
    check_upper("\xEF\xAC\x81", "FI");                                                /* fi ligature */
    check_upper("\xC7\x86", "\xC7\x84");                                              /* dz with caron digraph */
    check_upper("\xE5\x87\xBA\xE5\x8A\x9B", "\xE5\x87\xBA\xE5\x8A\x9B");              /* CJK: no case */
    check_upper("\xF0\x90\x90\xA8", "\xF0\x90\x90\x80");                              /* Deseret, outside the BMP */
    check_upper("\xE2\xB1\x9F", "\xE2\xB1\x9F");                                      /* U+2C5F: cased since Unicode 14, not in Qt 5.15 */
    check_upper("a\xFF" "b", "A\xFF" "B");                                            /* not UTF-8: bytes kept */

    /* the UTF-16 length is what stringHash loops over */
    CHECK(xxsym_int_pdb_qt_utf16_length("abc") == 3);
    CHECK(xxsym_int_pdb_qt_utf16_length("caf\xC3\xA9") == 4);
    CHECK(xxsym_int_pdb_qt_utf16_length("\xF0\x90\x90\xA8") == 2);
    CHECK(xxsym_int_pdb_qt_utf16_length("\xEF\xBB\xBFx") == 2); /* a BOM the parser left in is a character */
    length = xxsym_int_pdb_qt_utf8_to_utf16("\xF0\x90\x90\xA8z", units);
    CHECK((length == 3) && (units[0] == 0xD801) && (units[1] == 0xDC28) && (units[2] == 'z'));

    CHECK(xxsym_int_pdb_string_hash("") == 0xFFFFFFFFu);
    CHECK(xxsym_int_pdb_string_hash("caf\xC3\xA9") == xxsym_int_pdb_string_hash("caf\xC3")); /* four units: four of the five bytes */
    CHECK(xxsym_int_pdb_string_hash("abc") != xxsym_int_pdb_string_hash("abd"));

    xx_buf_init(&out);
    xxsym_int_pdb_qt_arg(&out, "%1=%2", "NAME");
    CHECK(strcmp(xx_buf_cstr(&out), "NAME=%2") == 0);
    xx_buf_clear(&out);
    xxsym_int_pdb_qt_arg(&out, "E_%1_ONE=%2", "7"); /* the lowest marker is the one inside the name */
    CHECK(strcmp(xx_buf_cstr(&out), "E_7_ONE=%2") == 0);
    xx_buf_clear(&out);
    xxsym_int_pdb_qt_arg(&out, "a%0b%L0c%1", "X");
    CHECK(strcmp(xx_buf_cstr(&out), "aXbXc%1") == 0);
    xx_buf_clear(&out);
    xxsym_int_pdb_qt_arg(&out, "no marker %", "X");
    CHECK(strcmp(xx_buf_cstr(&out), "no marker %") == 0);
    xx_buf_free(&out);

    length = 9;
    trimmed = xxsym_int_pdb_qt_trim(" \t ab c\r\n", &length);
    CHECK((length == 4) && (strncmp(trimmed, "ab c", 4) == 0));
    length = 6;
    trimmed = xxsym_int_pdb_qt_trim("\xC2\xA0x\xE3\x80\x80", &length); /* NBSP and ideographic space */
    CHECK((length == 1) && (trimmed[0] == 'x'));
    length = 2;
    trimmed = xxsym_int_pdb_qt_trim("  ", &length);
    CHECK(length == 0);

    base = xxsym_int_pdb_qt_complete_base_name("dir/sub/a.b.c.h");
    CHECK(base && (strcmp(base, "a.b.c") == 0));
    xxsym_free(base);
    base = xxsym_int_pdb_qt_complete_base_name("noext");
    CHECK(base && (strcmp(base, "noext") == 0));
    xxsym_free(base);
    base = xxsym_int_pdb_qt_complete_base_name(".h");
    CHECK(base && (base[0] == 0));
    xxsym_free(base);

    {
        size_t bytes = 0;

        CHECK(xx_size_mul(1000, 1000, &bytes) && (bytes == 1000000));
        CHECK(!xx_size_mul(((size_t)-1) / 2, 3, &bytes));
        CHECK(xx_mem_alloc_array(((size_t)-1) / 2, 16) == NULL);
    }
}

/* ---- PDBs ------------------------------------------------------------------------- */

static void quiet(void *user, bool is_error, const char *text)
{
    (void)user;
    (void)is_error;
    (void)text;
}

static int count_text(const char *text, const char *what)
{
    int count = 0;
    const char *cursor = text;

    while ((cursor = strstr(cursor, what)) != NULL) {
        count++;
        cursor += strlen(what);
    }

    return count;
}

/* A type nested 5000 deep: the tree stops at CPDBR_MAX_NEST_LEVEL instead of
 * running the stack out */
static void test_nest_chain(const char *data_dir)
{
    char path[1024];
    xxsym_pdb_context *context;
    xxsym_pdb_stats stats;
    xxsym_pdb_options options;

    snprintf(path, sizeof(path), "%s/nest_chain.pdb", data_dir);
    context = xxsym_pdb_open(path, quiet, NULL);
    CHECK(context != NULL);

    if (!context) {
        return;
    }

    xxsym_pdb_default_options(&options);
    options.fix_offsets = XXSYM_PDB_FO_ALL;
    options.add_alignment = true;
    options.show_comments = true;

    CHECK(xxsym_pdb_get_stats(context, &stats));
    CHECK(stats.count == 5001);

    if (stats.count == 5001) {
        /* The last record is S0, the outermost type */
        char *name = xxsym_pdb_symbol_name(context, stats.symbols[stats.count - 1].id);
        char *text = xxsym_pdb_element_text(context, stats.symbols[stats.count - 1].id, &options);
        char *inner = xxsym_pdb_element_text(context, stats.symbols[0].id, &options);

        CHECK(name && (strcmp(name, "S0") == 0));
        CHECK(text != NULL);
        CHECK(inner != NULL);

        if (text) {
            char marker[32];

            /* S0 and the nested N1 .. N<bound> */
            CHECK(count_text(text, "struct ") == (XXSYM_PDB_MAX_NEST_LEVEL + 1));
            snprintf(marker, sizeof(marker), "struct N%d//", XXSYM_PDB_MAX_NEST_LEVEL);
            CHECK(strstr(text, marker) != NULL);
            snprintf(marker, sizeof(marker), "struct N%d//", XXSYM_PDB_MAX_NEST_LEVEL + 1);
            CHECK(strstr(text, marker) == NULL);
        }

        if (inner) {
            /* the innermost type has nothing nested */
            CHECK(count_text(inner, "struct ") == 1);
        }

        xxsym_free(name);
        xxsym_free(text);
        xxsym_free(inner);
    }

    xxsym_pdb_stats_free(&stats);
    xxsym_pdb_close(context);
}

/* cpdbr_set_cancel / xxsym_int_pdb_set_progress (extensions, for the GUI) */
typedef struct cancel_state {
    int calls;
    int cancel_after; /* -1 never */
    int progress_calls;
    int last_stage;
} cancel_state;

static bool cancel_after(void *user)
{
    cancel_state *state = (cancel_state *)user;

    state->calls++;

    return (state->cancel_after >= 0) && (state->calls > state->cancel_after);
}

static void count_progress(void *user, int stage, uint64_t current, uint64_t total)
{
    cancel_state *state = (cancel_state *)user;

    (void)current;
    (void)total;
    state->progress_calls++;
    state->last_stage = stage;
}

static void test_cancel(const char *data_dir)
{
    char path[1024];
    xxsym_pdb_context *context;
    xxsym_pdb_stats stats;
    cancel_state state;

    snprintf(path, sizeof(path), "%s/nest_chain.pdb", data_dir);

    /* not cancelled: loads, lists, reports progress */
    memset(&state, 0, sizeof(state));
    state.cancel_after = -1;
    context = xxsym_pdb_open_ex(path, XXSYM_PDB_OPEN_DEFER_TYPES, NULL, NULL);
    CHECK(context != NULL);

    if (context) {
        xxsym_pdb_set_cancel(context, cancel_after, &state);
        xxsym_pdb_set_progress(context, count_progress, &state);
        CHECK(xxsym_pdb_load_types(context));
        CHECK(xxsym_pdb_get_stats(context, &stats));
        CHECK(stats.count > 0);
        CHECK(state.progress_calls > 0);
        CHECK(!xxsym_pdb_is_cancelled(context));
        xxsym_pdb_stats_free(&stats);
        xxsym_pdb_close(context);
    }

    /* cancelled while the types are listed */
    memset(&state, 0, sizeof(state));
    state.cancel_after = 0;
    context = xxsym_pdb_open_ex(path, 0, NULL, NULL);
    CHECK(context != NULL);

    if (context) {
        xxsym_pdb_set_cancel(context, cancel_after, &state);
        CHECK(!xxsym_pdb_get_stats(context, &stats));
        CHECK(xxsym_pdb_is_cancelled(context));

        /* the next call starts clean: listed, cancelled export, then a full one */
        state.cancel_after = -1;
        CHECK(xxsym_pdb_get_stats(context, &stats));
        CHECK(!xxsym_pdb_is_cancelled(context));

        if (stats.count) {
            xxsym_pdb_options options;
            char out_cpp[1024];
            char out_x[1024];
            char out_x_dir[1024];
            const char *temp = getenv("TEMP");

            /* the exports are big (2.5 GB C++ text, 5001 XNTSV files): into the
             * temp folder, never the working directory */
            if (!temp || !temp[0]) {
                temp = getenv("TMPDIR");
            }
            if (!temp || !temp[0]) {
                temp = ".";
            }
            snprintf(out_cpp, sizeof(out_cpp), "%s/cpdbr_cancel_test_out.h", temp);
            snprintf(out_x, sizeof(out_x), "%s/cpdbr_cancel_test_out_x.h", temp);
            snprintf(out_x_dir, sizeof(out_x_dir), "%s/cpdbr_cancel_test_out_x", temp);

            xxsym_pdb_default_options(&options);
            options.result_file_name = out_cpp;
            state.calls = 0;
            state.cancel_after = 0;
            CHECK(!xxsym_pdb_export(context, &stats, &options));
            CHECK(xxsym_pdb_is_cancelled(context));
            state.cancel_after = -1;
            CHECK(xxsym_pdb_export(context, &stats, &options));
            CHECK(!xxsym_pdb_is_cancelled(context));

            /* every export type reports the export stage */
            options.export_type = XXSYM_PDB_ET_XNTSV;
            options.result_file_name = out_x;
            state.progress_calls = 0;
            state.last_stage = -1;
            xxsym_pdb_set_progress(context, count_progress, &state);
            CHECK(xxsym_pdb_export(context, &stats, &options));
            CHECK(state.progress_calls > 0);
            CHECK(state.last_stage == XXSYM_PDB_STAGE_EXPORT);
            remove(out_cpp);
            remove(out_x);
            xx_fs_remove_tree(out_x_dir); /* XNTSV writes one file per type there */
        }

        xxsym_pdb_stats_free(&stats);
        xxsym_pdb_close(context);
    }
}

/* _NT_SYMBOL_PATH parsing, server aliases and PDB ids (no network) */
static void test_symbol_paths(void)
{
    xxsym_sym_list list;
    xxsym_sym_search search;
    xxsym_pe_codeview codeview;
    char error[512];

    CHECK(strcmp(xxsym_sym_server_url("ms"), XXSYM_PDB_MICROSOFT_SYMBOL_SERVER) == 0);
    CHECK(strcmp(xxsym_sym_server_url("Microsoft"), XXSYM_PDB_MICROSOFT_SYMBOL_SERVER) == 0);
    CHECK(strcmp(xxsym_sym_server_url("MSDL"), XXSYM_PDB_MICROSOFT_SYMBOL_SERVER) == 0);
    CHECK(strcmp(xxsym_sym_server_url("https://example.test/s"), "https://example.test/s") == 0);

    /* folders, srv with caches, symsrv, cache*, a bare URL; blanks and empty entries */
    xxsym_sym_list_init(&list);
    CHECK(xxsym_sym_list_add_path(&list,
                                     " C:\\local ;;srv*C:\\c1*C:\\c2*https://a.test/symbols; symsrv*symsrv.dll*D:\\c3*http://b.test ;"
                                     "srv*\\\\share\\store;cache*E:\\cc;srv*ms;https://c.test/x;srv**https://d.test",
                                     "Z:\\default", error, sizeof(error)));
    /* every cache is searched once; Z:\default is never needed here */
    CHECK(list.path_count == 6);
    CHECK((list.path_count == 6) && (strcmp(list.paths[0], "C:\\local") == 0) && (strcmp(list.paths[1], "C:\\c1") == 0) &&
          (strcmp(list.paths[2], "C:\\c2") == 0) && (strcmp(list.paths[3], "D:\\c3") == 0) && (strcmp(list.paths[4], "\\\\share\\store") == 0) &&
          (strcmp(list.paths[5], "E:\\cc") == 0));
    CHECK(list.server_count == 5);
    if (list.server_count == 5) {
        CHECK(strcmp(list.servers[0], "https://a.test/symbols") == 0);
        CHECK(strcmp(list.server_caches[0], "C:\\c1") == 0);
        CHECK(strcmp(list.servers[1], "http://b.test") == 0);
        CHECK(strcmp(list.server_caches[1], "D:\\c3") == 0);
        CHECK(strcmp(list.servers[2], XXSYM_PDB_MICROSOFT_SYMBOL_SERVER) == 0);
        CHECK(strcmp(list.server_caches[2], "E:\\cc") == 0); /* the cache* before it */
        CHECK(strcmp(list.servers[3], "https://c.test/x") == 0);
        CHECK(strcmp(list.server_caches[3], "E:\\cc") == 0);
        CHECK(strcmp(list.servers[4], "https://d.test") == 0);
        CHECK(strcmp(list.server_caches[4], "E:\\cc") == 0);
    }
    memset(&search, 0, sizeof(search));
    xxsym_sym_list_to_search(&list, &search);
    CHECK((search.symbol_path_count == list.path_count) && (search.server_count == list.server_count));
    xxsym_sym_list_free(&list);

    /* the default cache when nothing else names one */
    xxsym_sym_list_init(&list);
    CHECK(xxsym_sym_list_add_path(&list, "srv*https://e.test", "Z:\\default", error, sizeof(error)));
    CHECK((list.server_count == 1) && list.server_caches[0] && (strcmp(list.server_caches[0], "Z:\\default") == 0));
    CHECK((list.path_count == 1) && (strcmp(list.paths[0], "Z:\\default") == 0));
    CHECK(xxsym_sym_list_add_server(&list, "ms", "Y:\\c", error, sizeof(error)));
    CHECK(!xxsym_sym_list_add_server(&list, "not a url", NULL, error, sizeof(error)));
    CHECK(!xxsym_sym_list_add_path(&list, "symsrv*symsrv.dll", NULL, error, sizeof(error)));
    xxsym_sym_list_free(&list);

    /* PDB ids */
    CHECK(xxsym_pe_codeview_from_id("ntdll.pdb,{66252588-7ae2-DDE3-2804-AF6A7CBFB630},1", &codeview, error, sizeof(error)));
    CHECK(strcmp(codeview.guid, "{66252588-7AE2-DDE3-2804-AF6A7CBFB630}") == 0);
    CHECK(strcmp(codeview.guid_key, "662525887AE2DDE32804AF6A7CBFB630") == 0);
    CHECK((codeview.age == 1) && codeview.valid && (strcmp(codeview.pdb_name, "ntdll.pdb") == 0));
    CHECK(xxsym_pe_codeview_from_id("a.pdb,662525887AE2DDE32804AF6A7CBFB6301A", &codeview, error, sizeof(error)) && (codeview.age == 0x1A));
    CHECK(xxsym_pe_codeview_from_id("a.pdb,662525887AE2DDE32804AF6A7CBFB630,0x10", &codeview, error, sizeof(error)) && (codeview.age == 16));
    CHECK(!xxsym_pe_codeview_from_id("a.pdb,662525887AE2DDE32804AF6A7CBFB630", &codeview, error, sizeof(error))); /* no age */
    CHECK(!xxsym_pe_codeview_from_id("a.pdb,1234,1", &codeview, error, sizeof(error)));
    CHECK(!xxsym_pe_codeview_from_id("dir\\a.pdb,662525887AE2DDE32804AF6A7CBFB630,1", &codeview, error, sizeof(error)));
    CHECK(!xxsym_pe_codeview_from_id(",662525887AE2DDE32804AF6A7CBFB630,1", &codeview, error, sizeof(error)));
    CHECK(!xxsym_pe_codeview_from_id("a.pdb,662525887AE2DDE32804AF6A7CBFB630,x", &codeview, error, sizeof(error)));
}

int main(int argc, char **argv)
{
    test_dep_sort();
    test_qt_helpers();
    test_symbol_paths();

    if (argc > 1) {
        clock_t start = clock();

        test_nest_chain(argv[1]);
        printf("nest_chain: %.1f s\n", (double)(clock() - start) / CLOCKS_PER_SEC);
        start = clock();
        test_cancel(argv[1]);
        printf("cancel: %.1f s\n", (double)(clock() - start) / CLOCKS_PER_SEC);
    } else {
        printf("no data folder given: PDB tests skipped\n");
    }

    if (g_failures) {
        printf("%d check(s) failed\n", g_failures);
        return 1;
    }

    printf("all checks passed\n");

    return 0;
}
