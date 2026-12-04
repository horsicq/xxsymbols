/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 * Round-4 white-box tests. Wraps review.c (which compiles the real debug writer into this executable) and adds:
 *  - R4_STRDUP_FAIL=k: the k-th xx_arena_strdup call made by the debug writer fails the way a failed arena chunk
 *    allocation does (arena->failed = true, NULL result). The real allocator cannot reach the Breakpad public-name
 *    copy on the small fixture because the 256 KiB arena chunk never fills there.
 *  - mode 112: xxsym_pdb_export_tables with the lane allocator failing the Nth allocation. */
#include <stdio.h>
#include <stdlib.h>
#include "xxfclib/memory/xx_arena.h"

static size_t review4_strdup_calls;
static size_t review4_strdup_fail_at;
static size_t review4_strdup_failed;

static char *review4_arena_strdup(xx_arena_t *arena, const char *text)
{
    review4_strdup_calls++;
    if (review4_strdup_fail_at && review4_strdup_calls == review4_strdup_fail_at) {
        review4_strdup_failed++;
        arena->failed = true;
        return NULL;
    }
    return xx_arena_strdup(arena, text);
}

#define xx_arena_strdup review4_arena_strdup
#define main review4_inner_main
#include "review.c"
#undef main
#undef xx_arena_strdup

static void review4_report(void)
{
    fprintf(stderr, "R4_STRDUP calls=%zu fail_at=%zu failed=%zu\n", review4_strdup_calls, review4_strdup_fail_at, review4_strdup_failed);
}

static int review4_tables(int argc, char **argv)
{
    xxsym_pdb_context *context;
    xxsym_pdb_options options;
    ptrdiff_t live;
    size_t nth;
    size_t count;
    size_t injected;
    bool ok;
    bool invalid;
    if (argc != 6) {
        return 3;
    }
    nth = (size_t)_strtoui64(argv[3], NULL, 10);
    oom_test_arm(0);
    live = oom_test_live();
    context = xxsym_pdb_open_ex(argv[1], XXSYM_PDB_OPEN_DEFER_TYPES, message, NULL);
    if (!context) {
        return 3;
    }
    xxsym_pdb_default_options(&options);
    options.result_file_name = argv[4];
    options.extra_tables = XXSYM_PDB_TABLE_FUNCTIONS | XXSYM_PDB_TABLE_GLOBALS | XXSYM_PDB_TABLE_PUBLICS | XXSYM_PDB_TABLE_MODULES;
    oom_test_arm(nth);
    ok = xxsym_pdb_export_tables(context, &options);
    count = oom_test_count();
    injected = oom_test_injected();
    oom_test_arm(0);
    invalid = ok && injected > 0;
    xxsym_pdb_close(context);
    if (oom_test_live() != live) {
        invalid = true;
    }
    fprintf(stderr, "REVIEW_RESULT mode=112 nth=%zu allocations=%zu injected=%zu ok=%d invalid=%d leaked=%td\n",
            nth, count, injected, ok, invalid, oom_test_live() - live);
    return invalid ? 2 : (ok ? 0 : 1);
}

int main(int argc, char **argv)
{
    const char *value = getenv("R4_STRDUP_FAIL");
    if (value) {
        review4_strdup_fail_at = (size_t)_strtoui64(value, NULL, 10);
    }
    atexit(review4_report);
    if (argc >= 3 && atoi(argv[2]) == 112) {
        return review4_tables(argc, argv);
    }
    return review4_inner_main(argc, argv);
}
