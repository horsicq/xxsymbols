/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 * Exercise the real private reader paths with the lane allocator. */
#define XXFC_STATIC
#include <windows.h>
#include <stdio.h>
#include "review2_aliases.h"
/* Full paths come from tests/oom/CMakeLists.txt (the xxfclib and xxsymbols source folders). */
#include OOM_PDB_SOURCE
#include OOM_PDB_SRCS_SOURCE
#include OOM_PDB_SYMS_SOURCE
#include OOM_PDB_ELEM_SOURCE

__declspec(dllimport) void oom_test_arm(size_t nth);
__declspec(dllimport) size_t oom_test_count(void);
__declspec(dllimport) size_t oom_test_injected(void);
__declspec(dllimport) ptrdiff_t oom_test_live(void);

int main(int argc, char **argv)
{
    int mode;
    size_t nth, count, injected;
    ptrdiff_t live;
    bool ok = false, invalid = false;
    xx_io_device *device;
    xx_ms_pdb *pdb;
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    if (argc != 4) return 3;
    mode = atoi(argv[2]);
    nth = (size_t)_strtoui64(argv[3], NULL, 10);
    oom_test_arm(0);
    live = oom_test_live();
    device = xx_io_file_open(argv[1], "rb");
    pdb = xx_ms_pdb_open(device, NULL);
    if (!pdb) return 3;
    if (mode == 1 || mode == 2) {
        xx_arena_t arena;
        xx_ms_pdb_env_pair var = {"V", "%fnbksl(path/to/file)%"};
        char *value;
        xx_arena_init_ex(&arena, 8);
        oom_test_arm(nth);
        value = srcs_expand_srcsrv(&arena, mode == 1 ? "%V%" : "%fnvar(V)%", &var, 1, NULL, 0, "", 0);
        ok = value != NULL && !arena.failed;
        invalid = ok && strcmp(value, "path\\to\\file") != 0;
        xx_arena_free(&arena);
    } else if (mode == 3) {
        syms_temp_proc proc = {0};
        xx_arena_t arena;
        proc.locals_buf = xx_mem_calloc(2, sizeof(*proc.locals_buf));
        proc.locals_count = 2;
        for (size_t i = 0; i < 2; i++) {
            proc.locals_buf[i].ranges_buf = xx_mem_calloc(1, sizeof(xx_ms_pdb_def_range));
            proc.locals_buf[i].ranges_count = 1;
        }
        xx_arena_init_ex(&arena, 8);
        oom_test_arm(nth);
        syms_finalize_proc(&arena, &proc);
        ok = !arena.failed;
        xx_arena_free(&arena);
    } else if (mode == 4) {
        xx_ms_pdb_compile_info info = {0};
        oom_test_arm(nth);
        ok = xx_ms_pdb_get_module_compile_info(pdb, 0, &info);
        invalid = (ok && xx_ms_pdb_oom(pdb)) || (!ok && info.internal_ != NULL);
        xx_ms_pdb_compile_info_free(&info);
    } else if (mode == 5 || mode == 6) {
        xx_ms_pdb_type_record_list list = {0};
        oom_test_arm(nth);
        ok = mode == 5 ? xx_ms_pdb_get_types(pdb, -1, &list) : xx_ms_pdb_get_ids(pdb, -1, &list);
        invalid = (ok && xx_ms_pdb_oom(pdb)) || (!ok && (list.items || list.count));
        xx_ms_pdb_type_record_list_free(&list);
    } else if (mode == 7) {
        xx_ms_pdb_id_record id;
        oom_test_arm(nth);
        ok = xx_ms_pdb_get_id_by_index(pdb, 0x1001, &id);
        invalid = (ok && xx_ms_pdb_oom(pdb)) || (!ok && id.is_valid);
    } else if (mode == 8 || mode == 9) {
        xxsym_pdb_context *context = xxsym_pdb_open_ex(argv[1], XXSYM_PDB_OPEN_DEFER_TYPES, NULL, NULL);
        if (!context) return 3;
        oom_test_arm(nth);
        load_proc_names(context);
        ok = !xxsym_int_pdb_oom(context);
        count = oom_test_count();
        injected = oom_test_injected();
        oom_test_arm(0);
        if (!ok) {
            xxsym_pdb_reset_cancel(context);
            invalid = context->proc_names_loaded && !xxsym_int_pdb_oom(context);
        }
        xxsym_pdb_close(context);
        goto cleanup;
    } else if (mode == 10) {
        xx_ms_pdb_addr_map *map;
        oom_test_arm(nth);
        map = xx_ms_pdb_addr_map_open(pdb);
        ok = map != NULL;
        invalid = ok && xx_ms_pdb_oom(pdb);
        xx_ms_pdb_addr_map_close(map);
    }
    count = oom_test_count();
    injected = oom_test_injected();
cleanup:
    oom_test_arm(0);
    xx_ms_pdb_close(pdb);
    xx_io_close(device);
    if (oom_test_live() != live) invalid = true;
    fprintf(stderr, "ROUND2 mode=%d nth=%zu allocations=%zu injected=%zu ok=%d invalid=%d leaked=%td\n",
            mode, nth, count, injected, ok, invalid, oom_test_live() - live);
    return invalid ? 2 : (ok ? 0 : 1);
}
