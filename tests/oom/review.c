/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 * White-box tests use the real debug writer implementation and allocator hook. */
#include <windows.h>
#include "xxsym_pdb_debug.c" /* src/pdb is on the include path */
__declspec(dllimport) void oom_test_arm(size_t nth);
__declspec(dllimport) size_t oom_test_count(void);
__declspec(dllimport) size_t oom_test_injected(void);
__declspec(dllimport) ptrdiff_t oom_test_live(void);
static bool cancel_now(void *user) { (void)user; return true; }
static void message(void *user, bool error, const char *text)
{
    (void)user; (void)error;
    fprintf(stderr, "MESSAGE %s\n", text);
}
int main(int argc, char **argv)
{
    xxsym_pdb_context *context;
    xx_io_device *device;
    xxsym_pdb_debug_options options;
    ptrdiff_t live;
    size_t nth, count, injected;
    bool ok = false, invalid = false;
    int mode;
    uint64_t rvas[] = {0x1000, 0x1020, 0x1100};
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
    if (argc != 6) return 3;
    mode = atoi(argv[2]); nth = (size_t)_strtoui64(argv[3], NULL, 10);
    oom_test_arm(0); live = oom_test_live();
    context = xxsym_pdb_open_ex(argv[1], XXSYM_PDB_OPEN_DEFER_TYPES, message, NULL);
    device = mode == 106 || mode == 107 ? NULL : xx_io_file_open(argv[4], "wb");
    if (!context || (!device && mode != 106 && mode != 107)) return 3;
    if (mode >= 100 && !xxsym_pdb_load_types(context)) return 3;
    xxsym_pdb_debug_default_options(&options);
    options.json = atoi(argv[5]) != 0;
    options.rvas = rvas; options.rva_count = sizeof(rvas)/sizeof(rvas[0]);
    oom_test_arm(nth);
    if (mode >= 1 && mode <= 11) {
        ok = xxsym_pdb_debug_write(context, (xxsym_pdb_debug_mode)mode, &options, device);
    } else if (mode == 20) {
        xxsym_pdb_tables tables = {0};
        ok = xxsym_pdb_get_tables(context, 15, false, &tables);
        invalid = (ok && (context->failed || xx_ms_pdb_oom(context->pdb))) || (!ok && oom_test_injected() && !context->failed);
        xxsym_pdb_tables_free(&tables);
    } else if (mode == 21) {
        xxsym_pdb_identity identity;
        ok = xxsym_pdb_get_identity(context, &identity);
        invalid = ok && xx_ms_pdb_oom(context->pdb);
    } else if (mode == 22) {
        xx_ms_pdb_module_list list = {0};
        ok = xx_ms_pdb_get_modules(context->pdb, &list);
        invalid = ok && xx_ms_pdb_oom(context->pdb);
        xx_ms_pdb_module_list_free(&list);
    } else if (mode == 23) {
        xx_ms_pdb_section_header_list list = {0};
        ok = xx_ms_pdb_get_section_headers(context->pdb, &list);
        invalid = ok && xx_ms_pdb_oom(context->pdb);
        xx_ms_pdb_section_header_list_free(&list);
    } else if (mode == 24) {
        xx_ms_pdb_symbol_list list = {0};
        ok = xx_ms_pdb_get_symbols(context->pdb, -1, &list);
        invalid = oom_test_injected() && !xx_ms_pdb_oom(context->pdb);
        xx_ms_pdb_symbol_list_free(&list);
    } else if (mode == 25) {
        xx_ms_pdb_section_contrib_list list = {0};
        ok = xx_ms_pdb_get_section_contribs(context->pdb, -1, &list);
        invalid = oom_test_injected() && !xx_ms_pdb_oom(context->pdb);
        xx_ms_pdb_section_contrib_list_free(&list);
    } else if (mode == 26) {
        xx_ms_pdb_stream_list list = {0};
        ok = xx_ms_pdb_get_streams(context->pdb, &list);
        invalid = ok && xx_ms_pdb_oom(context->pdb);
        xx_ms_pdb_stream_list_free(&list);
    } else if (mode == 27) {
        xx_ms_pdb_stream_list list = {0};
        ok = xx_ms_pdb_get_named_streams(context->pdb, &list);
        invalid = ok && xx_ms_pdb_oom(context->pdb);
        xx_ms_pdb_stream_list_free(&list);
    } else if (mode == 28) {
        xx_ms_pdb_u32_list list = {0};
        ok = xx_ms_pdb_get_id_list(context->pdb, 0x1000, &list);
        invalid = ok && xx_ms_pdb_oom(context->pdb);
        xx_ms_pdb_u32_list_free(&list);
    } else if (mode == 29) {
        xx_ms_pdb_cvtype type;
        ok = xx_ms_pdb_load_types(context->pdb);
        type = xx_ms_pdb_get_type_by_index(context->pdb, 0x1000);
        invalid = !ok && type.is_valid;
    } else if (mode == 100) {
        xxsym_pdb_symbol_index *idx = xxsym_pdb_symbol_index_build(context);
        ok = idx != NULL;
        invalid = idx && (idx->arena.failed || xx_ms_pdb_oom(context->pdb));
        xxsym_pdb_symbol_index_free(idx);
    } else if (mode == 101) {
        cpdbr_rtype type;
        uint32_t id, chosen = 0;
        oom_test_arm(0);
        for (id = xx_ms_pdb_get_type_index_begin(context->pdb); id < xx_ms_pdb_get_type_index_end(context->pdb); id++) {
            xx_ms_pdb_cvtype cv = xx_ms_pdb_get_type_by_index(context->pdb, id);
            if (cv.kind == XX_MS_PDB_LF_PROCEDURE || cv.kind == XX_MS_PDB_LF_MFUNCTION) { chosen = id; break; }
        }
        if (!chosen) return 3;
        xx_arena_free(&context->arena);
        xx_arena_init_ex(&context->arena, 8);
        oom_test_arm(nth);
        type = xxsym_int_pdb_get_rtype(context, chosen, false);
        invalid = context->arena.failed && !context->failed;
        ok = !context->failed;
        (void)type;
    } else if (mode == 102 || mode == 103) {
        xxsym_pdb_stats stats = {0};
        xxsym_pdb_options opts;
        xxsym_pdb_default_options(&opts);
        opts.result_file_name = mode == 103 ? NULL : "";
        ok = xxsym_pdb_export_to_device(context, &stats, &opts, device);
    } else if (mode == 104) {
        uint32_t id, chosen = 0;
        char *name;
        oom_test_arm(0);
        for (id = xx_ms_pdb_get_type_index_begin(context->pdb); id < xx_ms_pdb_get_type_index_end(context->pdb); id++) {
            xx_ms_pdb_cvtype cv = xx_ms_pdb_get_type_by_index(context->pdb, id);
            if (cv.name && (strstr(cv.name, "<unnamed-tag>") || strstr(cv.name, "<anonymous-tag>"))) { chosen = id; break; }
        }
        if (!chosen) { fprintf(stderr, "No anonymous type fixture\n"); return 3; }
        oom_test_arm(nth);
        name = xxsym_pdb_symbol_name(context, chosen);
        ok = name != NULL;
        invalid = ok && oom_test_injected();
        xx_mem_free(name);
    } else if (mode >= 105 && mode <= 107) {
        oom_test_arm(0);
        if (device) xx_io_close(device);
        device = NULL;
        if (mode == 105) {
            xxsym_pdb_stats stats = {0};
            xxsym_pdb_options opts;
            if (!xxsym_pdb_get_stats(context, &stats)) return 3;
            xxsym_pdb_default_options(&opts);
            opts.export_type = XXSYM_PDB_ET_XNTSV;
            opts.result_file_name = argv[4];
            oom_test_arm(nth);
            ok = xxsym_pdb_export(context, &stats, &opts);
            xxsym_pdb_stats_free(&stats);
        } else {
            oom_test_arm(nth);
            ok = (mode == 106 ? xxsym_pdb_extract_streams(context, argv[4]) : xxsym_pdb_extract_sources(context, argv[4])) >= 0;
        }
    } else if (mode == 110 || mode == 111) {
        xxsym_pdb_options opts;
        xxsym_pdb_default_options(&opts);
        if (mode == 110) {
            char *text = xxsym_pdb_element_text(context, 0x7fffffffu, &opts);
            ok = text != NULL;
            invalid = !ok && oom_test_injected() && !context->failed;
            xx_mem_free(text);
        } else {
            xxsym_pdb_stats stats = {0};
            oom_test_arm(0);
            if (!xxsym_pdb_get_stats(context, &stats)) return 3;
            opts.sort_type = XXSYM_PDB_ST_DEP;
            opts.result_file_name = "output.h";
            oom_test_arm(nth);
            ok = xxsym_pdb_export_to_device(context, &stats, &opts, device);
            invalid = ok && oom_test_injected();
            xxsym_pdb_stats_free(&stats);
        }
    } else if (mode >= 201 && mode <= 211) {
        xxsym_pdb_set_cancel(context, cancel_now, NULL);
        options.json = true;
        ok = xxsym_pdb_debug_write(context, (xxsym_pdb_debug_mode)(mode-200), &options, device);
        invalid = ok;
    } else if (mode == 300) {
        xx_buf_t buf;
        xx_buf_init(&buf);
        xx_buf_append_str(&buf, "a buffer whose allocation must fail");
        ok = dbg_write_buf(device, &buf);
        invalid = ok && oom_test_injected();
        xx_buf_free(&buf);
    } else if (mode == 308) {
        dbg_dump_state state = {0};
        xx_ms_pdb_dump_event event = {0};
        unsigned char bytes[64] = {1,2,3,4};
        oom_test_arm(0);
        state.device = device;
        state.json = true;
        state.ok = true;
        state.top = 0;
        state.stack[0].in_fields = true;
        state.w = xx_json_writer_create(device, 0);
        if (!state.w) return 3;
        xx_json_writer_begin_object(state.w, NULL);
        xx_json_writer_begin_array(state.w, "fields");
        event.event = XX_MS_PDB_EV_FIELD;
        event.value_kind = XX_MS_PDB_FV_BYTES;
        event.name = "blob";
        event.s = "";
        event.bytes = bytes;
        event.size = sizeof(bytes);
        oom_test_arm(nth);
        ok = dbg_dump_cb(&state, &event) && state.ok;
        if (ok) {
            xx_json_writer_end_array(state.w);
            xx_json_writer_end_object(state.w);
            ok = xx_json_writer_finish(state.w);
        }
        xx_json_writer_destroy(state.w);
        xx_buf_free(&state.buf);
    } else if (mode == 309) {
        xx_json_writer *writer = dbg_json_writer_create(context, device);
        ok = writer != NULL;
        invalid = !ok && !context->failed;
        xx_json_writer_destroy(writer);
    } else if (mode == 301) {
        xx_arena_t arena;
        dbg_bp_file *files = NULL;
        size_t used = 0, cap = 0;
        xx_arena_init(&arena);
        dbg_bp_get_or_add_file(&arena, &files, &used, &cap, "one");
        invalid = used && !files;
        xx_arena_free(&arena);
        ok = !invalid;
    }
    count = oom_test_count(); injected = oom_test_injected();
    oom_test_arm(0);
    if (device) xx_io_close(device);
    xxsym_pdb_close(context);
    if (oom_test_live() != live) invalid = true;
    fprintf(stderr, "REVIEW_RESULT mode=%d nth=%zu allocations=%zu injected=%zu ok=%d invalid=%d leaked=%td\n",
            mode, nth, count, injected, ok, invalid, oom_test_live()-live);
    return invalid ? 2 : (ok ? 0 : 1);
}
