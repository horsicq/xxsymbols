/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* As in the existing defect tests, include the provider to check the private
 * raw-symbol attribution pass against the production xxfclib reader. */
#define xxsym_pdb_query_open depth_test_open
#define xxsym_s_pdb_frame_location depth_test_frame_location
#include "../../src/query/pdb/xxsym_pdb_query.c"
#undef xxsym_pdb_query_open
#undef xxsym_s_pdb_frame_location

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "FAIL %d: %s\n", __LINE__, #x); return 1; } } while (0)

int main(int argc, char **argv)
{
    xx_io_device *device;
    xx_ms_pdb *pdb;
    xx_ms_pdb_module_list headers = {0};
    xx_ms_pdb_module_procs procs = {0};
    const xx_ms_pdb_proc_detail *proc;
    pdb_state state = {0};
    pdb_module module = {0};
    xxsym_module_options options;
    xxsym_variable variables[305] = {0};
    uint32_t map[305], sites[305] = {0}, scope_sites[2] = {0};
    xxsym_scope scopes[2] = {0};
    size_t scope_count = 1, i;
    CHECK(argc == 2);
    device = xx_io_file_open(argv[1], "rb");
    CHECK(device != NULL);
    pdb = xx_ms_pdb_open(device, NULL);
    CHECK(pdb != NULL && xx_ms_pdb_get_modules(pdb, &headers) && headers.count > 0);
    CHECK(xx_ms_pdb_get_module_procs(pdb, 0, NULL, &procs) && procs.proc_count == 1);
    proc = procs.procs;
    CHECK(proc->inline_count == 303 && proc->local_count == 305 && proc->block_count == 1);
    for (i = 0; i < 256; ++i)
    {
        CHECK(proc->inlines[i].parent == (int32_t)i - 1);
        CHECK(proc->inlines[i].depth == (int32_t)i);
    }
    for (i = 256; i < 301; ++i)
    {
        CHECK(proc->inlines[i].parent == 255 && proc->inlines[i].depth == 256);
    }
    CHECK(proc->inlines[301].parent == 254 && proc->inlines[301].depth == 255);
    CHECK(proc->inlines[302].parent == -1 && proc->inlines[302].depth == 0);
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK);
    xxsym_s_init(&state.s, XXSYM_SOURCE_PDB, &options);
    module.raw_size = headers.items[0].sym_byte_size;
    module.raw = xx_mem_alloc(module.raw_size);
    CHECK(module.raw != NULL);
    CHECK(xx_ms_pdb_read_stream(pdb, headers.items[0].stream_index, 0, module.raw, (int64_t)module.raw_size) ==
          (int64_t)module.raw_size);
    for (i = 0; i < 305; ++i)
    {
        map[i] = (uint32_t)i;
    }
    CHECK(pdb_raw_locations(&state, &module, proc, variables, map, scopes, &scope_count, sites, scope_sites) == XXSYM_OK);
    for (i = 0; i < 300; ++i)
    {
        CHECK(sites[i] == (i < 256 ? (uint32_t)i + 1 : 256));
    }
    CHECK(sites[300] == 256 && sites[301] == 256 && sites[302] == 302 && sites[303] == 0 && sites[304] == 303);
    CHECK(scope_count == 2 && scope_sites[1] == 256 && variables[300].scope_index == 1);
    xx_mem_free(module.raw);
    xx_arena_free(&state.s.arena);
    xx_arena_free(&state.s.inline_scratch);
    xx_ms_pdb_module_procs_free(&procs);
    xx_ms_pdb_module_list_free(&headers);
    xx_ms_pdb_close(pdb);
    xx_io_close(device);
    puts("INLINE_DEPTH: nesting=300 sites=303 locals=305 retained_parents=256; overflow/sibling/root/scope attribution passed");
    return 0;
}
