/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "../../src/query/xxsym_input_image.h"
#include "../../src/query/symtab/xxsym_native_private.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); return 1; } } while (0)

static int module_file(const char *path, size_t reads, bool gaps)
{
    xxsym_module_options o;
    xxsym_module *m = NULL;
    xxsym_input_stats stats;
    xxsym_module_info info;
    xxsym_module_default_options(&o);
    o.merge_symtab_gaps = gaps;
    CHECK(xxsym_module_open_file(path, &o, &m) == XXSYM_OK);
    CHECK(xxsym_query_input_stats(m, &stats) == XXSYM_OK);
    if (stats.file_reads != reads) fprintf(stderr, "%s: reads=%zu expected=%zu\n", path, stats.file_reads, reads);
    CHECK(stats.file_reads == reads);
    CHECK(stats.memory_copies == 0 && stats.device_reads == 0);
    CHECK(stats.provider_opens[XXSYM_SOURCE_PDB] == 1);
    CHECK(stats.provider_opens[XXSYM_SOURCE_DWARF] == 1);
    CHECK(stats.provider_opens[XXSYM_SOURCE_UNWIND] == 1);
    CHECK(xxsym_module_get_info(m, &info) == XXSYM_OK);
    if (!gaps && (info.source_mask & (XXSYM_SOURCE_BIT(XXSYM_SOURCE_PDB) | XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF))))
        CHECK(stats.provider_opens[XXSYM_SOURCE_SYMTAB] == 0);
    else
        CHECK(stats.provider_opens[XXSYM_SOURCE_SYMTAB] == 1);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    return 0;
}

static int memory_module(const char *path, bool copy)
{
    xxsym_module_options o;
    xxsym_backend_input in = {0};
    xxsym_input_image *image = NULL;
    xxsym_module *m = NULL;
    xxsym_input_stats stats;
    const uint8_t *bytes;
    size_t size;
    xxsym_module_default_options(&o);
    CHECK(xxsym_input_file(NULL, path, &o, &image) == XXSYM_OK);
    bytes = xxsym_input_bytes(image);
    size = xxsym_input_size(image);
    o.copy_memory = copy;
    CHECK(xxsym_module_open_memory("memory", bytes, size, &o, &m) == XXSYM_OK);
    CHECK(xxsym_query_input_stats(m, &stats) == XXSYM_OK);
    CHECK(stats.memory_copies == (size_t)copy);
    CHECK(stats.file_reads == 0 && stats.device_reads == 0);
    CHECK(stats.image_count == 1);
    if (copy)
    {
        xxsym_input_release(image);
        image = NULL;
    }
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    xxsym_input_release(image);
    in.kind = XXSYM_INPUT_MEMORY;
    in.bytes = "borrowed";
    in.size = 8;
    o.copy_memory = false;
    CHECK(xxsym_input_acquire(&in, &o, &image) == XXSYM_OK);
    CHECK(xxsym_input_bytes(image) == in.bytes);
    xxsym_input_release(image);
    o.copy_memory = true;
    CHECK(xxsym_input_acquire(&in, &o, &image) == XXSYM_OK);
    CHECK(xxsym_input_bytes(image) != in.bytes);
    CHECK(!memcmp(xxsym_input_bytes(image), in.bytes, in.size));
    xxsym_input_release(image);
    return 0;
}

static int release_order(const char *path)
{
    static const unsigned orders[3][3] = {{0, 1, 2}, {2, 0, 1}, {1, 2, 0}};
    xxsym_module_options o;
    unsigned order, i;
    xxsym_module_default_options(&o);
    for (order = 0; order < 3; ++order)
    {
        xxsym_backend_input in = {0};
        xxsym_input_image *image = NULL, *same = NULL;
        xxsym_backend providers[3] = {{0}};
        xxsym_input_stats stats;
        char alias[32768];
        const char *base = path, *p;
        in.kind = XXSYM_INPUT_FILE;
        in.path = path;
        CHECK(xxsym_input_acquire(&in, &o, &image) == XXSYM_OK);
        CHECK(xxsym_input_file(image, path, &o, &same) == XXSYM_OK);
        CHECK(same == image);
        xxsym_input_release(same);
        for (p = path; *p; ++p)
            if (*p == '/' || *p == '\\') base = p + 1;
        CHECK(snprintf(alias, sizeof(alias), "%.*s./%s", (int)(base - path), path, base) > 0);
        CHECK(xxsym_input_file(image, alias, &o, &same) == XXSYM_OK);
        CHECK(same == image);
        xxsym_input_release(same);
        in.image = image;
        CHECK(xxsym_dwarf_query_open(&in, &o, &providers[0]) == XXSYM_OK);
        CHECK(xxsym_symtab_query_open(&in, &o, &providers[1]) == XXSYM_OK);
        CHECK(xxsym_unwind_query_open(&in, &o, &providers[2]) == XXSYM_OK);
        CHECK(((xxsym_s_native *)providers[0].state)->image == image);
        CHECK(((xxsym_s_native *)providers[1].state)->image == image);
        xxsym_input_get_stats(image, &stats);
        CHECK(stats.file_reads == 1 && stats.cache_hits >= 1);
        xxsym_input_release(image); /* providers now own every external reference */
        for (i = 0; i < 3; ++i)
        {
            unsigned index = orders[order][i];
            if (index == 0)
            {
                xxsym_symbol_info symbol;
                xxsym_status st = providers[index].vtable->resolve_address(providers[index].state, 0x1000, NULL, &symbol);
                CHECK(st == XXSYM_OK || st == XXSYM_E_NOT_FOUND || st == XXSYM_E_AMBIGUOUS);
            }
            providers[index].vtable->close(providers[index].state);
        }
    }
    return 0;
}

int main(int argc, char **argv)
{
    xxsym_module_options o;
    xxsym_input_image *image = NULL;
    xxsym_input_stats stats;
    xxsym_module *m = NULL;
    xx_io_device *device;
    if (argc != 8) return 2;
    CHECK(module_file(argv[1], 2, true) == 0); /* native PE plus companion PDB */
    CHECK(module_file(argv[1], 2, false) == 0);
    CHECK(module_file(argv[2], 1, true) == 0); /* MinGW, all factories enabled */
    CHECK(module_file(argv[2], 1, false) == 0);
    CHECK(module_file(argv[3], 2, true) == 0); /* ELF plus .gnu_debuglink companion */
    CHECK(module_file(argv[3], 2, false) == 0);
    CHECK(module_file(argv[4], 3, true) == 0); /* native rejection is freed, Portable then reads the PDB */
    CHECK(module_file(argv[4], 3, false) == 0);
    CHECK(module_file(argv[5], 2, true) == 0); /* x86 symbols/unwind share the PDB */
    CHECK(module_file(argv[5], 2, false) == 0);
    CHECK(module_file(argv[6], 2, true) == 0); /* skeleton and .dwo */
    CHECK(module_file(argv[7], 1, true) == 0); /* embedded Portable PDB */
    CHECK(memory_module(argv[2], true) == 0);
    CHECK(memory_module(argv[2], false) == 0);
    CHECK(release_order(argv[2]) == 0);
    xxsym_module_default_options(&o);
    CHECK(xxsym_input_file(NULL, argv[2], &o, &image) == XXSYM_OK);
    device = xx_io_mem_open_ro(xxsym_input_bytes(image), xxsym_input_size(image));
    CHECK(device != NULL);
    CHECK(xxsym_module_open_device("device", device, &o, &m) == XXSYM_OK);
    CHECK(xxsym_query_input_stats(m, &stats) == XXSYM_OK);
    CHECK(stats.device_reads == 1 && stats.memory_copies == 0 && stats.file_reads == 0);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    xx_io_close(device);
    xxsym_input_release(image);
    puts("INPUT_SHARING_OK: file/memory/device, native/managed companions, gap policy, independent release orders");
    return 0;
}
