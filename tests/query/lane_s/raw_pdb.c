/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxfclib/formats/executable/microsoft_pdb/xx_microsoft_pdb_debug.h"
#include "xxfclib/memory/xx_memory.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

int main(int argc, char **argv)
{
    xx_io_device *device;
    xx_ms_pdb *pdb;
    xx_ms_pdb_addr_map *map;
    xx_ms_pdb_module_list modules = {0};
    xx_ms_pdb_section_header_list sections = {0};
    xx_ms_pdb_symbol_list symbols = {0};
    size_t i;
    size_t j;
    if (argc < 2 || argc > 3)
    {
        return 2;
    }
    device = xx_io_file_open(argv[1], "rb");
    pdb = device ? xx_ms_pdb_open(device, NULL) : NULL;
    if (!pdb)
    {
        return 2;
    }
    map = xx_ms_pdb_addr_map_open(pdb);
    (void)xx_ms_pdb_get_modules(pdb, &modules);
    (void)xx_ms_pdb_get_section_headers(pdb, &sections);
    printf("SECTIONS\t%zu\n", sections.count);
    for (i = 0; i < sections.count; i++)
    {
        printf("SECTION\t%zu\t%x\t%x\n", i + 1, sections.items[i].virtual_address, sections.items[i].virtual_size);
    }
    for (i = 0; i < modules.count; i++)
    {
        const xx_ms_pdb_module *m = &modules.items[i];
        printf("MODULE\t%zu\t%s\t%u\t%u\t%u\t%u\n", i, m->module_name, m->stream_index, m->sym_byte_size, m->c11_byte_size,
               m->c13_byte_size);
        if (m->c11_byte_size)
        {
            uint8_t *bytes = xx_mem_alloc(m->c11_byte_size);
            if (bytes && xx_ms_pdb_read_stream(pdb, m->stream_index, m->sym_byte_size, bytes, m->c11_byte_size) == m->c11_byte_size)
            {
                for (j = 0; j < m->c11_byte_size; j++)
                {
                    if (!(j % 16))
                    {
                        printf("RAW_C11\t%04zx\t", j);
                    }
                    printf("%02x%s", bytes[j], j % 16 == 15 || j + 1 == m->c11_byte_size ? "\n" : " ");
                }
            }
            xx_mem_free(bytes);
        }
        (void)xx_ms_pdb_get_module_symbols(pdb, m->index, 1000000, &symbols);
        for (j = 0; j < symbols.count; j++)
        {
            const xx_ms_pdb_symbol *s = &symbols.items[j];
            if (argc == 3 && !strstr(s->name, argv[2]))
            {
                continue;
            }
            printf("SYM\t%lld\t%x\t%u\t%x\t%llx\t%u\t%s\n", (long long)s->record_offset, s->kind, s->segment, s->offset,
                   (unsigned long long)xx_ms_pdb_addr_map_rva(map, s->segment, s->offset), s->code_size, s->name);
        }
        xx_ms_pdb_symbol_list_free(&symbols);
    }
    xx_ms_pdb_module_list_free(&modules);
    xx_ms_pdb_section_header_list_free(&sections);
    xx_ms_pdb_addr_map_close(map);
    xx_ms_pdb_close(pdb);
    xx_io_close(device);
    return 0;
}
