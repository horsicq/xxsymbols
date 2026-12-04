/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsym_pdb_legacy.h"
#include <string.h>

uint64_t xxsym_s_pdb_rva(xx_ms_pdb_addr_map *map, const xx_ms_pdb_section_header_list *sections, uint16_t segment, uint32_t offset)
{
    uint64_t rva = map ? xx_ms_pdb_addr_map_rva(map, segment, offset) : XX_MS_PDB_NO_RVA;
    /* JG has image section headers but no DBI section map. The old address
     * mapper consequently cannot translate its segment/offset records. */
    if (rva == XX_MS_PDB_NO_RVA && segment && segment <= sections->count && (!map || !xx_ms_pdb_addr_map_has_omap(map)))
    {
        rva = (uint64_t)sections->items[segment - 1].virtual_address + offset;
    }
    return rva;
}

static uint16_t pdb_c11_u16(const uint8_t *p)
{
    return (uint16_t)xx_query_read_uint(p, 2, false);
}

static uint32_t pdb_c11_u32(const uint8_t *p)
{
    return (uint32_t)xx_query_read_uint(p, 4, false);
}

xxsym_status xxsym_s_pdb_mips(xxsym_s_native *native, xx_ms_pdb_addr_map *map, const xx_ms_pdb_section_header_list *sections,
                              const uint8_t *bytes, size_t size)
{
    size_t at = 4;
    size_t steps = 0;
    if (!size)
    {
        return XXSYM_OK;
    }
    if (size < 4)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    while (at < size)
    {
        size_t length;
        uint16_t kind;
        if (!xx_query_span(size, at, 4))
        {
            return XXSYM_E_BAD_FORMAT;
        }
        length = (size_t)pdb_c11_u16(bytes + at) + 2;
        kind = pdb_c11_u16(bytes + at + 2);
        if (length < 4 || !xx_query_span(size, at, length))
        {
            return XXSYM_E_BAD_FORMAT;
        }
        if (++steps > native->options.max_records)
        {
            return XXSYM_E_LIMIT;
        }
        if (kind == 0x1114 || kind == 0x1115 || kind == 0x1148 || kind == 0x1149)
        {
            const uint8_t *record = bytes + at;
            uint64_t rva;
            uint32_t code_size;
            uint32_t debug_start;
            uint32_t debug_end;
            xxsym_s_record *result;
            xxsym_status status;
            if (length < 57 || !memchr(record + 56, 0, length - 56))
            {
                return XXSYM_E_BAD_FORMAT;
            }
            rva = xxsym_s_pdb_rva(map, sections, pdb_c11_u16(record + 52), pdb_c11_u32(record + 48));
            if (rva != XX_MS_PDB_NO_RVA)
            {
                code_size = pdb_c11_u32(record + 16);
                debug_start = pdb_c11_u32(record + 20);
                debug_end = pdb_c11_u32(record + 24);
                status = xxsym_s_add_symbol(native, (const char *)record + 56, XXSYM_SYM_FUNCTION, rva, code_size, rva, rva + code_size,
                                            UINT64_MAX, &result);
                if (status)
                {
                    return status;
                }
                if (kind == 0x1114 || kind == 0x1115)
                {
                    result->symbol.type_id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, pdb_c11_u32(record + 44));
                }
                result->function.has_prologue_end = debug_start != 0;
                result->function.prologue_end_rva = rva + debug_start;
                result->function.has_epilogue_start = debug_end != 0;
                result->function.epilogue_start_rva = rva + debug_end;
            }
        }
        at += length;
    }
    return XXSYM_OK;
}

xxsym_status xxsym_s_pdb_c11(xxsym_s_native *native, xx_ms_pdb_addr_map *map, const xx_ms_pdb_section_header_list *sections,
                             const uint8_t *data, size_t size)
{
    size_t files;
    size_t segments;
    size_t i;
    if (size < 4)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    files = pdb_c11_u16(data);
    segments = pdb_c11_u16(data + 2);
    if (!xx_query_span(size, 4, files * 4 + segments * 10))
    {
        return XXSYM_E_BAD_FORMAT;
    }
    for (i = 0; i < files; i++)
    {
        size_t file_offset = pdb_c11_u32(data + 4 + i * 4);
        size_t count;
        size_t name_offset;
        size_t j;
        char *name;
        if (!xx_query_span(size, file_offset, 4))
        {
            return XXSYM_E_BAD_FORMAT;
        }
        count = pdb_c11_u16(data + file_offset);
        if (!xx_query_span(size, file_offset + 4, count * 12 + 1))
        {
            return XXSYM_E_BAD_FORMAT;
        }
        name_offset = file_offset + 4 + count * 12;
        if (!xx_query_span(size, name_offset + 1, data[name_offset]))
        {
            return XXSYM_E_BAD_FORMAT;
        }
        name = xx_arena_alloc(&native->arena, (size_t)data[name_offset] + 1);
        if (!name)
        {
            return XXSYM_E_OUT_OF_MEMORY;
        }
        memcpy(name, data + name_offset + 1, data[name_offset]);
        name[data[name_offset]] = 0;
        for (j = 0; j < count; j++)
        {
            size_t line_offset = pdb_c11_u32(data + file_offset + 4 + j * 4);
            uint32_t last = pdb_c11_u32(data + file_offset + 4 + count * 4 + j * 8 + 4);
            uint16_t segment;
            size_t pairs;
            size_t k;
            if (!xx_query_span(size, line_offset, 4))
            {
                return XXSYM_E_BAD_FORMAT;
            }
            segment = pdb_c11_u16(data + line_offset);
            pairs = pdb_c11_u16(data + line_offset + 2);
            if (!xx_query_span(size, line_offset + 4, pairs * 6))
            {
                return XXSYM_E_BAD_FORMAT;
            }
            for (k = 0; k < pairs; k++)
            {
                uint32_t offset = pdb_c11_u32(data + line_offset + 4 + k * 4);
                uint64_t end = k + 1 < pairs ? pdb_c11_u32(data + line_offset + 8 + k * 4) : (uint64_t)last + 1;
                uint64_t rva = xxsym_s_pdb_rva(map, sections, segment, offset);
                xxsym_line_info line = {0};
                xxsym_status status;
                if (end < offset || end > UINT64_C(0x100000000))
                {
                    return XXSYM_E_BAD_FORMAT;
                }
                if (rva == XX_MS_PDB_NO_RVA)
                {
                    continue;
                }
                line.struct_size = sizeof(line);
                line.file = name;
                line.line = pdb_c11_u16(data + line_offset + 4 + pairs * 4 + k * 2);
                line.line_end = line.line;
                line.is_statement = true;
                line.range.start_rva = rva;
                line.range.end_rva = rva + end - offset;
                status = xxsym_s_add_line(native, &line);
                if (status)
                {
                    return status;
                }
            }
        }
    }
    return XXSYM_OK;
}
