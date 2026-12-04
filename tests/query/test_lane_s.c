/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_unwind.h"
#include "xxfclib/formats/executable/dwarf/xx_query_ranges.h"
#include "xxfclib/formats/executable/elf/xx_query_debuglink.h"
#include "xxfclib/formats/executable/macho/xx_query_uuid.h"
#include "xxfclib/io/xx_io.h"
#include "../../src/query/symtab/xxsym_native_private.h"
#include "../../src/query/pdb/xxsym_pdb_legacy.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct test_state
{
    int failures;
    int checks;
} test_state;

#define CHECK(x)                                                                                                                           \
    do                                                                                                                                     \
    {                                                                                                                                      \
        t->checks++;                                                                                                                       \
        if (!(x))                                                                                                                          \
        {                                                                                                                                  \
            t->failures++;                                                                                                                 \
            fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #x);                                                                   \
        }                                                                                                                                  \
    } while (0)

static void u16(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}

static void u32(uint8_t *p, uint32_t v)
{
    unsigned i;
    for (i = 0; i < 4; i++)
    {
        p[i] = (uint8_t)(v >> (i * 8));
    }
}

static void u64(uint8_t *p, uint64_t v)
{
    unsigned i;
    for (i = 0; i < 8; i++)
    {
        p[i] = (uint8_t)(v >> (i * 8));
    }
}

static void section(uint8_t *p, uint32_t name, uint32_t type, uint64_t flags, uint64_t address, uint64_t off, uint64_t size, uint32_t link,
                    uint64_t stride)
{
    u32(p, name);
    u32(p + 4, type);
    u64(p + 8, flags);
    u64(p + 16, address);
    u64(p + 24, off);
    u64(p + 32, size);
    u32(p + 40, link);
    u64(p + 56, stride);
}

static void make_elf(uint8_t p[1024])
{
    memset(p, 0, 1024);
    memcpy(p, "\177ELF\2\1\1", 7);
    u16(p + 16, 2);
    u16(p + 18, 62);
    u32(p + 20, 1);
    u64(p + 40, 64);
    u16(p + 52, 64);
    u16(p + 58, 64);
    u16(p + 60, 5);
    u16(p + 62, 1);
    memcpy(p + 512, "\0.shstrtab\0.strtab\0.symtab\0.text\0", 33);
    memcpy(p + 600, "\0foo\0bar\0", 9);
    section(p + 128, 1, 3, 0, 0, 512, 33, 0, 0);
    section(p + 192, 11, 3, 0, 0, 600, 9, 0, 0);
    section(p + 256, 19, 2, 0, 0, 640, 72, 2, 24);
    section(p + 320, 27, 1, 6, 0x1000, 800, 32, 0, 0);
    u32(p + 664, 1);
    p[668] = 0x12;
    u16(p + 670, 4);
    u64(p + 672, 0x1000);
    u64(p + 680, 10);
    u32(p + 688, 5);
    p[692] = 0x12;
    u16(p + 694, 4);
    u64(p + 696, 0x1000);
    u64(p + 704, 10);
}

static xxsym_status count_symbol(void *user, const xxsym_symbol_info *symbol)
{
    size_t *n = user;
    (void)symbol;
    (*n)++;
    return XXSYM_OK;
}

static xxsym_status stop_symbol(void *user, const xxsym_symbol_info *symbol)
{
    (void)user;
    (void)symbol;
    return XXSYM_E_END;
}

static xxsym_status test_reg(void *user, xxsym_reg_desc reg, void *out, size_t n)
{
    uint64_t v = UINT64_C(0x1122334455667788);
    size_t i;
    (void)user;
    if (reg.reg != XXSYM_REG_X86_RAX)
    {
        return XXSYM_E_UNAVAILABLE;
    }
    v >>= reg.bit_offset;
    for (i = 0; i < n; i++)
    {
        ((uint8_t *)out)[i] = (uint8_t)(v >> (i * 8));
    }
    return XXSYM_OK;
}

static xxsym_status test_mem(void *user, uint64_t address, void *out, size_t n)
{
    (void)user;
    if (address < 0x1000 || address > 0x2000 || n > 0x2000 - address)
    {
        return XXSYM_E_UNAVAILABLE;
    }
    memset(out, 0xa5, n);
    return XXSYM_OK;
}

static xxsym_status test_slot(void *user, uint32_t slot, void *out, size_t n)
{
    (void)user;
    if (slot != 7)
    {
        return XXSYM_E_NOT_FOUND;
    }
    memset(out, 0x42, n);
    return XXSYM_OK;
}

static bool cancel_now(void *user)
{
    (void)user;
    return true;
}

static bool range_address(void *user, uint64_t index, uint64_t *address)
{
    static const uint64_t values[] = {100, 200, 220};
    (void)user;
    if (index >= 3)
    {
        return false;
    }
    *address = values[index];
    return true;
}

static void test_ranges(test_state *t)
{
    uint8_t bytes[64] = {0};
    xx_query_ranges cursor;
    uint64_t a;
    uint64_t b;
    uint64_t off;
    size_t n;
    u64(bytes, 2);
    u64(bytes + 8, 5);
    u64(bytes + 16, UINT64_MAX);
    u64(bytes + 24, 100);
    u64(bytes + 32, 3);
    u64(bytes + 40, 9);
    CHECK(xx_query_ranges_init(&cursor, bytes, 64, false, true, 8, 0, 10, NULL, NULL) == 0);
    CHECK(xx_query_ranges_next(&cursor, &a, &b) == 0 && a == 12 && b == 15);
    CHECK(xx_query_ranges_next(&cursor, &a, &b) == 0 && a == 103 && b == 109);
    CHECK(xx_query_ranges_next(&cursor, &a, &b) == 1);
    memset(bytes, 0, sizeof(bytes));
    u32(bytes, 28);
    u16(bytes + 4, 5);
    bytes[6] = 8;
    u32(bytes + 8, 1);
    u32(bytes + 12, 4);
    bytes[16] = 5;
    u64(bytes + 17, 100);
    bytes[25] = 4;
    bytes[26] = 2;
    bytes[27] = 7;
    bytes[28] = 0;
    CHECK(xx_query_rnglist_offset(bytes, 32, false, 12, 0, &off) == 0 && off == 16);
    CHECK(xx_query_ranges_init(&cursor, bytes, 32, false, false, 8, off, 0, NULL, NULL) == 0);
    CHECK(xx_query_ranges_next(&cursor, &a, &b) == 0 && a == 102 && b == 107);
    CHECK(xx_query_ranges_next(&cursor, &a, &b) == 1);
    CHECK(xx_query_rnglist_offset(bytes, 32, false, 12, 1, &off) == -1);
    for (n = 0; n < 29; n++)
    {
        CHECK(xx_query_ranges_init(&cursor, bytes, n, false, false, 8, 16, 0, NULL, NULL) == -1);
    }
    u32(bytes + 12, UINT32_MAX);
    CHECK(xx_query_rnglist_offset(bytes, 32, false, 12, 0, &off) == -1);
    CHECK(xx_query_debuglink_crc("123456789", 9) == UINT32_C(0xcbf43926));
    {
        uint8_t all[128] = {0};
        size_t pos = 16;
        unsigned i;
        static const uint64_t expected[][2] = {{102, 105}, {200, 220}, {200, 208}, {300, 304}, {400, 408}, {500, 504}};
        u16(all + 4, 5);
        all[6] = 8;
        u32(all + 8, 1);
        u32(all + 12, 4);
        all[pos++] = 1;
        all[pos++] = 0;
        all[pos++] = 4;
        all[pos++] = 2;
        all[pos++] = 5;
        all[pos++] = 2;
        all[pos++] = 1;
        all[pos++] = 2;
        all[pos++] = 3;
        all[pos++] = 1;
        all[pos++] = 8;
        all[pos++] = 5;
        u64(all + pos, 300);
        pos += 8;
        all[pos++] = 4;
        all[pos++] = 0;
        all[pos++] = 4;
        all[pos++] = 6;
        u64(all + pos, 400);
        pos += 8;
        u64(all + pos, 408);
        pos += 8;
        all[pos++] = 7;
        u64(all + pos, 500);
        pos += 8;
        all[pos++] = 4;
        all[pos++] = 0;
        u32(all, (uint32_t)(pos - 4));
        CHECK(xx_query_ranges_init(&cursor, all, pos, false, false, 8, 16, 0, range_address, NULL) == 0);
        for (i = 0; i < 6; i++)
        {
            CHECK(xx_query_ranges_next(&cursor, &a, &b) == 0 && a == expected[i][0] && b == expected[i][1]);
        }
        CHECK(xx_query_ranges_next(&cursor, &a, &b) == 1);
        CHECK(xx_query_ranges_init(&cursor, all, pos, false, false, 8, 16, 0, NULL, NULL) == 0);
        CHECK(xx_query_ranges_next(&cursor, &a, &b) == -1);
    }
}

static void test_symbols(test_state *t)
{
    uint8_t bytes[1024];
    xx_query_image image;
    xxsym_module_options o;
    xxsym_module *m = NULL;
    xxsym_symbol_info symbol;
    xxsym_func_info function;
    xxsym_query_filter filter = {0};
    size_t count = 0;
    size_t n;
    make_elf(bytes);
    CHECK(xx_query_elf_open(bytes, sizeof(bytes), &image) == 0);
    CHECK(image.address_size == 8 && image.image_size == 0x1020);
    CHECK(xxsym_module_default_options(&o) == XXSYM_OK);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_SYMTAB);
    o.enable_demangle = false;
    CHECK(xxsym_module_open_memory("synthetic.elf", bytes, sizeof(bytes), &o, &m) == XXSYM_OK);
    if (m)
    {
        CHECK(xxsym_module_resolve_address(m, 0x1005, NULL, &symbol) == XXSYM_E_AMBIGUOUS);
        CHECK(symbol.displacement == 5 && symbol.alias_count == 2);
        CHECK(xxsym_module_resolve_name(m, "foo", 0, &symbol) == XXSYM_OK && symbol.rva == 0x1000);
        CHECK(xxsym_module_resolve_name(m, "BA*", XXSYM_MATCH_GLOB | XXSYM_MATCH_NOCASE, &symbol) == XXSYM_OK);
        CHECK(xxsym_module_enum_aliases(m, 0x1000, count_symbol, &count) == XXSYM_OK && count == 2);
        CHECK(xxsym_module_get_func_at(m, 0x1009, &function) == XXSYM_E_AMBIGUOUS && function.range_count == 1);
        CHECK(xxsym_module_resolve_address(m, 0x100a, NULL, &symbol) == XXSYM_E_NOT_FOUND);
        CHECK(xxsym_module_enum_symbols(m, NULL, stop_symbol, NULL) == XXSYM_OK);
        filter.struct_size = sizeof(filter);
        filter.limit = 1;
        CHECK(xxsym_module_enum_symbols(m, &filter, count_symbol, &count) == XXSYM_OK);
        filter.limit = 0;
        filter.cancel = cancel_now;
        CHECK(xxsym_module_enum_symbols(m, &filter, count_symbol, &count) == XXSYM_E_CANCELLED);
        CHECK(xxsym_module_release(m) == XXSYM_OK);
    }
    for (n = 4; n < 64; n++)
    {
        CHECK(xx_query_elf_open(bytes, n, &image) == -1);
    }
    bytes[256 + 56] = 1;
    CHECK(xx_query_elf_open(bytes, sizeof(bytes), &image) == 0);
    CHECK(xx_query_elf_symbols(&image, 100, NULL, NULL) == -1);
    CHECK(xx_query_macho_open(bytes, sizeof(bytes), 0, &image) == 1);
    {
        xx_query_debuglink link;
        make_elf(bytes);
        u16(bytes + 60, 6);
        memcpy(bytes + 545, ".gnu_debuglink", 15);
        u64(bytes + 128 + 32, 48);
        section(bytes + 384, 33, 1, 0, 0, 850, 16, 0, 0);
        memcpy(bytes + 850, "part.debug", 11);
        u32(bytes + 862, 0x12345678);
        CHECK(xx_query_elf_open(bytes, sizeof(bytes), &image) == 0);
        CHECK(xx_query_elf_debuglink(&image, &link) == 0 && !strcmp(link.name, "part.debug") && link.crc == 0x12345678);
        u64(bytes + 384 + 32, 11);
        CHECK(xx_query_elf_open(bytes, sizeof(bytes), &image) == 0);
        CHECK(xx_query_elf_debuglink(&image, &link) == -1);
    }
}

static void test_locations(test_state *t)
{
    xxsym_module_info info = {0};
    xxsym_module *m = NULL;
    xxsym_eval_context ctx = {0};
    xxsym_loc_range ranges[2] = {{0}};
    xxsym_loc_list list = {ranges, 1};
    xxsym_eval_result r;
    uint8_t constant[] = {0x55};
    uint8_t expr[] = {0x35, 0x33, 0x22, 0x9f};
    uint8_t loop[] = {0x2f, 0xfd, 0xff};
    uint8_t register_expr[] = {0x50};
    info.struct_size = sizeof(info);
    info.machine = XXSYM_MACHINE_X64;
    info.address_size = 8;
    info.image_size = 0x10000;
    CHECK(xxsym_module_create(&info, &m) == XXSYM_OK);
    ctx.struct_size = sizeof(ctx);
    ctx.address_size = 8;
    ctx.read_register = test_reg;
    ctx.read_memory = test_mem;
    ctx.read_il_slot = test_slot;
    ranges[0].location.struct_size = sizeof(ranges[0].location);
    ranges[0].location.kind = XXSYM_LOC_CONSTANT;
    ranges[0].location.bytes = constant;
    ranges[0].location.byte_count = 1;
    CHECK(xxsym_eval_location(m, &list, &ctx, &r) == XXSYM_OK && r.byte_count == 1 && r.bytes[0] == 0x55);
    xxsym_free(r.bytes);
    ranges[1] = ranges[0];
    ranges[1].has_range = true;
    ranges[1].range.start_rva = 10;
    ranges[1].range.end_rva = 20;
    ranges[1].location.kind = XXSYM_LOC_UNAVAILABLE;
    list.count = 2;
    ctx.pc_rva = 15;
    CHECK(xxsym_eval_location(m, &list, &ctx, &r) == XXSYM_E_UNAVAILABLE && r.bytes == NULL);
    ctx.pc_rva = 20;
    CHECK(xxsym_eval_location(m, &list, &ctx, &r) == XXSYM_OK);
    xxsym_free(r.bytes);
    list.count = 1;
    ranges[0].location.kind = XXSYM_LOC_FRAME_REL;
    ranges[0].location.offset = -8;
    CHECK(xxsym_eval_location(m, &list, &ctx, &r) == XXSYM_E_UNAVAILABLE);
    ctx.has_frame_base = true;
    ctx.frame_base = 0x1010;
    CHECK(xxsym_eval_location(m, &list, &ctx, &r) == XXSYM_OK && r.kind == XXSYM_EVAL_ADDRESS && r.address == 0x1008);
    ranges[0].location.kind = XXSYM_LOC_REGISTER;
    ranges[0].location.reg.reg = XXSYM_REG_X86_RAX;
    ranges[0].location.reg.bit_offset = 8;
    ranges[0].location.reg.bit_width = 8;
    CHECK(xxsym_eval_location(m, &list, &ctx, &r) == XXSYM_OK && r.byte_count == 1 && r.bytes[0] == 0x77);
    xxsym_free(r.bytes);
    ranges[0].location.kind = XXSYM_LOC_IL_SLOT;
    ranges[0].location.il_slot = 7;
    ranges[0].location.byte_count = 2;
    CHECK(xxsym_eval_location(m, &list, &ctx, &r) == XXSYM_OK && r.byte_count == 2 && r.bytes[0] == 0x42);
    xxsym_free(r.bytes);
    ranges[0].location.kind = XXSYM_LOC_DWARF_EXPR;
    ranges[0].location.bytes = expr;
    ranges[0].location.byte_count = sizeof(expr);
    CHECK(xxsym_eval_location(m, &list, &ctx, &r) == XXSYM_OK && r.kind == XXSYM_EVAL_VALUE && r.bytes[0] == 8);
    xxsym_free(r.bytes);
    ranges[0].location.bytes = register_expr;
    ranges[0].location.byte_count = sizeof(register_expr);
    CHECK(xxsym_eval_location(m, &list, &ctx, &r) == XXSYM_OK && r.kind == XXSYM_EVAL_REGISTER && r.bytes[0] == 0x88);
    xxsym_free(r.bytes);
    ranges[0].location.bytes = loop;
    ranges[0].location.byte_count = sizeof(loop);
    ctx.max_operations = 10;
    CHECK(xxsym_eval_location(m, &list, &ctx, &r) == XXSYM_E_LIMIT);
    ctx.max_operations = 0;
    ctx.cancel = cancel_now;
    CHECK(xxsym_eval_location(m, &list, &ctx, &r) == XXSYM_E_CANCELLED);
    ctx.cancel = NULL;
    {
        xxsym_location values[2] = {{0}};
        xxsym_location_piece pieces[2] = {{0}};
        uint8_t data[2] = {0xab, 0xcd};
        unsigned i;
        for (i = 0; i < 2; i++)
        {
            values[i].struct_size = sizeof(values[i]);
            values[i].kind = XXSYM_LOC_CONSTANT;
            values[i].bytes = &data[i];
            values[i].byte_count = 1;
            pieces[i].location = &values[i];
            pieces[i].destination_bit_offset = i * 4;
            pieces[i].source_bit_offset = 4;
            pieces[i].bit_size = 4;
        }
        ranges[0].location.kind = XXSYM_LOC_PIECES;
        ranges[0].location.pieces = pieces;
        ranges[0].location.piece_count = 2;
        CHECK(xxsym_eval_location(m, &list, &ctx, &r) == XXSYM_OK && r.byte_count == 1 && r.bytes[0] == 0xca);
        xxsym_free(r.bytes);
        values[0].kind = XXSYM_LOC_UNAVAILABLE;
        CHECK(xxsym_eval_location(m, &list, &ctx, &r) == XXSYM_E_UNAVAILABLE && r.bytes == NULL);
    }
    CHECK(xxsym_module_release(m) == XXSYM_OK);
}

static void test_dwarf_functions(test_state *t)
{
    static const uint8_t abbreviations[] = {1,    0x11, 1, 0x11, 1,    3,    8, 0, 0, 2,    0x2e, 0, 3, 8,    0x11, 1,    0x12, 6, 0, 0, 3,
                                            0x2e, 0,    3, 8,    0x55, 0x17, 0, 0, 4, 0x24, 0,    3, 8, 0x0b, 0x0b, 0x3e, 0x0b, 0, 0, 0};
    static const char names[] = "\0.shstrtab\0.debug_info\0.debug_abbrev\0.debug_ranges\0";
    uint8_t p[2048] = {0};
    size_t at = 611;
    size_t low_offset;
    xxsym_module_options o;
    xxsym_module *m = NULL;
    xxsym_symbol_info symbol;
    xxsym_func_info function;
    const xxsym_ctype_type *type;
    const xxsym_ctype_db *db;
    char *text = NULL;
    xx_io_device *device;
    memcpy(p, "\177ELF\2\1\1", 7);
    u16(p + 16, 2);
    u16(p + 18, 62);
    u32(p + 20, 1);
    u64(p + 40, 64);
    u16(p + 52, 64);
    u16(p + 58, 64);
    u16(p + 60, 5);
    u16(p + 62, 1);
    memcpy(p + 512, names, sizeof(names));
    u16(p + 604, 4);
    p[610] = 8;
    p[at++] = 1;
    u64(p + at, 0x1000);
    at += 8;
    memcpy(p + at, "fixture.c", 10);
    at += 10;
    p[at++] = 4;
    memcpy(p + at, "int", 4);
    at += 4;
    p[at++] = 4;
    p[at++] = 5;
    p[at++] = 2;
    memcpy(p + at, "constant_high_pc", 17);
    at += 17;
    low_offset = at;
    u64(p + at, 0x1010);
    at += 8;
    u32(p + at, 16);
    at += 4;
    p[at++] = 3;
    memcpy(p + at, "split", 6);
    at += 6;
    u32(p + at, 0);
    at += 4;
    p[at++] = 0;
    u32(p + 600, (uint32_t)(at - 604));
    memcpy(p + 900, abbreviations, sizeof(abbreviations));
    u64(p + 1000, 0x40);
    u64(p + 1008, 0x44);
    u64(p + 1016, 0x80);
    u64(p + 1024, 0x88);
    section(p + 128, 1, 3, 0, 0, 512, sizeof(names), 0, 0);
    section(p + 192, 11, 1, 0, 0, 600, at - 600, 0, 0);
    section(p + 256, 23, 1, 0, 0, 900, sizeof(abbreviations), 0, 0);
    section(p + 320, 37, 1, 0, 0, 1000, 48, 0, 0);
    xxsym_module_default_options(&o);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF);
    o.enable_symtab_fallback = false;
    CHECK(xxsym_module_open_memory("ranges.elf", p, sizeof(p), &o, &m) == XXSYM_OK);
    if (m)
    {
        CHECK(xxsym_module_get_func_at(m, 0x101f, &function) == XXSYM_OK && function.ranges[0].end_rva == 0x1020 &&
              function.calling_convention == XXSYM_CC_SYSV_AMD64);
        CHECK(xxsym_module_resolve_address(m, 0x1020, NULL, &symbol) == XXSYM_E_NOT_FOUND);
        CHECK(xxsym_module_get_func_at(m, 0x1041, &function) == XXSYM_OK && function.range_count == 2);
        CHECK(xxsym_module_resolve_address(m, 0x1050, NULL, &symbol) == XXSYM_E_NOT_FOUND);
        CHECK(xxsym_module_get_func_at(m, 0x1087, &function) == XXSYM_OK && function.ranges[1].end_rva == 0x1088);
        CHECK(xxsym_module_get_type(m, XXSYM_MAKE_ID(XXSYM_SOURCE_DWARF, 1), &type) == XXSYM_OK && type->size == 4);
        CHECK(xxsym_module_get_ctype_db(m, XXSYM_SOURCE_DWARF, &db) == XXSYM_OK && xxsym_ctype_find(db, 1) == type);
        CHECK(xxsym_module_format_type_name(m, XXSYM_MAKE_ID(XXSYM_SOURCE_DWARF, 1), "value", &text) == XXSYM_OK &&
              !strcmp(text, "int value"));
        xxsym_free(text);
        CHECK(xxsym_module_release(m) == XXSYM_OK);
    }
    device = xx_io_mem_open_ro(p, sizeof(p));
    CHECK(device != NULL);
    if (device)
    {
        CHECK(xx_io_seek64(device, 7, SEEK_SET) == 0);
        CHECK(xxsym_module_open_device("ranges.elf", device, &o, &m) == XXSYM_OK);
        CHECK(xx_io_tell(device) == 7);
        if (m)
        {
            xxsym_module_release(m);
        }
        xx_io_close(device);
    }
    u64(p + low_offset, UINT64_MAX - 1);
    CHECK(xxsym_module_open_memory("overflow.elf", p, sizeof(p), &o, &m) == XXSYM_E_BAD_FORMAT);
    u64(p + low_offset, 0x1010);
    u16(p + 604, 99);
    CHECK(xxsym_module_open_memory("bad-dwarf.elf", p, sizeof(p), &o, &m) == XXSYM_E_BAD_FORMAT);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_PDB);
    CHECK(xxsym_module_open_memory("truncated.pdb", "Microsoft C/C++", 14, &o, &m) == XXSYM_E_BAD_FORMAT);
}

static void test_macho(test_state *t)
{
    uint8_t p[400] = {0};
    uint8_t uuid[16];
    xx_query_image image;
    xxsym_module_options o;
    xxsym_module *m = NULL;
    xxsym_symbol_info symbol;
    unsigned i;
    u32(p, 0xfeedfacf);
    u32(p + 4, 0x1000007);
    u32(p + 12, 2);
    u32(p + 16, 3);
    u32(p + 20, 200);
    u32(p + 32, 0x19);
    u32(p + 36, 152);
    u64(p + 56, UINT64_C(0x100000000));
    u64(p + 64, 0x1000);
    u64(p + 80, 400);
    u32(p + 96, 1);
    memcpy(p + 104, "__text", 7);
    u64(p + 136, UINT64_C(0x100000100));
    u64(p + 144, 16);
    u32(p + 168, UINT32_C(0x80000000));
    u32(p + 184, 2);
    u32(p + 188, 24);
    u32(p + 192, 256);
    u32(p + 196, 2);
    u32(p + 200, 288);
    u32(p + 204, 6);
    u32(p + 208, 0x1b);
    u32(p + 212, 24);
    for (i = 0; i < 16; i++)
    {
        p[216 + i] = (uint8_t)(i + 1);
    }
    u32(p + 272, 1);
    p[276] = 0xf;
    p[277] = 1;
    u64(p + 280, UINT64_C(0x100000100));
    memcpy(p + 288, "\0_foo", 6);
    CHECK(xx_query_macho_open(p, sizeof(p), 0, &image) == 0 && image.base == UINT64_C(0x100000000));
    CHECK(xx_query_macho_uuid(&image, uuid) == 0 && uuid[0] == 1 && uuid[15] == 16);
    xxsym_module_default_options(&o);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_SYMTAB);
    o.enable_demangle = false;
    CHECK(xxsym_module_open_memory("macho", p, sizeof(p), &o, &m) == XXSYM_OK);
    if (m)
    {
        CHECK(xxsym_module_resolve_name(m, "_foo", 0, &symbol) == XXSYM_OK && symbol.rva == 0x100);
        CHECK(xxsym_module_release(m) == XXSYM_OK);
    }
    u32(p + 36, UINT32_MAX);
    CHECK(xx_query_macho_open(p, sizeof(p), 0, &image) == -1);
}

static void test_line_ties(test_state *t)
{
    xxsym_module_options options;
    xxsym_s_native *s;
    xxsym_line_info line = {0};
    xxsym_line_info answer;
    unsigned source;
    xxsym_module_default_options(&options);
    for (source = 1; source <= 2; source++)
    {
        s = xx_mem_calloc(1, sizeof(*s));
        CHECK(s != NULL);
        if (!s)
        {
            continue;
        }
        xxsym_s_init(s, (xxsym_source)source, &options);
        line.struct_size = sizeof(line);
        line.file = "a.c";
        line.line = 1;
        line.is_statement = true;
        line.range.start_rva = 10;
        line.range.end_rva = 10;
        CHECK(xxsym_s_add_line(s, &line) == XXSYM_OK);
        line.line = 2;
        line.range.end_rva = 20;
        CHECK(xxsym_s_add_line(s, &line) == XXSYM_OK);
        line.line = 3;
        line.range.start_rva = 30;
        line.range.end_rva = 40;
        CHECK(xxsym_s_add_line(s, &line) == XXSYM_OK);
        CHECK(xxsym_s_finish(s) == XXSYM_OK);
        CHECK(xxsym_s_line(s, 10, &answer) == XXSYM_OK && answer.line == (source == 1 ? 1u : 2u));
        CHECK(xxsym_s_line(s, 15, &answer) == XXSYM_OK && answer.line == 2);
        CHECK(xxsym_s_line(s, 25, &answer) == XXSYM_E_NOT_FOUND);
        CHECK(xxsym_s_next(s, 15, &answer) == XXSYM_E_NOT_FOUND);
        xxsym_s_close(s);
    }
}

static void test_type_declarators(test_state *t)
{
    xxsym_s_native *s = xx_mem_calloc(1, sizeof(*s));
    xxsym_ctype_db db;
    xxsym_module_options options;
    xxsym_ctype_type *type;
    char *text = NULL;
    CHECK(s != NULL);
    if (!s)
    {
        return;
    }
    xxsym_module_default_options(&options);
    xxsym_s_init(s, XXSYM_SOURCE_PDB, &options);
    xxsym_ctype_db_init(&db);
    CHECK(xxsym_ctype_db_reserve(&db, 3));
    type = xxsym_ctype_add_type(&db, 1);
    CHECK(type != NULL);
    if (type)
    {
        type->kind = XXSYM_CTYPE_PRIMITIVE;
        type->primitive = XXSYM_CTYPE_PRIM_INT;
        type->size = 4;
    }
    type = xxsym_ctype_add_type(&db, 2);
    CHECK(type != NULL);
    if (type)
    {
        type->kind = XXSYM_CTYPE_ARRAY;
        type->element = 1;
        type->size = 16;
    }
    type = xxsym_ctype_add_type(&db, 3);
    CHECK(type != NULL);
    if (type)
    {
        type->kind = XXSYM_CTYPE_POINTER;
        type->element = 2;
        type->size = 8;
    }
    s->types = &db;
    CHECK(xxsym_s_format(s, XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 2), "a", &text) == XXSYM_OK && !strcmp(text, "int a[4]"));
    xxsym_free(text);
    text = NULL;
    CHECK(xxsym_s_format(s, XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 3), "p", &text) == XXSYM_OK && !strcmp(text, "int (*p)[4]"));
    xxsym_free(text);
    xxsym_ctype_db_free(&db);
    xxsym_s_close(s);
}

static xxsym_status dump_symbol(void *user, const xxsym_symbol_info *s)
{
    (void)user;
    printf("S\t%llx\t%llu\t%u\t%s\t%llx\n", (unsigned long long)s->rva, (unsigned long long)s->size, s->kind,
           s->raw_name ? s->raw_name : "", (unsigned long long)s->id);
    return XXSYM_OK;
}

static xxsym_status dump_line(void *user, const xxsym_line_info *l)
{
    (void)user;
    printf("L\t%llx\t%llx\t%u\t%u\t%u\t%s\n", (unsigned long long)l->range.start_rva, (unsigned long long)l->range.end_rva, l->line,
           l->column, l->is_statement ? 1u : 0u, l->file ? l->file : "");
    return XXSYM_OK;
}

static int query_tool(int argc, char **argv)
{
    xxsym_module_options o;
    xxsym_module *m = NULL;
    xxsym_module_info info;
    xxsym_status st;
    char input[128];
    (void)argc;
    xxsym_module_default_options(&o);
    o.source_mask = XXSYM_SOURCE_BIT((xxsym_source)strtoul(argv[3], NULL, 0));
    o.enable_symtab_fallback = o.source_mask == XXSYM_SOURCE_BIT(XXSYM_SOURCE_SYMTAB);
    o.enable_demangle = true;
    st = xxsym_module_open_file(argv[2], &o, &m);
    if (st)
    {
        printf("E\t%d\n", (int)st);
        return 2;
    }
    xxsym_module_get_info(m, &info);
    printf("M\t%llx\t%llx\t%u\t%u\n", (unsigned long long)info.preferred_base, (unsigned long long)info.image_size, (unsigned)info.machine,
           (unsigned)info.address_size);
    if (!strcmp(argv[1], "dump"))
    {
        st = xxsym_module_enum_symbols(m, NULL, dump_symbol, NULL);
        printf("ES\t%d\n", (int)st);
        st = xxsym_module_enum_lines(m, NULL, dump_line, NULL);
        printf("EL\t%d\n", (int)st);
    }
    while (fgets(input, sizeof(input), stdin))
    {
        uint64_t pc = strtoull(input, NULL, 16);
        xxsym_symbol_info sym = {0};
        xxsym_line_info line = {0};
        xxsym_inline_stack stack = {0};
        xxsym_status a = xxsym_module_resolve_address(m, pc, NULL, &sym);
        xxsym_status b = xxsym_module_addr_to_line(m, pc, &line);
        size_t i;
        printf("Q\t%llx\t%d\t%s\t%llx\t%d\t%s\t%u\t%u\n", (unsigned long long)pc, (int)a, sym.raw_name ? sym.raw_name : "",
               (unsigned long long)sym.displacement, (int)b, line.file ? line.file : "", line.line, line.column);
        if (!strcmp(argv[1], "inline"))
        {
            st = xxsym_module_get_inline_stack(m, pc, &stack);
            printf("IS\t%llx\t%d\t%zu\n", (unsigned long long)pc, (int)st, stack.count);
            if (!st)
            {
                for (i = 0; i < stack.count; i++)
                {
                    printf("I\t%llx\t%s\t%s\t%u\t%s\t%u\n", (unsigned long long)pc,
                           stack.frames[i].function_name ? stack.frames[i].function_name : "",
                           stack.frames[i].line.file ? stack.frames[i].line.file : "", stack.frames[i].line.line,
                           stack.frames[i].call_line.file ? stack.frames[i].call_line.file : "", stack.frames[i].call_line.line);
                }
            }
        }
        if (!strcmp(argv[1], "func"))
        {
            xxsym_func_info f = {0};
            const xxsym_ctype_type *type = NULL;
            st = xxsym_module_get_func_at(m, pc, &f);
            printf("F\t%llx\t%d\t%zu\t%zu\t%llu\t%llx\n", (unsigned long long)pc, (int)st, f.range_count, f.variable_count,
                   (unsigned long long)f.frame_size, (unsigned long long)f.return_type_id);
            if (!st || st == XXSYM_E_AMBIGUOUS)
            {
                for (i = 0; i < f.range_count; i++)
                {
                    printf("R\t%llx\t%llx\t%llx\n", (unsigned long long)pc, (unsigned long long)f.ranges[i].start_rva,
                           (unsigned long long)f.ranges[i].end_rva);
                }
            }
            if (!st || st == XXSYM_E_AMBIGUOUS)
            {
                for (i = 0; i < f.variable_count; i++)
                {
                    const xxsym_variable *v = &f.variables[i];
                    uint64_t size = 0;
                    xxsym_status ts = xxsym_module_get_type(m, v->type_id, &type);
                    if (!ts)
                    {
                        (void)xxsym_module_type_size(m, v->type_id, &size);
                    }
                    printf("V\t%llx\t%u\t%s\t%llx\t%zu\t%d\t%llu\n", (unsigned long long)pc, (unsigned)v->kind, v->name ? v->name : "",
                           (unsigned long long)v->type_id, v->locations.count, (int)ts, (unsigned long long)size);
                }
            }
        }
    }
    xxsym_module_release(m);
    return 0;
}

static void test_legacy_lines(test_state *t)
{
    uint8_t bytes[64] = {0};
    xx_ms_pdb_section_header section_header = {0};
    xx_ms_pdb_section_header_list sections = {0};
    xxsym_module_options options;
    xxsym_s_native *native;
    xxsym_line_info line;
    size_t i;
    section_header.virtual_address = 0x1000;
    sections.items = &section_header;
    sections.count = 1;
    u16(bytes, 1);
    u16(bytes + 2, 1);
    u32(bytes + 4, 20);
    u32(bytes + 8, 0x10);
    u32(bytes + 12, 0x1f);
    u16(bytes + 16, 1);
    u16(bytes + 20, 1);
    u32(bytes + 24, 44);
    u32(bytes + 28, 0x10);
    u32(bytes + 32, 0x1f);
    bytes[36] = 3;
    memcpy(bytes + 37, "a.c", 3);
    u16(bytes + 44, 1);
    u16(bytes + 46, 2);
    u32(bytes + 48, 0x10);
    u32(bytes + 52, 0x18);
    u16(bytes + 56, 7);
    u16(bytes + 58, 8);
    xxsym_module_default_options(&options);
    native = xx_mem_calloc(1, sizeof(*native));
    CHECK(native != NULL);
    if (!native)
    {
        return;
    }
    xxsym_s_init(native, XXSYM_SOURCE_PDB, &options);
    CHECK(xxsym_s_pdb_rva(NULL, &sections, 1, 0x10) == 0x1010);
    CHECK(xxsym_s_pdb_rva(NULL, &sections, 2, 0x10) == XX_MS_PDB_NO_RVA);
    CHECK(xxsym_s_pdb_c11(native, NULL, &sections, bytes, 60) == XXSYM_OK);
    CHECK(native->line_count == 2);
    CHECK(xxsym_s_finish(native) == XXSYM_OK);
    CHECK(xxsym_s_line(native, 0x1017, &line) == XXSYM_OK && line.line == 7 && !strcmp(line.file, "a.c"));
    CHECK(xxsym_s_line(native, 0x101f, &line) == XXSYM_OK && line.line == 8);
    CHECK(xxsym_s_line(native, 0x1020, &line) == XXSYM_E_NOT_FOUND);
    for (i = 0; i < 60; i++)
    {
        CHECK(xxsym_s_pdb_c11(native, NULL, &sections, bytes, i) == XXSYM_E_BAD_FORMAT);
    }
    xxsym_s_close(native);
}

static void test_coff_symbols(test_state *t)
{
    uint8_t bytes[128] = {0};
    xx_query_image image;
    xxsym_module_options options;
    xxsym_module *module = NULL;
    xxsym_symbol_info symbol;
    u16(bytes, 0x8664);
    u16(bytes + 2, 1);
    u32(bytes + 8, 80);
    u32(bytes + 12, 1);
    memcpy(bytes + 20, ".text", 5);
    u32(bytes + 36, 16);
    u32(bytes + 40, 64);
    u32(bytes + 56, 0x60000020);
    memcpy(bytes + 80, "function", 8);
    u16(bytes + 92, 1);
    u16(bytes + 94, 0x20);
    bytes[96] = 2;
    u32(bytes + 98, 4);
    CHECK(xx_query_coff_open(bytes, sizeof(bytes), &image) == 0);
    xxsym_module_default_options(&options);
    options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_SYMTAB);
    CHECK(xxsym_module_open_memory("fixture.obj", bytes, sizeof(bytes), &options, &module) == XXSYM_OK);
    if (module)
    {
        CHECK(xxsym_module_resolve_name(module, "function", 0, &symbol) == XXSYM_OK && symbol.rva == 0);
        CHECK(xxsym_module_release(module) == XXSYM_OK);
    }
    bytes[97] = 1;
    CHECK(xx_query_coff_open(bytes, sizeof(bytes), &image) == 0);
    CHECK(xx_query_coff_symbols(&image, 100, NULL, NULL) == -1);
    u32(bytes + 8, 120);
    CHECK(xxsym_module_open_memory("truncated.obj", bytes, sizeof(bytes), &options, &module) == XXSYM_E_BAD_FORMAT);
}

static void test_mips_functions(test_state *t)
{
    uint8_t bytes[72] = {0};
    xx_ms_pdb_section_header section_header = {0};
    xx_ms_pdb_section_header_list sections = {0};
    xxsym_module_options options;
    xxsym_s_native *native;
    xxsym_func_info function;
    size_t i;
    section_header.virtual_address = 0x1000;
    sections.items = &section_header;
    sections.count = 1;
    u32(bytes, 4);
    u16(bytes + 4, 66);
    u16(bytes + 6, 0x1115);
    u32(bytes + 20, 8);
    u32(bytes + 24, 2);
    u32(bytes + 28, 6);
    u32(bytes + 48, 0x1234);
    u32(bytes + 52, 0x20);
    u16(bytes + 56, 1);
    memcpy(bytes + 60, "mips", 5);
    xxsym_module_default_options(&options);
    native = xx_mem_calloc(1, sizeof(*native));
    CHECK(native != NULL);
    if (!native)
    {
        return;
    }
    xxsym_s_init(native, XXSYM_SOURCE_PDB, &options);
    CHECK(xxsym_s_pdb_mips(native, NULL, &sections, bytes, sizeof(bytes)) == XXSYM_OK);
    CHECK(native->count == 1);
    CHECK(xxsym_s_finish(native) == XXSYM_OK);
    CHECK(xxsym_s_func_at(native, 0x1027, &function) == XXSYM_OK && !strcmp(function.symbol.raw_name, "mips"));
    CHECK(function.has_prologue_end && function.prologue_end_rva == 0x1022);
    CHECK(function.ranges[0].end_rva == 0x1028);
    for (i = 5; i < sizeof(bytes); i++)
    {
        CHECK(xxsym_s_pdb_mips(native, NULL, &sections, bytes, i) == XXSYM_E_BAD_FORMAT);
    }
    xxsym_s_close(native);
}

static void test_split_companion(test_state *t)
{
    const char *path = "F:/ownCloud_build/CDWARFRipper/corpus/bin/special__split_dw5.so";
    xx_io_device *probe = xx_io_file_open(path, "rb");
    xxsym_module_options options;
    xxsym_module *module = NULL;
    xxsym_symbol_info symbol;
    xxsym_func_info function;
    xxsym_inline_stack stack;
    xxsym_line_info line;
    if (!probe)
    {
        return;
    }
    xx_io_close(probe);
    xxsym_module_default_options(&options);
    options.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF);
    options.enable_symtab_fallback = false;
    CHECK(xxsym_module_open_file(path, &options, &module) == XXSYM_OK);
    if (module)
    {
        CHECK(xxsym_module_resolve_name(module, "_Z11use_all_cppv", 0, &symbol) == XXSYM_OK && symbol.rva == 0x2790);
        CHECK(xxsym_module_addr_to_line(module, 0x2790, &line) == XXSYM_OK && line.line == 219);
        CHECK(line.file && strstr(line.file, "corpus") != NULL);
        CHECK(xxsym_module_get_inline_stack(module, 0x2790, &stack) == XXSYM_OK && stack.count == 1);
        CHECK(xxsym_module_get_func_at(module, 0x2790, &function) == XXSYM_OK && function.variable_count > 0);
        CHECK(xxsym_module_release(module) == XXSYM_OK);
    }
}

static void test_label_fallback(test_state *t)
{
    xxsym_module_options options;
    xxsym_s_native *native;
    xxsym_symbol_info symbol;
    xxsym_query_filter filter = {0};
    xxsym_module_default_options(&options);
    native = xx_mem_calloc(1, sizeof(*native));
    CHECK(native != NULL);
    if (!native)
    {
        return;
    }
    xxsym_s_init(native, XXSYM_SOURCE_PDB, &options);
    CHECK(xxsym_s_add_symbol(native, "public", XXSYM_SYM_PUBLIC, 10, 0, 0, 40, 0, NULL) == XXSYM_OK);
    CHECK(xxsym_s_add_symbol(native, "local_label", XXSYM_SYM_LABEL, 20, 0, 0, 40, 1, NULL) == XXSYM_OK);
    CHECK(xxsym_s_finish(native) == XXSYM_OK);
    CHECK(xxsym_s_resolve_address(native, 20, NULL, &symbol) == XXSYM_OK && !strcmp(symbol.raw_name, "public"));
    CHECK(xxsym_s_resolve_address(native, 25, NULL, &symbol) == XXSYM_OK && symbol.displacement == 15);
    filter.struct_size = sizeof(filter);
    filter.kind_mask = XXSYM_SYM_LABEL;
    CHECK(xxsym_s_resolve_address(native, 25, &filter, &symbol) == XXSYM_OK && !strcmp(symbol.raw_name, "local_label"));
    CHECK(xxsym_s_resolve_address(native, 40, NULL, &symbol) == XXSYM_E_NOT_FOUND);
    xxsym_s_close(native);
}

int main(int argc, char **argv)
{
    test_state state = {0};
    if (argc >= 4)
    {
        return query_tool(argc, argv);
    }
    test_ranges(&state);
    test_symbols(&state);
    test_locations(&state);
    test_dwarf_functions(&state);
    test_macho(&state);
    test_line_ties(&state);
    test_type_declarators(&state);
    test_legacy_lines(&state);
    test_coff_symbols(&state);
    test_mips_functions(&state);
    test_split_companion(&state);
    test_label_fallback(&state);
    printf("lane S: %d checks, %d failures\n", state.checks, state.failures);
    return state.failures ? 1 : 0;
}
