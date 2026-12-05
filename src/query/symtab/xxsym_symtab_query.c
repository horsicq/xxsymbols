/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsym_native_private.h"
#include "xxfclib/formats/executable/macho/xx_query_macho_symbols.h"
#include "xxfclib/formats/executable/pe/xx_pe.h"
#include "xxfclib/data/xx_data.h"
#include <string.h>
#include <stdlib.h>

xxsym_calling_convention xxsym_s_elf_mips_cc(const uint8_t *bytes, size_t n)
{
    bool wide, big;
    uint32_t machine, flags, abi;
    if (!bytes || n < 52 || memcmp(bytes, "\177ELF", 4) || (bytes[4] != 1 && bytes[4] != 2) ||
        (bytes[5] != 1 && bytes[5] != 2))
    {
        return XXSYM_CC_UNKNOWN;
    }
    wide = bytes[4] == 2;
    big = bytes[5] == 2;
    if (wide && n < 64)
    {
        return XXSYM_CC_UNKNOWN;
    }
    machine = (uint32_t)xx_query_read_uint(bytes + 18, 2, big);
    if (machine != 8 && machine != 10)
    {
        return XXSYM_CC_UNKNOWN;
    }
    flags = (uint32_t)xx_query_read_uint(bytes + (wide ? 48 : 36), 4, big);
    abi = flags & UINT32_C(0xf000); /* EF_MIPS_ABI */
    if (abi == UINT32_C(0x3000) || abi == UINT32_C(0x4000))
    {
        return XXSYM_CC_MIPS_EABI;
    }
    if (wide)
    {
        return XXSYM_CC_MIPS_N64;
    }
    if (flags & UINT32_C(0x20)) /* EF_MIPS_ABI2 */
    {
        return XXSYM_CC_MIPS_N32;
    }
    return abi == UINT32_C(0x2000) ? XXSYM_CC_MIPS_O64 : XXSYM_CC_MIPS_O32;
}

bool xxsym_s_elf_mips_fp64(const uint8_t *bytes, size_t n)
{
    xx_query_image image;
    xxsym_calling_convention cc = xxsym_s_elf_mips_cc(bytes, n);
    uint64_t i;
    if (cc != XXSYM_CC_MIPS_O32 && cc != XXSYM_CC_MIPS_EABI)
    {
        return false;
    }
    if (bytes[4] != 1)
    {
        return false;
    }
    /* EF_MIPS_FP64 (older toolchains). */
    if (xx_query_read_uint(bytes + 36, 4, bytes[5] == 2) & UINT32_C(0x200))
    {
        return true;
    }
    if (xx_query_elf_open(bytes, n, &image) != 0)
    {
        return false;
    }
    /* SHT_MIPS_ABIFLAGS: Elf_MIPS_ABIFlags_v0 fp_abi at byte 7;
     * Val_GNU_MIPS_ABI_FP_64 = 6, FP_64A = 7. FPXX (5) stays FR=0. */
    for (i = 0; i < image.section_count && i < 65536; ++i)
    {
        xx_query_section section;
        if (xx_query_elf_section(&image, i, &section) != 0)
        {
            return false;
        }
        if (section.type == UINT32_C(0x7000002a) && section.size >= 24 &&
            xx_query_span(n, section.offset, 24))
        {
            uint8_t fp_abi = bytes[section.offset + 7];
            return fp_abi == 6 || fp_abi == 7;
        }
    }
    return false;
}

xxsym_calling_convention xxsym_s_mips_cc(const xxsym_s_native *s)
{
    if (s->info.machine != XXSYM_MACHINE_MIPS32 && s->info.machine != XXSYM_MACHINE_MIPS64)
    {
        return XXSYM_CC_UNKNOWN;
    }
    if (s->mips_cc != XXSYM_CC_UNKNOWN)
    {
        return s->mips_cc;
    }
    /* PE/PDB MIPS follows the o32 convention; ELF always sets mips_cc. */
    return s->info.machine == XXSYM_MACHINE_MIPS32 ? XXSYM_CC_MIPS_O32
           : s->info.address_size == 8           ? XXSYM_CC_MIPS_N64
                                                 : XXSYM_CC_MIPS_N32;
}

xxsym_status xxsym_s_metadata(xxsym_s_native *s, const void *bytes, size_t n, uint32_t slice)
{
    xx_query_image image;
    bool macho = false;
    int r = xx_query_elf_open(bytes, n, &image);
    if (r == 1)
    {
        r = xx_query_macho_open(bytes, n, slice, &image);
        macho = r == 0;
    }
    if (r == 1)
    {
        r = xx_query_coff_open(bytes, n, &image);
    }
    if (r == 0)
    {
        s->info.preferred_base = image.base;
        s->info.image_size = image.image_size;
        /* ELF machine numbers 8/10 are not Mach-O CPU types. */
        s->info.machine = macho && (image.machine == 8 || image.machine == 10) ?
                          XXSYM_MACHINE_UNKNOWN : xxsym_s_machine(image.machine);
        s->info.address_size = image.address_size;
        s->info.big_endian = image.big_endian;
        if (n >= 52 && !memcmp(bytes, "\177ELF", 4) && (image.machine == 8 || image.machine == 10))
        {
            /* n32, o64 and EABI64 use 64-bit registers in ELF32 containers. */
            uint32_t flags = (uint32_t)xx_query_read_uint((const uint8_t *)bytes +
                                                       (image.address_size == 8 ? 48 : 36), 4, image.big_endian);
            if (image.address_size == 8 || (flags & UINT32_C(0x20)) ||
                (flags & UINT32_C(0xf000)) == UINT32_C(0x2000) ||
                (flags & UINT32_C(0xf000)) == UINT32_C(0x4000)) s->info.machine = XXSYM_MACHINE_MIPS64;
            s->mips_cc = xxsym_s_elf_mips_cc((const uint8_t *)bytes, n);
            s->mips_fp64 = s->info.machine == XXSYM_MACHINE_MIPS32 && xxsym_s_elf_mips_fp64((const uint8_t *)bytes, n);
        }
        return XXSYM_OK;
    }
    if (r < 0)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if (n >= 2 && !memcmp(bytes, "MZ", 2))
    {
        /* Metadata needs only fixed PE header fields. Avoid constructing a
         * section memory map (and its bool-only OOM path) just to read them.
         * Match xx_pe_parse's partial/zero-filled header reads and its mode
         * selection by machine, rather than imposing a new PE validation rule. */
        uint32_t nt = xx_io_get_u32(s->device, 0x3c, false);
        uint32_t signature = 0;
        uint16_t machine, magic;
        int64_t optional;
        unsigned i;
        if (!nt || nt > INT32_MAX || (uint64_t)nt >= ((uint64_t)n & UINT32_MAX))
            return XXSYM_E_BAD_FORMAT;
        for (i = 0; i < 4 && (uint64_t)nt + i < n; i++)
            signature |= (uint32_t)xx_io_get_u8(s->device, (int64_t)nt + i) << (i * 8);
        if (signature != UINT32_C(0x00004550)) return XXSYM_E_BAD_FORMAT;
        machine = xx_io_get_u16(s->device, (int64_t)nt + 4, false);
        optional = (uint64_t)nt + 24 < n ? (int64_t)nt + 24 : -1;
        magic = xx_io_get_u16(s->device, optional, false);
        if (!magic) return XXSYM_E_BAD_FORMAT;
        s->info.preferred_base = xx_pe_machine_is_64(machine) ? xx_io_get_u64(s->device, optional + 24, false)
                                                            : xx_io_get_u32(s->device, optional + 28, false);
        s->info.image_size = xx_io_get_u32(s->device, optional + 56, false);
        s->image_size_limit = s->info.image_size;
        s->info.machine = xxsym_s_machine(machine);
        s->info.address_size = magic == 0x20b ? 8 : 4;
        return XXSYM_OK;
    }
    s->info.machine = s->options.machine_hint;
    return XXSYM_E_NOT_FOUND;
}

static int add_symbol(void *user, const xx_query_symbol *x)
{
    xxsym_s_native *s = user;
    uint32_t kind = XXSYM_SYM_PUBLIC;
    uint64_t base = s->info.preferred_base;
    uint64_t lo = x->section_start;
    uint64_t hi = x->section_end;
    xxsym_s_record *record = NULL;
    bool addressable = x->value >= base;
    xxsym_status st = xxsym_s_poll(s);
    if (st)
    {
        return 100 + (int)st;
    }
    if (x->absolute)
    {
        uint8_t *bytes;
        unsigned i;
        st = xxsym_s_add_symbol(s, x->name, XXSYM_SYM_CONSTANT, 0, 0, 0, 0, x->index, &record);
        if (st)
        {
            return 100 + (int)st;
        }
        bytes = xx_arena_alloc(&s->arena, s->info.address_size);
        if (!bytes)
        {
            return 100 + (int)XXSYM_E_OUT_OF_MEMORY;
        }
        for (i = 0; i < s->info.address_size; i++)
        {
            bytes[s->info.big_endian ? s->info.address_size - 1 - i : i] = (uint8_t)(x->value >> (i * 8));
        }
        record->has_value_location = true;
        record->non_address = true;
        record->value_location.location.struct_size = sizeof(xxsym_location);
        record->value_location.location.kind = XXSYM_LOC_CONSTANT;
        record->value_location.location.bytes = bytes;
        record->value_location.location.byte_count = s->info.address_size;
        return 0;
    }
    if (!addressable && x->type != 6)
    {
        return 0;
    }
    if (x->type == 2 || x->type == 10)
    {
        kind = XXSYM_SYM_FUNCTION;
    }
    else if (x->type == 1)
    {
        kind = XXSYM_SYM_DATA;
    }
    else if (x->type == 6)
    {
        kind = XXSYM_SYM_TLS;
    }
    if (lo < base)
    {
        lo = base;
    }
    if (hi < base)
    {
        hi = base;
    }
    st = xxsym_s_add_symbol(s, x->name, kind, addressable ? x->value - base : 0, addressable ? x->size : 0,
                            addressable ? lo - base : 0, addressable ? hi - base : 0, x->index, &record);
    if (!st && kind == XXSYM_SYM_TLS)
    {
        if (x->value < x->section_start || x->value - x->section_start > INT64_MAX)
        {
            return 100 + (int)XXSYM_E_BAD_FORMAT;
        }
        record->has_value_location = true;
        record->non_address = !addressable;
        record->value_location.location.struct_size = sizeof(xxsym_location);
        record->value_location.location.kind = XXSYM_LOC_TLS_OFFSET;
        record->value_location.location.offset = (int64_t)(x->value - x->section_start);
    }
    return st ? 100 + (int)st : 0;
}

static int record_order(const void *a, const void *b)
{
    const xxsym_s_record *x = a;
    const xxsym_s_record *y = b;
    int n;
    if (x->symbol.rva != y->symbol.rva)
    {
        return x->symbol.rva < y->symbol.rva ? -1 : 1;
    }
    if (x->symbol.kind != y->symbol.kind)
    {
        return x->symbol.kind < y->symbol.kind ? -1 : 1;
    }
    n = strcmp(x->symbol.raw_name, y->symbol.raw_name);
    if (n)
    {
        return n;
    }
    return x->native_id < y->native_id ? -1 : x->native_id > y->native_id;
}

static void finalize(xxsym_s_native *s)
{
    size_t i;
    size_t n = 0;
    qsort(s->records, s->count, sizeof(*s->records), record_order);
    for (i = 0; i < s->count; i++)
    {
        if (n && s->records[n - 1].symbol.rva == s->records[i].symbol.rva && s->records[n - 1].symbol.kind == s->records[i].symbol.kind &&
            !strcmp(s->records[n - 1].symbol.raw_name, s->records[i].symbol.raw_name))
        {
            continue;
        }
        s->records[n++] = s->records[i];
    }
    s->count = n;
    for (i = 0; i < n; i++)
    {
        xxsym_s_record *r = &s->records[i];
        size_t j = i + 1;
        r->symbol.id = XXSYM_MAKE_ID(s->source, i + 1);
        while (j < n && s->records[j].symbol.rva == r->symbol.rva)
        {
            j++;
        }
        if (!r->symbol.size && j < n && s->records[j].symbol.rva < r->section_end)
        {
            r->section_end = s->records[j].symbol.rva;
        }
        if (!r->symbol.size && (r->symbol.kind & XXSYM_SYM_FUNCTION) && r->section_end > r->symbol.rva)
        {
            xxsym_range *range = (xxsym_range *)xx_arena_alloc(&s->arena, sizeof(*range));
            if (range)
            {
                range->start_rva = r->symbol.rva;
                range->end_rva = r->section_end;
                r->function.ranges = range;
                r->function.range_count = 1;
            }
        }
        r->function.symbol = r->symbol;
    }
}

xxsym_status xxsym_symtab_query_open(const xxsym_backend_input *in, const xxsym_module_options *o, xxsym_backend *out)
{
    static const xxsym_backend_vtable vtable = XXSYM_S_VTABLE(XXSYM_SOURCE_SYMTAB);
    xxsym_s_native *s;
    xxsym_status st;
    const void *bytes;
    xx_query_image image;
    int r;
    if (!in || !o || !out)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    /* The dispatcher decides fallback attachment from already-open native
     * providers. This factory only parses the requested symtab capability. */
    s = (xxsym_s_native *)xx_mem_calloc(1, sizeof(*s));
    if (!s)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    xxsym_s_init(s, XXSYM_SOURCE_SYMTAB, o);
    st = xxsym_s_input(in, o, s);
    if (st)
    {
        goto fail;
    }
    bytes = s->input_bytes;
    st = xxsym_s_metadata(s, bytes, s->input_size, o->fat_slice);
    if (st)
    {
        goto fail;
    }
    r = xx_query_elf_open(bytes, s->input_size, &image);
    if (!r)
    {
        r = xx_query_elf_symbols(&image, s->options.max_records, add_symbol, s);
    }
    else
    {
        r = xx_query_macho_open(bytes, s->input_size, o->fat_slice, &image);
        if (!r)
        {
            r = xx_query_macho_symbols(&image, s->options.max_records, add_symbol, s);
        }
        else if (r == 1 && xx_query_coff_open(bytes, s->input_size, &image) == 0)
        {
            r = xx_query_coff_symbols(&image, s->options.max_records, add_symbol, s);
        }
        else if (r == 1)
        {
            xx_pe pe;
            xx_export_state *cursor;
            size_t count = 0;
            xx_pe_init(&pe, s->device, 0);
            xx_pe_handle_base_info(&pe.format, NULL);
            cursor = xx_pe_create_exports_reading(&pe.format, NULL);
            r = 0;
            if (cursor)
            {
                do
                {
                    const xx_export_record *x = xx_pe_get_current_export(&pe.format, cursor);
                    uint64_t address;
                    uint64_t lo = 0;
                    uint64_t hi = pe.size_of_image;
                    uint16_t k;
                    if (!x)
                    {
                        break;
                    }
                    if (count++ >= s->options.max_records)
                    {
                        r = -2;
                        break;
                    }
                    if (x->forwarder && *x->forwarder)
                    {
                        continue;
                    }
                    address = x->address >= pe.image_base ? x->address - pe.image_base : x->address;
                    for (k = 0; k < pe.number_of_sections; k++)
                    {
                        const xx_pe_section *sec = xx_pe_get_section(&pe, k);
                        if (sec && address >= sec->virtual_address && address - sec->virtual_address < sec->virtual_size)
                        {
                            lo = sec->virtual_address;
                            hi = lo + sec->virtual_size;
                            break;
                        }
                    }
                    st = xxsym_s_add_symbol(s, x->name, XXSYM_SYM_EXPORT | XXSYM_SYM_PUBLIC, address, 0, lo, hi, x->ordinal, NULL);
                    if (st)
                    {
                        r = 100 + (int)st;
                        break;
                    }
                } while (xx_pe_export_move_to_next(&pe.format, cursor, NULL));
            }
            if (cursor)
            {
                xx_pe_free_exports_reading(&pe.format, cursor);
            }
            if (!r)
            {
                xx_symbol_state *symbols = xx_pe_create_symbols_reading(&pe.format, NULL);
                if (symbols)
                {
                    do
                    {
                        const xx_symbol_record *x = xx_pe_get_current_symbol(&pe.format, symbols);
                        uint64_t address;
                        uint64_t lo = 0;
                        uint64_t hi = pe.size_of_image;
                        uint32_t kind;
                        const xx_pe_section *sec = NULL;
                        if (!x)
                        {
                            break;
                        }
                        if (count++ >= s->options.max_records)
                        {
                            r = -2;
                            break;
                        }
                        if (x->is_undefined || x->is_debug || !x->name || !*x->name || x->kind == XX_SYMBOL_KIND_FILE)
                        {
                            continue;
                        }
                        if (x->section_number > 0)
                        {
                            sec = xx_pe_get_section(&pe, (uint16_t)(x->section_number - 1));
                        }
                        if (!sec && !x->is_absolute)
                        {
                            continue;
                        }
                        address = x->address >= pe.image_base ? x->address - pe.image_base : x->address;
                        if (sec)
                        {
                            lo = sec->virtual_address;
                            hi = lo + (sec->virtual_size > sec->raw_size ? sec->virtual_size : sec->raw_size);
                        }
                        kind = x->kind == XX_SYMBOL_KIND_FUNCTION               ? XXSYM_SYM_FUNCTION
                               : sec && (sec->characteristics & UINT32_C(0x20)) ? XXSYM_SYM_LABEL
                                                                                : XXSYM_SYM_DATA;
                        st = xxsym_s_add_symbol(s, x->name, kind, address, x->size, lo, hi, x->table_index, NULL);
                        if (st)
                        {
                            r = 100 + (int)st;
                            break;
                        }
                    } while (xx_pe_symbol_move_to_next(&pe.format, symbols, NULL));
                }
                if (symbols)
                {
                    if (symbols->failed && !r)
                    {
                        r = -1;
                    }
                    xx_pe_free_symbols_reading(&pe.format, symbols);
                }
            }
            xx_pe_destroy(&pe);
        }
    }
    if (r)
    {
        st = r >= 100 ? (xxsym_status)(r - 100) : r == -2 ? XXSYM_E_LIMIT : XXSYM_E_BAD_FORMAT;
        goto fail;
    }
    finalize(s);
    if (s->arena.failed)
    {
        st = XXSYM_E_OUT_OF_MEMORY;
        goto fail;
    }
    st = xxsym_s_finish(s);
    if (st)
    {
        goto fail;
    }
    out->state = s;
    out->vtable = &vtable;
    out->info = s->info;
    s->options.cancel = NULL;
    s->options.user = NULL;
    return XXSYM_OK;
fail:
    xxsym_s_close(s);
    return st;
}
