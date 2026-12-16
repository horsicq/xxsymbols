/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Native image metadata shared by the PDB, DWARF, symbol-table and unwind
 * providers (machine, base, size, MIPS ABI facts of ELF / Mach-O / COFF / PE
 * images). Compiled whenever one of them is: it needs xxfclib's ELF, Mach-O
 * and COFF query readers, which a .pyc-only build does not link. */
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
