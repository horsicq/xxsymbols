/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYMBOLS_DWARF_H
#define XXSYMBOLS_DWARF_H
#include "xxsymbols/xxsym_dwarf_ctype.h"
#include "xxsymbols/xxsym_dwarf_export.h"
#include "xxsymbols/xxsym_ctype_header.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct xxsym_dwarf_info {
    uint32_t max_version;
    uint64_t compile_units, type_units, section_count, die_count, line_rows;
    const char *producer; /* borrowed from dwarf */
    uint64_t section_bytes;
    const char *display_producer; /* first nonempty producer, for GUI presentation */
} xxsym_dwarf_info;
typedef struct xxsym_dwarf_metrics {
    uint64_t units, dies, source_language;
    size_t mapped, roots, merged, dynamic, opaque, unresolved_references, unknown_lower_bounds;
    uint32_t pointer_size;
    bool big_endian;
} xxsym_dwarf_metrics;
/* No slice override: the format reader selects the first fat slice. */
XXSYM_API bool xxsym_dwarf_supported_container(const uint8_t magic[4]);
XXSYM_API xx_dwarf *xxsym_dwarf_open_device(xx_io_device *device, bool qt_compat, xx_pd_struct *pd);
XXSYM_API xx_dwarf *xxsym_dwarf_open_file(const char *path, bool qt_compat, xx_pd_struct *pd);
XXSYM_API void xxsym_dwarf_get_info(const xx_dwarf *dwarf, xxsym_dwarf_info *info);
XXSYM_API uint16_t xxsym_dwarf_line_program_version(const xx_dwarf *dwarf, uint64_t offset);
XXSYM_API bool xxsym_dwarf_prepare_header(const xx_dwarf *dwarf, const xxsym_dwarf_ctype_options *options,
                                         xxsym_dwarf_ctype *model, xxsym_dwarf_metrics *metrics);
/* Default branding deliberately retains the original xxfclib version string. */
XXSYM_API void xxsym_dwarf_header_default_options(xxsym_ctype_language language, xxsym_ctype_header_options *writer);
/* Native model only for classes/Itanium, explicit model for C/C++ (see ctype header).
 * Copies options, supplies model pointer size/endianness, and borrows all inputs. */
XXSYM_API bool xxsym_dwarf_write_header(const xxsym_dwarf_ctype *model, xx_io_device *device,
                                       const xxsym_ctype_header_options *options);
#ifdef __cplusplus
}
#endif
#endif
