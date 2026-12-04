/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYMBOLS_INTERNAL_H
#define XXSYMBOLS_INTERNAL_H
#include "xxsymbols/xxsym_dwarf_export.h"
#include "xxsymbols/xxsym_pe.h"
bool xxsym_int_pe_read_codeview_device(xx_io_device *device, const char *path, xxsym_pe_codeview *codeview, char *error, size_t error_size);
/* Private adapter for the session result; no additional DLL export. */
bool xxsym_int_dwarf_export_device_counts(const xx_dwarf *dwarf, xxsym_dwarf_export_lang_t lang,
    const xxsym_dwarf_export_options_t *options, xx_io_device *device, xx_pd_struct *pd,
    uint64_t counts[3]);
#endif
