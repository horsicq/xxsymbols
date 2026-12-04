/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_SECTIONS_H
#define XXSYM_SECTIONS_H
#include "xxsym_query_backend.h"
typedef struct xxsym_sections xxsym_sections;
xxsym_status xxsym_query_sections(xxsym_module *, xxsym_sections **);
xxsym_status xxsym_sections_open(const xxsym_backend_input *, const xxsym_module_info *, const xxsym_module_options *, xxsym_sections **);
void xxsym_sections_close(xxsym_sections *);
xxsym_status xxsym_dwarf_section_view_supported(void *);
void *xxsym_query_native_state(const xxsym_module *, xxsym_source);
#endif
