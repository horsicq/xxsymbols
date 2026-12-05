/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_DWARF_DOCUMENT_PRIVATE_H
#define XXSYM_DWARF_DOCUMENT_PRIVATE_H
#include "xxfclib/formats/executable/dwarf/xx_dwarf.h"
/* Internal file-backed ctype bridge. No query ABI or exported API additions. */
bool xxsym_dwarf_complete_document(xx_dwarf *, const char *, xx_pd_struct *);
#endif
