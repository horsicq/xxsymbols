/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_PORTABLE_PRIVATE_H
#define XXSYM_PORTABLE_PRIVATE_H
#include "../xxsym_query_backend.h"
#include "xxfclib/formats/executable/microsoft_pdb/xx_query_portable.h"
/* Decoder-level test access; consumers use the public IL metadata API.
 * Callers needing
 * additional metadata open/own a backend through the existing factory and
 * close through its vtable. Results live until close. UINT32_MAX means an
 * unknown final IL end for standalone PDBs; PE input provides exact lengths.
 * Reverse matching uses exact paths and non-hidden starting lines. */
xxsym_status xxsym_portable_metadata(const xxsym_backend *, const xx_qp_file **);
xxsym_status xxsym_portable_line_ranges(const xxsym_backend *, const char *, uint32_t, xxsym_il_sequence_fn, void *);
#endif
