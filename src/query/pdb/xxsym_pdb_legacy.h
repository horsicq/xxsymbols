/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_PDB_LEGACY_H
#define XXSYM_PDB_LEGACY_H
#include "../symtab/xxsym_native_private.h"
#include "xxfclib/formats/executable/microsoft_pdb/xx_microsoft_pdb_debug.h"

uint64_t xxsym_s_pdb_rva(xx_ms_pdb_addr_map *, const xx_ms_pdb_section_header_list *, uint16_t, uint32_t);
xxsym_status xxsym_s_pdb_c11(xxsym_s_native *, xx_ms_pdb_addr_map *, const xx_ms_pdb_section_header_list *, const uint8_t *, size_t);
xxsym_status xxsym_s_pdb_mips(xxsym_s_native *, xx_ms_pdb_addr_map *, const xx_ms_pdb_section_header_list *, const uint8_t *, size_t);
#endif
