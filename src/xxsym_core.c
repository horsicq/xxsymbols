/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Helpers every xxsymbols build has, whatever backends are compiled: they must
 * not live in a backend file (xxsym_free used to sit next to the PDB ripper's
 * file probe, which links xxfclib's whole content detector). */
#include "xxsymbols/xxsym_defs.h"
#include "xxfclib/memory/xx_memory.h"

const char *xxsym_version(void) { return XXSYMBOLS_VERSION_STRING; }

void xxsym_free(void *pointer)
{
    xx_mem_free(pointer);
}
