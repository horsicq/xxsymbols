/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYMBOLS_TARGET_H
#define XXSYMBOLS_TARGET_H
#include "xxsymbols/xxsym_defs.h"
#include "xxfclib/io/xx_io.h"
#ifdef __cplusplus
extern "C" {
#endif
/* Returns a static triple, or NULL. Reads from start and resets position to 0. */
XXSYM_API const char *xxsym_target_detect_device(xx_io_device *device);
XXSYM_API const char *xxsym_target_detect_file(const char *path);
XXSYM_API uint32_t xxsym_pdb_machine_pointer_size(uint16_t machine);
#ifdef __cplusplus
}
#endif
#endif
