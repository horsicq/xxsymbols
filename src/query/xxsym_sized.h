/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_SIZED_H
#define XXSYM_SIZED_H
#include "xxsymbols/xxsym_adapters.h"
#include <string.h>
#include "xxsymbols/xxsym_sizes.h"
/* First published sizes are immutable minima. Unknown output tail bytes
 * inside the caller's capacity are zero; bytes beyond it are never touched. */
static inline bool xxsym_sized_valid(const void *out, size_t minimum)
{
    uint32_t size = 0;
    if (out)
        memcpy(&size, out, sizeof(size));
    return size >= minimum && size <= XXSYM_STRUCT_SIZE_MAX;
}
static inline void xxsym_sized_copy(void *out, const void *value, size_t size)
{
    uint32_t capacity;
    uint32_t filled;
    memcpy(&capacity, out, sizeof(capacity));
    /* Defensive even when a caller missed the validation step. */
    if (capacity < sizeof(uint32_t) || capacity > XXSYM_STRUCT_SIZE_MAX)
        return;
    filled = (uint32_t)(capacity < size ? capacity : size);
    memcpy(out, value, filled);
    if (capacity > size)
        memset((uint8_t *)out + size, 0, capacity - size);
    memcpy(out, &filled, sizeof(filled));
}
#endif
