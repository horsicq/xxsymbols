/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_LEB_PRIVATE_H
#define XXSYM_LEB_PRIVATE_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

static inline bool xxsym_s_uleb(const uint8_t *bytes, size_t size, size_t *at, uint64_t *value)
{
    unsigned shift = 0;
    uint8_t byte;
    *value = 0;
    do
    {
        if (*at >= size || shift > 63)
        {
            return false;
        }
        byte = bytes[(*at)++];
        if (shift == 63 && (byte & 126))
        {
            return false;
        }
        *value |= (uint64_t)(byte & 127) << shift;
        shift += 7;
    } while (byte & 128);
    return true;
}
#endif
