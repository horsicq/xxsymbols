/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Version 2 has a u32 version; version 5 has a u16 and zero u16 padding. */
static bool dw_dwp_header(const uint8_t *p, size_t size, bool be, uint32_t *version)
{
    uint64_t v;
    if (!p || size < 16) return false;
    v = xx_query_read_uint(p, 4, be);
    if (v == 2) { *version = 2; return true; }
    if (xx_query_read_uint(p, 2, be) != 5 || xx_query_read_uint(p + 2, 2, be)) return false;
    *version = 5;
    return true;
}
