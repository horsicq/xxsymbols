/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* GNU DWARF-4 .debug_loc.dwo uses indexed addresses and a u16 expression
 * length, rather than the address pairs used in .debug_loc. */
static int dw_gnu_loc_next(dw_address *address, const uint8_t *p, size_t size, size_t *at,
                            uint64_t *lo, uint64_t *hi, const uint8_t **expression, size_t *length)
{
    while (*at < size)
    {
        uint8_t kind = p[(*at)++];
        uint64_t a, b;
        if (!kind) return XX_DWARF_LOCLISTS_END;
        if (kind > 3 || !xxsym_s_uleb(p, size, at, &a))
            return XX_DWARF_LOCLISTS_MALFORMED;
        /* GNU .debug_loc.dwo defines only end, base_address_selection,
         * start_end and start_length (0..3). There is no GNU kind 4 offset
         * pair; DWARF-5 DW_LLE_offset_pair belongs to .debug_loclists instead.
         * GNU start entries use absolute address indexes, so a preceding
         * unused base-selection index need not resolve. */
        if (kind == 1) continue;
        if (!dw_addr(address, a, lo)) return XX_DWARF_LOCLISTS_MALFORMED;
        if (kind == 2)
        {
            if (!xxsym_s_uleb(p, size, at, &b) || !dw_addr(address, b, hi)) return XX_DWARF_LOCLISTS_MALFORMED;
        }
        else
        {
            if (size - *at < 4) return XX_DWARF_LOCLISTS_MALFORMED;
            b = xx_query_read_uint(p + *at, 4, address->state->s.info.big_endian);
            *at += 4;
            if (b > UINT64_MAX - *lo) return XX_DWARF_LOCLISTS_MALFORMED;
            *hi = *lo + b;
        }
        if (*hi < *lo || size - *at < 2) return XX_DWARF_LOCLISTS_MALFORMED;
        *length = (size_t)xx_query_read_uint(p + *at, 2, address->state->s.info.big_endian);
        *at += 2;
        if (*length > size - *at) return XX_DWARF_LOCLISTS_MALFORMED;
        *expression = p + *at;
        *at += *length;
        return XX_DWARF_LOCLISTS_ENTRY;
    }
    return XX_DWARF_LOCLISTS_MALFORMED;
}
