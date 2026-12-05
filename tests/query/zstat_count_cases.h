/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_ZSTAT_COUNT_CASES_H
#define XXSYM_ZSTAT_COUNT_CASES_H

#include <stdlib.h>

#if SIZE_MAX == UINT32_MAX
static void zstat_count_bits(uint8_t *data, size_t *position, unsigned value, unsigned width)
{
    unsigned i;
    for (i = 0; i < width; i++, (*position)++) {
        data[*position / 8U] |= (uint8_t)(((value >> i) & 1U) << (*position % 8U));
    }
}

static unsigned zstat_count_reverse(unsigned value, unsigned width)
{
    unsigned result = 0;
    while (width--) { result = (result << 1) | (value & 1U); value >>= 1; }
    return result;
}

static int zstat_count_cases(void)
{
    /* A fixed-Huffman Deflate64 stream: one literal and 65534 matches of
     * length 65538 produce 2^32 - 3 bytes from fewer than 238 KiB of input.
     * Two literals reach SIZE_MAX; a length-three match reaches 2^32. */
    const size_t capacity = 238000U;
    uint8_t *data = (uint8_t *)malloc(capacity);
    unsigned tail, i;
    CHECK(data != NULL);
    for (tail = 0; tail < 3; tail++) {
        size_t position = 0, written = 999U;
        xx_deflate_decode_status status;
        bool ok;
        memset(data, 0, capacity);
        zstat_count_bits(data, &position, 3U, 3U);
        zstat_count_bits(data, &position, zstat_count_reverse(0x71U, 8U), 8U); /* A */
        for (i = 0; i < 65534U; i++) {
            zstat_count_bits(data, &position, zstat_count_reverse(0xc5U, 8U), 8U); /* 285 */
            zstat_count_bits(data, &position, 65535U, 16U);
            zstat_count_bits(data, &position, 0U, 5U); /* distance one */
        }
        if (tail == 1) {
            zstat_count_bits(data, &position, zstat_count_reverse(0x71U, 8U), 8U);
            zstat_count_bits(data, &position, zstat_count_reverse(0x71U, 8U), 8U);
        } else if (tail == 2) {
            zstat_count_bits(data, &position, zstat_count_reverse(1U, 7U), 7U); /* length 3 */
            zstat_count_bits(data, &position, 0U, 5U);
        }
        zstat_count_bits(data, &position, 0U, 7U); /* EOB */
        CHECK(position <= capacity * 8U);
        ok = xx_deflate_decompress_memory_ex(data, (position + 7U) / 8U, NULL, 0, &written, true, &status);
        if (tail == 2) {
            CHECK(!ok && status == XX_DEFLATE_DECODE_LIMIT && written == SIZE_MAX - 2U);
            CHECK(!xx_deflate_decompress_memory_ex(data, (position + 7U) / 8U, NULL, 0, &written, true, NULL));
            CHECK(written == SIZE_MAX - 2U);
            CHECK(xx_deflate_decompress_memory(data, (position + 7U) / 8U, NULL, 0, &written, true));
            CHECK(written == 0U); /* Historical size_t wrap stays in the legacy API. */
        } else {
            CHECK(ok && status == XX_DEFLATE_DECODE_OK);
            CHECK(written == (tail == 1 ? SIZE_MAX : SIZE_MAX - 2U));
        }
    }
    free(data);
    printf("COUNT32_REGRESSION: below=OK exact_SIZE_MAX=OK overflow=LIMIT legacy_wrap=unchanged null_status=LIMIT\n");
    return 0;
}
#else
static int zstat_count_cases(void) { return 0; }
#endif
#endif
