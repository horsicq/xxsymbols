/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxfclib/algo/deflate/xx_deflate.h"
#include "xxfclib/algo/zstd/xx_zstd.h"
#include "xxfclib/formats/executable/dwarf/xx_dwarf.h"
#include <stdio.h>
#include <string.h>

#ifdef XXSYM_ZSTAT_OOM
__declspec(dllimport) void oom_test_arm(size_t nth);
__declspec(dllimport) size_t oom_test_count(void);
__declspec(dllimport) size_t oom_test_injected(void);
__declspec(dllimport) ptrdiff_t oom_test_live(void);
#endif

static unsigned checks, failures, retries;
#define CHECK(x) do { checks++; if (!(x)) { fprintf(stderr, "ZSTAT line %d: %s\n", __LINE__, #x); return 1; } } while (0)
#include "zstat_count_cases.h"
static const uint8_t plain[] = {'a', 'b', 'c', 0};
static const uint8_t zlib_data[] = {120,156,75,76,74,102,0,0,3,116,1,39};
static const uint8_t zstd_data[] = {0x28,0xb5,0x2f,0xfd,0x20,4,0x21,0,0,'a','b','c',0};
static const uint8_t gnu_data[] = {90,76,73,66,0,0,0,0,0,0,0,4,120,156,75,76,74,102,0,0,3,116,1,39};

static int input_error_before_limit(void)
{
    static const uint8_t raw[] = {0x9b,0x90,0x98,0x98,0x98,0x08,0x24};
    static const uint8_t wrapped[] = {0x78,0x9c,0x9b,0x90,0x98,0x98,0x98,0x08,0x24};
    static const uint8_t expected[] = {0x90,'a','a','a','a',0xcc,0xcc,0xcc};
    uint8_t output[sizeof(expected)], legacy[sizeof(expected)];
    xx_deflate_decode_status status;
    size_t written, legacy_written;
    unsigned wrapper;
    for (wrapper = 0; wrapper < 2; wrapper++) {
        memset(output, 0xcc, sizeof(output));
        memset(legacy, 0xcc, sizeof(legacy));
        if (wrapper) {
            CHECK(!xx_zlib_stream_decode_memory_ex(wrapped, sizeof(wrapped), output, 5, &written, &status));
            CHECK(!xx_zlib_stream_decode_memory(wrapped, sizeof(wrapped), legacy, 5, &legacy_written));
        } else {
            CHECK(!xx_deflate_decompress_memory_ex(raw, sizeof(raw), output, 5, &written, false, &status));
            CHECK(!xx_deflate_decompress_memory(raw, sizeof(raw), legacy, 5, &legacy_written, false));
        }
        CHECK(status == XX_DEFLATE_DECODE_BAD_DATA);
        CHECK(written == (wrapper ? 0U : 5U) && written == legacy_written);
        CHECK(!memcmp(output, expected, sizeof(output)) && !memcmp(output, legacy, sizeof(output)));
    }
    return 0;
}

static int decoder_cases(void)
{
    uint8_t output[16], bad[sizeof(zstd_data)];
    xx_deflate_decode_status ds;
    xx_zstd_decode_status zs;
    size_t written;
    bool more;
    CHECK(input_error_before_limit() == 0);
    CHECK(xx_zlib_stream_decode_memory_ex(zlib_data, sizeof(zlib_data), output, sizeof(plain), &written, &ds));
    CHECK(ds == XX_DEFLATE_DECODE_OK && written == sizeof(plain) && !memcmp(output, plain, sizeof(plain)));
    CHECK(xx_zlib_stream_decode_memory(zlib_data, sizeof(zlib_data) - 4, output, sizeof(plain), &written));
    CHECK(written == sizeof(plain)); /* Historical optional trailer. */
    CHECK(xx_zlib_stream_decode_memory_ex(zlib_data, sizeof(zlib_data), output, sizeof(plain), NULL, NULL));
    CHECK(!xx_zlib_stream_decode_memory_ex(zlib_data, sizeof(zlib_data), output, 1, &written, &ds));
    CHECK(ds == XX_DEFLATE_DECODE_LIMIT && written == 0);
    CHECK(!xx_zlib_stream_decode_memory_ex(NULL, 0, output, sizeof(output), &written, &ds));
    CHECK(ds == XX_DEFLATE_DECODE_BAD_DATA && written == 0);
    memcpy(bad, zlib_data, sizeof(zlib_data)); bad[2] = 6;
    CHECK(!xx_zlib_stream_decode_memory_ex(bad, sizeof(zlib_data), output, sizeof(plain), &written, &ds));
    CHECK(ds == XX_DEFLATE_DECODE_BAD_DATA && written == 0);
    CHECK(!xx_zlib_stream_decode_memory(bad, sizeof(zlib_data), output, sizeof(plain), &written));
    CHECK(xx_deflate_decompress_memory_ex(zlib_data + 2, 0, output, sizeof(output), &written, false, &ds));
    CHECK(ds == XX_DEFLATE_DECODE_OK && written == 0);
    CHECK(xx_deflate_decompress_memory_ex(zlib_data + 2, sizeof(zlib_data) - 2, NULL, 0, &written, false, &ds));
    CHECK(ds == XX_DEFLATE_DECODE_OK && written == sizeof(plain));
    CHECK(xx_zstd_decompress_memory_ex(zstd_data, sizeof(zstd_data), output, sizeof(plain), &written, &zs));
    CHECK(zs == XX_ZSTD_DECODE_OK && written == sizeof(plain) && !memcmp(output, plain, sizeof(plain)));
    CHECK(xx_zstd_decompress_memory(zstd_data, sizeof(zstd_data), output, sizeof(plain), &written));
    CHECK(xx_zstd_decompress_memory_ex(zstd_data, sizeof(zstd_data), output, sizeof(plain), NULL, NULL));
    CHECK(xx_zstd_decompress_memory_bounded_ex(zstd_data, sizeof(zstd_data), output, sizeof(output), &written, &more));
    CHECK(written == sizeof(plain) && !more);
    CHECK(!xx_zstd_decompress_memory_ex(zstd_data, sizeof(zstd_data), output, 1, &written, &zs));
    CHECK(zs == XX_ZSTD_DECODE_LIMIT && written == 0);
    CHECK(!xx_zstd_decompress_memory_ex(zstd_data, sizeof(zstd_data), output, sizeof(output), &written, &zs));
    CHECK(zs == XX_ZSTD_DECODE_BAD_DATA && written == 0); /* Exact-size mismatch. */
    memcpy(bad, zstd_data, sizeof(bad)); bad[6] = 7;
    CHECK(!xx_zstd_decompress_memory_ex(bad, sizeof(bad), output, sizeof(plain), &written, &zs));
    CHECK(zs == XX_ZSTD_DECODE_BAD_DATA && written == 0);
    CHECK(!xx_zstd_decompress_memory(bad, sizeof(bad), output, sizeof(plain), &written));
    CHECK(!xx_zstd_decompress_memory_ex(NULL, 0, output, sizeof(output), &written, &zs));
    CHECK(zs == XX_ZSTD_DECODE_BAD_DATA && written == 0);
#ifdef XXSYM_ZSTAT_OOM
    {
        unsigned kind;
        ptrdiff_t live = oom_test_live();
        for (kind = 0; kind < 4; kind++) {
            size_t n, count;
            oom_test_arm(0);
            if (kind == 3) CHECK(xx_zstd_decompress_memory_ex(zstd_data, sizeof(zstd_data), output, sizeof(plain), &written, &zs));
            else if (kind == 2) CHECK(xx_deflate_decompress_memory_ex(zlib_data + 2, sizeof(zlib_data) - 2, NULL, 0, &written, false, &ds));
            else if (kind == 1) CHECK(xx_deflate_decompress_memory_ex(zlib_data + 2, sizeof(zlib_data) - 2, output, sizeof(plain), &written, false, &ds));
            else CHECK(xx_zlib_stream_decode_memory_ex(zlib_data, sizeof(zlib_data), output, sizeof(plain), &written, &ds));
            count = oom_test_count();
            CHECK(count == (kind == 2 ? 2U : 1U));
            printf("ZSTAT_DECODER: kind=%u allocations=%zu\n", kind, count);
            for (n = 1; n <= count; n++) {
                bool ok;
                oom_test_arm(n);
                if (kind == 3) ok = xx_zstd_decompress_memory_ex(zstd_data, sizeof(zstd_data), output, sizeof(plain), &written, &zs);
                else if (kind == 2) ok = xx_deflate_decompress_memory_ex(zlib_data + 2, sizeof(zlib_data) - 2, NULL, 0, &written, false, &ds);
                else if (kind == 1) ok = xx_deflate_decompress_memory_ex(zlib_data + 2, sizeof(zlib_data) - 2, output, sizeof(plain), &written, false, &ds);
                else ok = xx_zlib_stream_decode_memory_ex(zlib_data, sizeof(zlib_data), output, sizeof(plain), &written, &ds);
                CHECK(!ok && oom_test_injected() == 1);
                CHECK(kind == 3 ? zs == XX_ZSTD_DECODE_OUT_OF_MEMORY : ds == XX_DEFLATE_DECODE_OUT_OF_MEMORY);
                CHECK(written == 0 && oom_test_live() == live);
                failures++;
                oom_test_arm(0);
                if (kind == 3) CHECK(xx_zstd_decompress_memory_ex(zstd_data, sizeof(zstd_data), output, sizeof(plain), &written, &zs));
                else if (kind == 2) CHECK(xx_deflate_decompress_memory_ex(zlib_data + 2, sizeof(zlib_data) - 2, NULL, 0, &written, false, &ds));
                else if (kind == 1) CHECK(xx_deflate_decompress_memory_ex(zlib_data + 2, sizeof(zlib_data) - 2, output, sizeof(plain), &written, false, &ds));
                else CHECK(xx_zlib_stream_decode_memory_ex(zlib_data, sizeof(zlib_data), output, sizeof(plain), &written, &ds));
                CHECK(kind == 3 ? zs == XX_ZSTD_DECODE_OK : ds == XX_DEFLATE_DECODE_OK);
                CHECK(written == sizeof(plain) && oom_test_live() == live);
                retries++;
            }
        }
    }
#endif
    return 0;
}

static int shared_case(void)
{
    xx_dwarf_section section = {0};
    xx_dwarf_section_set set = {0};
    xx_dwarf_open_status status;
    xx_dwarf *dwarf;
    uint8_t bad[sizeof(gnu_data)];
    section.name = ".zdebug_str"; section.data = gnu_data; section.size = sizeof(gnu_data);
    set.sections = &section; set.section_count = 1; set.address_size = 8;
    dwarf = xx_dwarf_open_sections_shared(&set, NULL, UINT32_MAX, &status);
    CHECK(dwarf && status == XX_DWARF_OPEN_OK);
    CHECK(!memcmp(xx_dwarf_get_section_data(dwarf, XX_DWARF_SECTION_STR, NULL), plain, sizeof(plain)));
    xx_dwarf_free(dwarf);
#ifdef XXSYM_ZSTAT_OOM
    {
        size_t n, count;
        ptrdiff_t live = oom_test_live();
        oom_test_arm(0);
        dwarf = xx_dwarf_open_sections_shared(&set, NULL, UINT32_MAX, &status);
        count = oom_test_count();
        CHECK(dwarf && count >= 3);
        xx_dwarf_free(dwarf);
        printf("ZSTAT_SHARED: allocations=%zu\n", count);
        for (n = 1; n <= count; n++) {
            oom_test_arm(n);
            dwarf = xx_dwarf_open_sections_shared(&set, NULL, UINT32_MAX, &status);
            CHECK(!dwarf && status == XX_DWARF_OPEN_OUT_OF_MEMORY && oom_test_injected() == 1);
            CHECK(oom_test_live() == live);
            failures++;
            oom_test_arm(0);
            dwarf = xx_dwarf_open_sections_shared(&set, NULL, UINT32_MAX, &status);
            CHECK(dwarf && status == XX_DWARF_OPEN_OK);
            xx_dwarf_free(dwarf);
            CHECK(oom_test_live() == live);
            retries++;
        }
    }
#endif
    memcpy(bad, gnu_data, sizeof(bad)); bad[14] = 6; section.data = bad;
    CHECK(!xx_dwarf_open_sections_shared(&set, NULL, UINT32_MAX, &status));
    CHECK(status == XX_DWARF_OPEN_BAD_FORMAT);
    return 0;
}

static int file_case(const char *root, const char *name, bool valid)
{
    char path[4096];
    uint8_t bytes[8192];
    FILE *file;
    size_t length;
    xx_io_device *device;
    xx_dwarf *dwarf;
    xx_dwarf_open_status status;
    (void)snprintf(path, sizeof(path), "%s/%s", root, name);
    file = fopen(path, "rb"); CHECK(file != NULL);
    length = fread(bytes, 1, sizeof(bytes), file); fclose(file);
    CHECK(length > 0 && length < sizeof(bytes));
    device = xx_io_mem_open_ro(bytes, length); CHECK(device != NULL);
    dwarf = xx_dwarf_open_fat_slice_checked(device, 0, NULL, &status);
    if (valid) {
        CHECK(dwarf && status == XX_DWARF_OPEN_OK);
        CHECK(!memcmp(xx_dwarf_get_section_data(dwarf, XX_DWARF_SECTION_STR, NULL), plain, sizeof(plain)));
        xx_dwarf_free(dwarf);
    } else CHECK(!dwarf && status == XX_DWARF_OPEN_BAD_FORMAT);
#ifdef XXSYM_ZSTAT_OOM
    if (valid) {
        size_t n, count;
        ptrdiff_t live = oom_test_live();
        CHECK(xx_io_seek(device, 0, SEEK_SET) == 0);
        oom_test_arm(0);
        dwarf = xx_dwarf_open_fat_slice_checked(device, 0, NULL, &status);
        count = oom_test_count();
        CHECK(dwarf && count >= 3);
        xx_dwarf_free(dwarf);
        printf("ZSTAT_OPEN: name=%s allocations=%zu\n", name, count);
        for (n = 1; n <= count; n++) {
            CHECK(xx_io_seek(device, 0, SEEK_SET) == 0);
            oom_test_arm(n);
            dwarf = xx_dwarf_open_fat_slice_checked(device, 0, NULL, &status);
            CHECK(!dwarf && status == XX_DWARF_OPEN_OUT_OF_MEMORY && oom_test_injected() == 1);
            CHECK(oom_test_live() == live);
            failures++;
            oom_test_arm(0);
            CHECK(xx_io_seek(device, 0, SEEK_SET) == 0);
            dwarf = xx_dwarf_open_fat_slice_checked(device, 0, NULL, &status);
            CHECK(dwarf && status == XX_DWARF_OPEN_OK);
            xx_dwarf_free(dwarf);
            CHECK(oom_test_live() == live);
            retries++;
        }
    }
#endif
    xx_io_close(device);
    return 0;
}

int main(int argc, char **argv)
{
    const char *kinds[] = {"gnu", "zlib", "zstd"};
    const char *orders[] = {"le", "be"};
    unsigned kind, order, bits;
    char name[64];
#ifdef XXSYM_ZSTAT_OOM
    ptrdiff_t initial_live = oom_test_live();
#endif
    CHECK(argc == 2);
    CHECK(decoder_cases() == 0);
    CHECK(zstat_count_cases() == 0);
    CHECK(shared_case() == 0);
    for (kind = 0; kind < 3; kind++) for (order = 0; order < 2; order++) for (bits = 32; bits <= 64; bits += 32) {
        (void)snprintf(name, sizeof(name), "%s%u%s.elf", kinds[kind], bits, orders[order]);
        CHECK(file_case(argv[1], name, true) == 0);
        (void)snprintf(name, sizeof(name), "%s%u%s.bad.elf", kinds[kind], bits, orders[order]);
        CHECK(file_case(argv[1], name, false) == 0);
    }
    CHECK(file_case(argv[1], "gnu.macho", true) == 0);
    CHECK(file_case(argv[1], "gnu.fat", true) == 0);
#ifdef XXSYM_ZSTAT_OOM
    CHECK(oom_test_live() == initial_live);
#endif
    printf("ZSTAT: checks=%u valid=15 corrupt=13 decoder_oom_and_open_failures=%u retries=%u leaks=0\n", checks, failures, retries);
    return 0;
}
