/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_target.h"
#include "xxsymbols/xxsym_dwarf.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "target check failed line %d: %s\n", __LINE__, #x); return 1; } } while (0)
static void u32(unsigned char *p, uint32_t v, bool big)
{
    unsigned i;
    for (i = 0; i < 4; i++) p[big ? 3 - i : i] = (unsigned char)(v >> (8 * i));
}
static int target(unsigned char *bytes, size_t size, const char *expected)
{
    xx_io_device *device = xx_io_mem_open_ro(bytes, size);
    const char *found;
    CHECK(device);
    CHECK(xx_io_seek64(device, 3, SEEK_SET) >= 0);
    CHECK(xx_io_tell(device) == 3);
    found = xxsym_target_detect_device(device);
    CHECK(expected ? found && !strcmp(found, expected) : !found);
    CHECK(xx_io_tell(device) == 0);
    xx_io_close(device);
    return 0;
}
int main(void)
{
    unsigned char b[256] = {0};
    unsigned wide, big;
    memcpy(b, "\177ELF", 4); b[5] = 1; b[18] = 62;
    CHECK(!target(b, sizeof(b), "x86_64-linux-gnu"));
    b[5] = 2; b[18] = 0; b[19] = 183;
    CHECK(!target(b, sizeof(b), "aarch64_be-linux-gnu"));
    for (wide = 0; wide < 2; wide++) for (big = 0; big < 2; big++) {
        memset(b, 0, sizeof(b));
        u32(b, wide ? 0xcafebabfU : 0xcafebabeU, big != 0);
        u32(b + 4, 1, big != 0);
        if (wide) { u32(b + 16, big ? 0 : 128, big != 0); u32(b + 20, big ? 128 : 0, big != 0); }
        else u32(b + 16, 128, big != 0);
        u32(b + 128, 0xfeedfacfU, big != 0); u32(b + 132, 0x100000cU, big != 0);
        CHECK(!target(b, sizeof(b), "arm64-apple-macos11"));
    }
    memset(b, 0, sizeof(b)); b[0] = 'M'; b[1] = 'Z'; u32(b + 60, 128, false);
    memcpy(b + 128, "PE\0\0", 4); b[132] = 0x64; b[133] = 0x86;
    CHECK(!target(b, sizeof(b), "x86_64-w64-mingw32"));
    b[128] = 'X'; CHECK(!target(b, sizeof(b), NULL));
    CHECK(!target(b, 6, NULL));
    CHECK(xxsym_pdb_machine_pointer_size(0xa641) == 8);
    CHECK(xxsym_pdb_machine_pointer_size(0x14c) == 4);
    CHECK(!xxsym_dwarf_supported_container(NULL));
    CHECK(!xxsym_target_detect_device(NULL));
    puts("TARGET PASS ELF LE/BE, Mach-O fat32/fat64 LE/BE, PE, truncation, invalid input");
    return 0;
}
