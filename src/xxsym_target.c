/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_target.h"
#include <stdio.h>
#include <string.h>
static uint32_t target_u32(const uint8_t *p, bool big)
{
    return big ? ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3] :
                 ((uint32_t)p[3] << 24) | ((uint32_t)p[2] << 16) | ((uint32_t)p[1] << 8) | p[0];
}

/* Inspect the input, never the host. The reader selects the first fat slice. */
const char *xxsym_target_detect_device(xx_io_device *device)
{
    uint8_t bytes[64];
    if (!device) return NULL;
    if (xx_io_seek64(device, 0, SEEK_SET) < 0) return NULL;
    const char *target = NULL;
    uint32_t machine, magic;
    bool big;

    if (xx_io_read(device, bytes, sizeof(bytes)) != sizeof(bytes)) goto done;
    magic = target_u32(bytes, true);
    if (magic == 0xcafebabeU || magic == 0xbebafecaU || magic == 0xcafebabfU || magic == 0xbfbafecaU) {
        bool wide = magic == 0xcafebabfU || magic == 0xbfbafecaU;
        uint64_t offset;
        big = bytes[0] == 0xcaU;
        if (!target_u32(bytes + 4, big)) goto done;
        offset = target_u32(bytes + 16, big);
        if (wide) offset = big ? (offset << 32) | target_u32(bytes + 20, big) :
                               offset | ((uint64_t)target_u32(bytes + 20, big) << 32);
        if (offset > INT64_MAX || xx_io_seek64(device, (int64_t)offset, SEEK_SET) < 0 ||
            xx_io_read(device, bytes, sizeof(bytes)) != sizeof(bytes)) goto done;
    }
    if (!memcmp(bytes, "\177ELF", 4)) {
        big = bytes[5] == 2;
        machine = big ? (uint32_t)bytes[18] * 256 + bytes[19] : (uint32_t)bytes[19] * 256 + bytes[18];
        switch (machine) {
            case 3: target = "i686-linux-gnu"; break;
            case 62: target = "x86_64-linux-gnu"; break;
            case 183: target = big ? "aarch64_be-linux-gnu" : "aarch64-linux-gnu"; break;
            case 40: target = big ? "armeb-linux-gnueabihf" : "armv7-linux-gnueabihf"; break;
            case 21: target = big ? "powerpc64-linux-gnu" : "powerpc64le-linux-gnu"; break;
            case 243: target = "riscv64-linux-gnu"; break;
            default: break;
        }
    } else if (target_u32(bytes, true) == 0xfeedfaceU || target_u32(bytes, true) == 0xfeedfacfU ||
               target_u32(bytes, false) == 0xfeedfaceU || target_u32(bytes, false) == 0xfeedfacfU) {
        big = bytes[0] == 0xfeU;
        machine = target_u32(bytes + 4, big);
        target = machine == 0x1000007 ? "x86_64-apple-macos11" : machine == 0x100000c ? "arm64-apple-macos11" :
                 machine == 7 ? "i686-apple-macos10" : NULL;
    } else {
        if (bytes[0] == 'M' && bytes[1] == 'Z') {
            if (xx_io_seek64(device, target_u32(bytes + 60, false), SEEK_SET) < 0 ||
                xx_io_read(device, bytes, 6) != 6 || memcmp(bytes, "PE\0\0", 4)) goto done;
            machine = (uint32_t)bytes[4] + (uint32_t)bytes[5] * 256;
        } else {
            machine = (uint32_t)bytes[0] + (uint32_t)bytes[1] * 256;
        }
        target = machine == 0x8664 ? "x86_64-w64-mingw32" : machine == 0x14c ? "i686-w64-mingw32" :
                 machine == 0xaa64 ? "aarch64-w64-mingw32" : NULL;
    }
done:
    xx_io_seek64(device, 0, SEEK_SET);
    return target;
}


const char *xxsym_target_detect_file(const char *path)
{
    xx_io_device *device = path ? xx_io_file_open(path, "rb") : NULL;
    const char *result = device ? xxsym_target_detect_device(device) : NULL;
    if (device) xx_io_close(device);
    return result;
}
uint32_t xxsym_pdb_machine_pointer_size(uint16_t machine)
{
    return machine == 0x8664 || machine == 0xaa64 || machine == 0x200 || machine == 0xa641 || machine == 0xa64e ? 8u : 4u;
}
