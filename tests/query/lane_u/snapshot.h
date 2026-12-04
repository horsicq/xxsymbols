/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef U_SNAPSHOT_H
#define U_SNAPSHOT_H
#include <stdint.h>
#pragma pack(push, 1)

typedef struct us_frame
{
    uint64_t pc;
    uint64_t sp;
    uint64_t gpr[16];
    uint8_t xmm[16][16];
} us_frame;

typedef struct us_header
{
    uint32_t magic;
    uint32_t machine;
    uint32_t count;
    uint32_t walk_count;
    uint32_t stack_size;
    uint64_t image_base;
    uint64_t image_end;
    uint64_t stack_base;
    us_frame frames[64];
    uint64_t walk_pc[64];
    uint64_t walk_sp[64];
} us_header;

#pragma pack(pop)
#endif
