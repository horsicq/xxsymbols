/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef R2_OOM_PLAIN_H
#define R2_OOM_PLAIN_H
#include <stdlib.h>
#include <stddef.h>
__declspec(dllimport) void *oom_malloc(size_t size);
__declspec(dllimport) void *oom_calloc(size_t count, size_t size);
__declspec(dllimport) void *oom_realloc(void *ptr, size_t size);
__declspec(dllimport) void oom_finish(int status);
#ifndef OOM_WRAPPER
#define malloc oom_malloc
#define calloc oom_calloc
#define realloc oom_realloc
#endif
#endif
