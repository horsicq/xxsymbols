/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_ADAPTER_STATE_H
#define XXSYM_ADAPTER_STATE_H
#include "xxsymbols/xxsym_adapters.h"
#include <xxfclib/threads/xx_threads.h>

struct name_buffer;
struct xxsym_adapter
{
    xx_mutex_t *mutex;
    xxsym_space *space;
    xxsym_name_cache *demangle;
    struct name_buffer **buckets;
    struct name_buffer *oldest;
    struct name_buffer *newest;
    char *oversize;
    size_t bucket_count;
    size_t count;
    size_t bytes;
    size_t max_names;
    size_t max_bytes;
};
#endif
