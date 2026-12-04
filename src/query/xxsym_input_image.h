/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_INPUT_IMAGE_H
#define XXSYM_INPUT_IMAGE_H
#include "xxsym_query_backend.h"

typedef struct xxsym_input_stats
{
    size_t file_reads, device_reads, memory_copies, cache_hits;
    size_t owned_bytes, image_count, provider_opens[6];
    size_t raw_images, peak_raw_images;
} xxsym_input_stats;

/* Image references also retain their input set. The set caches one reference
 * per image; its destruction drops those references. No reference cycle:
 * cached references do not retain the set. All operations are serialized by
 * the caller, under the module/space graph contract. */
xxsym_status xxsym_input_acquire(const xxsym_backend_input *, const xxsym_module_options *, xxsym_input_image **);
xxsym_status xxsym_input_file(xxsym_input_image *, const char *, const xxsym_module_options *, xxsym_input_image **);
/* Cache-only images retain identity metadata, never raw bytes. */
xxsym_status xxsym_input_cached_file(xxsym_input_image *, const char *, const xxsym_module_options *, xxsym_input_image **);
void xxsym_input_retain(xxsym_input_image *);
void xxsym_input_release(xxsym_input_image *);
void xxsym_input_finish(xxsym_input_image *);
const uint8_t *xxsym_input_bytes(const xxsym_input_image *);
size_t xxsym_input_size(const xxsym_input_image *);
void xxsym_input_get_stats(const xxsym_input_image *, xxsym_input_stats *);
void xxsym_input_provider_open(xxsym_input_image *, unsigned);
xxsym_status xxsym_query_input_stats(const xxsym_module *, xxsym_input_stats *);
#endif
