/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_ADAPTERS_PRIVATE_H
#define XXSYM_ADAPTERS_PRIVATE_H
#include "xxsymbols/xxsym_adapters.h"
/* Adapter-only cache generation reset. No borrowed cache result escapes its
 * adapter lock. Keep the reusable worker alive across generations. */
void xxsym_adapter_cache_reset(xxsym_name_cache *);
/* Batch form of xxsym_demangle_name: status[i]/out[i] equal what
 * xxsym_demangle_name(raw[i], &out[i]) returns. All names are demangled on
 * one large-stack worker thread instead of one new thread per long name.
 * out[i] is owned (xxsym_free) when status[i] is XXSYM_OK, else NULL. */
void xxsym_demangle_names(const char *const *raw, size_t count, char **out, xxsym_status *status);
#endif
