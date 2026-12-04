/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYMBOLS_DEFS_H
#define XXSYMBOLS_DEFS_H
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#if defined(_WIN32) && !defined(XXSYMBOLS_STATIC)
#if defined(XXSYMBOLS_BUILDING_LIBRARY)
#define XXSYM_API __declspec(dllexport)
#else
#define XXSYM_API __declspec(dllimport)
#endif
#elif defined(__GNUC__) && defined(XXSYMBOLS_BUILDING_LIBRARY) && !defined(XXSYMBOLS_STATIC)
#define XXSYM_API __attribute__((visibility("default")))
#else
#define XXSYM_API
#endif
#define XXSYMBOLS_VERSION_MAJOR 0
#define XXSYMBOLS_VERSION_MINOR 1
#define XXSYMBOLS_VERSION_PATCH 0
#define XXSYMBOLS_VERSION_STRING "0.1.0"
#ifdef __cplusplus
extern "C" {
#endif
typedef void (*xxsym_message_fn)(void *, bool, const char *);
typedef bool (*xxsym_cancel_fn)(void *);
typedef void (*xxsym_progress_fn)(void *, int, uint64_t, uint64_t);
/* Query APIs use status returns; output arguments are valid only on OK,
 * except AMBIGUOUS (the documented best candidate is also returned). */
typedef enum xxsym_status {
    XXSYM_OK = 0, XXSYM_E_INVALID_ARGUMENT, XXSYM_E_OUT_OF_MEMORY,
    XXSYM_E_NOT_FOUND, XXSYM_E_NOT_IMPLEMENTED, XXSYM_E_UNSUPPORTED,
    XXSYM_E_IO, XXSYM_E_BAD_FORMAT, XXSYM_E_CANCELLED, XXSYM_E_LIMIT,
    XXSYM_E_AMBIGUOUS, XXSYM_E_UNAVAILABLE, XXSYM_E_BUFFER_TOO_SMALL,
    XXSYM_E_OVERLAP, XXSYM_E_END
} xxsym_status;
XXSYM_API const char *xxsym_version(void);
/* Free direct string/buffer results here, including dwarf_export_to_string.
 * Aggregate results have their own *_free functions. */
XXSYM_API void xxsym_free(void *pointer);
#ifdef __cplusplus
}
#endif
#endif
