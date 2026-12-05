/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_DWARF_PROBE_PRIVATE_H
#define XXSYM_DWARF_PROBE_PRIVATE_H
#include <stdbool.h>
#include <stddef.h>

/* Names of one directory, ASCII-lowercased and sorted. All storage comes from
 * xx_mem (one name buffer, one offset array, one pointer array). */
typedef struct xxsym_dwarf_dir_names
{
    char *buffer;
    char **names;
    size_t count;
} xxsym_dwarf_dir_names;

enum
{
    XXSYM_DWARF_DIR_NOMEM = -2,   /* an xx_mem allocation failed */
    XXSYM_DWARF_DIR_UNKNOWN = -1, /* cannot prove absence: the caller opens */
    XXSYM_DWARF_DIR_LISTED = 1    /* complete listing (empty when the directory is missing) */
};

/* Length of the directory part of path, separator included. Separators are
 * platform-specific: '/' and '\\' on Windows, only '/' elsewhere (a POSIX
 * backslash is an ordinary file-name character). */
size_t xxsym_dwarf_dir_length(const char *path);
/* List dir ("" is the current directory). The directory is resolved exactly
 * like the input loader resolves file paths (Windows: full path, extended
 * "\\?\" form beyond the legacy length limit). A listing is only reported when
 * it is complete and every entry is printable ASCII; any other outcome
 * (including a path this function cannot prepare the same way) is UNKNOWN.
 * Both the long and the 8.3 name of a Windows entry are listed. */
int xxsym_dwarf_list_dir(const char *dir, xxsym_dwarf_dir_names *out);
/* True only when the file system positively reports that path does not exist
 * (Windows ERROR_FILE_NOT_FOUND / ERROR_PATH_NOT_FOUND, POSIX ENOENT /
 * ENOTDIR) for the same path preparation as the input loader. Any other
 * outcome (sharing violation, access denied, path not preparable) is false. */
bool xxsym_dwarf_path_absent(const char *path);
/* Spelling-independent key of a path for diagnostics deduplication: Windows
 * full path with '\\' separators and ASCII case folded; POSIX path with
 * repeated '/' and "/./" collapsed. Returns false (out unspecified) when the
 * key cannot be formed; the caller then uses the literal path. */
bool xxsym_dwarf_path_key(const char *path, char *out, size_t size);
/* True when name (printable ASCII) may exist in the listing; the comparison
 * is ASCII case-insensitive on every platform, so it never rules out a name
 * that a case-insensitive file system would open. */
bool xxsym_dwarf_dir_may_have(const xxsym_dwarf_dir_names *names, const char *name);
void xxsym_dwarf_dir_names_free(xxsym_dwarf_dir_names *names);
#endif
