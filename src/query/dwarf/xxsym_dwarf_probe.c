/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Directory listings for the split-DWARF companion search. A listing only
 * lets the caller skip opening a candidate that provably is not there; every
 * doubtful case reports UNKNOWN and the caller opens the file as before. */
#include "xxsym_dwarf_probe_private.h"
#include "xxfclib/memory/xx_memory.h"
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <dirent.h>
#include <errno.h>
#include <sys/stat.h>
#endif

/* Bounds: larger directories are not cached (the caller just opens). */
#define DW_PROBE_MAX_NAMES ((size_t)1 << 20)
#define DW_PROBE_MAX_BYTES ((size_t)64 << 20)
#define DW_PROBE_MAX_DIR 2000u /* below DW_PROBE_WIDE: longer directories are UNKNOWN */

typedef struct dw_list_builder
{
    char *buffer;
    size_t size, capacity;
    size_t *offsets;
    size_t count, offset_capacity;
} dw_list_builder;

static void dw_list_builder_free(dw_list_builder *b)
{
    xx_mem_free(b->buffer);
    xx_mem_free(b->offsets);
    memset(b, 0, sizeof(*b));
}

/* Returns LISTED to continue, UNKNOWN for a non-ASCII or oversized listing,
 * NOMEM on allocation failure. wide is either a UTF-16 or a narrow name. */
static int dw_list_add(dw_list_builder *b, const void *name, bool wide)
{
    size_t length = 0, i;
    if (wide)
    {
#ifdef _WIN32
        const wchar_t *w = (const wchar_t *)name;
        while (w[length]) length++;
#endif
    }
    else
    {
        length = strlen((const char *)name);
    }
    if (!length)
        return XXSYM_DWARF_DIR_LISTED;
    if (b->count >= DW_PROBE_MAX_NAMES || length > DW_PROBE_MAX_BYTES || b->size > DW_PROBE_MAX_BYTES - length - 1)
        return XXSYM_DWARF_DIR_UNKNOWN;
    if (b->size + length + 1 > b->capacity)
    {
        size_t capacity = b->capacity ? b->capacity : 4096;
        char *grown;
        while (capacity < b->size + length + 1)
            capacity *= 2; /* bounded by 2 * DW_PROBE_MAX_BYTES */
        grown = (char *)xx_mem_realloc(b->buffer, capacity);
        if (!grown)
            return XXSYM_DWARF_DIR_NOMEM;
        b->buffer = grown;
        b->capacity = capacity;
    }
    if (b->count == b->offset_capacity)
    {
        size_t capacity = b->offset_capacity ? b->offset_capacity * 2 : 256;
        size_t *grown;
        if (capacity > SIZE_MAX / sizeof(*grown))
            return XXSYM_DWARF_DIR_UNKNOWN;
        grown = (size_t *)xx_mem_realloc(b->offsets, capacity * sizeof(*grown));
        if (!grown)
            return XXSYM_DWARF_DIR_NOMEM;
        b->offsets = grown;
        b->offset_capacity = capacity;
    }
    for (i = 0; i < length; i++)
    {
        unsigned c;
#ifdef _WIN32
        c = wide ? (unsigned)((const wchar_t *)name)[i] : (unsigned char)((const char *)name)[i];
#else
        c = (unsigned char)((const char *)name)[i];
#endif
        /* Non-ASCII names could equal an ASCII candidate under file-system
         * case folding or normalization: such a directory is not cached. */
        if (c < 0x20 || c > 0x7e)
            return XXSYM_DWARF_DIR_UNKNOWN;
        if (c >= 'A' && c <= 'Z')
            c += 'a' - 'A';
        b->buffer[b->size + i] = (char)c;
    }
    b->buffer[b->size + length] = 0;
    b->offsets[b->count++] = b->size;
    b->size += length + 1;
    return XXSYM_DWARF_DIR_LISTED;
}

static int dw_list_compare(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

static int dw_list_finish(dw_list_builder *b, xxsym_dwarf_dir_names *out)
{
    size_t i;
    if (b->count > SIZE_MAX / sizeof(char *))
    {
        dw_list_builder_free(b);
        return XXSYM_DWARF_DIR_UNKNOWN;
    }
    out->names = (char **)xx_mem_alloc((b->count ? b->count : 1) * sizeof(char *));
    if (!out->names)
    {
        dw_list_builder_free(b);
        return XXSYM_DWARF_DIR_NOMEM;
    }
    for (i = 0; i < b->count; i++)
        out->names[i] = b->buffer + b->offsets[i];
    qsort(out->names, b->count, sizeof(char *), dw_list_compare);
    out->buffer = b->buffer;
    out->count = b->count;
    b->buffer = NULL;
    dw_list_builder_free(b);
    return XXSYM_DWARF_DIR_LISTED;
}

size_t xxsym_dwarf_dir_length(const char *path)
{
    size_t i, at = 0;
    for (i = 0; path[i]; i++)
    {
#ifdef _WIN32
        if (path[i] == '/' || path[i] == '\\')
#else
        if (path[i] == '/')
#endif
            at = i + 1;
    }
    return at;
}

/* Printable ASCII without wildcard/quote/redirection characters. */
static bool dw_plain_path(const char *path, size_t n)
{
    size_t i;
    for (i = 0; i < n; i++)
    {
        unsigned char c = (unsigned char)path[i];
        if (c < 0x20 || c > 0x7e || c == '*' || c == '?' || c == '"' || c == '<' || c == '>' || c == '|')
            return false;
    }
    return true;
}

#ifdef _WIN32
#define DW_PROBE_WIDE 2048u
/* The input loader's path preparation (xxsym_input_image.c,
 * input_win_api_path): the path resolved by GetFullPathNameW with '\\'
 * separators; beyond the legacy MAX_PATH limit the extended "\\?\" form of
 * that same full path. reserve wide characters are left free for a suffix.
 * UNC, device and already-extended paths are not prepared (false). */
static bool dw_win_prepare(const char *path, size_t n, wchar_t *out, size_t out_count, size_t reserve, size_t *length)
{
    wchar_t text[DW_PROBE_WIDE], full[DW_PROBE_WIDE];
    DWORD got;
    size_t i, at = 0;
    if (n + 2 > DW_PROBE_WIDE || !dw_plain_path(path, n))
        return false;
    for (i = 0; i < n; i++)
        text[i] = (wchar_t)(unsigned char)path[i];
    if (!n)
        text[n++] = L'.';
    text[n] = 0;
    if (n >= 2 && (text[0] == L'\\' || text[0] == L'/') && (text[1] == L'\\' || text[1] == L'/'))
        return false;
    got = GetFullPathNameW(text, DW_PROBE_WIDE, full, NULL);
    if (!got || got >= DW_PROBE_WIDE)
        return false;
    for (i = 0; i < got; i++)
        if (full[i] == L'/')
            full[i] = L'\\';
    if (got >= 2 && full[0] == L'\\' && full[1] == L'\\')
        return false;
    if ((size_t)got + reserve >= MAX_PATH)
    {
        if (out_count < 4)
            return false;
        out[at++] = L'\\';
        out[at++] = L'\\';
        out[at++] = L'?';
        out[at++] = L'\\';
    }
    if (at + got + reserve + 1 > out_count)
        return false;
    for (i = 0; i < got; i++)
        out[at++] = full[i];
    out[at] = 0;
    *length = at;
    return true;
}
#endif

int xxsym_dwarf_list_dir(const char *dir, xxsym_dwarf_dir_names *out)
{
    dw_list_builder b;
    size_t n;
    int result = XXSYM_DWARF_DIR_LISTED;
    memset(&b, 0, sizeof(b));
    memset(out, 0, sizeof(*out));
    if (!dir)
        return XXSYM_DWARF_DIR_UNKNOWN;
    n = strlen(dir);
    if (n > DW_PROBE_MAX_DIR || !dw_plain_path(dir, n))
        return XXSYM_DWARF_DIR_UNKNOWN;
#ifdef _WIN32
    {
        wchar_t pattern[DW_PROBE_WIDE + 8];
        WIN32_FIND_DATAW data;
        HANDLE find;
        DWORD error;
        size_t at = 0;
        if (!dw_win_prepare(dir, n, pattern, sizeof(pattern) / sizeof(pattern[0]), 2, &at))
            return XXSYM_DWARF_DIR_UNKNOWN;
        if (pattern[at - 1] != L'\\')
            pattern[at++] = L'\\';
        pattern[at++] = L'*';
        pattern[at] = 0;
        find = FindFirstFileExW(pattern, FindExInfoStandard, &data, FindExSearchNameMatch, NULL, 0);
        if (find == INVALID_HANDLE_VALUE)
        {
            error = GetLastError();
            /* A missing directory (or an empty root) holds no candidate. */
            if (error == ERROR_PATH_NOT_FOUND || error == ERROR_FILE_NOT_FOUND)
                return dw_list_finish(&b, out);
            return XXSYM_DWARF_DIR_UNKNOWN;
        }
        do
        {
            result = dw_list_add(&b, data.cFileName, true);
            if (result == XXSYM_DWARF_DIR_LISTED && data.cAlternateFileName[0])
                result = dw_list_add(&b, data.cAlternateFileName, true);
        } while (result == XXSYM_DWARF_DIR_LISTED && FindNextFileW(find, &data));
        error = result == XXSYM_DWARF_DIR_LISTED ? GetLastError() : ERROR_NO_MORE_FILES;
        FindClose(find);
        if (result == XXSYM_DWARF_DIR_LISTED && error != ERROR_NO_MORE_FILES)
            result = XXSYM_DWARF_DIR_UNKNOWN;
    }
#else
    {
        DIR *folder = opendir(n ? dir : ".");
        struct dirent *entry;
        if (!folder)
        {
            if (errno == ENOENT || errno == ENOTDIR)
                return dw_list_finish(&b, out);
            return XXSYM_DWARF_DIR_UNKNOWN;
        }
        for (;;)
        {
            errno = 0;
            entry = readdir(folder);
            if (!entry)
            {
                if (errno)
                    result = XXSYM_DWARF_DIR_UNKNOWN;
                break;
            }
            result = dw_list_add(&b, entry->d_name, false);
            if (result != XXSYM_DWARF_DIR_LISTED)
                break;
        }
        closedir(folder);
    }
#endif
    if (result != XXSYM_DWARF_DIR_LISTED)
    {
        dw_list_builder_free(&b);
        return result;
    }
    return dw_list_finish(&b, out);
}

bool xxsym_dwarf_path_absent(const char *path)
{
    size_t n = path ? strlen(path) : 0;
    if (!n || !dw_plain_path(path, n))
        return false;
#ifdef _WIN32
    {
        wchar_t prepared[DW_PROBE_WIDE + 8];
        WIN32_FILE_ATTRIBUTE_DATA data;
        size_t length;
        DWORD error;
        if (!dw_win_prepare(path, n, prepared, sizeof(prepared) / sizeof(prepared[0]), 0, &length))
            return false;
        if (GetFileAttributesExW(prepared, GetFileExInfoStandard, &data))
            return false;
        error = GetLastError();
        return error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND;
    }
#else
    {
        struct stat info;
        if (!stat(path, &info))
            return false;
        return errno == ENOENT || errno == ENOTDIR;
    }
#endif
}

bool xxsym_dwarf_path_key(const char *path, char *out, size_t size)
{
    size_t n = path ? strlen(path) : 0, i;
    if (!n || !size)
        return false;
#ifdef _WIN32
    {
        wchar_t prepared[DW_PROBE_WIDE + 8];
        size_t length;
        if (!dw_plain_path(path, n) || !dw_win_prepare(path, n, prepared, sizeof(prepared) / sizeof(prepared[0]), MAX_PATH, &length))
            return false;
        /* reserve=MAX_PATH always selects the extended form: one spelling. */
        if (length + 1 > size)
            return false;
        for (i = 0; i < length; i++)
        {
            wchar_t c = prepared[i];
            out[i] = (char)(c >= L'A' && c <= L'Z' ? c + (L'a' - L'A') : c);
        }
        out[length] = 0;
        return true;
    }
#else
    {
    size_t at = 0;
    for (i = 0; i < n; i++)
    {
        if (path[i] == '/' && at && out[at - 1] == '/')
            continue;
        if (path[i] == '.' && at && out[at - 1] == '/' && (path[i + 1] == '/' || !path[i + 1]))
        {
            if (path[i + 1] == '/')
                i++;
            continue;
        }
        if (at + 1 >= size)
            return false;
        out[at++] = path[i];
    }
    out[at] = 0;
    return true;
    }
#endif
}

bool xxsym_dwarf_dir_may_have(const xxsym_dwarf_dir_names *names, const char *name)
{
    char folded[256];
    size_t lo = 0, hi = names->count, i, n = strlen(name);
    if (n >= sizeof(folded))
        return true;
    for (i = 0; i <= n; i++)
    {
        char c = name[i];
        folded[i] = c >= 'A' && c <= 'Z' ? (char)(c + 'a' - 'A') : c;
    }
    while (lo < hi)
    {
        size_t mid = lo + (hi - lo) / 2;
        int order = strcmp(names->names[mid], folded);
        if (!order)
            return true;
        if (order < 0)
            lo = mid + 1;
        else
            hi = mid;
    }
    return false;
}

void xxsym_dwarf_dir_names_free(xxsym_dwarf_dir_names *names)
{
    if (!names)
        return;
    xx_mem_free(names->buffer);
    xx_mem_free(names->names);
    memset(names, 0, sizeof(*names));
}
