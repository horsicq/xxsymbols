/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef _WIN32
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#if defined(__APPLE__) && !defined(_DARWIN_C_SOURCE)
#define _DARWIN_C_SOURCE 1 /* st_mtimespec under _POSIX_C_SOURCE */
#endif
#endif
#include "xxsym_input_image.h"
#include "xxfclib/io/xx_io.h"
#include "xxfclib/memory/xx_memory.h"
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#ifdef _WIN32
#include <windows.h>
#include <io.h>

#else
#include <unistd.h>
#include <fcntl.h>
#include <errno.h>
#endif

typedef struct xxsym_input_set
{
    size_t refs;
    xxsym_input_image *images;
    xxsym_input_stats stats;
} xxsym_input_set;

typedef struct input_identity
{
    uint64_t volume, size, mtime_sec, mtime_nsec;
    uint8_t id[16];
    unsigned kind; /* 0: unavailable, 1: Windows 128-bit, 2: legacy/POSIX */
} input_identity;

struct xxsym_input_image
{
    size_t refs, size;
    const uint8_t *bytes;
    uint8_t *owned;
    xxsym_input_set *set;
    xxsym_input_image *next;
    input_identity identity;
};

#ifdef _WIN32
typedef HANDLE input_handle;
#define INPUT_CLOSED NULL
/* Reuse xxfclib's xx_io_windows.c path conversion implementation here.
 * Those helpers are static and its raw-handle API is not exported by the DLL;
 * keeping this private avoids changing xxfclib's ABI or device layout. */
#define INPUT_WIN_PATH_LIMIT 32767U

static wchar_t *input_win_codepage_path(const char *path, UINT codepage, DWORD flags, wchar_t *stack, size_t stack_count)
{
    int length;
    wchar_t *result = stack;
    HANDLE heap = GetProcessHeap();
    if (!path || !stack || stack_count == 0U) return NULL;
    length = MultiByteToWideChar(codepage, flags, path, -1, NULL, 0);
    if (length <= 0 || (size_t)length > INPUT_WIN_PATH_LIMIT) return NULL;
    if ((size_t)length > stack_count) {
        result = (wchar_t *)HeapAlloc(heap, 0, (SIZE_T)length * sizeof(wchar_t));
        if (!result) return NULL;
    }
    if (MultiByteToWideChar(codepage, flags, path, -1, result, length) <= 0) {
        if (result != stack) HeapFree(heap, 0, result);
        return NULL;
    }
    return result;
}

static void input_win_free_path(wchar_t *path, wchar_t *stack)
{
    if (path && path != stack) HeapFree(GetProcessHeap(), 0, path);
}

static wchar_t *input_win_copy_path(const wchar_t *path, size_t length, wchar_t *stack, size_t stack_count)
{
    wchar_t *result = stack;
    size_t i;
    if (length + 1U > stack_count) {
        result = (wchar_t *)HeapAlloc(GetProcessHeap(), 0, (length + 1U) * sizeof(wchar_t));
        if (!result) return NULL;
    }
    for (i = 0U; i <= length; ++i) result[i] = path[i];
    return result;
}

/* Extended paths must be absolute and use backslashes.  Resolve ordinary
 * relative paths before adding the prefix, without requiring a registry or
 * application-manifest change.  Short file API paths retain their previous
 * Win32 interpretation; directory walks request the absolute form so every
 * ancestor can be checked.  Existing extended/device namespaces are retained. */
static wchar_t *input_win_api_path(const wchar_t *path, wchar_t *stack, size_t stack_count, bool absolute)
{
    size_t length = 0U, prefix, skip, i;
    DWORD needed, full_length;
    wchar_t *full, *result;
    if (!path || !stack || !stack_count) return NULL;
    while (length < INPUT_WIN_PATH_LIMIT && path[length]) ++length;
    if (!length || length == INPUT_WIN_PATH_LIMIT) return NULL;
    if (length >= 4U && path[0] == L'\\' && path[1] == L'\\' && (path[2] == L'?' || path[2] == L'.') && path[3] == L'\\')
        return input_win_copy_path(path, length, stack, stack_count);
    needed = GetFullPathNameW(path, 0, NULL, NULL);
    if (!needed || needed > INPUT_WIN_PATH_LIMIT) return NULL;
    full = (wchar_t *)HeapAlloc(GetProcessHeap(), 0, (size_t)needed * sizeof(wchar_t));
    if (!full) return NULL;
    full_length = GetFullPathNameW(path, needed, full, NULL);
    if (!full_length || full_length >= needed) {
        HeapFree(GetProcessHeap(), 0, full);
        return NULL;
    }
    if (full_length < MAX_PATH && length < MAX_PATH && !absolute) {
        HeapFree(GetProcessHeap(), 0, full);
        return input_win_copy_path(path, length, stack, stack_count);
    }
    for (i = 0U; i < full_length; ++i)
        if (full[i] == L'/') full[i] = L'\\';
    /* CreateDirectory's legacy limit also reserves room for an 8.3 name. */
    if (full_length < MAX_PATH - 12U) {
        result = input_win_copy_path(full, full_length, stack, stack_count);
        HeapFree(GetProcessHeap(), 0, full);
        return result;
    }
    skip = full[0] == L'\\' && full[1] == L'\\' ? 2U : 0U;
    prefix = skip ? 8U : 4U;
    length = prefix + (size_t)full_length - skip;
    if (length + 1U > INPUT_WIN_PATH_LIMIT) {
        HeapFree(GetProcessHeap(), 0, full);
        return NULL;
    }
    result = length + 1U <= stack_count ? stack : (wchar_t *)HeapAlloc(GetProcessHeap(), 0, (length + 1U) * sizeof(wchar_t));
    if (result) {
        static const wchar_t local_prefix[] = L"\\\\?\\";
        static const wchar_t unc_prefix[] = L"\\\\?\\UNC\\";
        const wchar_t *text = skip ? unc_prefix : local_prefix;
        for (i = 0U; i < prefix; ++i) result[i] = text[i];
        for (i = skip; i <= full_length; ++i) result[prefix + i - skip] = full[i];
    }
    HeapFree(GetProcessHeap(), 0, full);
    return result;
}

static input_handle input_open_file(const char *path)
{
    wchar_t text_stack[MAX_PATH], api_stack[MAX_PATH];
    HANDLE file = INVALID_HANDLE_VALUE;
    unsigned attempt;
    for (attempt = 0; attempt < 2; ++attempt)
    {
        wchar_t *text = input_win_codepage_path(path, attempt ? CP_ACP : CP_UTF8, 0, text_stack, MAX_PATH);
        wchar_t *api;
        if (!text) continue;
        api = input_win_api_path(text, api_stack, MAX_PATH, false);
        if (api)
        {
            file = CreateFileW(api, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                               NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL | FILE_FLAG_SEQUENTIAL_SCAN, NULL);
            input_win_free_path(api, api_stack);
        }
        input_win_free_path(text, text_stack);
        if (file != INVALID_HANDLE_VALUE) break;
    }
    return file == INVALID_HANDLE_VALUE ? INPUT_CLOSED : file;
}
static void input_close_file(input_handle file) { CloseHandle(file); }
static bool input_read_file(input_handle file, void *bytes, size_t size)
{
    DWORD read_size;
    return ReadFile(file, bytes, (DWORD)size, &read_size, NULL) && read_size == size;
}
static bool input_file_info(input_handle file, input_identity *out)
{
    BY_HANDLE_FILE_INFORMATION info;
    FILE_ID_INFO id;
    DWORD error;
    memset(out, 0, sizeof(*out));
    if (!GetFileInformationByHandle(file, &info) || (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY))
        return false;
    out->size = ((uint64_t)info.nFileSizeHigh << 32) | info.nFileSizeLow;
    out->mtime_sec = ((uint64_t)info.ftLastWriteTime.dwHighDateTime << 32) | info.ftLastWriteTime.dwLowDateTime;
    if (GetFileInformationByHandleEx(file, FileIdInfo, &id, sizeof(id)))
    {
        out->volume = id.VolumeSerialNumber;
        memcpy(out->id, id.FileId.Identifier, sizeof(out->id));
        out->kind = 1;
    }
    else
    {
        error = GetLastError();
        /* Only unsupported FileIdInfo permits the legacy 64-bit index.
         * Other errors, and a zero id, deliberately disable sharing. */
        if (error == ERROR_INVALID_PARAMETER || error == ERROR_NOT_SUPPORTED ||
            error == ERROR_INVALID_FUNCTION || error == ERROR_CALL_NOT_IMPLEMENTED)
        {
            uint64_t index = ((uint64_t)info.nFileIndexHigh << 32) | info.nFileIndexLow;
            out->volume = info.dwVolumeSerialNumber;
            memcpy(out->id, &index, sizeof(index));
            out->kind = 2;
        }
    }
    return true;
}
#else
typedef int input_handle;
#define INPUT_CLOSED (-1)
static input_handle input_open_file(const char *path) { return open(path, O_RDONLY); }
static void input_close_file(input_handle file) { close(file); }
static bool input_read_file(input_handle file, void *bytes, size_t size)
{
    ssize_t n;
    do { n = read(file, bytes, size); } while (n < 0 && errno == EINTR);
    return n >= 0 && (size_t)n == size;
}
static bool input_file_info(input_handle file, input_identity *out)
{
    struct stat info;
    uint64_t inode;
    memset(out, 0, sizeof(*out));
    if (fstat(file, &info) || info.st_size < 0 || !S_ISREG(info.st_mode))
        return false;
    out->size = (uint64_t)info.st_size;
    out->volume = (uint64_t)info.st_dev;
    inode = (uint64_t)info.st_ino;
    memcpy(out->id, &inode, sizeof(inode));
    out->kind = 2;
#ifdef __APPLE__
    out->mtime_sec = (uint64_t)info.st_mtimespec.tv_sec;
    out->mtime_nsec = (uint64_t)info.st_mtimespec.tv_nsec;
#else
    out->mtime_sec = (uint64_t)info.st_mtim.tv_sec;
    out->mtime_nsec = (uint64_t)info.st_mtim.tv_nsec;
#endif
    return true;
}
#endif

static bool input_same_version(const input_identity *a, const input_identity *b)
{
    return a->size == b->size && a->mtime_sec == b->mtime_sec && a->mtime_nsec == b->mtime_nsec;
}
static bool input_same_file(const input_identity *a, const input_identity *b)
{
    static const uint8_t zero[16] = {0};
    return a->kind && a->kind == b->kind && a->volume == b->volume &&
           memcmp(a->id, zero, sizeof(zero)) && !memcmp(a->id, b->id, sizeof(a->id)) && input_same_version(a, b);
}

static void input_drop_bytes(xxsym_input_image *image)
{
    if (image->bytes)
    {
        --image->set->stats.raw_images;
        if (image->owned)
            image->set->stats.owned_bytes -= image->size;
        xx_mem_free(image->owned);
        image->owned = NULL;
        image->bytes = NULL;
    }
}

static xxsym_status input_poll(const xxsym_module_options *o)
{
    return o->cancel && o->cancel(o->user) ? XXSYM_E_CANCELLED : XXSYM_OK;
}

static void input_set_release(xxsym_input_set *set)
{
    if (!--set->refs)
    {
        xxsym_input_image *image = set->images;
        while (image)
        {
            xxsym_input_image *next = image->next;
            xx_mem_free(image->owned);
            xx_mem_free(image);
            image = next;
        }
        xx_mem_free(set);
    }
}

void xxsym_input_retain(xxsym_input_image *image)
{
    if (image)
    {
        ++image->refs;
        ++image->set->refs;
    }
}

void xxsym_input_release(xxsym_input_image *image)
{
    if (image)
    {
        if (--image->refs == 1)
            input_drop_bytes(image);
        input_set_release(image->set);
    }
}

/* Discovery is over. Drop cache-only identity records; their raw bytes were
 * released as soon as the last external reference was released. */
void xxsym_input_finish(xxsym_input_image *image)
{
    xxsym_input_set *set = image->set;
    xxsym_input_image **link = &set->images;
    while (*link)
    {
        xxsym_input_image *candidate = *link;
        if (candidate->refs == 1)
        {
            *link = candidate->next;
            --set->stats.image_count;
            input_drop_bytes(candidate);
            xx_mem_free(candidate);
        }
        else
            link = &candidate->next;
    }
}

const uint8_t *xxsym_input_bytes(const xxsym_input_image *image)
{
    return image ? image->bytes : NULL;
}

size_t xxsym_input_size(const xxsym_input_image *image)
{
    return image ? image->size : 0;
}

void xxsym_input_get_stats(const xxsym_input_image *image, xxsym_input_stats *out)
{
    if (out)
    {
        memset(out, 0, sizeof(*out));
        if (image)
            *out = image->set->stats;
    }
}

void xxsym_input_provider_open(xxsym_input_image *image, unsigned source)
{
    if (image && source < 7)
        ++image->set->stats.provider_opens[source];
}

static xxsym_input_image *input_find(xxsym_input_set *set, const input_identity *identity)
{
    xxsym_input_image *cached;
    for (cached = set->images; cached; cached = cached->next)
        if (cached->bytes && input_same_file(&cached->identity, identity))
            return cached;
    return NULL;
}

/* Lookup only: never allocate or read a whole-file buffer on a miss. */
xxsym_status xxsym_input_cached_file(xxsym_input_image *parent, const char *path,
                                    const xxsym_module_options *o, xxsym_input_image **out)
{
    input_handle file;
    input_identity identity;
    xxsym_input_image *cached;
    xxsym_status status;
    if (!out) return XXSYM_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!parent || !o || !path || !*path) return XXSYM_E_INVALID_ARGUMENT;
    status = input_poll(o);
    if (status) return status;
    file = input_open_file(path);
    if (file == INPUT_CLOSED) return XXSYM_E_IO;
    if (!input_file_info(file, &identity))
    {
        input_close_file(file);
        return XXSYM_E_IO;
    }
    input_close_file(file);
    if (identity.size > o->max_input_bytes || identity.size > SIZE_MAX || identity.size > INT64_MAX)
        return XXSYM_E_LIMIT;
    cached = input_find(parent->set, &identity);
    if (!cached) return XXSYM_E_NOT_FOUND;
    ++parent->set->stats.cache_hits;
    xxsym_input_retain(cached);
    *out = cached;
    return XXSYM_OK;
}

static xxsym_status input_load(xxsym_input_set *set, const xxsym_backend_input *in,
                               const xxsym_module_options *o, xxsym_input_image **out)
{
    input_handle file = INPUT_CLOSED;
    xxsym_input_image *image = NULL, *cached;
    input_identity identity = {0}, after;
    xxsym_status status;
    uint64_t size = 0;
    size_t at;
    *out = NULL;
    status = input_poll(o);
    if (status)
        return status;
    if (in->kind == XXSYM_INPUT_FILE)
    {
        if (!in->path || !*in->path)
            return XXSYM_E_INVALID_ARGUMENT;
        file = input_open_file(in->path);
        if (file == INPUT_CLOSED)
            return XXSYM_E_IO;
        if (!input_file_info(file, &identity))
        {
            status = XXSYM_E_IO;
            goto fail;
        }
        size = identity.size;
        cached = input_find(set, &identity);
        if (cached)
        {
            if (cached->size > o->max_input_bytes)
            {
                status = XXSYM_E_LIMIT;
                goto fail;
            }
            input_close_file(file);
            ++set->stats.cache_hits;
            xxsym_input_retain(cached);
            *out = cached;
            return XXSYM_OK;
        }
    }
    else if (in->kind == XXSYM_INPUT_DEVICE)
    {
        int64_t n;
        if (!in->device)
            return XXSYM_E_INVALID_ARGUMENT;
        n = xx_io_size(in->device);
        if (n < 0)
            return XXSYM_E_IO;
        size = (uint64_t)n;
    }
    else if (in->kind == XXSYM_INPUT_MEMORY)
    {
        if (!in->bytes)
            return XXSYM_E_INVALID_ARGUMENT;
        size = in->size;
    }
    else
        return XXSYM_E_INVALID_ARGUMENT;
    if (size > SIZE_MAX || size > o->max_input_bytes || size > INT64_MAX)
    {
        status = XXSYM_E_LIMIT;
        goto fail;
    }
    image = (xxsym_input_image *)xx_mem_calloc(1, sizeof(*image));
    if (!image)
    {
        status = XXSYM_E_OUT_OF_MEMORY;
        goto fail;
    }
    image->size = (size_t)size;
    image->set = set;
    image->identity = identity;
    if (in->kind == XXSYM_INPUT_MEMORY && !o->copy_memory)
        image->bytes = (const uint8_t *)in->bytes;
    else
    {
        image->owned = (uint8_t *)xx_mem_alloc(size ? (size_t)size : 1);
        if (!image->owned)
        {
            status = XXSYM_E_OUT_OF_MEMORY;
            goto fail;
        }
        image->bytes = image->owned;
        for (at = 0; at < image->size;)
        {
            size_t chunk = image->size - at;
            if (chunk > 1048576u)
                chunk = 1048576u;
            status = input_poll(o);
            if (status)
                goto fail;
            if (file != INPUT_CLOSED ? !input_read_file(file, image->owned + at, chunk)
                     : in->kind == XXSYM_INPUT_DEVICE && !xx_io_read_at(in->device, (int64_t)at, image->owned + at, chunk))
            {
                status = XXSYM_E_IO;
                goto fail;
            }
            if (in->kind == XXSYM_INPUT_MEMORY)
                memcpy(image->owned + at, (const uint8_t *)in->bytes + at, chunk);
            at += chunk;
        }
    }
    if (file != INPUT_CLOSED)
    {
        if (!input_file_info(file, &after) || !input_same_version(&identity, &after))
        {
            status = XXSYM_E_IO;
            goto fail;
        }
        input_close_file(file);
    }
    image->refs = 1; /* cache reference does not retain the set */
    image->next = set->images;
    set->images = image;
    ++set->stats.image_count;
    if (++set->stats.raw_images > set->stats.peak_raw_images)
        set->stats.peak_raw_images = set->stats.raw_images;
    if (image->owned)
        set->stats.owned_bytes += image->size;
    if (in->kind == XXSYM_INPUT_FILE)
        ++set->stats.file_reads;
    else if (in->kind == XXSYM_INPUT_DEVICE)
        ++set->stats.device_reads;
    else if (o->copy_memory)
        ++set->stats.memory_copies;
    xxsym_input_retain(image);
    *out = image;
    return XXSYM_OK;
fail:
    if (file != INPUT_CLOSED)
        input_close_file(file);
    if (image)
    {
        xx_mem_free(image->owned);
        xx_mem_free(image);
    }
    return status;
}

xxsym_status xxsym_input_acquire(const xxsym_backend_input *in, const xxsym_module_options *o, xxsym_input_image **out)
{
    xxsym_input_set *set;
    xxsym_status status;
    if (!out)
        return XXSYM_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!in || !o || !o->max_input_bytes)
        return XXSYM_E_INVALID_ARGUMENT;
    if (in->image)
    {
        if (in->image->size > o->max_input_bytes)
            return XXSYM_E_LIMIT;
        status = input_poll(o);
        if (status)
            return status;
        xxsym_input_retain(in->image);
        *out = in->image;
        return XXSYM_OK;
    }
    if (in->parent_image)
        return input_load(in->parent_image->set, in, o, out);
    set = (xxsym_input_set *)xx_mem_calloc(1, sizeof(*set));
    if (!set)
        return XXSYM_E_OUT_OF_MEMORY;
    set->refs = 1;
    status = input_load(set, in, o, out);
    input_set_release(set);
    return status;
}

xxsym_status xxsym_input_file(xxsym_input_image *parent, const char *path, const xxsym_module_options *o,
                             xxsym_input_image **out)
{
    xxsym_backend_input in = {0};
    in.kind = XXSYM_INPUT_FILE;
    in.path = path;
    in.parent_image = parent;
    return xxsym_input_acquire(&in, o, out);
}
