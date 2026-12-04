/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "../../src/query/xxsym_input_image.h"
#include "xxfclib/io/xx_io.h"
#include <stdio.h>
#include <string.h>
#ifdef _WIN32
#include <windows.h>
#endif
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); return 1; } } while (0)

static int identity_files(const char *dir)
{
    char path[4096];
    xxsym_module_options o;
    xxsym_input_image *a = NULL, *b = NULL, *link = NULL, *missing = NULL;
    xxsym_input_stats stats;
    xxsym_module_default_options(&o);
    snprintf(path, sizeof(path), "%s/distinct-a.bin", dir);
    CHECK(xxsym_input_file(NULL, path, &o, &a) == XXSYM_OK);
    snprintf(path, sizeof(path), "%s/distinct-b.bin", dir);
    CHECK(xxsym_input_cached_file(a, path, &o, &missing) == XXSYM_E_NOT_FOUND && !missing);
    CHECK(xxsym_input_file(a, path, &o, &b) == XXSYM_OK && b != a);
    CHECK(!memcmp(xxsym_input_bytes(a), "first", 5));
    CHECK(!memcmp(xxsym_input_bytes(b), "other", 5));
    snprintf(path, sizeof(path), "%s/hard-link.bin", dir);
    CHECK(xxsym_input_file(a, path, &o, &link) == XXSYM_OK && link == a);
    xxsym_input_release(link);
    xxsym_input_release(b);
    xxsym_input_get_stats(a, &stats);
    CHECK(stats.raw_images == 1 && stats.peak_raw_images == 2 && stats.owned_bytes == 5);
    snprintf(path, sizeof(path), "%s/distinct-b.bin", dir);
    CHECK(xxsym_input_cached_file(a, path, &o, &missing) == XXSYM_E_NOT_FOUND && !missing);
    xxsym_input_finish(a);
    xxsym_input_release(a);
    return 0;
}
#ifdef _WIN32
typedef struct change_context { HANDLE handle; unsigned polls; bool grow; } change_context;
static bool change_file(void *user)
{
    change_context *c = user;
    if (++c->polls == 3)
    {
        FILETIME time;
        GetFileTime(c->handle, NULL, NULL, &time);
        time.dwHighDateTime += 1; /* deterministic, even on coarse timestamp filesystems */
        SetFileTime(c->handle, NULL, NULL, &time);
        if (c->grow)
        {
            LARGE_INTEGER end;
            GetFileSizeEx(c->handle, &end);
            end.QuadPart += 1048576;
            SetFilePointerEx(c->handle, end, NULL, FILE_BEGIN);
            SetEndOfFile(c->handle);
        }
    }
    return false;
}
static int windows_paths(const char *dir, const char *managed, const char *x86)
{
    char path[4096], long_path[4096];
    xxsym_module_options o;
    xxsym_module *m = NULL;
    xxsym_input_image *a = NULL, *b = NULL;
    xxsym_status st;
    FILE *text;
    xx_io_device *writer;
    change_context context = {0};
    wchar_t wide[4096];
    unsigned mode;
    xxsym_module_default_options(&o);
    snprintf(path, sizeof(path), "%s/changing.bin", dir);
    writer = xx_io_file_open(path, "r+b");
    CHECK(writer != NULL);
    CHECK(xxsym_input_file(NULL, path, &o, &a) == XXSYM_OK); /* active writer handle */
    xxsym_input_release(a);
    xx_io_close(writer);
    writer = xx_io_file_open(managed, "r+b");
    CHECK(writer != NULL);
    CHECK(xxsym_module_open_file(managed, &o, &m) == XXSYM_OK);
    xxsym_module_release(m); m = NULL;
    xx_io_close(writer);
    snprintf(path, sizeof(path), "%s/long-path.txt", dir);
    text = fopen(path, "rb");
    CHECK(text && fgets(long_path, sizeof(long_path), text));
    fclose(text);
    CHECK(strlen(long_path) > MAX_PATH);
    CHECK(xxsym_input_file(NULL, long_path, &o, &a) == XXSYM_OK);
    CHECK(!memcmp(xxsym_input_bytes(a), "long path", 9));
    xxsym_input_release(a);
    snprintf(path, sizeof(path), "%s.exe", long_path);
    CHECK(xxsym_module_open_file(path, &o, &m) == XXSYM_OK);
    xxsym_module_release(m); m = NULL;
    snprintf(path, sizeof(path), "%s/changing.bin", dir);
    CHECK(MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, path, -1, wide, 4096));
    context.handle = CreateFileW(wide, GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    CHECK(context.handle != INVALID_HANDLE_VALUE);
    for (mode = 0; mode < 2; ++mode)
    {
        LARGE_INTEGER initial;
        initial.QuadPart = 3 * 1048576;
        CHECK(SetFilePointerEx(context.handle, initial, NULL, FILE_BEGIN));
        CHECK(SetEndOfFile(context.handle));
        context.polls = 0; context.grow = mode != 0;
        o.cancel = change_file; o.user = &context;
        CHECK(xxsym_input_file(NULL, path, &o, &a) == XXSYM_E_IO && !a);
    }
    /* A live old snapshot cannot be reused after mtime or size changes. */
    o.cancel = NULL; o.user = NULL;
    CHECK(xxsym_input_file(NULL, path, &o, &a) == XXSYM_OK);
    context.polls = 2; context.grow = false; change_file(&context);
    /* Use another distinct FILETIME so it differs from the previous callback. */
    {
        FILETIME time;
        CHECK(GetFileTime(context.handle, NULL, NULL, &time));
        ++time.dwHighDateTime;
        CHECK(SetFileTime(context.handle, NULL, NULL, &time));
    }
    CHECK(xxsym_input_file(a, path, &o, &b) == XXSYM_OK && b != a);
    xxsym_input_release(b); xxsym_input_release(a);
    CloseHandle(context.handle);
    snprintf(path, sizeof(path), "%s/ansi-\xe9.pdb", dir);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_PORTABLE_PDB);
    o.debug_path = path;
    st = xxsym_module_open_file(managed, &o, &m);
    if (GetACP() != CP_UTF8) CHECK(st == XXSYM_OK); /* old Portable ACP success */
    else CHECK(st == XXSYM_E_IO);
    if (m) xxsym_module_release(m);
    m = NULL;
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_UNWIND);
    CHECK(xxsym_module_open_file(x86, &o, &m) == XXSYM_E_IO && !m); /* old unwind */
    snprintf(path, sizeof(path), "%s/missing-\xe9.pdb", dir);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_PORTABLE_PDB);
    CHECK(xxsym_module_open_file(managed, &o, &m) == XXSYM_E_IO && !m);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_UNWIND);
    o.debug_path = NULL;
    snprintf(path, sizeof(path), "%s/invalid-codeview.exe", dir);
    CHECK(xxsym_module_open_file(path, &o, &m) == XXSYM_OK);
    xxsym_module_release(m);
    CHECK(xxsym_module_open_file(x86, &o, &m) == XXSYM_OK);
    {
        xxsym_input_stats stats;
        CHECK(xxsym_query_input_stats(m, &stats) == XXSYM_OK);
        CHECK(stats.file_reads == 1 && stats.raw_images == 1 && stats.peak_raw_images == 1);
    }
    xxsym_module_release(m);
    return 0;
}
#endif
static xxsym_status count_symbol(void *user, const xxsym_symbol_info *s)
{
    if (s->raw_name && !strncmp(s->raw_name, "split_", 6)) ++*(size_t *)user;
    return XXSYM_OK;
}
static int many_dwo(const char *dir)
{
    char path[4096];
    xxsym_module_options o;
    xxsym_module *m = NULL;
    xxsym_input_stats stats;
    size_t symbols = 0;
    xxsym_module_default_options(&o);
    snprintf(path, sizeof(path), "%s/many-dwo.elf", dir);
    CHECK(xxsym_module_open_file(path, &o, &m) == XXSYM_OK);
    CHECK(xxsym_module_enum_symbols(m, NULL, count_symbol, &symbols) == XXSYM_OK);
    CHECK(symbols == 48);
    CHECK(xxsym_query_input_stats(m, &stats) == XXSYM_OK);
    CHECK(stats.file_reads == 49 && stats.peak_raw_images == 2 && stats.raw_images == 1);
    printf("MANY_DWO_OK: split_files=48 symbols=%zu peak_raw_images=%zu kept_primary=1 final_raw_images=%zu\n",
           symbols, stats.peak_raw_images, stats.raw_images);
    xxsym_module_release(m);
    return 0;
}
int main(int argc, char **argv)
{
    if (argc != 4) return 2;
    CHECK(identity_files(argv[1]) == 0);
#ifdef _WIN32
    CHECK(windows_paths(argv[1], argv[2], argv[3]) == 0);
#endif
    CHECK(many_dwo(argv[1]) == 0);
    puts("INPUT_REVIEW_OK: distinct/hardlink/version identities; writer sharing; long/ACP/CodeView paths; streaming unwind");
    return 0;
}
