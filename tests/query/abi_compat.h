/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifdef _WIN32
#include <windows.h>
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
#endif
static xxsym_status legacy_method(void *state, uint32_t token, xxsym_il_method_info *out)
{
    (void)state;
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    out->method_token = token;
    return XXSYM_OK;
}
static xxsym_status extension_metadata(void *state, xxsym_il_metadata *out)
{
    if (!state)
        return XXSYM_E_IO;
    out->struct_size = sizeof(*out);
    return XXSYM_OK;
}
static xxsym_status extension_ranges(void *state, const char *file, uint32_t line, xxsym_il_sequence_fn cb, void *user)
{
    xxsym_il_sequence_point point = {0};
    xxsym_status status;
    if (!state)
        return XXSYM_E_BAD_FORMAT;
    point.method_token = 0x06000001u;
    point.il_offset = 7;
    point.end_il_offset = 11;
    point.line.file = file;
    point.line.line = line;
    status = cb(user, &point);
    return status == XXSYM_E_END ? XXSYM_OK : status;
}
static xxsym_status compat_point(void *user, const xxsym_il_sequence_point *point)
{
    if (point->il_offset != 7 || point->end_il_offset != 11)
        return XXSYM_E_BAD_FORMAT;
    ++*(unsigned *)user;
    return XXSYM_E_END;
}
static void compat_close(void *state)
{
    if (state)
        close_fixture(state);
}
static int compatibility(void)
{
    xxsym_module_info info = {0};
    xxsym_module *module = NULL;
    xxsym_backend_vtable table = {0};
    xxsym_backend backend = {0};
    xxsym_il_metadata metadata;
    xxsym_il_method_info method;
    fixture state = {0};
    unsigned count = 0;
    size_t prefix = offsetof(xxsym_backend_vtable, il_metadata);
    void *storage;
#ifdef _WIN32
    SYSTEM_INFO system;
    uint8_t *pages;
    DWORD old_protection;
    GetSystemInfo(&system);
    CHECK(prefix < system.dwPageSize);
    pages = (uint8_t *)VirtualAlloc(NULL, 2 * (size_t)system.dwPageSize, MEM_COMMIT | MEM_RESERVE, PAGE_READWRITE);
    CHECK(pages != NULL);
    CHECK(VirtualProtect(pages + system.dwPageSize, system.dwPageSize, PAGE_NOACCESS, &old_protection));
    storage = pages + system.dwPageSize - prefix;
#else
    size_t page_size = (size_t)sysconf(_SC_PAGESIZE);
    uint8_t *pages;
    int guard_file;
    CHECK(page_size <= SIZE_MAX / 2 && prefix < page_size);
    /* A private /dev/zero mapping also works with strict C11 headers that
     * hide the non-POSIX MAP_ANONYMOUS extension. */
    guard_file = open("/dev/zero", O_RDONLY);
    CHECK(guard_file >= 0);
    pages = mmap(NULL, 2 * page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE, guard_file, 0);
    CHECK(close(guard_file) == 0);
    CHECK(pages != MAP_FAILED);
    CHECK(mprotect(pages + page_size, page_size, PROT_NONE) == 0);
    storage = pages + page_size - prefix;
#endif
    info.struct_size = sizeof(info);
    CHECK(xxsym_module_create(&info, &module) == XXSYM_OK);
    table.struct_size = (uint32_t)prefix;
    table.abi_version = 1u;
    table.source = XXSYM_SOURCE_PORTABLE_PDB;
    table.close = close_fixture;
    table.il_method = legacy_method;
    /* Deliberately populated extensions must never be copied for v1. The
     * provider table's actual storage ends at a protected page boundary. */
    table.il_metadata = extension_metadata;
    table.il_line_ranges = extension_ranges;
    memcpy(storage, &table, prefix);
    backend.vtable = (const xxsym_backend_vtable *)storage;
    backend.state = &state;
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_OK);
    memset(storage, 0, prefix);
    {
        /* A tiny table: only struct_size exists and the next byte is the
         * protected page. Validation must reject it from struct_size alone,
         * without touching abi_version or any slot. */
        uint32_t tiny_size = (uint32_t)sizeof(uint32_t);
        void *tiny;
#ifdef _WIN32
        tiny = pages + system.dwPageSize - sizeof(uint32_t);
#else
        tiny = pages + page_size - sizeof(uint32_t);
#endif
        memcpy(tiny, &tiny_size, sizeof(tiny_size));
        backend.vtable = (const xxsym_backend_vtable *)tiny;
        CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_E_INVALID_ARGUMENT);
        tiny_size = (uint32_t)offsetof(xxsym_backend_vtable, close);
        memcpy(tiny, &tiny_size, sizeof(tiny_size));
        CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_E_INVALID_ARGUMENT);
        backend.vtable = NULL;
    }
#ifdef _WIN32
    CHECK(VirtualFree(pages, 0, MEM_RELEASE));
#else
    CHECK(munmap(pages, 2 * page_size) == 0);
#endif
    CHECK(xxsym_module_il_get_method(module, 0x06000001u, &method) == XXSYM_OK);
    CHECK(method.method_token == 0x06000001u);
    CHECK(xxsym_module_il_get_metadata(module, &metadata) == XXSYM_E_NOT_IMPLEMENTED);
    CHECK(xxsym_module_il_line_to_ranges(module, "file.cs", 1, compat_point, &count) == XXSYM_E_NOT_IMPLEMENTED);
    CHECK(xxsym_module_release(module) == XXSYM_OK && state.closed == 1);
    CHECK(xxsym_module_create(&info, &module) == XXSYM_OK);
    backend.vtable = &table;
    table.struct_size = sizeof(table);
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_E_INVALID_ARGUMENT);
    table.abi_version = 2u;
    table.struct_size = (uint32_t)prefix;
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_E_INVALID_ARGUMENT);
    table.struct_size = sizeof(table) - 1;
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_E_INVALID_ARGUMENT);
    table.struct_size = sizeof(table);
    table.abi_version = 4u;
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_E_INVALID_ARGUMENT);
    /* A v2 table ends before the inline-frame slots; v3 is the full table. */
    table.abi_version = 2u;
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_E_INVALID_ARGUMENT);
    table.abi_version = 3u;
    table.struct_size = (uint32_t)offsetof(xxsym_backend_vtable, inline_frames);
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_E_INVALID_ARGUMENT);
    table.abi_version = 2u;
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_OK);
    table.il_metadata = NULL;
    CHECK(xxsym_module_il_get_metadata(module, &metadata) == XXSYM_OK && metadata.struct_size == sizeof(metadata));
    CHECK(xxsym_module_il_line_to_ranges(module, "file.cs", 1, compat_point, &count) == XXSYM_OK && count == 1);
    CHECK(xxsym_module_release(module) == XXSYM_OK && state.closed == 2);
    backend.state = NULL;
    table.il_metadata = extension_metadata;
    table.close = NULL;
    CHECK(xxsym_module_create(&info, &module) == XXSYM_OK);
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_E_INVALID_ARGUMENT);
    table.close = compat_close;
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_OK);
    CHECK(xxsym_module_il_get_metadata(module, &metadata) == XXSYM_E_IO);
    CHECK(xxsym_module_il_line_to_ranges(module, "file.cs", 1, compat_point, &count) == XXSYM_E_BAD_FORMAT);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    backend.state = &state;
    table.il_metadata = NULL;
    table.il_line_ranges = NULL;
    CHECK(xxsym_module_create(&info, &module) == XXSYM_OK);
    CHECK(xxsym_query_attach_backend(module, &backend) == XXSYM_OK);
    CHECK(xxsym_module_il_get_metadata(module, &metadata) == XXSYM_E_NOT_IMPLEMENTED);
    CHECK(xxsym_module_il_line_to_ranges(module, "file.cs", 1, compat_point, &count) == XXSYM_E_NOT_IMPLEMENTED);
    CHECK(xxsym_module_release(module) == XXSYM_OK && state.closed == 3);
    puts("ABI_COMPAT_OK: guarded v1 prefix, v2 slots, version/size validation and owned table copy");
    return 0;
}
