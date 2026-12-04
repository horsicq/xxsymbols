/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 *
 * Standalone fault-injection executable. Link the type writer, model,
 * arena, array and buffer sources against these allocation/I/O shims.
 * No debug reader or hosted library target is needed.
 */
#define XXSYM_CTYPE_TEST_NO_MAIN
#include "test_ctype.c"
#include "xxfclib/memory/xx_memory.h"
#include "xxfclib/rt/xx_rt.h"
#include <stdlib.h>
#include <stdarg.h>
#ifdef _WIN32
#include <windows.h>
#endif

static size_t allocation_index;
static size_t fail_at = SIZE_MAX;
static size_t live_blocks;
static bool injected;

static bool allocation_fails(void)
{
    if (allocation_index++ == fail_at) {
        injected = true;
        return true;
    }
    return false;
}

void *xx_mem_alloc(size_t size)
{
    void *result;
    if (allocation_fails()) { return NULL; }
    result = malloc(size ? size : 1);
    if (result) { live_blocks++; }
    return result;
}
void *xx_mem_realloc(void *pointer, size_t size)
{
    void *result;
    if (allocation_fails()) { return NULL; }
    result = realloc(pointer, size ? size : 1);
    if (result && !pointer) { live_blocks++; }
    return result;
}
void *xx_mem_calloc(size_t count, size_t size)
{
    void *result;
    if (size && count > SIZE_MAX / size) { return NULL; }
    if (allocation_fails()) { return NULL; }
    result = calloc(count ? count : 1, size ? size : 1);
    if (result) { live_blocks++; }
    return result;
}
void xx_mem_free(void *pointer)
{
    if (pointer) { live_blocks--; }
    free(pointer);
}
void *xx_mem_copy(void *dst, const void *src, size_t size) { return memcpy(dst, src, size); }
void *xx_mem_set(void *dst, int value, size_t size) { return memset(dst, value, size); }
void *xx_rt_malloc(size_t size) { return xx_mem_alloc(size); }
void *xx_rt_realloc(void *ptr, size_t size) { return xx_mem_realloc(ptr, size); }
void xx_rt_free(void *ptr) { xx_mem_free(ptr); }
void *xx_rt_memcpy(void *dst, const void *src, size_t size) { return memcpy(dst, src, size); }
void *xx_rt_memset(void *dst, int value, size_t size) { return memset(dst, value, size); }
size_t xx_rt_strlen(const char *str) { return strlen(str); }
int xx_rt_vsnprintf(char *buf, size_t size, const char *format, va_list args) { return vsnprintf(buf, size, format, args); }
ssize_t xx_io_write(xx_io_device *device, const void *data, size_t size) { return device->write(device, data, size); }

/* Same hash as xx_u64_set.c; only this pure helper is needed by the writer. */
uint64_t xx_hash_bytes64(const void *data, size_t length, uint64_t seed)
{
    const unsigned char *bytes = (const unsigned char *)data;
    uint64_t hash = UINT64_C(0xcbf29ce484222325) ^ seed;
    size_t i;
    for (i = 0; i < length; i++) { hash = (hash ^ bytes[i]) * UINT64_C(0x100000001b3); }
    hash ^= hash >> 33;
    hash *= UINT64_C(0xff51afd7ed558ccd);
    hash ^= hash >> 33;
    hash *= UINT64_C(0xc4ceb9fe1a85ec53);
    return hash ^ (hash >> 33);
}

static bool table_fault_cases(void)
{
    xxsym_ctype_db db;
    xxsym_ctype_type *items;
    xxsym_ctype_db_init(&db);
    fail_at = 0;
    allocation_index = 0;
    injected = false;
    CHECK(!xxsym_ctype_db_reserve(&db, 1));
    fail_at = SIZE_MAX;
    CHECK(injected && db.arena.failed && !db.items && live_blocks == 0);
    xxsym_ctype_db_free(&db);
    CHECK(xxsym_ctype_db_reserve(&db, 1));
    CHECK(xxsym_ctype_add_type(&db, 0));
    items = db.items;
    fail_at = 0;
    allocation_index = 0;
    injected = false;
    CHECK(!xxsym_ctype_db_reserve(&db, 2));
    fail_at = SIZE_MAX;
    CHECK(injected && db.arena.failed && db.items == items);
    CHECK(db.count == 1 && db.capacity == 1 && live_blocks == 1);
    xxsym_ctype_db_free(&db);
    CHECK(live_blocks == 0);
    puts("ctype OOM: initial table allocation and table growth failures rejected, old table preserved, no leaks");
    return true;
}

static bool fault_cases(void)
{
    xxsym_ctype_db db;
    xxsym_ctype_header_options options = {0};
    xx_io_device device = {0};
    capture output = {0};
    uint32_t id = UINT32_MAX;
    size_t model_blocks, allocations, fault;
    unsigned mode;
    CHECK(run_case("FaultFree"));
    CHECK(run_fix_cases());
    CHECK(live_blocks == 0);
    CHECK(table_fault_cases());
    CHECK(make_model(&db));
    model_blocks = live_blocks;
    options.guard = "FAULT_H";
    options.pointer_size = 8;
    options.layout_checks = true;
    device.priv = &output;
    device.write = capture_write;
    for (mode = 0; mode < 3; mode++) {
        options.language = (xxsym_ctype_language)mode;
        memset(&output, 0, sizeof(output));
        output.limit = sizeof(output.data);
        allocation_index = 0;
        CHECK(xxsym_ctype_write_header(&db, &device, &id, 1, &options));
        allocations = allocation_index;
        CHECK(live_blocks == model_blocks);
        for (fault = 0; fault < allocations; fault++) {
            bool result;
            memset(&output, 0, sizeof(output));
            output.limit = sizeof(output.data);
            fail_at = fault;
            allocation_index = 0;
            injected = false;
            result = xxsym_ctype_write_header(&db, &device, &id, 1, &options);
            fail_at = SIZE_MAX;
            if (!injected || result || live_blocks != model_blocks) {
                fprintf(stderr, "mode %u fault %zu: injected %d result %d blocks %zu expected %zu\n", mode, fault, injected, result, live_blocks, model_blocks);
                return false;
            }
        }
        printf("ctype OOM: mode %u, %zu allocation failures rejected, no leaks\n", mode, allocations);
    }
    xxsym_ctype_db_free(&db);
    CHECK(live_blocks == 0);
    return true;
}

int main(void)
{
#ifdef _WIN32
    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOGPFAULTERRORBOX | SEM_NOOPENFILEERRORBOX);
#endif
    return fault_cases() ? 0 : 1;
}
