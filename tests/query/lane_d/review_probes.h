/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Private copies exercise OS failure and lock ownership without public hooks. */
#ifndef XXDEMANGLE_STATIC
#define XXDEMANGLE_STATIC
#endif
#include "../../../../xxdemangle/include/xxdemangle/xxdemangle.h"
#include <xxfclib/memory/xx_memory.h>

static xx_thread_t *probe_thread_create(xx_thread_fn, void *, size_t);
static xxdemangle_status probe_demangle(const char *, xxdemangle_mode, char *, size_t, size_t *);
typedef struct probe_name_cache probe_name_cache;
#define xxsym_name_cache probe_name_cache
#define xxsym_name_cache_create probe_cache_create
#define xxsym_name_cache_get probe_cache_get
#define xxsym_name_cache_destroy probe_cache_destroy
#define xxsym_adapter_cache_reset probe_cache_reset
#define xxsym_demangle_name probe_demangle_name
#define xxsym_demangle_name_ex probe_demangle_name_ex
#define xx_thread_create_ex probe_thread_create
#define xxdemangle_demangle probe_demangle
#include "../../../src/adapters/xxsym_demangle.c"
#undef xxdemangle_demangle
#undef xx_thread_create_ex
#undef xxsym_demangle_name_ex
#undef xxsym_demangle_name
#undef xxsym_name_cache_destroy
#undef xxsym_adapter_cache_reset
#undef xxsym_name_cache_get
#undef xxsym_name_cache_create
#undef xxsym_name_cache

/* The raw string is the first member, so instrumentation can recover its
 * caller-owned context without process-global or thread-local state. */
typedef struct probe_request {
    char raw[1024];
    probe_name_cache *cache;
    volatile long threads;
    volatile long locked;
    bool fail_creation;
} probe_request;
static xx_thread_t *probe_thread_create(xx_thread_fn fn, void *arg, size_t stack)
{
    demangle_service *service = (demangle_service *)arg;
    probe_request *request = (probe_request *)service->raw;
    xx_atomic_add(&request->threads, 1);
    if (request->fail_creation) {
        return NULL;
    }
    return xx_thread_create_ex(fn, arg, stack);
}
static xxdemangle_status probe_demangle(const char *raw, xxdemangle_mode mode, char *out, size_t cap, size_t *size)
{
    probe_request *request = (probe_request *)raw;
    if (request->cache) {
        if (xx_mutex_trylock(request->cache->mutex)) {
            xx_mutex_unlock(request->cache->mutex);
        } else {
            xx_atomic_store(&request->locked, 1);
        }
    }
    return xxdemangle_demangle(raw, mode, out, cap, size);
}
static int review_h2_worker(void)
{
    probe_request request = {0};
    xxsym_names result;
    unsigned i;
    CHECK(probe_cache_create(8, 4096, &request.cache) == XXSYM_OK);
    for (i = 0; i < 10; ++i) {
        memcpy(request.raw, "_Z80", 4);
        memset(request.raw + 4, 'a' + (int)i, 80);
        request.raw[84] = 'v';
        request.raw[85] = 0;
        if (i == 8) {
            probe_cache_reset(request.cache);
        }
        CHECK(probe_cache_get(request.cache, request.raw, NULL, &result) == XXSYM_OK);
    }
    CHECK(xx_atomic_load(&request.threads) == 1);
    CHECK(!xx_atomic_load(&request.locked));
    printf("WORKER_OK: 10 cold names, 1 worker across cache reset, cache mutex available during parsing\n");
    CHECK(probe_cache_destroy(request.cache) == XXSYM_OK);
    return 0;
}
static int review_thread_failure(void)
{
    probe_request request = {0};
    char *result = NULL;
    xxsym_names names;
    memcpy(request.raw, "_Z3foo", 6);
    memset(request.raw + 6, 'P', 1016);
    request.raw[1022] = 'i';
    request.raw[1023] = 0;
    request.fail_creation = true;
    CHECK(probe_demangle_name(request.raw, &result) == XXSYM_E_NOT_FOUND && !result);
    CHECK(probe_cache_create(8, 4096, &request.cache) == XXSYM_OK);
    CHECK(probe_cache_get(request.cache, request.raw, NULL, &names) == XXSYM_E_NOT_FOUND && !strcmp(names.raw, request.raw));
    CHECK(probe_cache_destroy(request.cache) == XXSYM_OK);
    return 0;
}
static xxsym_status probe_open_file(const char *, const xxsym_module_options *, xxsym_module **);
static xxsym_status probe_release_file(xxsym_module *);
typedef struct probe_adapter probe_adapter;
xxsym_status probe_adapter_destroy(probe_adapter *);
#define xxsym_adapter probe_adapter
#define xxsym_adapter_create probe_adapter_create
#define xxsym_adapter_destroy probe_adapter_destroy
#define xxsym_adapter_map probe_adapter_map
#define xxsym_adapter_load_file probe_adapter_load_file
#define xxsym_adapter_load_memory probe_adapter_load_memory
#define xxsym_adapter_unload probe_adapter_unload
#define xxsym_adapter_rebase probe_adapter_rebase
#define xxsym_adapter_clear probe_adapter_clear
#define xxsym_adapter_resolve probe_adapter_resolve
#define xxsym_adapter_overlay_name probe_adapter_overlay_name
#define xxsym_adapter_name probe_adapter_name
#define xxsym_adapter_symbol_name probe_adapter_symbol_name
#define xxsym_adapter_script_resolve probe_adapter_script_resolve
#define xxsym_adapter_handle_event probe_adapter_handle_event
#define xxsym_module_open_file probe_open_file
#define xxsym_module_release probe_release_file
#include "../../../src/adapters/xxsym_adapters.c"
#undef xxsym_module_release
#undef xxsym_module_open_file
#undef xxsym_adapter_handle_event
#undef xxsym_adapter_script_resolve
#undef xxsym_adapter_symbol_name
#undef xxsym_adapter_name
#undef xxsym_adapter_overlay_name
#undef xxsym_adapter_resolve
#undef xxsym_adapter_clear
#undef xxsym_adapter_rebase
#undef xxsym_adapter_unload
#undef xxsym_adapter_load_memory
#undef xxsym_adapter_load_file
#undef xxsym_adapter_map
#undef xxsym_adapter_destroy
#undef xxsym_adapter_create
#undef xxsym_adapter

typedef struct probe_open_request {
    char path[64];
    probe_adapter *adapter;
    fake_module fake;
} probe_open_request;
static int lock_probe(void *user)
{
    xx_mutex_t *mutex = (xx_mutex_t *)user;
    if (!xx_mutex_trylock(mutex)) {
        return 1;
    }
    xx_mutex_unlock(mutex);
    return 0;
}

static xxsym_status probe_open_file(const char *path, const xxsym_module_options *options, xxsym_module **out)
{
    xx_thread_t *thread;
    int code = 1;
    probe_open_request *request = (probe_open_request *)path;
    (void)options;
    thread = xx_thread_create(lock_probe, request->adapter->mutex);
    if (!thread || !xx_thread_join(thread, &code) || code) {
        return XXSYM_E_IO;
    }
    if (make_fake(&request->fake, out)) {
        return XXSYM_E_BAD_FORMAT;
    }
    request->fake.release_mutex = request->adapter->mutex;
    return XXSYM_OK;
}

static xxsym_status probe_release_file(xxsym_module *module)
{
    xxsym_func_info function;
    if (xxsym_module_get_func_at(module, 16, &function) == XXSYM_OK) {
        fake_module *fake = (fake_module *)((char *)function.variables - offsetof(fake_module, variables));
        if (fake->release_mutex) {
            int unlocked = 0;
            xx_thread_t *thread = xx_thread_create(lock_probe, fake->release_mutex);
            if (thread && xx_thread_join(thread, &unlocked)) {
                fake->release_unlocked = unlocked == 0;
            }
        }
    }
    return xxsym_module_release(module);
}

static int review_m2_file_event(void)
{
    probe_adapter *a = NULL;
    xxsym_adapter_event e = {0};
    uint32_t action = 99;
    const char *name = NULL;
    CHECK(probe_adapter_create(8, 4096, &a) == XXSYM_OK);
    probe_open_request request = {0};
    request.adapter = a;
    strcpy(request.path, "path/to/image.exe");
    e.kind = XXSYM_ADAPTER_LOAD;
    e.path = request.path;
    e.name = "friendly.dll";
    CHECK(probe_adapter_handle_event(a, &e, &action) == XXSYM_OK && action == 0);
    CHECK(!request.fake.release_unlocked);
    CHECK(probe_adapter_name(a, 16, true, &name) == XXSYM_OK && !strcmp(name, "friendly.dll!foo()"));
    CHECK(probe_adapter_destroy(a) == XXSYM_OK);
    CHECK(probe_adapter_create(8, 4096, &a) == XXSYM_OK);
    request.adapter = a;
    CHECK(probe_adapter_load_file(a, request.path, 0, 256, NULL) == XXSYM_OK);
    CHECK(!request.fake.release_unlocked);
    CHECK(probe_adapter_destroy(a) == XXSYM_OK);

    return 0;
}
