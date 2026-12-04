/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_adapters.h"
#ifndef XXDEMANGLE_STATIC
#define XXDEMANGLE_STATIC
#endif
#include "../../../xxdemangle/include/xxdemangle/xxdemangle.h"
#include <xxfclib/memory/xx_memory.h>
#include <xxfclib/threads/xx_threads.h>
#include <string.h>

static unsigned char lower_ascii(unsigned char c)
{
    return c >= 'A' && c <= 'Z' ? (unsigned char)(c + ('a' - 'A')) : c;
}
static bool contains(const char *text, const char *needle)
{
    size_t i;
    size_t j;
    size_t n = 0;
    if (!text) {
        return false;
    }
    while (n <= XXDEMANGLE_MAX_INPUT && text[n]) {
        ++n;
    }
    if (n > XXDEMANGLE_MAX_INPUT) {
        return false;
    }
    for (i = 0; i < n; ++i) {
        for (j = 0; needle[j] && i + j < n && lower_ascii((unsigned char)text[i + j]) == (unsigned char)needle[j]; ++j) {
        }
        if (!needle[j]) {
            return true;
        }
    }
    return false;
}
static xxsym_name_scheme scheme_for_mode(xxdemangle_mode m)
{
    switch (m) {
    case XXDEMANGLE_MODE_MSVC:
    case XXDEMANGLE_MODE_MSVC32:
    case XXDEMANGLE_MODE_MSVC64:
    case XXDEMANGLE_MODE_MSVCARM32:
    case XXDEMANGLE_MODE_MSVCARM64:
        return XXSYM_NAME_MSVC;
    case XXDEMANGLE_MODE_GNU_V3:
    case XXDEMANGLE_MODE_GCC_MAC:
    case XXDEMANGLE_MODE_GCC_WIN:
        return XXSYM_NAME_ITANIUM;
    case XXDEMANGLE_MODE_RUST:
        return XXSYM_NAME_RUST;
    case XXDEMANGLE_MODE_SWIFT:
        return XXSYM_NAME_SWIFT;
    case XXDEMANGLE_MODE_DLANG:
        return XXSYM_NAME_D;
    case XXDEMANGLE_MODE_PASCAL:
        return XXSYM_NAME_PASCAL;
    case XXDEMANGLE_MODE_BORLAND32:
    case XXDEMANGLE_MODE_BORLAND64:
        return XXSYM_NAME_BORLAND;
    case XXDEMANGLE_MODE_WATCOM:
        return XXSYM_NAME_WATCOM;
    case XXDEMANGLE_MODE_GNU_V2:
        return XXSYM_NAME_GNU_V2;
    default:
        return m == XXDEMANGLE_MODE_UNKNOWN ? XXSYM_NAME_NONE : XXSYM_NAME_AUTO;
    }
}

static xxdemangle_mode msvc_mode(xxsym_machine machine)
{
    switch (machine) {
    case XXSYM_MACHINE_X86:
        return XXDEMANGLE_MODE_MSVC32;
    case XXSYM_MACHINE_X64:
        return XXDEMANGLE_MODE_MSVC64;
    case XXSYM_MACHINE_ARM32:
        return XXDEMANGLE_MODE_MSVCARM32;
    case XXSYM_MACHINE_ARM64:
        return XXDEMANGLE_MODE_MSVCARM64;
    default:
        return XXDEMANGLE_MODE_MSVC;
    }
}
static xxsym_status select_mode(const char *raw, const xxsym_name_hint *h, xxdemangle_mode *mode, xxsym_name_scheme *scheme)
{
    xxsym_name_scheme s = h ? h->scheme : XXSYM_NAME_AUTO;
    xxsym_machine machine = h ? h->machine : XXSYM_MACHINE_UNKNOWN;
    xxdemangle_mode detected = xxdemangle_detect_mode(raw);
    if ((unsigned)s > (unsigned)XXSYM_NAME_GNU_V2) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    if (s == XXSYM_NAME_AUTO) {
        /* Metadata must not turn a C identifier into C++ or override a different
         * recognizable encoding in a mixed-language compilation unit. */
        if (h && h->language && detected == XXDEMANGLE_MODE_GNU_V2 &&
            (!strcmp(h->language, "C") || !strcmp(h->language, "C89") || !strcmp(h->language, "C99") || !strcmp(h->language, "C11") ||
             !strcmp(h->language, "C17") || contains(h->language, "assembly"))) {
            detected = XXDEMANGLE_MODE_UNKNOWN;
        }
        if (detected == XXDEMANGLE_MODE_MSVC) {
            detected = msvc_mode(machine);
        } else if (detected == XXDEMANGLE_MODE_BORLAND32 && machine == XXSYM_MACHINE_X64) {
            detected = XXDEMANGLE_MODE_BORLAND64;
        }
        *mode = detected;
        *scheme = scheme_for_mode(detected);
        return XXSYM_OK;
    }
    switch (s) {
    case XXSYM_NAME_NONE:
        *mode = XXDEMANGLE_MODE_UNKNOWN;
        break;
    case XXSYM_NAME_MSVC:
        *mode = msvc_mode(machine);
        break;
    case XXSYM_NAME_ITANIUM:
        *mode = detected == XXDEMANGLE_MODE_GCC_MAC || detected == XXDEMANGLE_MODE_GCC_WIN ? detected : XXDEMANGLE_MODE_GNU_V3;
        break;
    case XXSYM_NAME_RUST:
        *mode = XXDEMANGLE_MODE_RUST;
        break;
    case XXSYM_NAME_SWIFT:
        *mode = XXDEMANGLE_MODE_SWIFT;
        break;
    case XXSYM_NAME_D:
        *mode = XXDEMANGLE_MODE_DLANG;
        break;
    case XXSYM_NAME_PASCAL:
        *mode = XXDEMANGLE_MODE_PASCAL;
        break;
    case XXSYM_NAME_BORLAND:
        *mode = machine == XXSYM_MACHINE_X64 ? XXDEMANGLE_MODE_BORLAND64 : XXDEMANGLE_MODE_BORLAND32;
        break;
    case XXSYM_NAME_WATCOM:
        *mode = XXDEMANGLE_MODE_WATCOM;
        break;
    case XXSYM_NAME_GNU_V2:
        *mode = XXDEMANGLE_MODE_GNU_V2;
        break;
    default:
        return XXSYM_E_INVALID_ARGUMENT;
    }
    *scheme = s;
    return XXSYM_OK;
}
static xxsym_status demangle_direct(const char *raw, xxdemangle_mode mode, char **out)
{
    size_t n = 0;
    xxdemangle_status ds;
    char *p;
    ds = xxdemangle_demangle(raw, mode, NULL, 0, &n);
    if (ds == XXDEMANGLE_STATUS_UNRECOGNIZED) {
        return XXSYM_E_NOT_FOUND;
    }
    if (ds == XXDEMANGLE_STATUS_LIMIT_REACHED) {
        return XXSYM_E_LIMIT;
    }
    if (ds == XXDEMANGLE_STATUS_OUT_OF_MEMORY) {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    if (ds != XXDEMANGLE_STATUS_OK) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    if (!n) {
        return XXSYM_E_BAD_FORMAT;
    }
    p = (char *)xx_mem_alloc(n);
    if (!p) {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    ds = xxdemangle_demangle(raw, mode, p, n, NULL);
    if (ds != XXDEMANGLE_STATUS_OK) {
        xx_mem_free(p);
        return ds == XXDEMANGLE_STATUS_OUT_OF_MEMORY ? XXSYM_E_OUT_OF_MEMORY : XXSYM_E_LIMIT;
    }
    *out = p;
    return XXSYM_OK;
}

typedef struct demangle_service {
    volatile long refs;
    volatile long pending;
    volatile long complete;
    volatile long stop;
    xx_semaphore_t *wake;
    xx_semaphore_t *done;
    xx_thread_t *thread;
    const char *raw;
    char *output;
    xxdemangle_mode mode;
    xxsym_status status;
} demangle_service;
static void release_service(demangle_service *service)
{
    if (xx_atomic_add(&service->refs, -1) == 1) {
        xx_semaphore_destroy(service->wake);
        xx_semaphore_destroy(service->done);
        xx_mem_free(service);
    }
}
static int demangle_worker(void *user)
{
    demangle_service *service = (demangle_service *)user;
    while (!xx_atomic_load(&service->stop)) {
        /* Timed predicate checks also tolerate failed semaphore posts. */
        (void)xx_semaphore_wait(service->wake, 100);
        if (xx_atomic_exchange(&service->pending, 0)) {
            service->status = demangle_direct(service->raw, service->mode, &service->output);
            xx_atomic_store(&service->complete, 1);
            (void)xx_semaphore_post(service->done, 1);
        }
    }
    release_service(service);
    return 0;
}
static demangle_service *create_service(const char *raw)
{
    demangle_service *service = (demangle_service *)xx_mem_calloc(1, sizeof(*service));
    if (!service) {
        return NULL;
    }
    service->refs = 1;
    service->raw = raw;
    service->wake = xx_semaphore_create(0);
    service->done = xx_semaphore_create(0);
    if (!service->wake || !service->done) {
        release_service(service);
        return NULL;
    }
    service->refs = 2;
    service->thread = xx_thread_create_ex(demangle_worker, service, 8u * 1024u * 1024u);
    if (!service->thread) {
        service->refs = 1;
        release_service(service);
        return NULL;
    }
    return service;
}
static xxsym_status run_service(demangle_service *service, const char *raw, xxdemangle_mode mode, char **out)
{
    if (!service) {
        /* Never fall back to a deep parse on the caller's small stack. */
        return XXSYM_E_NOT_FOUND;
    }
    service->raw = raw;
    service->mode = mode;
    service->output = NULL;
    xx_atomic_store(&service->complete, 0);
    xx_atomic_store(&service->pending, 1);
    (void)xx_semaphore_post(service->wake, 1);
    while (!xx_atomic_load(&service->complete)) {
        (void)xx_semaphore_wait(service->done, 10);
    }
    /* complete publishes parser fields; submissions are serialized separately. */
    *out = service->output;
    service->output = NULL;
    return service->status;
}
static void destroy_service(demangle_service *service)
{
    if (!service) {
        return;
    }
    xx_atomic_store(&service->stop, 1);
    (void)xx_semaphore_post(service->wake, 1);
    if (!xx_thread_join(service->thread, NULL)) {
        xx_thread_detach(service->thread);
    }
    /* A detached worker retains its own reference until its final access. */
    release_service(service);
}
static xxsym_status demangle_mode(const char *raw, xxdemangle_mode mode, char **out)
{
    demangle_service *service;
    xxsym_status status;
    if (mode == XXDEMANGLE_MODE_UNKNOWN) {
        return XXSYM_E_NOT_FOUND;
    }
    /* Short standalone inputs bound parser nesting. All cache misses reuse a
     * large-stack worker; long standalone inputs get an isolated worker. */
    if (strlen(raw) <= 64) {
        return demangle_direct(raw, mode, out);
    }
    service = create_service(raw);
    status = run_service(service, raw, mode, out);
    destroy_service(service);
    return status;
}
/* on_large_stack: the caller already runs on a large-stack worker, so every
 * input length is parsed directly (the same parser call demangle_mode makes,
 * without the per-name worker thread). */
static xxsym_status demangle_name_on(const char *raw, const xxsym_name_hint *hint, char **out, xxsym_name_scheme *scheme,
                                     bool on_large_stack)
{
    xxdemangle_mode mode;
    xxsym_name_scheme actual;
    xxsym_status s;
    size_t n = 0;
    if (!out) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    if (!raw) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    while (n <= XXDEMANGLE_MAX_INPUT && raw[n]) {
        ++n;
    }
    if (n > XXDEMANGLE_MAX_INPUT) {
        return XXSYM_E_LIMIT;
    }
    s = select_mode(raw, hint, &mode, &actual);
    if (s != XXSYM_OK) {
        return s;
    }
    if (on_large_stack) {
        if (mode == XXDEMANGLE_MODE_UNKNOWN) {
            s = XXSYM_E_NOT_FOUND;
        } else {
            s = demangle_direct(raw, mode, out);
        }
    } else {
        s = demangle_mode(raw, mode, out);
    }
    if (scheme && (s == XXSYM_OK || s == XXSYM_E_NOT_FOUND)) {
        *scheme = s == XXSYM_OK ? actual : XXSYM_NAME_NONE;
    }
    return s;
}
xxsym_status xxsym_demangle_name_ex(const char *raw, const xxsym_name_hint *hint, char **out, xxsym_name_scheme *scheme)
{
    return demangle_name_on(raw, hint, out, scheme, false);
}

/* tests/query/lane_d/review_probes.h compiles this file a second time with
 * every exported entry point renamed by macro; the batch entry below has no
 * renamed twin there, so it is left out of that probe copy. */
#ifndef xxsym_demangle_name
typedef struct demangle_batch {
    const char *const *raw;
    size_t count;
    char **out;
    xxsym_status *status;
} demangle_batch;
static int demangle_batch_worker(void *user)
{
    demangle_batch *batch = (demangle_batch *)user;
    size_t i;
    for (i = 0; i < batch->count; ++i) {
        batch->status[i] = demangle_name_on(batch->raw[i], NULL, &batch->out[i], NULL, true);
    }
    return 0;
}
#define DEMANGLE_MAX_WORKERS 4u
#define DEMANGLE_NAMES_PER_WORKER 256u
/* The parser keeps no shared mutable state (its only global is thread local),
 * so disjoint slices run on parallel workers; each slot is written once. */
void xxsym_demangle_names(const char *const *raw, size_t count, char **out, xxsym_status *status)
{
    demangle_batch batches[DEMANGLE_MAX_WORKERS];
    xx_thread_t *threads[DEMANGLE_MAX_WORKERS];
    size_t workers = DEMANGLE_MAX_WORKERS;
    size_t cpus;
    size_t start = 0;
    size_t w;
    size_t i;
    if (!count) {
        return;
    }
    if (count < DEMANGLE_NAMES_PER_WORKER) {
        /* Small batches: starting a worker costs more than it saves. */
        for (i = 0; i < count; ++i) {
            status[i] = demangle_name_on(raw[i], NULL, &out[i], NULL, false);
        }
        return;
    }
    cpus = xx_thread_cpu_count();
    if (cpus && cpus < workers) {
        workers = cpus;
    }
    if (count / DEMANGLE_NAMES_PER_WORKER + 1 < workers) {
        workers = count / DEMANGLE_NAMES_PER_WORKER + 1;
    }
    for (w = 0; w < workers; ++w) {
        size_t n = count / workers + (w < count % workers ? 1u : 0u);
        batches[w].raw = raw + start;
        batches[w].count = n;
        batches[w].out = out + start;
        batches[w].status = status + start;
        threads[w] = xx_thread_create_ex(demangle_batch_worker, &batches[w], 8u * 1024u * 1024u);
        start += n;
    }
    for (w = 0; w < workers; ++w) {
        if (threads[w]) {
            (void)xx_thread_join(threads[w], NULL);
            continue;
        }
        /* No worker for this slice: exactly the per-name path. */
        for (i = 0; i < batches[w].count; ++i) {
            batches[w].status[i] = demangle_name_on(batches[w].raw[i], NULL, &batches[w].out[i], NULL, false);
        }
    }
}
#endif
xxsym_status xxsym_demangle_name(const char *raw, char **out)
{
    return xxsym_demangle_name_ex(raw, NULL, out, NULL);
}

typedef struct cache_entry {
    struct cache_entry *next;
    uint64_t hash;
    xxdemangle_mode mode;
    xxsym_names names;
} cache_entry;
struct xxsym_name_cache {
    xx_mutex_t *mutex;
    xx_mutex_t *work_mutex;
    demangle_service *worker;
    bool worker_unavailable;
    cache_entry **buckets;
    size_t bucket_count;
    size_t count;
    size_t bytes;
    size_t max_count;
    size_t max_bytes;
};
static uint64_t raw_hash(const char *raw, xxdemangle_mode mode)
{
    uint64_t hash = UINT64_C(14695981039346656037) ^ (uint64_t)mode;
    while (*raw) {
        hash ^= (unsigned char)*raw++;
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}
static cache_entry *find_entry(xxsym_name_cache *cache, const char *raw, xxdemangle_mode mode, uint64_t hash)
{
    cache_entry *entry = cache->buckets[hash % cache->bucket_count];
    while (entry) {
        if (entry->hash == hash && entry->mode == mode && !strcmp(entry->names.raw, raw)) {
            return entry;
        }
        entry = entry->next;
    }
    return NULL;
}
xxsym_status xxsym_name_cache_create(size_t count, size_t bytes, xxsym_name_cache **out)
{
    xxsym_name_cache *cache;
    size_t buckets = count < bytes ? count : bytes;
    if (!out) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    if (!count || !bytes || buckets > SIZE_MAX / sizeof(cache_entry *)) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    cache = (xxsym_name_cache *)xx_mem_calloc(1, sizeof(*cache));
    if (!cache) {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    cache->mutex = xx_mutex_create();
    cache->work_mutex = xx_mutex_create();
    cache->buckets = (cache_entry **)xx_mem_calloc(buckets, sizeof(*cache->buckets));
    if (!cache->mutex || !cache->work_mutex || !cache->buckets) {
        xx_mem_free(cache->buckets);
        xx_mutex_destroy(cache->work_mutex);
        xx_mutex_destroy(cache->mutex);
        xx_mem_free(cache);
        return XXSYM_E_OUT_OF_MEMORY;
    }
    cache->bucket_count = buckets;
    cache->max_count = count;
    cache->max_bytes = bytes;
    *out = cache;
    return XXSYM_OK;
}
static xxsym_status cache_demangle(xxsym_name_cache *cache, const char *raw, xxdemangle_mode mode, char **out)
{
    xxsym_status status;
    if (mode == XXDEMANGLE_MODE_UNKNOWN) {
        return XXSYM_E_NOT_FOUND;
    }
    /* Cache hits/insertion never acquire work_mutex. No parser runs under mutex. */
    xx_mutex_lock(cache->work_mutex);
    if (!cache->worker && !cache->worker_unavailable) {
        cache->worker = create_service(raw);
        cache->worker_unavailable = cache->worker == NULL;
    }
    status = run_service(cache->worker, raw, mode, out);
    xx_mutex_unlock(cache->work_mutex);
    return status;
}
xxsym_status xxsym_name_cache_get(xxsym_name_cache *cache, const char *raw, const xxsym_name_hint *hint, xxsym_names *out)
{
    cache_entry *entry;
    cache_entry *duplicate;
    xxdemangle_mode mode;
    xxsym_name_scheme scheme;
    xxsym_status status;
    char *demangled = NULL;
    char *copy;
    size_t n = 0;
    size_t bytes;
    uint64_t hash;
    if (!cache || !raw || !out) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    while (n <= XXDEMANGLE_MAX_INPUT && raw[n]) {
        ++n;
    }
    if (n > XXDEMANGLE_MAX_INPUT) {
        return XXSYM_E_LIMIT;
    }
    status = select_mode(raw, hint, &mode, &scheme);
    if (status != XXSYM_OK) {
        return status;
    }
    hash = raw_hash(raw, mode);
    xx_mutex_lock(cache->mutex);
    entry = find_entry(cache, raw, mode, hash);
    if (entry) {
        *out = entry->names;
        xx_mutex_unlock(cache->mutex);
        return out->status;
    }
    if (cache->count >= cache->max_count || n + 1 > cache->max_bytes - cache->bytes) {
        xx_mutex_unlock(cache->mutex);
        return XXSYM_E_LIMIT;
    }
    xx_mutex_unlock(cache->mutex);
    status = cache_demangle(cache, raw, mode, &demangled);
    if (status != XXSYM_OK && status != XXSYM_E_NOT_FOUND) {
        return status;
    }
    bytes = n + 1 + (demangled ? strlen(demangled) + 1 : 0);
    entry = (cache_entry *)xx_mem_calloc(1, sizeof(*entry));
    copy = (char *)xx_mem_alloc(n + 1);
    if (!entry || !copy) {
        xx_mem_free(entry);
        xx_mem_free(copy);
        xx_mem_free(demangled);
        return XXSYM_E_OUT_OF_MEMORY;
    }
    memcpy(copy, raw, n + 1);
    entry->hash = hash;
    entry->mode = mode;
    entry->names.raw = copy;
    entry->names.demangled = demangled;
    entry->names.scheme = status == XXSYM_OK ? scheme : XXSYM_NAME_NONE;
    entry->names.status = status;
    xx_mutex_lock(cache->mutex);
    duplicate = find_entry(cache, raw, mode, hash);
    if (duplicate) {
        *out = duplicate->names;
        status = out->status;
    } else if (cache->count >= cache->max_count || bytes > cache->max_bytes - cache->bytes) {
        status = XXSYM_E_LIMIT;
    } else {
        size_t bucket = hash % cache->bucket_count;
        entry->next = cache->buckets[bucket];
        cache->buckets[bucket] = entry;
        ++cache->count;
        cache->bytes += bytes;
        *out = entry->names;
        entry = NULL;
    }
    xx_mutex_unlock(cache->mutex);
    if (entry) {
        xx_mem_free((void *)entry->names.raw);
        xx_mem_free((void *)entry->names.demangled);
        xx_mem_free(entry);
    }
    return status;
}
void xxsym_adapter_cache_reset(xxsym_name_cache *cache)
{
    size_t i;
    for (i = 0; i < cache->bucket_count; ++i) {
        cache_entry *entry = cache->buckets[i];
        while (entry) {
            cache_entry *next = entry->next;
            xx_mem_free((void *)entry->names.raw);
            xx_mem_free((void *)entry->names.demangled);
            xx_mem_free(entry);
            entry = next;
        }
        cache->buckets[i] = NULL;
    }
    cache->count = 0;
    cache->bytes = 0;
}
xxsym_status xxsym_name_cache_destroy(xxsym_name_cache *cache)
{
    if (!cache) {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    destroy_service(cache->worker);
    xxsym_adapter_cache_reset(cache);
    xx_mem_free(cache->buckets);
    xx_mutex_destroy(cache->work_mutex);
    xx_mutex_destroy(cache->mutex);
    xx_mem_free(cache);
    return XXSYM_OK;
}
