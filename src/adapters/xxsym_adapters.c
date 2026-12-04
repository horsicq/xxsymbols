/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsym_adapters_private.h"
#include <xxfclib/memory/xx_memory.h>
#include <xxfclib/threads/xx_threads.h>
#include <string.h>

typedef struct name_buffer
{
    struct name_buffer *hash_next;
    struct name_buffer *hash_previous;
    struct name_buffer *older;
    struct name_buffer *newer;
    uint64_t hash;
    size_t length;
    char *text;
} name_buffer;
#include "xxsym_adapter_state.h"
static uint64_t text_hash(const char *text)
{
    uint64_t hash = UINT64_C(14695981039346656037);
    while (*text)
    {
        hash ^= (unsigned char)*text++;
        hash *= UINT64_C(1099511628211);
    }
    return hash;
}
static void evict_name(xxsym_adapter *a)
{
    name_buffer *entry = a->oldest;
    if (entry->hash_previous)
    {
        entry->hash_previous->hash_next = entry->hash_next;
    }
    else
    {
        a->buckets[entry->hash % a->bucket_count] = entry->hash_next;
    }
    if (entry->hash_next)
    {
        entry->hash_next->hash_previous = entry->hash_previous;
    }
    a->oldest = entry->newer;
    if (a->oldest)
    {
        a->oldest->older = NULL;
    }
    else
    {
        a->newest = NULL;
    }
    --a->count;
    a->bytes -= entry->length + 1;
    xx_mem_free(entry);
}
static xxsym_status keep_name(xxsym_adapter *a, const char *text, const char **out)
{
    size_t n = strlen(text);
    uint64_t hash = text_hash(text);
    size_t bucket = hash % a->bucket_count;
    name_buffer *entry = a->buckets[bucket];
    while (entry)
    {
        if (entry->hash == hash && entry->length == n && !memcmp(entry->text, text, n + 1))
        {
            *out = entry->text;
            return XXSYM_OK;
        }
        entry = entry->hash_next;
    }
    if (n > SIZE_MAX - sizeof(*entry) - 1)
    {
        return XXSYM_E_LIMIT;
    }
    if (n + 1 > a->max_bytes)
    {
        /* Retention budgets never truncate a valid name. One transient result
         * handles a name larger than the entire interning budget. Copy before
         * releasing previous storage in case the input aliases that storage. */
        char *copy = (char *)xx_mem_alloc(n + 1);
        if (!copy)
        {
            return XXSYM_E_OUT_OF_MEMORY;
        }
        memcpy(copy, text, n + 1);
        xx_mem_free(a->oversize);
        a->oversize = copy;
        *out = copy;
        return XXSYM_OK;
    }
    entry = (name_buffer *)xx_mem_calloc(1, sizeof(*entry) + n + 1);
    if (!entry)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    entry->text = (char *)(entry + 1);
    memcpy(entry->text, text, n + 1);
    entry->length = n;
    entry->hash = hash;
    while (a->count >= a->max_names || n + 1 > a->max_bytes - a->bytes)
    {
        evict_name(a);
    }
    entry->hash_next = a->buckets[bucket];
    if (entry->hash_next)
    {
        entry->hash_next->hash_previous = entry;
    }
    a->buckets[bucket] = entry;
    entry->older = a->newest;
    if (a->newest)
    {
        a->newest->newer = entry;
    }
    else
    {
        a->oldest = entry;
    }
    a->newest = entry;
    ++a->count;
    a->bytes += n + 1;
    xx_mem_free(a->oversize);
    a->oversize = NULL;
    *out = entry->text;
    return XXSYM_OK;
}
xxsym_status xxsym_adapter_create(size_t count, size_t bytes, xxsym_adapter **out)
{
    xxsym_adapter *a;
    xxsym_status s;
    if (!out)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    if (!count || !bytes || bytes > SIZE_MAX - sizeof(name_buffer) - 1)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    a = (xxsym_adapter *)xx_mem_calloc(1, sizeof(*a));
    if (!a)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    a->mutex = xx_mutex_create();
    if (!a->mutex)
    {
        xx_mem_free(a);
        return XXSYM_E_OUT_OF_MEMORY;
    }
    s = xxsym_space_create(&a->space);
    if (s != XXSYM_OK)
    {
        xx_mutex_destroy(a->mutex);
        xx_mem_free(a);
        return s;
    }
    s = xxsym_name_cache_create(count, bytes, &a->demangle);
    if (s != XXSYM_OK)
    {
        (void)xxsym_space_release(a->space);
        xx_mutex_destroy(a->mutex);
        xx_mem_free(a);
        return s;
    }
    a->bucket_count = count < bytes ? count : bytes;
    if (a->bucket_count > SIZE_MAX / sizeof(*a->buckets))
    {
        (void)xxsym_adapter_destroy(a);
        return XXSYM_E_INVALID_ARGUMENT;
    }
    a->buckets = (name_buffer **)xx_mem_calloc(a->bucket_count, sizeof(*a->buckets));
    if (!a->buckets)
    {
        (void)xxsym_adapter_destroy(a);
        return XXSYM_E_OUT_OF_MEMORY;
    }
    a->max_names = count;
    a->max_bytes = bytes;
    *out = a;
    return XXSYM_OK;
}
xxsym_status xxsym_adapter_destroy(xxsym_adapter *a)
{
    if (!a)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    (void)xxsym_space_release(a->space);
    (void)xxsym_name_cache_destroy(a->demangle);
    while (a->oldest)
    {
        evict_name(a);
    }
    xx_mem_free(a->buckets);
    xx_mem_free(a->oversize);
    xx_mutex_destroy(a->mutex);
    xx_mem_free(a);
    return XXSYM_OK;
}
xxsym_status xxsym_adapter_map(xxsym_adapter *a, xxsym_module *m, uint64_t base, uint64_t size, const char *name,
                               xxsym_mapping_id *id)
{
    xxsym_status s;
    if (!a)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    xx_mutex_lock(a->mutex);
    s = xxsym_space_add_module(a->space, m, base, size, name, id);
    xx_mutex_unlock(a->mutex);
    return s;
}
static xxsym_status load_image(xxsym_adapter *a, const char *name, const void *bytes, size_t n, uint64_t base,
                               uint64_t size, bool memory, xxsym_mapping_id *id)
{
    xxsym_module_options o;
    xxsym_status s;
    xxsym_module *m = NULL;
    xxsym_module_info info;
    if (!a || !name)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    (void)xxsym_module_default_options(&o);
    o.has_load_base = true;
    o.load_base = base;
    o.image_size_hint = size;
    s = memory ? xxsym_module_open_memory(name, bytes, n, &o, &m) : xxsym_module_open_file(name, &o, &m);
    if (s != XXSYM_OK)
    {
        return s;
    }
    s = xxsym_module_get_info(m, &info);
    xx_mutex_lock(a->mutex);
    if (s == XXSYM_OK)
    {
        s = xxsym_space_add_module(a->space, m, base, size ? size : info.image_size, name, id);
    }
    /* Once published, even the temporary module reference belongs to this
     * serialized graph: release it before a concurrent unload can run. */
    (void)xxsym_module_release(m);
    xx_mutex_unlock(a->mutex);
    return s;
}
xxsym_status xxsym_adapter_load_file(xxsym_adapter *a, const char *path, uint64_t base, uint64_t size,
                                     xxsym_mapping_id *id)
{
    return load_image(a, path, NULL, 0, base, size, false, id);
}
xxsym_status xxsym_adapter_load_memory(xxsym_adapter *a, const char *name, const void *bytes, size_t n, uint64_t base,
                                       uint64_t size, xxsym_mapping_id *id)
{
    return load_image(a, name, bytes, n, base, size, true, id);
}
xxsym_status xxsym_adapter_unload(xxsym_adapter *a, uint64_t base)
{
    xxsym_mapping_info m;
    xxsym_status s;
    if (!a)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    xx_mutex_lock(a->mutex);
    s = xxsym_space_find_module(a->space, base, &m);
    if (s == XXSYM_OK)
    {
        s = m.load_base == base ? xxsym_space_unload_module(a->space, m.id) : XXSYM_E_NOT_FOUND;
    }
    xx_mutex_unlock(a->mutex);
    return s;
}
xxsym_status xxsym_adapter_rebase(xxsym_adapter *a, xxsym_mapping_id id, uint64_t base)
{
    xxsym_status s;
    if (!a)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    xx_mutex_lock(a->mutex);
    s = xxsym_space_rebase_module(a->space, id, base);
    xx_mutex_unlock(a->mutex);
    return s;
}
xxsym_status xxsym_adapter_clear(xxsym_adapter *a)
{
    xxsym_status s;
    if (!a)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    xx_mutex_lock(a->mutex);
    s = xxsym_space_clear(a->space);
    xx_mutex_unlock(a->mutex);
    return s;
}
xxsym_status xxsym_adapter_resolve(xxsym_adapter *a, const char *module, const char *name, uint64_t *out)
{
    xxsym_status s;
    xxsym_symbol_info info;
    if (!a || !name || !out)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    xx_mutex_lock(a->mutex);
    s = xxsym_space_resolve_name(a->space, module && *module ? module : NULL, name, XXSYM_MATCH_MODULE_NOCASE, &info);
    if (s == XXSYM_OK)
    {
        *out = info.va;
    }
    xx_mutex_unlock(a->mutex);
    return s;
}
static xxsym_status space_name(xxsym_adapter *a, uint64_t va, bool qualified, const char **out)
{
    xxsym_symbol_info info;
    char local[512];
    char *text = local;
    size_t n = 0;
    uint32_t flags = XXSYM_FMT_OFFSET;
    xxsym_status s = xxsym_space_resolve_address(a->space, va, NULL, &info);
    if (s != XXSYM_OK && s != XXSYM_E_AMBIGUOUS)
    {
        return s;
    }
    {
        xxsym_mapping_info mapping;
        xxsym_inline_stack stack;
        s = xxsym_space_find_module(a->space, va, &mapping);
        if (s != XXSYM_OK)
        {
            return s;
        }
        s = xxsym_module_get_inline_stack(mapping.module, va - mapping.load_base, &stack);
        if (s != XXSYM_OK && s != XXSYM_E_NOT_FOUND && s != XXSYM_E_NOT_IMPLEMENTED && s != XXSYM_E_UNSUPPORTED)
        {
            return s;
        }
        if (s == XXSYM_OK && stack.count && !stack.frames)
        {
            return XXSYM_E_BAD_FORMAT;
        }
        if (s == XXSYM_OK && stack.count && stack.frames[0].inlined && stack.frames[0].function_name &&
            *stack.frames[0].function_name)
        {
            /* The innermost inline instance's entry gives the displacement;
             * a provider without frame extents keeps the bare name. */
            xxsym_inline_frame_ex innermost;
            xxsym_inline_stack_ex extended = {0};
            uint64_t rva = va - mapping.load_base;
            xxsym_status extent;
            info.name = stack.frames[0].function_name;
            info.raw_name = stack.frames[0].function_name;
            info.demangled_name = NULL;
            info.displacement = 0;
            extended.struct_size = sizeof(extended);
            extended.frame_struct_size = sizeof(innermost);
            extended.frames = &innermost;
            extended.capacity = 1;
            extent = xxsym_module_get_inline_frames(mapping.module, rva, 0, &extended);
            if ((extent == XXSYM_OK || extent == XXSYM_E_BUFFER_TOO_SMALL) && extended.count && innermost.inlined &&
                innermost.range_count && rva >= innermost.entry_rva)
            {
                info.displacement = rva - innermost.entry_rva;
            }
        }
    }
    if (info.demangled_name)
    {
        info.name = info.demangled_name;
    }
    else
    {
        const char *raw = info.raw_name ? info.raw_name : info.name;
        xxsym_names names;
        xxsym_name_hint hint = {0};
        xxsym_module_info module_info;
        if (raw)
        {
            if (info.module && xxsym_module_get_info(info.module, &module_info) == XXSYM_OK)
            {
                hint.machine = module_info.machine;
            }
            s = xxsym_name_cache_get(a->demangle, raw, &hint, &names);
            if (s == XXSYM_E_LIMIT)
            {
                xxsym_adapter_cache_reset(a->demangle);
                s = xxsym_name_cache_get(a->demangle, raw, &hint, &names);
            }
            if (s == XXSYM_OK)
            {
                info.name = names.demangled;
            }
            /* Demangling is optional; retain the valid provider name on failure. */
        }
    }
    if (qualified)
    {
        flags |= XXSYM_FMT_MODULE_QUALIFIED;
    }
    s = xxsym_format_symbol(&info, flags, NULL, 0, &n);
    if (s != XXSYM_E_BUFFER_TOO_SMALL && s != XXSYM_OK)
    {
        return s;
    }
    if (!n)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if (n > sizeof(local))
    {
        text = (char *)xx_mem_alloc(n);
    }
    if (!text)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    s = xxsym_format_symbol(&info, flags, text, n, NULL);
    if (s == XXSYM_OK)
    {
        s = keep_name(a, text, out);
    }
    if (text != local)
    {
        xx_mem_free(text);
    }
    return s;
}
xxsym_status xxsym_adapter_overlay_name(xxsym_adapter *a, uint64_t va, bool qualified, const char *modeled,
                                        const char **out)
{
    xxsym_status s;
    if (!out)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    *out = NULL;
    if (!a)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    xx_mutex_lock(a->mutex);
    s = modeled && *modeled ? keep_name(a, modeled, out) : space_name(a, va, qualified, out);
    xx_mutex_unlock(a->mutex);
    return s;
}
xxsym_status xxsym_adapter_name(xxsym_adapter *a, uint64_t va, bool qualified, const char **out)
{
    return xxsym_adapter_overlay_name(a, va, qualified, NULL, out);
}
const char *xxsym_adapter_symbol_name(void *context, uint64_t va)
{
    const char *out = NULL;
    (void)xxsym_adapter_name((xxsym_adapter *)context, va, true, &out);
    return out;
}
int32_t xxsym_adapter_script_resolve(void *context, const char *module, const char *name, uint64_t *va)
{
    switch (xxsym_adapter_resolve((xxsym_adapter *)context, module, name, va))
    {
    case XXSYM_OK:
        return 0;
    case XXSYM_E_INVALID_ARGUMENT:
        return -1;
    case XXSYM_E_OUT_OF_MEMORY:
        return -4;
    case XXSYM_E_IO:
        return -5;
    case XXSYM_E_BAD_FORMAT:
        return -12;
    case XXSYM_E_LIMIT:
        return -11;
    case XXSYM_E_AMBIGUOUS:
        return -10;
    case XXSYM_E_NOT_IMPLEMENTED:
    case XXSYM_E_UNSUPPORTED:
        return -2;
    case XXSYM_E_CANCELLED:
    case XXSYM_E_UNAVAILABLE:
        return -6;
    default:
        return -3;
    }
}

xxsym_status xxsym_adapter_handle_event(xxsym_adapter *a, const xxsym_adapter_event *e, uint32_t *action)
{
    xxsym_status status;
    xxsym_module *opened = NULL;
    xxsym_module *module;
    xxsym_module_info info;
    xxsym_module_options options;
    if (!action)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    *action = e && e->pause_requested ? 2u : 0u;
    if (!a || !e || (unsigned)e->kind > (unsigned)XXSYM_ADAPTER_RESET)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    module = e->module;
    if (e->kind == XXSYM_ADAPTER_LOAD && !module)
    {
        /* Parse private modules outside the space mutex. Publish only after
         * opening; readers may continue to query the old mapping meanwhile. */
        (void)xxsym_module_default_options(&options);
        options.has_load_base = true;
        options.load_base = e->base;
        options.image_size_hint = e->size;
        status = xxsym_module_open_file(e->path, &options, &opened);
        if (status != XXSYM_OK)
        {
            if (e->is_exec)
            {
                (void)xxsym_adapter_clear(a);
            }
            return status;
        }
        module = opened;
    }
    xx_mutex_lock(a->mutex);
    if ((e->kind == XXSYM_ADAPTER_LOAD && e->is_exec) || e->kind == XXSYM_ADAPTER_RESET)
    {
        (void)xxsym_space_clear(a->space);
    }
    if (e->kind == XXSYM_ADAPTER_RESET)
    {
        status = XXSYM_OK;
    }
    else if (e->kind == XXSYM_ADAPTER_UNLOAD)
    {
        xxsym_mapping_info mapping;
        status = xxsym_space_find_module(a->space, e->base, &mapping);
        if (status == XXSYM_OK)
        {
            status = mapping.load_base == e->base ? xxsym_space_unload_module(a->space, mapping.id) : XXSYM_E_NOT_FOUND;
        }
    }
    else
    {
        status = xxsym_module_get_info(module, &info);
        if (status == XXSYM_OK)
        {
            status = xxsym_space_add_module(a->space, module, e->base, e->size ? e->size : info.image_size,
                                            e->name ? e->name : (e->path ? e->path : info.name), NULL);
        }
    }
    if (opened)
    {
        (void)xxsym_module_release(opened);
    }
    xx_mutex_unlock(a->mutex);
    return status;
}
