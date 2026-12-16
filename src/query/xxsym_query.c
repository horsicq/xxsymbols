/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsym_query_backend.h"
#include "xxsym_input_image.h"
#include "xxsym_sized.h"
#include "xxsym_sections.h"
#include "symtab/xxsym_native_private.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <inttypes.h>
#ifdef _WIN32
#include <windows.h>
#endif

#define SOURCE_COUNT 7u
#define MAX_MAPPINGS 65536u
typedef struct inline_instance_entry
{
    xxsym_symbol_id origin, id;
    uint64_t entry;
} inline_instance_entry;
typedef struct inline_instance_index
{
    inline_instance_entry *items;
    size_t count, capacity;
    bool ready;
} inline_instance_index;
struct xxsym_module
{
    size_t refs, max_records;
    inline_instance_index instance_indexes[SOURCE_COUNT];
    xxsym_module_info info;
    xxsym_backend backends[SOURCE_COUNT];
    xxsym_backend_vtable backend_tables[SOURCE_COUNT];
    xxsym_backend_input input;
    xxsym_input_image *image;
    xxsym_cancel_fn cancel;
    void *cancel_user;
    xxsym_sections *sections;
    bool sections_attempted;
    xxsym_status sections_status;
    xxsym_module_options section_options;
};
typedef struct mapping_index { xxsym_mapping_id id; size_t index; } mapping_index;
struct xxsym_space
{
    xxsym_mapping_info *maps;
    mapping_index *ids;
    size_t count, capacity;
    uint64_t next_id;
};
static char *copy_string(const char *s)
{
    size_t n;
    char *r;
    if (!s)
        s = "";
    n = strlen(s);
    if (n == SIZE_MAX)
        return NULL;
    r = (char *)malloc(n + 1);
    if (r)
        memcpy(r, s, n + 1);
    return r;
}
static bool fits(uint64_t base, uint64_t size)
{
    return size <= UINT64_MAX - base;
}
static bool soft(xxsym_status s)
{
    return s == XXSYM_E_NOT_FOUND || s == XXSYM_E_NOT_IMPLEMENTED || s == XXSYM_E_UNSUPPORTED;
}
/* Successful answers win. Otherwise preserve the strongest applicable
 * fallback status independently of provider order. Hard errors are propagated
 * by the caller before reaching this helper. */
static xxsym_status fallback_status(xxsym_status current, xxsym_status next)
{
    if (current == XXSYM_OK || next == XXSYM_OK)
    {
        return XXSYM_OK;
    }
    if (current == XXSYM_E_UNSUPPORTED || next == XXSYM_E_UNSUPPORTED)
    {
        return XXSYM_E_UNSUPPORTED;
    }
    if (current == XXSYM_E_NOT_FOUND || next == XXSYM_E_NOT_FOUND)
    {
        return XXSYM_E_NOT_FOUND;
    }
    return XXSYM_E_NOT_IMPLEMENTED;
}
static bool cancelled(const xxsym_module *m)
{
    return m->cancel && m->cancel(m->cancel_user);
}
static bool valid_flags(uint32_t flags, uint32_t family, uint32_t mask)
{
    return !(flags & ~(family | mask));
}
static xxsym_status check_filter(const xxsym_query_filter *f)
{
    if (f && (f->struct_size != sizeof(*f) || (f->has_range && f->range.start_rva > f->range.end_rva) ||
              !valid_flags(f->match_flags, XXSYM_MATCH_FLAGS, 15u) ||
              !valid_flags(f->resolve_flags, XXSYM_RESOLVE_FLAGS, XXSYM_RESOLVE_ALLOW_OUT_OF_SECTION)))
        return XXSYM_E_INVALID_ARGUMENT;
    return XXSYM_OK;
}
xxsym_status xxsym_module_default_options(xxsym_module_options *o)
{
    if (!o)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(o, 0, sizeof(*o));
    o->struct_size = sizeof(*o);
    o->abi_version = XXSYM_QUERY_ABI_VERSION;
    o->copy_memory = true;
    o->enable_demangle = true;
    o->enable_symtab_fallback = true;
    o->merge_symtab_gaps = true;
    o->source_mask = 0x7eu;
    o->max_input_bytes = 512u * 1024u * 1024u;
    o->max_records = 1000000u;
    o->max_expression_operations = 100000u;
    return XXSYM_OK;
}
xxsym_status xxsym_module_create(const xxsym_module_info *info, xxsym_module **out)
{
    xxsym_module *m;
    if (!out)
        return XXSYM_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!info || info->struct_size != sizeof(*info) || !fits(info->load_base, info->image_size) ||
        info->machine > XXSYM_MACHINE_MIPS64 ||
        (info->address_size != 0 && info->address_size != 4 && info->address_size != 8))
        return XXSYM_E_INVALID_ARGUMENT;
    m = (xxsym_module *)calloc(1, sizeof(*m));
    if (!m)
        return XXSYM_E_OUT_OF_MEMORY;
    m->refs = 1;
    m->max_records = 1000000u;
    m->info = *info;
    m->info.source_mask = 0;
    m->info.name = copy_string(info->name);
    m->info.path = copy_string(info->path);
    if (!m->info.name || !m->info.path)
    {
        (void)xxsym_module_release(m);
        return XXSYM_E_OUT_OF_MEMORY;
    }
    *out = m;
    return XXSYM_OK;
}
xxsym_status xxsym_module_retain(xxsym_module *m)
{
    if (!m)
        return XXSYM_E_INVALID_ARGUMENT;
    if (m->refs == SIZE_MAX)
        return XXSYM_E_LIMIT;
    ++m->refs;
    return XXSYM_OK;
}
xxsym_status xxsym_module_release(xxsym_module *m)
{
    size_t i;
    if (!m)
        return XXSYM_E_INVALID_ARGUMENT;
    if (--m->refs)
        return XXSYM_OK;
    for (i = 1; i < SOURCE_COUNT; ++i)
        if (m->backends[i].vtable)
            m->backends[i].vtable->close(m->backends[i].state);
    for (i = 1; i < SOURCE_COUNT; ++i)
        xx_mem_free(m->instance_indexes[i].items);
    xxsym_sections_close(m->sections);
    free((void *)m->info.name);
    free((void *)m->info.path);
    xxsym_input_release(m->image);
    free(m);
    return XXSYM_OK;
}
xxsym_status xxsym_query_input_stats(const xxsym_module *m, xxsym_input_stats *out)
{
    if (!m || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    xxsym_input_get_stats(m->image, out);
    return XXSYM_OK;
}
xxsym_status xxsym_module_get_info(const xxsym_module *m, xxsym_module_info *o)
{
    if (!m || !o)
        return XXSYM_E_INVALID_ARGUMENT;
    *o = m->info;
    return XXSYM_OK;
}
xxsym_status xxsym_module_rebase(xxsym_module *m, uint64_t base)
{
    if (!m)
        return XXSYM_E_INVALID_ARGUMENT;
    if (!fits(base, m->info.image_size))
        return XXSYM_E_INVALID_ARGUMENT;
    m->info.load_base = base;
    return XXSYM_OK;
}
xxsym_status xxsym_module_rva_to_va(const xxsym_module *m, uint64_t rva, uint64_t *out)
{
    if (!m || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    if (!fits(m->info.load_base, rva) || (m->info.image_size && rva >= m->info.image_size))
        return XXSYM_E_NOT_FOUND;
    *out = m->info.load_base + rva;
    return XXSYM_OK;
}
xxsym_status xxsym_module_va_to_rva(const xxsym_module *m, uint64_t va, uint64_t *out)
{
    if (!m || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    if (va < m->info.load_base || (m->info.image_size && va - m->info.load_base >= m->info.image_size))
        return XXSYM_E_NOT_FOUND;
    *out = va - m->info.load_base;
    return XXSYM_OK;
}
xxsym_status xxsym_query_attach_backend(xxsym_module *m, const xxsym_backend *b)
{
    unsigned s;
    size_t table_size;
    xxsym_module_info info;
    if (!m || !b || !b->vtable)
        return XXSYM_E_INVALID_ARGUMENT;
    /* struct_size is the only field every table has. Validate it first so
     * no other field (abi_version included) is read past a short table. */
    table_size = b->vtable->struct_size;
    if (table_size != offsetof(xxsym_backend_vtable, il_metadata) &&
        table_size != offsetof(xxsym_backend_vtable, inline_frames) && table_size != sizeof(xxsym_backend_vtable))
        return XXSYM_E_INVALID_ARGUMENT;
    /* Each table version has exactly one size; newer slots stay absent. */
    if (!((b->vtable->abi_version == 1u && table_size == offsetof(xxsym_backend_vtable, il_metadata)) ||
          (b->vtable->abi_version == 2u && table_size == offsetof(xxsym_backend_vtable, inline_frames)) ||
          (b->vtable->abi_version == 3u && table_size == sizeof(xxsym_backend_vtable))))
        return XXSYM_E_INVALID_ARGUMENT;
    if (!b->vtable->close)
        return XXSYM_E_INVALID_ARGUMENT;
    s = (unsigned)b->vtable->source;
    if (s == 0 || s >= SOURCE_COUNT || m->backends[s].vtable)
        return XXSYM_E_INVALID_ARGUMENT;
    info = m->info;
    if (b->info.machine && info.machine && b->info.machine != info.machine)
        return XXSYM_E_BAD_FORMAT;
    if (b->info.address_size && info.address_size && b->info.address_size != info.address_size)
        return XXSYM_E_BAD_FORMAT;
    if (b->info.machine)
        info.machine = b->info.machine;
    if (b->info.address_size)
        info.address_size = b->info.address_size;
    if (b->info.image_size > info.image_size)
        info.image_size = b->info.image_size;
    if (b->info.preferred_base)
        info.preferred_base = b->info.preferred_base;
    if (b->info.address_size)
        info.big_endian = b->info.big_endian;
    if (!fits(info.load_base, info.image_size))
        return XXSYM_E_BAD_FORMAT;
    memset(&m->backend_tables[s], 0, sizeof(m->backend_tables[s]));
    memcpy(&m->backend_tables[s], b->vtable, table_size);
    info.source_mask |= 1u << s;
    m->backends[s] = *b;
    m->backends[s].vtable = &m->backend_tables[s];
    m->info = info;
    return XXSYM_OK;
}
static xxsym_status open_input(const xxsym_backend_input *input, const xxsym_module_options *given, xxsym_module **out)
{
    xxsym_module_options defaults;
    const xxsym_module_options *o = given;
    xxsym_module_info info;
    xxsym_module *m;
    xxsym_status status = XXSYM_E_NOT_IMPLEMENTED;
    size_t i;
    /* Slot i is source i + 1. A backend that is not compiled (XXSYMBOLS_WITH_*
     * off) has no factory: its source is simply absent from every module. */
    static const xxsym_backend_open_fn factories[SOURCE_COUNT - 1] = {
#ifdef XXSYMBOLS_WITH_PDB
        xxsym_pdb_query_open,
#else
        NULL,
#endif
#ifdef XXSYMBOLS_WITH_DWARF
        xxsym_dwarf_query_open,
#else
        NULL,
#endif
#ifdef XXSYMBOLS_WITH_SYMTAB
        xxsym_symtab_query_open,
#else
        NULL,
#endif
#ifdef XXSYMBOLS_WITH_PORTABLE_PDB
        xxsym_portable_query_open,
#else
        NULL,
#endif
#ifdef XXSYMBOLS_WITH_UNWIND
        xxsym_unwind_query_open,
#else
        NULL,
#endif
#ifdef XXSYMBOLS_WITH_PYTHON
        xxsym_pyc_query_open
#else
        NULL
#endif
    };
    if (!out)
        return XXSYM_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!o)
    {
        (void)xxsym_module_default_options(&defaults);
        o = &defaults;
    }
    if (o->struct_size != sizeof(*o) || o->abi_version < 1u || o->abi_version > XXSYM_QUERY_ABI_VERSION ||
        (o->debug_search_path_count && !o->debug_search_paths) || !o->max_records || !o->max_input_bytes)
        return XXSYM_E_INVALID_ARGUMENT;
    /* Every provider formats search entries with "%s"; a NULL entry is an
     * invalid option, not an empty directory. */
    for (i = 0; i < o->debug_search_path_count; ++i)
    {
        if (!o->debug_search_paths[i])
        {
            return XXSYM_E_INVALID_ARGUMENT;
        }
    }
    if (o->cancel && o->cancel(o->user))
        return XXSYM_E_CANCELLED;
    if (input->kind == XXSYM_INPUT_MEMORY && input->size > o->max_input_bytes)
        return XXSYM_E_LIMIT;
    memset(&info, 0, sizeof(info));
    info.struct_size = sizeof(info);
    info.name = input->name;
    info.path = input->path;
    info.machine = o->machine_hint;
    info.load_base = o->has_load_base ? o->load_base : 0;
    info.image_size = o->image_size_hint;
    status = xxsym_module_create(&info, &m);
    if (status != XXSYM_OK)
        return status;
    m->section_options = *o;
    /* Section queries retain scalar policy only, never open-time pointers. */
    m->section_options.debug_path = NULL;
    m->section_options.debug_search_paths = NULL;
    m->section_options.debug_search_path_count = 0;
    m->section_options.symbol_search = NULL;
    m->section_options.cancel = o->cancel;
    m->section_options.progress = NULL;
    m->section_options.user = o->user;
    m->input = *input;
    m->input.name = m->info.name;
    m->input.path = m->info.path;
    m->max_records = o->max_records;
    m->cancel = o->cancel;
    m->cancel_user = o->user;
    status = xxsym_input_acquire(input, o, &m->image);
    if (status != XXSYM_OK)
        goto fail;
    m->input.image = m->image;
    m->input.bytes = xxsym_input_bytes(m->image);
    m->input.size = xxsym_input_size(m->image);
    status = XXSYM_E_NOT_IMPLEMENTED;
    for (i = 0; i < sizeof(factories) / sizeof(factories[0]); ++i)
    {
        xxsym_backend b;
        xxsym_status s;
        if (!factories[i] || !(o->source_mask & (1u << (unsigned)(i + 1))))
            continue;
        if (i == 2 && (!o->enable_symtab_fallback ||
            (!o->merge_symtab_gaps && (m->info.source_mask &
                (XXSYM_SOURCE_BIT(XXSYM_SOURCE_PDB) | XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF))))))
            continue;
        if (cancelled(m))
        {
            status = XXSYM_E_CANCELLED;
            goto fail;
        }
        memset(&b, 0, sizeof(b));
        s = factories[i](&m->input, o, &b);
        if (s == XXSYM_OK)
        {
            s = xxsym_query_attach_backend(m, &b);
            if (s != XXSYM_OK)
            {
                /* A rejected table may be shorter than claimed: read close
                 * only when struct_size covers it. */
                if (b.vtable &&
                    b.vtable->struct_size >= offsetof(xxsym_backend_vtable, close) + sizeof(b.vtable->close) &&
                    b.vtable->close)
                    b.vtable->close(b.state);
                status = s;
                goto fail;
            }
        }
        else if (!soft(s))
        {
            status = s;
            goto fail;
        }
        else
            status = fallback_status(status, s);
    }
    if (!m->info.source_mask)
        goto fail;
    if (!o->has_load_base)
    {
        status = xxsym_module_rebase(m, m->info.preferred_base);
        if (status != XXSYM_OK)
            goto fail;
    }
    xxsym_input_finish(m->image);
    *out = m;
    /* The loading token belongs to this open operation only. */
    m->cancel = NULL;
    m->cancel_user = NULL;
    return XXSYM_OK;
fail:
    (void)xxsym_module_release(m);
    return status;
}
xxsym_status xxsym_module_open_file(const char *path, const xxsym_module_options *o, xxsym_module **out)
{
    xxsym_backend_input in;
    if (out)
        *out = NULL;
    if (!path || !*path || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&in, 0, sizeof(in));
    in.kind = XXSYM_INPUT_FILE;
    in.path = path;
    in.name = path;
    return open_input(&in, o, out);
}
xxsym_status xxsym_module_open_memory(const char *name, const void *bytes, size_t size, const xxsym_module_options *o,
                                      xxsym_module **out)
{
    xxsym_backend_input in;
    if (out)
        *out = NULL;
    if (!bytes || !size || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&in, 0, sizeof(in));
    in.kind = XXSYM_INPUT_MEMORY;
    in.name = name;
    in.bytes = bytes;
    in.size = size;
    return open_input(&in, o, out);
}
xxsym_status xxsym_module_open_device(const char *name, xx_io_device *device, const xxsym_module_options *o,
                                      xxsym_module **out)
{
    xxsym_backend_input in;
    if (out)
        *out = NULL;
    if (!device || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&in, 0, sizeof(in));
    in.kind = XXSYM_INPUT_DEVICE;
    in.name = name;
    in.device = device;
    return open_input(&in, o, out);
}
static xxsym_status decorate(xxsym_module *m, uint64_t base, const char *name, xxsym_symbol_info *s)
{
    if (!fits(base, s->rva))
        return XXSYM_E_BAD_FORMAT;
    s->struct_size = sizeof(*s);
    s->module = m;
    s->module_name = name;
    s->va = base + s->rva;
    return XXSYM_OK;
}
xxsym_status xxsym_query_pdb_frame_location(const xxsym_module *m, xxsym_symbol_id id, bool parameter,
                                            xxsym_loc_range *out)
{
    const xxsym_backend *backend;
    if (!m || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    backend = &m->backends[XXSYM_SOURCE_PDB];
    if (!backend->vtable || backend->vtable->func_by_id != xxsym_s_func_id)
        return XXSYM_E_UNAVAILABLE;
#ifdef XXSYMBOLS_WITH_PDB
    return xxsym_s_pdb_frame_location(backend->state, id, parameter, out);
#else
    (void)id;
    (void)parameter;
    return XXSYM_E_UNAVAILABLE; /* unreachable: no PDB provider is compiled */
#endif
}
void *xxsym_query_native_state(const xxsym_module *m, xxsym_source source)
{
    const xxsym_backend *backend;
    if (!m || (unsigned)source == 0 || (unsigned)source >= SOURCE_COUNT)
        return NULL;
    backend = &m->backends[source];
    /* Only the built-in native providers use these two entry points. */
    return backend->vtable && backend->vtable->func_by_id == xxsym_s_func_id && backend->vtable->close == xxsym_s_close
               ? backend->state : NULL;
}
static unsigned rank_symbol(const xxsym_symbol_info *s)
{
    if (s->kind & XXSYM_SYM_FUNCTION)
        return 0;
    if (s->kind & XXSYM_SYM_THUNK)
        return 1;
    if (s->kind & (XXSYM_SYM_DATA | XXSYM_SYM_TLS))
        return 2;
    return s->kind & XXSYM_SYM_LABEL ? 4 : 3;
}
/* Outward symbol.size remains the provider's bounding size. Ranking prefers
 * the smallest actual range containing the query, obtained through the ID's
 * owning backend. Providers without range details retain their size metric.
 * A query inside the bounding interval but outside every range (a gap between
 * discontiguous ranges) also keeps the bounding metric, so gap addresses
 * resolve exactly as they did before ranges were consulted. */
static xxsym_status address_extent(xxsym_module *m, xxsym_backend *backend, const xxsym_symbol_info *symbol,
                                   uint64_t pc, uint64_t *size, uint64_t *distance)
{
    xxsym_func_info function;
    xxsym_status status;
    uint64_t containing = UINT64_MAX;
    uint64_t offset = UINT64_MAX;
    size_t i;
    *size = symbol->size ? symbol->size : UINT64_MAX;
    *distance = pc >= symbol->rva ? pc - symbol->rva : 0;
    if (!(symbol->kind & (XXSYM_SYM_FUNCTION | XXSYM_SYM_THUNK)) || !backend->vtable->func_by_id)
    {
        return pc < symbol->rva ? XXSYM_E_BAD_FORMAT : XXSYM_OK;
    }
    memset(&function, 0, sizeof(function));
    /* Native ranges are available at open. Do not build parameters, locals
     * or types just to compare a symbol's containing interval. */
    if (backend->vtable->func_by_id == xxsym_s_func_id)
    {
        status = xxsym_s_func_ranges(backend->state, symbol->id, &function);
    }
    else
    {
        status = backend->vtable->func_by_id(backend->state, symbol->id, &function);
    }
    if (soft(status))
    {
        return pc < symbol->rva ? XXSYM_E_BAD_FORMAT : XXSYM_OK;
    }
    if (status != XXSYM_OK)
    {
        return status;
    }
    if (function.range_count > m->max_records)
    {
        return XXSYM_E_LIMIT;
    }
    if (!function.range_count)
    {
        return pc < symbol->rva ? XXSYM_E_BAD_FORMAT : XXSYM_OK;
    }
    if (!function.ranges)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    for (i = 0; i < function.range_count; ++i)
    {
        const xxsym_range *range = &function.ranges[i];
        uint64_t length;
        if (range->end_rva < range->start_rva)
        {
            return XXSYM_E_BAD_FORMAT;
        }
        length = range->end_rva - range->start_rva;
        if (pc >= range->start_rva && pc < range->end_rva &&
            (length < containing || (length == containing && pc - range->start_rva < offset)))
        {
            containing = length;
            offset = pc - range->start_rva;
        }
    }
    if (containing != UINT64_MAX)
    {
        *size = containing;
        *distance = offset;
    }
    else if (pc < symbol->rva)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    return XXSYM_OK;
}

static xxsym_status module_resolve_address(xxsym_module *m, uint64_t rva, const xxsym_query_filter *filter,
                                           xxsym_symbol_info *out, uint64_t base, uint64_t image_size, const char *name)
{
    size_t i;
    bool found = false;
    uint64_t best_size = UINT64_MAX;
    uint64_t best_distance = UINT64_MAX;
    xxsym_status result = XXSYM_E_NOT_IMPLEMENTED;
    if (!m || !out || check_filter(filter) != XXSYM_OK)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    if (image_size && rva >= image_size)
    {
        return XXSYM_E_NOT_FOUND;
    }
    for (i = 1; i < SOURCE_COUNT; ++i)
    {
        xxsym_backend *backend = &m->backends[i];
        xxsym_symbol_info symbol;
        xxsym_status status;
        if (cancelled(m) || (filter && filter->cancel && filter->cancel(filter->user)))
        {
            return XXSYM_E_CANCELLED;
        }
        if (!backend->vtable || !backend->vtable->resolve_address)
        {
            continue;
        }
        memset(&symbol, 0, sizeof(symbol));
        status = backend->vtable->resolve_address(backend->state, rva, filter, &symbol);
        if (filter && filter->cancel && filter->cancel(filter->user))
            return XXSYM_E_CANCELLED;
        if (status == XXSYM_OK || status == XXSYM_E_AMBIGUOUS)
        {
            uint64_t size;
            uint64_t distance;
            xxsym_status extent;
            extent = address_extent(m, backend, &symbol, rva, &size, &distance);
            if (extent != XXSYM_OK)
            {
                return extent;
            }
            symbol.source = backend->vtable->source;
            symbol.displacement = rva >= symbol.rva ? rva - symbol.rva : 0;
            if (!found || rank_symbol(&symbol) < rank_symbol(out) ||
                (rank_symbol(&symbol) == rank_symbol(out) &&
                 (size < best_size || (size == best_size && distance < best_distance))))
            {
                *out = symbol;
                result = status;
                found = true;
                best_size = size;
                best_distance = distance;
            }
        }
        else if (!soft(status))
        {
            return status;
        }
        else if (!found)
        {
            result = fallback_status(result, status);
        }
    }
    if (found)
    {
        xxsym_status status = decorate(m, base, name, out);
        if (status != XXSYM_OK)
        {
            return status;
        }
        if (out->alias_count > 1 && (out->kind & XXSYM_SYM_FUNCTION))
        {
            result = XXSYM_E_AMBIGUOUS;
        }
    }
    return result;
}

xxsym_status xxsym_module_resolve_address(xxsym_module *m, uint64_t rva, const xxsym_query_filter *filter,
                                          xxsym_symbol_info *out)
{
    return module_resolve_address(m, rva, filter, out, m ? m->info.load_base : 0,
                                  m ? m->info.image_size : 0, m ? m->info.name : NULL);
}
static xxsym_status module_resolve_name(xxsym_module *m, const char *name, uint32_t flags, xxsym_symbol_info *out,
                                       uint64_t base, const char *module_name)
{
    size_t i;
    bool found = false;
    xxsym_status result = XXSYM_E_NOT_IMPLEMENTED;
    if (!m || !name || !out || !valid_flags(flags, XXSYM_MATCH_FLAGS, 15u))
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    for (i = 1; i < SOURCE_COUNT; ++i)
    {
        xxsym_backend *backend = &m->backends[i];
        xxsym_symbol_info symbol;
        xxsym_status status;
        if (cancelled(m))
        {
            return XXSYM_E_CANCELLED;
        }
        if (!backend->vtable || !backend->vtable->resolve_name)
        {
            continue;
        }
        memset(&symbol, 0, sizeof(symbol));
        status = backend->vtable->resolve_name(backend->state, name, flags, &symbol);
        if (status == XXSYM_OK || status == XXSYM_E_AMBIGUOUS)
        {
            symbol.source = backend->vtable->source;
            if (!found || rank_symbol(&symbol) < rank_symbol(out))
            {
                *out = symbol;
                result = status;
                found = true;
            }
            else if (rank_symbol(&symbol) == rank_symbol(out))
            {
                /* Equivalent native targets from different formats do not
                 * introduce ambiguity. Preserve a provider's own ambiguity:
                 * its deterministic candidate need not be its only target. */
                if (status == XXSYM_E_AMBIGUOUS || symbol.rva != out->rva || symbol.kind != out->kind ||
                    (symbol.kind & XXSYM_SYM_CONSTANT))
                {
                    result = XXSYM_E_AMBIGUOUS;
                }
            }
        }
        else if (!soft(status))
        {
            return status;
        }
        else if (!found)
        {
            result = fallback_status(result, status);
        }
    }
    if (found)
    {
        xxsym_status status = decorate(m, base, module_name, out);
        if (status != XXSYM_OK)
        {
            return status;
        }
    }
    return result;
}
xxsym_status xxsym_module_resolve_name(xxsym_module *m, const char *name, uint32_t flags, xxsym_symbol_info *out)
{
    return module_resolve_name(m, name, flags, out, m ? m->info.load_base : 0, m ? m->info.name : NULL);
}
/* First supporting provider wins for detail operations. ID operations address
 * their source directly; addresses are never confused with opaque IDs. */
#define FIRST(slot, ...)                                                                                               \
    do                                                                                                                 \
    {                                                                                                                  \
        size_t i;                                                                                                      \
        xxsym_status result = XXSYM_E_NOT_IMPLEMENTED;                                                                 \
        if (cancelled(m))                                                                                              \
            return XXSYM_E_CANCELLED;                                                                                  \
        for (i = 1; i < SOURCE_COUNT; ++i)                                                                             \
        {                                                                                                              \
            xxsym_backend *b = &m->backends[i];                                                                        \
            if (b->vtable && b->vtable->slot)                                                                          \
            {                                                                                                          \
                xxsym_status s = b->vtable->slot(b->state, __VA_ARGS__);                                               \
                if (!soft(s))                                                                                          \
                    return s;                                                                                          \
                result = fallback_status(result, s);                                                                   \
            }                                                                                                          \
        }                                                                                                              \
        return result;                                                                                                 \
    } while (0)
#define BY_ID(slot, ...)                                                                                               \
    do                                                                                                                 \
    {                                                                                                                  \
        unsigned backend_source = (unsigned)XXSYM_ID_SOURCE(id);                                                       \
        xxsym_backend *b;                                                                                              \
        if (backend_source == 0 || backend_source >= SOURCE_COUNT)                                                     \
            return XXSYM_E_INVALID_ARGUMENT;                                                                           \
        if (cancelled(m))                                                                                              \
            return XXSYM_E_CANCELLED;                                                                                  \
        b = &m->backends[backend_source];                                                                              \
        if (!b->vtable || !b->vtable->slot)                                                                            \
            return XXSYM_E_NOT_IMPLEMENTED;                                                                            \
        return b->vtable->slot(b->state, __VA_ARGS__);                                                                 \
    } while (0)
static xxsym_status line_va(xxsym_line_info *o, uint64_t base)
{
    if (o->range.end_rva < o->range.start_rva || !fits(base, o->range.end_rva))
        return XXSYM_E_BAD_FORMAT;
    o->struct_size = sizeof(*o);
    o->start_va = base + o->range.start_rva;
    o->end_va = base + o->range.end_rva;
    return XXSYM_OK;
}
static xxsym_status module_addr_to_line(xxsym_module *m, uint64_t rva, xxsym_line_info *out, uint64_t base)
{
    size_t i;
    xxsym_status result = XXSYM_E_NOT_IMPLEMENTED;
    if (!m || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    for (i = 1; i < SOURCE_COUNT; ++i)
    {
        xxsym_backend *b = &m->backends[i];
        xxsym_status s;
        if (cancelled(m))
            return XXSYM_E_CANCELLED;
        if (!b->vtable || !b->vtable->addr_to_line)
            continue;
        s = b->vtable->addr_to_line(b->state, rva, out);
        if (s == XXSYM_OK)
            return line_va(out, base);
        if (!soft(s))
            return s;
        result = fallback_status(result, s);
    }
    return result;
}
xxsym_status xxsym_module_addr_to_line(xxsym_module *m, uint64_t rva, xxsym_line_info *out)
{
    return module_addr_to_line(m, rva, out, m ? m->info.load_base : 0);
}

xxsym_status xxsym_module_get_inline_stack(xxsym_module *m, uint64_t rva, xxsym_inline_stack *out)
{
    if (!m || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    FIRST(inline_stack, rva, out);
}
static xxsym_status module_next_step_line(xxsym_module *m, uint64_t rva, xxsym_line_info *out, uint64_t base)
{
    size_t i;
    xxsym_status result = XXSYM_E_NOT_IMPLEMENTED;
    if (!m || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    for (i = 1; i < SOURCE_COUNT; ++i)
    {
        xxsym_backend *b = &m->backends[i];
        xxsym_status status;
        if (cancelled(m))
            return XXSYM_E_CANCELLED;
        if (!b->vtable || !b->vtable->next_step_line)
            continue;
        status = b->vtable->next_step_line(b->state, rva, out);
        if (status == XXSYM_OK)
            return line_va(out, base);
        if (!soft(status))
            return status;
        result = fallback_status(result, status);
    }
    return result;
}
xxsym_status xxsym_module_next_step_line(xxsym_module *m, uint64_t rva, xxsym_line_info *out)
{
    return module_next_step_line(m, rva, out, m ? m->info.load_base : 0);
}

/* Function lookup selects across providers with the resolve_address rule:
 * symbol rank, then the smallest actual containing range (address_extent),
 * then the smallest distance into it; exact ties keep the earlier provider
 * (PDB, DWARF, symtab). A provider's func_at answers with the FUNCTION/THUNK
 * record its resolve_address ranks first, so get_func_by_id of a resolved
 * function ID and get_func_at name the same function whenever both succeed.
 * Hard provider errors stop the query, as for resolve_address. */
xxsym_status xxsym_module_get_func_at(xxsym_module *m, uint64_t rva, xxsym_func_info *out)
{
    size_t i;
    bool found = false;
    uint64_t best_size = UINT64_MAX;
    uint64_t best_distance = UINT64_MAX;
    xxsym_status result = XXSYM_E_NOT_IMPLEMENTED;
    if (!m || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    for (i = 1; i < SOURCE_COUNT; ++i)
    {
        xxsym_backend *backend = &m->backends[i];
        xxsym_func_info function;
        xxsym_status status;
        if (cancelled(m))
        {
            memset(out, 0, sizeof(*out));
            return XXSYM_E_CANCELLED;
        }
        if (!backend->vtable || !backend->vtable->func_at)
        {
            continue;
        }
        memset(&function, 0, sizeof(function));
        status = backend->vtable->func_at(backend->state, rva, &function);
        if (status == XXSYM_OK || status == XXSYM_E_AMBIGUOUS)
        {
            uint64_t size;
            uint64_t distance;
            xxsym_status extent = address_extent(m, backend, &function.symbol, rva, &size, &distance);
            if (extent != XXSYM_OK)
            {
                memset(out, 0, sizeof(*out));
                return extent;
            }
            if (!found || rank_symbol(&function.symbol) < rank_symbol(&out->symbol) ||
                (rank_symbol(&function.symbol) == rank_symbol(&out->symbol) &&
                 (size < best_size || (size == best_size && distance < best_distance))))
            {
                *out = function;
                result = status;
                found = true;
                best_size = size;
                best_distance = distance;
            }
        }
        else if (!soft(status))
        {
            memset(out, 0, sizeof(*out));
            return status;
        }
        else if (!found)
        {
            result = fallback_status(result, status);
        }
    }
    return result;
}
xxsym_status xxsym_module_get_func_by_id(xxsym_module *m, xxsym_symbol_id id, xxsym_func_info *out)
{
    if (!m || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    BY_ID(func_by_id, id, out);
}
xxsym_status xxsym_module_get_type(xxsym_module *m, xxsym_type_id id, const xxsym_ctype_type **out)
{
    if (!m || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!id)
        return XXSYM_E_NOT_FOUND;
    BY_ID(get_type, id, out);
}
xxsym_status xxsym_module_get_ctype_db(xxsym_module *m, xxsym_source source, const xxsym_ctype_db **out)
{
    uint64_t id = XXSYM_MAKE_ID(source, 1);
    if (!m || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    *out = NULL;
    BY_ID(get_ctype_db, out);
}
xxsym_status xxsym_module_unwrap_type(xxsym_module *m, xxsym_type_id id, xxsym_type_id *out)
{
    if (out)
        *out = 0;
    if (!m || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    *out = 0;
    if (!id)
        return XXSYM_E_NOT_FOUND;
    BY_ID(unwrap_type, id, out);
}
xxsym_status xxsym_module_type_size(xxsym_module *m, xxsym_type_id id, uint64_t *out)
{
    if (out)
        *out = 0;
    if (!m || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    *out = 0;
    if (!id)
        return XXSYM_E_NOT_FOUND;
    BY_ID(type_size, id, out);
}
xxsym_status xxsym_module_format_type_name(xxsym_module *m, xxsym_type_id id, const char *name, char **out)
{
    if (!m || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    *out = NULL;
    if (!id)
        return XXSYM_E_NOT_FOUND;
    BY_ID(format_type_name, id, name, out);
}
xxsym_status xxsym_module_il_addr_to_line(const xxsym_il_location *loc, xxsym_il_sequence_point *out)
{
    xxsym_module *m;
    uint64_t id = XXSYM_MAKE_ID(XXSYM_SOURCE_PORTABLE_PDB, 1);
    if (!loc || !loc->module || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    m = loc->module;
    memset(out, 0, sizeof(*out));
    BY_ID(il_line, loc->method_token, loc->il_offset, out);
}
xxsym_status xxsym_module_il_enum_sequence_points(xxsym_module *m, uint32_t token, xxsym_il_sequence_fn cb, void *user)
{
    uint64_t id = XXSYM_MAKE_ID(XXSYM_SOURCE_PORTABLE_PDB, 1);
    if (!m || !cb)
        return XXSYM_E_INVALID_ARGUMENT;
    BY_ID(il_sequences, token, cb, user);
}
xxsym_status xxsym_module_il_get_method(xxsym_module *m, uint32_t token, xxsym_il_method_info *out)
{
    uint64_t id = XXSYM_MAKE_ID(XXSYM_SOURCE_PORTABLE_PDB, 1);
    if (!m || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    BY_ID(il_method, token, out);
}
xxsym_status xxsym_module_il_get_metadata(xxsym_module *m, xxsym_il_metadata *out)
{
    xxsym_backend *b;
    if (!m || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    if (cancelled(m))
        return XXSYM_E_CANCELLED;
    b = &m->backends[XXSYM_SOURCE_PORTABLE_PDB];
    if (!b->vtable || !b->vtable->il_metadata)
        return XXSYM_E_NOT_IMPLEMENTED;
    return b->vtable->il_metadata(b->state, out);
}
xxsym_status xxsym_module_il_line_to_ranges(xxsym_module *m, const char *file, uint32_t line, xxsym_il_sequence_fn cb,
                                            void *user)
{
    xxsym_backend *b;
    if (!m || !file || !line || !cb)
        return XXSYM_E_INVALID_ARGUMENT;
    if (cancelled(m))
        return XXSYM_E_CANCELLED;
    b = &m->backends[XXSYM_SOURCE_PORTABLE_PDB];
    if (!b->vtable || !b->vtable->il_line_ranges)
        return XXSYM_E_NOT_IMPLEMENTED;
    return b->vtable->il_line_ranges(b->state, file, line, cb, user);
}
xxsym_status xxsym_module_get_unwind_info(xxsym_module *m, uint64_t rva, xxsym_unwind_info *out)
{
    if (!m || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    FIRST(unwind_info, rva, out);
}
#undef FIRST
#undef BY_ID
typedef struct enum_context
{
    xxsym_module *module;
    uint64_t load_base;
    const char *name;
    const xxsym_query_filter *filter;
    size_t count, limit;
    xxsym_symbol_fn symbol;
    xxsym_line_fn line;
    void *user;
    bool stopped;
    xxsym_status callback_status;
} enum_context;
static xxsym_status enum_check(enum_context *c)
{
    if (c->stopped)
        return XXSYM_E_END;
    if (cancelled(c->module) || (c->filter && c->filter->cancel && c->filter->cancel(c->filter->user)))
        return XXSYM_E_CANCELLED;
    if (c->count >= c->limit)
    {
        c->stopped = true;
        if (c->limit == c->module->max_records)
        {
            c->callback_status = XXSYM_E_LIMIT;
            return XXSYM_E_LIMIT;
        }
        return XXSYM_E_END;
    }
    ++c->count;
    return XXSYM_OK;
}
static xxsym_status symbol_sink(void *user, const xxsym_symbol_info *in)
{
    enum_context *c = (enum_context *)user;
    xxsym_symbol_info s;
    xxsym_status status = enum_check(c);
    if (status != XXSYM_OK)
        return status;
    s = *in;
    status = decorate(c->module, c->load_base, c->name, &s);
    if (status == XXSYM_OK)
        status = c->symbol(c->user, &s);
    if (status == XXSYM_E_END)
        c->stopped = true;
    else if (status != XXSYM_OK)
        c->callback_status = status;
    return status;
}
static xxsym_status line_sink(void *user, const xxsym_line_info *in)
{
    enum_context *c = (enum_context *)user;
    xxsym_line_info s;
    xxsym_status status = enum_check(c);
    if (status != XXSYM_OK)
        return status;
    s = *in;
    status = line_va(&s, c->load_base);
    if (status == XXSYM_OK)
        status = c->line(c->user, &s);
    if (status == XXSYM_E_END)
        c->stopped = true;
    else if (status != XXSYM_OK)
        c->callback_status = status;
    return status;
}
static xxsym_status enumerate(xxsym_module *m, const xxsym_query_filter *f, uint64_t rva, const char *file,
                              uint32_t line, uint32_t flags, xxsym_symbol_fn scb, xxsym_line_fn lcb, void *user,
                              unsigned operation, uint64_t base, const char *name)
{
    enum_context c;
    size_t i;
    xxsym_status result = XXSYM_E_NOT_IMPLEMENTED;
    if (!m || (!scb && !lcb) || check_filter(f) != XXSYM_OK)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&c, 0, sizeof(c));
    c.module = m;
    c.load_base = base;
    c.name = name;
    c.filter = f;
    c.limit = m->max_records;
    if (f && f->limit && f->limit < c.limit)
        c.limit = f->limit;
    c.symbol = scb;
    c.line = lcb;
    c.user = user;
    for (i = 1; i < SOURCE_COUNT; ++i)
    {
        xxsym_backend *b = &m->backends[i];
        xxsym_status s = XXSYM_E_NOT_IMPLEMENTED;
        if (cancelled(m))
            return XXSYM_E_CANCELLED;
        if (!b->vtable)
            continue;
        if (operation == 0 && b->vtable->enum_symbols)
            s = b->vtable->enum_symbols(b->state, f, symbol_sink, &c);
        if (operation == 1 && b->vtable->enum_aliases)
            s = b->vtable->enum_aliases(b->state, rva, symbol_sink, &c);
        if (operation == 2 && b->vtable->enum_lines)
            s = b->vtable->enum_lines(b->state, f, line_sink, &c);
        if (operation == 3 && b->vtable->line_to_addrs)
            s = b->vtable->line_to_addrs(b->state, file, line, flags, line_sink, &c);
        if (c.callback_status != XXSYM_OK)
            return c.callback_status;
        if (c.stopped || s == XXSYM_E_END)
            return XXSYM_OK;
        if (s == XXSYM_OK)
        {
            if (c.limit < m->max_records && c.count >= c.limit)
                return XXSYM_OK;
            result = XXSYM_OK;
        }
        else if (!soft(s))
            return s;
        else
            result = fallback_status(result, s);
    }
    return result;
}
xxsym_status xxsym_module_enum_symbols(xxsym_module *m, const xxsym_query_filter *f, xxsym_symbol_fn cb, void *u)
{
    return enumerate(m, f, 0, NULL, 0, 0, cb, NULL, u, 0, m ? m->info.load_base : 0, m ? m->info.name : NULL);
}
xxsym_status xxsym_module_enum_aliases(xxsym_module *m, uint64_t rva, xxsym_symbol_fn cb, void *u)
{
    return enumerate(m, NULL, rva, NULL, 0, 0, cb, NULL, u, 1, m ? m->info.load_base : 0, m ? m->info.name : NULL);
}
xxsym_status xxsym_module_enum_lines(xxsym_module *m, const xxsym_query_filter *f, xxsym_line_fn cb, void *u)
{
    return enumerate(m, f, 0, NULL, 0, 0, NULL, cb, u, 2, m ? m->info.load_base : 0, m ? m->info.name : NULL);
}
xxsym_status xxsym_module_line_to_addrs(xxsym_module *m, const char *file, uint32_t line, uint32_t flags,
                                        xxsym_line_fn cb, void *u)
{
    if (!file || !line || !valid_flags(flags, XXSYM_LINE_FLAGS, 7u))
        return XXSYM_E_INVALID_ARGUMENT;
    return enumerate(m, NULL, 0, file, line, flags, NULL, cb, u, 3, m ? m->info.load_base : 0, m ? m->info.name : NULL);
}

static int map_order(const void *a, const void *b)
{
    uint64_t x = ((const xxsym_mapping_info *)a)->load_base, y = ((const xxsym_mapping_info *)b)->load_base;
    return x < y ? -1 : x > y ? 1 : 0;
}
static int mapping_id_order(const void *a, const void *b)
{
    uint64_t x = ((const mapping_index *)a)->id, y = ((const mapping_index *)b)->id;
    return x < y ? -1 : x > y;
}
static void index_mapping_ids(xxsym_space *s)
{
    size_t i;
    for (i = 0; i < s->count; ++i)
    {
        s->ids[i].id = s->maps[i].id;
        s->ids[i].index = i;
    }
    qsort(s->ids, s->count, sizeof(*s->ids), mapping_id_order);
}
static size_t mapping_id_lower(const xxsym_space *s, xxsym_mapping_id id, bool after)
{
    size_t lo = 0, hi = s->count;
    while (lo < hi)
    {
        size_t mid = lo + (hi - lo) / 2;
        if (s->ids[mid].id < id || (after && s->ids[mid].id == id))
            lo = mid + 1;
        else
            hi = mid;
    }
    return lo;
}
static bool overlap(const xxsym_space *s, uint64_t base, uint64_t size, xxsym_mapping_id except)
{
    size_t i;
    for (i = 0; i < s->count; ++i)
        if (s->maps[i].id != except && base < s->maps[i].load_base + s->maps[i].image_size &&
            s->maps[i].load_base < base + size)
            return true;
    return false;
}
xxsym_status xxsym_space_create(xxsym_space **out)
{
    if (!out)
        return XXSYM_E_INVALID_ARGUMENT;
    *out = (xxsym_space *)calloc(1, sizeof(**out));
    if (!*out)
        return XXSYM_E_OUT_OF_MEMORY;
    (*out)->next_id = 1;
    return XXSYM_OK;
}
xxsym_status xxsym_space_clear(xxsym_space *s)
{
    size_t i;
    if (!s)
        return XXSYM_E_INVALID_ARGUMENT;
    for (i = 0; i < s->count; ++i)
    {
        free((void *)s->maps[i].name);
        (void)xxsym_module_release(s->maps[i].module);
    }
    s->count = 0;
    return XXSYM_OK;
}
xxsym_status xxsym_space_release(xxsym_space *s)
{
    if (!s)
        return XXSYM_E_INVALID_ARGUMENT;
    (void)xxsym_space_clear(s);
    free(s->maps);
    free(s->ids);
    free(s);
    return XXSYM_OK;
}
xxsym_status xxsym_space_add_module(xxsym_space *s, xxsym_module *m, uint64_t base, uint64_t size, const char *name,
                                    xxsym_mapping_id *out)
{
    xxsym_mapping_info entry;
    xxsym_status status;
    if (out)
        *out = 0;
    if (!s || !m || !size || !fits(base, size))
        return XXSYM_E_INVALID_ARGUMENT;
    if (overlap(s, base, size, 0))
        return XXSYM_E_OVERLAP;
    if (s->count == MAX_MAPPINGS || !s->next_id)
        return XXSYM_E_LIMIT;
    if (s->count == s->capacity)
    {
        size_t cap = s->capacity ? s->capacity * 2 : 8;
        xxsym_mapping_info *maps = malloc(cap * sizeof(*maps));
        mapping_index *ids = malloc(cap * sizeof(*ids));
        if (!maps || !ids)
        {
            free(maps);
            free(ids);
            return XXSYM_E_OUT_OF_MEMORY;
        }
        if (s->count)
        {
            memcpy(maps, s->maps, s->count * sizeof(*maps));
            memcpy(ids, s->ids, s->count * sizeof(*ids));
        }
        free(s->maps);
        free(s->ids);
        s->maps = maps;
        s->ids = ids;
        s->capacity = cap;
    }
    memset(&entry, 0, sizeof(entry));
    entry.struct_size = sizeof(entry);
    entry.module = m;
    entry.load_base = base;
    entry.image_size = size;
    entry.name = copy_string(name ? name : m->info.name);
    if (!entry.name)
        return XXSYM_E_OUT_OF_MEMORY;
    status = xxsym_module_retain(m);
    if (status != XXSYM_OK)
    {
        free((void *)entry.name);
        return status;
    }
    entry.id = s->next_id++;
    s->maps[s->count++] = entry;
    qsort(s->maps, s->count, sizeof(*s->maps), map_order);
    index_mapping_ids(s);
    if (out)
        *out = entry.id;
    return XXSYM_OK;
}
xxsym_status xxsym_space_load_file(xxsym_space *s, const char *path, const xxsym_module_options *o,
                                   xxsym_mapping_id *out)
{
    xxsym_module *m;
    xxsym_status status;
    if (out)
        *out = 0;
    if (!s || !o || o->struct_size != sizeof(*o) || !o->has_load_base)
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_module_open_file(path, o, &m);
    if (status != XXSYM_OK)
        return status;
    status = xxsym_space_add_module(s, m, m->info.load_base, m->info.image_size, NULL, out);
    (void)xxsym_module_release(m);
    return status;
}
xxsym_status xxsym_space_unload_module(xxsym_space *s, xxsym_mapping_id id)
{
    size_t i;
    if (!s || !id)
        return XXSYM_E_INVALID_ARGUMENT;
    for (i = 0; i < s->count; ++i)
        if (s->maps[i].id == id)
        {
            free((void *)s->maps[i].name);
            (void)xxsym_module_release(s->maps[i].module);
            memmove(&s->maps[i], &s->maps[i + 1], (s->count - i - 1) * sizeof(*s->maps));
            --s->count;
            index_mapping_ids(s);
            return XXSYM_OK;
        }
    return XXSYM_E_NOT_FOUND;
}
xxsym_status xxsym_space_load_memory(xxsym_space *s, const char *name, const void *bytes, size_t size,
                                     const xxsym_module_options *o, xxsym_mapping_id *out)
{
    xxsym_module *m;
    xxsym_status status;
    if (out)
        *out = 0;
    if (!s || !o || o->struct_size != sizeof(*o) || !o->has_load_base)
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_module_open_memory(name, bytes, size, o, &m);
    if (status != XXSYM_OK)
        return status;
    status = xxsym_space_add_module(s, m, m->info.load_base, m->info.image_size, NULL, out);
    (void)xxsym_module_release(m);
    return status;
}
xxsym_status xxsym_space_rebase_module(xxsym_space *s, xxsym_mapping_id id, uint64_t base)
{
    size_t i;
    if (!s || !id)
        return XXSYM_E_INVALID_ARGUMENT;
    for (i = 0; i < s->count; ++i)
        if (s->maps[i].id == id)
        {
            if (!fits(base, s->maps[i].image_size))
                return XXSYM_E_INVALID_ARGUMENT;
            if (overlap(s, base, s->maps[i].image_size, id))
                return XXSYM_E_OVERLAP;
            s->maps[i].load_base = base;
            qsort(s->maps, s->count, sizeof(*s->maps), map_order);
            index_mapping_ids(s);
            return XXSYM_OK;
        }
    return XXSYM_E_NOT_FOUND;
}
xxsym_status xxsym_space_find_module(const xxsym_space *s, uint64_t va, xxsym_mapping_info *out)
{
    size_t lo = 0, hi;
    if (!s || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    hi = s->count;
    while (lo < hi)
    {
        size_t mid = lo + (hi - lo) / 2;
        if (s->maps[mid].load_base <= va)
            lo = mid + 1;
        else
            hi = mid;
    }
    if (!lo || va - s->maps[lo - 1].load_base >= s->maps[lo - 1].image_size)
        return XXSYM_E_NOT_FOUND;
    *out = s->maps[lo - 1];
    return XXSYM_OK;
}
xxsym_status xxsym_space_get_module(const xxsym_space *s, size_t i, xxsym_mapping_info *out)
{
    if (!s || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    if (i >= s->count)
        return XXSYM_E_NOT_FOUND;
    *out = s->maps[i];
    return XXSYM_OK;
}
xxsym_status xxsym_space_module_count(const xxsym_space *s, size_t *out)
{
    if (!s || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    *out = s->count;
    return XXSYM_OK;
}
xxsym_status xxsym_space_resolve_address(xxsym_space *s, uint64_t va, const xxsym_query_filter *f,
                                         xxsym_symbol_info *out)
{
    xxsym_mapping_info map;
    xxsym_status status;
    xxsym_query_filter local;
    uint64_t end;
    if (!out || check_filter(f) != XXSYM_OK)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    if (f && f->cancel && f->cancel(f->user))
        return XXSYM_E_CANCELLED;
    status = xxsym_space_find_module(s, va, &map);
    if (status != XXSYM_OK)
        return status;
    if (f && f->has_range)
    {
        local = *f;
        end = map.load_base + map.image_size;
        if (local.range.end_rva <= map.load_base || local.range.start_rva >= end ||
            local.range.start_rva == local.range.end_rva)
            return XXSYM_E_NOT_FOUND;
        local.range.start_rva = local.range.start_rva > map.load_base ? local.range.start_rva - map.load_base : 0;
        local.range.end_rva = (local.range.end_rva < end ? local.range.end_rva : end) - map.load_base;
        f = &local;
    }
    status = module_resolve_address(map.module, va - map.load_base, f, out, map.load_base, map.image_size, map.name);
    if (status == XXSYM_OK || status == XXSYM_E_AMBIGUOUS)
    {
        xxsym_status d = decorate(map.module, map.load_base, map.name, out);
        if (d != XXSYM_OK)
            return d;
    }
    return status;
}
xxsym_status xxsym_space_rva_to_va(xxsym_space *s, xxsym_mapping_id id, uint64_t rva, xxsym_space_address *out)
{
    size_t i;
    if (!s || !id || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    for (i = 0; i < s->count; ++i)
        if (s->maps[i].id == id)
        {
            if (rva >= s->maps[i].image_size)
                return XXSYM_E_NOT_FOUND;
            out->mapping = s->maps[i];
            out->struct_size = sizeof(*out);
            out->rva = rva;
            out->va = s->maps[i].load_base + rva;
            return XXSYM_OK;
        }
    return XXSYM_E_NOT_FOUND;
}
static bool name_matches(const char *a, const char *b, bool nocase)
{
    while (*a && *b)
    {
        unsigned char x = (unsigned char)*a++, y = (unsigned char)*b++;
        if (nocase)
        {
            if (x >= 'A' && x <= 'Z')
                x = (unsigned char)(x + ('a' - 'A'));
            if (y >= 'A' && y <= 'Z')
                y = (unsigned char)(y + ('a' - 'A'));
        }
        if (x != y)
            return false;
    }
    return *a == *b;
}
static bool module_matches(const char *path, const char *filter, bool nocase)
{
    const char *p, *stem = path;
    size_t n;
    char short_name[1024];
    for (p = path; *p; ++p)
        if (*p == '/' || *p == '\\')
            stem = p + 1;
    if (name_matches(path, filter, nocase) || name_matches(stem, filter, nocase))
        return true;
    n = strlen(stem);
    if (n >= sizeof(short_name))
        return false;
    memcpy(short_name, stem, n + 1);
    p = strrchr(short_name, '.');
    if (p)
        short_name[p - short_name] = '\0';
    return name_matches(short_name, filter, nocase);
}
xxsym_status xxsym_space_resolve_name(xxsym_space *s, const char *module, const char *name, uint32_t flags,
                                      xxsym_symbol_info *out)
{
    size_t i;
    bool found = false;
    bool searched = false;
    xxsym_status result = XXSYM_E_NOT_IMPLEMENTED;
    if (!s || !name || !out || !valid_flags(flags, XXSYM_MATCH_FLAGS, 15u))
        return XXSYM_E_INVALID_ARGUMENT;
    for (i = 0; i < s->count; ++i)
    {
        xxsym_symbol_info candidate;
        xxsym_mapping_info *map = &s->maps[i];
        xxsym_status status;
        if (module && !module_matches(map->name, module, (flags & XXSYM_MATCH_MODULE_NOCASE) != 0))
            continue;
        searched = true;
        status = module_resolve_name(map->module, name, flags, &candidate, map->load_base, map->name);
        if (status == XXSYM_OK || status == XXSYM_E_AMBIGUOUS)
        {
            if (!found)
            {
                xxsym_status d = decorate(map->module, map->load_base, map->name, &candidate);
                if (d != XXSYM_OK)
                    return d;
                *out = candidate;
                result = status;
                found = true;
            }
            else
                result = XXSYM_E_AMBIGUOUS;
        }
        else if (!soft(status))
            return status;
        else if (!found)
            result = fallback_status(result, status);
    }
    return searched ? result : XXSYM_E_NOT_FOUND;
}
xxsym_status xxsym_space_addr_to_line(xxsym_space *s, uint64_t va, xxsym_line_info *out)
{
    xxsym_mapping_info map;
    xxsym_status status;
    if (!out)
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_space_find_module(s, va, &map);
    if (status != XXSYM_OK)
        return status;
    status = module_addr_to_line(map.module, va - map.load_base, out, map.load_base);
    return status == XXSYM_OK ? line_va(out, map.load_base) : status;
}
xxsym_status xxsym_space_get_unwind_info(xxsym_space *s, uint64_t va, xxsym_unwind_info *out)
{
    xxsym_mapping_info map;
    xxsym_status status;
    if (!out)
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_space_find_module(s, va, &map);
    if (status != XXSYM_OK)
        return status;
    return xxsym_module_get_unwind_info(map.module, va - map.load_base, out);
}
/* Mapping-aware queries never rebase the shared module or its borrowed data. */
typedef struct space_enum_context
{
    xxsym_mapping_info map;
    xxsym_space_symbol_fn symbol;
    xxsym_space_line_fn line;
    void *user;
    size_t count, limit, budget;
    bool stopped;
    xxsym_status error;
} space_enum_context;

static xxsym_status space_enum_check(space_enum_context *c)
{
    if (c->stopped)
        return XXSYM_E_END;
    if (c->count >= c->limit)
    {
        c->stopped = true;
        c->error = c->limit == c->budget ? XXSYM_E_LIMIT : XXSYM_OK;
        return c->error == XXSYM_OK ? XXSYM_E_END : c->error;
    }
    ++c->count;
    return XXSYM_OK;
}
static xxsym_status space_symbol_sink(void *user, const xxsym_symbol_info *symbol)
{
    space_enum_context *c = user;
    xxsym_space_symbol_info result = {0};
    xxsym_status status = space_enum_check(c);
    if (status != XXSYM_OK)
        return status;
    result.struct_size = sizeof(result);
    result.mapping = c->map;
    result.symbol = *symbol;
    status = decorate(c->map.module, c->map.load_base, c->map.name, &result.symbol);
    if (status == XXSYM_OK)
        status = c->symbol(c->user, &result);
    if (status == XXSYM_OK && c->limit < c->budget && c->count >= c->limit)
        status = XXSYM_E_END;
    c->stopped = status == XXSYM_E_END;
    if (status != XXSYM_OK && status != XXSYM_E_END)
        c->error = status;
    return status;
}
static xxsym_status space_line_sink(void *user, const xxsym_line_info *line)
{
    space_enum_context *c = user;
    xxsym_space_line_info result = {0};
    xxsym_status status = space_enum_check(c);
    if (status != XXSYM_OK)
        return status;
    result.struct_size = sizeof(result);
    result.mapping = c->map;
    result.line = *line;
    status = line_va(&result.line, c->map.load_base);
    if (status == XXSYM_OK)
        status = c->line(c->user, &result);
    if (status == XXSYM_OK && c->limit < c->budget && c->count >= c->limit)
        status = XXSYM_E_END;
    c->stopped = status == XXSYM_E_END;
    if (status != XXSYM_OK && status != XXSYM_E_END)
        c->error = status;
    return status;
}
static bool module_can_enumerate(const xxsym_module *m, unsigned operation)
{
    size_t i;
    for (i = 1; i < SOURCE_COUNT; ++i)
    {
        const xxsym_backend_vtable *v = m->backends[i].vtable;
        if (v && ((operation == 0 && v->enum_symbols) || (operation == 1 && v->enum_lines)))
            return true;
    }
    return false;
}
static xxsym_status space_enumerate(xxsym_space *s, xxsym_mapping_id id, const xxsym_query_filter *filter,
                                    const char *file, uint32_t line, uint32_t flags,
                                    xxsym_space_symbol_fn scb, xxsym_space_line_fn lcb, void *user, unsigned operation)
{
    space_enum_context c = {0};
    xxsym_status result = XXSYM_E_NOT_IMPLEMENTED;
    bool selected = false;
    size_t i;
    if (!s || (!scb && !lcb) || check_filter(filter) != XXSYM_OK)
        return XXSYM_E_INVALID_ARGUMENT;
    c.symbol = scb;
    c.line = lcb;
    c.user = user;
    c.budget = SIZE_MAX;
    for (i = 0; i < s->count; ++i)
        if ((!id || s->maps[i].id == id) && s->maps[i].module->max_records < c.budget)
            c.budget = s->maps[i].module->max_records;
    c.limit = filter && filter->limit && filter->limit < c.budget ? filter->limit : c.budget;
    for (i = 0; i < s->count; ++i)
    {
        xxsym_query_filter local;
        const xxsym_query_filter *f = filter;
        xxsym_status status;
        uint64_t end;
        if (id && s->maps[i].id != id)
            continue;
        selected = true;
        c.map = s->maps[i];
        if (filter && filter->cancel && filter->cancel(filter->user))
            return XXSYM_E_CANCELLED;
        if (filter)
        {
            local = *filter;
            /* The callback enforces the global limit. Let module enumeration
             * observe its own record budget, so it cannot hide later errors. */
            local.limit = 0;
            if (local.has_range)
            {
                end = c.map.load_base + c.map.image_size;
                if (local.range.end_rva <= c.map.load_base || local.range.start_rva >= end ||
                    local.range.start_rva == local.range.end_rva)
                {
                    result = fallback_status(result, module_can_enumerate(c.map.module, operation)
                                                         ? XXSYM_OK : XXSYM_E_NOT_IMPLEMENTED);
                    continue;
                }
                local.range.start_rva = local.range.start_rva > c.map.load_base ? local.range.start_rva - c.map.load_base : 0;
                local.range.end_rva = (local.range.end_rva < end ? local.range.end_rva : end) - c.map.load_base;
            }
            f = &local;
        }
        if (operation == 0)
            status = enumerate(c.map.module, f, 0, NULL, 0, 0, space_symbol_sink, NULL, &c, 0, c.map.load_base, c.map.name);
        else if (operation == 1)
            status = enumerate(c.map.module, f, 0, NULL, 0, 0, NULL, space_line_sink, &c, 2, c.map.load_base, c.map.name);
        else
            status = enumerate(c.map.module, f, 0, file, line, flags, NULL, space_line_sink, &c, 3, c.map.load_base, c.map.name);
        if (c.error != XXSYM_OK)
            return c.error;
        if (c.stopped)
            return XXSYM_OK;
        if (status != XXSYM_OK && !soft(status))
            return status;
        if (c.limit < c.budget && c.count >= c.limit)
            return XXSYM_OK;
        result = fallback_status(result, status);
    }
    return selected ? result : XXSYM_E_NOT_FOUND;
}
xxsym_status xxsym_space_enum_symbols(xxsym_space *s, xxsym_mapping_id id, const xxsym_query_filter *f,
                                      xxsym_space_symbol_fn cb, void *u)
{
    return space_enumerate(s, id, f, NULL, 0, 0, cb, NULL, u, 0);
}
xxsym_status xxsym_space_enum_lines(xxsym_space *s, xxsym_mapping_id id, const xxsym_query_filter *f,
                                    xxsym_space_line_fn cb, void *u)
{
    return space_enumerate(s, id, f, NULL, 0, 0, NULL, cb, u, 1);
}
xxsym_status xxsym_space_line_to_addrs(xxsym_space *s, xxsym_mapping_id id, const char *file, uint32_t line,
                                       uint32_t flags, xxsym_space_line_fn cb, void *u)
{
    if (!file || !line || !valid_flags(flags, XXSYM_LINE_FLAGS, 7u))
        return XXSYM_E_INVALID_ARGUMENT;
    return space_enumerate(s, id, NULL, file, line, flags, NULL, cb, u, 2);
}
xxsym_status xxsym_space_enum_aliases(xxsym_space *s, uint64_t va, xxsym_space_symbol_fn cb, void *u)
{
    space_enum_context c = {0};
    xxsym_status status;
    if (!cb)
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_space_find_module(s, va, &c.map);
    if (status != XXSYM_OK)
        return status;
    c.symbol = cb;
    c.user = u;
    c.limit = c.budget = c.map.module->max_records;
    status = enumerate(c.map.module, NULL, va - c.map.load_base, NULL, 0, 0, space_symbol_sink, NULL, &c, 1, c.map.load_base, c.map.name);
    return c.error != XXSYM_OK ? c.error : status;
}
xxsym_status xxsym_space_next_step_line(xxsym_space *s, uint64_t va, xxsym_space_line_info *out)
{
    xxsym_status status;
    if (!out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    status = xxsym_space_find_module(s, va, &out->mapping);
    if (status != XXSYM_OK)
        return status;
    status = module_next_step_line(out->mapping.module, va - out->mapping.load_base, &out->line, out->mapping.load_base);
    if (status == XXSYM_OK)
        out->struct_size = sizeof(*out);
    return status == XXSYM_OK ? line_va(&out->line, out->mapping.load_base) : status;
}
static xxsym_status space_function_result(xxsym_space_func_info *out, xxsym_status status)
{
    if (status == XXSYM_OK || status == XXSYM_E_AMBIGUOUS)
    {
        xxsym_status d;
        out->struct_size = sizeof(*out);
        d = decorate(out->mapping.module, out->mapping.load_base, out->mapping.name, &out->function.symbol);
        if (d != XXSYM_OK)
            return d;
    }
    return status;
}
xxsym_status xxsym_space_get_func_at(xxsym_space *s, uint64_t va, xxsym_space_func_info *out)
{
    xxsym_status status;
    if (!out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    status = xxsym_space_find_module(s, va, &out->mapping);
    if (status != XXSYM_OK)
        return status;
    status = xxsym_module_get_func_at(out->mapping.module, va - out->mapping.load_base, &out->function);
    return space_function_result(out, status);
}
xxsym_status xxsym_space_get_func_by_id(xxsym_space *s, xxsym_mapping_id id, xxsym_symbol_id symbol,
                                        xxsym_space_func_info *out)
{
    size_t i;
    if (!s || !id || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    for (i = 0; i < s->count; ++i)
        if (s->maps[i].id == id)
        {
            xxsym_status status;
            out->mapping = s->maps[i];
            status = xxsym_module_get_func_by_id(out->mapping.module, symbol, &out->function);
            return space_function_result(out, status);
        }
    return XXSYM_E_NOT_FOUND;
}
xxsym_status xxsym_space_get_inline_stack(xxsym_space *s, uint64_t va, xxsym_space_inline_stack *out)
{
    xxsym_inline_stack stack;
    xxsym_space_inline_stack result = {0};
    xxsym_status status;
    size_t i;
    if (!out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    status = xxsym_space_find_module(s, va, &result.mapping);
    if (status != XXSYM_OK)
        return status;
    status = xxsym_module_get_inline_stack(result.mapping.module, va - result.mapping.load_base, &stack);
    if (status != XXSYM_OK)
        return status;
    if (stack.count > result.mapping.module->max_records || stack.count > SIZE_MAX / sizeof(*result.frames))
        return XXSYM_E_LIMIT;
    if (stack.count && !stack.frames)
        return XXSYM_E_BAD_FORMAT;
    if (stack.count)
    {
        result.frames = xx_mem_calloc(stack.count, sizeof(*result.frames));
        if (!result.frames)
            return XXSYM_E_OUT_OF_MEMORY;
    }
    result.struct_size = sizeof(result);
    result.count = stack.count;
    for (i = 0; i < stack.count; ++i)
    {
        result.frames[i] = stack.frames[i];
        status = line_va(&result.frames[i].line, result.mapping.load_base);
        if (status == XXSYM_OK && result.frames[i].call_line.struct_size)
            status = line_va(&result.frames[i].call_line, result.mapping.load_base);
        if (status != XXSYM_OK)
        {
            xx_mem_free(result.frames);
            return status;
        }
    }
    *out = result;
    return XXSYM_OK;
}
static bool adjust_query_pc(uint64_t *pc, uint32_t flags)
{
    if (flags & ~XXSYM_PC_RETURN_ADDRESS)
        return false;
    if ((flags & XXSYM_PC_RETURN_ADDRESS) && *pc)
        --*pc;
    return true;
}
/* A MIPS16e/microMIPS return address carries the ISA bit (next | 1).
 * Drop it before the one-byte return-address adjustment so the lookup
 * lands in the call or its delay slot, not in the following instruction. */
static bool mips_module(xxsym_module *m)
{
    xxsym_module_info info;
    return m && xxsym_module_get_info(m, &info) == XXSYM_OK &&
           (info.machine == XXSYM_MACHINE_MIPS32 || info.machine == XXSYM_MACHINE_MIPS64);
}
static bool adjust_module_pc(xxsym_module *m, uint64_t *pc, uint32_t flags)
{
    if (!(flags & ~XXSYM_PC_RETURN_ADDRESS) && (flags & XXSYM_PC_RETURN_ADDRESS) && (*pc & 1) && mips_module(m))
        *pc &= ~UINT64_C(1);
    return adjust_query_pc(pc, flags);
}
/* Mapping-selection address of a space PC. For a return address with bit 0
 * set, the normalized MIPS lookup (pc & ~1) - 1 is tried first: when that
 * address lies in a MIPS mapping, it is the result, so a tagged return
 * address at the exact end of a MIPS mapping stays in that mapping even when
 * another (MIPS or non-MIPS) mapping starts there. Otherwise the generic rule
 * applies unchanged (ARM32 hint clears bit 0, return addresses take -1). */
uint64_t xxsym_space_return_lookup(const xxsym_space *s, uint64_t pc, bool return_address, xxsym_machine hint)
{
    xxsym_mapping_info map;
    if (hint == XXSYM_MACHINE_ARM32)
        pc &= ~UINT64_C(1);
    if (return_address && (pc & 1) && pc > 1 &&
        xxsym_space_find_module(s, (pc & ~UINT64_C(1)) - 1, &map) == XXSYM_OK && mips_module(map.module))
        return (pc & ~UINT64_C(1)) - 1;
    if (return_address && pc)
        --pc;
    return pc;
}
static bool adjust_space_pc(xxsym_space *s, uint64_t *pc, uint32_t flags)
{
    if (flags & ~XXSYM_PC_RETURN_ADDRESS)
        return false;
    *pc = xxsym_space_return_lookup(s, *pc, (flags & XXSYM_PC_RETURN_ADDRESS) != 0, XXSYM_MACHINE_UNKNOWN);
    return true;
}
xxsym_status xxsym_module_resolve_address_ex(xxsym_module *m, uint64_t pc, uint32_t flags,
                                             const xxsym_query_filter *f, xxsym_symbol_info *out)
{
    return adjust_module_pc(m, &pc, flags) ? xxsym_module_resolve_address(m, pc, f, out) : XXSYM_E_INVALID_ARGUMENT;
}
xxsym_status xxsym_module_addr_to_line_ex(xxsym_module *m, uint64_t pc, uint32_t flags, xxsym_line_info *out)
{
    return adjust_module_pc(m, &pc, flags) ? xxsym_module_addr_to_line(m, pc, out) : XXSYM_E_INVALID_ARGUMENT;
}
xxsym_status xxsym_module_get_func_at_ex(xxsym_module *m, uint64_t pc, uint32_t flags, xxsym_func_info *out)
{
    return adjust_module_pc(m, &pc, flags) ? xxsym_module_get_func_at(m, pc, out) : XXSYM_E_INVALID_ARGUMENT;
}
xxsym_status xxsym_module_get_inline_stack_ex(xxsym_module *m, uint64_t pc, uint32_t flags, xxsym_inline_stack *out)
{
    return adjust_module_pc(m, &pc, flags) ? xxsym_module_get_inline_stack(m, pc, out) : XXSYM_E_INVALID_ARGUMENT;
}
xxsym_status xxsym_space_resolve_address_ex(xxsym_space *s, uint64_t pc, uint32_t flags,
                                            const xxsym_query_filter *f, xxsym_symbol_info *out)
{
    return adjust_space_pc(s, &pc, flags) ? xxsym_space_resolve_address(s, pc, f, out) : XXSYM_E_INVALID_ARGUMENT;
}
xxsym_status xxsym_space_addr_to_line_ex(xxsym_space *s, uint64_t pc, uint32_t flags, xxsym_line_info *out)
{
    return adjust_space_pc(s, &pc, flags) ? xxsym_space_addr_to_line(s, pc, out) : XXSYM_E_INVALID_ARGUMENT;
}
xxsym_status xxsym_space_get_func_at_ex(xxsym_space *s, uint64_t pc, uint32_t flags, xxsym_space_func_info *out)
{
    return adjust_space_pc(s, &pc, flags) ? xxsym_space_get_func_at(s, pc, out) : XXSYM_E_INVALID_ARGUMENT;
}
xxsym_status xxsym_space_get_inline_stack_ex(xxsym_space *s, uint64_t pc, uint32_t flags, xxsym_space_inline_stack *out)
{
    return adjust_space_pc(s, &pc, flags) ? xxsym_space_get_inline_stack(s, pc, out) : XXSYM_E_INVALID_ARGUMENT;
}
xxsym_status xxsym_space_unwind_step(xxsym_space *s, const xxsym_unwind_context *ctx, xxsym_unwind_result *out)
{
    xxsym_mapping_info map;
    xxsym_unwind_context local;
    xxsym_status status;
    uint64_t lookup_pc;
    if (!ctx || !out || ctx->struct_size != sizeof(*ctx))
        return XXSYM_E_INVALID_ARGUMENT;
    lookup_pc = xxsym_space_return_lookup(s, ctx->pc, ctx->pc_is_return_address, ctx->input.machine);
    status = xxsym_space_find_module(s, lookup_pc, &map);
    if (status != XXSYM_OK)
        return status;
    local = *ctx;
    local.load_base = map.load_base;
    return xxsym_unwind_step(map.module, &local, out);
}
xxsym_status xxsym_format_symbol(const xxsym_symbol_info *s, uint32_t flags, char *out, size_t cap, size_t *required)
{
    const char *name, *module, *bang;
    int n;
    if (!s || (!out && cap) || !valid_flags(flags, XXSYM_FMT_FLAGS, 3u))
        return XXSYM_E_INVALID_ARGUMENT;
    name = s->name ? s->name : s->raw_name ? s->raw_name : "";
    module = (flags & XXSYM_FMT_MODULE_QUALIFIED) && s->module_name ? s->module_name : "";
    bang = *module ? "!" : "";
    if ((flags & XXSYM_FMT_OFFSET) && s->displacement)
        n = snprintf(out, cap, "%s%s%s+0x%" PRIx64, module, bang, name, s->displacement);
    else
        n = snprintf(out, cap, "%s%s%s", module, bang, name);
    if (n < 0)
        return XXSYM_E_LIMIT;
    if (required)
        *required = (size_t)n + 1;
    return (size_t)n >= cap ? XXSYM_E_BUFFER_TOO_SMALL : XXSYM_OK;
}
/* ABI 3 inline frame queries. These three structs negotiate by size: the
 * constants are the first published sizes and stay at these values when a
 * struct grows; a caller built against a larger struct gets the tail zeroed. */
#define INLINE_STACK_EX_MIN XXSYM_INLINE_STACK_EX_SIZE_V3
#define INLINE_FRAME_EX_MIN XXSYM_INLINE_FRAME_EX_SIZE_V3
#define INLINE_STEP_OUT_MIN XXSYM_INLINE_STEP_OUT_SIZE_V3
static void copy_negotiated(void *out, size_t out_size, const void *in, size_t in_size)
{
    size_t n;
    if (out_size < sizeof(uint32_t) || out_size > XXSYM_STRUCT_SIZE_MAX)
        return;
    n = out_size < in_size ? out_size : in_size;
    uint32_t filled = (uint32_t)n;
    memcpy(out, in, n);
    if (out_size > n)
        memset((uint8_t *)out + n, 0, out_size - n);
    memcpy(out, &filled, sizeof(filled));
}
/* A frame line gets VAs only when it covers code; an unknown line stays zero. */
static xxsym_status frame_line_va(xxsym_line_info *line, uint64_t base)
{
    if (!line->struct_size || line->range.end_rva <= line->range.start_rva)
        return XXSYM_OK;
    return line_va(line, base);
}
/* Library-layout frames at rva, innermost first. A provider that only has
 * the plain inline stack is converted (no identity or extent for its inline
 * frames); *owned then holds the array to free. */
static xxsym_status inline_frames_at(xxsym_module *m, uint64_t rva, const xxsym_inline_frame_ex **frames, size_t *count,
                                     xxsym_inline_frame_ex **owned)
{
    size_t i;
    xxsym_status result = XXSYM_E_NOT_IMPLEMENTED;
    *frames = NULL;
    *count = 0;
    *owned = NULL;
    if (cancelled(m))
        return XXSYM_E_CANCELLED;
    for (i = 1; i < SOURCE_COUNT; ++i)
    {
        xxsym_backend *b = &m->backends[i];
        xxsym_status s;
        if (!b->vtable)
            continue;
        if (b->vtable->inline_frames)
            s = b->vtable->inline_frames(b->state, rva, frames, count);
        else if (b->vtable->inline_stack)
        {
            xxsym_inline_stack stack;
            size_t j;
            memset(&stack, 0, sizeof(stack));
            s = b->vtable->inline_stack(b->state, rva, &stack);
            if (s == XXSYM_OK)
            {
                if (stack.count && !stack.frames)
                    return XXSYM_E_BAD_FORMAT;
                if (stack.count > m->max_records)
                    return XXSYM_E_LIMIT;
                if (stack.count)
                {
                    *owned = xx_mem_calloc(stack.count, sizeof(**owned));
                    if (!*owned)
                        return XXSYM_E_OUT_OF_MEMORY;
                }
                for (j = 0; j < stack.count; ++j)
                {
                    const xxsym_inline_frame *old = &stack.frames[j];
                    const xxsym_inline_frame *physical = &stack.frames[stack.count - 1];
                    xxsym_inline_frame_ex *f = &(*owned)[j];
                    f->struct_size = sizeof(*f);
                    f->depth = (uint32_t)(stack.count - 1 - j);
                    f->symbol_id = old->symbol_id;
                    f->inline_id = old->inlined ? 0 : old->symbol_id;
                    f->function_id = physical->inlined ? 0 : physical->symbol_id;
                    f->function_name = old->function_name;
                    f->inlined = old->inlined;
                    f->line = old->line;
                    f->call_line = old->call_line;
                }
                *frames = *owned;
                *count = stack.count;
            }
        }
        else
            continue;
        if (s == XXSYM_OK)
        {
            if (*count && !*frames)
                return XXSYM_E_BAD_FORMAT;
            if (*count > m->max_records)
                return XXSYM_E_LIMIT;
            return XXSYM_OK;
        }
        if (!soft(s))
            return s;
        result = fallback_status(result, s);
    }
    return result;
}
static xxsym_status module_inline_frames(xxsym_module *m, uint64_t rva, uint64_t base, xxsym_inline_stack_ex *out)
{
    const xxsym_inline_frame_ex *frames;
    xxsym_inline_frame_ex *owned;
    size_t count, i, stride;
    xxsym_status status;
    /* The stride must keep every element aligned for the frame struct. */
    if (!m || !xxsym_sized_valid(out, INLINE_STACK_EX_MIN) || out->frame_struct_size < INLINE_FRAME_EX_MIN ||
        out->frame_struct_size > XXSYM_STRUCT_SIZE_MAX ||
        out->frame_struct_size % _Alignof(xxsym_inline_frame_ex) || (out->capacity && !out->frames))
        return XXSYM_E_INVALID_ARGUMENT;
    stride = out->frame_struct_size;
    if (out->capacity > SIZE_MAX / stride)
        return XXSYM_E_INVALID_ARGUMENT;
    out->count = 0;
    status = inline_frames_at(m, rva, &frames, &count, &owned);
    if (status != XXSYM_OK)
        return status;
    for (i = 0; i < count && i < out->capacity; ++i)
    {
        xxsym_inline_frame_ex frame = frames[i];
        status = frame_line_va(&frame.line, base);
        if (status == XXSYM_OK)
            status = frame_line_va(&frame.call_line, base);
        if (status != XXSYM_OK)
            break;
        copy_negotiated((uint8_t *)out->frames + i * stride, stride, &frame, sizeof(frame));
    }
    xx_mem_free(owned);
    if (status != XXSYM_OK)
        return status;
    if (out->struct_size > sizeof(*out))
    {
        /* A caller built against a later, larger struct: zero what this
         * library does not know and report the size it filled. */
        memset((uint8_t *)out + sizeof(*out), 0, out->struct_size - sizeof(*out));
        out->struct_size = sizeof(*out);
    }
    out->count = count;
    return count > out->capacity ? XXSYM_E_BUFFER_TOO_SMALL : XXSYM_OK;
}
static xxsym_status module_inline_step_out(xxsym_module *m, uint64_t rva, uint64_t base, xxsym_inline_step_out *out)
{
    const xxsym_inline_frame_ex *frames;
    xxsym_inline_frame_ex *owned;
    xxsym_inline_step_out result;
    size_t count, size;
    xxsym_status status;
    if (!m || !xxsym_sized_valid(out, INLINE_STEP_OUT_MIN))
        return XXSYM_E_INVALID_ARGUMENT;
    size = out->struct_size;
    status = inline_frames_at(m, rva, &frames, &count, &owned);
    if (status != XXSYM_OK)
        return status;
    if (!count || !frames[0].inlined)
        status = XXSYM_E_NOT_FOUND;
    else if (!frames[0].range_count)
        status = XXSYM_E_UNAVAILABLE; /* the provider reports no extent for the frame */
    else
    {
        memset(&result, 0, sizeof(result));
        result.depth = frames[0].depth;
        result.inline_id = frames[0].inline_id;
        result.parent_id = frames[0].parent_id;
        result.ranges = frames[0].ranges;
        result.range_count = frames[0].range_count;
        result.call_line = frames[0].call_line;
        status = frame_line_va(&result.call_line, base);
        if (status == XXSYM_OK)
            copy_negotiated(out, size, &result, sizeof(result));
    }
    xx_mem_free(owned);
    return status;
}
xxsym_status xxsym_module_get_inline_frames(xxsym_module *m, uint64_t pc, uint32_t flags, xxsym_inline_stack_ex *out)
{
    if (!m || !adjust_module_pc(m, &pc, flags))
        return XXSYM_E_INVALID_ARGUMENT;
    return module_inline_frames(m, pc, m->info.load_base, out);
}
xxsym_status xxsym_module_inline_step_out(xxsym_module *m, uint64_t pc, uint32_t flags, xxsym_inline_step_out *out)
{
    if (!m || !adjust_module_pc(m, &pc, flags))
        return XXSYM_E_INVALID_ARGUMENT;
    return module_inline_step_out(m, pc, m->info.load_base, out);
}
static xxsym_status module_inline_by_id(xxsym_module *m, xxsym_symbol_id id, uint64_t base, xxsym_inline_frame_ex *out)
{
    unsigned source = (unsigned)XXSYM_ID_SOURCE(id);
    xxsym_inline_frame_ex frame;
    xxsym_backend *b;
    size_t size;
    xxsym_status status;
    if (!m || !xxsym_sized_valid(out, INLINE_FRAME_EX_MIN) || (id && (source == 0 || source >= SOURCE_COUNT)))
        return XXSYM_E_INVALID_ARGUMENT;
    if (!id)
        return XXSYM_E_NOT_FOUND;
    size = out->struct_size;
    if (cancelled(m))
        return XXSYM_E_CANCELLED;
    b = &m->backends[source];
    if (!b->vtable || !b->vtable->inline_by_id)
        return XXSYM_E_NOT_IMPLEMENTED;
    memset(&frame, 0, sizeof(frame));
    status = b->vtable->inline_by_id(b->state, id, &frame);
    if (status == XXSYM_OK)
        status = frame_line_va(&frame.call_line, base);
    if (status == XXSYM_OK)
        copy_negotiated(out, size, &frame, sizeof(frame));
    return status;
}
xxsym_status xxsym_module_get_inline_by_id(xxsym_module *m, xxsym_symbol_id id, xxsym_inline_frame_ex *out)
{
    return module_inline_by_id(m, id, m ? m->info.load_base : 0, out);
}
xxsym_status xxsym_space_get_inline_by_id(xxsym_space *space, xxsym_mapping_id mapping_id,
                                          xxsym_symbol_id inline_id, xxsym_inline_frame_ex *out)
{
    xxsym_mapping_info mapping = {0};
    xxsym_status status;
    if (!space || !xxsym_sized_valid(out, INLINE_FRAME_EX_MIN))
        return XXSYM_E_INVALID_ARGUMENT;
    if (!mapping_id || !inline_id)
        return XXSYM_E_NOT_FOUND;
    mapping.struct_size = XXSYM_MAPPING_INFO_SIZE_V3;
    status = xxsym_space_get_mapping_by_id(space, mapping_id, &mapping);
    return status == XXSYM_OK ? module_inline_by_id(mapping.module, inline_id, mapping.load_base, out) : status;
}

typedef struct inline_index_build
{
    inline_instance_index index;
    xxsym_module *module;
    const xxsym_query_filter *filter;
    size_t budget;
} inline_index_build;

static xxsym_status inline_poll(xxsym_module *m, const xxsym_query_filter *filter)
{
    return cancelled(m) || (filter && filter->cancel && filter->cancel(filter->user))
               ? XXSYM_E_CANCELLED : XXSYM_OK;
}

static xxsym_status inline_index_sink(void *user, const xxsym_inline_frame_ex *frame)
{
    inline_index_build *build = user;
    inline_instance_index *index = &build->index;
    xxsym_status status = inline_poll(build->module, build->filter);
    if (status)
        return status;
    if (index->count >= build->budget)
        return XXSYM_E_LIMIT;
    if (index->count == index->capacity)
    {
        size_t capacity = index->capacity ? index->capacity : 64;
        inline_instance_entry *items;
        if (index->capacity)
        {
            if (capacity > SIZE_MAX / 2)
                return XXSYM_E_LIMIT;
            capacity *= 2;
        }
        if (capacity > build->budget)
            capacity = build->budget;
        if (capacity > SIZE_MAX / sizeof(*items))
            return XXSYM_E_LIMIT;
        items = xx_mem_realloc(index->items, capacity * sizeof(*items));
        if (!items)
            return XXSYM_E_OUT_OF_MEMORY;
        index->items = items;
        index->capacity = capacity;
    }
    index->items[index->count].origin = frame->origin_id;
    index->items[index->count].id = frame->inline_id;
    index->items[index->count++].entry = frame->entry_rva;
    return XXSYM_OK;
}

static int inline_index_compare(const void *a, const void *b)
{
    const inline_instance_entry *x = a, *y = b;
    if (x->origin != y->origin)
        return x->origin < y->origin ? -1 : 1;
    if (x->entry != y->entry)
        return x->entry < y->entry ? -1 : 1;
    return x->id < y->id ? -1 : x->id != y->id;
}

static xxsym_status module_inline_instances(xxsym_module *m, xxsym_symbol_id origin,
                                            const xxsym_query_filter *filter, xxsym_inline_instance_fn callback,
                                            void *user, uint64_t base)
{
    unsigned source = (unsigned)XXSYM_ID_SOURCE(origin);
    xxsym_s_native *native;
    inline_instance_index *index;
    size_t first, end, count = 0;
    bool known;
    xxsym_status status;
    if (!m || !callback || check_filter(filter) != XXSYM_OK ||
        (origin && (!source || source >= SOURCE_COUNT)))
        return XXSYM_E_INVALID_ARGUMENT;
    if (!origin)
        return XXSYM_E_NOT_FOUND;
    status = inline_poll(m, filter);
    if (status)
        return status;
    native = xxsym_query_native_state(m, (xxsym_source)source);
    if (!native || !native->all_inline_instances || !native->inline_origin)
        return XXSYM_E_NOT_IMPLEMENTED;
    status = native->inline_origin(native, origin, &origin, &known, false);
    if (status)
        return status;
    index = &m->instance_indexes[source];
    if (!index->ready)
    {
        inline_index_build build = {0};
        build.module = m;
        build.filter = filter;
        build.budget = native->options.max_records < m->max_records ? native->options.max_records : m->max_records;
        status = native->all_inline_instances(native, filter, inline_index_sink, &build);
        if (status == XXSYM_OK && build.index.count > 1)
            qsort(build.index.items, build.index.count, sizeof(*build.index.items), inline_index_compare);
        if (status == XXSYM_OK)
            status = inline_poll(m, filter);
        if (status)
        {
            xx_mem_free(build.index.items);
            return status;
        }
        build.index.ready = true;
        *index = build.index;
    }
    /* Binary search the origin, then visit only its ordered list. */
    first = 0;
    end = index->count;
    while (first < end)
    {
        size_t middle = first + (end - first) / 2;
        if (index->items[middle].origin < origin)
            first = middle + 1;
        else
            end = middle;
    }
    if (first == index->count || index->items[first].origin != origin)
    {
        status = native->inline_origin(native, origin, &origin, &known, true);
        if (status)
            return status;
        status = inline_poll(m, filter);
        return status ? status : known ? XXSYM_OK : XXSYM_E_NOT_FOUND;
    }
    for (; first < index->count && index->items[first].origin == origin; first++)
    {
        xxsym_inline_frame_ex frame = {0};
        bool matches = !filter || !filter->has_range;
        size_t j;
        status = inline_poll(m, filter);
        if (status)
            return status;
        frame.struct_size = sizeof(frame);
        status = module_inline_by_id(m, index->items[first].id, base, &frame);
        if (status)
            return status;
        if (!matches && filter->range.start_rva < filter->range.end_rva)
            for (j = 0; j < frame.range_count; j++)
                if (frame.ranges[j].start_rva < filter->range.end_rva &&
                    frame.ranges[j].end_rva > filter->range.start_rva)
                {
                    matches = true;
                    break;
                }
        if (!matches)
            continue;
        status = callback(user, &frame);
        if (status != XXSYM_OK)
            return status == XXSYM_E_END ? XXSYM_OK : status;
        if (filter && filter->limit && ++count >= filter->limit)
            break;
    }
    return XXSYM_OK;
}

xxsym_status xxsym_module_get_inline_instances(xxsym_module *m, xxsym_symbol_id origin,
                                               const xxsym_query_filter *filter,
                                               xxsym_inline_instance_fn callback, void *user)
{
    return module_inline_instances(m, origin, filter, callback, user, m ? m->info.load_base : 0);
}

xxsym_status xxsym_space_get_inline_instances(xxsym_space *space, xxsym_mapping_id mapping_id,
                                              xxsym_symbol_id origin, const xxsym_query_filter *filter,
                                              xxsym_inline_instance_fn callback, void *user)
{
    xxsym_mapping_info mapping = {0};
    xxsym_query_filter local;
    xxsym_status status;
    if (!space || !callback || check_filter(filter) != XXSYM_OK)
        return XXSYM_E_INVALID_ARGUMENT;
    if (!mapping_id || !origin)
        return XXSYM_E_NOT_FOUND;
    mapping.struct_size = XXSYM_MAPPING_INFO_SIZE_V3;
    status = xxsym_space_get_mapping_by_id(space, mapping_id, &mapping);
    if (status)
        return status;
    if (filter)
    {
        local = *filter;
        if (local.has_range)
        {
            uint64_t end = mapping.load_base + mapping.image_size;
            if (local.range.end_rva <= mapping.load_base || local.range.start_rva >= end ||
                local.range.start_rva == local.range.end_rva)
                local.range.start_rva = local.range.end_rva = 0;
            else
            {
                local.range.start_rva = local.range.start_rva > mapping.load_base ? local.range.start_rva - mapping.load_base : 0;
                local.range.end_rva = (local.range.end_rva < end ? local.range.end_rva : end) - mapping.load_base;
            }
        }
        filter = &local;
    }
    return module_inline_instances(mapping.module, origin, filter, callback, user, mapping.load_base);
}

xxsym_status xxsym_module_get_frame_func(xxsym_module *m, xxsym_symbol_id id, xxsym_func_info *out)
{
    unsigned source = (unsigned)XXSYM_ID_SOURCE(id);
    xxsym_backend *b;
    if (!m || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    memset(out, 0, sizeof(*out));
    if (!id)
        return XXSYM_E_NOT_FOUND;
    if (source == 0 || source >= SOURCE_COUNT)
        return XXSYM_E_INVALID_ARGUMENT;
    if (cancelled(m))
        return XXSYM_E_CANCELLED;
    b = &m->backends[source];
    if (b->vtable && b->vtable->frame_func)
        return b->vtable->frame_func(b->state, id, out);
    /* Without frame ownership a function is its own single frame. */
    if (!b->vtable || !b->vtable->func_by_id)
        return XXSYM_E_NOT_IMPLEMENTED;
    return b->vtable->func_by_id(b->state, id, out);
}
xxsym_status xxsym_space_get_inline_frames(xxsym_space *s, uint64_t va, uint32_t flags, xxsym_mapping_info *mapping,
                                           xxsym_inline_stack_ex *out)
{
    xxsym_mapping_info map;
    xxsym_status status;
    if (!xxsym_sized_valid(out, INLINE_STACK_EX_MIN) || out->frame_struct_size < INLINE_FRAME_EX_MIN ||
        out->frame_struct_size > XXSYM_STRUCT_SIZE_MAX ||
        out->frame_struct_size % _Alignof(xxsym_inline_frame_ex) || (out->capacity && !out->frames) ||
        out->capacity > SIZE_MAX / out->frame_struct_size)
        return XXSYM_E_INVALID_ARGUMENT;
    out->count = 0;
    if (mapping)
        memset(mapping, 0, sizeof(*mapping));
    if (!adjust_space_pc(s, &va, flags))
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_space_find_module(s, va, &map);
    if (status != XXSYM_OK)
        return status;
    if (mapping)
        *mapping = map;
    return module_inline_frames(map.module, va - map.load_base, map.load_base, out);
}
xxsym_status xxsym_space_inline_step_out(xxsym_space *s, uint64_t va, uint32_t flags, xxsym_mapping_info *mapping,
                                         xxsym_inline_step_out *out)
{
    xxsym_mapping_info map;
    xxsym_status status;
    if (mapping)
        memset(mapping, 0, sizeof(*mapping));
    if (!adjust_space_pc(s, &va, flags))
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_space_find_module(s, va, &map);
    if (status != XXSYM_OK)
        return status;
    if (mapping)
        *mapping = map;
    return module_inline_step_out(map.module, va - map.load_base, map.load_base, out);
}

xxsym_status xxsym_space_get_mapping_by_id(const xxsym_space *s, xxsym_mapping_id id, xxsym_mapping_info *out)
{
    size_t i;
    xxsym_mapping_info value = {0};
    if (!s || !xxsym_sized_valid(out, XXSYM_MAPPING_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    i = mapping_id_lower(s, id, false);
    if (i < s->count && s->ids[i].id == id)
    {
        xxsym_sized_copy(out, &s->maps[s->ids[i].index], sizeof(value));
        return XXSYM_OK;
    }
    xxsym_sized_copy(out, &value, sizeof(value));
    return XXSYM_E_NOT_FOUND;
}
xxsym_status xxsym_space_next_mapping_id(const xxsym_space *s, xxsym_mapping_id *cursor, xxsym_mapping_info *out)
{
    size_t i;
    xxsym_mapping_info value = {0};
    if (!s || !cursor || !xxsym_sized_valid(out, XXSYM_MAPPING_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    i = mapping_id_lower(s, *cursor, true);
    if (i == s->count)
    {
        xxsym_sized_copy(out, &value, sizeof(value));
        return XXSYM_E_END;
    }
    *cursor = s->ids[i].id;
    xxsym_sized_copy(out, &s->maps[s->ids[i].index], sizeof(value));
    return XXSYM_OK;
}

xxsym_status xxsym_query_sections(xxsym_module *m, xxsym_sections **out)
{
    xxsym_status status;
    if (!m || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    if (!m->image)
        return XXSYM_E_NOT_IMPLEMENTED;
    if (m->sections_attempted && !m->sections)
        return m->sections_status;
    if (!m->sections)
    {
        status = xxsym_sections_open(&m->input, &m->info, &m->section_options, &m->sections);
        m->sections_status = status;
        m->sections_attempted = status != XXSYM_E_OUT_OF_MEMORY && status != XXSYM_E_CANCELLED;
        if (status != XXSYM_OK)
            return status;
    }
    *out = m->sections;
    return XXSYM_OK;
}
