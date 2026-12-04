/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsym_portable_private.h"
#include "../symtab/xxsym_native_private.h"
#include "xxfclib/memory/xx_memory.h"
#include <string.h>
#include <stdio.h>

typedef struct portable_state
{
    xxsym_input_image *image, *pdb_image;
    uint8_t *pdb_bytes; /* decompressed embedded Portable PDB only */
    xx_qp_file pdb;
    uint32_t *method_sizes;
    size_t size_count, max_records;
    xxsym_il_method_info *methods;
    xxsym_il_scope *scopes;
    xxsym_variable *variables;
    xxsym_loc_range *locations;
    xxsym_il_async_step *steps;
    xxsym_il_metadata metadata;
    xxsym_il_document_info *documents;
    xxsym_il_local_details *locals;
    xxsym_il_import_scope_info *import_scopes;
    xxsym_il_import *imports;
    xxsym_il_method_details *details;
    uint32_t *scope_import_ids;
    xxsym_il_hoisted_scope *hoisted;
    xxsym_cancel_fn cancel;
    void *user;
} portable_state;
static xxsym_status translate(xx_qp_status s)
{
    switch (s)
    {
    case XX_QP_OK:
        return XXSYM_OK;
    case XX_QP_MEMORY:
        return XXSYM_E_OUT_OF_MEMORY;
    case XX_QP_LIMIT:
        return XXSYM_E_LIMIT;
    case XX_QP_OTHER:
        return XXSYM_E_NOT_FOUND;
    default:
        return XXSYM_E_BAD_FORMAT;
    }
}
static bool cancelled(const portable_state *s)
{
    return s->cancel && s->cancel(s->user);
}
static void portable_close(void *state)
{
    portable_state *s = (portable_state *)state;
    if (!s)
    {
        return;
    }
    xx_qp_close(&s->pdb);
    xx_mem_free(s->method_sizes);
    xx_mem_free(s->methods);
    xx_mem_free(s->scopes);
    xx_mem_free(s->variables);
    xx_mem_free(s->locations);
    xx_mem_free(s->steps);
    xx_mem_free(s->documents);
    xx_mem_free(s->locals);
    xx_mem_free(s->import_scopes);
    xx_mem_free(s->imports);
    xx_mem_free(s->details);
    xx_mem_free(s->scope_import_ids);
    xx_mem_free(s->hoisted);
    xx_mem_free(s->pdb_bytes);
    xxsym_input_release(s->pdb_image);
    xxsym_input_release(s->image);
    xx_mem_free(s);
}
static xxsym_status method_index(const portable_state *s, uint32_t token, size_t *index)
{
    if ((token & 0xff000000u) != 0x06000000u || !(token & 0xffffffu))
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    *index = (token & 0xffffffu) - 1;
    return *index < s->pdb.method_def_count ? XXSYM_OK : XXSYM_E_NOT_FOUND;
}
static void fill_point(const portable_state *s, size_t method, size_t point, xxsym_il_sequence_point *out)
{
    static const uint8_t sha1[16] = {0xec, 0x16, 0x18, 0xff, 0x5e, 0xaa, 0x10, 0x4d, 0x87, 0xf7, 0x6f, 0x49, 0x63, 0x83, 0x34, 0x60};
    static const uint8_t sha256[16] = {0x0f, 0xd0, 0x29, 0x88, 0xb8, 0x11, 0x13, 0x42, 0x87, 0x8b, 0x77, 0x0e, 0x85, 0x97, 0xac, 0x16};
    const xx_qp_method *m = s->pdb.methods + method;
    const xx_qp_point *p = m->points + point;
    const xx_qp_document *d = s->pdb.documents + p->document - 1;
    memset(out, 0, sizeof(*out));
    out->struct_size = sizeof(*out);
    out->method_token = (uint32_t)method + 0x06000001u;
    out->il_offset = p->offset;
    out->end_il_offset = point + 1 < m->point_count ? m->points[point + 1].offset
                         : method < s->size_count   ? s->method_sizes[method]
                                                    : UINT32_MAX;
    out->line.struct_size = sizeof(out->line);
    out->line.file = d->name;
    out->line.line = p->line;
    out->line.line_end = p->end_line;
    out->line.column = p->column;
    out->line.column_end = p->end_column;
    out->line.is_hidden = p->hidden;
    out->line.is_statement = !p->hidden;
    out->line.checksum = d->hash.data;
    out->line.checksum_size = d->hash.size;
    out->line.checksum_kind = !memcmp(d->hash_algorithm, sha1, 16) ? 2u : !memcmp(d->hash_algorithm, sha256, 16) ? 3u : 0u;
}
static xxsym_status portable_line(void *state, uint32_t token, uint32_t offset, xxsym_il_sequence_point *out)
{
    portable_state *s = (portable_state *)state;
    size_t method, lo = 0, hi;
    xxsym_status status;
    if (!s || !out)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    status = method_index(s, token, &method);
    if (status != XXSYM_OK)
    {
        return status;
    }
    if (cancelled(s))
    {
        return XXSYM_E_CANCELLED;
    }
    if (offset == UINT32_MAX)
    {
        return XXSYM_E_NOT_FOUND;
    }
    if (method < s->size_count && offset >= s->method_sizes[method])
    {
        return XXSYM_E_NOT_FOUND;
    }
    hi = s->pdb.methods[method].point_count;
    while (lo < hi)
    {
        size_t mid = lo + (hi - lo) / 2;
        if (s->pdb.methods[method].points[mid].offset <= offset)
        {
            lo = mid + 1;
        }
        else
        {
            hi = mid;
        }
    }
    if (!lo)
    {
        return XXSYM_E_NOT_FOUND;
    }
    fill_point(s, method, lo - 1, out);
    return XXSYM_OK;
}
static xxsym_status portable_sequences(void *state, uint32_t token, xxsym_il_sequence_fn cb, void *user)
{
    portable_state *s = (portable_state *)state;
    size_t method;
    xxsym_status status;
    if (!s || !cb)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    status = method_index(s, token, &method);
    if (status != XXSYM_OK)
    {
        return status;
    }
    if (cancelled(s))
    {
        return XXSYM_E_CANCELLED;
    }
    for (size_t i = 0; i < s->pdb.methods[method].point_count; ++i)
    {
        xxsym_il_sequence_point point;
        if (cancelled(s))
        {
            return XXSYM_E_CANCELLED;
        }
        fill_point(s, method, i, &point);
        status = cb(user, &point);
        if (status == XXSYM_E_END)
        {
            return XXSYM_OK;
        }
        if (status != XXSYM_OK)
        {
            return status;
        }
    }
    return XXSYM_OK;
}
static xxsym_status portable_method(void *state, uint32_t token, xxsym_il_method_info *out)
{
    portable_state *s = (portable_state *)state;
    size_t method;
    xxsym_status status;
    if (!s || !out)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    status = method_index(s, token, &method);
    if (status != XXSYM_OK)
    {
        return status;
    }
    if (cancelled(s))
    {
        return XXSYM_E_CANCELLED;
    }
    *out = s->methods[method];
    return XXSYM_OK;
}
static xxsym_status portable_metadata(void *state, xxsym_il_metadata *out)
{
    portable_state *s = (portable_state *)state;
    if (!s || !out)
        return XXSYM_E_INVALID_ARGUMENT;
    if (cancelled(s))
        return XXSYM_E_CANCELLED;
    *out = s->metadata;
    return XXSYM_OK;
}
static xxsym_status portable_line_ranges(void *, const char *, uint32_t, xxsym_il_sequence_fn, void *);
static const xxsym_backend_vtable portable_vtable = {.struct_size = sizeof(xxsym_backend_vtable),
                                                     .abi_version = XXSYM_QUERY_ABI_VERSION,
                                                     .source = XXSYM_SOURCE_PORTABLE_PDB,
                                                     .close = portable_close,
                                                     .il_line = portable_line,
                                                     .il_sequences = portable_sequences,
                                                     .il_method = portable_method,
                                                     .il_metadata = portable_metadata,
                                                     .il_line_ranges = portable_line_ranges};
static xxsym_status try_pdb(portable_state *s, const char *path, const xxsym_module_options *o, const xx_qp_pe *pe)
{
    size_t n;
    const uint8_t *bytes;
    xxsym_input_image *image = NULL;
    xxsym_status status;
    if (cancelled(s))
    {
        return XXSYM_E_CANCELLED;
    }
    if (!xxsym_s_companion_path(path, o))
    {
        return XXSYM_E_NOT_FOUND;
    }
    status = xxsym_input_file(s->image, path, o, &image);
    if (status != XXSYM_OK)
    {
        return status;
    }
    bytes = xxsym_input_bytes(image);
    n = xxsym_input_size(image);
    status = translate(xx_qp_open(bytes, n, o->max_records, o->max_input_bytes, &s->pdb));
    if (status == XXSYM_OK)
    {
        /* The parsed PDB is valid; a failed match denotes another image. */
        status = xx_qp_pe_match(pe, &s->pdb) == XX_QP_OK ? XXSYM_OK : XXSYM_E_NOT_FOUND;
    }
    if (status != XXSYM_OK)
    {
        xx_qp_close(&s->pdb);
        xxsym_input_release(image);
        return status;
    }
    s->pdb_image = image;
    return XXSYM_OK;
}
static xxsym_status find_pdb(portable_state *s, const xxsym_backend_input *input, const xxsym_module_options *o, const xx_qp_pe *pe)
{
    char path[32768];
    const char *base = pe->pdb_path;
    size_t dir = 0;
    size_t attempt;
    xxsym_status pending = XXSYM_E_NOT_FOUND;
    if (o->debug_search_path_count > o->max_records || o->debug_search_path_count > SIZE_MAX - 3)
    {
        return XXSYM_E_LIMIT;
    }
    if (o->debug_path)
    {
        xxsym_status status = try_pdb(s, o->debug_path, o, pe);
        if (status != XXSYM_E_NOT_FOUND)
        {
            return status;
        }
    }
    if (!pe->has_codeview)
    {
        return XXSYM_E_NOT_FOUND;
    }
    for (const char *p = base; *p; ++p)
    {
        if (*p == '/' || *p == '\\')
        {
            base = p + 1;
        }
    }
    if (!*base)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if (input->path)
    {
        for (const char *p = input->path; *p; ++p)
        {
            if (*p == '/' || *p == '\\')
            {
                dir = (size_t)(p - input->path) + 1;
            }
        }
    }
    for (attempt = 0; attempt < o->debug_search_path_count + 3; attempt++)
    {
        int length;
        const char *candidate = path;
        xxsym_status status;
        if (cancelled(s))
        {
            return XXSYM_E_CANCELLED;
        }
        if (attempt == 0)
        {
            const char *dot;
            size_t n;
            if (!input->path || strlen(input->path) >= sizeof(path) - 5)
            {
                continue;
            }
            n = strlen(input->path);
            dot = strrchr(input->path + dir, '.');
            if (dot)
            {
                n = (size_t)(dot - input->path);
            }
            memcpy(path, input->path, n);
            memcpy(path + n, ".pdb", 5);
            length = (int)n + 4;
        }
        else if (attempt == 1)
        {
            if (!input->path || dir >= sizeof(path))
            {
                continue;
            }
            length = snprintf(path, sizeof(path), "%.*s%s", (int)dir, input->path, base);
        }
        else if (attempt == 2)
        {
            candidate = pe->pdb_path;
            length = 0;
        }
        else
        {
            length = snprintf(path, sizeof(path), "%s/%s", o->debug_search_paths[attempt - 3], base);
        }
        if (length < 0 || (size_t)length >= sizeof(path))
        {
            continue;
        }
        status = try_pdb(s, candidate, o, pe);
        if (status == XXSYM_OK || status == XXSYM_E_OUT_OF_MEMORY || status == XXSYM_E_CANCELLED)
        {
            return status;
        }
        if ((status == XXSYM_E_LIMIT || status == XXSYM_E_BAD_FORMAT) && pending == XXSYM_E_NOT_FOUND)
        {
            pending = status;
        }
    }
    return pending;
}static void *array(size_t n, size_t size)
{
    return n ? xx_mem_calloc(n, size) : NULL;
}
static xxsym_status build_methods(portable_state *s)
{
    const xx_qp_file *f = &s->pdb;
    size_t variables, steps = 0, vi = 0, ai = 0;
    if (f->constant_count > SIZE_MAX - f->variable_count)
    {
        return XXSYM_E_LIMIT;
    }
    variables = f->variable_count + f->constant_count;
    for (size_t i = 0; i < f->method_def_count; ++i)
    {
        if (f->methods[i].async_count > SIZE_MAX - steps)
        {
            return XXSYM_E_LIMIT;
        }
        steps += f->methods[i].async_count;
    }
    if (variables > s->max_records || steps > s->max_records)
    {
        return XXSYM_E_LIMIT;
    }
    if (f->method_def_count > SIZE_MAX / sizeof(*s->methods) || f->scope_count > SIZE_MAX / sizeof(*s->scopes) ||
        variables > SIZE_MAX / sizeof(*s->variables) || variables > SIZE_MAX / sizeof(*s->locations) ||
        steps > SIZE_MAX / sizeof(*s->steps))
    {
        return XXSYM_E_LIMIT;
    }
    s->methods = (xxsym_il_method_info *)array(f->method_def_count, sizeof(*s->methods));
    s->scopes = (xxsym_il_scope *)array(f->scope_count, sizeof(*s->scopes));
    s->variables = (xxsym_variable *)array(variables, sizeof(*s->variables));
    s->locations = (xxsym_loc_range *)array(variables, sizeof(*s->locations));
    s->steps = (xxsym_il_async_step *)array(steps, sizeof(*s->steps));
    if ((f->method_def_count && !s->methods) || (f->scope_count && !s->scopes) || (variables && (!s->variables || !s->locations)) ||
        (steps && !s->steps))
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    for (size_t i = 0; i < f->method_def_count; ++i)
    {
        const xx_qp_method *m = f->methods + i;
        xxsym_il_method_info *out = s->methods + i;
        if (cancelled(s))
        {
            return XXSYM_E_CANCELLED;
        }
        out->struct_size = sizeof(*out);
        out->method_token = (uint32_t)i + 0x06000001u;
        out->kickoff_method_token = m->kickoff;
        out->move_next_method_token = m->move_next;
        out->has_catch_handler = m->has_catch_handler;
        out->catch_handler_offset = m->catch_handler;
        out->scope_count = m->scope_count;
        out->scopes = m->scope_count ? s->scopes + m->first_scope : NULL;
        out->async_step_count = m->async_count;
        out->async_steps = m->async_count ? s->steps + ai : NULL;
        for (size_t j = 0; j < m->async_count; ++j)
        {
            s->steps[ai].yield_offset = m->async_steps[j].yield_offset;
            s->steps[ai].resume_offset = m->async_steps[j].resume_offset;
            s->steps[ai++].resume_method_token = m->async_steps[j].resume_method;
        }
        if (i < s->size_count)
        {
            for (size_t j = 0; j < m->point_count; ++j)
            {
                if (m->points[j].offset >= s->method_sizes[i])
                {
                    return XXSYM_E_BAD_FORMAT;
                }
            }
        }
        for (uint32_t j = 0; j < m->scope_count; ++j)
        {
            size_t si = (size_t)m->first_scope + j;
            const xx_qp_scope *scope = f->scopes + si;
            xxsym_il_scope *dst = s->scopes + si;
            if (i < s->size_count && scope->end > s->method_sizes[i])
            {
                return XXSYM_E_BAD_FORMAT;
            }
            dst->start_il_offset = scope->start;
            dst->end_il_offset = scope->end;
            dst->parent_index = scope->parent == UINT32_MAX ? UINT32_MAX : scope->parent - m->first_scope;
            dst->variable_count = (size_t)scope->variable_count + scope->constant_count;
            dst->variables = dst->variable_count ? s->variables + vi : NULL;
            if (dst->variable_count > variables - vi)
            {
                return XXSYM_E_BAD_FORMAT;
            }
            for (size_t k = 0; k < dst->variable_count; ++k)
            {
                bool constant = k >= scope->variable_count;
                uint32_t row =
                    constant ? scope->constant_start + (uint32_t)(k - scope->variable_count) : scope->variable_start + (uint32_t)k;
                const xx_qp_local *local = constant ? f->constants + row : f->variables + row;
                xxsym_variable *v = s->variables + vi;
                xxsym_loc_range *loc = s->locations + vi;
                ++vi;
                v->id = XXSYM_MAKE_ID(XXSYM_SOURCE_PORTABLE_PDB, ((uint64_t)(constant ? 0x34 : 0x33) << 24) | (row + 1));
                v->name = local->name;
                v->scope_index = j;
                v->kind = constant ? XXSYM_VAR_CONSTANT : XXSYM_VAR_LOCAL;
                v->is_artificial = (local->attributes & 1) != 0;
                v->locations.items = loc;
                v->locations.count = 1;
                loc->location.struct_size = sizeof(loc->location);
                loc->location.kind = constant ? XXSYM_LOC_CONSTANT : XXSYM_LOC_IL_SLOT;
                if (constant && local->value_status != XX_QP_OK)
                {
                    loc->location.kind = XXSYM_LOC_UNAVAILABLE;
                }
                loc->location.il_slot = local->slot;
                loc->location.bytes = local->value.data;
                loc->location.byte_count = local->value.size;
            }
        }
    }
    return XXSYM_OK;
}
static xxsym_il_blob public_blob(xx_qp_blob blob)
{
    xxsym_il_blob out;
    out.data = blob.data;
    out.size = blob.size;
    return out;
}
static xxsym_status build_metadata(portable_state *s)
{
    const xx_qp_file *f = &s->pdb;
    size_t local_count = f->variable_count + f->constant_count;
    size_t import_count = 0;
    size_t hoisted_count = 0;
    size_t ii = 0;
    size_t hi = 0;
    for (size_t i = 0; i < f->import_count; ++i)
    {
        if (f->imports[i].count > s->max_records - import_count)
            return XXSYM_E_LIMIT;
        import_count += f->imports[i].count;
    }
    for (size_t i = 0; i < f->method_def_count; ++i)
    {
        if (f->methods[i].hoisted_count > s->max_records - hoisted_count)
            return XXSYM_E_LIMIT;
        hoisted_count += f->methods[i].hoisted_count;
    }
    if (f->document_count > SIZE_MAX / sizeof(*s->documents) ||
        local_count > SIZE_MAX / sizeof(*s->locals) ||
        f->import_count > SIZE_MAX / sizeof(*s->import_scopes) ||
        import_count > SIZE_MAX / sizeof(*s->imports) ||
        f->method_def_count > SIZE_MAX / sizeof(*s->details) ||
        f->scope_count > SIZE_MAX / sizeof(*s->scope_import_ids) ||
        hoisted_count > SIZE_MAX / sizeof(*s->hoisted))
        return XXSYM_E_LIMIT;
    s->documents = (xxsym_il_document_info *)array(f->document_count, sizeof(*s->documents));
    s->locals = (xxsym_il_local_details *)array(local_count, sizeof(*s->locals));
    s->import_scopes = (xxsym_il_import_scope_info *)array(f->import_count, sizeof(*s->import_scopes));
    s->imports = (xxsym_il_import *)array(import_count, sizeof(*s->imports));
    s->details = (xxsym_il_method_details *)array(f->method_def_count, sizeof(*s->details));
    s->scope_import_ids = (uint32_t *)array(f->scope_count, sizeof(*s->scope_import_ids));
    s->hoisted = (xxsym_il_hoisted_scope *)array(hoisted_count, sizeof(*s->hoisted));
    if ((f->document_count && !s->documents) || (local_count && !s->locals) ||
        (f->import_count && !s->import_scopes) || (import_count && !s->imports) ||
        (f->method_def_count && !s->details) || (f->scope_count && !s->scope_import_ids) ||
        (hoisted_count && !s->hoisted))
        return XXSYM_E_OUT_OF_MEMORY;
    for (size_t i = 0; i < f->document_count; ++i)
    {
        const xx_qp_document *src = f->documents + i;
        xxsym_il_document_info *dst = s->documents + i;
        if (cancelled(s))
            return XXSYM_E_CANCELLED;
        dst->document_id = (uint32_t)i + 1;
        dst->file = src->name;
        memcpy(dst->hash_algorithm, src->hash_algorithm, 16);
        memcpy(dst->language, src->language, 16);
        dst->checksum = public_blob(src->hash);
        dst->embedded_source = public_blob(src->embedded_source);
        dst->has_embedded_source = src->has_embedded_source;
    }
    for (size_t i = 0; i < local_count; ++i)
    {
        bool constant = i >= f->variable_count;
        size_t row = constant ? i - f->variable_count : i;
        const xx_qp_local *src = constant ? f->constants + row : f->variables + row;
        xxsym_il_local_details *dst = s->locals + i;
        if (cancelled(s))
            return XXSYM_E_CANCELLED;
        dst->id = XXSYM_MAKE_ID(XXSYM_SOURCE_PORTABLE_PDB, ((uint64_t)(constant ? 0x34 : 0x33) << 24) | (row + 1));
        dst->name = src->name;
        dst->attributes = src->attributes;
        dst->slot = src->slot;
        dst->is_constant = constant;
        dst->value_type = src->value_type;
        dst->signature = public_blob(src->signature);
        dst->value = public_blob(src->value);
    }
    for (size_t i = 0; i < f->import_count; ++i)
    {
        const xx_qp_import_scope *src = f->imports + i;
        xxsym_il_import_scope_info *dst = s->import_scopes + i;
        if (cancelled(s))
            return XXSYM_E_CANCELLED;
        dst->id = (uint32_t)i + 1;
        dst->parent_id = src->parent;
        dst->imports = src->count ? s->imports + ii : NULL;
        dst->count = src->count;
        for (size_t j = 0; j < src->count; ++j)
        {
            xxsym_il_import *item = s->imports + ii++;
            item->kind = src->imports[j].kind;
            item->assembly_reference_token = src->imports[j].assembly;
            item->type_token = src->imports[j].type;
            item->alias = public_blob(src->imports[j].alias);
            item->target_namespace = public_blob(src->imports[j].target);
        }
    }
    for (size_t i = 0; i < f->scope_count; ++i)
        s->scope_import_ids[i] = f->scopes[i].import_scope;
    for (size_t i = 0; i < f->method_def_count; ++i)
    {
        const xx_qp_method *src = f->methods + i;
        xxsym_il_method_details *dst = s->details + i;
        if (cancelled(s))
            return XXSYM_E_CANCELLED;
        dst->method_token = (uint32_t)i + 0x06000001u;
        dst->has_body_length = i < s->size_count;
        dst->body_length = dst->has_body_length ? s->method_sizes[i] : 0;
        dst->scope_count = src->scope_count;
        dst->scope_import_ids = src->scope_count ? s->scope_import_ids + src->first_scope : NULL;
        dst->hoisted_scope_count = src->hoisted_count;
        dst->hoisted_scopes = src->hoisted_count ? s->hoisted + hi : NULL;
        for (size_t j = 0; j < src->hoisted_count; ++j)
        {
            s->hoisted[hi].start_il_offset = src->hoisted[j].start;
            s->hoisted[hi].end_il_offset = src->hoisted[j].end;
            ++hi;
        }
    }
    s->metadata.struct_size = sizeof(s->metadata);
    s->metadata.documents = s->documents;
    s->metadata.document_count = f->document_count;
    s->metadata.locals = s->locals;
    s->metadata.local_count = local_count;
    s->metadata.import_scopes = s->import_scopes;
    s->metadata.import_scope_count = f->import_count;
    s->metadata.methods = s->details;
    s->metadata.method_count = f->method_def_count;
    s->metadata.source_link = public_blob(f->source_link);
    return XXSYM_OK;
}
xxsym_status xxsym_portable_query_open(const xxsym_backend_input *input, const xxsym_module_options *o, xxsym_backend *out)
{
    portable_state *s;
    xxsym_status status;
    const void *bytes;
    size_t size = 0;
    xx_qp_pe pe;
    xx_qp_status result;
    if (!out)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    memset(out, 0, sizeof(*out));
    if (!input || !o)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    if (input->kind == XXSYM_INPUT_FILE && !input->path)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    if (!o->max_records || !o->max_input_bytes || (o->debug_search_path_count && !o->debug_search_paths))
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    if (o->cancel && o->cancel(o->user))
    {
        return XXSYM_E_CANCELLED;
    }
    s = (portable_state *)xx_mem_calloc(1, sizeof(*s));
    if (!s)
    {
        return XXSYM_E_OUT_OF_MEMORY;
    }
    s->cancel = o->cancel;
    s->user = o->user;
    s->max_records = o->max_records;
    status = xxsym_input_acquire(input, o, &s->image);
    bytes = xxsym_input_bytes(s->image);
    size = xxsym_input_size(s->image);
    if (status == XXSYM_OK)
        xxsym_input_provider_open(s->image, XXSYM_SOURCE_PORTABLE_PDB);
    if (status != XXSYM_OK)
    {
        goto fail;
    }
    result = xx_qp_pe_open(bytes, size, &pe);
    if (result == XX_QP_OK)
    {
        status = translate(xx_qp_pe_method_sizes(&pe, o->max_records, &s->method_sizes, &s->size_count));
        if (status != XXSYM_OK)
        {
            goto fail;
        }
        if (pe.has_embedded)
        {
            size_t pdb_size;
            status = translate(xx_qp_pe_inflate(&pe, o->max_input_bytes, &s->pdb_bytes, &pdb_size));
            if (status != XXSYM_OK)
            {
                goto fail;
            }
            status = translate(xx_qp_open(s->pdb_bytes, pdb_size, o->max_records, o->max_input_bytes, &s->pdb));
            if (status == XXSYM_OK)
            {
                status = translate(xx_qp_pe_match(&pe, &s->pdb));
            }
        }
        else
        {
            status = find_pdb(s, input, o, &pe);
        }
        if (status != XXSYM_OK)
        {
            goto fail;
        }
        if (s->size_count != s->pdb.method_def_count)
        {
            status = XXSYM_E_BAD_FORMAT;
            goto fail;
        }
        out->info.address_size = pe.address_size;
        out->info.preferred_base = pe.image_base;
        out->info.image_size = pe.image_size;
        switch (pe.machine)
        {
        case 0x14c:
            out->info.machine = XXSYM_MACHINE_X86;
            break;
        case 0x8664:
            out->info.machine = XXSYM_MACHINE_X64;
            break;
        case 0x1c4:
            out->info.machine = XXSYM_MACHINE_ARM32;
            break;
        case 0xaa64:
            out->info.machine = XXSYM_MACHINE_ARM64;
            break;
        default:
            break;
        }
    }
    else if (result == XX_QP_OTHER)
    {
        status = translate(xx_qp_open(bytes, size, o->max_records, o->max_input_bytes, &s->pdb));
        if (status != XXSYM_OK)
        {
            goto fail;
        }
    }
    else
    {
        status = translate(result);
        goto fail;
    }
    status = build_methods(s);
    if (status != XXSYM_OK)
    {
        goto fail;
    }
    status = build_metadata(s);
    if (status != XXSYM_OK)
    {
        goto fail;
    }
    out->info.struct_size = sizeof(out->info);
    out->info.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_PORTABLE_PDB);
    out->vtable = &portable_vtable;
    out->state = s;
    s->cancel = NULL;
    s->user = NULL;
    return XXSYM_OK;
fail:
    portable_close(s);
    memset(out, 0, sizeof(*out));
    return status;
}
xxsym_status xxsym_portable_metadata(const xxsym_backend *backend, const xx_qp_file **out)
{
    if (!backend || !backend->state || !out || backend->vtable != &portable_vtable)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    *out = &((portable_state *)backend->state)->pdb;
    return XXSYM_OK;
}
static xxsym_status portable_line_ranges(void *state, const char *file, uint32_t line, xxsym_il_sequence_fn cb, void *user)
{
    portable_state *s = (portable_state *)state;
    bool found = false;
    size_t count = 0;
    if (!s || !file || !line || !cb)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    if (cancelled(s))
    {
        return XXSYM_E_CANCELLED;
    }
    for (size_t i = 0; i < s->pdb.method_count; ++i)
    {
        for (size_t j = 0; j < s->pdb.methods[i].point_count; ++j)
        {
            xxsym_il_sequence_point point;
            xxsym_status status;
            if (cancelled(s))
            {
                return XXSYM_E_CANCELLED;
            }
            fill_point(s, i, j, &point);
            if (point.line.is_hidden || strcmp(point.line.file, file) || line != point.line.line)
            {
                continue;
            }
            if (count++ >= s->max_records)
            {
                return XXSYM_E_LIMIT;
            }
            found = true;
            status = cb(user, &point);
            if (status == XXSYM_E_END)
            {
                return XXSYM_OK;
            }
            if (status != XXSYM_OK)
            {
                return status;
            }
        }
    }
    return found ? XXSYM_OK : XXSYM_E_NOT_FOUND;
}
xxsym_status xxsym_portable_line_ranges(const xxsym_backend *backend, const char *file, uint32_t line,
                                       xxsym_il_sequence_fn cb, void *user)
{
    if (!backend || backend->vtable != &portable_vtable)
        return XXSYM_E_INVALID_ARGUMENT;
    return portable_line_ranges(backend->state, file, line, cb, user);
}
