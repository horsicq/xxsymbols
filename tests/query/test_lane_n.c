/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "../../src/query/portable/xxsym_portable_private.h"
#include "xxfclib/memory/xx_memory.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <inttypes.h>
#define CHECK(x)                                                                                                                           \
    do                                                                                                                                     \
    {                                                                                                                                      \
        if (!(x))                                                                                                                          \
        {                                                                                                                                  \
            fprintf(stderr, "lane N line %d: %s\n", __LINE__, #x);                                                                         \
            return 1;                                                                                                                      \
        }                                                                                                                                  \
    } while (0)
static void hex(FILE *out, const void *bytes, size_t n)
{
    const uint8_t *p = (const uint8_t *)bytes;
    for (size_t i = 0; i < n; ++i)
    {
        fprintf(out, "%02x", p[i]);
    }
}
static void texthex(FILE *out, const char *s)
{
    hex(out, s, strlen(s));
}
#include "lane_n/public_dump.h"
static int dump(const char *path)
{
    xxsym_backend_input input = {0};
    xxsym_module_options options;
    xxsym_backend backend;
    const xx_qp_file *f;
    xxsym_status status;
    xxsym_module_default_options(&options);
    input.kind = XXSYM_INPUT_FILE;
    input.path = path;
    status = xxsym_portable_query_open(&input, &options, &backend);
    if (status != XXSYM_OK)
    {
        fprintf(stderr, "open %s: %d\n", path, (int)status);
        return 1;
    }
    CHECK(xxsym_portable_metadata(&backend, &f) == XXSYM_OK);
    {
        xx_io_device *device = xx_io_file_open(path, "rb");
        size_t size = (size_t)xx_io_total_size(device);
        uint8_t *bytes = (uint8_t *)xx_mem_alloc(size);
        xx_qp_pe pe;
        CHECK(bytes && xx_io_read_at(device, 0, bytes, size));
        xx_io_close(device);
        if (xx_qp_pe_open(bytes, size, &pe) == XX_QP_OK)
        {
            uint32_t *sizes;
            size_t count;
            CHECK(xx_qp_pe_method_sizes(&pe, 1000000, &sizes, &count) == XX_QP_OK);
            for (size_t i = 0; i < count; ++i)
            {
                printf("L\t%zu\t%u\n", i + 1, sizes[i]);
            }
            xx_mem_free(sizes);
        }
        xx_mem_free(bytes);
    }
    printf("F\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\t%zu\n", f->document_count, f->method_count, f->scope_count, f->variable_count,
           f->constant_count, f->import_count, f->custom_count);
    for (size_t i = 0; i < f->document_count; ++i)
    {
        const xx_qp_document *d = f->documents + i;
        printf("D\t%zu\t", i + 1);
        texthex(stdout, d->name);
        putchar('\t');
        hex(stdout, d->hash_algorithm, 16);
        putchar('\t');
        hex(stdout, d->language, 16);
        putchar('\t');
        hex(stdout, d->hash.data, d->hash.size);
        printf("\t%d\t", d->has_embedded_source ? 1 : 0);
        hex(stdout, d->embedded_source.data, d->embedded_source.size);
        putchar('\n');
    }
    for (size_t i = 0; i < f->method_count; ++i)
    {
        const xx_qp_method *m = f->methods + i;
        printf("M\t%zu\t%u\t%u\t%u\n", i + 1, m->local_signature, m->kickoff & 0xffffffu, m->move_next & 0xffffffu);
        for (size_t j = 0; j < m->point_count; ++j)
        {
            const xx_qp_point *p = m->points + j;
            printf("P\t%zu\t%u\t%u\t%u\t%u\t%u\t%u\t%d\n", i + 1, p->offset, p->document, p->line, p->column, p->end_line, p->end_column,
                   p->hidden ? 1 : 0);
        }
        if (m->has_async)
        {
            printf("A\t%zu\t%d\t%u\n", i + 1, m->has_catch_handler ? 1 : 0, m->catch_handler);
            for (size_t j = 0; j < m->async_count; ++j)
            {
                printf("W\t%zu\t%zu\t%u\t%u\t%u\n", i + 1, j, m->async_steps[j].yield_offset, m->async_steps[j].resume_offset,
                       m->async_steps[j].resume_method & 0xffffffu);
            }
        }
        for (size_t j = 0; j < m->hoisted_count; ++j)
        {
            printf("H\t%zu\t%zu\t%u\t%u\n", i + 1, j, m->hoisted[j].start, m->hoisted[j].end);
        }
    }
    for (size_t i = 0; i < f->scope_count; ++i)
    {
        const xx_qp_scope *s = f->scopes + i;
        printf("S\t%zu\t%u\t%u\t%u\t%u\t%u\t%u\n", i + 1, s->method, s->import_scope, s->start, s->end, s->variable_count,
               s->constant_count);
    }
    for (size_t i = 0; i < f->variable_count; ++i)
    {
        const xx_qp_local *v = f->variables + i;
        printf("V\t%zu\t%u\t%u\t", i + 1, v->attributes, v->slot);
        texthex(stdout, v->name);
        putchar('\n');
    }
    for (size_t i = 0; i < f->constant_count; ++i)
    {
        const xx_qp_local *v = f->constants + i;
        printf("K\t%zu\t", i + 1);
        texthex(stdout, v->name);
        putchar('\t');
        hex(stdout, v->signature.data, v->signature.size);
        putchar('\n');
        printf("Q\t%zu\t%u\t", i + 1, v->value_type);
        hex(stdout, v->value.data, v->value.size);
        putchar('\n');
    }
    for (size_t i = 0; i < f->import_count; ++i)
    {
        const xx_qp_import_scope *s = f->imports + i;
        printf("I\t%zu\t%u\n", i + 1, s->parent);
        for (size_t j = 0; j < s->count; ++j)
        {
            const xx_qp_import *d = s->imports + j;
            printf("J\t%zu\t%zu\t%u\t%u\t%u\t", i + 1, j, d->kind, d->assembly, d->type);
            hex(stdout, d->alias.data, d->alias.size);
            putchar('\t');
            hex(stdout, d->target.data, d->target.size);
            putchar('\n');
        }
    }
    for (size_t i = 0; i < f->custom_count; ++i)
    {
        const xx_qp_custom *c = f->custom + i;
        printf("C\t%zu\t%u\t%u\t", i + 1, c->parent_table, c->parent_row);
        hex(stdout, c->kind, 16);
        putchar('\t');
        hex(stdout, c->value.data, c->value.size);
        putchar('\n');
    }
    backend.vtable->close(backend.state);
    return 0;
}
typedef struct point_context
{
    xxsym_module *module;
    size_t count, hidden;
} point_context;
static xxsym_status check_point(void *user, const xxsym_il_sequence_point *p)
{
    point_context *c = (point_context *)user;
    xxsym_il_sequence_point got;
    xxsym_il_location loc = {c->module, p->method_token, p->il_offset};
    if (xxsym_module_il_addr_to_line(&loc, &got) != XXSYM_OK || got.il_offset != p->il_offset || got.line.line != p->line.line ||
        got.line.column != p->line.column || strcmp(got.line.file, p->line.file) || p->end_il_offset <= p->il_offset ||
        p->line.range.start_rva || p->line.range.end_rva || p->line.start_va || p->line.end_va)
    {
        return XXSYM_E_BAD_FORMAT;
    }
    if (p->end_il_offset != UINT32_MAX)
    {
        loc.il_offset = p->end_il_offset - 1;
        if (xxsym_module_il_addr_to_line(&loc, &got) != XXSYM_OK || got.il_offset != p->il_offset)
        {
            return XXSYM_E_BAD_FORMAT;
        }
    }
    ++c->count;
    if (p->line.is_hidden)
    {
        if (p->line.line != 0xfeefee)
        {
            return XXSYM_E_BAD_FORMAT;
        }
        ++c->hidden;
    }
    return XXSYM_OK;
}
static xxsym_status stop_point(void *user, const xxsym_il_sequence_point *p)
{
    (void)p;
    ++*(unsigned *)user;
    return XXSYM_E_END;
}
static xxsym_status reject_point(void *user, const xxsym_il_sequence_point *p)
{
    (void)user;
    (void)p;
    return XXSYM_E_IO;
}
static bool cancel(void *user)
{
    return *(bool *)user;
}
static xxsym_status count_point(void *user, const xxsym_il_sequence_point *point)
{
    (void)point;
    ++*(size_t *)user;
    return XXSYM_OK;
}
static int exercise(const char *path, size_t *total_methods, size_t *total_points, size_t *total_scopes, size_t *total_variables,
                    size_t *total_constants)
{
    xxsym_module_options o;
    xxsym_backend_input input = {0};
    xxsym_backend b;
    const xx_qp_file *f;
    xxsym_module *m = NULL;
    xxsym_il_metadata metadata;
    point_context context = {0};
    unsigned stopped = 0;
    bool has_points = false;
    bool cancelled_query = false;
    xxsym_module_default_options(&o);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_PORTABLE_PDB);
    input.kind = XXSYM_INPUT_FILE;
    input.path = path;
    CHECK(xxsym_portable_query_open(&input, &o, &b) == XXSYM_OK);
    CHECK(xxsym_portable_metadata(&b, &f) == XXSYM_OK);
    o.abi_version = 1u;
    o.cancel = cancel;
    o.user = &cancelled_query;
    CHECK(xxsym_module_open_file(path, &o, &m) == XXSYM_OK);
    CHECK(xxsym_module_il_get_metadata(m, &metadata) == XXSYM_OK);
    CHECK(metadata.struct_size == sizeof(metadata));
    CHECK(metadata.document_count == f->document_count);
    CHECK(metadata.method_count == f->method_def_count);
    CHECK(metadata.local_count == f->variable_count + f->constant_count);
    CHECK(metadata.import_scope_count == f->import_count);
    context.module = m;
    if (!f->method_count && f->method_def_count)
    {
        xxsym_il_method_info method;
        CHECK(xxsym_module_il_get_method(m, 0x06000001u, &method) == XXSYM_OK);
        CHECK(method.scope_count == 0 && method.async_step_count == 0);
        CHECK(xxsym_module_il_enum_sequence_points(m, 0x06000001u, check_point, &context) == XXSYM_OK);
    }
    for (size_t i = 0; i < f->method_count; ++i)
    {
        xxsym_il_method_info method;
        const xx_qp_method *raw = f->methods + i;
        uint32_t token = (uint32_t)i + 0x06000001u;
        CHECK(xxsym_module_il_get_method(m, token, &method) == XXSYM_OK);
        CHECK(method.scope_count == raw->scope_count && method.kickoff_method_token == raw->kickoff &&
              method.move_next_method_token == raw->move_next && method.async_step_count == raw->async_count);
        CHECK(xxsym_module_il_enum_sequence_points(m, token, check_point, &context) == XXSYM_OK);
        for (size_t j = 0; j < method.scope_count; ++j)
        {
            const xxsym_il_scope *s = method.scopes + j;
            const xx_qp_scope *r = f->scopes + raw->first_scope + j;
            CHECK(s->start_il_offset == r->start && s->end_il_offset == r->end);
            CHECK(s->parent_index == UINT32_MAX ||
                  (s->parent_index < j && s->start_il_offset >= method.scopes[s->parent_index].start_il_offset &&
                   s->end_il_offset <= method.scopes[s->parent_index].end_il_offset));
            for (size_t k = 0; k < s->variable_count; ++k)
            {
                const xxsym_variable *v = s->variables + k;
                CHECK(v->locations.count == 1 && !v->locations.items[0].has_range);
                CHECK(v->locations.items[0].location.reg.reg == XXSYM_REG_NONE);
                if (v->kind == XXSYM_VAR_LOCAL)
                {
                    CHECK(v->locations.items[0].location.kind == XXSYM_LOC_IL_SLOT &&
                          v->locations.items[0].location.il_slot == f->variables[r->variable_start + k].slot);
                }
                else
                {
                    CHECK(v->kind == XXSYM_VAR_CONSTANT && v->locations.items[0].location.kind == XXSYM_LOC_CONSTANT);
                    if (!strcmp(v->name, "Answer"))
                    {
                        CHECK(v->locations.items[0].location.byte_count == 4 && v->locations.items[0].location.bytes[0] == 42);
                    }
                }
            }
        }
        if (raw->point_count && !has_points)
        {
            xxsym_il_sequence_point before, after;
            xxsym_il_location loc = {m, token, raw->points[0].offset};
            CHECK(xxsym_module_il_addr_to_line(&loc, &before) == XXSYM_OK);
            CHECK(xxsym_module_rebase(m, UINT64_C(0x700000000)) == XXSYM_OK);
            CHECK(xxsym_module_il_addr_to_line(&loc, &after) == XXSYM_OK && !memcmp(&before, &after, sizeof(before)));
            CHECK(xxsym_module_il_enum_sequence_points(m, token, stop_point, &stopped) == XXSYM_OK && stopped == 1);
            CHECK(xxsym_module_il_enum_sequence_points(m, token, reject_point, NULL) == XXSYM_E_IO);
            has_points = true;
        }
        for (size_t j = 0; j < raw->point_count; ++j)
        {
            if (raw->points[j].hidden)
            {
                size_t count = 0;
                CHECK(xxsym_module_il_line_to_ranges(m, f->documents[raw->points[j].document - 1].name,
                                                    raw->points[j].line, count_point, &count) == XXSYM_E_NOT_FOUND && !count);
            }
            if (!raw->points[j].hidden)
            {
                size_t count = 0;
                unsigned stops = 0;
                const char *file = f->documents[raw->points[j].document - 1].name;
                uint32_t line = raw->points[j].line;
                CHECK(xxsym_module_il_line_to_ranges(m, f->documents[raw->points[j].document - 1].name, raw->points[j].line, count_point,
                                                 &count) == XXSYM_OK &&
                      count > 0);
                CHECK(xxsym_module_il_line_to_ranges(m, file, line, stop_point, &stops) == XXSYM_OK && stops == 1);
                CHECK(xxsym_module_il_line_to_ranges(m, file, line, reject_point, NULL) == XXSYM_E_IO);
                {
                    char other_file[4096];
                    CHECK(snprintf(other_file, sizeof(other_file), "%s/", file) > 0);
                    count = 0;
                    CHECK(xxsym_module_il_line_to_ranges(m, other_file, line, count_point, &count) == XXSYM_E_NOT_FOUND && !count);
                }
                break;
            }
        }
    }
    {
        xxsym_il_method_info method;
        xxsym_il_sequence_point point;
        xxsym_il_location loc = {m, 0x06000001, UINT32_MAX};
        CHECK(xxsym_module_il_addr_to_line(&loc, &point) == XXSYM_E_NOT_FOUND);
        CHECK(xxsym_module_il_get_method(m, 1, &method) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(xxsym_module_il_get_method(m, 0x06000000, &method) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(xxsym_module_il_get_method(m, 0x06ffffff, &method) == XXSYM_E_NOT_FOUND);
    }
    *total_methods += f->method_count;
    *total_points += context.count;
    *total_scopes += f->scope_count;
    *total_variables += f->variable_count;
    *total_constants += f->constant_count;
    {
        xxsym_il_metadata again;
        size_t count = 0;
        CHECK(xxsym_module_il_get_metadata(NULL, &again) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(xxsym_module_il_get_metadata(m, NULL) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(xxsym_module_il_line_to_ranges(m, NULL, 1, count_point, &count) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(xxsym_module_il_line_to_ranges(m, "", 1, count_point, &count) == XXSYM_E_NOT_FOUND);
        CHECK(xxsym_module_il_line_to_ranges(m, "missing.cs", 0, count_point, &count) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(xxsym_module_il_line_to_ranges(m, "missing.cs", 1, NULL, NULL) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(xxsym_module_il_line_to_ranges(m, "missing.cs", 1, count_point, &count) == XXSYM_E_NOT_FOUND && !count);
        CHECK(xxsym_module_il_line_to_ranges(m, "missing.cs", 0xfeefee, count_point, &count) == XXSYM_E_NOT_FOUND);
        cancelled_query = true;
        CHECK(xxsym_module_il_get_metadata(m, &again) == XXSYM_OK);
        CHECK(xxsym_module_il_line_to_ranges(m, "missing.cs", 1, count_point, &count) == XXSYM_E_NOT_FOUND);
        cancelled_query = false;
        CHECK(xxsym_module_retain(m) == XXSYM_OK);
        CHECK(xxsym_module_release(m) == XXSYM_OK);
        CHECK(xxsym_module_rebase(m, UINT64_C(0x600000000)) == XXSYM_OK);
        CHECK(xxsym_module_il_get_metadata(m, &again) == XXSYM_OK);
        CHECK(!memcmp(&metadata, &again, sizeof(metadata)));
    }
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    b.vtable->close(b.state);
    return 0;
}
static int malformed(const char *fixture)
{
    xx_io_device *d = xx_io_file_open(fixture, "rb");
    uint8_t *bytes;
    size_t n;
    xx_qp_file f;
    xx_qp_blob blob;
    uint32_t value;
    int32_t signed_value;
    size_t o;
    const uint8_t bad[] = {0xe0, 0xff, 0xff, 0xff}, truncated[] = {0x80}, neg[] = {0x7f, 0x80, 0x01, 0xc0, 0, 0, 1};
    CHECK(d != NULL);
    n = (size_t)xx_io_total_size(d);
    bytes = (uint8_t *)xx_mem_alloc(n);
    CHECK(bytes != NULL && xx_io_read_at(d, 0, bytes, n));
    xx_io_close(d);
    blob.data = bad;
    blob.size = sizeof(bad);
    o = 0;
    CHECK(xx_qp_uint(blob, &o, &value) == XX_QP_BAD && o == 0);
    blob.data = truncated;
    blob.size = 1;
    o = 0;
    CHECK(xx_qp_uint(blob, &o, &value) == XX_QP_BAD);
    blob.data = neg;
    blob.size = sizeof(neg);
    o = 0;
    CHECK(xx_qp_int(blob, &o, &signed_value) == XX_QP_OK && signed_value == -1);
    CHECK(xx_qp_int(blob, &o, &signed_value) == XX_QP_OK && signed_value == -8192);
    CHECK(xx_qp_int(blob, &o, &signed_value) == XX_QP_OK && signed_value == -268435456);
    CHECK(xx_qp_open(bytes, n, 1, 512 * 1024 * 1024, &f) == XX_QP_LIMIT);
    CHECK(xx_qp_open(bytes, n, 1000000, n - 1, &f) == XX_QP_LIMIT);
    for (size_t k = 4; k < n; k += 97)
    {
        xx_qp_status s = xx_qp_open(bytes, k, 1000000, 512 * 1024 * 1024, &f);
        CHECK(s != XX_QP_OK);
        xx_qp_close(&f);
    }
    CHECK(xx_qp_open(bytes, n, 1000000, 512 * 1024 * 1024, &f) == XX_QP_OK);
    {
        const xx_ms_pdb_portable_stream *table = xx_ms_pdb_portable_get_stream(&f.info, "#~");
        const xx_ms_pdb_portable_stream *heap = xx_ms_pdb_portable_get_stream(&f.info, "#Blob");
        size_t offset = table->offset, blob_offset = heap->offset;
        size_t row = offset + 24 + (size_t)xx_ms_pdb_portable_count_bits(f.info.valid_tables) * 4;
        size_t empty_method = 0;
        while (empty_method < f.method_count && f.methods[empty_method].point_count)
        {
            ++empty_method;
        }
        CHECK(empty_method < f.method_count);
        size_t empty_row = row + f.document_count * 8 + empty_method * 4;
        uint8_t saved[8];
        uint32_t name_index = (uint32_t)bytes[row] | (uint32_t)bytes[row + 1] << 8;
        size_t import_row =
            row + (size_t)f.document_count * 8 + f.method_count * 4 + f.scope_count * 16 + f.variable_count * 6 + f.constant_count * 4;
        CHECK((f.info.heap_sizes & 7) == 0 && f.import_count > 0);
        xx_qp_close(&f);
        bytes[offset + 8] |= 1;
        CHECK(xx_qp_open(bytes, n, 1000000, 512 * 1024 * 1024, &f) == XX_QP_BAD);
        bytes[offset + 8] &= 0xfe;
        memcpy(saved, bytes + row, 8);
        bytes[row] = 0xff;
        bytes[row + 1] = 0xff;
        CHECK(xx_qp_open(bytes, n, 1000000, 512 * 1024 * 1024, &f) == XX_QP_BAD);
        memcpy(bytes + row, saved, 8);
        bytes[row + 2] = 0xff;
        bytes[row + 3] = 0xff;
        CHECK(xx_qp_open(bytes, n, 1000000, 512 * 1024 * 1024, &f) == XX_QP_BAD);
        memcpy(bytes + row, saved, 8);
        {
            uint8_t document[2];
            memcpy(document, bytes + empty_row, 2);
            bytes[empty_row] = 0xff;
            bytes[empty_row + 1] = 0xff;
            CHECK(xx_qp_open(bytes, n, 1000000, 512 * 1024 * 1024, &f) == XX_QP_BAD);
            memcpy(bytes + empty_row, document, 2);
        }
        {
            uint8_t first = bytes[blob_offset + name_index];
            bytes[blob_offset + name_index] = 0xe0;
            CHECK(xx_qp_open(bytes, n, 1000000, 512 * 1024 * 1024, &f) == XX_QP_BAD);
            bytes[blob_offset + name_index] = first;
        }
        memcpy(saved, bytes + import_row, 2);
        bytes[import_row] = 1;
        bytes[import_row + 1] = 0;
        CHECK(xx_qp_open(bytes, n, 1000000, 512 * 1024 * 1024, &f) == XX_QP_BAD);
        memcpy(bytes + import_row, saved, 2);
        {
            xxsym_backend_input in = {0};
            xxsym_module_options options;
            xxsym_backend b;
            xx_io_device *memory = xx_io_mem_open_ro(bytes, n);
            xxsym_module_default_options(&options);
            in.kind = XXSYM_INPUT_DEVICE;
            in.device = memory;
            CHECK(memory && xx_io_seek64(memory, 13, SEEK_SET) == 0 && xxsym_portable_query_open(&in, &options, &b) == XXSYM_OK);
            CHECK(xx_io_tell(memory) == 13);
            b.vtable->close(b.state);
            CHECK(xx_io_tell(memory) == 13);
            xx_io_close(memory);
        }
    }
    {
        xxsym_backend_input in = {0};
        xxsym_module_options options;
        xxsym_backend b;
        bool cancelled = true;
        xxsym_module_default_options(&options);
        in.kind = XXSYM_INPUT_MEMORY;
        in.bytes = bytes;
        in.size = n;
        options.cancel = cancel;
        options.user = &cancelled;
        CHECK(xxsym_portable_query_open(&in, &options, &b) == XXSYM_E_CANCELLED && b.vtable == NULL);
        options.cancel = NULL;
        options.max_records = 1;
        CHECK(xxsym_portable_query_open(&in, &options, &b) == XXSYM_E_LIMIT && b.vtable == NULL);
    }
    xx_mem_free(bytes);
    return 0;
}
static int pe_tests(const char *path)
{
    xx_io_device *device = xx_io_file_open(path, "rb");
    uint8_t *bytes;
    size_t size;
    xx_qp_pe pe;
    uint32_t *lengths;
    size_t count;
    xxsym_module_options options;
    xxsym_backend_input input = {0};
    xxsym_backend b;
    const xx_qp_file *f;
    CHECK(device != NULL);
    size = (size_t)xx_io_total_size(device);
    bytes = (uint8_t *)xx_mem_alloc(size);
    CHECK(bytes && xx_io_read_at(device, 0, bytes, size));
    xx_io_close(device);
    CHECK(xx_qp_pe_open(bytes, size, &pe) == XX_QP_OK);
    CHECK(xx_qp_pe_method_sizes(&pe, 1000000, &lengths, &count) == XX_QP_OK);
    xxsym_module_default_options(&options);
    input.kind = XXSYM_INPUT_MEMORY;
    input.bytes = bytes;
    input.size = size;
    input.path = path;
    CHECK(xxsym_portable_query_open(&input, &options, &b) == XXSYM_OK);
    CHECK(xxsym_portable_metadata(&b, &f) == XXSYM_OK && f->method_def_count == count);
    CHECK(xx_qp_pe_match(&pe, f) == XX_QP_OK);
    pe.stamp ^= 1;
    CHECK(xx_qp_pe_match(&pe, f) == XX_QP_BAD);
    pe.stamp ^= 1;
    pe.guid[0] ^= 1;
    CHECK(xx_qp_pe_match(&pe, f) == XX_QP_BAD);
    pe.guid[0] ^= 1;
    pe.age = 2;
    CHECK(xx_qp_pe_match(&pe, f) == XX_QP_BAD);
    pe.age = 1;
    for (size_t i = 0; i < count; ++i)
    {
        xxsym_il_sequence_point point;
        CHECK(b.vtable->il_line(b.state, (uint32_t)i + 0x06000001u, lengths[i], &point) == XXSYM_E_NOT_FOUND);
        if (f->methods[i].point_count)
        {
            CHECK(b.vtable->il_line(b.state, (uint32_t)i + 0x06000001u, lengths[i] - 1, &point) == XXSYM_OK &&
                  point.end_il_offset == lengths[i]);
        }
    }
    b.vtable->close(b.state);
    xx_mem_free(lengths);
    if (pe.has_embedded)
    {
        uint8_t *pdb;
        size_t n;
        CHECK(xx_qp_pe_inflate(&pe, 1, &pdb, &n) == XX_QP_LIMIT);
        CHECK(xx_qp_pe_inflate(&pe, 512 * 1024 * 1024, &pdb, &n) == XX_QP_OK);
        xx_mem_free(pdb);
        bytes[(size_t)(pe.embedded.data - bytes) + 8] ^= 0xff;
        CHECK(xx_qp_pe_inflate(&pe, 512 * 1024 * 1024, &pdb, &n) == XX_QP_BAD);
    }
    xx_mem_free(bytes);
    return 0;
}
/* Small metadata roots keep review cases independent of compiler output. */
typedef struct review_pdb
{
    uint8_t bytes[4096], rows[2048], blobs[512], guids[64];
    size_t size, row_size, blob_size, guid_size;
    uint32_t counts[8];
    bool omit_heaps;
} review_pdb;
static void put16(uint8_t *p, uint16_t value)
{
    p[0] = (uint8_t)value;
    p[1] = (uint8_t)(value >> 8);
}
static void put32(uint8_t *p, uint32_t value)
{
    put16(p, (uint16_t)value);
    put16(p + 2, (uint16_t)(value >> 16));
}
static void put64(uint8_t *p, uint64_t value)
{
    put32(p, (uint32_t)value);
    put32(p + 4, (uint32_t)(value >> 32));
}
static void review_init(review_pdb *p)
{
    memset(p, 0, sizeof(*p));
    p->blob_size = 1;
    p->counts[1] = 4;
    p->row_size = 16;
}
static uint16_t review_blob(review_pdb *p, const uint8_t *data, size_t size)
{
    uint16_t index = (uint16_t)p->blob_size;
    p->blobs[p->blob_size++] = (uint8_t)size;
    if (size)
    {
        memcpy(p->blobs + p->blob_size, data, size);
        p->blob_size += size;
    }
    return index;
}
static void review_row(review_pdb *p, unsigned table, const uint8_t *data, size_t size)
{
    ++p->counts[table];
    memcpy(p->rows + p->row_size, data, size);
    p->row_size += size;
}
static void review_finish(review_pdb *p)
{
    const char *names[] = {"#Pdb", "#~", "#Blob", "#Strings", "#GUID"};
    const uint8_t strings[] = {0, 'v', 0, 'c', 0};
    uint8_t pdb[64] = {0}, tables[2200] = {0};
    const uint8_t *data[] = {pdb, tables, p->blobs, strings, p->guids};
    size_t sizes[] = {56, 24, p->blob_size, sizeof(strings), p->guid_size};
    size_t header = 24, offset;
    unsigned streams = p->omit_heaps ? 2 : 5;
    uint64_t valid = 0;
    /* Module, TypeRef, TypeDef, MethodDef, StandAloneSig, TypeSpec. */
    const unsigned external[] = {0, 1, 2, 6, 17, 27};
    uint64_t referenced = 0;
    for (unsigned i = 0; i < 6; ++i)
    {
        referenced |= UINT64_C(1) << external[i];
        put32(pdb + 32 + i * 4, i == 0 || i == 4 ? 1 : 4);
    }
    put64(pdb + 24, referenced);
    tables[4] = 2;
    tables[7] = 1;
    for (unsigned i = 0; i < 8; ++i)
    {
        if (p->counts[i])
        {
            valid |= UINT64_C(1) << (48 + i);
            put32(tables + sizes[1], p->counts[i]);
            sizes[1] += 4;
        }
    }
    put64(tables + 8, valid);
    put64(tables + 16, valid & ((UINT64_C(1) << 50) | (UINT64_C(1) << 54) | (UINT64_C(1) << 55)));
    memcpy(tables + sizes[1], p->rows, p->row_size);
    sizes[1] += p->row_size;
    memset(p->bytes, 0, sizeof(p->bytes));
    memcpy(p->bytes, "BSJB", 4);
    put16(p->bytes + 4, 1);
    put16(p->bytes + 6, 1);
    put32(p->bytes + 12, 4);
    memcpy(p->bytes + 16, "v4", 2);
    put16(p->bytes + 22, (uint16_t)streams);
    offset = header;
    for (unsigned i = 0; i < streams; ++i)
    {
        offset += 8 + ((strlen(names[i]) + 4) & ~(size_t)3);
    }
    for (unsigned i = 0; i < streams; ++i)
    {
        put32(p->bytes + header, (uint32_t)offset);
        put32(p->bytes + header + 4, (uint32_t)sizes[i]);
        strcpy((char *)p->bytes + header + 8, names[i]);
        header += 8 + ((strlen(names[i]) + 4) & ~(size_t)3);
        memcpy(p->bytes + offset, data[i], sizes[i]);
        offset += sizes[i];
    }
    p->size = offset;
}
static void review_scope(review_pdb *p, uint16_t variable, uint16_t constant)
{
    uint8_t row[16] = {0};
    put16(row, 1);
    put16(row + 4, variable);
    put16(row + 6, constant);
    put32(row + 12, 1);
    review_row(p, 2, row, sizeof(row));
}
static void review_document(review_pdb *p)
{
    uint8_t name[] = {'/'};
    uint16_t index = review_blob(p, name, sizeof(name));
    memmove(p->rows + 8, p->rows, p->row_size);
    memset(p->rows, 0, 8);
    put16(p->rows, index);
    p->row_size += 8;
    p->counts[0] = 1;
}
static int review_save(review_pdb *p, const char *folder, const char *name)
{
    char path[4096];
    FILE *file;
    review_finish(p);
    CHECK(snprintf(path, sizeof(path), "%s/%s", folder, name) > 0);
    file = fopen(path, "wb");
    CHECK(file != NULL);
    CHECK(fwrite(p->bytes, 1, p->size, file) == p->size);
    CHECK(fclose(file) == 0);
    return 0;
}
static int review_export(const char *folder)
{
    review_pdb p;
    uint8_t row[4] = {0};
    const uint8_t signature[] = {1};
    const uint8_t variable[6] = {0, 0, 0, 0, 1, 0};
    review_init(&p);
    put16(p.rows + 2, review_blob(&p, signature, sizeof(signature)));
    CHECK(review_save(&p, folder, "signature-only.invalid") == 0);
    review_document(&p);
    put16(p.rows + 8, 1);
    put16(p.rows + 10, 0);
    CHECK(review_save(&p, folder, "empty-sequence-known-document.pdb") == 0);
    review_init(&p);
    p.omit_heaps = true;
    CHECK(review_save(&p, folder, "omitted-heaps.pdb") == 0);
    review_init(&p);
    review_scope(&p, 2, 1);
    review_row(&p, 3, variable, sizeof(variable));
    review_row(&p, 3, variable, sizeof(variable));
    CHECK(review_save(&p, folder, "unreferenced-local.pdb") == 0);
    review_init(&p);
    put16(row, 1);
    put16(row + 2, 1);
    review_row(&p, 6, row, sizeof(row));
    CHECK(review_save(&p, folder, "self-state-machine.pdb") == 0);
    review_init(&p);
    put16(row, 2);
    put16(row + 2, 1);
    review_row(&p, 6, row, sizeof(row));
    put16(row, 3);
    put16(row + 2, 2);
    review_row(&p, 6, row, sizeof(row));
    CHECK(review_save(&p, folder, "chained-state-machine.pdb") == 0);
    return 0;
}
static void review_constant(review_pdb *p, const uint8_t *signature, size_t size)
{
    uint8_t row[4] = {3, 0, 0, 0};
    put16(row + 2, review_blob(p, signature, size));
    review_scope(p, 1, 1);
    review_row(p, 4, row, sizeof(row));
}
static void review_custom(review_pdb *p, unsigned kind, const uint8_t *data, size_t size)
{
    static const uint8_t kinds[][16] = {{0xc5, 0x2a, 0xfd, 0x54, 0x25, 0xe9, 0x1a, 0x40, 0x9c, 0x2a, 0xf9, 0x4f, 0x17, 0x10, 0x72, 0xf8},
                                        {0x1e, 0xa6, 0xa9, 0x6d, 0xc7, 0xf8, 0x74, 0x48, 0xbe, 0x62, 0x68, 0xbc, 0x56, 0x30, 0xdf, 0x71},
                                        {0x1b, 0x57, 0x8a, 0x0e, 0x26, 0x69, 0x6e, 0x46, 0xb4, 0xad, 0x8a, 0xb0, 0x46, 0x11, 0xf5, 0xfe}};
    uint8_t row[6] = {32, 0, 1, 0, 0, 0};
    memcpy(p->guids, kinds[kind], 16);
    p->guid_size = 16;
    put16(row + 4, review_blob(p, data, size));
    review_row(p, 7, row, sizeof(row));
}
static xx_qp_status review_open(review_pdb *p, size_t limit, xx_qp_file *f)
{
    review_finish(p);
    return xx_qp_open(p->bytes, p->size, limit, 1024 * 1024, f);
}
static void review_pe(xx_qp_pe *pe, uint8_t bytes[1024])
{
    memset(bytes, 0, 1024);
    memset(pe, 0, sizeof(*pe));
    pe->bytes = bytes;
    pe->size = 1024;
    pe->headers_size = 1024;
    pe->cli_rva = 32;
    put32(bytes + 40, 128);
    put32(bytes + 44, 512);
    memcpy(bytes + 128, "BSJB", 4);
    put32(bytes + 140, 4);
    put16(bytes + 150, 1);
    put32(bytes + 152, 64);
    put32(bytes + 156, 256);
    memcpy(bytes + 160, "#~", 3);
    bytes[196] = 2;
    put64(bytes + 200, UINT64_C(1) << 6);
    put32(bytes + 216, 1);
    put32(bytes + 220, 768);
    put16(bytes + 768, 0x3003);
    put32(bytes + 772, 1);
}
static int review_cases(bool before)
{
    review_pdb p;
    xx_qp_file f;
    xx_qp_status result;
    const uint8_t array[] = {0x1d, 0x08};
    const uint8_t float_enum[] = {0x0c, 0, 0, 0, 0, 4};
    const uint8_t signature[] = {1};
    const uint8_t empty_async[] = {0, 0, 0, 0};
    uint8_t pe_bytes[1024];
    xx_qp_pe pe;
    uint32_t *lengths;
    size_t count;
    review_init(&p);
    review_constant(&p, array, sizeof(array));
    result = review_open(&p, 1000, &f);
    printf("REVIEW_1_ARRAY: %d\n", (int)result);
    if (!before)
    {
        CHECK(result == XX_QP_OK);
    }
    xx_qp_close(&f);
    review_init(&p);
    review_constant(&p, float_enum, sizeof(float_enum));
    result = review_open(&p, 1000, &f);
    printf("REVIEW_1_FLOAT_ENUM: open=%d\n", (int)result);
    if (!before)
    {
        CHECK(result == XX_QP_OK && f.constants[0].value_status == XX_QP_BAD && !f.constants[0].value.data);
    }
    xx_qp_close(&f);
    if (!before)
    {
        const uint8_t signatures[][12] = {{0x15, 0x12, 4, 1, 8}, {0x14, 8, 2, 0, 0}, {0x0f, 8}, {0x1b, 0, 0, 1},   {0x18, 0, 0, 0, 0},
                                          {0x19, 0, 0, 0, 0},    {0x13, 0},          {0x1e, 0}, {0x1f, 4, 0x1d, 8}};
        const size_t sizes[] = {5, 5, 2, 4, 5, 5, 2, 2, 4};
        for (size_t i = 0; i < sizeof(sizes) / sizeof(sizes[0]); ++i)
        {
            review_init(&p);
            review_constant(&p, signatures[i], sizes[i]);
            CHECK(review_open(&p, 1000, &f) == XX_QP_OK && f.constants[0].value_status == XX_QP_OK);
            xx_qp_close(&f);
        }
        const uint8_t unknown[] = {0x7f};
        review_init(&p);
        review_constant(&p, unknown, sizeof(unknown));
        CHECK(review_open(&p, 1000, &f) == XX_QP_OK && f.constants[0].value_status == XX_QP_BAD);
        xx_qp_close(&f);
        xxsym_backend_input input = {0};
        xxsym_module_options options;
        xxsym_backend backend;
        xxsym_il_method_info method;
        xxsym_module_default_options(&options);
        input.kind = XXSYM_INPUT_MEMORY;
        input.bytes = p.bytes;
        input.size = p.size;
        CHECK(xxsym_portable_query_open(&input, &options, &backend) == XXSYM_OK);
        CHECK(backend.vtable->il_method(backend.state, 0x06000001, &method) == XXSYM_OK);
        CHECK(method.scope_count == 1 && method.scopes[0].variables[0].locations.items[0].location.kind == XXSYM_LOC_UNAVAILABLE);
        CHECK(backend.vtable->il_line(NULL, 0x06000001, 0, NULL) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(backend.vtable->il_line(backend.state, 0x06000001, 0, NULL) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(backend.vtable->il_method(NULL, 0x06000001, &method) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(backend.vtable->il_method(backend.state, 0x06000001, NULL) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(backend.vtable->il_sequences(NULL, 0x06000001, count_point, NULL) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(backend.vtable->il_sequences(backend.state, 0x06000001, NULL, NULL) == XXSYM_E_INVALID_ARGUMENT);
        backend.vtable->close(backend.state);
    }
    review_init(&p);
    put16(p.rows + 2, review_blob(&p, signature, sizeof(signature)));
    result = review_open(&p, 1000, &f);
    printf("REVIEW_2_LOCAL_SIG_ONLY: %d\n", (int)result);
    if (!before)
    {
        CHECK(result == XX_QP_BAD);
    }
    xx_qp_close(&f);
    review_init(&p);
    p.counts[1] = 0;
    p.row_size = 0;
    result = review_open(&p, 1000, &f);
    printf("REVIEW_3_EMPTY_MDI: %d\n", (int)result);
    if (!before)
    {
        CHECK(result == XX_QP_OK);
    }
    xx_qp_close(&f);
    review_pe(&pe, pe_bytes);
    put32(pe_bytes + 140, 0xfffffff4u);
    CHECK(xx_qp_pe_method_sizes(&pe, 1000, &lengths, &count) == XX_QP_BAD);
    review_pe(&pe, pe_bytes);
    put64(pe_bytes + 200, (UINT64_C(1) << 2) | (UINT64_C(1) << 6));
    put32(pe_bytes + 216, 0x10000001u);
    put32(pe_bytes + 220, 1);
    CHECK(xx_qp_pe_method_sizes(&pe, 1000, &lengths, &count) == XX_QP_BAD);
    review_pe(&pe, pe_bytes);
    put32(pe_bytes + 772, 0xfffffff8u);
    result = xx_qp_pe_method_sizes(&pe, 1000, &lengths, &count);
    printf("REVIEW_4_FAT_OVERFLOW: %d SIZE_MAX=%" PRIuMAX "\n", (int)result, (uintmax_t)SIZE_MAX);
    if (!before)
    {
        CHECK(result == XX_QP_BAD);
    }
    xx_mem_free(lengths);
    review_init(&p);
    p.counts[1] = 0;
    p.row_size = 0;
    {
        const uint8_t definitions[] = {1, 0, 1, 0, 1, 0, 1, 0, 1, 0, 1, 0};
        uint8_t row[4] = {0};
        put16(row + 2, review_blob(&p, definitions, sizeof(definitions)));
        review_row(&p, 5, row, sizeof(row));
    }
    result = review_open(&p, 5, &f);
    printf("REVIEW_5_IMPORT_LIMIT: %d\n", (int)result);
    if (!before)
    {
        CHECK(result == XX_QP_LIMIT);
    }
    xx_qp_close(&f);
    review_pe(&pe, pe_bytes);
    put32(pe_bytes + 216, 0x01000000u);
    result = xx_qp_pe_method_sizes(&pe, 0x02000000u, &lengths, &count);
    printf("REVIEW_5_METHOD_RID: %d\n", (int)result);
    if (!before)
    {
        CHECK(result == XX_QP_BAD);
    }
    review_init(&p);
    review_document(&p);
    {
        const uint8_t negative[] = {0xff, 0xff, 0xff, 0xff};
        review_custom(&p, 2, negative, sizeof(negative));
        p.rows[p.row_size - 6] = 54;
    }
    result = review_open(&p, 1000, &f);
    printf("REVIEW_5_NEGATIVE_SOURCE: %d\n", (int)result);
    if (!before)
    {
        CHECK(result == XX_QP_BAD);
    }
    xx_qp_close(&f);
    review_init(&p);
    review_custom(&p, 0, empty_async, sizeof(empty_async));
    review_custom(&p, 0, empty_async, sizeof(empty_async));
    result = review_open(&p, 1000, &f);
    printf("REVIEW_6_DUPLICATE_EMPTY_ASYNC: %d\n", (int)result);
    if (!before)
    {
        CHECK(result == XX_QP_BAD);
    }
    xx_qp_close(&f);
    review_init(&p);
    review_custom(&p, 1, NULL, 0);
    review_custom(&p, 1, NULL, 0);
    result = review_open(&p, 1000, &f);
    printf("REVIEW_6_DUPLICATE_EMPTY_HOISTED: %d\n", (int)result);
    if (!before)
    {
        CHECK(result == XX_QP_BAD);
    }
    xx_qp_close(&f);
    review_init(&p);
    review_scope(&p, 2, 1);
    {
        const uint8_t variable[6] = {0, 0, 0, 0, 1, 0};
        review_row(&p, 3, variable, sizeof(variable));
        review_row(&p, 3, variable, sizeof(variable));
    }
    result = review_open(&p, 1000, &f);
    printf("REVIEW_7_ORPHAN_VARIABLE: %d\n", (int)result);
    xx_qp_close(&f);
    review_init(&p);
    p.omit_heaps = true;
    result = review_open(&p, 1000, &f);
    printf("REVIEW_7_OMITTED_HEAPS: %d\n", (int)result);
    if (!before)
    {
        CHECK(result == XX_QP_OK);
    }
    xx_qp_close(&f);
    {
        xxsym_backend_input input = {0};
        xxsym_module_options options;
        xxsym_backend backend;
        xxsym_module_default_options(&options);
        input.kind = XXSYM_INPUT_FILE;
        xxsym_status status = xxsym_portable_query_open(&input, &options, &backend);
        printf("REVIEW_8_NULL_FILE: %d\n", (int)status);
        if (!before)
        {
            CHECK(status == XXSYM_E_INVALID_ARGUMENT && !backend.state && !backend.vtable);
        }
    }
    return 0;
}
static int extended_paths(const char *folder)
{
    char pdb[4096];
    char pe[4096];
    size_t i;
    xxsym_backend_input input = {0};
    xxsym_module_options options;
    xxsym_backend backend;
    CHECK(snprintf(pe, sizeof(pe), "%slane_n/portable-debug.dll", folder) > 0);
    CHECK(snprintf(pdb, sizeof(pdb), "\\\\?\\%slane_n/portable-debug.pdb", folder) > 0);
    for (i = 0; pdb[i]; ++i)
    {
        if (pdb[i] == '/')
        {
            pdb[i] = '\\';
        }
    }
    xxsym_module_default_options(&options);
    input.kind = XXSYM_INPUT_FILE;
    input.path = pdb;
    CHECK(xxsym_portable_query_open(&input, &options, &backend) == XXSYM_OK);
    backend.vtable->close(backend.state);
    input.path = pe;
    options.debug_path = pdb;
    CHECK(xxsym_portable_query_open(&input, &options, &backend) == XXSYM_OK);
    backend.vtable->close(backend.state);
    return 0;
}
int main(int argc, char **argv)
{
    char folder[4096], path[4096];
    const char *files[] = {"portable-debug.pdb",     "portable-release.pdb",
                           "portable-debug.dll",     "portable-release.dll",
                           "embedded-debug.dll",     "embedded-release.dll",
                           "edge-debug.pdb",         "edge-release.pdb",
                           "edge-debug.dll",         "edge-release.dll",
                           "empty-methods.pdb",      "empty-mdi.pdb",
                           "empty-mdi.dll",          "empty-sequence-known-document.pdb",
                           "omitted-heaps.pdb",      "unreferenced-local.pdb",
                           "self-state-machine.pdb", "chained-state-machine.pdb"};
    size_t methods = 0, points = 0, scopes = 0, variables = 0, constants = 0;
    if (argc == 3 && !strcmp(argv[1], "--dump-public"))
    {
        return dump_public(argv[2]);
    }
    if (argc == 3 && !strcmp(argv[1], "--dump"))
    {
        return dump(argv[2]);
    }
    if (argc == 3 && !strcmp(argv[1], "--review-export"))
    {
        return review_export(argv[2]);
    }
    if (argc == 2 && !strcmp(argv[1], "--review-before"))
    {
        return review_cases(true);
    }
    CHECK(review_cases(false) == 0);
    strcpy(folder, __FILE__);
    {
        char *last = NULL;
        for (char *p = folder; *p; ++p)
        {
            if (*p == '/' || *p == '\\')
            {
                last = p;
            }
        }
        CHECK(last != NULL);
        last[1] = 0;
    }
    CHECK(extended_paths(folder) == 0);
    for (size_t i = 0; i < sizeof(files) / sizeof(files[0]); ++i)
    {
        CHECK(snprintf(path, sizeof(path), "%slane_n/%s", folder, files[i]) > 0);
        CHECK(exercise(path, &methods, &points, &scopes, &variables, &constants) == 0);
    }
    snprintf(path, sizeof(path), "%slane_n/portable-debug.pdb", folder);
    CHECK(malformed(path) == 0);
    snprintf(path, sizeof(path), "%slane_n/portable-debug.dll", folder);
    CHECK(pe_tests(path) == 0);
    snprintf(path, sizeof(path), "%slane_n/embedded-debug.dll", folder);
    CHECK(pe_tests(path) == 0);
    snprintf(path, sizeof(path), "%slane_n/empty-mdi.dll", folder);
    CHECK(pe_tests(path) == 0);
    {
        /* Corpus PDBs on the development machine; skipped where the corpus is absent. */
        const char *corpus[] = {"F:/ownCloud_build/CPDBRipper/samples/portable_testwindow_interfaces.pdb",
                                "F:/ownCloud_build/CPDBRipper/samples/portable_projfs.pdb"};
        size_t corpus_used = 0;
        size_t j;
        for (j = 0; j < sizeof(corpus) / sizeof(corpus[0]); ++j)
        {
            FILE *probe = fopen(corpus[j], "rb");
            if (!probe)
            {
                printf("note: corpus file not found, skipped: %s\n", corpus[j]);
                continue;
            }
            fclose(probe);
            CHECK(exercise(corpus[j], &methods, &points, &scopes, &variables, &constants) == 0);
            ++corpus_used;
        }
        printf("LANE_N_OK: %zu inputs; %zu methods; %zu sequence points; %zu scopes; %zu locals; %zu constants; "
               "review/malformed/limits/callback/rebase checks passed\n",
               sizeof(files) / sizeof(files[0]) + corpus_used, methods, points, scopes, variables, constants);
    }
    return 0;
}
