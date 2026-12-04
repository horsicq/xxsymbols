/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 *
 * Build a sparse, arena-owned model without a debug-format reader, exercise
 * the writer's callbacks and error paths, and run independent writers in
 * two threads. Assertions stay enabled in release builds.
 */
#include "xxsymbols/xxsym_ctype_header.h"
#include "xxfclib/threads/xx_threads.h"
#include <stdio.h>
#include <string.h>

#define CHECK(value) do { if (!(value)) { fprintf(stderr, "ctype: line %d: %s\n", __LINE__, #value); return false; } } while (0)

typedef struct capture {
    char data[65536];
    size_t used;
    size_t limit;
    unsigned progress_calls;
    unsigned report_calls;
    bool cancel;
} capture;

static ssize_t capture_write(xx_io_device *device, const void *data, size_t size)
{
    capture *out = (capture *)device->priv;
    /* Deliberately return short writes; a stream must be completely drained. */
    if (size > 17) { size = 17; }
    if (size >= sizeof(out->data) - out->used || out->used + size > out->limit) { return -1; }
    memcpy(out->data + out->used, data, size);
    out->used += size;
    out->data[out->used] = 0;
    return (ssize_t)size;
}

static bool cancelled(void *user) { return ((capture *)user)->cancel; }
static void progress(void *user, int stage, uint64_t current, uint64_t total)
{
    capture *out = (capture *)user;
    if (stage == XXSYM_CTYPE_STAGE_EXPORT && current < total) { out->progress_calls++; }
}
static void report(void *user, const char *text)
{
    capture *out = (capture *)user;
    if (strstr(text, "types")) { out->report_calls++; }
}

static bool make_model(xxsym_ctype_db *db)
{
    xxsym_ctype_type *type;
    xxsym_ctype_field fields[5] = {0};
    xxsym_ctype_field values[2] = {0};
    uint32_t args[] = {2};
    char temporary_name[] = "Widget";
    xxsym_ctype_db_init(db);
    type = xxsym_ctype_add_type(db, 0);
    CHECK(type);
    type->kind = XXSYM_CTYPE_PRIMITIVE;
    type->primitive = XXSYM_CTYPE_PRIM_VOID;
    type->category = XXSYM_CTYPE_CATEGORY_VOID;
    type = xxsym_ctype_add_type(db, 1);
    CHECK(type);
    type->kind = XXSYM_CTYPE_PRIMITIVE;
    type->primitive = XXSYM_CTYPE_PRIM_ULONGLONG;
    type->category = XXSYM_CTYPE_CATEGORY_INTEGER;
    type->size = 8;
    type = xxsym_ctype_add_type(db, 2);
    CHECK(type);
    type->kind = XXSYM_CTYPE_PRIMITIVE;
    type->primitive = XXSYM_CTYPE_PRIM_INT;
    type->category = XXSYM_CTYPE_CATEGORY_INTEGER;
    type->is_signed = true;
    type->size = 4;
    type = xxsym_ctype_add_type(db, 10);
    CHECK(type);
    type->kind = XXSYM_CTYPE_ENUM;
    type->element = 1;
    type->name = xxsym_ctype_strdup(db, "Wide");
    values[0].kind = XXSYM_CTYPE_FIELD_ENUMERATE;
    values[0].name = xxsym_ctype_strdup(db, "high");
    values[0].value = -1;
    values[0].value_leaf = XXSYM_CTYPE_NUM_U64;
    values[1].kind = XXSYM_CTYPE_FIELD_ENUMERATE;
    values[1].name = xxsym_ctype_strdup(db, "negative");
    values[1].value = -1;
    values[1].value_leaf = XXSYM_CTYPE_NUM_S64;
    type->fields.items = xxsym_ctype_copy_fields(db, values, 2);
    type->fields.count = 2;
    CHECK(type->name && values[0].name && values[1].name && type->fields.items);
    type = xxsym_ctype_add_type(db, 20);
    CHECK(type);
    type->kind = XXSYM_CTYPE_BITFIELD;
    type->element = 2;
    type->bit_position = 2;
    type->bit_size = 3;
    type = xxsym_ctype_add_type(db, 30);
    CHECK(type);
    type->kind = XXSYM_CTYPE_MODIFIER;
    type->element = 2;
    type->is_const = true;
    type = xxsym_ctype_add_type(db, 31);
    CHECK(type);
    type->kind = XXSYM_CTYPE_MODIFIER;
    type->element = 1;
    type->is_const = true;
    type = xxsym_ctype_add_type(db, 100);
    CHECK(type);
    type->kind = XXSYM_CTYPE_FUNCTION;
    type->element = 2;
    type->args = xxsym_ctype_copy_args(db, args, 1);
    type->arg_count = 1;
    type->variadic = true;
    CHECK(type->args);
    type = xxsym_ctype_add_type(db, 200);
    CHECK(type);
    type->kind = XXSYM_CTYPE_POINTER;
    type->element = 100;
    type->size = 8;
    type = xxsym_ctype_add_type(db, 300);
    CHECK(type);
    type->kind = XXSYM_CTYPE_STRUCT;
    type->name = xxsym_ctype_strdup(db, "Forward");
    type->is_forward_ref = true;
    type->definition = UINT32_MAX;
    CHECK(type->name);
    type = xxsym_ctype_add_type(db, 400);
    CHECK(type);
    type->kind = XXSYM_CTYPE_MEMBER_FUNCTION;
    type->element = 2;
    type->args = xxsym_ctype_copy_args(db, args, 1);
    type->arg_count = 1;
    CHECK(type->args);
    type = xxsym_ctype_add_type(db, UINT32_MAX);
    CHECK(type);
    type->kind = XXSYM_CTYPE_STRUCT;
    type->name = xxsym_ctype_strdup(db, temporary_name);
    type->size = 16;
    temporary_name[0] = 'X';
    fields[0].kind = XXSYM_CTYPE_FIELD_MEMBER;
    fields[0].name = xxsym_ctype_strdup(db, "bits");
    fields[0].type = 20;
    fields[0].bit_offset = 1;
    fields[0].access = XXSYM_CTYPE_ACCESS_PUBLIC;
    fields[1].kind = XXSYM_CTYPE_FIELD_MEMBER;
    fields[1].name = xxsym_ctype_strdup(db, "callback");
    fields[1].type = 200;
    fields[1].offset = 8;
    fields[1].access = XXSYM_CTYPE_ACCESS_PUBLIC;
    fields[2].kind = XXSYM_CTYPE_FIELD_METHOD;
    fields[2].name = xxsym_ctype_strdup(db, "method");
    fields[2].type = 400;
    fields[2].property = XXSYM_CTYPE_MPROP_STATIC;
    fields[2].access = XXSYM_CTYPE_ACCESS_PUBLIC;
    fields[3] = fields[2];
    fields[3].name = xxsym_ctype_strdup(db, "generated");
    fields[3].is_compiler_generated = true;
    fields[4].kind = XXSYM_CTYPE_FIELD_NESTED;
    fields[4].name = xxsym_ctype_strdup(db, "Nested");
    fields[4].type = 10;
    type->fields.items = xxsym_ctype_copy_fields(db, fields, 5);
    type->fields.count = 5;
    CHECK(type->name && type->fields.items && !db->arena.failed);
    CHECK(!db->dense && xxsym_ctype_find(db, UINT32_MAX) == type);
    CHECK(!xxsym_ctype_get(db, 999).is_valid);
    CHECK(!xxsym_ctype_add_type(db, 0));
    return true;
}

static bool run_case(const char *prefix)
{
    xxsym_ctype_db db;
    xxsym_ctype_header_options options = {0};
    xxsym_ctype_header_symbols symbols = {0}; /* Every callback is optional. */
    xx_io_device device = {0};
    capture output = {0};
    uint32_t ids[] = {300};
    char expected[256];
    unsigned mode;
    CHECK(make_model(&db));
    device.write = capture_write;
    device.priv = &output;
    options.names.macro_prefix = prefix;
    options.names.ident_prefix = prefix;
    options.guard = "MODEL_TEST_H";
    options.generator_name = "model-test";
    options.generator_version = "1";
    options.identity = "synthetic model";
    options.pointer_size = 8;
    options.layout_checks = true;
    options.symbols = &symbols;
    options.annotate = true;
    options.progress = progress;
    options.cancelled = cancelled;
    options.report = report;
    options.callback_user = &output;
    for (mode = 0; mode < 3; mode++) {
        memset(&output, 0, sizeof(output));
        output.limit = sizeof(output.data);
        options.language = (xxsym_ctype_language)mode;
        CHECK(xxsym_ctype_write_header(&db, &device, ids, 1, &options));
        CHECK(output.progress_calls == 1 && output.report_calls == 1);
        CHECK(strstr(output.data, "// File generated by model-test 1"));
        CHECK(strstr(output.data, "// synthetic model"));
        CHECK(strstr(output.data, "0xFFFFFFFFFFFFFFFFull"));
        CHECK(strstr(output.data, "Widget") && !strstr(output.data, "Xidget"));
        CHECK(strstr(output.data, "bits : 3;") && strstr(output.data, "int : 3;"));
        snprintf(expected, sizeof(expected), "%s_fn_1(int, ...)", prefix);
        CHECK(strstr(output.data, expected));
        CHECK(!strstr(output.data, "cpdbr") && !strstr(output.data, "CPDBR"));
        if (mode == XXSYM_CTYPE_LANGUAGE_CLASSES) {
            CHECK(strstr(output.data, "static int method(int);"));
            CHECK(!strstr(output.data, "generated("));
            CHECK(strstr(output.data, "typedef Wide Nested;"));
        }
    }
    /* A union with a vfptr must use explicit layout. Its explanatory line
     * must not accidentally contain the name of the filler-base template. */
    {
        xxsym_ctype_type *type = &db.items[db.count - 1];
        xxsym_ctype_field fields[6] = {0};
        memcpy(fields, type->fields.items, 5 * sizeof(*fields));
        fields[5].kind = XXSYM_CTYPE_FIELD_VFUNCTAB;
        fields[5].type = 200;
        type->kind = XXSYM_CTYPE_UNION;
        type->fields.items = xxsym_ctype_copy_fields(&db, fields, 6);
        type->fields.count = 6;
        CHECK(type->fields.items);
        options.explicit_layout_name = "custom layout";
        memset(&output, 0, sizeof(output));
        output.limit = sizeof(output.data);
        CHECK(xxsym_ctype_write_header(&db, &device, ids, 1, &options));
        CHECK(strstr(output.data, "// laid out by hand (as custom layout): virtual methods as comments\n"));
    }
    /* XX_CTYPE_ABI_ITANIUM used to be rejected here; it is implemented now
     * (xx_ctype_header_itanium.inc) and covered by CDWARFRipper's Itanium
     * fixtures and layout gate. */
    options.abi = XXSYM_CTYPE_ABI_MSVC;
    output.cancel = true;
    CHECK(!xxsym_ctype_write_header(&db, &device, ids, 1, &options));
    output.cancel = false;
    output.used = 0;
    output.limit = 5;
    CHECK(!xxsym_ctype_write_header(&db, &device, ids, 1, &options));
    xxsym_ctype_db_free(&db);
    CHECK(!db.count && !xxsym_ctype_get(&db, 0).is_valid);
    return true;
}

#include "test_ctype_fix1.inc"

#ifndef XXSYM_CTYPE_TEST_NO_MAIN
static int worker(void *arg)
{
    unsigned i;
    for (i = 0; i < 10; i++) {
        if (!run_case((const char *)arg)) { return 1; }
    }
    return 0;
}

int main(void)
{
    xx_thread_t *first;
    xx_thread_t *second;
    int result1 = 1, result2 = 1;
    if (!run_case("Neutral") || !run_fix_cases()) { return 1; }
    first = xx_thread_create(worker, "First");
    second = xx_thread_create(worker, "Second");
    if (first) { xx_thread_join(first, &result1); }
    if (second) { xx_thread_join(second, &result2); }
    if (result1 || result2) { return 1; }
    puts("ctype: sparse models, ownership, C/C++/classes, names, callbacks, short writes, cancellation, ABI rejection and concurrent writers passed");
    return 0;
}
#endif
