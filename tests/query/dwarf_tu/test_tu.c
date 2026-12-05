/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_query.h"
#include "xxsymbols/xxsym_dwarf.h"
#include "xxsymbols/xxsym_dwarf_export.h"
#include "../../../../xxfclib/src/formats/executable/dwarf/xx_dwarf_import_private.h"
#include "xxsymbols/xxsym_session.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef XXSYM_TU_OOM
__declspec(dllimport) void oom_test_arm(size_t nth);
__declspec(dllimport) size_t oom_test_count(void);
__declspec(dllimport) size_t oom_test_injected(void);
__declspec(dllimport) ptrdiff_t oom_test_live(void);
#endif
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "TU line %d: %s\n", __LINE__, #x); return 1; } } while (0)
static xxsym_module *module;
static unsigned variables, diagnostics;
static void diag(void *user, bool error, const char *text)
{ (void)user; (void)error; diagnostics++; printf("D\t%s\n", text); }
static bool cancel(void *user) { return ++*(unsigned *)user >= 12; }
static void type_row(const char *function, const char *variable, xxsym_type_id id)
{
    const xxsym_ctype_type *t = NULL;
    size_t i;
    unsigned depth = 0;
    (void)xxsym_module_get_type(module, id, &t);
    while (t && t->definition && depth++ < 32)
        (void)xxsym_module_get_type(module, XXSYM_MAKE_ID(XXSYM_SOURCE_DWARF, t->definition), &t);
    printf("V\t%s\t%s\t%s\t%llu\n", function, variable, t && t->name ? t->name : "?", (unsigned long long)(t ? t->size : 0));
    if (t) for (i = 0; i < t->fields.count; i++) {
        const xxsym_ctype_field *f = &t->fields.items[i];
        if (f->kind == XXSYM_CTYPE_FIELD_MEMBER)
            printf("M\t%s\t%s\t%s\t%lld\n", function, variable, f->name ? f->name : "", (long long)f->offset);
    }
    variables++;
}
static xxsym_status symbol(void *user, const xxsym_symbol_info *s)
{
    (void)user;
    if (s->kind & XXSYM_SYM_FUNCTION) {
        xxsym_func_info f;
        size_t i;
        if (xxsym_module_get_func_by_id(module, s->id, &f)) return XXSYM_E_BAD_FORMAT;
        for (i = 0; i < f.variable_count; i++)
            type_row(s->raw_name, f.variables[i].name, f.variables[i].type_id);
    } else if (s->kind & XXSYM_SYM_DATA) type_row("global", s->raw_name, s->type_id);
    return XXSYM_OK;
}
static int dump(const char *path)
{
    xxsym_module_options o;
    xxsym_status st;
    (void)xxsym_module_default_options(&o);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF);
    st = xxsym_module_open_file(path, &o, &module);
    printf("STATUS\t%d\n", st);
    CHECK(st == XXSYM_OK);
    CHECK(xxsym_module_enum_diagnostics(module, diag, NULL) == XXSYM_OK);
    CHECK(xxsym_module_enum_symbols(module, NULL, symbol, NULL) == XXSYM_OK);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    printf("TU_DUMP: variables=%u diagnostics=%u\n", variables, diagnostics);
    return 0;
}
static int ctype(const char *path)
{
    xx_dwarf *reader = xxsym_dwarf_open_file(path, false, NULL);
    xxsym_dwarf_ctype model;
    size_t i;
    unsigned found = 0;
    CHECK(reader);
    xxsym_dwarf_ctype_init(&model);
    CHECK(xxsym_dwarf_ctype_build(reader, NULL, &model));
    for (i = 0; i < model.db.count; i++) {
        const xxsym_ctype_type *t = &model.db.items[i];
        if (t->name && strstr(t->name, "Shared") && t->size == 32 && t->fields.count >= 4) found++;
    }
    CHECK(found);
    printf("TU_CTYPE: Shared_size=32 complete_definitions=%u unresolved=%u\n", found, (unsigned)model.unresolved_references);
    xxsym_dwarf_ctype_free(&model);
    xx_dwarf_free(reader);
    return 0;
}
static int declarations(const char *path)
{
    xx_dwarf *reader = xxsym_dwarf_open_file(path, false, NULL);
    xxsym_dwarf_export_options_t options;
    char *text;
    size_t size;
    CHECK(reader);
    xxsym_dwarf_export_default_options(&options);
    text = xxsym_dwarf_export_to_string(reader, XXSYM_DWARF_EXPORT_LANG_CPP, &options, NULL, &size);
    CHECK(text && size);
    if (!strstr(text, "Shared arg") || !strstr(text, "OnlyTU only") || !strstr(text, "Color shade") || !strstr(text, "Shared global_a")) {
        fprintf(stderr, "%s\n", text);
        CHECK(false);
    }
    printf("TU_DECLARATIONS: parameters=Shared,OnlyTU,Color globals=Shared members=resolved bytes=%zu\n", size);
    xxsym_free(text);
    xx_dwarf_free(reader);
    return 0;
}
static int failures(const char *path)
{
    xxsym_module_options o;
    unsigned polls = 0;
    (void)xxsym_module_default_options(&o);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF);
    o.max_records = 8;
    CHECK(xxsym_module_open_file(path, &o, &module) == XXSYM_E_LIMIT && !module);
    (void)xxsym_module_default_options(&o);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF);
    o.cancel = cancel; o.user = &polls;
    CHECK(xxsym_module_open_file(path, &o, &module) == XXSYM_E_CANCELLED && !module);
    o.cancel = NULL; o.user = NULL;
    CHECK(xxsym_module_open_file(path, &o, &module) == XXSYM_OK);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
#ifdef XXSYM_TU_OOM
    {
        size_t n, count, injected = 0;
        ptrdiff_t live = oom_test_live();
        oom_test_arm(0);
        CHECK(xxsym_module_open_file(path, &o, &module) == XXSYM_OK);
        count = oom_test_count();
        CHECK(xxsym_module_release(module) == XXSYM_OK);
        for (n = 1; n <= count; n++) {
            xxsym_status st;
            oom_test_arm(n);
            st = xxsym_module_open_file(path, &o, &module);
            if (oom_test_injected()) {
                CHECK(st == XXSYM_E_OUT_OF_MEMORY && !module);
                injected++;
            } else {
                CHECK(st == XXSYM_OK);
                CHECK(xxsym_module_release(module) == XXSYM_OK);
            }
            CHECK(oom_test_live() == live);
            oom_test_arm(0);
            CHECK(xxsym_module_open_file(path, &o, &module) == XXSYM_OK);
            CHECK(xxsym_module_release(module) == XXSYM_OK);
            CHECK(oom_test_live() == live);
        }
        printf("TU_OOM: allocations=%zu injected=%zu retries=%zu leaks=0\n", count, injected, count);
    }
#endif
    printf("TU_FAILURES: record_limit=LIMIT cancel=CANCELLED retry=OK\n");
    return 0;
}
static const xx_dwarf_die *reference(xx_dwarf *r, const xx_dwarf_attribute *a)
{
    if (!a) return NULL;
    if (a->kind == XX_DWARF_VALUE_TYPE_SIGNATURE) return xx_dwarf_resolve_type_signature(r, a->unsigned_value);
    return xx_dwarf_find_die_at_offset(r, a->form == XX_DW_FORM_REF_ADDR ? XX_DWARF_SECTION_INFO : a->section, a->unsigned_value);
}
static const char *name(xx_dwarf *r, const xx_dwarf_die *d)
{
    const xx_dwarf_attribute *a = xx_dwarf_find_die_attribute(r, d, XX_DW_AT_NAME);
    return a && a->string_value ? a->string_value : "?";
}
static int reader_dump(const char *path)
{
    xx_dwarf *r = xxsym_dwarf_open_file(path, false, NULL);
    uint64_t i;
    CHECK(r);
    for (i = 0; i < xx_dwarf_get_number_of_dies(r); i++) {
        const xx_dwarf_die *v = xx_dwarf_get_die(r, i), *t, *p, *child;
        const xx_dwarf_attribute *size, *a;
        unsigned depth = 0;
        const char *function = "global";
        if (v->tag != XX_DW_TAG_VARIABLE && v->tag != XX_DW_TAG_FORMAL_PARAMETER) continue;
        t = reference(r, xx_dwarf_find_die_attribute(r, v, XX_DW_AT_TYPE));
        while (t && (a = xx_dwarf_find_die_attribute(r, t, XX_DW_AT_SIGNATURE)) && depth++ < 64) t = reference(r, a);
        CHECK(t);
        p = xx_dwarf_get_die_parent(r, v);
        while (p && p->tag != XX_DW_TAG_SUBPROGRAM) p = xx_dwarf_get_die_parent(r, p);
        if (p) function = name(r, p);
        size = xx_dwarf_find_die_attribute(r, t, XX_DW_AT_BYTE_SIZE);
        CHECK(size);
        printf("V\t%s\t%s\t%s\t%llu\n", function, name(r, v), name(r, t), (unsigned long long)size->unsigned_value);
        for (child = xx_dwarf_get_die_first_child(r, t); child; child = xx_dwarf_get_die_next_sibling(r, child)) {
            if (child->tag != XX_DW_TAG_MEMBER) continue;
            a = xx_dwarf_find_die_attribute(r, child, XX_DW_AT_DATA_MEMBER_LOCATION);
            CHECK(a);
            printf("M\t%s\t%s\t%s\t%llu\n", function, name(r, v), name(r, child), (unsigned long long)a->unsigned_value);
        }
    }
    xx_dwarf_free(r);
    return 0;
}
static int import_unit(const char *path)
{
    xx_dwarf *src = xxsym_dwarf_open_file(path, false, NULL), *dst;
    xx_dwarf_section_set empty = {0};
    uint64_t i, signature;
    const xx_dwarf_die *target;
    empty.address_size = 8;
    CHECK(src);
    for (i = 0; i < xx_dwarf_get_number_of_units(src); i++)
        if (xx_dwarf_get_unit(src, i)->type_signature) break;
    CHECK(i < xx_dwarf_get_number_of_units(src));
    signature = xx_dwarf_get_unit(src, i)->type_signature;
    dst = xx_dwarf_open_sections(&empty, NULL);
    CHECK(dst);
    CHECK(xx_dwarf_import_unit(dst, src, i, 1, 1000000) == 3);
    CHECK(xx_dwarf_get_number_of_dies(dst) == 0);
    CHECK(xx_dwarf_import_unit(dst, src, i, 1000000, 1) == 3);
    CHECK(xx_dwarf_get_number_of_dies(dst) == 0);
#ifdef XXSYM_TU_OOM
    {
        size_t n, count;
        ptrdiff_t live = oom_test_live();
        oom_test_arm(0);
        CHECK(xx_dwarf_import_unit(dst, src, i, 1000000, 1000000) == 0);
        count = oom_test_count();
        xx_dwarf_free(dst);
        oom_test_arm(0);
        dst = xx_dwarf_open_sections(&empty, NULL);
        CHECK(dst && oom_test_live() == live);
        for (n = 1; n <= count; n++) {
            oom_test_arm(n);
            CHECK(xx_dwarf_import_unit(dst, src, i, 1000000, 1000000) == 1);
            CHECK(oom_test_injected() == 1 && oom_test_live() == live);
            CHECK(xx_dwarf_get_number_of_dies(dst) == 0 && xx_dwarf_get_number_of_units(dst) == 0);
            oom_test_arm(0);
            CHECK(xx_dwarf_import_unit(dst, src, i, 1000000, 1000000) == 0);
            xx_dwarf_free(dst);
            dst = xx_dwarf_open_sections(&empty, NULL);
            CHECK(dst && oom_test_live() == live);
        }
        printf("TU_IMPORT_OOM: failures=%zu retries=%zu unchanged_on_failure=1 leaks=0\n", count, count);
    }
#endif
    CHECK(xx_dwarf_import_unit(dst, src, i, 1000000, 1000000) == 0);
    CHECK(xx_dwarf_get_number_of_units(dst) == 1);
    xx_dwarf_free(src);
    target = xx_dwarf_resolve_type_signature(dst, signature);
    CHECK(target && strcmp(name(dst, target), "?") != 0);
#ifdef XXSYM_TU_OOM
    {
        ptrdiff_t live = oom_test_live();
        uint64_t count = xx_dwarf_get_number_of_dies(dst);
        oom_test_arm(1);
        CHECK(xx_dwarf_imports_to_info(dst, 1000000) == 1);
        CHECK(oom_test_injected() == 1 && oom_test_live() == live);
        CHECK(xx_dwarf_get_number_of_dies(dst) == count && xx_dwarf_get_unit(dst, 0)->section == XX_DWARF_SECTION_TYPES);
        oom_test_arm(0);
        CHECK(xx_dwarf_imports_to_info(dst, 1000000) == 0);
        CHECK(xx_dwarf_get_unit(dst, 0)->section == XX_DWARF_SECTION_INFO);
        CHECK(xx_dwarf_resolve_type_signature(dst, signature));
        printf("TU_FLATTEN_OOM: failures=1 retries=1 unchanged_on_failure=1\n");
    }
#endif
    printf("TU_IMPORT: lifetime=owned duplicate=first record_and_byte_limits=checked\n");
    xx_dwarf_free(dst);
    return 0;
}

static int open_contract(const char *path)
{
    xx_io_device *device = xx_io_file_open(path, "rb");
    unsigned unrelocated;
    CHECK(device);
    for (unrelocated = 0; unrelocated < 2; unrelocated++) {
        xx_dwarf_open_status status = XX_DWARF_OPEN_BAD_FORMAT;
        xx_dwarf *r = unrelocated ? xx_dwarf_open_unrelocated_checked(device, NULL, &status) :
                                   xx_dwarf_open_checked(device, NULL, &status);
#ifdef XXSYM_TU_OOM
        size_t count, n, optional = 0;
        uint64_t units, dies;
        ptrdiff_t live;
#endif
        CHECK(r && status == XX_DWARF_OPEN_OK && xx_dwarf_has_valid_line_table(r));
        CHECK(xx_dwarf_get_number_of_line_rows(r) && xx_dwarf_get_number_of_line_files(r));
#ifdef XXSYM_TU_OOM
        units = xx_dwarf_get_number_of_units(r);
        dies = xx_dwarf_get_number_of_dies(r);
#endif
        xx_dwarf_free(r);
#ifdef XXSYM_TU_OOM
        live = oom_test_live();
        oom_test_arm(0);
        r = unrelocated ? xx_dwarf_open_unrelocated(device, NULL) : xx_dwarf_open(device, NULL);
        CHECK(r);
        count = oom_test_count();
        xx_dwarf_free(r);
        CHECK(oom_test_live() == live);
        for (n = 1; n <= count; n++) {
            oom_test_arm(n);
            r = unrelocated ? xx_dwarf_open_unrelocated(device, NULL) : xx_dwarf_open(device, NULL);
            CHECK(oom_test_injected() == 1);
            /* Ignore failures outside the optional line parser. Some container
             * metadata is best effort and does not affect the reader. */
            if (!r || xx_dwarf_has_valid_line_table(r)) {
                xx_dwarf_free(r);
                CHECK(oom_test_live() == live);
                continue;
            }
            {
                CHECK(!xx_dwarf_has_valid_line_table(r));
                CHECK(!xx_dwarf_get_number_of_line_rows(r) && !xx_dwarf_get_number_of_line_files(r));
                CHECK(xx_dwarf_get_number_of_units(r) == units && xx_dwarf_get_number_of_dies(r) == dies);
                optional++;
            }
            xx_dwarf_free(r);
            CHECK(oom_test_live() == live);
            oom_test_arm(n);
            status = XX_DWARF_OPEN_OK;
            r = unrelocated ? xx_dwarf_open_unrelocated_checked(device, NULL, &status) :
                              xx_dwarf_open_checked(device, NULL, &status);
            CHECK(oom_test_injected() == 1 && !r && status == XX_DWARF_OPEN_OUT_OF_MEMORY);
            CHECK(oom_test_live() == live);
            /* Passing NULL to an additive checked open keeps the legacy rule. */
            oom_test_arm(n);
            r = unrelocated ? xx_dwarf_open_unrelocated_checked(device, NULL, NULL) :
                              xx_dwarf_open_checked(device, NULL, NULL);
            CHECK(oom_test_injected() == 1);
            CHECK(r && !xx_dwarf_has_valid_line_table(r) && xx_dwarf_get_number_of_dies(r) == dies);
            xx_dwarf_free(r);
            CHECK(oom_test_live() == live);
            oom_test_arm(0);
            status = XX_DWARF_OPEN_BAD_FORMAT;
            r = unrelocated ? xx_dwarf_open_unrelocated_checked(device, NULL, &status) :
                              xx_dwarf_open_checked(device, NULL, &status);
            CHECK(r && status == XX_DWARF_OPEN_OK && xx_dwarf_has_valid_line_table(r));
            CHECK(xx_dwarf_get_number_of_line_rows(r));
            xx_dwarf_free(r);
            CHECK(oom_test_live() == live);
        }
        CHECK(optional > 0);
        printf("DWARF_OPEN_CONTRACT_OOM: unrelocated=%u allocations=%zu legacy_optional_readers=%zu checked_OOM=%zu retries=%zu leaks=0\n",
               unrelocated, count, optional, optional, optional);
#endif
        status = XX_DWARF_OPEN_OK;
        r = unrelocated ? xx_dwarf_open_unrelocated_checked(NULL, NULL, &status) :
                          xx_dwarf_open_checked(NULL, NULL, &status);
        CHECK(!r && status == XX_DWARF_OPEN_BAD_FORMAT);
    }
    xx_io_close(device);
    printf("DWARF_OPEN_CONTRACT: relocated=OK unrelocated=OK bad_format=OK\n");
    return 0;
}

static xx_dwarf *raw_reader(const char *path)
{
    xx_io_device *device = xx_io_file_open(path, "rb");
    xx_dwarf *r = device ? xx_dwarf_open(device, NULL) : NULL;
    if (device) xx_io_close(device);
    return r;
}
static int native_strings(xx_dwarf *r)
{
    const uint8_t *bytes;
    uint64_t size, i;
    unsigned strings = 0, cached = 0;
    bytes = xx_dwarf_get_section_data(r, XX_DWARF_SECTION_TYPES, &size);
    for (i = 0; i < xx_dwarf_get_number_of_dies(r); i++) {
        const xx_dwarf_die *d = xx_dwarf_get_die(r, i);
        uint64_t j;
        if (d->section != XX_DWARF_SECTION_TYPES ||
            !xx_dwarf_get_unit(r, d->unit_index)->name ||
            strcmp(xx_dwarf_get_unit(r, d->unit_index)->name, "native-tu")) continue;
        for (j = 0; j < d->attribute_count; j++) {
            const xx_dwarf_attribute *a = xx_dwarf_get_die_attribute(r, d, j);
            if (a->form == XX_DW_FORM_STRING && a->string_value) {
                uintptr_t at = (uintptr_t)a->string_value, start = (uintptr_t)bytes;
                CHECK(at >= start && at - start < size);
                CHECK(a->data_offset < size && !strcmp(a->string_value, (const char *)bytes + a->data_offset));
                strings++;
            }
        }
    }
    for (i = 0; i < xx_dwarf_get_number_of_units(r); i++) {
        const xx_dwarf_unit *u = xx_dwarf_get_unit(r, i);
        if (u->section == XX_DWARF_SECTION_TYPES && u->name && !strcmp(u->name, "native-tu")) {
            CHECK(!strcmp(u->producer, "inline-producer"));
            CHECK(!strcmp(u->compilation_directory, "inline-directory"));
            CHECK((uintptr_t)u->name >= (uintptr_t)bytes && (uintptr_t)u->name - (uintptr_t)bytes < size);
            CHECK((uintptr_t)u->producer >= (uintptr_t)bytes && (uintptr_t)u->producer - (uintptr_t)bytes < size);
            CHECK((uintptr_t)u->compilation_directory >= (uintptr_t)bytes && (uintptr_t)u->compilation_directory - (uintptr_t)bytes < size);
            cached++;
        }
    }
    CHECK(strings >= 8 && cached == 1);
    return 0;
}
static int native_consumers(xx_dwarf *r)
{
    xxsym_dwarf_ctype model;
    xxsym_dwarf_export_options_t options;
    char *text;
    size_t bytes, i;
    unsigned found = 0;
    xxsym_dwarf_ctype_init(&model);
    CHECK(xxsym_dwarf_ctype_build(r, NULL, &model));
    for (i = 0; i < model.db.count; i++)
        if (model.db.items[i].name && strstr(model.db.items[i].name, "Shared") && model.db.items[i].size == 32) found++;
    CHECK(found);
    xxsym_dwarf_ctype_free(&model);
    xxsym_dwarf_export_default_options(&options);
    text = xxsym_dwarf_export_to_string(r, XXSYM_DWARF_EXPORT_LANG_CPP, &options, NULL, &bytes);
    CHECK(text);
    xxsym_free(text);
    return 0;
}
static int native_import(const char *path, const char *source)
{
    xx_dwarf *src = raw_reader(source), *dst = raw_reader(path);
    uint64_t i, before;
    CHECK(src && dst && !native_strings(dst));
    for (i = 0; i < xx_dwarf_get_number_of_units(src); i++) {
        const xx_dwarf_unit *u = xx_dwarf_get_unit(src, i);
        if (u->type_signature && !xx_dwarf_find_unit_by_signature(dst, u->type_signature)) break;
    }
    CHECK(i < xx_dwarf_get_number_of_units(src));
    before = xx_dwarf_get_number_of_units(dst);
#ifdef XXSYM_TU_OOM
    {
        size_t n, count;
        ptrdiff_t live = oom_test_live();
        oom_test_arm(0);
        CHECK(xx_dwarf_import_unit(dst, src, i, 1000000, 1000000) == 0);
        count = oom_test_count();
        CHECK(!native_strings(dst));
    CHECK(xx_dwarf_imports_to_info(dst, 1000000) == 0 && !native_consumers(dst));
        xx_dwarf_free(dst); dst = raw_reader(path);
        CHECK(dst && oom_test_live() == live);
        for (n = 1; n <= count; n++) {
            oom_test_arm(n);
            CHECK(xx_dwarf_import_unit(dst, src, i, 1000000, 1000000) == 1);
            CHECK(oom_test_injected() == 1 && oom_test_live() == live);
            CHECK(xx_dwarf_get_number_of_units(dst) == before && !native_strings(dst));
            oom_test_arm(0);
            CHECK(!native_consumers(dst));
            CHECK(xx_dwarf_import_unit(dst, src, i, 1000000, 1000000) == 0);
            CHECK(!native_strings(dst));
            CHECK(xx_dwarf_imports_to_info(dst, 1000000) == 0 && !native_consumers(dst));
            xx_dwarf_free(dst); dst = raw_reader(path);
            CHECK(dst && oom_test_live() == live);
        }
        printf("TU_NATIVE_IMPORT_OOM: failures=%zu retries=%zu unchanged_on_failure=1 leaks=0\n", count, count);
    }
#endif
    CHECK(xx_dwarf_import_unit(dst, src, i, 1000000, 1000000) == 0);
    CHECK(xx_dwarf_get_number_of_units(dst) == before + 1);
    CHECK(!native_strings(dst));
    CHECK(xx_dwarf_imports_to_info(dst, 1000000) == 0 && !native_consumers(dst));
    xx_dwarf_free(src); xx_dwarf_free(dst);
    printf("TU_NATIVE_IMPORT: attributes=rebased cached_unit_strings=rebased ctype=OK declarations=OK\n");
    return 0;
}
static int text_dump(const char *path, bool session, bool defaults)
{
    xxsym_session *s = session ? xxsym_open(path, NULL, NULL, 0) : NULL;
    xx_dwarf *r = session ? (xx_dwarf *)xxsym_session_dwarf(s) : xxsym_dwarf_open_file(path, false, NULL);
    xxsym_dwarf_export_options_t options;
    size_t size;
    char *text;
    xxsym_dwarf_export_lang_t lang = XXSYM_DWARF_EXPORT_LANG_CPP;
    CHECK(r);
    if (defaults) CHECK(xxsym_dwarf_export_get_languages(r, &lang, 1, NULL) == 1);
    xxsym_dwarf_export_default_options(&options);
    text = xxsym_dwarf_export_to_string(r, lang, &options, NULL, &size);
    CHECK(text);
    CHECK(fwrite(text, 1, size, stdout) == size);
    xxsym_free(text);
    if (session) xxsym_close(s); else xx_dwarf_free(r);
    return 0;
}
static int document_failures(const char *path, bool native)
{
    xx_dwarf *r;
    xxsym_session *session;
    xxsym_open_options options;
    unsigned polls = native ? 0U : 11U;
    xxsym_open_default_options(&options);
    options.cancelled = cancel; options.cancel_user = &polls;
    CHECK(!xxsym_open(path, &options, NULL, 0));
#ifdef XXSYM_TU_OOM
    {
        size_t n, count, injected = 0;
        ptrdiff_t live = oom_test_live();
        oom_test_arm(0);
        r = xxsym_dwarf_open_file(path, false, NULL);
        CHECK(r); count = oom_test_count(); xx_dwarf_free(r);
        CHECK(oom_test_live() == live);
        for (n = 1; n <= count; n++) {
            oom_test_arm(n);
            r = xxsym_dwarf_open_file(path, false, NULL);
            if (oom_test_injected()) { CHECK(!r); injected++; }
            xx_dwarf_free(r);
            CHECK(oom_test_live() == live);
            oom_test_arm(0);
            r = xxsym_dwarf_open_file(path, false, NULL);
            CHECK(r && (!native || !native_consumers(r))); xx_dwarf_free(r);
            CHECK(oom_test_live() == live);
        }
        printf("TU_DOCUMENT_OOM: allocations=%zu injected=%zu retries=%zu leaks=0\n", count, injected, count);
    }
#endif
    r = xxsym_dwarf_open_file(path, false, NULL);
    CHECK(r && (!native || !native_consumers(r))); xx_dwarf_free(r);
    session = xxsym_open(path, NULL, NULL, 0);
    CHECK(session); xxsym_close(session);
    printf("TU_DOCUMENT_FAILURES: cancel=CANCELLED file_retry=OK session_retry=OK\n");
    return 0;
}
static int primary_ctype(const char *path)
{
    xx_dwarf *r = xxsym_dwarf_open_file(path, false, NULL);
    xxsym_dwarf_ctype model;
    size_t i;
    unsigned found = 0;
    CHECK(r);
    xxsym_dwarf_ctype_init(&model);
    CHECK(xxsym_dwarf_ctype_build(r, NULL, &model));
    for (i = 0; i < model.db.count; i++) {
        const xxsym_ctype_type *t = &model.db.items[i];
        if (t->name && !strcmp(t->name, "PrimaryOnly") && t->size == 16 && t->fields.count == 1) {
            CHECK(!strcmp(t->fields.items[0].name, "value") && t->fields.items[0].offset == 0);
            found++;
        }
    }
    CHECK(found == 1);
    xxsym_dwarf_ctype_free(&model); xx_dwarf_free(r);
    printf("TU_PRIMARY_CTYPE: PrimaryOnly_size=16 member_offset=0 definitions=1\n");
    return 0;
}

static int review_ctype(const char *path, bool cycle)
{
    xx_dwarf *r = xxsym_dwarf_open_file(path, false, NULL);
    xxsym_dwarf_ctype model;
    size_t i;
    unsigned found = 0;
    CHECK(r);
    xxsym_dwarf_ctype_init(&model);
    CHECK(xxsym_dwarf_ctype_build(r, NULL, &model));
    for (i = 0; i < model.db.count; i++) {
        const xxsym_ctype_type *t = &model.db.items[i];
        if (!cycle) {
            CHECK(!(t->name && strstr(t->name, "Chosen") && t->size == 32 && t->fields.count));
            if (t->name && strstr(t->name, "Shared") && t->size == 32 && t->fields.count) found++;
        } else if (t->name && (!strcmp(t->name, "CycleA") || !strcmp(t->name, "CycleB")) && t->fields.count &&
                   t->fields.items[0].name && !strcmp(t->fields.items[0].name, "peer")) {
            const xxsym_ctype_type *pointer = xxsym_ctype_find(&model.db, t->fields.items[0].type);
            const xxsym_ctype_type *peer;
            unsigned depth = 0;
            CHECK(pointer);
            peer = xxsym_ctype_find(&model.db, pointer->element);
            while (peer && peer->definition && depth++ < 32) peer = xxsym_ctype_find(&model.db, peer->definition);
            CHECK(peer && peer->name && !strcmp(peer->name, !strcmp(t->name, "CycleA") ? "CycleB" : "CycleA"));
            CHECK(peer->size == 8 && t->size == 8);
            found++;
        }
    }
    CHECK(found >= (cycle ? 2U : 1U));
    printf("TU_REVIEW_CTYPE: cycle=%u complete_types=%u peer_references=OK collision_first=OK\n", cycle ? 1U : 0U, found);
    xxsym_dwarf_ctype_free(&model); xx_dwarf_free(r);
    return 0;
}

static int unit_counts(const char *path)
{
    xx_dwarf *r = xxsym_dwarf_open_file(path, false, NULL);
    xxsym_dwarf_info info;
    CHECK(r);
    xxsym_dwarf_get_info(r, &info);
    printf("TU_COUNTS: CUs=%llu TUs=%llu\n", (unsigned long long)info.compile_units, (unsigned long long)info.type_units);
    xx_dwarf_free(r);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "native")) return native_import(argv[2], argv[3]);
    CHECK(argc == 3);
    if (!strcmp(argv[1], "open-contract")) return open_contract(argv[2]);
    if (!strcmp(argv[1], "default-text")) return text_dump(argv[2], false, true);
    if (!strcmp(argv[1], "session-default-text")) return text_dump(argv[2], true, true);
    if (!strcmp(argv[1], "text")) return text_dump(argv[2], false, false);
    if (!strcmp(argv[1], "session-text")) return text_dump(argv[2], true, false);
    if (!strcmp(argv[1], "cu-failures")) return document_failures(argv[2], false);
    if (!strcmp(argv[1], "document-failures")) return document_failures(argv[2], true);
    if (!strcmp(argv[1], "primary-ctype")) return primary_ctype(argv[2]);
    if (!strcmp(argv[1], "collision-ctype")) return review_ctype(argv[2], false);
    if (!strcmp(argv[1], "cycle-ctype")) return review_ctype(argv[2], true);
    if (!strcmp(argv[1], "counts")) return unit_counts(argv[2]);
    if (!strcmp(argv[1], "ctype")) return ctype(argv[2]);
    if (!strcmp(argv[1], "export")) return declarations(argv[2]);
    if (!strcmp(argv[1], "failures")) return failures(argv[2]);
    if (!strcmp(argv[1], "reader")) return reader_dump(argv[2]);
    if (!strcmp(argv[1], "import")) return import_unit(argv[2]);
    return dump(argv[2]);
}
