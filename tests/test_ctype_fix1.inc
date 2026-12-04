/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 * Public-model regressions shared with the standalone OOM executable.
 */
typedef struct fix_callbacks {
    unsigned params;
    unsigned constants;
} fix_callbacks;

static bool fix_params(void *user, const char *name, uint32_t type,
                       const char *const **names, size_t *count)
{
    static const char *const fallback[] = {"callback_arg"};
    (void)name;
    (void)type;
    ((fix_callbacks *)user)->params++;
    *names = fallback;
    *count = 1;
    return true;
}

static bool fix_constant(void *user, const char *name, int64_t *value, xxsym_ctype_num_leaf *leaf)
{
    (void)name;
    ((fix_callbacks *)user)->constants++;
    *value = 7;
    *leaf = XXSYM_CTYPE_NUM_S32;
    return true;
}

static bool fix_write(const xxsym_ctype_db *db, uint32_t id, unsigned mode,
                      const xxsym_ctype_header_symbols *symbols, capture *out)
{
    xx_io_device device = {0};
    xxsym_ctype_header_options options = {0};
    memset(out, 0, sizeof(*out));
    out->limit = sizeof(out->data);
    device.write = capture_write;
    device.priv = out;
    options.language = (xxsym_ctype_language)mode;
    options.pointer_size = 8;
    options.layout_checks = true;
    options.symbols = symbols;
    return xxsym_ctype_write_header(db, &device, &id, 1, &options);
}

static bool fix_layout_cases(void)
{
    xxsym_ctype_db db;
    xxsym_ctype_type *type;
    xxsym_ctype_field fields[10] = {0};
    capture out = {0};
    unsigned mode;
    size_t i;
    xxsym_ctype_db_init(&db);
    CHECK(xxsym_ctype_db_reserve(&db, 16));
    type = xxsym_ctype_add_type(&db, 0);
    CHECK(type);
    type->kind = XXSYM_CTYPE_PRIMITIVE;
    type->primitive = XXSYM_CTYPE_PRIM_VOID;
    type = xxsym_ctype_add_type(&db, 1);
    CHECK(type);
    type->kind = XXSYM_CTYPE_PRIMITIVE;
    type->primitive = XXSYM_CTYPE_PRIM_INT;
    type->category = XXSYM_CTYPE_CATEGORY_INTEGER;
    type->is_signed = true;
    type->size = 4;
    type = xxsym_ctype_add_type(&db, 2);
    CHECK(type);
    type->kind = XXSYM_CTYPE_POINTER;
    type->size = 8;
    type = xxsym_ctype_add_type(&db, 3);
    CHECK(type);
    type->kind = XXSYM_CTYPE_ARRAY;
    type->element = 1;
    type->size = 16;
    type->element_count = 3; /* explicit bound wins over size-derived 4 */
    type = xxsym_ctype_add_type(&db, 4);
    CHECK(type);
    *type = db.items[3];
    type->id = 4;
    type->size = 24;
    type->stride = 8;
    type = xxsym_ctype_add_type(&db, 5);
    CHECK(type);
    type->kind = XXSYM_CTYPE_ARRAY;
    type->element = 1;
    type->size = UINT64_MAX - 7;
    type = xxsym_ctype_add_type(&db, 6);
    CHECK(type);
    type->kind = XXSYM_CTYPE_BITFIELD;
    type->element = 1;
    type->bit_position = UINT32_MAX;
    type->bit_size = 1;
    for (i = 7; i <= 8; i++) {
        type = xxsym_ctype_add_type(&db, (uint32_t)i);
        CHECK(type);
        type->kind = i == 7 ? XXSYM_CTYPE_FUNCTION : XXSYM_CTYPE_MEMBER_FUNCTION;
        type->element = 1;
        type->args_unspecified = true;
    }
    type = xxsym_ctype_add_type(&db, 9);
    CHECK(type);
    type->kind = XXSYM_CTYPE_ENUM;
    type->name = "UnknownEnum";
    type->element = 9999;
    type->size = 8; /* metadata must not become the enum's size */
    type = xxsym_ctype_add_type(&db, 10);
    CHECK(type);
    type->kind = XXSYM_CTYPE_STRUCT;
    type->name = "LayoutFixes";
    type->size = 80;
    for (i = 0; i < 10; i++) {
        fields[i].kind = XXSYM_CTYPE_FIELD_MEMBER;
        fields[i].access = XXSYM_CTYPE_ACCESS_PUBLIC;
    }
    fields[0].kind = XXSYM_CTYPE_FIELD_VFUNCTAB;
    fields[0].type = 2;
    fields[0].offset = 8;
    fields[1].type = 3;
    fields[1].name = "counted";
    fields[1].offset = 16;
    fields[2].type = 4;
    fields[2].name = "strided";
    fields[2].offset = 32;
    fields[3].type = 5;
    fields[3].name = "overflow";
    fields[3].offset = 16;
    fields[4].type = 6;
    fields[4].name = "wide_bits";
    fields[4].bit_offset = 2;
    fields[4].offset = 56;
    fields[5].type = 7;
    fields[5].name = "unspecified";
    fields[5].offset = 60;
    fields[6].type = 9;
    fields[6].name = "unknown_enum";
    fields[6].offset = 60;
    fields[7].type = 1;
    fields[7].name = "plain";
    fields[7].offset = 64;
    fields[7].bit_offset = UINT32_MAX; /* ignored for a plain member */
    fields[8].kind = XXSYM_CTYPE_FIELD_NESTED;
    fields[8].type = 7;
    fields[8].name = "UnspecifiedFn";
    fields[9].kind = XXSYM_CTYPE_FIELD_NESTED;
    fields[9].type = 8;
    fields[9].name = "UnspecifiedMemberFn";
    type->fields.items = xxsym_ctype_copy_fields(&db, fields, 10);
    type->fields.count = 10;
    CHECK(type->fields.items);
    for (mode = 0; mode < 3; mode++) {
        CHECK(fix_write(&db, 10, mode, NULL, &out));
        CHECK(strstr(out.data, "__vfptr) == 8"));
        CHECK(strstr(out.data, "counted[3]"));
        CHECK(strstr(out.data, "strided[24]"));
        CHECK(strstr(out.data, "array stride 8, element size 4: bytes preserved"));
        CHECK(!strstr(out.data, " overflow["));
        CHECK(!strstr(out.data, " unknown_enum;"));
        CHECK(strstr(out.data, "int : 4294967297;"));
        CHECK(strstr(out.data, "int plain;"));
        if (mode == XXSYM_CTYPE_LANGUAGE_CLASSES) {
            CHECK(strstr(out.data, "fn_1(void)"));
            CHECK(strstr(out.data, "fn_2(void)"));
        }
    }
    /* A function type is reached through a pointer in all language modes. */
    db.items[2].element = 7;
    fields[0].kind = XXSYM_CTYPE_FIELD_MEMBER;
    fields[0].name = "function_pointer";
    type->fields.items = xxsym_ctype_copy_fields(&db, fields, 10);
    CHECK(type->fields.items);
    CHECK(fix_write(&db, 10, XXSYM_CTYPE_LANGUAGE_C, NULL, &out));
    CHECK(strstr(out.data, "fn_1();"));
    CHECK(fix_write(&db, 10, XXSYM_CTYPE_LANGUAGE_CPP, NULL, &out));
    CHECK(strstr(out.data, "fn_1(void);"));
    db.items[2].element = 8;
    CHECK(fix_write(&db, 10, XXSYM_CTYPE_LANGUAGE_C, NULL, &out));
    CHECK(strstr(out.data, "fn_1();"));
    /* An explicit element-sized stride retains typed output. */
    db.items[3].stride = 4;
    CHECK(fix_write(&db, 10, XXSYM_CTYPE_LANGUAGE_C, NULL, &out));
    CHECK(strstr(out.data, "counted[3]"));
    db.items[9].element = 1;
    CHECK(fix_write(&db, 10, XXSYM_CTYPE_LANGUAGE_C, NULL, &out));
    CHECK(strstr(out.data, "sizeof(UnknownEnum) == 4"));
    CHECK(strstr(out.data, " unknown_enum;"));
    db.items[1].c_spelling = "long";
    db.items[1].cpp_spelling = "long int";
    CHECK(fix_write(&db, 10, XXSYM_CTYPE_LANGUAGE_C, NULL, &out));
    CHECK(strstr(out.data, "long plain;"));
    CHECK(fix_write(&db, 10, XXSYM_CTYPE_LANGUAGE_CPP, NULL, &out));
    CHECK(strstr(out.data, "long int plain;"));
    /* Overflow is rejected even when the enclosing size is unknown. */
    db.items[10].size = 0;
    CHECK(fix_write(&db, 10, XXSYM_CTYPE_LANGUAGE_C, NULL, &out));
    CHECK(!strstr(out.data, " overflow["));
    xxsym_ctype_db_free(&db);
    return true;
}

static bool fix_model_symbols(void)
{
    xxsym_ctype_db db;
    xxsym_ctype_type *type;
    xxsym_ctype_field fields[7] = {0};
    xxsym_ctype_method overload = {0};
    const char *names[] = {"model_arg"};
    const uint32_t args[] = {2};
    xxsym_ctype_header_symbols symbols = {0};
    fix_callbacks calls = {0};
    capture out = {0};
    size_t i;
    CHECK(make_model(&db));
    type = &db.items[db.count - 1];
    memcpy(fields, type->fields.items, 5 * sizeof(*fields));
    fields[2].param_names = names;
    fields[2].param_name_count = 1;
    fields[3].name = "overload";
    fields[3].kind = XXSYM_CTYPE_FIELD_METHODS;
    fields[3].is_compiler_generated = false;
    overload.type = 400;
    overload.property = XXSYM_CTYPE_MPROP_STATIC;
    overload.param_names = names;
    overload.param_name_count = 1;
    fields[3].methods = &overload;
    fields[3].method_count = 1;
    fields[5].kind = XXSYM_CTYPE_FIELD_STATIC;
    fields[5].name = "negative_value";
    fields[5].type = 30;
    fields[5].has_value = true;
    fields[5].value = -9;
    fields[5].value_is_signed = true;
    fields[6] = fields[5];
    fields[6].name = "unsigned_value";
    fields[6].type = 31;
    fields[6].value = -1;
    fields[6].value_is_signed = false;
    type->fields.items = xxsym_ctype_copy_fields(&db, fields, 7);
    type->fields.count = 7;
    CHECK(type->fields.items);
    symbols.user = &calls;
    symbols.params = fix_params;
    symbols.constant = fix_constant;
    CHECK(fix_write(&db, UINT32_MAX, XXSYM_CTYPE_LANGUAGE_CLASSES, &symbols, &out));
    CHECK(strstr(out.data, "method(int model_arg)"));
    CHECK(strstr(out.data, "overload(int model_arg)"));
    CHECK(strstr(out.data, "negative_value = -9;"));
    CHECK(strstr(out.data, "unsigned_value = 0xFFFFFFFFFFFFFFFFull;"));
    CHECK(!calls.params && !calls.constants);
    CHECK(fix_write(&db, UINT32_MAX, XXSYM_CTYPE_LANGUAGE_CLASSES, NULL, &out));
    CHECK(strstr(out.data, "method(int model_arg)"));
    CHECK(strstr(out.data, "negative_value = -9;"));
    /* Absent model values fall back to callbacks; no callback output change. */
    fields[2].param_names = NULL;
    fields[3].kind = XXSYM_CTYPE_FIELD_OTHER;
    fields[5].has_value = false;
    fields[6].kind = XXSYM_CTYPE_FIELD_OTHER;
    type->fields.items = xxsym_ctype_copy_fields(&db, fields, 7);
    CHECK(type->fields.items);
    CHECK(fix_write(&db, UINT32_MAX, XXSYM_CTYPE_LANGUAGE_CLASSES, &symbols, &out));
    CHECK(strstr(out.data, "method(int callback_arg)"));
    CHECK(strstr(out.data, "negative_value = 7;"));
    CHECK(calls.params == 1 && calls.constants == 1);
    /* Keep signed vtable offsets at both int64 extremes. */
    fields[2].property = XXSYM_CTYPE_MPROP_INTRO;
    fields[2].has_vtable_offset = true;
    fields[2].vtable_offset = INT64_MIN;
    fields[3].kind = XXSYM_CTYPE_FIELD_METHODS;
    overload.property = XXSYM_CTYPE_MPROP_INTRO;
    overload.has_vtable_offset = true;
    overload.vtable_offset = INT64_MAX;
    type->fields.items = xxsym_ctype_copy_fields(&db, fields, 7);
    CHECK(type->fields.items);
    CHECK(fix_write(&db, UINT32_MAX, XXSYM_CTYPE_LANGUAGE_CLASSES, NULL, &out));
    CHECK(strstr(out.data, "vtable -0x8000000000000000"));
    CHECK(strstr(out.data, "vtable +0x7fffffffffffffff"));
    /* Parameter names do not affect the function's parameter type array. */
    for (i = 0; i < db.count; i++) {
        if (db.items[i].id == 400) {
            CHECK(db.items[i].arg_count == 1 && db.items[i].args[0] == args[0]);
        }
    }
    xxsym_ctype_db_free(&db);
    return true;
}

static bool fix_table_growth(void)
{
    xxsym_ctype_db db;
    size_t i;
    const char *name;
    xxsym_ctype_db_init(&db);
    CHECK(xxsym_ctype_db_reserve(&db, 1));
    CHECK(!db.arena.head); /* the record table must not consume arena chunks */
    name = xxsym_ctype_strdup(&db, "stable payload");
    CHECK(name);
    for (i = 0; i < 130; i++) {
        xxsym_ctype_type *type = xxsym_ctype_add_type(&db, (uint32_t)i);
        CHECK(type);
        type->name = name;
    }
    CHECK(db.count == 130 && db.dense);
    CHECK(!strcmp(xxsym_ctype_find(&db, 1)->name, "stable payload"));
    CHECK(!xxsym_ctype_db_reserve(&db, SIZE_MAX));
    CHECK(db.arena.failed && db.count == 130);
    CHECK(xxsym_ctype_find(&db, 129));
    xxsym_ctype_db_free(&db);
    return true;
}

static bool run_fix_cases(void)
{
    CHECK(fix_layout_cases());
    CHECK(fix_model_symbols());
    CHECK(fix_table_growth());
    puts("ctype fix1: vfptr offsets, arrays/counts/stride, unspecified arguments, enum sizing, overflow, wide bits, model symbols and table growth passed");
    return true;
}
