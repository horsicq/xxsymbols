/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 *
 * xx_ctype: a format-neutral database of C/C++ type records (see the header).
 */
#include "xxsymbols/xxsym_ctype.h"

#include <string.h>
#include "xxfclib/memory/xx_memory.h"
#include "xxfclib/memory/xx_mem_array.h"
void xxsym_ctype_db_init(xxsym_ctype_db *db)
{
    if (!db) {
        return;
    }

    memset(db, 0, sizeof(*db));
    xx_arena_init(&db->arena);
}

void xxsym_ctype_db_free(xxsym_ctype_db *db)
{
    if (!db) {
        return;
    }

    xx_mem_free(db->items);
    xx_arena_free(&db->arena);
    memset(db, 0, sizeof(*db));
}

bool xxsym_ctype_db_reserve(xxsym_ctype_db *db, size_t capacity)
{
    xxsym_ctype_type *grown;
    if (!db || db->arena.failed) {
        return false;
    }
    if (capacity <= db->capacity) {
        return true;
    }
    grown = (xxsym_ctype_type *)xx_mem_realloc_array(db->items, capacity, sizeof(*grown));
    if (!grown) {
        db->arena.failed = true;
        return false;
    }
    db->items = grown;
    db->capacity = capacity;
    return true;
}

xxsym_ctype_type *xxsym_ctype_add_type(xxsym_ctype_db *db, uint32_t id)
{
    xxsym_ctype_type *items;

    if (!db || db->arena.failed) {
        return NULL;
    }

    if ((db->count) && (db->items[db->count - 1].id >= id)) {
        return NULL; /* ids are added in ascending order, a repeat or a step back */
    }

    if (db->count == db->capacity) {
        size_t capacity;

        if (db->capacity > SIZE_MAX / 2) {
            db->arena.failed = true;
            return NULL;
        }

        capacity = db->capacity ? db->capacity * 2 : 4096;
        if (!xxsym_ctype_db_reserve(db, capacity)) {
            return NULL;
        }
    }

    items = db->items;
    memset(&items[db->count], 0, sizeof(items[db->count]));
    items[db->count].is_valid = true;
    items[db->count].id = id;

    if (db->count == 0) {
        db->min_id = id;
    }

    db->max_id = id;
    db->count++;
    db->dense = ((uint64_t)db->max_id - db->min_id + 1) == (uint64_t)db->count;

    return &items[db->count - 1];
}

xxsym_ctype_type xxsym_ctype_get(const xxsym_ctype_db *db, uint32_t id)
{
    xxsym_ctype_type result;
    const xxsym_ctype_type *found = xxsym_ctype_find(db, id);

    memset(&result, 0, sizeof(result));

    return found ? *found : result;
}

const xxsym_ctype_type *xxsym_ctype_find(const xxsym_ctype_db *db, uint32_t id)
{
    if (!db) {
        return NULL;
    }

    if (db->dense) {
        if ((id >= db->min_id) && (id <= db->max_id)) {
            return &db->items[id - db->min_id];
        }

        return NULL;
    }

    {
        size_t low = 0;
        size_t high = db->count;

        while (low < high) {
            size_t middle = low + (high - low) / 2;

            if (db->items[middle].id < id) {
                low = middle + 1;
            } else {
                high = middle;
            }
        }

        if ((low < db->count) && (db->items[low].id == id)) {
            return &db->items[low];
        }
    }

    return NULL;
}

size_t xxsym_ctype_db_count(const xxsym_ctype_db *db)
{
    return db ? db->count : 0;
}

const xxsym_ctype_type *xxsym_ctype_db_at(const xxsym_ctype_db *db, size_t index)
{
    if ((!db) || (index >= db->count)) {
        return NULL;
    }

    return &db->items[index];
}

char *xxsym_ctype_strdup(xxsym_ctype_db *db, const char *text)
{
    if ((!db) || (!text)) {
        return NULL;
    }

    return xx_arena_strdup(&db->arena, text);
}

uint32_t *xxsym_ctype_copy_args(xxsym_ctype_db *db, const uint32_t *args, size_t count)
{
    uint32_t *copy;

    if ((!db) || (!count) || (!args)) {
        return NULL;
    }

    copy = (uint32_t *)xx_arena_alloc_array(&db->arena, count, sizeof(uint32_t));

    if (!copy) {
        return NULL;
    }

    memcpy(copy, args, count * sizeof(uint32_t));

    return copy;
}

xxsym_ctype_field *xxsym_ctype_copy_fields(xxsym_ctype_db *db, const xxsym_ctype_field *fields, size_t count)
{
    xxsym_ctype_field *copy;

    if ((!db) || (!count) || (!fields)) {
        return NULL;
    }

    copy = (xxsym_ctype_field *)xx_arena_alloc_array(&db->arena, count, sizeof(xxsym_ctype_field));

    if (!copy) {
        return NULL;
    }

    memcpy(copy, fields, count * sizeof(xxsym_ctype_field));

    return copy;
}

xxsym_ctype_method *xxsym_ctype_copy_methods(xxsym_ctype_db *db, const xxsym_ctype_method *methods, size_t count)
{
    xxsym_ctype_method *copy;

    if ((!db) || (!count) || (!methods)) {
        return NULL;
    }

    copy = (xxsym_ctype_method *)xx_arena_alloc_array(&db->arena, count, sizeof(xxsym_ctype_method));

    if (!copy) {
        return NULL;
    }

    memcpy(copy, methods, count * sizeof(xxsym_ctype_method));

    return copy;
}

bool xxsym_ctype_is_primitive(const xxsym_ctype_db *db, uint32_t id)
{
    xxsym_ctype_type type = xxsym_ctype_get(db, id);

    return type.is_valid && (type.kind == XXSYM_CTYPE_PRIMITIVE);
}

xxsym_ctype_field_list xxsym_ctype_get_fields(const xxsym_ctype_type *type)
{
    xxsym_ctype_field_list result = {NULL, 0};

    if (type) {
        result = type->fields;
    }

    return result;
}

xxsym_ctype_u32_list xxsym_ctype_get_args(const xxsym_ctype_type *type)
{
    xxsym_ctype_u32_list result = {NULL, 0};

    if (type) {
        result.items = type->args;
        result.count = type->arg_count;
    }

    return result;
}
