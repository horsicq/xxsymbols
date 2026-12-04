/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 *
 * CPDBRipper core: export. Port of QWinPDB::handleElement / handleExport and
 * of the XNTSV branch of getElemInfo (qwinpdb.cpp), with the pieces of Qt
 * they lean on: qSort, QCollator, QJsonDocument::toJson(Indented).
 */
#include "xxsym_pdb_int.h"
#include "xxsymbols/xxsym_pdb_debug.h"

#include <stdlib.h>
#include <string.h>

#include "xxfclib/fs/xx_fs.h"
#include "xxfclib/memory/xx_memory.h"

typedef cpdbr_export_symbol export_symbol;

/* ---- qSort (Qt 5 qalgorithms.h, qSortHelper) ------------------------------------- */

typedef bool (*export_less_fn)(const export_symbol *left, const export_symbol *right);

static void export_swap(export_symbol *left, export_symbol *right)
{
    export_symbol swap = *left;
    *left = *right;
    *right = swap;
}

/* Not stable and not std::sort: the order of equal elements depends on this
 * exact sequence of comparisons and swaps. */
static void qt_sort_helper(export_symbol *start, export_symbol *end, export_less_fn less_than)
{
    for (;;) {
        int span = (int)(end - start);
        export_symbol *low;
        export_symbol *high;
        export_symbol *pivot;

        if (span < 2) {
            return;
        }

        --end;
        low = start;
        high = end - 1;
        pivot = start + span / 2;

        if (less_than(end, start)) {
            export_swap(end, start);
        }

        if (span == 2) {
            return;
        }

        if (less_than(pivot, start)) {
            export_swap(pivot, start);
        }

        if (less_than(end, pivot)) {
            export_swap(end, pivot);
        }

        if (span == 3) {
            return;
        }

        export_swap(pivot, end);

        while (low < high) {
            while ((low < high) && less_than(low, end)) {
                ++low;
            }

            while ((high > low) && less_than(end, high)) {
                --high;
            }

            if (low < high) {
                export_swap(low, high);
                ++low;
                --high;
            } else {
                break;
            }
        }

        if (less_than(low, end)) {
            ++low;
        }

        export_swap(end, low);

        /* The original recurses into [start, low) and loops on (low, end].
         * The two parts do not see each other, so the order they are sorted
         * in does not matter; taking the smaller one first bounds the depth. */
        ++end;

        if ((low - start) <= (end - (low + 1))) {
            qt_sort_helper(start, low, less_than);
            start = low + 1;
        } else {
            qt_sort_helper(low + 1, end, less_than);
            end = low;
        }
    }
}

static void qt_sort(export_symbol *items, size_t count, export_less_fn less_than)
{
    if (count) {
        qt_sort_helper(items, items + count, less_than);
    }
}

static bool sort_less_than(const export_symbol *left, const export_symbol *right)
{
    return left->id < right->id;
}

static bool sort_name_less_than(const export_symbol *left, const export_symbol *right)
{
    return xxsym_int_pdb_collator_compare_utf16(left->name, left->name_length, right->name, right->name_length) < 0;
}

/* ---- output file ------------------------------------------------------------------- */

typedef struct export_file {
    xx_io_device *device;
    bool failed;
} export_file;

static void file_write(export_file *file, const char *data, size_t size)
{
    while (size && (!file->failed)) {
        ssize_t written = xx_io_write(file->device, data, size);

        if (written <= 0) {
            file->failed = true;
            break;
        }

        data += written;
        size -= (size_t)written;
    }
}

static void file_write_text(export_file *file, const char *text)
{
    file_write(file, text, strlen(text));
}

/* The original writes QString::toUtf8().data(), a C string */
static void file_write_buf(export_file *file, const xx_buf_t *buf)
{
    if (buf->failed) {
        file->failed = true;
        return;
    }
    file_write_text(file, xx_buf_cstr(buf));
}

/* ---- messages ----------------------------------------------------------------------- */

static void info_get_element(xxsym_pdb_context *context, xx_buf_t *line, size_t index, size_t count, const char *name)
{
    if (!context->message) {
        return;
    }

    xx_buf_clear(line);
    xx_buf_append_char(line, '[');
    xx_buf_append_u64(line, (uint64_t)index + 1);
    xx_buf_append_char(line, '/');
    xx_buf_append_u64(line, (uint64_t)count);
    xx_buf_append_str(line, "] Get element: ");
    xx_buf_append_str(line, name);
    xxsym_int_pdb_info(context, xx_buf_cstr(line));
}

/* ---- handleElement -------------------------------------------------------------------- */

static cpdbr_elem handle_element(xxsym_pdb_context *context, uint32_t id, const xxsym_pdb_options *options)
{
    cpdbr_elem elem = xxsym_int_pdb_get_elem(context, id, options, NULL);

    if ((options->fix_offsets == XXSYM_PDB_FO_ALL) || ((options->fix_offsets == XXSYM_PDB_FO_STRUCTSANDUNIONS) && ((elem.udt_kind == 0) || (elem.udt_kind == 2)))) {
        xxsym_int_pdb_elem_fix_offsets(context, &elem);
    }

    return elem;
}

/* ---- ST_DEP --------------------------------------------------------------------------- */

typedef struct hash_slot {
    uint32_t hash;
    uint32_t slot;
} hash_slot;

static void hash_slot_sift_down(hash_slot *items, size_t start, size_t end)
{
    size_t root = start;

    for (;;) {
        size_t child = root * 2 + 1;
        hash_slot swap;

        if (child >= end) {
            break;
        }

        if ((child + 1 < end) && (items[child].hash < items[child + 1].hash)) {
            child++;
        }

        if (items[root].hash >= items[child].hash) {
            break;
        }

        swap = items[root];
        items[root] = items[child];
        items[child] = swap;
        root = child;
    }
}

static void hash_slot_sort(hash_slot *items, size_t count)
{
    size_t index;

    if (count < 2) {
        return;
    }

    for (index = count / 2; index > 0; index--) {
        hash_slot_sift_down(items, index - 1, count);
    }

    for (index = count - 1; index > 0; index--) {
        hash_slot swap = items[0];
        items[0] = items[index];
        items[index] = swap;
        hash_slot_sift_down(items, 0, index);
    }
}

static bool hash_slot_find(const hash_slot *items, size_t count, uint32_t hash, uint32_t *slot)
{
    size_t low = 0;
    size_t high = count;

    while (low < high) {
        size_t middle = low + (high - low) / 2;

        if (items[middle].hash < hash) {
            low = middle + 1;
        } else {
            high = middle;
        }
    }

    if ((low < count) && (items[low].hash == hash)) {
        *slot = items[low].slot;
        return true;
    }

    return false;
}

static uint64_t dep_term(uint32_t slot, size_t position)
{
    uint64_t value = ((uint64_t)slot << 32) ^ (uint64_t)position;

    value ^= value >> 33;
    value *= UINT64_C(0xff51afd7ed558ccd);
    value ^= value >> 33;
    value *= UINT64_C(0xc4ceb9fe1a85ec53);
    value ^= value >> 33;

    return value;
}

/* The dependency sort of handleExport:
 *
 *   again: for i, for j > i: if i refers to j (and they are not the same name,
 *          and j does not refer back) move j in front of i and start over.
 *
 * Done here without the quadratic scan. The names are unique by hash at this
 * point, so "the first j behind i that i refers to" is the smallest position
 * among the types i refers to. Starting over is not needed either: the rows
 * before i did not match before the move and see the same set of elements
 * behind them after it. The moves, and so the resulting order, are the same.
 *
 * The original never finishes when three or more types refer to each other
 * in a ring (A has a B, B has a C, C has an A). The next move depends on the
 * order alone, so it runs forever exactly when an order shows up a second
 * time. That is what is looked for here (Brent's cycle search over a running
 * hash of the order, confirmed by comparing the orders), which leaves every
 * case the original finishes untouched. */
bool xxsym_int_pdb_dep_sort(cpdbr_export_symbol *symbols, size_t count, bool *cycle)
{
    hash_slot *index = NULL;
    size_t *position_of = NULL;
    uint32_t *saved = NULL; /* slots in the order of the saved state */
    uint64_t state_hash = 0;
    uint64_t saved_hash = 0;
    uint64_t moves = 0;
    uint64_t power = 1;
    size_t i;
    bool result = false;

    if (cycle) {
        *cycle = false;
    }

    if (count < 2) {
        return true;
    }

    if (count > (size_t)UINT32_MAX) {
        return false;
    }

    index = (hash_slot *)xx_mem_alloc_array(count, sizeof(hash_slot));
    position_of = (size_t *)xx_mem_alloc_array(count, sizeof(size_t));
    saved = (uint32_t *)xx_mem_alloc_array(count, sizeof(uint32_t));

    if (index && position_of && saved) {
        for (i = 0; i < count; i++) {
            symbols[i].slot = (uint32_t)i;
            index[i].hash = symbols[i].hash;
            index[i].slot = (uint32_t)i;
            position_of[i] = i;
            saved[i] = (uint32_t)i;
            state_hash += dep_term((uint32_t)i, i);
        }

        saved_hash = state_hash;

        hash_slot_sort(index, count);

        i = 0;

        while (i < count) {
            const cpdbr_export_symbol *current = &symbols[i];
            size_t best = 0;
            bool found = false;
            size_t k;

            for (k = 0; k < current->type_hash_count; k++) {
                uint32_t hash = current->type_hashes[k];
                uint32_t slot;
                size_t position;

                if (hash == current->hash) {
                    continue; /* The same name */
                }

                if (!hash_slot_find(index, count, hash, &slot)) {
                    continue;
                }

                position = position_of[slot];

                if (position <= i) {
                    continue;
                }

                if (xx_sorted_u32_contains(symbols[position].type_hashes, symbols[position].type_hash_count, current->hash)) {
                    continue; /* Circle */
                }

                if ((!found) || (position < best)) {
                    best = position;
                    found = true;
                }
            }

            if (found) {
                cpdbr_export_symbol moved = symbols[best];

                for (k = i; k <= best; k++) {
                    state_hash -= dep_term(symbols[k].slot, k);
                }

                memmove(&symbols[i + 1], &symbols[i], (best - i) * sizeof(cpdbr_export_symbol));
                symbols[i] = moved;

                for (k = i; k <= best; k++) {
                    position_of[symbols[k].slot] = k;
                    state_hash += dep_term(symbols[k].slot, k);
                }

                moves++;

                if (state_hash == saved_hash) {
                    for (k = 0; k < count; k++) {
                        if (symbols[k].slot != saved[k]) {
                            break;
                        }
                    }

                    if (k == count) {
                        /* This order was seen before: a ring */
                        if (cycle) {
                            *cycle = true;
                        }

                        break;
                    }
                }

                if (moves == power) {
                    for (k = 0; k < count; k++) {
                        saved[k] = symbols[k].slot;
                    }

                    saved_hash = state_hash;
                    power *= 2;
                    moves = 0;
                }
            } else {
                i++;
            }
        }

        result = true;
    }

    xx_mem_free(index);
    xx_mem_free(position_of);
    xx_mem_free(saved);

    return result;
}

/* ---- XNTSV ---------------------------------------------------------------------------- */

/* escapedString() of Qt 5.15's qjsonwriter.cpp */
static void json_append_string(xx_buf_t *out, const char *text)
{
    const unsigned char *cursor = (const unsigned char *)(text ? text : "");

    xx_buf_append_char(out, '"');

    for (; *cursor; cursor++) {
        unsigned char value = *cursor;

        if ((value < 0x20) || (value == 0x22) || (value == 0x5c)) {
            xx_buf_append_char(out, '\\');

            switch (value) {
                case 0x22: xx_buf_append_char(out, '"'); break;
                case 0x5c: xx_buf_append_char(out, '\\'); break;
                case 0x8: xx_buf_append_char(out, 'b'); break;
                case 0xc: xx_buf_append_char(out, 'f'); break;
                case 0xa: xx_buf_append_char(out, 'n'); break;
                case 0xd: xx_buf_append_char(out, 'r'); break;
                case 0x9: xx_buf_append_char(out, 't'); break;
                default:
                    xx_buf_append_str(out, "u00");
                    xx_buf_append_char(out, "0123456789abcdef"[value >> 4]);
                    xx_buf_append_char(out, "0123456789abcdef"[value & 15]);
                    break;
            }
        } else {
            xx_buf_append_char(out, (char)value);
        }
    }

    xx_buf_append_char(out, '"');
}

static void json_key(xx_buf_t *out, int indent, const char *key)
{
    xx_buf_append_fill(out, ' ', (size_t)indent * 4);
    xx_buf_append_char(out, '"');
    xx_buf_append_str(out, key);
    xx_buf_append_str(out, "\": ");
}

/* The XNTSV branch of getElemInfo for a user defined type. `text` receives
 * sText, `name` the object name, `json` the object the way
 * QJsonDocument::toJson(Indented) prints it as an element of "structs"
 * (keys in QJsonObject order, which is sorted). */
static void elem_info_xntsv(xxsym_pdb_context *context, const cpdbr_elem *elem, xx_buf_t *text, xx_buf_t *name, xx_buf_t *json)
{
    xxsym_pdb_options render_options;
    xx_buf_t type_part;
    xx_buf_t name_part;
    bool first = true;
    int i;

    memset(&render_options, 0, sizeof(render_options));
    render_options.add_alignment = true;
    render_options.fix_types = true;
    render_options.show_comments = true;
    render_options.fix_offsets = XXSYM_PDB_FO_ALL;
    render_options.sort_type = XXSYM_PDB_ST_NAME;
    render_options.export_type = XXSYM_PDB_ET_CPLUSPLUS;

    xxsym_int_pdb_elem_info_cpp(context, elem, &render_options, 0, false, text, NULL);

    xx_buf_append_str(name, elem->udt_type);
    xx_buf_append_char(name, ' ');
    xx_buf_append_str(name, elem->name);

    xx_buf_init(&type_part);
    xx_buf_init(&name_part);

    xx_buf_append_fill(json, ' ', 8);
    xx_buf_append_str(json, "{\n");

    json_key(json, 3, "infofile");
    xx_buf_clear(&type_part);
    xx_buf_append_str(&type_part, xx_buf_cstr(name));
    xx_buf_append_str(&type_part, ".txt");
    json_append_string(json, xx_buf_cstr(&type_part));
    xx_buf_append_str(json, ",\n");

    json_key(json, 3, "name");
    json_append_string(json, xx_buf_cstr(name));
    xx_buf_append_str(json, ",\n");

    json_key(json, 3, "positions");
    xx_buf_append_str(json, "[\n");

    for (i = 0; i < elem->child_count; i++) {
        const cpdbr_elem *child = &elem->children[i];

        if (child->elem_type != XXSYM_PDB_ELEM_BASECLASS) {
            if (!first) {
                xx_buf_append_str(json, ",\n");
            }

            first = false;

            xx_buf_append_fill(json, ' ', 16);
            xx_buf_append_str(json, "{\n");

            if (child->bit_size) {
                json_key(json, 5, "bitoffset");
                xx_buf_append_u64(json, child->bit_offset);
                xx_buf_append_str(json, ",\n");
                json_key(json, 5, "bitsize");
                xx_buf_append_u64(json, child->bit_size);
                xx_buf_append_str(json, ",\n");
            }

            xx_buf_clear(&type_part);
            xx_buf_clear(&name_part);

            if ((child->elem_type == XXSYM_PDB_ELEM_DATA) || (child->elem_type == XXSYM_PDB_ELEM_FAKEDATA) || (child->elem_type == XXSYM_PDB_ELEM_FUNCTION)) {
                /* bIsClass of the top level call, which is false */
                xxsym_int_pdb_rtype_to_struct(&child->rtype, false, &type_part, &name_part);
            }

            json_key(json, 5, "name");
            json_append_string(json, xx_buf_cstr(&name_part));
            xx_buf_append_str(json, ",\n");
            json_key(json, 5, "offset");
            xx_buf_append_u64(json, child->offset);
            xx_buf_append_str(json, ",\n");
            json_key(json, 5, "size");
            xx_buf_append_u64(json, child->size);
            xx_buf_append_str(json, ",\n");
            json_key(json, 5, "type");
            json_append_string(json, xx_buf_cstr(&type_part));
            xx_buf_append_char(json, '\n');

            xx_buf_append_fill(json, ' ', 16);
            xx_buf_append_char(json, '}');
        }
    }

    if (!first) {
        xx_buf_append_char(json, '\n');
    }

    xx_buf_append_fill(json, ' ', 12);
    xx_buf_append_str(json, "],\n");

    json_key(json, 3, "size");
    xx_buf_append_u64(json, elem->size);
    xx_buf_append_char(json, '\n');

    xx_buf_append_fill(json, ' ', 8);
    xx_buf_append_char(json, '}');

    if (type_part.failed || name_part.failed) {
        context->failed = true;
    }

    xx_buf_free(&type_part);
    xx_buf_free(&name_part);
}

/* Set of strings (QSet<QString> stElems) */
typedef struct name_set {
    const char **items;
    size_t capacity;
    size_t count;
    xx_arena_t arena;
    bool failed;
} name_set;

/* Returns true when the name was added, false when it was there already */
static bool name_set_insert(name_set *set, const char *name)
{
    size_t length = strlen(name);
    size_t position;

    if ((set->count + 1) * 2 > set->capacity) {
        size_t capacity = set->capacity ? set->capacity * 2 : 256;
        const char **items = (capacity > set->capacity) ? (const char **)xx_mem_calloc(capacity, sizeof(const char *)) : NULL;
        size_t index;

        if (!items) {
            set->failed = true;
            return false;
        }

        for (index = 0; index < set->capacity; index++) {
            if (set->items[index]) {
                position = (size_t)xx_hash_bytes64(set->items[index], strlen(set->items[index]), 0) & (capacity - 1);

                while (items[position]) {
                    position = (position + 1) & (capacity - 1);
                }

                items[position] = set->items[index];
            }
        }

        xx_mem_free((void *)set->items);
        set->items = items;
        set->capacity = capacity;
    }

    position = (size_t)xx_hash_bytes64(name, length, 0) & (set->capacity - 1);

    while (set->items[position]) {
        if (strcmp(set->items[position], name) == 0) {
            return false;
        }

        position = (position + 1) & (set->capacity - 1);
    }

    set->items[position] = xx_arena_strndup(&set->arena, name, length);

    if (!set->items[position]) {
        set->failed = true;
        return false;
    }

    set->count++;

    return true;
}

static char path_separator(void)
{
#ifdef _WIN32
    return '\\';
#else
    return '/';
#endif
}

static bool is_path_separator(char value)
{
#ifdef _WIN32
    return (value == '/') || (value == '\\');
#else
    return (value == '/');
#endif
}

static bool xntsv_sidecar_name_supported(const char *name)
{
#ifdef _WIN32
    const unsigned char *p = (const unsigned char *)name;

    /* Qt leaves these entries in the manifest but cannot create their files.
     * Skip them before opening, so a failed allocation for a valid filename
     * still fails the export instead of masquerading as this legacy case. */
    for (; *p; p++) {
        if ((*p < 32) || strchr("<>:\"/\\|?*", *p)) {
            return false;
        }
    }
#else
    (void)name;
#endif
    return true;
}

static void export_xntsv(xxsym_pdb_context *context, export_file *file, const export_symbol *symbols, size_t count, const xxsym_pdb_options *options)
{
    const char *result_file_name = options->result_file_name;
    char *base_name = xxsym_int_pdb_qt_complete_base_name(result_file_name);
    xx_buf_t prefix;
    xx_buf_t text;
    xx_buf_t name;
    xx_buf_t json;
    xx_buf_t info_path;
    name_set names;
    size_t directory_length = 0;
    size_t index;
    bool first = true;

    if (!base_name) {
        context->failed = true;
        return;
    }

    memset(&names, 0, sizeof(names));
    xx_arena_init(&names.arena);
    xx_buf_init(&prefix);
    xx_buf_init(&text);
    xx_buf_init(&name);
    xx_buf_init(&json);
    xx_buf_init(&info_path);

    /* <folder of the result file>/<completeBaseName>: one text file per type */
    for (index = 0; result_file_name[index]; index++) {
        if (is_path_separator(result_file_name[index])) {
            directory_length = index + 1;
        }
    }

    xx_buf_append(&prefix, result_file_name, directory_length);
    xx_buf_append_str(&prefix, base_name ? base_name : "");

    if (prefix.failed) {
        context->failed = true;
        goto done;
    }
    xx_fs_make_dir(xx_buf_cstr(&prefix));

    xx_buf_append_str(&json, "{\n");
    json_key(&json, 1, "name");
    json_append_string(&json, base_name ? base_name : "");
    xx_buf_append_str(&json, ",\n");
    json_key(&json, 1, "structs");
    xx_buf_append_str(&json, "[\n");
    file_write_buf(file, &json);

    for (index = 0; (index < count) && (!context->failed) && (!file->failed) && (!xxsym_int_pdb_poll_cancel(context)); index++) {
        cpdbr_elem elem = handle_element(context, symbols[index].id, options);
        bool is_udt = (elem.elem_type == XXSYM_PDB_ELEM_UDT) || (elem.elem_type == XXSYM_PDB_ELEM_FAKEUNION) || (elem.elem_type == XXSYM_PDB_ELEM_FAKESTRUCT);

        xxsym_int_pdb_progress(context, XXSYM_PDB_STAGE_EXPORT, index, count);
        xx_buf_clear(&text);
        xx_buf_clear(&name);
        xx_buf_clear(&json);

        if (is_udt) {
            elem_info_xntsv(context, &elem, &text, &name, &json);
        } else {
            /* Anything else gives an invalid ELEM_INFO with an empty object */
            xx_buf_append_fill(&json, ' ', 8);
            xx_buf_append_str(&json, "{\n");
            xx_buf_append_fill(&json, ' ', 8);
            xx_buf_append_char(&json, '}');
        }

        if (name_set_insert(&names, xx_buf_cstr(&name))) {
            xx_io_device *info_file;

            if (!first) {
                file_write_text(file, ",\n");
            }

            first = false;

            file_write_buf(file, &json);

            xx_buf_clear(&info_path);
            xx_buf_append_str(&info_path, xx_buf_cstr(&prefix));
            xx_buf_append_char(&info_path, path_separator());

            if (is_udt) {
                xx_buf_append_str(&info_path, xx_buf_cstr(&name));
                xx_buf_append_str(&info_path, ".txt");

                if (info_path.failed || text.failed || name.failed || json.failed || names.failed) {
                    context->failed = true;
                    break;
                }

                if (!xntsv_sidecar_name_supported(xx_buf_cstr(&name))) {
                    continue;
                }

                xx_io_file_remove_a(xx_buf_cstr(&info_path));

                info_file = xx_io_file_open(xx_buf_cstr(&info_path), "wb");

                if (info_file) {
                    export_file info;

                    info.device = info_file;
                    info.failed = false;
                    file_write_buf(&info, &text);
                    xx_io_close(info_file);
                    if (info.failed) file->failed = true;
                } else {
                    file->failed = true;
                }
            }
        }

        if (text.failed || name.failed || json.failed || info_path.failed || names.failed) {
            context->failed = true;
        }
    }

    if (!first) {
        file_write_text(file, "\n");
    }

    file_write_text(file, "    ]\n}\n");

done:
    if (prefix.failed || text.failed || name.failed || json.failed || info_path.failed || names.failed) {
        context->failed = true;
    }

    xx_mem_free((void *)names.items);
    xx_arena_free(&names.arena);
    xx_buf_free(&prefix);
    xx_buf_free(&text);
    xx_buf_free(&name);
    xx_buf_free(&json);
    xx_buf_free(&info_path);
    xx_mem_free(base_name);
}

/* ---- C++ ------------------------------------------------------------------------------ */

static void export_cpp(xxsym_pdb_context *context, export_file *file, const export_symbol *symbols, size_t count, const xxsym_pdb_options *options)
{
    char *export_name = xxsym_int_pdb_qt_complete_base_name(options->result_file_name ? options->result_file_name : "");
    xx_buf_t text;
    xx_buf_t element_name;
    xx_buf_t line;
    size_t index;

    if (!export_name) {
        context->failed = true;
        return;
    }

    xx_buf_init(&text);
    xx_buf_init(&element_name);
    xx_buf_init(&line);

    /* "_" + completeBaseName().toUpper().replace(".", "_"), or "_EXPORT_H" */
    if (export_name && export_name[0]) {
        char *cursor;

        xx_buf_append_char(&line, '_');
        xxsym_int_pdb_qt_to_upper(&line, export_name);

        for (cursor = line.data; cursor && *cursor; cursor++) {
            if (*cursor == '.') {
                *cursor = '_';
            }
        }
    } else {
        xx_buf_append_str(&line, "_EXPORT_H");
    }

    xx_buf_append_str(&text, "#ifndef ");
    xx_buf_append_str(&text, xx_buf_cstr(&line));
    xx_buf_append_str(&text, "\r\n#define ");
    xx_buf_append_str(&text, xx_buf_cstr(&line));
    xx_buf_append_str(&text, "\r\n\r\n// File generated by ");
    xx_buf_append_str(&text, options->legacy_generator_name ? options->legacy_generator_name : XXSYM_PDB_GENERATOR_NAME);
    xx_buf_append_str(&text, " v");
    xx_buf_append_str(&text, options->legacy_generator_version ? options->legacy_generator_version : XXSYM_PDB_GENERATOR_VERSION);
    xx_buf_append_str(&text, " (http://www.ntinfo.biz)\r\n");
    xx_buf_append_str(&text, "// Bugreports : horsicq@gmail.com\r\n\r\n");
    if (text.failed || line.failed) {
        context->failed = true;
        goto done;
    }
    file_write_buf(file, &text);

    if (options->sort_type == XXSYM_PDB_ST_DEP) {
        /* Forward declarations first */
        for (index = 0; (index < count) && (!context->failed) && (!file->failed) && (!xxsym_int_pdb_poll_cancel(context)); index++) {
            cpdbr_elem elem = handle_element(context, symbols[index].id, options);

            xxsym_int_pdb_progress(context, XXSYM_PDB_STAGE_EXPORT, index, count);
            xx_buf_clear(&text);
            xx_buf_clear(&element_name);
            xxsym_int_pdb_elem_info_cpp(context, &elem, options, 0, false, &text, &element_name);
            xx_buf_append_str(&element_name, ";\r\n");
            file_write_buf(file, &element_name);

            info_get_element(context, &line, index, count, elem.name ? elem.name : "");
        }
    }

    for (index = 0; (index < count) && (!context->failed) && (!file->failed) && (!xxsym_int_pdb_poll_cancel(context)); index++) {
        cpdbr_elem elem = handle_element(context, symbols[index].id, options);

        xxsym_int_pdb_progress(context, XXSYM_PDB_STAGE_EXPORT, index, count);
        xx_buf_clear(&text);
        xxsym_int_pdb_elem_info_cpp(context, &elem, options, 0, false, &text, NULL);
        xx_buf_append_str(&text, "\r\n\r\n");
        file_write_buf(file, &text);

        info_get_element(context, &line, index, count, elem.name ? elem.name : "");

        if (text.failed || element_name.failed || line.failed) {
            context->failed = true;
        }
    }

    file_write_text(file, "#endif\r\n");

done:
    if (text.failed || element_name.failed || line.failed) {
        context->failed = true;
    }

    xx_buf_free(&text);
    xx_buf_free(&element_name);
    xx_buf_free(&line);
    xx_mem_free(export_name);
}

/* ---- handleExport ----------------------------------------------------------------------- */

/* The first half of handleExport: the list of types in export order. The
 * caller frees *out_symbols (and their type_hashes) and the names arena. */
static void export_sort(xxsym_pdb_context *context, const xxsym_pdb_stats *stats, const xxsym_pdb_options *options, export_symbol **out_symbols, size_t *out_count, xx_arena_t *names,
                        xx_buf_t *line)
{
    export_symbol *symbols = NULL;
    size_t count = stats->count;
    size_t index;

    if (count) {
        symbols = (export_symbol *)xx_mem_calloc(count, sizeof(export_symbol));

        if (!symbols) {
            context->failed = true;
            count = 0;
        }
    }

    for (index = 0; index < count; index++) {
        symbols[index].id = stats->symbols[index].id;
    }

    if ((options->sort_type == XXSYM_PDB_ST_DEP) && count) {
        /* Every element is built once to learn the types it refers to; a
         * name is kept only the first time it shows up */
        xx_u64_set_t seen;
        size_t out = 0;

        memset(&seen, 0, sizeof(seen));

        for (index = 0; (index < count) && (!context->failed); index++) {
            xx_list_t type_hashes;
            cpdbr_elem elem;

            if (xxsym_int_pdb_poll_cancel(context)) {
                break;
            }

            xxsym_int_pdb_progress(context, XXSYM_PDB_STAGE_SORT, index, count);
            xx_list_init(&type_hashes, sizeof(uint32_t), NULL);

            elem = xxsym_int_pdb_get_elem(context, symbols[index].id, options, &type_hashes);

            if (elem.id) {
                uint32_t hash = xxsym_int_pdb_string_hash(elem.name ? elem.name : "");

                info_get_element(context, line, index, count, elem.name ? elem.name : "");

                if (xx_u64_set_insert(&seen, hash)) {
                    type_hashes.count = xx_sort_u32_unique((uint32_t *)type_hashes.data, type_hashes.count);

                    symbols[out].id = symbols[index].id;
                    symbols[out].hash = hash;
                    symbols[out].type_hashes = (uint32_t *)type_hashes.data;
                    symbols[out].type_hash_count = type_hashes.count;
                    out++;

                    /* the array now belongs to the symbol */
                    type_hashes.data = NULL;
                    type_hashes.count = 0;
                    type_hashes.capacity = 0;
                } else if (seen.failed) {
                    context->failed = true;
                }
            }

            xx_list_cleanup(&type_hashes);
        }

        xx_u64_set_free(&seen);
        count = out;
    }

    xxsym_int_pdb_info(context, "Sort elements");

    if (!context->failed) {
        if (options->sort_type == XXSYM_PDB_ST_ID) {
            qt_sort(symbols, count, sort_less_than);
        } else if (options->sort_type == XXSYM_PDB_ST_NAME) {
            /* SYMBOL_RECORD::sName as UTF-16, the form QCollator compares */
            for (index = 0; (index < count) && (!context->failed); index++) {
                char *name = xxsym_pdb_symbol_name(context, symbols[index].id);

                if (name) {
                    uint16_t *name16 = (uint16_t *)xx_arena_alloc_array(names, strlen(name) + 1, sizeof(uint16_t));

                    if (name16) {
                        symbols[index].name_length = xxsym_int_pdb_qt_utf8_to_utf16(name, name16);
                        symbols[index].name = name16;
                    }

                    xx_mem_free(name);
                }

                if ((!name) || names->failed) {
                    context->failed = true;
                }
            }

            if (!context->failed) {
                qt_sort(symbols, count, sort_name_less_than);
            }
        } else if (options->sort_type == XXSYM_PDB_ST_DEP) {
            bool cycle = false;

            if (!xxsym_int_pdb_dep_sort(symbols, count, &cycle)) {
                context->failed = true;
            } else if (cycle) {
                /* PDBRipper hangs here */
                xxsym_int_pdb_info(context, "Dependency cycle: the order is not complete");
            }
        }
    }

    *out_symbols = symbols;
    *out_count = count;
}

static bool export_extension(xxsym_pdb_context *context, xx_io_device *device, const export_symbol *symbols, size_t count, const xxsym_pdb_options *options)
{
    uint32_t *ids = count ? (uint32_t *)xx_mem_alloc_array(count, sizeof(uint32_t)) : NULL;
    size_t index;
    bool result = false;
    xxsym_int_pdb_out out;

    if (count && (!ids)) {
        context->failed = true;
        return false;
    }

    for (index = 0; index < count; index++) {
        ids[index] = symbols[index].id;
    }

    if (options->export_type == XXSYM_PDB_ET_JSON) {
        /* xxsym_int_pdb_write_json returns false either with context->failed
         * set (allocation failure or cancellation, both already flagged) or,
         * with context->failed clear, only because xx_json_writer_finish()
         * reported the writer's sticky failed flag (it creates, uses and
         * destroys the writer itself). That flag covers allocation and device
         * failures alike: with every device call accepted it was an
         * allocation failure. */
        bool failed_before = context->failed;
        xxsym_int_pdb_out_init(&out, device);
        result = xxsym_int_pdb_write_json(context, &out.device, ids, count, options);
        if (!result && !failed_before && !context->failed && !out.write_failed && !context->cancelled) {
            context->failed = true;
        }
    } else {
        result = xxsym_int_pdb_write_compilable(context, device, ids, count, options);
    }

    xx_mem_free(ids);

    return result;
}

bool xxsym_int_pdb_export_order(xxsym_pdb_context *context, const xxsym_pdb_stats *stats, const xxsym_pdb_options *options, uint32_t **ids, size_t *count)
{
    export_symbol *symbols = NULL;
    size_t symbol_count = 0;
    xx_arena_t names;
    xx_buf_t line;
    size_t index;
    bool result = false;

    xx_arena_init(&names);
    xx_buf_init(&line);

    export_sort(context, stats, options, &symbols, &symbol_count, &names, &line);

    *ids = NULL;
    *count = 0;

    if (!context->failed) {
        *ids = symbol_count ? (uint32_t *)xx_mem_alloc_array(symbol_count, sizeof(uint32_t)) : NULL;

        if ((!symbol_count) || *ids) {
            for (index = 0; index < symbol_count; index++) {
                (*ids)[index] = symbols[index].id;
            }

            *count = symbol_count;
            result = true;
        } else {
            context->failed = true;
        }
    }

    for (index = 0; index < symbol_count; index++) {
        xx_mem_free(symbols[index].type_hashes);
    }

    if (line.failed || names.failed) {
        context->failed = true;
        result = false;
    }
    xx_mem_free(symbols);
    xx_arena_free(&names);
    xx_buf_free(&line);

    return result;
}

cpdbr_elem xxsym_int_pdb_handle_element(xxsym_pdb_context *context, uint32_t id, const xxsym_pdb_options *options)
{
    return handle_element(context, id, options);
}

static bool pdb_export_file(xxsym_pdb_context *context, const xxsym_pdb_stats *stats, const xxsym_pdb_options *options)
{
    export_symbol *symbols = NULL;
    size_t count = 0;
    xx_arena_t names;
    xx_buf_t line;
    size_t index;
    bool result = false;

    xx_arena_init(&names);
    xx_buf_init(&line);

    export_sort(context, stats, options, &symbols, &count, &names, &line);

    if (options->result_file_name && options->result_file_name[0]) {
        export_file file;

        file.failed = false;
        file.device = context->failed ? NULL : xx_io_file_open(options->result_file_name, "wb");

        if (file.device) {
            if (options->export_type == XXSYM_PDB_ET_CPLUSPLUS) {
                export_cpp(context, &file, symbols, count, options);
            } else if (options->export_type == XXSYM_PDB_ET_XNTSV) {
                export_xntsv(context, &file, symbols, count, options);
            } else if (!export_extension(context, file.device, symbols, count, options)) {
                file.failed = true;
            }

            xx_io_close(file.device);

            if (file.failed || xxsym_int_pdb_oom(context)) {
                xx_buf_clear(&line);
                xx_buf_append_str(&line, context->cancelled ? "Cancelled" : (context->failed ? "Out of memory" : "Cannot write file"));
                xx_buf_append_str(&line, ": ");
                xx_buf_append_str(&line, options->result_file_name);
                xxsym_int_pdb_error(context, xx_buf_cstr(&line));
            } else {
                result = true;

                xx_buf_clear(&line);
                xx_buf_append_str(&line, "File saved: ");
                xx_buf_append_str(&line, options->result_file_name);
                if (line.failed) {
                    context->failed = true;
                    result = false;
                    xxsym_int_pdb_error(context, "Out of memory");
                } else {
                    xxsym_int_pdb_info(context, xx_buf_cstr(&line));
                }
            }
        } else {
            xx_buf_clear(&line);
            xx_buf_append_str(&line, context->cancelled ? "Cancelled" : (context->failed ? "Out of memory" : "Cannot save file"));
            xx_buf_append_str(&line, ": ");
            xx_buf_append_str(&line, options->result_file_name);
            xxsym_int_pdb_error(context, xx_buf_cstr(&line));
        }
    }

    if (getenv("CPDBR_DEPTH_STATS")) {
        /* For the corpus measurement behind the CPDBR_MAX_* bounds */
        xx_buf_clear(&line);
        xx_buf_append_str(&line, "Depth stats: nest=");
        xx_buf_append_i64(&line, context->max_nest_level);
        xx_buf_append_str(&line, " union=");
        xx_buf_append_i64(&line, context->max_union_depth);
        xx_buf_append_str(&line, " render=");
        xx_buf_append_i64(&line, context->max_render_level);
        xxsym_int_pdb_info(context, xx_buf_cstr(&line));
    }

    for (index = 0; index < count; index++) {
        xx_mem_free(symbols[index].type_hashes);
    }

    if (line.failed || names.failed) {
        context->failed = true;
        result = false;
    }
    xx_mem_free(symbols);
    xx_arena_free(&names);
    xx_buf_free(&line);

    return result;
}

bool xxsym_pdb_export(xxsym_pdb_context *context, const xxsym_pdb_stats *stats, const xxsym_pdb_options *options)
{
    xxsym_pdb_options effective;
    xxsym_pdb_symbol_index *index = NULL;
    bool ok;
    if (!context || !stats || !options) return false;
    xxsym_pdb_reset_cancel(context);
    effective = *options;
    if (!effective.no_auto_symbols && effective.export_type == XXSYM_PDB_ET_CLASSES && !effective.symbols && !effective.annotate) {
        xxsym_int_pdb_progress(context, XXSYM_PDB_STAGE_SYMBOLS, 0, 0);
        index = xxsym_pdb_symbol_index_build(context);
        if (!index) return false;
        effective.symbols = index;
    }
    ok = pdb_export_file(context, stats, &effective);
    xxsym_pdb_symbol_index_free(index);

    if (xxsym_int_pdb_oom(context)) {
        xxsym_int_pdb_error(context, context->cancelled ? "Cancelled" : "Out of memory");
        return false;
    }

    return ok;
}
bool xxsym_pdb_export_to_device(xxsym_pdb_context *context, const xxsym_pdb_stats *stats, const xxsym_pdb_options *options, xx_io_device *device)
{
    export_symbol *symbols = NULL;
    size_t count = 0, i;
    xx_arena_t names;
    xx_buf_t line;
    export_file file;
    xxsym_pdb_options effective;
    xxsym_pdb_symbol_index *index = NULL;
    bool ok;
    if (!context || !stats || !options || !device || options->export_type == XXSYM_PDB_ET_XNTSV) return false;
    xxsym_pdb_reset_cancel(context);
    effective = *options;
    if (!effective.no_auto_symbols && effective.export_type == XXSYM_PDB_ET_CLASSES && !effective.symbols && !effective.annotate) {
        xxsym_int_pdb_progress(context, XXSYM_PDB_STAGE_SYMBOLS, 0, 0);
        index = xxsym_pdb_symbol_index_build(context);
        if (!index) return false;
        effective.symbols = index;
    }
    xx_arena_init(&names); xx_buf_init(&line);
    export_sort(context, stats, &effective, &symbols, &count, &names, &line);
    if (line.failed || names.failed) {
        context->failed = true;
    }
    file.device = device; file.failed = false;
    if (effective.export_type == XXSYM_PDB_ET_CPLUSPLUS) {
        if (!context->failed) export_cpp(context, &file, symbols, count, &effective);
        ok = !file.failed && !context->failed;
    } else ok = !context->failed && export_extension(context, device, symbols, count, &effective);
    for (i = 0; i < count; i++) xx_mem_free(symbols[i].type_hashes);
    xx_mem_free(symbols); xx_arena_free(&names); xx_buf_free(&line);
    xxsym_pdb_symbol_index_free(index);

    if (xxsym_int_pdb_oom(context)) {
        xxsym_int_pdb_error(context, context->cancelled ? "Cancelled" : "Out of memory");
        return false;
    }

    return ok;
}
