/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 *
 * CPDBRipper core: renderer. Port of the MSDIA free part of QWinPDB
 * (qwinpdb.cpp): baseTypeToString, rtypeToStruct, rtypeToString, fixOffsets,
 * _appendElem, _fixBitFields and getElemInfo for the C++ export.
 */
#include "xxsym_pdb_int.h"
#include "xxsymbols/xxsym_pdb_debug.h"

#include <string.h>

/* ---- baseTypeToString ---------------------------------------------------------- */

const char *xxsym_int_pdb_base_type_to_string(int base_type, int size, bool fix_types)
{
    const char *result = "";

    switch (base_type) {
        case 0: result = "<btNoType>"; break;
        case 1: result = "void"; break;
        case 2: result = "char"; break;
        case 3: result = "wchar_t"; break;
        case 4: result = "signed char"; break;
        case 5: result = "unsigned char"; break;
        case 6: result = "int"; break;
        case 7: result = "unsigned int"; break;
        case 8: result = "float"; break;
        case 9: result = "BCD"; break;
        case 10: result = "bool"; break;
        case 11: result = "short"; break;
        case 12: result = "unsigned short"; break;
        case 13: result = "long"; break;
        case 14: result = "unsigned long"; break;
        case 15: result = "__int8"; break;
        case 16: result = "__int16"; break;
        case 17: result = "__int32"; break;
        case 18: result = "__int64"; break;
        case 19: result = "__int128"; break;
        case 20: result = "unsigned __int8"; break;
        case 21: result = "unsigned __int16"; break;
        case 22: result = "unsigned __int32"; break;
        case 23: result = "unsigned __int64"; break;
        case 24: result = "unsigned __int128"; break;
        case 25: result = "CURRENCY"; break;
        case 26: result = "DATE"; break;
        case 27: result = "VARIANT"; break;
        case 28: result = "COMPLEX"; break;
        case 29: result = "BIT"; break;
        case 30: result = "BSTR"; break;
        case 31: result = "HRESULT"; break;
        case 32: result = "char16_t"; break;
        case 33: result = "char32_t"; break;
        default: break;
    }

    if (fix_types) {
        if (((base_type == 7) || (base_type == 14)) && (size != 4)) {
            switch (size) {
                case 1: result = "unsigned char"; break;
                case 2: result = "unsigned short"; break;
                case 4: result = "unsigned int"; break;
                case 8: result = "unsigned long long"; break;
                default: break;
            }
        }

        if (((base_type == 6) || (base_type == 13)) && (size != 4)) {
            switch (size) {
                case 1: result = "char"; break;
                case 2: result = "short"; break;
                case 4: result = "int"; break;
                case 8: result = "long long"; break;
                default: break;
            }
        }
    }

    return result;
}

/* ---- rtypeToStruct / rtypeToString ---------------------------------------------- */

static const char *access_string(int access)
{
    switch (access) {
        case 1: return "private";
        case 2: return "protected";
        case 3: return "public";
        default: break;
    }

    return "";
}

/* QString::trimmed() on the part of the buffer that starts at `start` */
static void buf_trim_from(xx_buf_t *buf, size_t start)
{
    size_t length;
    const char *trimmed;

    if ((!buf->data) || (buf->size <= start)) {
        return;
    }

    length = buf->size - start;
    trimmed = xxsym_int_pdb_qt_trim(buf->data + start, &length);

    if (trimmed != buf->data + start) {
        memmove(buf->data + start, trimmed, length);
    }

    buf->size = start + length;
    buf->data[buf->size] = 0;
}

static void rtype_type_part(const cpdbr_rtype *rtype, bool is_class, xx_buf_t *out)
{
    size_t start = out->size;
    bool func_pointer;
    int i;

    if (is_class) {
        const char *access = access_string(rtype->access);

        if (access[0]) {
            xx_buf_append_str(out, access);
            xx_buf_append_char(out, ' ');
        }
    }

    if (rtype->is_const) {
        xx_buf_append_str(out, "const ");
    }

    if ((rtype->type == XXSYM_PDB_RD_UDT) || (rtype->type == XXSYM_PDB_RD_ENUM) || (rtype->type == XXSYM_PDB_RD_BASETYPE)) {
        xx_buf_append_str(out, rtype->type_name);
    }

    func_pointer = (rtype->type == XXSYM_PDB_RD_FUNCTION) && (rtype->size);

    if ((rtype->type == XXSYM_PDB_RD_FUNCTION) && (!func_pointer)) {
        xx_buf_append_str(out, rtype->function_ret);
    }

    if (func_pointer) {
        xx_buf_append_str(out, rtype->function_ret);
        xx_buf_append_str(out, " (");
    }

    xx_buf_append_char(out, ' ');

    if (rtype->is_reference) {
        xx_buf_append_char(out, '&');
    }

    if (rtype->is_pointer) {
        for (i = 0; i < rtype->pointer_deep; i++) {
            xx_buf_append_char(out, '*');
        }
    }

    buf_trim_from(out, start);
}

static void rtype_name_part(const cpdbr_rtype *rtype, xx_buf_t *out)
{
    size_t start = out->size;
    bool func_pointer = (rtype->type == XXSYM_PDB_RD_FUNCTION) && (rtype->size);
    int i;

    xx_buf_append_str(out, rtype->name);

    if (func_pointer) {
        xx_buf_append_char(out, ')');
    }

    if (rtype->is_array) {
        for (i = rtype->array_count_size - 1; i >= 0; i--) {
            xx_buf_append_char(out, '[');
            xx_buf_append_i64(out, rtype->array_counts[i]);
            xx_buf_append_char(out, ']');
        }
    } else if (rtype->type == XXSYM_PDB_RD_FUNCTION) {
        xx_buf_append_char(out, '(');

        for (i = 0; i < rtype->function_arg_count; i++) {
            xx_buf_append_str(out, rtype->function_args[i]);

            if (i != (rtype->function_arg_count - 1)) {
                xx_buf_append_char(out, ',');
            }
        }

        xx_buf_append_char(out, ')');
    }

    if (rtype->bit_size) {
        xx_buf_append_char(out, ':');
        xx_buf_append_i64(out, rtype->bit_size);
    }

    buf_trim_from(out, start);
}

void xxsym_int_pdb_rtype_to_struct(const cpdbr_rtype *rtype, bool is_class, xx_buf_t *type_out, xx_buf_t *name_out)
{
    xx_buf_clear(type_out);
    xx_buf_clear(name_out);
    rtype_type_part(rtype, is_class, type_out);
    rtype_name_part(rtype, name_out);
}

void xxsym_int_pdb_rtype_to_string(const cpdbr_rtype *rtype, bool is_class, xx_buf_t *out)
{
    /* QString("%1 %2").arg(sType, sName) */
    rtype_type_part(rtype, is_class, out);
    xx_buf_append_char(out, ' ');
    rtype_name_part(rtype, out);
}

/* ---- fixOffsets -------------------------------------------------------------------- */

static uint32_t max_u32(uint32_t left, uint32_t right)
{
    return (left > right) ? left : right;
}

/* QWinPDB::_appendElem */
static void append_elem(xxsym_pdb_context *context, cpdbr_elem *elem, const cpdbr_elem *list, int start_position, int end_position, int depth)
{
    xx_arena_t *arena = &context->arena;
    int i;

    if (depth > context->max_union_depth) {
        context->max_union_depth = depth;
    }

    if (depth > XXSYM_PDB_MAX_UNION_DEPTH) {
        /* The original recurses without a bound; past it the members are
         * kept as they are */
        for (i = start_position; i < end_position; i++) {
            xxsym_int_pdb_elem_append(arena, elem, &list[i]);
        }

        return;
    }

    for (i = start_position; i < end_position; i++) {
        if ((list[i].size) && (elem->elem_type != XXSYM_PDB_ELEM_ENUM)) {
            uint32_t offset = list[i].offset;
            uint32_t bit_offset = list[i].bit_offset;
            uint32_t size = list[i].size;

            uint32_t run_size = size;
            uint32_t run_count = 1;
            uint32_t run_position = (uint32_t)i;

            xx_list_t sizes;
            xx_list_t counts;
            xx_list_t positions;
            bool pushed = true;
            int count;
            int j;

            xx_list_init(&sizes, sizeof(uint32_t), NULL);
            xx_list_init(&counts, sizeof(uint32_t), NULL);
            xx_list_init(&positions, sizeof(uint32_t), NULL);

            for (j = i + 1; j < end_position; j++) {
                if ((list[j].offset == offset) && (list[j].bit_offset == bit_offset) && (list[j].size)) {
                    pushed = pushed && xx_list_append(&sizes, &run_size) && xx_list_append(&counts, &run_count) && xx_list_append(&positions, &run_position);

                    run_size = 0;
                    run_count = 0;
                    run_position = (uint32_t)j;
                }

                run_size = max_u32(run_size, list[j].offset + list[j].size);
                run_count++;
            }

            count = (int)sizes.count;

            if (count) {
                /* The last position */
                uint32_t max_size = 0;
                bool new_union = true;
                cpdbr_elem fake_union;
                cpdbr_elem *elem_union;

                for (j = 0; j < count; j++) {
                    max_size = max_u32(max_size, ((const uint32_t *)sizes.data)[j]);
                }

                run_size = 0;
                run_count = 0;

                for (j = (int)run_position; j < end_position; j++) {
                    if (run_size >= max_size) {
                        break;
                    }

                    run_size = max_u32(run_size, list[j].offset + list[j].size);
                    run_count++;
                }

                pushed = pushed && xx_list_append(&sizes, &run_size) && xx_list_append(&counts, &run_count) && xx_list_append(&positions, &run_position);

                count++;

                if (elem->udt_type && (strcmp(elem->udt_type, "union") == 0) && (elem->size == run_size)) {
                    new_union = false;
                }

                if (new_union) {
                    memset(&fake_union, 0, sizeof(fake_union));
                    fake_union.elem_type = XXSYM_PDB_ELEM_FAKEUNION;
                    fake_union.size = max_size;
                    fake_union.udt_type = "union";
                    elem_union = &fake_union;
                } else {
                    elem_union = elem;
                }

                if ((!pushed) || ((int)positions.count != count)) {
                    context->failed = true;
                } else {
                    const uint32_t *position_items = (const uint32_t *)positions.data;
                    const uint32_t *count_items = (const uint32_t *)counts.data;

                    for (j = 0; j < count; j++) {
                        append_elem(context, elem_union, list, (int)position_items[j], (int)(position_items[j] + count_items[j]), depth + 1);

                        i += (int)count_items[j];
                    }

                    i--;
                }

                if (new_union) {
                    xxsym_int_pdb_elem_append(arena, elem, &fake_union);
                }
            } else {
                xxsym_int_pdb_elem_append(arena, elem, &list[i]);
            }

            xx_list_cleanup(&sizes);
            xx_list_cleanup(&counts);
            xx_list_cleanup(&positions);
        } else {
            xxsym_int_pdb_elem_append(arena, elem, &list[i]);
        }

        if (arena->failed || context->failed) {
            context->failed = true;
            return;
        }
    }
}

/* QWinPDB::_fixBitFields: the result is the child list of `out` */
static void fix_bit_fields(xxsym_pdb_context *context, const cpdbr_elem *list, int count, cpdbr_elem *out)
{
    xx_arena_t *arena = &context->arena;
    int i;

    for (i = 0; i < count; i++) {
        if (list[i].bit_size) {
            uint32_t size = list[i].size;
            uint32_t offset = list[i].offset;
            cpdbr_elem bit_fields; /* list holder */
            cpdbr_elem elem_struct;

            memset(&bit_fields, 0, sizeof(bit_fields));

            for (; i < count; i++) {
                if (list[i].bit_size == 0) {
                    i--;
                    break;
                }

                size = (list[i].offset + list[i].size) - offset;

                xxsym_int_pdb_elem_append(arena, &bit_fields, &list[i]);
            }

            if (size == 3) {
                if ((i + 1 < count) && (list[i + 1].size == 1) && (list[i + 1].offset == (offset + size))) {
                    i++;
                    xxsym_int_pdb_elem_append(arena, &bit_fields, &list[i]);
                    size = 4;
                }
            }

            memset(&elem_struct, 0, sizeof(elem_struct));
            elem_struct.elem_type = XXSYM_PDB_ELEM_FAKESTRUCT;
            elem_struct.size = size;
            elem_struct.offset = offset;
            elem_struct.udt_type = "struct";

            append_elem(context, &elem_struct, bit_fields.children, 0, bit_fields.child_count, 0);

            xxsym_int_pdb_elem_append(arena, out, &elem_struct);
        } else {
            xxsym_int_pdb_elem_append(arena, out, &list[i]);
        }

        if (arena->failed || context->failed) {
            context->failed = true;
            return;
        }
    }
}

void xxsym_int_pdb_elem_fix_offsets(xxsym_pdb_context *context, cpdbr_elem *elem)
{
    cpdbr_elem result = *elem;
    cpdbr_elem fixed; /* list holder */

    result.children = NULL;
    result.child_count = 0;
    result.child_capacity = 0;

    memset(&fixed, 0, sizeof(fixed));

    fix_bit_fields(context, elem->children, elem->child_count, &fixed);
    append_elem(context, &result, fixed.children, 0, fixed.child_count, 0);

    *elem = result;
}

/* ---- getElemInfo -------------------------------------------------------------------- */

/* --annotate: " RVA=0x.. Size=0x.." of a method / static member, the source
 * line of a class. had_comment = a "//" comment was already written. */
static void annotate_member(const xxsym_pdb_options *options, const cpdbr_elem *udt, const cpdbr_elem *child, bool had_comment, xx_buf_t *text)
{
    xx_buf_t full;
    uint64_t rva = 0;
    uint32_t size = 0;
    bool found = false;

    if (!options->annotate || !udt->udt_name || !child->name || !child->name[0]) {
        return;
    }
    xx_buf_init(&full);
    {
        /* method names already carry the class ("Point::Sum"), member data not */
        size_t udt_length = strlen(udt->udt_name);
        if (!((strncmp(child->name, udt->udt_name, udt_length) == 0) && (child->name[udt_length] == ':') && (child->name[udt_length + 1] == ':'))) {
            xx_buf_append_str(&full, udt->udt_name);
            xx_buf_append_str(&full, "::");
        }
    }
    xx_buf_append_str(&full, child->name);
    if (child->elem_type == XXSYM_PDB_ELEM_FUNCTION) {
        found = xxsym_pdb_symbol_index_proc_typed(options->annotate, xx_buf_cstr(&full), child->type_id, &rva, &size);
    } else if (child->is_static_member) {
        found = xxsym_pdb_symbol_index_data(options->annotate, xx_buf_cstr(&full), &rva);
    }
    if (found) {
        xx_buf_append_str(text, had_comment ? " RVA=0x" : "// RVA=0x");
        xx_buf_append_hex(text, rva, false);
        if (size) {
            xx_buf_append_str(text, " CodeSize=0x");
            xx_buf_append_hex(text, size, false);
        }
    }
    xx_buf_free(&full);
}

static void annotate_udt(const xxsym_pdb_options *options, const cpdbr_elem *udt, bool had_comment, xx_buf_t *text)
{
    const char *source = NULL;

    if (!options->annotate) {
        return;
    }
    source = xxsym_pdb_symbol_index_udt_source(options->annotate, udt->id);
    if (source && source[0]) {
        xx_buf_append_str(text, had_comment ? " Source=" : "// Source=");
        xx_buf_append_str(text, source);
    }
}

static void append_tab(xx_buf_t *out, int level)
{
    if (level > 0) {
        xx_buf_append_fill(out, ' ', (size_t)level * 4);
    }
}

/* QVariant::toString() of the values _leafToVariant makes */
static void append_value(xx_buf_t *out, const cpdbr_elem *elem)
{
    if (elem->value_kind == XXSYM_PDB_VALUE_INT) {
        xx_buf_append_i64(out, elem->value);
    } else if (elem->value_kind == XXSYM_PDB_VALUE_UINT) {
        xx_buf_append_u64(out, (uint64_t)elem->value);
    }
}

void xxsym_int_pdb_elem_info_cpp(xxsym_pdb_context *context, const cpdbr_elem *elem, const xxsym_pdb_options *options, int level, bool is_class, xx_buf_t *text, xx_buf_t *element_name)
{
    int i;

    if (level > context->max_render_level) {
        context->max_render_level = level;
    }

    if (level > XXSYM_PDB_MAX_RENDER_LEVEL) {
        return; /* cannot happen with the bounds of the tree builders */
    }

    if (elem->elem_type == XXSYM_PDB_ELEM_ENUM) {
        int count = elem->child_count;

        if ((level == 0) && element_name) {
            xx_buf_append_str(element_name, "enum ");
            xx_buf_append_str(element_name, elem->enum_name);
        }

        append_tab(text, level);
        xx_buf_append_str(text, "enum ");
        xx_buf_append_str(text, elem->enum_name);
        xx_buf_append_str(text, "\r\n");
        append_tab(text, level);
        xx_buf_append_str(text, "{\r\n");

        for (i = 0; i < count; i++) {
            const cpdbr_elem *child = &elem->children[i];
            const char *name = child->data_name ? child->data_name : "";

            append_tab(text, level + 1);

            if (!strchr(name, '%')) {
                xx_buf_append_str(text, name);
                xx_buf_append_char(text, '=');
                append_value(text, child);
            } else {
                /* QString("%1=%2").arg(name).arg(value): the second arg()
                 * looks at the text the first one produced */
                xx_buf_t first;
                xx_buf_t value;

                xx_buf_init(&first);
                xx_buf_init(&value);

                xxsym_int_pdb_qt_arg(&first, "%1=%2", name);
                append_value(&value, child);
                xxsym_int_pdb_qt_arg(text, xx_buf_cstr(&first), xx_buf_cstr(&value));

                if (first.failed || value.failed) {
                    context->failed = true;
                }

                xx_buf_free(&first);
                xx_buf_free(&value);
            }

            if (i != (count - 1)) {
                xx_buf_append_char(text, ',');
            }

            xx_buf_append_str(text, "\r\n");
        }

        append_tab(text, level);
        xx_buf_append_char(text, '}');
    } else if ((elem->elem_type == XXSYM_PDB_ELEM_UDT) || (elem->elem_type == XXSYM_PDB_ELEM_FAKEUNION) || (elem->elem_type == XXSYM_PDB_ELEM_FAKESTRUCT)) {
        int children_count = elem->child_count;
        bool first_base = true;

        if ((level == 0) && element_name) {
            xx_buf_append_str(element_name, elem->udt_type);
            xx_buf_append_char(element_name, ' ');
            xx_buf_append_str(element_name, elem->udt_name);
        }

        append_tab(text, level);
        xx_buf_append_str(text, elem->udt_type);
        xx_buf_append_char(text, ' ');
        xx_buf_append_str(text, elem->udt_name);

        /* Base classes */
        for (i = 0; i < children_count; i++) {
            if (elem->children[i].elem_type == XXSYM_PDB_ELEM_BASECLASS) {
                xx_buf_append_str(text, first_base ? " : " : ", ");
                first_base = false;

                xx_buf_append_str(text, access_string((int)elem->children[i].base_access));
                xx_buf_append_char(text, ' ');
                xx_buf_append_str(text, elem->children[i].base_name);
            }
        }

        if (options->show_comments) {
            xx_buf_append_str(text, "// Size=0x");
            xx_buf_append_hex(text, elem->size, false);
            xx_buf_append_str(text, " (Id=");
            xx_buf_append_u64(text, elem->id);
            xx_buf_append_char(text, ')');
        }
        annotate_udt(options, elem, options->show_comments, text);

        xx_buf_append_str(text, "\r\n");
        append_tab(text, level);
        xx_buf_append_str(text, "{\r\n");

        for (i = 0; i < children_count; i++) {
            const cpdbr_elem *child = &elem->children[i];

            if (child->elem_type != XXSYM_PDB_ELEM_BASECLASS) {
                xxsym_int_pdb_elem_info_cpp(context, child, options, level + 1, (elem->udt_kind == 1), text, NULL);

                xx_buf_append_char(text, ';');

                {
                    size_t before_comments = text->size;

                    if (options->show_comments) {
                        bool show_comments = false;

                        if (child->child_count == 0) {
                            show_comments = true;
                        }

                        if (child->elem_type == XXSYM_PDB_ELEM_FUNCTION) {
                            show_comments = true;
                        }

                        if (show_comments) {
                            if (child->size) {
                                xx_buf_append_str(text, "// Offset=0x");
                                xx_buf_append_hex(text, child->offset, false);
                                xx_buf_append_str(text, " Size=0x");
                                xx_buf_append_hex(text, child->size, false);
                            }

                            if (child->bit_size) {
                                xx_buf_append_str(text, " BitOffset=0x");
                                xx_buf_append_hex(text, child->bit_offset, false);
                                xx_buf_append_str(text, " BitSize=0x");
                                xx_buf_append_hex(text, child->bit_size, false);
                            }
                        }
                    }
                    annotate_member(options, elem, child, text->size != before_comments, text);
                }

                xx_buf_append_str(text, "\r\n");
            }
        }

        append_tab(text, level);
        xx_buf_append_char(text, '}');
    } else if ((elem->elem_type == XXSYM_PDB_ELEM_DATA) || (elem->elem_type == XXSYM_PDB_ELEM_FAKEDATA)) {
        append_tab(text, level);
        xxsym_int_pdb_rtype_to_string(&elem->rtype, is_class, text);

        if (elem->value_valid) {
            xx_buf_append_char(text, '=');
            append_value(text, elem);
        }
    } else if (elem->elem_type == XXSYM_PDB_ELEM_FUNCTION) {
        append_tab(text, level);
        xxsym_int_pdb_rtype_to_string(&elem->rtype, is_class, text);
    } else {
        xxsym_int_pdb_info(context, "Unknown ELEM_TYPE");
    }

    if (level == 0) {
        xx_buf_append_char(text, ';');
    }
}

/* ---- extensions -------------------------------------------------------------------- */

void xxsym_int_pdb_rtype_type_string(const cpdbr_rtype *rtype, xx_buf_t *out)
{
    cpdbr_rtype copy = *rtype;
    size_t start = out->size;

    copy.name = "";
    copy.bit_size = 0;
    rtype_type_part(&copy, false, out);
    rtype_name_part(&copy, out);
    buf_trim_from(out, start);
}

const char *xxsym_int_pdb_calling_convention_name(uint8_t calling_convention)
{
    /* CV_call_e */
    switch (calling_convention) {
        case 0x00: return "__cdecl"; /* near C */
        case 0x01: return "__far __cdecl";
        case 0x02: return "__pascal";
        case 0x03: return "__far __pascal";
        case 0x04: return "__fastcall";
        case 0x05: return "__far __fastcall";
        case 0x07: return "__stdcall";
        case 0x08: return "__far __stdcall";
        case 0x09: return "__syscall";
        case 0x0a: return "__far __syscall";
        case 0x0b: return "__thiscall";
        case 0x0d: return ""; /* generic */
        case 0x16: return "__clrcall";
        case 0x17: return "__inline";
        case 0x18: return "__vectorcall";
        case 0x19: return "__swiftcall";
        default: break;
    }

    return "";
}

/* The renderer's spacing of function pointers ("int  ( * )()") made tidy
 * for a one line declaration ("int (*)()") */
void xxsym_int_pdb_type_tidy(xx_buf_t *text)
{
    size_t in;
    size_t out = 0;
    char *data = text->data;

    if (!data) {
        return;
    }

    for (in = 0; in < text->size; in++) {
        char value = data[in];

        if ((value == ' ') && ((out == 0) || (data[out - 1] == ' ') || (data[out - 1] == '('))) {
            continue;
        }

        if (((value == ')') || (value == '*')) && (out > 0) && (data[out - 1] == ' ') && (out > 1) && ((data[out - 2] == '(') || (data[out - 2] == '*'))) {
            out--;
        }

        if ((value == ')') && (out > 0) && (data[out - 1] == ' ')) {
            out--;
        }

        data[out++] = value;
    }

    while ((out > 0) && (data[out - 1] == ' ')) {
        out--;
    }

    data[out] = 0;
    text->size = out;
}
