/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 *
 * CPDBRipper core: JSON export (-j). Not in PDBRipper.
 *
 * The document is written with xxfclib's streaming writer (xx_json_writer,
 * indent 2, "\n" line ends) in a fixed key order. Text is UTF-8; a byte
 * sequence that is not valid UTF-8 is written as U+FFFD, control characters
 * as \u00XX.
 */
#include "xxsym_pdb_int.h"

#include <string.h>

#include "xxfclib/json/xx_json_writer.h"
#include "xxfclib/memory/xx_memory.h"

/* ---- types ----------------------------------------------------------------------------- */

static const char *access_name(int access)
{
    switch (access) {
        case XX_MS_PDB_FLD_ACCESS_PRIVATE: return "private";
        case XX_MS_PDB_FLD_ACCESS_PROTECTED: return "protected";
        case XX_MS_PDB_FLD_ACCESS_PUBLIC: return "public";
        default: break;
    }

    return "";
}

static void json_value(xx_json_writer *json, const char *key, const cpdbr_elem *elem)
{
    if (elem->value_kind == XXSYM_PDB_VALUE_INT) {
        xx_json_writer_int(json, key, elem->value);
    } else if (elem->value_kind == XXSYM_PDB_VALUE_UINT) {
        xx_json_writer_uint(json, key, (uint64_t)elem->value);
    } else {
        xx_json_writer_null(json, key);
    }
}

static void json_udt(xxsym_pdb_context *context, xx_json_writer *json, const cpdbr_elem *elem, const char *key, int level);

static void json_member_strings(const cpdbr_elem *child, xx_buf_t *type, xx_buf_t *declaration)
{
    xx_buf_clear(type);
    xx_buf_clear(declaration);
    xxsym_int_pdb_rtype_type_string(&child->rtype, type);
    xxsym_int_pdb_type_tidy(type);
    xxsym_int_pdb_rtype_to_string(&child->rtype, false, declaration);
    xxsym_int_pdb_type_tidy(declaration);

    {
        size_t length = declaration->size;
        const char *trimmed = declaration->data ? xxsym_int_pdb_qt_trim(declaration->data, &length) : "";

        if (declaration->data) {
            memmove(declaration->data, trimmed, length);
            declaration->size = length;
            declaration->data[length] = 0;
        }
    }
}

/* The children of a struct / class / union, or of a fake union / struct of
 * the fix-offsets options, as "members" (data and synthetic groups). */
static void json_members(xxsym_pdb_context *context, xx_json_writer *json, const cpdbr_elem *elem, int level)
{
    xx_buf_t type;
    xx_buf_t declaration;
    int i;

    xx_buf_init(&type);
    xx_buf_init(&declaration);

    xx_json_writer_begin_array(json, "members");

    for (i = 0; i < elem->child_count; i++) {
        const cpdbr_elem *child = &elem->children[i];

        if ((child->elem_type == XXSYM_PDB_ELEM_DATA) || (child->elem_type == XXSYM_PDB_ELEM_FAKEDATA)) {
            json_member_strings(child, &type, &declaration);

            xx_json_writer_begin_object(json, NULL);
            xx_json_writer_string(json, "name", child->rtype.name ? child->rtype.name : "");
            xx_json_writer_string(json, "type", xx_buf_cstr(&type));
            xx_json_writer_string(json, "declaration", xx_buf_cstr(&declaration));
            xx_json_writer_uint(json, "type_index", child->type_id);
            xx_json_writer_uint(json, "offset", child->offset);
            xx_json_writer_uint(json, "size", child->size);

            if (child->bit_size) {
                xx_json_writer_uint(json, "bit_position", child->bit_offset);
                xx_json_writer_uint(json, "bit_size", child->bit_size);
            }

            xx_json_writer_string(json, "access", access_name(child->rtype.access));
            xx_json_writer_bool(json, "static", child->is_static_member);

            if (child->elem_type == XXSYM_PDB_ELEM_FAKEDATA) {
                xx_json_writer_bool(json, "padding", true);
            }

            if (child->value_valid) {
                json_value(json, "value", child);
            }

            xx_json_writer_end_object(json);
        } else if ((child->elem_type == XXSYM_PDB_ELEM_FAKEUNION) || (child->elem_type == XXSYM_PDB_ELEM_FAKESTRUCT)) {
            /* A group the fix-offsets options made of members at one offset */
            xx_json_writer_begin_object(json, NULL);
            xx_json_writer_string(json, "group", child->udt_type ? child->udt_type : "");
            xx_json_writer_uint(json, "offset", child->offset);
            xx_json_writer_uint(json, "size", child->size);
            json_members(context, json, child, level + 1);
            xx_json_writer_end_object(json);
        }
    }

    xx_json_writer_end_array(json);

    if (type.failed || declaration.failed) {
        context->failed = true;
    }

    xx_buf_free(&type);
    xx_buf_free(&declaration);
}

static void json_enum(xxsym_pdb_context *context, xx_json_writer *json, const cpdbr_elem *elem, const char *key)
{
    xx_ms_pdb_cvtype cv_type = xx_ms_pdb_get_type_by_index(context->pdb, elem->id);
    xx_buf_t underlying;
    int i;

    xx_buf_init(&underlying);

    if (cv_type.is_valid && (cv_type.kind == XX_MS_PDB_LF_ENUM)) {
        xxsym_int_pdb_type_index_to_string(context, cv_type.element_type_index, "", true, &underlying);
        xxsym_int_pdb_type_tidy(&underlying);
    }

    xx_json_writer_begin_object(json, key);
    xx_json_writer_uint(json, "id", elem->id);
    xx_json_writer_string(json, "kind", "enum");
    xx_json_writer_string(json, "name", elem->enum_name ? elem->enum_name : "");
    xx_json_writer_uint(json, "size", elem->size);
    xx_json_writer_string(json, "underlying_type", xx_buf_cstr(&underlying));
    xx_json_writer_bool(json, "scoped", cv_type.is_valid && cv_type.is_scoped);
    xx_json_writer_begin_array(json, "values");

    for (i = 0; i < elem->child_count; i++) {
        const cpdbr_elem *child = &elem->children[i];

        xx_json_writer_begin_object(json, NULL);
        xx_json_writer_string(json, "name", child->data_name ? child->data_name : "");
        json_value(json, "value", child);
        xx_json_writer_end_object(json);
    }

    xx_json_writer_end_array(json);
    xx_json_writer_end_object(json);

    if (underlying.failed) {
        context->failed = true;
    }

    xx_buf_free(&underlying);
}

static void json_udt(xxsym_pdb_context *context, xx_json_writer *json, const cpdbr_elem *elem, const char *key, int level)
{
    xx_buf_t text;
    int i;
    bool any;

    if (level > XXSYM_PDB_MAX_RENDER_LEVEL) {
        return;
    }

    xx_buf_init(&text);

    xx_json_writer_begin_object(json, key);
    xx_json_writer_uint(json, "id", elem->id);
    xx_json_writer_string(json, "kind", elem->udt_type ? elem->udt_type : "");
    xx_json_writer_string(json, "name", elem->udt_name ? elem->udt_name : "");
    xx_json_writer_uint(json, "size", elem->size);

    xx_json_writer_begin_array(json, "bases");

    for (i = 0; i < elem->child_count; i++) {
        const cpdbr_elem *child = &elem->children[i];

        if (child->elem_type == XXSYM_PDB_ELEM_BASECLASS) {
            bool is_virtual = (child->field_kind == XX_MS_PDB_LF_VBCLASS) || (child->field_kind == XX_MS_PDB_LF_IVBCLASS);

            xx_json_writer_begin_object(json, NULL);
            xx_json_writer_string(json, "name", child->base_name ? child->base_name : "");
            xx_json_writer_uint(json, "type_index", child->type_id);
            xx_json_writer_string(json, "access", access_name((int)child->base_access));
            xx_json_writer_bool(json, "virtual", is_virtual);
            xx_json_writer_bool(json, "indirect", child->field_kind == XX_MS_PDB_LF_IVBCLASS);

            if (!is_virtual) {
                xx_json_writer_int(json, "offset", child->base_offset);
            }

            xx_json_writer_end_object(json);
        }
    }

    xx_json_writer_end_array(json);

    json_members(context, json, elem, level);

    xx_json_writer_begin_array(json, "methods");

    for (i = 0; i < elem->child_count; i++) {
        const cpdbr_elem *child = &elem->children[i];

        if (child->elem_type == XXSYM_PDB_ELEM_FUNCTION) {
            uint8_t property = child->method_property;
            size_t length;
            const char *trimmed;

            xx_buf_clear(&text);
            xxsym_int_pdb_rtype_to_string(&child->rtype, false, &text);
            xxsym_int_pdb_type_tidy(&text);
            length = text.size;
            trimmed = text.data ? xxsym_int_pdb_qt_trim(text.data, &length) : "";

            if (text.data) {
                memmove(text.data, trimmed, length);
                text.size = length;
                text.data[length] = 0;
            }

            xx_json_writer_begin_object(json, NULL);
            xx_json_writer_string(json, "name", child->data_name ? child->data_name : "");
            xx_json_writer_string(json, "signature", xx_buf_cstr(&text));
            xx_json_writer_uint(json, "type_index", child->type_id);
            xx_json_writer_string(json, "access", access_name(child->rtype.access));
            xx_json_writer_bool(json, "virtual",
                                (property == XX_MS_PDB_FLD_MPROP_VIRTUAL) || (property == XX_MS_PDB_FLD_MPROP_INTRO) || (property == XX_MS_PDB_FLD_MPROP_PUREVIRT) ||
                                    (property == XX_MS_PDB_FLD_MPROP_PUREINTRO));
            xx_json_writer_bool(json, "pure", (property == XX_MS_PDB_FLD_MPROP_PUREVIRT) || (property == XX_MS_PDB_FLD_MPROP_PUREINTRO));
            xx_json_writer_bool(json, "static", property == XX_MS_PDB_FLD_MPROP_STATIC);
            xx_json_writer_end_object(json);
        }
    }

    xx_json_writer_end_array(json);

    any = false;

    for (i = 0; i < elem->child_count; i++) {
        if ((elem->children[i].elem_type == XXSYM_PDB_ELEM_UDT) || (elem->children[i].elem_type == XXSYM_PDB_ELEM_ENUM)) {
            any = true;
        }
    }

    xx_json_writer_begin_array(json, "nested");

    if (any) {
        for (i = 0; i < elem->child_count; i++) {
            const cpdbr_elem *child = &elem->children[i];

            if (child->elem_type == XXSYM_PDB_ELEM_UDT) {
                json_udt(context, json, child, NULL, level + 1);
            } else if (child->elem_type == XXSYM_PDB_ELEM_ENUM) {
                json_enum(context, json, child, NULL);
            }
        }
    }

    xx_json_writer_end_array(json);
    xx_json_writer_end_object(json);

    if (text.failed) {
        context->failed = true;
    }

    xx_buf_free(&text);
}

static void json_identity(xxsym_pdb_context *context, xx_json_writer *json)
{
    xxsym_pdb_identity identity;

    xxsym_pdb_get_identity(context, &identity);

    xx_json_writer_begin_object(json, "pdb");
    xx_json_writer_string(json, "kind", identity.kind);
    xx_json_writer_string(json, "guid", identity.guid);
    xx_json_writer_uint(json, "age", identity.age);
    xx_json_writer_uint(json, "dbi_age", identity.dbi_age);
    xx_json_writer_uint(json, "signature", identity.signature);
    xx_json_writer_uint(json, "machine", identity.machine);
    xx_json_writer_string(json, "machine_name", identity.machine_name);
    xx_json_writer_end_object(json);
}

bool xxsym_int_pdb_write_json(xxsym_pdb_context *context, xx_io_device *device, const uint32_t *ids, size_t count, const xxsym_pdb_options *options)
{
    xx_json_writer *json = xx_json_writer_create(device, 2);
    xxsym_pdb_options render_options;
    size_t index;
    bool result;

    if (!json) {
        context->failed = true;
        return false;
    }

    xx_json_writer_begin_object(json, NULL);
    xx_json_writer_string(json, "format", options->json_format ? options->json_format : "cpdbripper");
    xx_json_writer_uint(json, "format_version", 1);
    xx_json_writer_string(json, "generator", options->generator_name ? options->generator_name : "pdbripperc");
    xx_json_writer_string(json, "generator_version", options->generator_version ? options->generator_version : xxsym_pdb_version());
    json_identity(context, json);

    xx_json_writer_begin_array(json, "types");

    /* The type strings of JSON name types by their size (-f) */
    render_options = *options;
    render_options.fix_types = true;
    context->ext_names = true;

    for (index = 0; (index < count) && (!context->failed) && (!xx_json_writer_failed(json)) && (!xxsym_int_pdb_poll_cancel(context)); index++) {
        cpdbr_elem elem = xxsym_int_pdb_handle_element(context, ids[index], &render_options);

        xxsym_int_pdb_progress(context, XXSYM_PDB_STAGE_EXPORT, index, count);

        if (elem.elem_type == XXSYM_PDB_ELEM_ENUM) {
            json_enum(context, json, &elem, NULL);
        } else if (elem.elem_type == XXSYM_PDB_ELEM_UDT) {
            json_udt(context, json, &elem, NULL, 0);
        }
    }

    xx_json_writer_end_array(json);
    context->ext_names = false;

    if (options->extra_tables && (!context->failed)) {
        xxsym_pdb_tables tables;

        if (xxsym_pdb_get_tables(context, options->extra_tables, true, &tables)) {
            xxsym_int_pdb_json_tables(json, &tables, options->extra_tables);
        } else {
            context->failed = true;
        }

        xxsym_pdb_tables_free(&tables);
    }

    xx_json_writer_end_object(json);

    result = xx_json_writer_finish(json);
    xx_json_writer_destroy(json);

    return result && (!context->failed);
}

/* ---- tables ------------------------------------------------------------------------------ */

static void json_location(xx_json_writer *json, uint16_t segment, uint32_t offset, bool has_rva, uint64_t rva)
{
    if (has_rva) {
        xx_json_writer_uint(json, "rva", rva);
    } else {
        xx_json_writer_null(json, "rva");
    }

    xx_json_writer_uint(json, "segment", segment);
    xx_json_writer_uint(json, "offset", offset);
}

void xxsym_int_pdb_json_tables(xx_json_writer *json, const xxsym_pdb_tables *tables, unsigned which)
{
    size_t i;
    size_t j;

    if (which & XXSYM_PDB_TABLE_FUNCTIONS) {
        xx_json_writer_begin_array(json, "functions");

        for (i = 0; i < tables->function_count; i++) {
            const xxsym_pdb_function *function = &tables->functions[i];

            xx_json_writer_begin_object(json, NULL);
            xx_json_writer_string(json, "name", function->name);
            xx_json_writer_string(json, "declaration", function->declaration);
            xx_json_writer_string(json, "return_type", function->return_type);
            xx_json_writer_string(json, "calling_convention", function->calling_convention);
            xx_json_writer_begin_array(json, "arguments");

            for (j = 0; j < function->arg_count; j++) {
                xx_json_writer_string(json, NULL, function->arg_types[j]);
            }

            xx_json_writer_end_array(json);
            xx_json_writer_bool(json, "variadic", function->is_variadic);
            xx_json_writer_string(json, "class", function->class_name);
            xx_json_writer_bool(json, "member", function->is_member);
            xx_json_writer_bool(json, "static_member", function->is_static_member);
            xx_json_writer_bool(json, "global", function->is_global);
            xx_json_writer_uint(json, "type_index", function->type_index);
            xx_json_writer_uint(json, "id_index", function->id_index);
            json_location(json, function->segment, function->offset, function->has_rva, function->rva);
            xx_json_writer_uint(json, "size", function->code_size);
            xx_json_writer_int(json, "module", function->module_index);
            xx_json_writer_end_object(json);
        }

        xx_json_writer_end_array(json);
    }

    if (which & XXSYM_PDB_TABLE_GLOBALS) {
        xx_json_writer_begin_array(json, "globals");

        for (i = 0; i < tables->global_count; i++) {
            const xxsym_pdb_global *global = &tables->globals[i];

            xx_json_writer_begin_object(json, NULL);
            xx_json_writer_string(json, "name", global->name);
            xx_json_writer_string(json, "type", global->type);
            xx_json_writer_string(json, "declaration", global->declaration);
            xx_json_writer_string(json, "kind", global->kind);
            xx_json_writer_bool(json, "global", global->is_global);
            xx_json_writer_bool(json, "thread_local", global->is_thread_local);
            xx_json_writer_uint(json, "type_index", global->type_index);
            json_location(json, global->segment, global->offset, global->has_rva, global->rva);
            xx_json_writer_int(json, "module", global->module_index);
            xx_json_writer_end_object(json);
        }

        xx_json_writer_end_array(json);
    }

    if (which & XXSYM_PDB_TABLE_PUBLICS) {
        xx_json_writer_begin_array(json, "publics");

        for (i = 0; i < tables->public_count; i++) {
            const xxsym_pdb_public *symbol = &tables->publics[i];

            xx_json_writer_begin_object(json, NULL);
            xx_json_writer_string(json, "name", symbol->name);
            xx_json_writer_uint(json, "flags", symbol->flags);
            xx_json_writer_bool(json, "code", symbol->is_code);
            xx_json_writer_bool(json, "function", symbol->is_function);
            xx_json_writer_bool(json, "managed", symbol->is_managed);
            xx_json_writer_bool(json, "msil", symbol->is_msil);
            json_location(json, symbol->segment, symbol->offset, symbol->has_rva, symbol->rva);
            xx_json_writer_end_object(json);
        }

        xx_json_writer_end_array(json);
    }

    if (which & XXSYM_PDB_TABLE_MODULES) {
        xx_json_writer_begin_array(json, "sections");

        for (i = 0; i < tables->section_count; i++) {
            const xxsym_pdb_section_info *section = &tables->sections[i];

            xx_json_writer_begin_object(json, NULL);
            xx_json_writer_uint(json, "number", section->number);
            xx_json_writer_string(json, "name", section->name);
            xx_json_writer_uint(json, "rva", section->rva);
            xx_json_writer_uint(json, "virtual_size", section->virtual_size);
            xx_json_writer_uint(json, "characteristics", section->characteristics);
            xx_json_writer_uint(json, "contributions", section->contribution_count);
            xx_json_writer_uint(json, "contribution_bytes", section->contribution_bytes);
            xx_json_writer_end_object(json);
        }

        xx_json_writer_end_array(json);

        xx_json_writer_begin_array(json, "modules");

        for (i = 0; i < tables->module_count; i++) {
            const xxsym_pdb_module_info *module = &tables->modules[i];

            xx_json_writer_begin_object(json, NULL);
            xx_json_writer_int(json, "index", module->index);
            xx_json_writer_string(json, "module_name", module->module_name);
            xx_json_writer_string(json, "object_name", module->object_name);
            xx_json_writer_uint(json, "symbol_bytes", module->symbol_bytes);
            xx_json_writer_uint(json, "source_files", module->source_file_count);
            xx_json_writer_uint(json, "contributions", module->contribution_count);
            xx_json_writer_uint(json, "contribution_bytes", module->contribution_bytes);
            xx_json_writer_uint(json, "code_bytes", module->code_bytes);
            xx_json_writer_uint(json, "data_bytes", module->data_bytes);
            xx_json_writer_uint(json, "bss_bytes", module->bss_bytes);

            if (module->has_first) {
                xx_json_writer_begin_object(json, "first_contribution");
                json_location(json, module->first_section, module->first_offset, module->first_has_rva, module->first_rva);
                xx_json_writer_end_object(json);
            } else {
                xx_json_writer_null(json, "first_contribution");
            }

            xx_json_writer_end_object(json);
        }

        xx_json_writer_end_array(json);
    }
}
