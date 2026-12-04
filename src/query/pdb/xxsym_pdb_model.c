/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 * Private query reuse of the existing PDB model adapter. */
#include "../../pdb/xxsym_pdb_int.h"
#include "xxsymbols/xxsym_ctype.h"
#include <string.h>

static xxsym_ctype_primitive primitive_spelling(uint32_t base)
{
    switch (base)
    {
    case XX_MS_PDB_T_NOTYPE:
        return XXSYM_CTYPE_PRIM_VOID;
    case XX_MS_PDB_T_VOID:
        return XXSYM_CTYPE_PRIM_VOID;
    case XX_MS_PDB_T_CHAR:
        return XXSYM_CTYPE_PRIM_SCHAR;
    case XX_MS_PDB_T_INT1:
        return XXSYM_CTYPE_PRIM_SCHAR;
    case XX_MS_PDB_T_UCHAR:
        return XXSYM_CTYPE_PRIM_UCHAR;
    case XX_MS_PDB_T_UINT1:
        return XXSYM_CTYPE_PRIM_UCHAR;
    case XX_MS_PDB_T_RCHAR:
        return XXSYM_CTYPE_PRIM_CHAR;
    case XX_MS_PDB_T_SHORT:
        return XXSYM_CTYPE_PRIM_SHORT;
    case XX_MS_PDB_T_INT2:
        return XXSYM_CTYPE_PRIM_SHORT;
    case XX_MS_PDB_T_USHORT:
        return XXSYM_CTYPE_PRIM_USHORT;
    case XX_MS_PDB_T_UINT2:
        return XXSYM_CTYPE_PRIM_USHORT;
    case XX_MS_PDB_T_LONG:
        return XXSYM_CTYPE_PRIM_LONG;
    case XX_MS_PDB_T_HRESULT:
        return XXSYM_CTYPE_PRIM_LONG;
    case XX_MS_PDB_T_ULONG:
        return XXSYM_CTYPE_PRIM_ULONG;
    case XX_MS_PDB_T_INT4:
        return XXSYM_CTYPE_PRIM_INT;
    case XX_MS_PDB_T_UINT4:
        return XXSYM_CTYPE_PRIM_UINT;
    case XX_MS_PDB_T_QUAD:
        return XXSYM_CTYPE_PRIM_LONGLONG;
    case XX_MS_PDB_T_INT8:
        return XXSYM_CTYPE_PRIM_LONGLONG;
    case XX_MS_PDB_T_UQUAD:
        return XXSYM_CTYPE_PRIM_ULONGLONG;
    case XX_MS_PDB_T_UINT8:
        return XXSYM_CTYPE_PRIM_ULONGLONG;
    case XX_MS_PDB_T_BOOL08:
        return XXSYM_CTYPE_PRIM_BOOL1;
    case XX_MS_PDB_T_BOOL16:
        return XXSYM_CTYPE_PRIM_USHORT;
    case XX_MS_PDB_T_BOOL32:
        return XXSYM_CTYPE_PRIM_UINT;
    case XX_MS_PDB_T_BOOL64:
        return XXSYM_CTYPE_PRIM_ULONGLONG;
    case XX_MS_PDB_T_REAL32:
        return XXSYM_CTYPE_PRIM_FLOAT;
    case XX_MS_PDB_T_REAL64:
        return XXSYM_CTYPE_PRIM_DOUBLE;
    case XX_MS_PDB_T_WCHAR:
        return XXSYM_CTYPE_PRIM_WCHAR;
    case XX_MS_PDB_T_CHAR16:
        return XXSYM_CTYPE_PRIM_CHAR16;
    case XX_MS_PDB_T_CHAR32:
        return XXSYM_CTYPE_PRIM_CHAR32;
    case XX_MS_PDB_T_CHAR8:
        return XXSYM_CTYPE_PRIM_UCHAR;
    default:
        return XXSYM_CTYPE_PRIM_NONE;
    }
}

static xxsym_ctype_num_leaf numeric_leaf(uint16_t leaf)
{
    if (leaf < XX_MS_PDB_LF_NUMERIC)
    {
        return XXSYM_CTYPE_NUM_SMALL;
    }
    switch (leaf)
    {
    case XX_MS_PDB_LF_CHAR:
        return XXSYM_CTYPE_NUM_S8;
    case XX_MS_PDB_LF_USHORT:
        return XXSYM_CTYPE_NUM_U16;
    case XX_MS_PDB_LF_SHORT:
        return XXSYM_CTYPE_NUM_S16;
    case XX_MS_PDB_LF_ULONG:
        return XXSYM_CTYPE_NUM_U32;
    case XX_MS_PDB_LF_LONG:
        return XXSYM_CTYPE_NUM_S32;
    case XX_MS_PDB_LF_UQUADWORD:
        return XXSYM_CTYPE_NUM_U64;
    case XX_MS_PDB_LF_QUADWORD:
        return XXSYM_CTYPE_NUM_S64;
    default:
        return XXSYM_CTYPE_NUM_OTHER;
    }
}

static xxsym_ctype_calling_convention calling_convention(uint8_t value)
{
    switch (value)
    {
    case 0x00:
        return XXSYM_CTYPE_CALL_CDECL;
    case 0x04:
        return XXSYM_CTYPE_CALL_FASTCALL;
    case 0x07:
        return XXSYM_CTYPE_CALL_STDCALL;
    case 0x0B:
        return XXSYM_CTYPE_CALL_THISCALL;
    case 0x16:
        return XXSYM_CTYPE_CALL_CLRCALL;
    case 0x18:
        return XXSYM_CTYPE_CALL_VECTORCALL;
    default:
        return XXSYM_CTYPE_CALL_OTHER;
    }
}

static xxsym_ctype_kind record_kind(const xx_ms_pdb_cvtype *type)
{
    if (xx_ms_pdb_is_udt_leaf(type->kind))
    {
        switch (type->udt_kind)
        {
        case XX_MS_PDB_UDT_KIND_CLASS:
            return XXSYM_CTYPE_CLASS;
        case XX_MS_PDB_UDT_KIND_UNION:
            return XXSYM_CTYPE_UNION;
        case XX_MS_PDB_UDT_KIND_INTERFACE:
            return XXSYM_CTYPE_INTERFACE;
        default:
            return XXSYM_CTYPE_STRUCT;
        }
    }
    switch (type->kind)
    {
    case XX_MS_PDB_LF_MODIFIER:
        return XXSYM_CTYPE_MODIFIER;
    case XX_MS_PDB_LF_POINTER:
        switch (type->pointer_mode)
        {
        case XX_MS_PDB_PTR_MODE_LVALUE_REFERENCE:
            return XXSYM_CTYPE_LVALUE_REFERENCE;
        case XX_MS_PDB_PTR_MODE_RVALUE_REFERENCE:
            return XXSYM_CTYPE_RVALUE_REFERENCE;
        case XX_MS_PDB_PTR_MODE_MEMBER_DATA_POINTER:
            return XXSYM_CTYPE_MEMBER_POINTER_DATA;
        case XX_MS_PDB_PTR_MODE_MEMBER_FUNCTION_POINTER:
            return XXSYM_CTYPE_MEMBER_POINTER_FUNCTION;
        default:
            return XXSYM_CTYPE_POINTER;
        }
    case XX_MS_PDB_LF_ARRAY:
        return XXSYM_CTYPE_ARRAY;
    case XX_MS_PDB_LF_PROCEDURE:
        return XXSYM_CTYPE_FUNCTION;
    case XX_MS_PDB_LF_MFUNCTION:
        return XXSYM_CTYPE_MEMBER_FUNCTION;
    case XX_MS_PDB_LF_BITFIELD:
        return XXSYM_CTYPE_BITFIELD;
    case XX_MS_PDB_LF_ENUM:
        return XXSYM_CTYPE_ENUM;
    default:
        return XXSYM_CTYPE_OTHER;
    }
}

static xxsym_ctype_field_kind field_kind(uint16_t kind)
{
    switch (kind)
    {
    case XX_MS_PDB_LF_MEMBER:
        return XXSYM_CTYPE_FIELD_MEMBER;
    case XX_MS_PDB_LF_STMEMBER:
        return XXSYM_CTYPE_FIELD_STATIC;
    case XX_MS_PDB_LF_BCLASS:
        return XXSYM_CTYPE_FIELD_BASE;
    case XX_MS_PDB_LF_VBCLASS:
        return XXSYM_CTYPE_FIELD_VBASE;
    case XX_MS_PDB_LF_IVBCLASS:
        return XXSYM_CTYPE_FIELD_IVBASE;
    case XX_MS_PDB_LF_VFUNCTAB:
        return XXSYM_CTYPE_FIELD_VFUNCTAB;
    case XX_MS_PDB_LF_ONEMETHOD:
        return XXSYM_CTYPE_FIELD_METHOD;
    case XX_MS_PDB_LF_METHOD:
        return XXSYM_CTYPE_FIELD_METHODS;
    case XX_MS_PDB_LF_NESTTYPE:
        return XXSYM_CTYPE_FIELD_NESTED;
    case XX_MS_PDB_LF_ENUMERATE:
        return XXSYM_CTYPE_FIELD_ENUMERATE;
    case XX_MS_PDB_LF_FRIENDCLS:
        return XXSYM_CTYPE_FIELD_FRIEND;
    default:
        return XXSYM_CTYPE_FIELD_OTHER;
    }
}

/* The field list (including LF_INDEX continuations) is copied in declaration
 * order. Nothing in the database borrows from a temporary CodeView list. */
static bool copy_fields(xxsym_ctype_db *db, xx_ms_pdb *pdb, uint32_t list_id, xxsym_ctype_type *type)
{
    xx_ms_pdb_cvfield_list source = {0};
    xxsym_ctype_field *fields;
    size_t i;
    bool ok = xx_ms_pdb_get_field_list(pdb, list_id, &source);

    if (!ok)
    {
        xx_ms_pdb_cvfield_list_free(&source);
        return false;
    }
    fields = source.count ? (xxsym_ctype_field *)xx_arena_alloc_array(&db->arena, source.count, sizeof(*fields)) : NULL;
    if (source.count && !fields)
    {
        xx_ms_pdb_cvfield_list_free(&source);
        return false;
    }
    type->fields.items = fields;
    type->fields.count = source.count;
    for (i = 0; i < source.count && ok; i++)
    {
        const xx_ms_pdb_cvfield *src = &source.items[i];
        xxsym_ctype_field *dst = &fields[i];
        dst->kind = field_kind(src->kind);
        dst->name = xxsym_ctype_strdup(db, src->name ? src->name : "");
        dst->type = src->type_index;
        dst->offset = src->offset;
        dst->access = src->access;
        dst->property = src->method_property;
        dst->is_pseudo = (src->attr & 0x0020) != 0;
        dst->is_compiler_generated = (src->attr & 0x0100) != 0;
        dst->vtable_offset = src->vtable_offset;
        dst->has_vtable_offset = src->is_vtable_offset_valid;
        dst->vbptr_type = src->vbptr_type_index;
        dst->vbptr_offset = src->vbptr_offset;
        dst->vbtable_index = src->vbtable_index;
        dst->value = src->value;
        dst->value_leaf = numeric_leaf(src->value_leaf);
        ok = dst->name != NULL;
        if (ok && dst->kind == XXSYM_CTYPE_FIELD_METHODS && src->method_count > 0)
        {
            xx_ms_pdb_cvfield_list overloads = {0};
            xxsym_ctype_method *methods;
            size_t j;
            ok = xx_ms_pdb_get_method_list(pdb, src->method_list_index, src->method_count, &overloads);
            methods =
                (ok && overloads.count) ? (xxsym_ctype_method *)xx_arena_alloc_array(&db->arena, overloads.count, sizeof(*methods)) : NULL;
            if (overloads.count && !methods)
            {
                ok = false;
            }
            if (ok)
            {
                dst->methods = methods;
                dst->method_count = overloads.count;
                for (j = 0; j < overloads.count; j++)
                {
                    const xx_ms_pdb_cvfield *entry = &overloads.items[j];
                    methods[j].type = entry->type_index;
                    methods[j].access = entry->access;
                    methods[j].property = entry->method_property;
                    methods[j].is_pseudo = (entry->attr & 0x0020) != 0;
                    methods[j].is_compiler_generated = (entry->attr & 0x0100) != 0;
                    methods[j].vtable_offset = entry->vtable_offset;
                    methods[j].has_vtable_offset = entry->is_vtable_offset_valid;
                }
            }
            xx_ms_pdb_cvfield_list_free(&overloads);
        }
    }
    xx_ms_pdb_cvfield_list_free(&source);
    return ok && !db->arena.failed;
}

static bool fill_model(xxsym_pdb_context *context, xxsym_ctype_db *db)
{
    uint32_t id;
    uint32_t begin = xx_ms_pdb_get_type_index_begin(context->pdb);
    uint32_t end = xx_ms_pdb_get_type_index_end(context->pdb);
    size_t capacity;
    if (!xx_size_add(end > begin ? (size_t)(end - begin) : 0, XX_MS_PDB_FIRST_TYPE_INDEX, &capacity) ||
        !xxsym_ctype_db_reserve(db, capacity))
    {
        return false;
    }
    for (id = 0; id < XX_MS_PDB_FIRST_TYPE_INDEX; id++)
    {
        xxsym_ctype_type *type = xxsym_ctype_add_type(db, id);
        uint32_t base = id & XX_MS_PDB_PRIMITIVE_TYPE_MASK;
        int32_t size = xx_ms_pdb_primitive_type_size(base);
        int32_t ptrsize = xx_ms_pdb_primitive_pointer_size(id);
        int32_t basic = xx_ms_pdb_primitive_type_to_basic_type(base);
        if (!type)
        {
            return false;
        }
        type->kind = XXSYM_CTYPE_PRIMITIVE;
        type->primitive = primitive_spelling(base);
        type->size = size > 0 ? (uint64_t)size : 0;
        type->pointer_size = ptrsize > 0 ? (uint32_t)ptrsize : 0;
        type->is_signed =
            basic == XX_MS_PDB_btInt || basic == XX_MS_PDB_btLong || basic == XX_MS_PDB_btHresult || basic == XX_MS_PDB_btChar;
        switch (basic)
        {
        case XX_MS_PDB_btVoid:
            type->category = XXSYM_CTYPE_CATEGORY_VOID;
            break;
        case XX_MS_PDB_btBool:
            type->category = XXSYM_CTYPE_CATEGORY_BOOLEAN;
            break;
        case XX_MS_PDB_btFloat:
            type->category = XXSYM_CTYPE_CATEGORY_FLOAT;
            break;
        case XX_MS_PDB_btComplex:
            type->category = XXSYM_CTYPE_CATEGORY_COMPLEX;
            break;
        case XX_MS_PDB_btInt:
        case XX_MS_PDB_btUInt:
        case XX_MS_PDB_btLong:
        case XX_MS_PDB_btULong:
        case XX_MS_PDB_btChar:
        case XX_MS_PDB_btWChar:
        case XX_MS_PDB_btChar8:
        case XX_MS_PDB_btChar16:
        case XX_MS_PDB_btChar32:
        case XX_MS_PDB_btHresult:
            type->category = XXSYM_CTYPE_CATEGORY_INTEGER;
            break;
        default:
            break;
        }
        if (xx_ms_pdb_is_primitive_pointer(id))
        {
            /* Canonical pointers also preserve unusual / unknown pointer sizes. */
            type->kind = XXSYM_CTYPE_POINTER;
            type->element = base;
            type->size = type->pointer_size;
            type->pointer_size = 0;
        }
    }
    for (id = begin; id < end; id++)
    {
        xx_ms_pdb_cvtype source = xx_ms_pdb_get_type_by_index(context->pdb, id);
        xxsym_ctype_type *type;
        if (xxsym_int_pdb_poll_cancel(context))
        {
            return false;
        }
        if (!source.is_valid)
        {
            continue;
        }
        type = xxsym_ctype_add_type(db, id);
        if (!type)
        {
            return false;
        }
        type->kind = record_kind(&source);
        type->name = xxsym_ctype_strdup(db, source.name ? source.name : "");
        type->tag = xxsym_int_pdb_fix_tag_name(&db->arena, type->name ? type->name : "", id);
        type->size = source.size;
        type->element = source.element_type_index;
        type->this_type = source.this_type_index;
        type->containing_type = source.class_type_index;
        type->definition = source.is_forward_ref ? xx_ms_pdb_resolve_forward_ref_type(context->pdb, &source) : id;
        type->is_forward_ref = source.is_forward_ref;
        type->is_scoped = source.is_scoped;
        type->is_const = source.is_const;
        type->is_volatile = source.is_volatile;
        type->is_unaligned = source.is_unaligned;
        type->bit_position = source.bit_position;
        type->bit_size = source.bit_size;
        type->calling_convention = calling_convention(source.calling_convention);
        if (!type->name || !type->tag)
        {
            return false;
        }
        if (type->kind == XXSYM_CTYPE_FUNCTION || type->kind == XXSYM_CTYPE_MEMBER_FUNCTION)
        {
            xx_ms_pdb_u32_list args = {0};
            bool ok = xx_ms_pdb_get_arg_list(context->pdb, source.arg_list_index, &args);
            if (ok)
            {
                type->arg_count = args.count;
                if (args.count && args.items[args.count - 1] == 0)
                {
                    type->variadic = true;
                    type->arg_count--;
                }
                type->args = xxsym_ctype_copy_args(db, args.items, type->arg_count);
                ok = !type->arg_count || type->args != NULL;
            }
            xx_ms_pdb_u32_list_free(&args);
            if (!ok)
            {
                return false;
            }
        }
        if ((xx_ms_pdb_is_udt_leaf(source.kind) || source.kind == XX_MS_PDB_LF_ENUM) &&
            !copy_fields(db, context->pdb, source.field_list_index, type))
        {
            return false;
        }
    }
    return !db->arena.failed;
}

bool xxsym_s_pdb_model(xx_ms_pdb *pdb, xxsym_ctype_db *db, xxsym_pdb_cancel_fn cancel, void *user)
{
    xxsym_pdb_context ctx = {0};
    ctx.pdb = pdb;
    ctx.cancel_fn = cancel;
    ctx.cancel_user = user;
    return fill_model(&ctx, db);
}
