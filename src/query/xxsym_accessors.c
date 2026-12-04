/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsym_sized.h"

xxsym_status xxsym_module_il_offset_to_line(xxsym_module *m, uint32_t token, uint32_t offset, xxsym_il_sequence_point *out)
{
    xxsym_il_location loc = {m, token, offset};
    return xxsym_module_il_addr_to_line_sized(&loc, out);
}
xxsym_status xxsym_module_il_location_to_line_sized(const xxsym_il_location_ex *loc, xxsym_il_sequence_point *out)
{
    if (!xxsym_sized_valid(loc, XXSYM_IL_LOCATION_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    return xxsym_module_il_addr_to_line_sized(&loc->value, out);
}

xxsym_status xxsym_module_get_variable_ex(xxsym_module *m, xxsym_symbol_id id, size_t i, xxsym_variable_ex *out)
{
    xxsym_variable_ex value = {0};
    xxsym_status status;
    xxsym_func_info f = {0};
    if (!xxsym_sized_valid(out, XXSYM_VARIABLE_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = id ? xxsym_module_get_func_by_id(m, id, &f) : XXSYM_E_NOT_FOUND;
    if (status == XXSYM_OK && i >= f.variable_count)
        status = XXSYM_E_NOT_FOUND;
    if (status == XXSYM_OK)
        value.value = f.variables[i];
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_get_scope_ex(xxsym_module *m, xxsym_symbol_id id, size_t i, xxsym_scope_ex *out)
{
    xxsym_scope_ex value = {0};
    xxsym_status status;
    xxsym_func_info f = {0};
    if (!xxsym_sized_valid(out, XXSYM_SCOPE_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = id ? xxsym_module_get_func_by_id(m, id, &f) : XXSYM_E_NOT_FOUND;
    if (status == XXSYM_OK && i >= f.scope_count)
        status = XXSYM_E_NOT_FOUND;
    if (status == XXSYM_OK)
        value.value = f.scopes[i];
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_il_get_scope_ex(xxsym_module *m, uint32_t token, size_t i, xxsym_il_scope_ex *out)
{
    xxsym_il_scope_ex value = {0};
    xxsym_status status;
    xxsym_il_method_info f;
    if (!xxsym_sized_valid(out, XXSYM_IL_SCOPE_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_module_il_get_method(m, token, &f);
    if (status == XXSYM_OK && i >= f.scope_count)
        status = XXSYM_E_NOT_FOUND;
    if (status == XXSYM_OK)
        value.value = f.scopes[i];
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_il_get_async_step_ex(xxsym_module *m, uint32_t token, size_t i, xxsym_il_async_step_ex *out)
{
    xxsym_il_async_step_ex value = {0};
    xxsym_status status;
    xxsym_il_method_info f;
    if (!xxsym_sized_valid(out, XXSYM_IL_ASYNC_STEP_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_module_il_get_method(m, token, &f);
    if (status == XXSYM_OK && i >= f.async_step_count)
        status = XXSYM_E_NOT_FOUND;
    if (status == XXSYM_OK)
        value.value = f.async_steps[i];
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_il_get_variable_ex(xxsym_module *m, uint32_t token, size_t scope, size_t i, xxsym_variable_ex *out)
{
    xxsym_variable_ex value = {0};
    xxsym_status status;
    xxsym_il_method_info f;
    if (!xxsym_sized_valid(out, XXSYM_VARIABLE_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_module_il_get_method(m, token, &f);
    if (status == XXSYM_OK && (scope >= f.scope_count || i >= f.scopes[scope].variable_count))
        status = XXSYM_E_NOT_FOUND;
    if (status == XXSYM_OK)
        value.value = f.scopes[scope].variables[i];
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_il_get_document_ex(xxsym_module *m, size_t i, xxsym_il_document_info_ex *out)
{
    xxsym_il_document_info_ex value = {0};
    xxsym_status status;
    xxsym_il_metadata f;
    if (!xxsym_sized_valid(out, XXSYM_IL_DOCUMENT_INFO_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_module_il_get_metadata(m, &f);
    if (status == XXSYM_OK && i >= f.document_count)
        status = XXSYM_E_NOT_FOUND;
    if (status == XXSYM_OK)
        value.value = f.documents[i];
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_il_get_local_details_ex(xxsym_module *m, size_t i, xxsym_il_local_details_ex *out)
{
    xxsym_il_local_details_ex value = {0};
    xxsym_status status;
    xxsym_il_metadata f;
    if (!xxsym_sized_valid(out, XXSYM_IL_LOCAL_DETAILS_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_module_il_get_metadata(m, &f);
    if (status == XXSYM_OK && i >= f.local_count)
        status = XXSYM_E_NOT_FOUND;
    if (status == XXSYM_OK)
        value.value = f.locals[i];
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_il_get_import_scope_ex(xxsym_module *m, size_t i, xxsym_il_import_scope_info_ex *out)
{
    xxsym_il_import_scope_info_ex value = {0};
    xxsym_status status;
    xxsym_il_metadata f;
    if (!xxsym_sized_valid(out, XXSYM_IL_IMPORT_SCOPE_INFO_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_module_il_get_metadata(m, &f);
    if (status == XXSYM_OK && i >= f.import_scope_count)
        status = XXSYM_E_NOT_FOUND;
    if (status == XXSYM_OK)
        value.value = f.import_scopes[i];
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_il_get_method_details_ex(xxsym_module *m, size_t i, xxsym_il_method_details_ex *out)
{
    xxsym_il_method_details_ex value = {0};
    xxsym_status status;
    xxsym_il_metadata f;
    if (!xxsym_sized_valid(out, XXSYM_IL_METHOD_DETAILS_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_module_il_get_metadata(m, &f);
    if (status == XXSYM_OK && i >= f.method_count)
        status = XXSYM_E_NOT_FOUND;
    if (status == XXSYM_OK)
        value.value = f.methods[i];
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_il_get_import_ex(xxsym_module *m, size_t parent, size_t i, xxsym_il_import_ex *out)
{
    xxsym_il_import_ex value = {0};
    xxsym_status status;
    xxsym_il_metadata f;
    if (!xxsym_sized_valid(out, XXSYM_IL_IMPORT_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_module_il_get_metadata(m, &f);
    if (status == XXSYM_OK && (parent >= f.import_scope_count || i >= f.import_scopes[parent].count))
        status = XXSYM_E_NOT_FOUND;
    if (status == XXSYM_OK)
        value.value = f.import_scopes[parent].imports[i];
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_il_get_hoisted_scope_ex(xxsym_module *m, uint32_t token, size_t i, xxsym_il_hoisted_scope_ex *out)
{
    xxsym_il_hoisted_scope_ex value = {0};
    xxsym_status status;
    xxsym_il_metadata metadata;
    size_t method;
    if (!xxsym_sized_valid(out, XXSYM_IL_HOISTED_SCOPE_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_module_il_get_metadata(m, &metadata);
    if (status == XXSYM_OK)
    {
        status = XXSYM_E_NOT_FOUND;
        for (method = 0; method < metadata.method_count; ++method)
            if (metadata.methods[method].method_token == token)
            {
                if (i < metadata.methods[method].hoisted_scope_count)
                {
                    value.value = metadata.methods[method].hoisted_scopes[i];
                    status = XXSYM_OK;
                }
                break;
            }
    }
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_il_get_source_link_ex(xxsym_module *m, xxsym_il_blob_ex *out)
{
    xxsym_il_blob_ex value = {0};
    xxsym_status status;
    xxsym_il_metadata f;
    if (!xxsym_sized_valid(out, XXSYM_IL_BLOB_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_module_il_get_metadata(m, &f);
    if (status == XXSYM_OK)
        value.value = f.source_link;
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}
