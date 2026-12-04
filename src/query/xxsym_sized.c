/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsym_sized.h"

xxsym_status xxsym_module_resolve_address_ex_sized(xxsym_module * a0, uint64_t a1, uint32_t a2, const xxsym_query_filter * a3, xxsym_symbol_info * a4)
{
    xxsym_symbol_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a4, XXSYM_SYMBOL_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_module_resolve_address_ex(a0, a1, a2, a3, &value);
    xxsym_sized_copy(a4, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_addr_to_line_ex_sized(xxsym_module * a0, uint64_t a1, uint32_t a2, xxsym_line_info * a3)
{
    xxsym_line_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a3, XXSYM_LINE_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_module_addr_to_line_ex(a0, a1, a2, &value);
    xxsym_sized_copy(a3, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_get_func_at_ex_sized(xxsym_module * a0, uint64_t a1, uint32_t a2, xxsym_func_info * a3)
{
    xxsym_func_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a3, XXSYM_FUNC_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_module_get_func_at_ex(a0, a1, a2, &value);
    xxsym_sized_copy(a3, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_get_inline_stack_ex_sized(xxsym_module * a0, uint64_t a1, uint32_t a2, xxsym_inline_stack * a3)
{
    xxsym_inline_stack value;
    xxsym_status status;
    if (!xxsym_sized_valid(a3, XXSYM_INLINE_STACK_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_module_get_inline_stack_ex(a0, a1, a2, &value);
    xxsym_sized_copy(a3, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_get_frame_func_sized(xxsym_module * a0, xxsym_symbol_id a1, xxsym_func_info * a2)
{
    xxsym_func_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a2, XXSYM_FUNC_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_module_get_frame_func(a0, a1, &value);
    xxsym_sized_copy(a2, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_eval_variable_sized(const xxsym_module * a0, const xxsym_func_info * a1, const xxsym_variable * a2, const xxsym_eval_context * a3, xxsym_eval_result * a4)
{
    xxsym_eval_result value;
    xxsym_status status;
    if (!xxsym_sized_valid(a4, XXSYM_EVAL_RESULT_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_eval_variable(a0, a1, a2, a3, &value);
    xxsym_sized_copy(a4, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_get_info_sized(const xxsym_module * a0, xxsym_module_info * a1)
{
    xxsym_module_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a1, XXSYM_MODULE_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_module_get_info(a0, &value);
    xxsym_sized_copy(a1, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_resolve_address_sized(xxsym_module * a0, uint64_t a1, const xxsym_query_filter * a2, xxsym_symbol_info * a3)
{
    xxsym_symbol_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a3, XXSYM_SYMBOL_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_module_resolve_address(a0, a1, a2, &value);
    xxsym_sized_copy(a3, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_resolve_name_sized(xxsym_module * a0, const char * a1, uint32_t a2, xxsym_symbol_info * a3)
{
    xxsym_symbol_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a3, XXSYM_SYMBOL_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_module_resolve_name(a0, a1, a2, &value);
    xxsym_sized_copy(a3, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_addr_to_line_sized(xxsym_module * a0, uint64_t a1, xxsym_line_info * a2)
{
    xxsym_line_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a2, XXSYM_LINE_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_module_addr_to_line(a0, a1, &value);
    xxsym_sized_copy(a2, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_get_inline_stack_sized(xxsym_module * a0, uint64_t a1, xxsym_inline_stack * a2)
{
    xxsym_inline_stack value;
    xxsym_status status;
    if (!xxsym_sized_valid(a2, XXSYM_INLINE_STACK_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_module_get_inline_stack(a0, a1, &value);
    xxsym_sized_copy(a2, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_next_step_line_sized(xxsym_module * a0, uint64_t a1, xxsym_line_info * a2)
{
    xxsym_line_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a2, XXSYM_LINE_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_module_next_step_line(a0, a1, &value);
    xxsym_sized_copy(a2, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_get_func_at_sized(xxsym_module * a0, uint64_t a1, xxsym_func_info * a2)
{
    xxsym_func_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a2, XXSYM_FUNC_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_module_get_func_at(a0, a1, &value);
    xxsym_sized_copy(a2, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_get_func_by_id_sized(xxsym_module * a0, xxsym_symbol_id a1, xxsym_func_info * a2)
{
    xxsym_func_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a2, XXSYM_FUNC_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_module_get_func_by_id(a0, a1, &value);
    xxsym_sized_copy(a2, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_il_addr_to_line_sized(const xxsym_il_location * a0, xxsym_il_sequence_point * a1)
{
    xxsym_il_sequence_point value;
    xxsym_status status;
    if (!xxsym_sized_valid(a1, XXSYM_IL_SEQUENCE_POINT_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_module_il_addr_to_line(a0, &value);
    xxsym_sized_copy(a1, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_il_get_method_sized(xxsym_module * a0, uint32_t a1, xxsym_il_method_info * a2)
{
    xxsym_il_method_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a2, XXSYM_IL_METHOD_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_module_il_get_method(a0, a1, &value);
    xxsym_sized_copy(a2, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_il_get_metadata_sized(xxsym_module * a0, xxsym_il_metadata * a1)
{
    xxsym_il_metadata value;
    xxsym_status status;
    if (!xxsym_sized_valid(a1, XXSYM_IL_METADATA_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_module_il_get_metadata(a0, &value);
    xxsym_sized_copy(a1, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_space_find_module_sized(const xxsym_space * a0, uint64_t a1, xxsym_mapping_info * a2)
{
    xxsym_mapping_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a2, XXSYM_MAPPING_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_space_find_module(a0, a1, &value);
    xxsym_sized_copy(a2, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_space_get_module_sized(const xxsym_space * a0, size_t a1, xxsym_mapping_info * a2)
{
    xxsym_mapping_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a2, XXSYM_MAPPING_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_space_get_module(a0, a1, &value);
    xxsym_sized_copy(a2, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_space_rva_to_va_sized(xxsym_space * a0, xxsym_mapping_id a1, uint64_t a2, xxsym_space_address * a3)
{
    xxsym_space_address value;
    xxsym_status status;
    if (!xxsym_sized_valid(a3, XXSYM_SPACE_ADDRESS_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_space_rva_to_va(a0, a1, a2, &value);
    xxsym_sized_copy(a3, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_space_resolve_address_sized(xxsym_space * a0, uint64_t a1, const xxsym_query_filter * a2, xxsym_symbol_info * a3)
{
    xxsym_symbol_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a3, XXSYM_SYMBOL_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_space_resolve_address(a0, a1, a2, &value);
    xxsym_sized_copy(a3, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_space_resolve_name_sized(xxsym_space * a0, const char * a1, const char * a2, uint32_t a3, xxsym_symbol_info * a4)
{
    xxsym_symbol_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a4, XXSYM_SYMBOL_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_space_resolve_name(a0, a1, a2, a3, &value);
    xxsym_sized_copy(a4, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_space_addr_to_line_sized(xxsym_space * a0, uint64_t a1, xxsym_line_info * a2)
{
    xxsym_line_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a2, XXSYM_LINE_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_space_addr_to_line(a0, a1, &value);
    xxsym_sized_copy(a2, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_space_next_step_line_sized(xxsym_space * a0, uint64_t a1, xxsym_space_line_info * a2)
{
    xxsym_space_line_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a2, XXSYM_SPACE_LINE_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_space_next_step_line(a0, a1, &value);
    xxsym_sized_copy(a2, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_space_get_func_at_sized(xxsym_space * a0, uint64_t a1, xxsym_space_func_info * a2)
{
    xxsym_space_func_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a2, XXSYM_SPACE_FUNC_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_space_get_func_at(a0, a1, &value);
    xxsym_sized_copy(a2, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_space_get_func_by_id_sized(xxsym_space * a0, xxsym_mapping_id a1, xxsym_symbol_id a2, xxsym_space_func_info * a3)
{
    xxsym_space_func_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a3, XXSYM_SPACE_FUNC_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_space_get_func_by_id(a0, a1, a2, &value);
    xxsym_sized_copy(a3, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_space_get_inline_stack_sized(xxsym_space * a0, uint64_t a1, xxsym_space_inline_stack * a2)
{
    xxsym_space_inline_stack value;
    xxsym_status status;
    if (!xxsym_sized_valid(a2, XXSYM_SPACE_INLINE_STACK_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_space_get_inline_stack(a0, a1, &value);
    xxsym_sized_copy(a2, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_space_resolve_address_ex_sized(xxsym_space * a0, uint64_t a1, uint32_t a2, const xxsym_query_filter * a3, xxsym_symbol_info * a4)
{
    xxsym_symbol_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a4, XXSYM_SYMBOL_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_space_resolve_address_ex(a0, a1, a2, a3, &value);
    xxsym_sized_copy(a4, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_space_addr_to_line_ex_sized(xxsym_space * a0, uint64_t a1, uint32_t a2, xxsym_line_info * a3)
{
    xxsym_line_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a3, XXSYM_LINE_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_space_addr_to_line_ex(a0, a1, a2, &value);
    xxsym_sized_copy(a3, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_space_get_func_at_ex_sized(xxsym_space * a0, uint64_t a1, uint32_t a2, xxsym_space_func_info * a3)
{
    xxsym_space_func_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a3, XXSYM_SPACE_FUNC_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_space_get_func_at_ex(a0, a1, a2, &value);
    xxsym_sized_copy(a3, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_space_get_inline_stack_ex_sized(xxsym_space * a0, uint64_t a1, uint32_t a2, xxsym_space_inline_stack * a3)
{
    xxsym_space_inline_stack value;
    xxsym_status status;
    if (!xxsym_sized_valid(a3, XXSYM_SPACE_INLINE_STACK_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_space_get_inline_stack_ex(a0, a1, a2, &value);
    xxsym_sized_copy(a3, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_eval_location_sized(const xxsym_module * a0, const xxsym_loc_list * a1, const xxsym_eval_context * a2, xxsym_eval_result * a3)
{
    xxsym_eval_result value;
    xxsym_status status;
    if (!xxsym_sized_valid(a3, XXSYM_EVAL_RESULT_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_eval_location(a0, a1, a2, &value);
    xxsym_sized_copy(a3, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_eval_location_ex_sized(const xxsym_module * a0, const xxsym_location_ex * a1, const xxsym_eval_context * a2, xxsym_eval_result * a3)
{
    xxsym_eval_result value;
    xxsym_status status;
    if (!xxsym_sized_valid(a3, XXSYM_EVAL_RESULT_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_eval_location_ex(a0, a1, a2, &value);
    xxsym_sized_copy(a3, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_module_get_unwind_info_sized(xxsym_module * a0, uint64_t a1, xxsym_unwind_info * a2)
{
    xxsym_unwind_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a2, XXSYM_UNWIND_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_module_get_unwind_info(a0, a1, &value);
    xxsym_sized_copy(a2, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_space_get_unwind_info_sized(xxsym_space * a0, uint64_t a1, xxsym_unwind_info * a2)
{
    xxsym_unwind_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a2, XXSYM_UNWIND_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_space_get_unwind_info(a0, a1, &value);
    xxsym_sized_copy(a2, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_unwind_step_sized(xxsym_module * a0, const xxsym_unwind_context * a1, xxsym_unwind_result * a2)
{
    xxsym_unwind_result value;
    xxsym_status status;
    if (!xxsym_sized_valid(a2, XXSYM_UNWIND_RESULT_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_unwind_step(a0, a1, &value);
    xxsym_sized_copy(a2, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_space_unwind_step_sized(xxsym_space * a0, const xxsym_unwind_context * a1, xxsym_unwind_result * a2)
{
    xxsym_unwind_result value;
    xxsym_status status;
    if (!xxsym_sized_valid(a2, XXSYM_UNWIND_RESULT_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_space_unwind_step(a0, a1, &value);
    xxsym_sized_copy(a2, &value, sizeof(value));
    return status;
}





xxsym_status xxsym_adapter_unwind_step_sized(xxsym_adapter * a0, const xxsym_unwind_context * a1, xxsym_unwind_result * a2)
{
    xxsym_unwind_result value;
    xxsym_status status;
    if (!xxsym_sized_valid(a2, XXSYM_UNWIND_RESULT_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_adapter_unwind_step(a0, a1, &value);
    xxsym_sized_copy(a2, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_function_view_callee_sized(const xxsym_function_view * a0, uint64_t a1, xxsym_func_info * a2)
{
    xxsym_func_info value;
    xxsym_status status;
    if (!xxsym_sized_valid(a2, XXSYM_FUNC_INFO_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_function_view_callee(a0, a1, &value);
    xxsym_sized_copy(a2, &value, sizeof(value));
    return status;
}

xxsym_status xxsym_space_get_inline_frames_sized(xxsym_space *space, uint64_t va, uint32_t flags, xxsym_mapping_info *mapping, xxsym_inline_stack_ex *out)
{
    xxsym_mapping_info map = {0};
    xxsym_inline_stack_ex value;
    xxsym_status status;
    if (!xxsym_sized_valid(out, XXSYM_INLINE_STACK_EX_SIZE_V3) || (mapping && !xxsym_sized_valid(mapping, XXSYM_MAPPING_INFO_SIZE_V3)))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    memcpy(&value, out, out->struct_size < sizeof(value) ? out->struct_size : sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_space_get_inline_frames(space, va, flags, mapping ? &map : NULL, &value);
    xxsym_sized_copy(out, &value, sizeof(value));
    if (mapping)
        xxsym_sized_copy(mapping, &map, sizeof(map));
    return status;
}

xxsym_status xxsym_space_inline_step_out_sized(xxsym_space *space, uint64_t va, uint32_t flags, xxsym_mapping_info *mapping, xxsym_inline_step_out *out)
{
    xxsym_mapping_info map = {0};
    xxsym_inline_step_out value;
    xxsym_status status;
    if (!xxsym_sized_valid(out, XXSYM_INLINE_STEP_OUT_SIZE_V3) || (mapping && !xxsym_sized_valid(mapping, XXSYM_MAPPING_INFO_SIZE_V3)))
        return XXSYM_E_INVALID_ARGUMENT;
    memset(&value, 0, sizeof(value));
    value.struct_size = sizeof(value);
    status = xxsym_space_inline_step_out(space, va, flags, mapping ? &map : NULL, &value);
    xxsym_sized_copy(out, &value, sizeof(value));
    if (mapping)
        xxsym_sized_copy(mapping, &map, sizeof(map));
    return status;
}
