/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_SIZES_H
#define XXSYM_SIZES_H
#include <stdint.h>
#include <stddef.h>
/* Reject implausible capacities before reading records or clearing tails. */
#define XXSYM_STRUCT_SIZE_MAX 65536u
/* Frozen ABI 3 output/input envelope sizes.
 * Never update these when appending fields. Embedded legacy layouts stay frozen. */
#ifdef __cplusplus
#define XXSYM_V3_ALIGNOF(type) alignof(type)
#else
#define XXSYM_V3_ALIGNOF(type) _Alignof(type)
#endif
#define XXSYM_V3_PREFIX(type, last, align_type) \
    ((offsetof(type, last) + sizeof(((type *)0)->last) + XXSYM_V3_ALIGNOF(align_type) - 1) / \
     XXSYM_V3_ALIGNOF(align_type) * XXSYM_V3_ALIGNOF(align_type))
/* Pre-round-3 inputs remain exact-size (eval_context keeps its three
 * published sizes). These constants publish their current frozen layouts.
 * New ABI-3 input records accept this minimum through STRUCT_SIZE_MAX. */
#define XXSYM_QUERY_FILTER_SIZE_V3 XXSYM_V3_PREFIX(xxsym_query_filter, user, uint64_t)
#define XXSYM_MODULE_OPTIONS_SIZE_V3 XXSYM_V3_PREFIX(xxsym_module_options, user, uint64_t)
#define XXSYM_UNWIND_CONTEXT_SIZE_V3 XXSYM_V3_PREFIX(xxsym_unwind_context, cancel_user, uint64_t)
#define XXSYM_UNWIND_CONTEXT_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_unwind_context_ex, pac_va_bits, uint64_t)
#define XXSYM_EVAL_CONTEXT_SIZE_V3 XXSYM_V3_PREFIX(xxsym_eval_context, has_caller_cfa, uint64_t)
#define XXSYM_LOCATION_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_location_ex, unit_version, uint64_t)
#if defined(_WIN32)
#if UINTPTR_MAX == UINT64_MAX
#define XXSYM_ADAPTER_EVENT_EX_SIZE_V3 64u
#define XXSYM_ANALYSIS_COUNTS_EX_SIZE_V3 48u
#define XXSYM_BINDING_CONTEXT_EX_SIZE_V3 48u
#define XXSYM_EVAL_RESULT_SIZE_V3 40u
#define XXSYM_FUNC_INFO_SIZE_V3 280u
#define XXSYM_IL_ASYNC_STEP_EX_SIZE_V3 16u
#define XXSYM_IL_BLOB_EX_SIZE_V3 24u
#define XXSYM_IL_DOCUMENT_INFO_EX_SIZE_V3 96u
#define XXSYM_IL_HOISTED_SCOPE_EX_SIZE_V3 12u
#define XXSYM_IL_IMPORT_EX_SIZE_V3 56u
#define XXSYM_IL_IMPORT_SCOPE_INFO_EX_SIZE_V3 32u
#define XXSYM_IL_LOCAL_DETAILS_EX_SIZE_V3 64u
#define XXSYM_IL_LOCATION_EX_SIZE_V3 24u
#define XXSYM_IL_METADATA_SIZE_V3 88u
#define XXSYM_IL_METHOD_DETAILS_EX_SIZE_V3 56u
#define XXSYM_IL_METHOD_INFO_SIZE_V3 56u
#define XXSYM_IL_SCOPE_EX_SIZE_V3 40u
#define XXSYM_IL_SEQUENCE_POINT_SIZE_V3 112u
#define XXSYM_INLINE_FRAME_EX_SIZE_V3 288u
#define XXSYM_INLINE_STACK_SIZE_V3 24u
#define XXSYM_INLINE_STACK_EX_SIZE_V3 32u
#define XXSYM_INLINE_STEP_OUT_SIZE_V3 136u
#define XXSYM_LINE_INFO_SIZE_V3 96u
#define XXSYM_LOC_LIST_EX_SIZE_V3 24u
#define XXSYM_LOC_RANGE_EX_SIZE_V3 104u
#define XXSYM_LOCATION_PIECE_EX_SIZE_V3 40u
#define XXSYM_MAPPING_INFO_SIZE_V3 48u
#define XXSYM_MODULE_INFO_SIZE_V3 64u
#define XXSYM_NAME_HINT_EX_SIZE_V3 32u
#define XXSYM_NAMES_EX_SIZE_V3 32u
#define XXSYM_RANGE_EX_SIZE_V3 24u
#define XXSYM_REG_DESC_EX_SIZE_V3 12u
#define XXSYM_REG_MAPPING_EX_SIZE_V3 32u
#define XXSYM_REGISTER_SET_EX_SIZE_V3 40u
#define XXSYM_SCOPE_EX_SIZE_V3 32u
#define XXSYM_SECTION_ADDRESS_SIZE_V3 16u
#define XXSYM_SECTION_INFO_SIZE_V3 48u
#define XXSYM_SPACE_ADDRESS_SIZE_V3 72u
#define XXSYM_SPACE_FUNC_INFO_SIZE_V3 336u
#define XXSYM_SPACE_INLINE_STACK_SIZE_V3 72u
#define XXSYM_SPACE_LINE_INFO_SIZE_V3 152u
#define XXSYM_SYMBOL_INFO_SIZE_V3 120u
#define XXSYM_UNWIND_INFO_SIZE_V3 232u
#define XXSYM_UNWIND_INFO_EX_SIZE_V3 248u
#define XXSYM_UNWIND_RESULT_SIZE_V3 48u
#define XXSYM_UNWIND_RESULT_EX_SIZE_V3 64u
#define XXSYM_UNWIND_RULE_EX_SIZE_V3 56u
#define XXSYM_VARIABLE_BINDING_EX_SIZE_V3 48u
#define XXSYM_VARIABLE_EX_SIZE_V3 64u
#else
#define XXSYM_ADAPTER_EVENT_EX_SIZE_V3 48u
#define XXSYM_ANALYSIS_COUNTS_EX_SIZE_V3 24u
#define XXSYM_BINDING_CONTEXT_EX_SIZE_V3 48u
#define XXSYM_EVAL_RESULT_SIZE_V3 32u
#define XXSYM_FUNC_INFO_SIZE_V3 216u
#define XXSYM_IL_ASYNC_STEP_EX_SIZE_V3 16u
#define XXSYM_IL_BLOB_EX_SIZE_V3 12u
#define XXSYM_IL_DOCUMENT_INFO_EX_SIZE_V3 64u
#define XXSYM_IL_HOISTED_SCOPE_EX_SIZE_V3 12u
#define XXSYM_IL_IMPORT_EX_SIZE_V3 32u
#define XXSYM_IL_IMPORT_SCOPE_INFO_EX_SIZE_V3 20u
#define XXSYM_IL_LOCAL_DETAILS_EX_SIZE_V3 48u
#define XXSYM_IL_LOCATION_EX_SIZE_V3 16u
#define XXSYM_IL_METADATA_SIZE_V3 44u
#define XXSYM_IL_METHOD_DETAILS_EX_SIZE_V3 32u
#define XXSYM_IL_METHOD_INFO_SIZE_V3 40u
#define XXSYM_IL_SCOPE_EX_SIZE_V3 24u
#define XXSYM_IL_SEQUENCE_POINT_SIZE_V3 96u
#define XXSYM_INLINE_FRAME_EX_SIZE_V3 240u
#define XXSYM_INLINE_STACK_SIZE_V3 12u
#define XXSYM_INLINE_STACK_EX_SIZE_V3 20u
#define XXSYM_INLINE_STEP_OUT_SIZE_V3 112u
#define XXSYM_LINE_INFO_SIZE_V3 80u
#define XXSYM_LOC_LIST_EX_SIZE_V3 12u
#define XXSYM_LOC_RANGE_EX_SIZE_V3 88u
#define XXSYM_LOCATION_PIECE_EX_SIZE_V3 40u
#define XXSYM_MAPPING_INFO_SIZE_V3 48u
#define XXSYM_MODULE_INFO_SIZE_V3 56u
#define XXSYM_NAME_HINT_EX_SIZE_V3 20u
#define XXSYM_NAMES_EX_SIZE_V3 20u
#define XXSYM_RANGE_EX_SIZE_V3 24u
#define XXSYM_REG_DESC_EX_SIZE_V3 12u
#define XXSYM_REG_MAPPING_EX_SIZE_V3 20u
#define XXSYM_REGISTER_SET_EX_SIZE_V3 20u
#define XXSYM_SCOPE_EX_SIZE_V3 20u
#define XXSYM_SECTION_ADDRESS_SIZE_V3 16u
#define XXSYM_SECTION_INFO_SIZE_V3 48u
#define XXSYM_SPACE_ADDRESS_SIZE_V3 72u
#define XXSYM_SPACE_FUNC_INFO_SIZE_V3 272u
#define XXSYM_SPACE_INLINE_STACK_SIZE_V3 64u
#define XXSYM_SPACE_LINE_INFO_SIZE_V3 136u
#define XXSYM_SYMBOL_INFO_SIZE_V3 96u
#define XXSYM_UNWIND_INFO_SIZE_V3 184u
#define XXSYM_UNWIND_INFO_EX_SIZE_V3 200u
#define XXSYM_UNWIND_RESULT_SIZE_V3 40u
#define XXSYM_UNWIND_RESULT_EX_SIZE_V3 56u
#define XXSYM_UNWIND_RULE_EX_SIZE_V3 48u
#define XXSYM_VARIABLE_BINDING_EX_SIZE_V3 40u
#define XXSYM_VARIABLE_EX_SIZE_V3 56u
#endif
#else
/* A frozen last member and its original alignment type describe the same
 * V3 prefix on other ABIs. Appending fields cannot move this named member;
 * neither the current struct sizeof nor its possibly increased alignment
 * participates in the minimum. Embedded legacy value layouts are frozen. */
#define XXSYM_ADAPTER_EVENT_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_adapter_event_ex, value, uint64_t)
#define XXSYM_ANALYSIS_COUNTS_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_analysis_counts_ex, value, uintptr_t)
#define XXSYM_BINDING_CONTEXT_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_binding_context_ex, value, uint64_t)
#define XXSYM_EVAL_RESULT_SIZE_V3 XXSYM_V3_PREFIX(xxsym_eval_result, byte_count, uint64_t)
#define XXSYM_FUNC_INFO_SIZE_V3 XXSYM_V3_PREFIX(xxsym_func_info, variable_count, uint64_t)
#define XXSYM_IL_ASYNC_STEP_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_il_async_step_ex, value, uint32_t)
#define XXSYM_IL_BLOB_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_il_blob_ex, value, uintptr_t)
#define XXSYM_IL_DOCUMENT_INFO_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_il_document_info_ex, value, uintptr_t)
#define XXSYM_IL_HOISTED_SCOPE_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_il_hoisted_scope_ex, value, uint32_t)
#define XXSYM_IL_IMPORT_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_il_import_ex, value, uintptr_t)
#define XXSYM_IL_IMPORT_SCOPE_INFO_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_il_import_scope_info_ex, value, uintptr_t)
#define XXSYM_IL_LOCAL_DETAILS_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_il_local_details_ex, value, uint64_t)
#define XXSYM_IL_LOCATION_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_il_location_ex, value, uintptr_t)
#define XXSYM_IL_METADATA_SIZE_V3 XXSYM_V3_PREFIX(xxsym_il_metadata, source_link, uintptr_t)
#define XXSYM_IL_METHOD_DETAILS_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_il_method_details_ex, value, uintptr_t)
#define XXSYM_IL_METHOD_INFO_SIZE_V3 XXSYM_V3_PREFIX(xxsym_il_method_info, async_step_count, uintptr_t)
#define XXSYM_IL_SCOPE_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_il_scope_ex, value, uintptr_t)
#define XXSYM_IL_SEQUENCE_POINT_SIZE_V3 XXSYM_V3_PREFIX(xxsym_il_sequence_point, line, uint64_t)
#define XXSYM_INLINE_FRAME_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_inline_frame_ex, call_line, uint64_t)
#define XXSYM_INLINE_STACK_SIZE_V3 XXSYM_V3_PREFIX(xxsym_inline_stack, count, uintptr_t)
#define XXSYM_INLINE_STACK_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_inline_stack_ex, count, uintptr_t)
#define XXSYM_INLINE_STEP_OUT_SIZE_V3 XXSYM_V3_PREFIX(xxsym_inline_step_out, call_line, uint64_t)
#define XXSYM_LINE_INFO_SIZE_V3 XXSYM_V3_PREFIX(xxsym_line_info, is_hidden, uint64_t)
#define XXSYM_LOC_LIST_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_loc_list_ex, value, uintptr_t)
#define XXSYM_LOC_RANGE_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_loc_range_ex, value, uint64_t)
#define XXSYM_LOCATION_PIECE_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_location_piece_ex, value, uint64_t)
#define XXSYM_MAPPING_INFO_SIZE_V3 XXSYM_V3_PREFIX(xxsym_mapping_info, name, uint64_t)
#define XXSYM_MODULE_INFO_SIZE_V3 XXSYM_V3_PREFIX(xxsym_module_info, source_mask, uint64_t)
#define XXSYM_NAME_HINT_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_name_hint_ex, value, uintptr_t)
#define XXSYM_NAMES_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_names_ex, value, uintptr_t)
#define XXSYM_RANGE_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_range_ex, value, uint64_t)
#define XXSYM_REG_DESC_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_reg_desc_ex, value, uint32_t)
#define XXSYM_REG_MAPPING_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_reg_mapping_ex, value, uintptr_t)
#define XXSYM_REGISTER_SET_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_register_set_ex, value, uintptr_t)
#define XXSYM_SCOPE_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_scope_ex, value, uintptr_t)
#define XXSYM_SECTION_ADDRESS_SIZE_V3 XXSYM_V3_PREFIX(xxsym_section_address, offset, uint64_t)
#define XXSYM_SECTION_INFO_SIZE_V3 XXSYM_V3_PREFIX(xxsym_section_info, is_relocatable, uint64_t)
#define XXSYM_SPACE_ADDRESS_SIZE_V3 XXSYM_V3_PREFIX(xxsym_space_address, va, uint64_t)
#define XXSYM_SPACE_FUNC_INFO_SIZE_V3 XXSYM_V3_PREFIX(xxsym_space_func_info, function, uint64_t)
#define XXSYM_SPACE_INLINE_STACK_SIZE_V3 XXSYM_V3_PREFIX(xxsym_space_inline_stack, count, uint64_t)
#define XXSYM_SPACE_LINE_INFO_SIZE_V3 XXSYM_V3_PREFIX(xxsym_space_line_info, line, uint64_t)
#define XXSYM_SYMBOL_INFO_SIZE_V3 XXSYM_V3_PREFIX(xxsym_symbol_info, module, uint64_t)
#define XXSYM_UNWIND_INFO_SIZE_V3 XXSYM_V3_PREFIX(xxsym_unwind_info, provider_data, uint64_t)
#define XXSYM_UNWIND_INFO_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_unwind_info_ex, lsda_indirect, uint64_t)
#define XXSYM_UNWIND_RESULT_SIZE_V3 XXSYM_V3_PREFIX(xxsym_unwind_result, registers_written, uint64_t)
#define XXSYM_UNWIND_RESULT_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_unwind_result_ex, flags, uint64_t)
#define XXSYM_UNWIND_RULE_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_unwind_rule_ex, value, uint64_t)
#define XXSYM_VARIABLE_BINDING_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_variable_binding_ex, value, uint64_t)
#define XXSYM_VARIABLE_EX_SIZE_V3 XXSYM_V3_PREFIX(xxsym_variable_ex, value, uint64_t)
#endif
#endif
