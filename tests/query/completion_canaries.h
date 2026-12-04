/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
static int canaries(void)
{
    {
        struct { xxsym_unwind_result value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_adapter_unwind_step_sized(NULL, NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_adapter_unwind_step_sized(NULL, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_adapter_unwind_step_sized(NULL, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_func_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_function_view_callee_sized(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_function_view_callee_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_function_view_callee_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_names_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_name_cache_get_sized(NULL, NULL, NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_name_cache_get_sized(NULL, NULL, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_name_cache_get_sized(NULL, NULL, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_variable_binding_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_function_view_variable_sized(NULL, 0, NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_function_view_variable_sized(NULL, 0, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_function_view_variable_sized(NULL, 0, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_analysis_counts_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_adapter_analyze_sized(NULL, NULL, NULL, NULL, NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_adapter_analyze_sized(NULL, NULL, NULL, NULL, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_adapter_analyze_sized(NULL, NULL, NULL, NULL, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_eval_result value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_eval_location_sized(NULL, NULL, NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_eval_location_sized(NULL, NULL, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_eval_location_sized(NULL, NULL, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_eval_result value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_eval_location_ex_sized(NULL, NULL, NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_eval_location_ex_sized(NULL, NULL, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_eval_location_ex_sized(NULL, NULL, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_location_piece_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_location_get_piece_ex(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_location_get_piece_ex(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_location_get_piece_ex(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_loc_range_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_loc_list_get_range_ex(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_loc_list_get_range_ex(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_loc_list_get_range_ex(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_symbol_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_resolve_address_ex_sized(NULL, 0, 0, NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_resolve_address_ex_sized(NULL, 0, 0, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_resolve_address_ex_sized(NULL, 0, 0, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_line_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_addr_to_line_ex_sized(NULL, 0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_addr_to_line_ex_sized(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_addr_to_line_ex_sized(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_func_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_get_func_at_ex_sized(NULL, 0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_get_func_at_ex_sized(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_get_func_at_ex_sized(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_inline_stack value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_get_inline_stack_ex_sized(NULL, 0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_get_inline_stack_ex_sized(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_get_inline_stack_ex_sized(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_func_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_get_frame_func_sized(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_get_frame_func_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_get_frame_func_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_eval_result value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_eval_variable_sized(NULL, NULL, NULL, NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_eval_variable_sized(NULL, NULL, NULL, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_eval_variable_sized(NULL, NULL, NULL, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_module_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_get_info_sized(NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_get_info_sized(NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_get_info_sized(NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_symbol_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_resolve_address_sized(NULL, 0, NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_resolve_address_sized(NULL, 0, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_resolve_address_sized(NULL, 0, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_symbol_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_resolve_name_sized(NULL, NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_resolve_name_sized(NULL, NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_resolve_name_sized(NULL, NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_line_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_addr_to_line_sized(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_addr_to_line_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_addr_to_line_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_inline_stack value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_get_inline_stack_sized(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_get_inline_stack_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_get_inline_stack_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_line_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_next_step_line_sized(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_next_step_line_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_next_step_line_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_func_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_get_func_at_sized(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_get_func_at_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_get_func_at_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_func_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_get_func_by_id_sized(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_get_func_by_id_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_get_func_by_id_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_il_sequence_point value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_il_addr_to_line_sized(NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_il_addr_to_line_sized(NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_il_addr_to_line_sized(NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_il_method_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_il_get_method_sized(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_il_get_method_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_il_get_method_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_il_metadata value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_il_get_metadata_sized(NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_il_get_metadata_sized(NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_il_get_metadata_sized(NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_mapping_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_space_find_module_sized(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_space_find_module_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_space_find_module_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_mapping_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_space_get_module_sized(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_space_get_module_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_space_get_module_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_space_address value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_space_rva_to_va_sized(NULL, 0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_space_rva_to_va_sized(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_space_rva_to_va_sized(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_symbol_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_space_resolve_address_sized(NULL, 0, NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_space_resolve_address_sized(NULL, 0, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_space_resolve_address_sized(NULL, 0, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_symbol_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_space_resolve_name_sized(NULL, NULL, NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_space_resolve_name_sized(NULL, NULL, NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_space_resolve_name_sized(NULL, NULL, NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_line_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_space_addr_to_line_sized(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_space_addr_to_line_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_space_addr_to_line_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_space_line_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_space_next_step_line_sized(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_space_next_step_line_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_space_next_step_line_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_space_func_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_space_get_func_at_sized(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_space_get_func_at_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_space_get_func_at_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_space_func_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_space_get_func_by_id_sized(NULL, 0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_space_get_func_by_id_sized(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_space_get_func_by_id_sized(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_space_inline_stack value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_space_get_inline_stack_sized(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_space_get_inline_stack_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_space_get_inline_stack_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_symbol_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_space_resolve_address_ex_sized(NULL, 0, 0, NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_space_resolve_address_ex_sized(NULL, 0, 0, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_space_resolve_address_ex_sized(NULL, 0, 0, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_line_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_space_addr_to_line_ex_sized(NULL, 0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_space_addr_to_line_ex_sized(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_space_addr_to_line_ex_sized(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_space_func_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_space_get_func_at_ex_sized(NULL, 0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_space_get_func_at_ex_sized(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_space_get_func_at_ex_sized(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_space_inline_stack value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_space_get_inline_stack_ex_sized(NULL, 0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_space_get_inline_stack_ex_sized(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_space_get_inline_stack_ex_sized(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_variable_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_get_variable_ex(NULL, 0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_get_variable_ex(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_get_variable_ex(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_scope_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_get_scope_ex(NULL, 0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_get_scope_ex(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_get_scope_ex(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_il_scope_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_il_get_scope_ex(NULL, 0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_il_get_scope_ex(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_il_get_scope_ex(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_variable_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_il_get_variable_ex(NULL, 0, 0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_il_get_variable_ex(NULL, 0, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_il_get_variable_ex(NULL, 0, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_il_async_step_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_il_get_async_step_ex(NULL, 0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_il_get_async_step_ex(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_il_get_async_step_ex(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_il_document_info_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_il_get_document_ex(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_il_get_document_ex(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_il_get_document_ex(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_il_local_details_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_il_get_local_details_ex(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_il_get_local_details_ex(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_il_get_local_details_ex(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_il_import_scope_info_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_il_get_import_scope_ex(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_il_get_import_scope_ex(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_il_get_import_scope_ex(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_il_import_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_il_get_import_ex(NULL, 0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_il_get_import_ex(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_il_get_import_ex(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_il_method_details_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_il_get_method_details_ex(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_il_get_method_details_ex(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_il_get_method_details_ex(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_il_hoisted_scope_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_il_get_hoisted_scope_ex(NULL, 0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_il_get_hoisted_scope_ex(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_il_get_hoisted_scope_ex(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_il_blob_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_il_get_source_link_ex(NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_il_get_source_link_ex(NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_il_get_source_link_ex(NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_reg_desc_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_reg_from_codeview_sized(0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_reg_from_codeview_sized(0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_reg_from_codeview_sized(0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_reg_desc_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_reg_from_dwarf_sized(0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_reg_from_dwarf_sized(0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_reg_from_dwarf_sized(0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_reg_mapping_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_reg_table_entry_sized(0, 0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_reg_table_entry_sized(0, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_reg_table_entry_sized(0, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_range_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_get_func_range_ex(NULL, 0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_get_func_range_ex(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_get_func_range_ex(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_loc_list_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_variable_get_locations_ex(NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_variable_get_locations_ex(NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_variable_get_locations_ex(NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_inline_stack_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_space_get_inline_frames_sized(NULL, 0, 0, NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_space_get_inline_frames_sized(NULL, 0, 0, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_space_get_inline_frames_sized(NULL, 0, 0, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_inline_step_out value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_space_inline_step_out_sized(NULL, 0, 0, NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_space_inline_step_out_sized(NULL, 0, 0, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_space_inline_step_out_sized(NULL, 0, 0, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_unwind_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_get_unwind_info_sized(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_get_unwind_info_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_get_unwind_info_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_unwind_info value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_space_get_unwind_info_sized(NULL, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_space_get_unwind_info_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_space_get_unwind_info_sized(NULL, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_unwind_result value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_unwind_step_sized(NULL, NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_unwind_step_sized(NULL, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_unwind_step_sized(NULL, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_unwind_result value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_space_unwind_step_sized(NULL, NULL, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_space_unwind_step_sized(NULL, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_space_unwind_step_sized(NULL, NULL, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    {
        struct { xxsym_unwind_rule_ex value; unsigned char tail[16]; unsigned char guard[16]; } b;
        unsigned char saved[sizeof(b)];
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) - 1;
        memcpy(saved, &b, sizeof(b));
        CHECK(xxsym_module_get_unwind_rule_ex(NULL, 0, 0, &b.value) == XXSYM_E_INVALID_ARGUMENT);
        CHECK(!memcmp(saved, &b, sizeof(b)));
        b.value.struct_size = sizeof(b.value);
        (void)xxsym_module_get_unwind_rule_ex(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0xa5));
        memset(&b, 0xa5, sizeof(b));
        b.value.struct_size = sizeof(b.value) + sizeof(b.tail);
        (void)xxsym_module_get_unwind_rule_ex(NULL, 0, 0, &b.value);
        CHECK(b.value.struct_size == sizeof(b.value));
        CHECK(all_bytes(b.tail, sizeof(b.tail), 0));
        CHECK(all_bytes(b.guard, sizeof(b.guard), 0xa5));
    }
    return 0;
}
