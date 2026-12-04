/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsym_adapter_state.h"
#include "../query/xxsym_sized.h"
xxsym_status xxsym_adapter_unload_by_id(xxsym_adapter *a, xxsym_mapping_id id)
{
    xxsym_status status;
    if (!a)
        return XXSYM_E_INVALID_ARGUMENT;
    if (!id)
        return XXSYM_E_NOT_FOUND;
    xx_mutex_lock(a->mutex);
    status = xxsym_space_unload_module(a->space, id);
    xx_mutex_unlock(a->mutex);
    return status;
}
xxsym_status xxsym_module_function_view_open(xxsym_module *m, uint64_t rva, xxsym_function_view **out)
{
    xxsym_module_info info;
    xxsym_status status;
    if (!out)
        return XXSYM_E_INVALID_ARGUMENT;
    *out = NULL;
    status = xxsym_module_get_info(m, &info);
    return status == XXSYM_OK ? xxsym_function_view_open(m, rva, info.load_base, out) : status;
}
xxsym_status xxsym_demangle_name_sized(const char *raw, const xxsym_name_hint_ex *hint, char **out, xxsym_name_scheme *scheme)
{
    if (hint && !xxsym_sized_valid(hint, XXSYM_NAME_HINT_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    return xxsym_demangle_name_ex(raw, hint ? &hint->value : NULL, out, scheme);
}
xxsym_status xxsym_name_cache_get_sized(xxsym_name_cache *cache, const char *raw, const xxsym_name_hint_ex *hint, xxsym_names_ex *out)
{
    xxsym_names_ex value = {0};
    xxsym_status status;
    if (!xxsym_sized_valid(out, XXSYM_NAMES_EX_SIZE_V3) || (hint && !xxsym_sized_valid(hint, XXSYM_NAME_HINT_EX_SIZE_V3)))
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_name_cache_get(cache, raw, hint ? &hint->value : NULL, &value.value);
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}
xxsym_status xxsym_adapter_handle_event_sized(xxsym_adapter *a, const xxsym_adapter_event_ex *event, uint32_t *action)
{
    if (!xxsym_sized_valid(event, XXSYM_ADAPTER_EVENT_EX_SIZE_V3))
    {
        if (action)
            *action = 0;
        return XXSYM_E_INVALID_ARGUMENT;
    }
    return xxsym_adapter_handle_event(a, &event->value, action);
}
xxsym_status xxsym_function_view_variable_sized(const xxsym_function_view *view, size_t i, const xxsym_binding_context_ex *ctx,
                                             xxsym_variable_binding_ex *out)
{
    xxsym_variable_binding_ex value = {0};
    xxsym_status status;
    if (!xxsym_sized_valid(out, XXSYM_VARIABLE_BINDING_EX_SIZE_V3) || (ctx && !xxsym_sized_valid(ctx, XXSYM_BINDING_CONTEXT_EX_SIZE_V3)))
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_function_view_variable(view, i, ctx ? &ctx->value : NULL, &value.value);
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}
xxsym_status xxsym_adapter_analyze_sized(xxsym_module *m, const xxsym_query_filter *filter, xxsym_symbol_fn symbols,
                                      xxsym_function_fn functions, void *user_data, xxsym_analysis_counts_ex *out)
{
    xxsym_analysis_counts_ex value = {0};
    xxsym_status status;
    if (!xxsym_sized_valid(out, XXSYM_ANALYSIS_COUNTS_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_adapter_analyze(m, filter, symbols, functions, user_data, &value.value);
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}
