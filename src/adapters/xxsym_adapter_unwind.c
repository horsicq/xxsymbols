/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsym_adapter_state.h"

xxsym_status xxsym_adapter_unwind_step(xxsym_adapter *adapter, const xxsym_unwind_context *context,
                                       xxsym_unwind_result *result)
{
    xxsym_status status;
    if (!adapter)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    xx_mutex_lock(adapter->mutex);
    status = xxsym_space_unwind_step(adapter->space, context, result);
    xx_mutex_unlock(adapter->mutex);
    return status;
}

xxsym_status xxsym_adapter_unwind_step_ex(xxsym_adapter *adapter, const xxsym_unwind_context_ex *context,
                                          xxsym_unwind_result_ex *result)
{
    xxsym_status status;
    if (!adapter)
        return XXSYM_E_INVALID_ARGUMENT;
    xx_mutex_lock(adapter->mutex);
    status = xxsym_space_unwind_step_ex(adapter->space, context, result);
    xx_mutex_unlock(adapter->mutex);
    return status;
}
