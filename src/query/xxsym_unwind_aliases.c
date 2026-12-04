/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsym_sized.h"
xxsym_status xxsym_module_unwind_step(xxsym_module *m, const xxsym_unwind_context *c, xxsym_unwind_result *r)
{
    return xxsym_unwind_step_sized(m, c, r);
}
xxsym_status xxsym_unwind_context_set_registers_sized(xxsym_unwind_context *c, const xxsym_register_set_ex *in,
                                                  const xxsym_register_set_ex *out)
{
    if (!c || c->struct_size != sizeof(*c) || !xxsym_sized_valid(in, XXSYM_REGISTER_SET_EX_SIZE_V3) ||
        !xxsym_sized_valid(out, XXSYM_REGISTER_SET_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    c->input = in->value;
    c->output = out->value;
    return XXSYM_OK;
}
xxsym_status xxsym_module_get_unwind_rule_ex(xxsym_module *m, uint64_t rva, size_t i, xxsym_unwind_rule_ex *out)
{
    xxsym_unwind_info info;
    xxsym_unwind_rule_ex value = {0};
    xxsym_status status;
    if (!xxsym_sized_valid(out, XXSYM_UNWIND_RULE_EX_SIZE_V3))
        return XXSYM_E_INVALID_ARGUMENT;
    status = xxsym_module_get_unwind_info(m, rva, &info);
    if (status == XXSYM_OK && i >= info.rule_count)
        status = XXSYM_E_NOT_FOUND;
    if (status == XXSYM_OK)
        value.value = info.rules[i];
    xxsym_sized_copy(out, &value, sizeof(value));
    return status;
}
