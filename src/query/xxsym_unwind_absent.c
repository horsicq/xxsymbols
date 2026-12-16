/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Unwind API of a build without the unwinder (XXSYMBOLS_WITH_UNWIND=OFF).
 *
 * src/unwind (the CFI / PE unwind provider, its PE and FPO executors and the
 * step engine) needs xxfclib's PE, ELF, DWARF CFI and PDB readers. Without it
 * the public unwind entry points stay exported: they validate their arguments
 * exactly as src/unwind/xxsym_unwind_step.c does, report the lookup status of
 * xxsym_module_get_unwind_info (NOT_IMPLEMENTED for modules of the built-in
 * providers, which then never carry unwind rules) and otherwise
 * XXSYM_E_NOT_IMPLEMENTED: no frame is ever stepped. Keep the validation in
 * step with xu_step / xu_context_ex there. */
#include "xxsym_sized.h"
#include "symtab/xxsym_native_private.h"
#include <string.h>

static xxsym_status absent_step(xxsym_module *m, const xxsym_unwind_context *c, xxsym_unwind_result *out)
{
    xxsym_module_info meta;
    xxsym_unwind_info u;
    xxsym_status s;
    uint64_t lookup;
    if (out)
    {
        memset(out, 0, sizeof(*out));
    }
    if (!m || !c || !out || c->struct_size != sizeof(*c) || !c->input.read || !c->output.write || c->pc < c->load_base)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    s = xxsym_module_get_info(m, &meta);
    if (s != XXSYM_OK)
    {
        return s;
    }
    if ((c->input.machine && c->input.machine != meta.machine) ||
        (c->output.machine && c->output.machine != meta.machine))
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    if (c->cancel && c->cancel(c->cancel_user))
    {
        return XXSYM_E_CANCELLED;
    }
    lookup = c->pc - c->load_base;
    if (meta.machine == XXSYM_MACHINE_MIPS32 || meta.machine == XXSYM_MACHINE_MIPS64)
    {
        lookup &= ~UINT64_C(1); /* MIPS16/microMIPS ISA tag. */
    }
    if (c->pc_is_return_address)
    {
        /* One byte selects the call or its delay slot for MIPS, including
         * R6 compact calls and tagged two-byte MIPS16/microMIPS calls. */
        uint64_t adjust = meta.machine == XXSYM_MACHINE_MIPS32 || meta.machine == XXSYM_MACHINE_MIPS64 ? 1 :
                          meta.machine == XXSYM_MACHINE_ARM64 ? 4 : meta.machine == XXSYM_MACHINE_ARM32 ? 2 : 1;
        if (lookup < adjust)
        {
            return XXSYM_E_END;
        }
        lookup -= adjust;
    }
    s = xxsym_module_get_unwind_info(m, lookup, &u);
    return s != XXSYM_OK ? s : XXSYM_E_NOT_IMPLEMENTED;
}

xxsym_status xxsym_unwind_step(xxsym_module *m, const xxsym_unwind_context *c, xxsym_unwind_result *out)
{
    return absent_step(m, c, out);
}

#define XU_HAS(c, field) ((c)->struct_size >= offsetof(xxsym_unwind_context_ex, field) + sizeof((c)->field))

static xxsym_status absent_context_ex(const xxsym_unwind_context_ex *c)
{
    if (!xxsym_sized_valid(c, XXSYM_UNWIND_CONTEXT_EX_SIZE_V3) || c->context.struct_size != sizeof(c->context) ||
        (XU_HAS(c, pac_va_bits) && c->pac_va_bits > 56))
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    return XXSYM_OK;
}

xxsym_status xxsym_unwind_step_ex(xxsym_module *m, const xxsym_unwind_context_ex *c, xxsym_unwind_result_ex *out)
{
    xxsym_unwind_result_ex result;
    xxsym_status s;
    s = absent_context_ex(c);
    if (s != XXSYM_OK || !xxsym_sized_valid(out, XXSYM_UNWIND_RESULT_EX_SIZE_V3))
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    memset(&result, 0, sizeof(result));
    s = absent_step(m, &c->context, &result.result);
    xxsym_sized_copy(out, &result, sizeof(result));
    return s;
}

xxsym_status xxsym_space_unwind_step_ex(xxsym_space *space, const xxsym_unwind_context_ex *c,
                                       xxsym_unwind_result_ex *out)
{
    xxsym_unwind_context_ex local;
    xxsym_mapping_info map;
    xxsym_status s = absent_context_ex(c);
    uint64_t lookup;
    size_t size;
    if (s != XXSYM_OK || !xxsym_sized_valid(out, XXSYM_UNWIND_RESULT_EX_SIZE_V3))
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    lookup = xxsym_space_return_lookup(space, c->context.pc, c->context.pc_is_return_address, c->context.input.machine);
    s = xxsym_space_find_module(space, lookup, &map);
    if (s != XXSYM_OK)
    {
        xxsym_unwind_result_ex empty = {0};
        xxsym_sized_copy(out, &empty, sizeof(empty));
        return s;
    }
    memset(&local, 0, sizeof(local));
    size = c->struct_size < sizeof(local) ? c->struct_size : sizeof(local);
    memcpy(&local, c, size);
    local.struct_size = (uint32_t)size;
    local.context.load_base = map.load_base;
    return xxsym_unwind_step_ex(map.module, &local, out);
}

xxsym_status xxsym_module_get_unwind_info_ex(xxsym_module *module, uint64_t rva, xxsym_unwind_info_ex *out)
{
    xxsym_unwind_info_ex result;
    xxsym_status s;
    if (!xxsym_sized_valid(out, XXSYM_UNWIND_INFO_EX_SIZE_V3))
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    memset(&result, 0, sizeof(result));
    s = xxsym_module_get_unwind_info(module, rva, &result.info);
    /* Indirect personality / LSDA flags come from src/unwind records only. */
    xxsym_sized_copy(out, &result, sizeof(result));
    return s;
}

xxsym_status xxsym_space_get_unwind_info_ex(xxsym_space *space, uint64_t va, xxsym_unwind_info_ex *out)
{
    xxsym_mapping_info map;
    xxsym_status s;
    if (!xxsym_sized_valid(out, XXSYM_UNWIND_INFO_EX_SIZE_V3))
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    s = xxsym_space_find_module(space, va, &map);
    if (s == XXSYM_OK)
        return xxsym_module_get_unwind_info_ex(map.module, va - map.load_base, out);
    {
        xxsym_unwind_info_ex empty = {0};
        xxsym_sized_copy(out, &empty, sizeof(empty));
    }
    return s;
}
