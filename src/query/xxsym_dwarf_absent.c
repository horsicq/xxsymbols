/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* DWARF expression helpers of a build without the DWARF provider
 * (XXSYMBOLS_WITH_DWARF=OFF). The location evaluator (dwarf/xxsym_location.c,
 * core) asks the DWARF provider for the unit context of expression bytes and
 * for call-site values. Without that provider no expression has a DWARF unit
 * context and no module has DWARF provider state, so these give the answers
 * the provider's own helpers (dwarf/xxsym_dwarf_inline_private.h) give for a
 * NULL context or state. The query API's provider diagnostics are DWARF's
 * only: a module without a DWARF provider has none. */
#include "dwarf/xxsym_dwarf_expr_private.h"
#include "xxsymbols/xxsym_query.h"

const void *xxsym_dw_expr_find(void *state, const uint8_t *bytes)
{
    (void)state;
    (void)bytes;
    return NULL;
}
bool xxsym_dw_expr_ambiguous(const void *context)
{
    (void)context;
    return false;
}
bool xxsym_dw_expr_owns(void *state, const void *context)
{
    (void)state;
    (void)context;
    return false;
}
void xxsym_dw_expr_unit(const void *context, uint64_t *unit_offset, uint32_t *version, uint8_t *offset_size,
                        uint8_t *address_size)
{
    (void)context;
    if (unit_offset)
        *unit_offset = 0;
    if (version)
        *version = 0;
    if (offset_size)
        *offset_size = 4;
    if (address_size)
        *address_size = 0;
}
xxsym_status xxsym_dw_expr_base_type(const void *context, uint64_t offset, uint32_t *byte_size, uint32_t *encoding)
{
    (void)context;
    (void)offset;
    (void)byte_size;
    (void)encoding;
    return XXSYM_E_INVALID_ARGUMENT;
}
xxsym_status xxsym_dw_expr_address(const void *context, uint64_t index, uint64_t *address)
{
    (void)context;
    (void)index;
    (void)address;
    return XXSYM_E_INVALID_ARGUMENT;
}
xxsym_status xxsym_dw_expr_call(const void *context, uint64_t offset, bool info_offset, uint64_t pc_rva,
                                xxsym_location *out, const void **out_context)
{
    (void)context;
    (void)offset;
    (void)info_offset;
    (void)pc_rva;
    (void)out;
    (void)out_context;
    return XXSYM_E_INVALID_ARGUMENT;
}
xxsym_status xxsym_dw_call_site_value(void *state, uint64_t return_rva, uint32_t dwarf_register, const char *callee,
                                      xxsym_location *out, const void **out_context)
{
    (void)state;
    (void)return_rva;
    (void)dwarf_register;
    (void)callee;
    (void)out;
    (void)out_context;
    return XXSYM_E_UNAVAILABLE;
}
/* xxsym_query.h: "A module without an attached DWARF provider has none; returns OK." */
xxsym_status xxsym_module_enum_diagnostics(xxsym_module *module, xxsym_message_fn fn, void *user)
{
    (void)user;
    if (!module || !fn)
        return XXSYM_E_INVALID_ARGUMENT;
    return XXSYM_OK;
}
