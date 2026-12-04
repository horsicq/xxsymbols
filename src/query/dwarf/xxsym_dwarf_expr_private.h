/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_DWARF_EXPR_PRIVATE_H
#define XXSYM_DWARF_EXPR_PRIVATE_H
#include "../xxsym_query_backend.h"
/* Unit context of DWARF expressions. The DWARF provider records, for every
 * expression it hands out, the compilation unit the bytes belong to. A context
 * pointer is opaque to callers, owned by the provider and valid until the
 * module's final release. The evaluator needs it for operators that name CU
 * relative DIEs (typed stack entries, DW_OP_call*), .debug_addr entries
 * (DW_OP_addrx / DW_OP_constx) and for call-site parameter lookups. */

/* Dispatcher: state of the module's native provider for source, or NULL when
 * the module has no such provider or it is not the built-in implementation. */
void *xxsym_query_native_state(const xxsym_module *, xxsym_source);

/* Context recorded for expression bytes handed out by this provider (also by
 * its split-DWARF parts), or NULL. */
const void *xxsym_dw_expr_find(void *state, const uint8_t *bytes);
/* find may return an internal ambiguity marker; never dereference/expose it. */
bool xxsym_dw_expr_ambiguous(const void *context);
/* True when context is one of this provider's unit contexts. */
bool xxsym_dw_expr_owns(void *state, const void *context);
void xxsym_dw_expr_unit(const void *context, uint64_t *unit_offset, uint32_t *version, uint8_t *offset_size,
                        uint8_t *address_size);
/* DW_TAG_base_type at a CU-relative offset: DW_AT_byte_size and DW_AT_encoding. */
xxsym_status xxsym_dw_expr_base_type(const void *context, uint64_t offset, uint32_t *byte_size, uint32_t *encoding);
/* .debug_addr entry of the unit (a link-time address or a constant). */
xxsym_status xxsym_dw_expr_address(const void *context, uint64_t index, uint64_t *address);
/* DW_AT_location of the DIE a DW_OP_call2/call4 (CU-relative offset) or
 * DW_OP_call_ref (.debug_info offset) names, selected for pc_rva. A DIE
 * without a live location yields OK with out->byte_count == 0 (no effect). */
xxsym_status xxsym_dw_expr_call(const void *context, uint64_t offset, bool info_offset, uint64_t pc_rva,
                                xxsym_location *out, const void **out_context);
/* DW_AT_call_value of the call-site parameter passed in dwarf_register at the
 * call whose return address is return_rva. callee (raw name of the called
 * function, may be NULL) rejects call sites that name another target, which
 * is how an intervening tail call shows up. No usable record => UNAVAILABLE. */
xxsym_status xxsym_dw_call_site_value(void *state, uint64_t return_rva, uint32_t dwarf_register, const char *callee,
                                      xxsym_location *out, const void **out_context);
/* Bookkeeping sizes, for tests: expressions with a recorded unit context and
 * decoded DW_OP_call targets / call-site values kept for the module lifetime. */
void xxsym_dw_expr_stats(void *state, size_t *contexts, size_t *cached);
#endif
