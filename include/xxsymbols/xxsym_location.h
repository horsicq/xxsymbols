/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_LOCATION_H
#define XXSYM_LOCATION_H
#include "xxsymbols/xxsym_regs.h"
#include "xxsymbols/xxsym_sizes.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef struct xxsym_module xxsym_module;
/* All ranges are half-open image-relative byte offsets, never file offsets. */
typedef struct xxsym_range { uint64_t start_rva, end_rva; } xxsym_range;
typedef enum xxsym_location_kind {
    XXSYM_LOC_UNAVAILABLE, XXSYM_LOC_REGISTER, XXSYM_LOC_REG_REL,
    XXSYM_LOC_FRAME_REL, XXSYM_LOC_CFA_REL, XXSYM_LOC_ADDRESS,
    XXSYM_LOC_TLS_OFFSET, XXSYM_LOC_CONSTANT, XXSYM_LOC_PIECES,
    XXSYM_LOC_DWARF_EXPR, XXSYM_LOC_IL_SLOT
} xxsym_location_kind;
typedef struct xxsym_location xxsym_location;
typedef struct xxsym_location_piece {
    const xxsym_location *location;
    uint64_t destination_bit_offset, source_bit_offset, bit_size;
} xxsym_location_piece;
/* A REGISTER is a value; *_REL / ADDRESS / TLS_OFFSET are memory lvalues.
 * address_rva is rebased using eval_context.load_base. Constant/expression
 * bytes are target endian. Piece holes explicitly use LOC_UNAVAILABLE.
 * IL_SLOT is a managed slot, never a native address or register. Its location
 * list entries use has_range=false; the IL scope selects the live interval. */
struct xxsym_location {
    uint32_t struct_size;
    xxsym_location_kind kind;
    xxsym_reg_desc reg;
    int64_t offset;
    uint64_t address_rva;
    const uint8_t *bytes;
    size_t byte_count;
    const xxsym_location_piece *pieces;
    size_t piece_count;
    uint8_t address_size;
    bool big_endian, stack_value;
    uint32_t il_slot;
};
typedef struct xxsym_loc_range {
    bool has_range; /* false = default/full scope, not an empty range */
    xxsym_range range;
    xxsym_location location;
} xxsym_loc_range;
typedef struct xxsym_loc_list { const xxsym_loc_range *items; size_t count; } xxsym_loc_list;
/* Callbacks must fill exactly size bytes or return an error. Registers use
 * the requested slice and target byte order. Memory addresses are load VAs.
 * Callbacks are synchronous, never retained, and must not reenter this module. */
typedef xxsym_status (*xxsym_read_register_fn)(void *, xxsym_reg_desc, void *, size_t);
typedef xxsym_status (*xxsym_write_register_fn)(void *, xxsym_reg_desc, const void *, size_t);
typedef xxsym_status (*xxsym_read_memory_fn)(void *, uint64_t, void *, size_t);
typedef xxsym_status (*xxsym_read_il_slot_fn)(void *, uint32_t, void *, size_t);
typedef struct xxsym_eval_context {
    uint32_t struct_size;
    uint64_t pc_rva, load_base, frame_base, cfa, tls_base;
    bool has_frame_base, has_cfa, has_tls_base;
    uint8_t address_size;
    bool big_endian;
    size_t max_operations, max_stack, max_result_bytes;
    xxsym_read_register_fn read_register;
    xxsym_read_memory_fn read_memory;
    xxsym_read_il_slot_fn read_il_slot;
    void *user;
    xxsym_cancel_fn cancel;
    /* Appended input extension. The original size (offsetof here) is accepted.
     * address_size==0 inherits the module width. Without EXPLICIT_ENDIAN,
     * true selects big endian and false inherits the module byte order.
     * Set EXPLICIT_ENDIAN to explicitly select little or big endian. */
    uint64_t context_flags;
    /* Second appended extension: entry values. The size that ends with
     * context_flags stays accepted. read_entry_register(entry_user, ...)
     * returns a register's value on entry to the function containing pc_rva,
     * with the slice and byte-order rules of read_register; UNAVAILABLE or
     * NOT_FOUND mean it does not know that register. It serves
     * DW_OP_entry_value / DW_OP_GNU_entry_value. When it is NULL or does not
     * know the register and has_caller is set, the value comes from the
     * caller's call-site parameters (DW_TAG_call_site_parameter or the GNU
     * form, DW_AT_call_value) of the call that returns to caller_pc_rva. That
     * expression is evaluated against the caller frame:
     * read_caller_register(caller_user, ...) supplies the registers as
     * unwound to the caller, memory still uses read_memory and user.
     * caller_pc_rva is the unadjusted return address as an RVA in
     * caller_module, or in the evaluated module when caller_module is NULL
     * (then load_base applies and caller_load_base is ignored).
     * caller_frame_base and caller_cfa are optional: a missing frame base is
     * computed from the caller function, a missing CFA from its unwind row.
     * A call site that names another callee (a tail call lies between) is
     * not used; the callee is compared by raw symbol name, so a call site
     * whose name is decorated differently is skipped too (UNAVAILABLE, never
     * a wrong value). No source for an entry value => XXSYM_E_UNAVAILABLE.
     * caller_module is queried during the call and must be serialized like
     * the evaluated module. Expressions nested through entry values,
     * call-site values and DW_OP_call* are limited to 16 levels
     * (XXSYM_E_LIMIT). */
    xxsym_read_register_fn read_entry_register;
    void *entry_user;
    xxsym_read_register_fn read_caller_register;
    void *caller_user;
    const xxsym_module *caller_module;
    uint64_t caller_pc_rva, caller_load_base, caller_frame_base, caller_cfa;
    bool has_caller, has_caller_frame_base, has_caller_cfa;
} xxsym_eval_context;
enum { XXSYM_EVAL_EXPLICIT_ENDIAN = 1u };
typedef enum xxsym_eval_kind { XXSYM_EVAL_ADDRESS, XXSYM_EVAL_VALUE, XXSYM_EVAL_REGISTER } xxsym_eval_kind;
typedef struct xxsym_eval_result {
    uint32_t struct_size;
    xxsym_eval_kind kind;
    uint64_t address; /* load VA, only for EVAL_ADDRESS */
    xxsym_reg_desc reg;
    uint8_t *bytes; /* owned; xxsym_free, also for composite piece results */
    size_t byte_count;
} xxsym_eval_result;
/* Selects pc_rva ranges (including gaps); an explicit range overrides a
 * has_range=false default, including explicit UNAVAILABLE gaps. No live
 * location => E_UNAVAILABLE. stack_value converts a computed address to a
 * value; otherwise memory locations yield an address without reading it.
 * The last matching explicit range wins; when none matches, the last default
 * wins. All entries are checked for invalid ranges, even after a match. */
XXSYM_API xxsym_status xxsym_eval_location(const xxsym_module *, const xxsym_loc_list *,
                                         const xxsym_eval_context *, xxsym_eval_result *);
/* A location with the provider context some DWARF expressions need: base
 * types named by CU-relative offsets (DW_OP_const_type, regval_type,
 * deref_type, convert, reinterpret and their GNU forms), DW_OP_call2 / call4 /
 * call_ref targets and .debug_addr entries (DW_OP_addrx, constx).
 * provider_context is opaque and borrowed: valid until the module's final
 * release, also across rebases; never dereference or free it. NULL means the
 * provider recorded none (other providers, expressions the caller built).
 * Context is keyed by expression pointer identity. If decoded units share
 * that storage with different contexts, lookup/evaluation returns UNAVAILABLE.
 * struct_size uses XXSYM_LOCATION_EX_SIZE_V3 as both input/output minimum,
 * accepts up to XXSYM_STRUCT_SIZE_MAX and returns bytes filled on output. source is the
 * xxsym_source of the context's provider, zero without a context. */
typedef struct xxsym_location_ex {
    uint32_t struct_size;
    uint32_t source;
    xxsym_location location; /* copy of the queried record; payloads stay borrowed */
    const void *provider_context;
    uint64_t unit_offset; /* DWARF: offset of the unit header in its section */
    uint32_t unit_version; /* DWARF: version of that unit */
} xxsym_location_ex;
/* Finds the context of a location this module handed out (function, variable
 * and frame-base locations; matched by the expression bytes). OK with a NULL
 * provider_context when there is none; shared ambiguous storage => UNAVAILABLE. */
XXSYM_API xxsym_status xxsym_module_get_location_ex(xxsym_module *, const xxsym_location *, xxsym_location_ex *);
/* Evaluates one location (no pc range selection) with its context. A context
 * of another module => INVALID_ARGUMENT. xxsym_eval_location,
 * xxsym_eval_variable and the base helpers look the same context up
 * themselves for locations the module handed out, so this entry point is
 * needed only for a location kept apart from its module-owned bytes or
 * built by the caller. A typed entry under DW_OP_stack_value yields a value
 * of the base type's size (integers of 1/2/4/8 bytes, IEEE float/double);
 * other base types and typed operators without a context => UNSUPPORTED.
 * Both operands of a typed operation must have one type (a generic operand
 * joins the typed one, a shift count may be any integer type) and the address
 * operand of DW_OP_deref_type must be generic; otherwise BAD_FORMAT. */
XXSYM_API xxsym_status xxsym_eval_location_ex(const xxsym_module *, const xxsym_location_ex *,
                                            const xxsym_eval_context *, xxsym_eval_result *);

/* Negotiated output counterparts; set output struct_size before calling. */
XXSYM_API xxsym_status xxsym_eval_location_sized(const xxsym_module * a0, const xxsym_loc_list * a1, const xxsym_eval_context * a2, xxsym_eval_result * a3);
XXSYM_API xxsym_status xxsym_eval_location_ex_sized(const xxsym_module * a0, const xxsym_location_ex * a1, const xxsym_eval_context * a2, xxsym_eval_result * a3);

typedef struct xxsym_range_ex { uint32_t struct_size; xxsym_range value; } xxsym_range_ex;
typedef struct xxsym_loc_range_ex { uint32_t struct_size; xxsym_loc_range value; } xxsym_loc_range_ex;
typedef struct xxsym_loc_list_ex { uint32_t struct_size; xxsym_loc_list value; } xxsym_loc_list_ex;
typedef struct xxsym_location_piece_ex { uint32_t struct_size; xxsym_location_piece value; } xxsym_location_piece_ex;
XXSYM_API xxsym_status xxsym_location_get_piece_ex(const xxsym_location *, size_t, xxsym_location_piece_ex *);
XXSYM_API xxsym_status xxsym_loc_list_get_range_ex(const xxsym_loc_list *, size_t, xxsym_loc_range_ex *);

#ifdef __cplusplus
}
#endif
#endif
