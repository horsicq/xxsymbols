/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_UNWIND_H
#define XXSYM_UNWIND_H
#include "xxsymbols/xxsym_query.h"
#ifdef __cplusplus
extern "C" {
#endif
typedef enum xxsym_unwind_kind {
    XXSYM_UNWIND_DWARF_CFI, XXSYM_UNWIND_PE_X64, XXSYM_UNWIND_PE_ARM64,
    XXSYM_UNWIND_PDB_FPO, XXSYM_UNWIND_PDB_FRAMEDATA
} xxsym_unwind_kind;
typedef enum xxsym_unwind_rule_kind {
    XXSYM_RULE_UNDEFINED, XXSYM_RULE_SAME, XXSYM_RULE_REGISTER,
    XXSYM_RULE_CFA_OFFSET, XXSYM_RULE_CFA_VALUE_OFFSET,
    XXSYM_RULE_EXPRESSION, XXSYM_RULE_VALUE_EXPRESSION
} xxsym_unwind_rule_kind;
typedef struct xxsym_unwind_rule {
    xxsym_reg_desc target, source;
    xxsym_unwind_rule_kind kind;
    int64_t offset;
    const uint8_t *expression;
    size_t expression_size;
} xxsym_unwind_rule;
typedef struct xxsym_unwind_info {
    uint32_t struct_size;
    xxsym_unwind_kind kind;
    xxsym_range range;
    xxsym_machine machine;
    xxsym_reg_desc cfa_register, return_register;
    int64_t cfa_offset;
    const uint8_t *cfa_expression;
    size_t cfa_expression_size;
    const xxsym_unwind_rule *rules;
    size_t rule_count;
    const uint8_t *cie, *fde, *unwind_bytes;
    size_t cie_size, fde_size, unwind_size;
    /* Indirect personality/LSDA encodings report the pointer slot RVA;
     * this record has no indirection flags. */
    uint64_t personality_rva, lsda_rva, handler_rva;
    bool has_personality, has_lsda, has_handler, signal_frame, eh_frame;
    uint64_t locals_size, params_size, saved_regs_size, frame_size;
    uint32_t prologue_size, frame_type;
    bool use_bp, chained, packed;
    const char *frame_program;
    /* All sizes above are bytes. FPO locals_dwords/params_dwords multiply
     * by 4, cbSavedRegs is a byte count, never a bitmask. Raw slices/rules
     * and program are borrowed until module release. ARM64 packed/xdata
     * and chained PE data may keep provider-private decoded state below. */
    const void *provider_data;
} xxsym_unwind_info;
typedef struct xxsym_register_set {
    xxsym_machine machine;
    xxsym_read_register_fn read;
    xxsym_write_register_fn write;
    void *user;
} xxsym_register_set;
typedef struct xxsym_unwind_context {
    uint32_t struct_size;
    uint64_t pc, load_base; /* load VAs; module lookup uses pc-load_base */
    /* True for a normal return address requiring architecture adjustment.
     * False for an initial instruction/fault PC and for caller_pc recovered
     * from a result whose signal_frame is true; true for caller_pc
     * recovered from a result whose signal_frame is false. In a loop set it
     * to !result.signal_frame. The selected row's signal flag does not
     * change adjustment of this input PC. */
    bool pc_is_return_address;
    xxsym_register_set input, output; /* output is separate from input */
    xxsym_read_memory_fn read_memory;
    void *memory_user;
    size_t max_operations, max_stack, max_memory_reads;
    xxsym_cancel_fn cancel;
    void *cancel_user;
} xxsym_unwind_context;
typedef struct xxsym_unwind_result {
    uint32_t struct_size;
    /* cfa: DWARF_CFI uses the selected CFI row's CFA. PE_X64, PE_ARM64,
     * PDB_FPO and PDB_FRAMEDATA use the recovered caller SP after
     * architectural return and any RET cleanup (cfa == caller_sp). */
    uint64_t caller_pc, caller_sp, cfa;
    /* caller_pc is an exact interrupted instruction address when true.
     * The next step's input is pc=caller_pc with
     * pc_is_return_address = !signal_frame: false after a signal frame,
     * true after a normal frame (caller_pc is then a return address). */
    bool signal_frame;
    size_t registers_written;
} xxsym_unwind_result;
XXSYM_API xxsym_status xxsym_module_get_unwind_info(xxsym_module *, uint64_t, xxsym_unwind_info *);
XXSYM_API xxsym_status xxsym_space_get_unwind_info(xxsym_space *, uint64_t, xxsym_unwind_info *);
/* Executes every supported DW_CFA opcode / zR,zP,zL,S augmentation,
 * PE x64 chained/epilog and ARM64 packed/xdata rules, FPO and frame programs.
 * No progress/caller PC zero => E_END; resource budget exhaustion => E_LIMIT.
 * Output writes happen only after a successful evaluation; write callback
 * failure may leave partial output, reported as that callback's error. */
XXSYM_API xxsym_status xxsym_unwind_step(xxsym_module *, const xxsym_unwind_context *, xxsym_unwind_result *);
XXSYM_API xxsym_status xxsym_space_unwind_step(xxsym_space *, const xxsym_unwind_context *, xxsym_unwind_result *);

/* Extended ABI-3 records require their complete frozen SIZE_V3 minima.
 * Input tails are ignored. Outputs copy min(capacity, sizeof), zero unknown
 * tail bytes within capacity, and return bytes filled in struct_size.
 * All negotiated sizes are at most XXSYM_STRUCT_SIZE_MAX. Initialize nested
 * context.struct_size to sizeof(xxsym_unwind_context); that legacy input is
 * frozen and exact-size. Zero callback/user/pac_va_bits selects defaults. */
typedef xxsym_status (*xxsym_unwind_authenticate_ra_fn)(
    void *user, xxsym_machine machine, uint64_t signed_pc,
    uint64_t modifier, uint32_t flags, uint64_t *caller_pc);
enum { XXSYM_UNWIND_AUTH_KEY_B = 1u };
enum {
    XXSYM_UNWIND_RA_AUTHENTICATED = 1u,
    XXSYM_UNWIND_RA_STRIPPED = 2u
};
typedef struct xxsym_unwind_context_ex {
    uint32_t struct_size;
    xxsym_unwind_context context;
    /* Synchronous, not retained; callback errors propagate before writes.
     * modifier is DWARF CFA, or SP at Windows pac_sign_lr. Bit 0 selects
     * key B, otherwise A. The callback must return a canonical caller PC. */
    xxsym_unwind_authenticate_ra_fn authenticate_return_address;
    void *authenticate_user;
    /* Zero = 48. Without a callback, retain these low VA bits and fill
     * the high bits from original bit 55, discarding PAC and the TBI tag.
     * Accepted values: 1..56. This strips; it never authenticates. */
    uint32_t pac_va_bits;
} xxsym_unwind_context_ex;
typedef struct xxsym_unwind_result_ex {
    uint32_t struct_size;
    xxsym_unwind_result result;
    uint32_t flags; /* RA_AUTHENTICATED or RA_STRIPPED; zero for unsigned RA. */
} xxsym_unwind_result_ex;
typedef struct xxsym_unwind_info_ex {
    uint32_t struct_size;
    xxsym_unwind_info info;
    /* An indirect RVA identifies a pointer slot, never a dereferenced target.
     * These flags are false when absent and for PE unwind records. */
    bool personality_indirect, lsda_indirect;
} xxsym_unwind_info_ex;
XXSYM_API xxsym_status xxsym_module_get_unwind_info_ex(xxsym_module *, uint64_t, xxsym_unwind_info_ex *);
XXSYM_API xxsym_status xxsym_space_get_unwind_info_ex(xxsym_space *, uint64_t, xxsym_unwind_info_ex *);
XXSYM_API xxsym_status xxsym_unwind_step_ex(xxsym_module *, const xxsym_unwind_context_ex *, xxsym_unwind_result_ex *);
XXSYM_API xxsym_status xxsym_space_unwind_step_ex(xxsym_space *, const xxsym_unwind_context_ex *, xxsym_unwind_result_ex *);

/* Negotiated output counterparts; set output struct_size before calling. */
XXSYM_API xxsym_status xxsym_module_get_unwind_info_sized(xxsym_module * a0, uint64_t a1, xxsym_unwind_info * a2);
XXSYM_API xxsym_status xxsym_space_get_unwind_info_sized(xxsym_space * a0, uint64_t a1, xxsym_unwind_info * a2);
XXSYM_API xxsym_status xxsym_unwind_step_sized(xxsym_module * a0, const xxsym_unwind_context * a1, xxsym_unwind_result * a2);
XXSYM_API xxsym_status xxsym_space_unwind_step_sized(xxsym_space * a0, const xxsym_unwind_context * a1, xxsym_unwind_result * a2);

/* Negotiated envelopes. Embedded legacy value layouts remain frozen. */
typedef struct xxsym_register_set_ex {
    uint32_t struct_size;
    xxsym_register_set value;
} xxsym_register_set_ex;
typedef struct xxsym_unwind_rule_ex {
    uint32_t struct_size;
    xxsym_unwind_rule value;
} xxsym_unwind_rule_ex;


/* New module names preserve VA/base inputs and negotiate output struct_size. */
XXSYM_API xxsym_status xxsym_module_unwind_step(xxsym_module *, const xxsym_unwind_context *, xxsym_unwind_result *);
XXSYM_API xxsym_status xxsym_unwind_context_set_registers_sized(xxsym_unwind_context *, const xxsym_register_set_ex *, const xxsym_register_set_ex *);
XXSYM_API xxsym_status xxsym_module_get_unwind_rule_ex(xxsym_module *, uint64_t rva, size_t, xxsym_unwind_rule_ex *);

#ifdef __cplusplus
}
#endif
#endif
