/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_QUERY_H
#define XXSYM_QUERY_H
#include "xxsymbols/xxsym_location.h"
#include "xxsymbols/xxsym_ctype.h"
#ifdef __cplusplus
extern "C" {
#endif
#define XXSYM_QUERY_ABI_VERSION 3u
#include "xxsymbols/xxsym_sizes.h"
typedef struct xxsym_space xxsym_space;
typedef struct xx_io_device xx_io_device;
struct xxsym_sym_search;
typedef uint64_t xxsym_symbol_id;
typedef uint64_t xxsym_type_id;
typedef uint64_t xxsym_mapping_id;
typedef enum xxsym_calling_convention {
    XXSYM_CC_UNKNOWN, XXSYM_CC_CDECL, XXSYM_CC_STDCALL, XXSYM_CC_FASTCALL,
    XXSYM_CC_THISCALL, XXSYM_CC_VECTORCALL, XXSYM_CC_CLRCALL,
    XXSYM_CC_WIN64, XXSYM_CC_SYSV_AMD64, XXSYM_CC_AAPCS, XXSYM_CC_AAPCS64,
    /* MIPS ABIs (appended in ABI 3): o32 (also Windows MIPS PE/PDB), n32,
     * n64, ELF32 o64, and EABI (EABI32 and EABI64). */
    XXSYM_CC_MIPS_O32, XXSYM_CC_MIPS_N32, XXSYM_CC_MIPS_N64,
    XXSYM_CC_MIPS_O64, XXSYM_CC_MIPS_EABI
} xxsym_calling_convention;
typedef enum xxsym_source {
    XXSYM_SOURCE_NONE = 0, XXSYM_SOURCE_PDB = 1, XXSYM_SOURCE_DWARF = 2,
    XXSYM_SOURCE_SYMTAB = 3, XXSYM_SOURCE_PORTABLE_PDB = 4, XXSYM_SOURCE_UNWIND = 5,
    /* CPython .pyc code objects (appended); addresses are bytecode file offsets */
    XXSYM_SOURCE_PYC = 6
} xxsym_source;
#define XXSYM_SOURCE_BIT(source) (1u << (unsigned)(source))
/* IDs are stable for a module lifetime. Top byte = source; low 56 bits =
 * provider-local identity. Zero as a whole ID means unknown. A type database uses its native uint32 ids;
 * combine those with its source before calling module_get_type. */
#define XXSYM_MAKE_ID(source, local) (((uint64_t)(source) << 56) | ((uint64_t)(local) & UINT64_C(0x00ffffffffffffff)))
#define XXSYM_ID_SOURCE(id) ((xxsym_source)((uint64_t)(id) >> 56))
#define XXSYM_ID_LOCAL(id) ((uint64_t)(id) & UINT64_C(0x00ffffffffffffff))
/* Query threading: externally serialize all operations on a module and every
 * space retaining it, including retain/release and lazy queries. Independent
 * modules/spaces can run concurrently. No callbacks may reenter those objects.
 * xxsym_eval_* also queries eval_context.caller_module when it is set, so
 * that module must be serialized for the call like the evaluated one.
 * Input option strings are read during open only. Cancellation callbacks are used during open only;
 * callback/user storage need only outlive that call for legacy APIs. New lazy
 * section APIs retain options.cancel/user through their last section call. progress is unused by query opens. Strings are UTF-8. Legacy outputs carry
 * struct_size filled by the library, not caller capacity. All _sized calls
 * negotiate capacity; the additional negotiating names are listed below.
 * Pre-round-3 inputs keep their exact-size checks: module_options,
 * query_filter and unwind_context require sizeof; eval_context accepts its
 * three published sizes. Their SIZE_V3 constants document frozen layouts;
 * future growth needs a new input envelope/entry point. New ABI-3 inputs
 * accept struct_size >= their frozen SIZE_V3 minimum and ignore unknown tails.
 * Negotiated records require minimum <= struct_size <= XXSYM_STRUCT_SIZE_MAX
 * (64 KiB); outputs copy min(capacity, sizeof), zero the remaining capacity,
 * and return bytes filled. Reinitialize capacity before each reuse.
 * Borrowed result strings/arrays/types live until final module release, even
 * after rebase; enumeration records themselves live only during the callback.
 * Direct allocated results explicitly say owned and use xxsym_free.
 * module_* addresses and nested ranges are RVAs. space_* inputs are load VAs.
 * va fields in direct symbol/line results apply the standalone/mapping base.
 * Nested borrowed function/inline records use rva fields; nested va is unused.
 * Space symbol.module_name is borrowed from its mapping until mapping removal.
 * All sizes/offsets are bytes unless named bits or IL offsets. */
/* Negotiating entry points besides every _sized function:
 * xxsym_module_unwind_step
 * xxsym_module_il_offset_to_line
 * xxsym_module_get_inline_frames
 * xxsym_space_get_inline_frames
 * xxsym_module_inline_step_out
 * xxsym_space_inline_step_out
 * xxsym_module_get_inline_by_id
 * xxsym_space_get_inline_by_id
 * xxsym_module_get_location_ex
 * xxsym_unwind_step_ex
 * xxsym_space_unwind_step_ex
 * xxsym_module_get_unwind_info_ex
 * xxsym_space_get_unwind_info_ex
 * xxsym_adapter_unwind_step_ex
 * xxsym_module_get_section
 * xxsym_module_resolve_section_address
 * xxsym_module_section_addr_to_line
 * xxsym_module_get_section_func_at
 * xxsym_space_get_mapping_by_id
 * xxsym_space_next_mapping_id
 * xxsym_module_get_variable_ex
 * xxsym_module_get_scope_ex
 * xxsym_module_get_func_range_ex
 * xxsym_module_get_unwind_rule_ex
 * xxsym_variable_get_locations_ex
 * xxsym_location_get_piece_ex
 * xxsym_loc_list_get_range_ex
 * xxsym_module_il_get_scope_ex
 * xxsym_module_il_get_async_step_ex
 * xxsym_module_il_get_variable_ex
 * xxsym_module_il_get_document_ex
 * xxsym_module_il_get_local_details_ex
 * xxsym_module_il_get_import_scope_ex
 * xxsym_module_il_get_method_details_ex
 * xxsym_module_il_get_import_ex
 * xxsym_module_il_get_hoisted_scope_ex
 * xxsym_module_il_get_source_link_ex
 * In the two space inline calls only the frame/step output negotiates;
 * their mapping output has a _sized counterpart. Other legacy _ex names
 * retain library-filled outputs (for example resolve_address_ex).
 * The two new unsuffixed module aliases above negotiate deliberately. */

typedef struct xxsym_module_options {
    uint32_t struct_size, abi_version;
    xxsym_machine machine_hint;
    bool has_load_base, copy_memory, enable_demangle, enable_symtab_fallback;
    bool merge_symtab_gaps, allow_symbol_server;
    /* merge_symtab_gaps attaches symtab alongside debug providers; rows may
     * duplicate debug symbols. false attaches it only without PDB/DWARF.
     * allow_symbol_server permits companion network paths; no HTTP fetch. */
    uint64_t load_base, image_size_hint;
    uint32_t source_mask, fat_slice;
    const char *debug_path;
    const char *const *debug_search_paths;
    size_t debug_search_path_count;
    const struct xxsym_sym_search *symbol_search; /* unused by query opens */
    size_t max_input_bytes, max_records, max_expression_operations;
    xxsym_cancel_fn cancel;
    xxsym_progress_fn progress;
    void *user;
} xxsym_module_options;
typedef struct xxsym_module_info {
    uint32_t struct_size;
    const char *name, *path;
    xxsym_machine machine;
    uint8_t address_size;
    bool big_endian;
    uint64_t preferred_base, load_base, image_size;
    uint32_t source_mask;
} xxsym_module_info;
typedef struct xxsym_mapping_info {
    uint32_t struct_size;
    xxsym_mapping_id id;
    xxsym_module *module; /* borrowed, space retains it */
    uint64_t load_base, image_size;
    const char *name; /* borrowed until mapping removal/space clear */
} xxsym_mapping_info;
enum {
    XXSYM_SYM_FUNCTION=1u, XXSYM_SYM_THUNK=2u, XXSYM_SYM_DATA=4u,
    XXSYM_SYM_TLS=8u, XXSYM_SYM_PUBLIC=16u, XXSYM_SYM_EXPORT=32u,
    XXSYM_SYM_CONSTANT=64u, XXSYM_SYM_LABEL=128u, XXSYM_SYM_ALL=255u,
    XXSYM_MATCH_EXACT=0u, XXSYM_MATCH_NOCASE=1u, XXSYM_MATCH_PREFIX=2u,
    XXSYM_MATCH_GLOB=4u, XXSYM_MATCH_MODULE_NOCASE=8u,
    XXSYM_RESOLVE_DEFAULT=0u, XXSYM_RESOLVE_ALLOW_OUT_OF_SECTION=1u,
    XXSYM_LINE_SNAP_NEXT=1u, XXSYM_LINE_PATH_NOCASE=2u, XXSYM_LINE_PATH_SUFFIX=4u,
    XXSYM_FMT_MODULE_QUALIFIED=1u, XXSYM_FMT_OFFSET=2u,
    /* Family-tagged alternatives detect flags passed to another query family.
     * Existing names and numeric values remain accepted for compatibility. */
    XXSYM_MATCH_FLAGS=0x10000u, XXSYM_RESOLVE_FLAGS=0x20000u,
    XXSYM_LINE_FLAGS=0x40000u, XXSYM_FMT_FLAGS=0x80000u,
    XXSYM_MATCH_EXACT_V2=XXSYM_MATCH_FLAGS,
    XXSYM_MATCH_NOCASE_V2=XXSYM_MATCH_FLAGS | XXSYM_MATCH_NOCASE,
    XXSYM_MATCH_PREFIX_V2=XXSYM_MATCH_FLAGS | XXSYM_MATCH_PREFIX,
    XXSYM_MATCH_GLOB_V2=XXSYM_MATCH_FLAGS | XXSYM_MATCH_GLOB,
    XXSYM_MATCH_MODULE_NOCASE_V2=XXSYM_MATCH_FLAGS | XXSYM_MATCH_MODULE_NOCASE,
    XXSYM_RESOLVE_DEFAULT_V2=XXSYM_RESOLVE_FLAGS,
    XXSYM_RESOLVE_ALLOW_OUT_OF_SECTION_V2=XXSYM_RESOLVE_FLAGS | XXSYM_RESOLVE_ALLOW_OUT_OF_SECTION,
    XXSYM_LINE_SNAP_NEXT_V2=XXSYM_LINE_FLAGS | XXSYM_LINE_SNAP_NEXT,
    XXSYM_LINE_PATH_NOCASE_V2=XXSYM_LINE_FLAGS | XXSYM_LINE_PATH_NOCASE,
    XXSYM_LINE_PATH_SUFFIX_V2=XXSYM_LINE_FLAGS | XXSYM_LINE_PATH_SUFFIX,
    XXSYM_FMT_MODULE_QUALIFIED_V2=XXSYM_FMT_FLAGS | XXSYM_FMT_MODULE_QUALIFIED,
    XXSYM_FMT_OFFSET_V2=XXSYM_FMT_FLAGS | XXSYM_FMT_OFFSET
};
typedef struct xxsym_symbol_info {
    uint32_t struct_size, kind, flags;
    xxsym_source source;
    xxsym_symbol_id id;
    xxsym_type_id type_id;
    const char *name, *raw_name, *qualified_name, *demangled_name, *module_name;
    uint64_t rva, va, size, displacement;
    size_t alias_count; /* >1 for folded functions; enum aliases reports all */
    xxsym_module *module; /* borrowed */
} xxsym_symbol_info;
typedef struct xxsym_query_filter {
    uint32_t struct_size, kind_mask, match_flags, resolve_flags; /* resolve_flags currently unused */
    const char *pattern;
    bool has_range;
    xxsym_range range;
    uint64_t max_distance; /* zero = section-bounded, no extra distance limit */
    size_t limit; /* zero = max_records; max_records truncation => E_LIMIT,
                   * a smaller caller limit stops successfully */
    xxsym_cancel_fn cancel;
    void *user;
} xxsym_query_filter;
/* E_END stops enumeration successfully; other non-OK statuses propagate. */
typedef xxsym_status (*xxsym_symbol_fn)(void *, const xxsym_symbol_info *);
typedef struct xxsym_line_info {
    uint32_t struct_size;
    const char *file;
    uint32_t line, line_end, column, column_end;
    /* Lines/columns 1-based, zero unknown. Convert CodeView columns +1 only
     * when column data exists. FEEFEE and F00F00 stay raw and set hidden. */
    xxsym_range range;
    uint64_t start_va, end_va;
    uint32_t discriminator, checksum_kind;
    const uint8_t *checksum;
    size_t checksum_size;
    bool is_statement, is_prologue_end, is_epilogue_begin, is_hidden;
} xxsym_line_info;
typedef xxsym_status (*xxsym_line_fn)(void *, const xxsym_line_info *);
typedef struct xxsym_inline_frame {
    xxsym_symbol_id symbol_id;
    const char *function_name;
    bool inlined;
    xxsym_line_info line, call_line;
} xxsym_inline_frame;
typedef struct xxsym_inline_stack {
    uint32_t struct_size;
    const xxsym_inline_frame *frames; /* borrowed, innermost first */
    size_t count;
} xxsym_inline_stack;
typedef enum xxsym_var_kind { XXSYM_VAR_PARAM, XXSYM_VAR_LOCAL, XXSYM_VAR_STATIC, XXSYM_VAR_CONSTANT } xxsym_var_kind;
typedef struct xxsym_variable {
    xxsym_symbol_id id;
    const char *name;
    xxsym_type_id type_id;
    xxsym_var_kind kind;
    uint32_t parameter_index, scope_index;
    bool is_this, is_artificial, is_home_copy;
    xxsym_loc_list locations;
} xxsym_variable;
typedef struct xxsym_scope {
    uint32_t parent_index, depth; /* UINT32_MAX means no parent */
    const xxsym_range *ranges;
    size_t range_count;
} xxsym_scope;
enum { XXSYM_FUNC_STATIC=1u, XXSYM_FUNC_MEMBER=2u, XXSYM_FUNC_CONSTRUCTOR=4u,
       XXSYM_FUNC_VIRTUAL=8u, XXSYM_FUNC_NORETURN=16u, XXSYM_FUNC_VARIADIC=32u,
       XXSYM_FUNC_THUNK=64u };
typedef struct xxsym_func_info {
    uint32_t struct_size, flags;
    xxsym_symbol_info symbol;
    const xxsym_range *ranges;
    size_t range_count;
    uint64_t entry_rva, prologue_end_rva, epilogue_start_rva;
    bool has_prologue_end, has_epilogue_start, has_frame;
    uint64_t frame_size, saved_regs_size, params_size;
    xxsym_calling_convention calling_convention;
    xxsym_type_id return_type_id;
    xxsym_loc_list frame_base, parameter_base;
    const xxsym_scope *scopes;
    size_t scope_count;
    const xxsym_variable *variables;
    size_t variable_count;
} xxsym_func_info;
/* Space results identify one mapping, including repeated mappings of a module.
 * struct_size is filled by the library, as for other direct query outputs.
 * Embedded native ranges/entry RVAs stay image-relative. Direct symbol/line
 * VAs use mapping.load_base. Payloads are borrowed as for module results. */
typedef struct xxsym_space_symbol_info {
    uint32_t struct_size;
    xxsym_mapping_info mapping;
    xxsym_symbol_info symbol;
} xxsym_space_symbol_info;
typedef struct xxsym_space_line_info {
    uint32_t struct_size;
    xxsym_mapping_info mapping;
    xxsym_line_info line;
} xxsym_space_line_info;
typedef struct xxsym_space_func_info {
    uint32_t struct_size;
    xxsym_mapping_info mapping;
    xxsym_func_info function;
} xxsym_space_func_info;
typedef struct xxsym_space_address {
    uint32_t struct_size;
    xxsym_mapping_info mapping;
    uint64_t rva, va;
} xxsym_space_address;
typedef struct xxsym_space_inline_stack {
    uint32_t struct_size;
    xxsym_mapping_info mapping;
    xxsym_inline_frame *frames; /* owned array: xxsym_free; NULL when empty; payloads borrowed */
    size_t count;
} xxsym_space_inline_stack;
typedef xxsym_status (*xxsym_space_symbol_fn)(void *, const xxsym_space_symbol_info *);
typedef xxsym_status (*xxsym_space_line_fn)(void *, const xxsym_space_line_info *);
/* New PC-taking variants accept zero or RETURN_ADDRESS. Adjust nonzero PC
 * by -1 before module/range selection, exactly once; zero stays zero. Use zero
 * for instruction/fault PCs and interrupted PCs recovered from signal frames. */
enum { XXSYM_PC_RETURN_ADDRESS = 1u };
XXSYM_API xxsym_status xxsym_module_resolve_address_ex(xxsym_module *, uint64_t, uint32_t, const xxsym_query_filter *, xxsym_symbol_info *);
XXSYM_API xxsym_status xxsym_module_addr_to_line_ex(xxsym_module *, uint64_t, uint32_t, xxsym_line_info *);
XXSYM_API xxsym_status xxsym_module_get_func_at_ex(xxsym_module *, uint64_t, uint32_t, xxsym_func_info *);
XXSYM_API xxsym_status xxsym_module_get_inline_stack_ex(xxsym_module *, uint64_t, uint32_t, xxsym_inline_stack *);
/* Inline frames with identity and extent (ABI 3).
 * inline_id names one inline instance (DWARF: the DW_TAG_inlined_subroutine,
 * PDB: the S_INLINESITE of its function); for the physical frame it is the
 * function's symbol id. It is stable for the module lifetime, also across
 * rebases. Every inline_id is accepted by xxsym_module_get_func_by_id and
 * xxsym_module_get_frame_func; xxsym_module_get_inline_by_id accepts the ids
 * of inline instances only (the physical frame's id is a function). symbol_id
 * repeats xxsym_inline_frame.symbol_id (for PDB the inlinee, shared by all
 * instances of one function). origin_id identifies the inlined function
 * itself, equal for all of its instances (DWARF abstract origin, PDB
 * inlinee); it is an identity only. origin_function_id is the FUNCTION symbol
 * of that function's out-of-line copy when the module has one, else zero.
 * function_id is the physical function, parent_id the enclosing frame's
 * inline_id (zero for the physical frame). depth is 0 for the physical
 * function and counts inline nesting upwards. entry_rva is the instance's
 * entry (DW_AT_entry_pc, else its lowest address; PDB: its first annotated
 * code range). ranges are all code ranges of the instance as RVAs, sorted
 * and merged, borrowed until the final module release; the physical frame
 * reports the function's ranges as xxsym_func_info does. line is the line
 * executing in the frame at the queried pc, call_line the call site in the
 * enclosing frame (struct_size zero when unknown); their VAs use the module
 * or mapping base when the line has a code range. */
typedef struct xxsym_inline_frame_ex {
    uint32_t struct_size, depth;
    xxsym_symbol_id inline_id, symbol_id, origin_id, origin_function_id, function_id, parent_id;
    const char *function_name;
    bool inlined;
    uint64_t entry_rva;
    const xxsym_range *ranges;
    size_t range_count;
    xxsym_line_info line, call_line;
} xxsym_inline_frame_ex;
/* The caller owns the frame array. Inputs: struct_size, frame_struct_size
 * (the caller's sizeof(xxsym_inline_frame_ex), also the array stride),
 * frames and capacity; frame_struct_size must be a multiple of the frame
 * struct's alignment. count receives the number of frames at pc, innermost
 * first, the physical function last. When count exceeds capacity the first
 * capacity frames are filled and the status is BUFFER_TOO_SMALL; capacity 0
 * with frames NULL asks for the count only. */
typedef struct xxsym_inline_stack_ex {
    uint32_t struct_size, frame_struct_size;
    xxsym_inline_frame_ex *frames;
    size_t capacity, count;
} xxsym_inline_stack_ex;
/* Stepping out of the innermost inline frame at pc: run until pc is outside
 * every range, then execution is in the frame parent_id at call_line.
 * ranges are borrowed until the final module release. */
typedef struct xxsym_inline_step_out {
    uint32_t struct_size, depth;
    xxsym_symbol_id inline_id, parent_id;
    const xxsym_range *ranges;
    size_t range_count;
    xxsym_line_info call_line;
} xxsym_inline_step_out;
/* pc and flags as for the other _ex queries (XXSYM_PC_RETURN_ADDRESS). The
 * name get_inline_stack_ex was already taken by the pc-flag variant. */
XXSYM_API xxsym_status xxsym_module_get_inline_frames(xxsym_module *, uint64_t, uint32_t, xxsym_inline_stack_ex *);
/* One inline instance by inline_id; line is zero and call_line is the call
 * site (PDB: the one at the instance's entry). Set out->struct_size first.
 * An id of a known source that is not an inline instance (a function id, a
 * variable id, a stale value), including zero => NOT_FOUND. A nonzero id
 * whose source byte names no provider kind => INVALID_ARGUMENT;
 * a source without a provider in this module => NOT_IMPLEMENTED. */
/* Module call_line VAs use its standalone base; space form uses mapping_id.
 * Frame ranges stay module RVAs. Both forms negotiate the complete V3 frame. */
XXSYM_API xxsym_status xxsym_space_get_inline_by_id(xxsym_space *, xxsym_mapping_id, xxsym_symbol_id, xxsym_inline_frame_ex *);
XXSYM_API xxsym_status xxsym_module_get_inline_by_id(xxsym_module *, xxsym_symbol_id, xxsym_inline_frame_ex *);
/* Enumerate all instances of origin_id, including sites never queried by pc.
 * An origin_function_id is also accepted when the provider knows that identity.
 * Order: entry_rva, then inline_id. line is zero; other fields match by_id.
 * E_END stops successfully; other callback errors propagate. The record and
 * its pointees are callback-only except ranges/function_name, borrowed until
 * final module release. call_line VAs use the module/selected mapping base;
 * ranges stay module RVAs. NULL filter is allowed. has_range intersects all
 * instance ranges (module RVAs, space VAs clipped to the selected mapping).
 * limit stops successfully after N callbacks; pattern/kind_mask are ignored.
 * A valid subprogram/inlinee with no instances returns OK, unknown/non-origin
 * ids (including zero) NOT_FOUND; source-byte rules are as for by_id above.
 * The complete origin index is lazy, bounded by max_records and cancellable;
 * failed builds publish no index and can be retried. Like other lazy module
 * caches, callers must serialize concurrent access to the same module. */
typedef xxsym_status (*xxsym_inline_instance_fn)(void *user, const xxsym_inline_frame_ex *instance);
XXSYM_API xxsym_status xxsym_module_get_inline_instances(xxsym_module *, xxsym_symbol_id origin_id,
    const xxsym_query_filter *filter, xxsym_inline_instance_fn callback, void *user);
XXSYM_API xxsym_status xxsym_space_get_inline_instances(xxsym_space *, xxsym_mapping_id, xxsym_symbol_id origin_id,
    const xxsym_query_filter *filter, xxsym_inline_instance_fn callback, void *user);
/* The variables of one frame of an inline stack, through xxsym_func_info:
 * frame_id is a frame's inline_id. For an inline instance the result
 * describes that instance: symbol (id, name, entry RVA, byte size), its
 * ranges, its own parameters, locals and nested blocks (scope 0 is the
 * instance; instances inlined into it are not included), with the frame,
 * calling convention, frame_base and parameter_base of the physical
 * function, so xxsym_eval_variable and the base helpers evaluate it against
 * the physical frame's registers. For a function id it is that function
 * without the variables and scopes of the instances inlined into it.
 * Variable ids equal those of the full function. Borrowed until the final
 * module release. xxsym_module_get_func_by_id accepts inline ids with the
 * same result and still lists every variable for a function id. */
XXSYM_API xxsym_status xxsym_module_get_frame_func(xxsym_module *, xxsym_symbol_id, xxsym_func_info *);
/* Not inside an inline instance => NOT_FOUND. An innermost instance for
 * which the provider reports no code range (an older provider table, or a
 * site without usable ranges) => UNAVAILABLE. */
XXSYM_API xxsym_status xxsym_module_inline_step_out(xxsym_module *, uint64_t, uint32_t, xxsym_inline_step_out *);
/* Evaluate frame-base locations to an integer, without dereferencing their
 * address results. Missing DWARF CFA is computed from the selected unwind row
 * using this frame's register/memory callbacks. pc_rva is an instruction RVA;
 * callers querying a return PC pass its already-adjusted RVA here. */
XXSYM_API xxsym_status xxsym_eval_frame_base(const xxsym_module *, const xxsym_func_info *, const xxsym_eval_context *, uint64_t *);
XXSYM_API xxsym_status xxsym_eval_parameter_base(const xxsym_module *, const xxsym_func_info *, const xxsym_eval_context *, uint64_t *);
/* Selects parameter_base for PDB PARAMs and frame_base for other FRAME_REL /
 * DW_OP_fbreg locations. Non-frame locations need no frame base. Returns the
 * same lvalue/value/register convention as eval_location. To get an lvalue's
 * value, read type_size bytes at result.address with read_memory. */
XXSYM_API xxsym_status xxsym_eval_variable(const xxsym_module *, const xxsym_func_info *, const xxsym_variable *, const xxsym_eval_context *, xxsym_eval_result *);
/* Managed locations do not enter native address lookup or rebasing. Tokens
 * include their metadata-table tag; il_offset is a method-relative byte offset. */
typedef struct xxsym_il_location { xxsym_module *module; uint32_t method_token, il_offset; } xxsym_il_location;
typedef struct xxsym_il_sequence_point {
    uint32_t struct_size, method_token, il_offset, end_il_offset;
    xxsym_line_info line; /* range/start_va/end_va unused for IL */
} xxsym_il_sequence_point;
typedef xxsym_status (*xxsym_il_sequence_fn)(void *, const xxsym_il_sequence_point *);
typedef struct xxsym_il_scope {
    uint32_t start_il_offset, end_il_offset, parent_index;
    const xxsym_variable *variables;
    size_t variable_count;
} xxsym_il_scope;
typedef struct xxsym_il_async_step { uint32_t yield_offset, resume_offset, resume_method_token; } xxsym_il_async_step;
typedef struct xxsym_il_method_info {
    uint32_t struct_size, method_token, kickoff_method_token, move_next_method_token;
    bool has_catch_handler;
    uint32_t catch_handler_offset;
    const xxsym_il_scope *scopes;
    size_t scope_count;
    const xxsym_il_async_step *async_steps;
    size_t async_step_count;
} xxsym_il_method_info;

/* Length-delimited bytes, not necessarily NUL-terminated. */
typedef struct xxsym_il_blob {
    const uint8_t *data;
    size_t size;
} xxsym_il_blob;

typedef struct xxsym_il_document_info {
    uint32_t document_id;
    const char *file;
    uint8_t hash_algorithm[16], language[16];
    xxsym_il_blob checksum, embedded_source;
    bool has_embedded_source;
} xxsym_il_document_info;

typedef struct xxsym_il_local_details {
    xxsym_symbol_id id;
    const char *name;
    uint16_t attributes, slot;
    bool is_constant;
    uint8_t value_type;
    xxsym_il_blob signature, value;
} xxsym_il_local_details;

typedef struct xxsym_il_import {
    uint32_t kind, assembly_reference_token, type_token;
    xxsym_il_blob alias, target_namespace;
} xxsym_il_import;

typedef struct xxsym_il_import_scope_info {
    uint32_t id, parent_id;
    const xxsym_il_import *imports;
    size_t count;
} xxsym_il_import_scope_info;

typedef struct xxsym_il_hoisted_scope {
    uint32_t start_il_offset, end_il_offset;
} xxsym_il_hoisted_scope;

typedef struct xxsym_il_method_details {
    uint32_t method_token;
    bool has_body_length;
    uint32_t body_length;
    const uint32_t *scope_import_ids;
    size_t scope_count;
    const xxsym_il_hoisted_scope *hoisted_scopes;
    size_t hoisted_scope_count;
} xxsym_il_method_details;
/* Arrays, blobs and strings are borrowed until final module release.
 * Rebase does not invalidate them. GUIDs contain original metadata bytes;
 * nil IDs/tokens are zero. Arrays are contiguous with sizeof(element) strides;
 * nested element layouts/strides are frozen within this ABI. Local IDs join
 * public variables; unreferenced local rows are also included. Document/import
 * scope IDs are 1-based. scope_import_ids follows the matching public method's
 * scope ordering. method_count covers MethodDefs, even without debug rows.
 * Import assembly_reference_token/type_token preserve AssemblyRef RID and
 * TypeDefOrRef coded-index encodings; blobs preserve signatures/value bytes.
 * Source Link is data only; no URLs are fetched. */
typedef struct xxsym_il_metadata {
    uint32_t struct_size;
    const xxsym_il_document_info *documents;
    size_t document_count;
    const xxsym_il_local_details *locals;
    size_t local_count;
    const xxsym_il_import_scope_info *import_scopes;
    size_t import_scope_count;
    const xxsym_il_method_details *methods;
    size_t method_count;
    xxsym_il_blob source_link;
} xxsym_il_metadata;
XXSYM_API xxsym_status xxsym_module_default_options(xxsym_module_options *);
/* create builds a metadata-only module (no fabricated provider success). */
XXSYM_API xxsym_status xxsym_module_create(const xxsym_module_info *, xxsym_module **);
XXSYM_API xxsym_status xxsym_module_open_file(const char *, const xxsym_module_options *, xxsym_module **);
/* bytes must contain file layout, including headers and on-disk sections,
 * rather than an image after loader mapping/relocation. */
XXSYM_API xxsym_status xxsym_module_open_memory(const char *, const void *, size_t, const xxsym_module_options *, xxsym_module **);
/* device is a borrowed xx_io_device*, outlives module; cursor access serialized. */
XXSYM_API xxsym_status xxsym_module_open_device(const char *, xx_io_device *, const xxsym_module_options *, xxsym_module **);
XXSYM_API xxsym_status xxsym_module_retain(xxsym_module *);
/* Consumes one retained reference. The pointer is invalid after final release;
 * using it again, including retain/release, is outside the API contract. */
XXSYM_API xxsym_status xxsym_module_release(xxsym_module *);
XXSYM_API xxsym_status xxsym_module_get_info(const xxsym_module *, xxsym_module_info *);
XXSYM_API xxsym_status xxsym_module_rebase(xxsym_module *, uint64_t);
XXSYM_API xxsym_status xxsym_module_rva_to_va(const xxsym_module *, uint64_t, uint64_t *);
XXSYM_API xxsym_status xxsym_module_va_to_rva(const xxsym_module *, uint64_t, uint64_t *);
/* LABELs are enumerable/filterable, rank below PUBLIC/EXPORT by default and
 * do not shorten native fallback intervals. FUNCTION beats PUBLIC; smallest containing range wins; exact FUNCTION ties
 * return E_AMBIGUOUS with deterministic lowest-id candidate. A containing range
 * may precede the entry RVA; displacement is zero in that case. */
XXSYM_API xxsym_status xxsym_module_resolve_address(xxsym_module *, uint64_t, const xxsym_query_filter *, xxsym_symbol_info *);
XXSYM_API xxsym_status xxsym_module_resolve_name(xxsym_module *, const char *, uint32_t, xxsym_symbol_info *);
XXSYM_API xxsym_status xxsym_module_enum_symbols(xxsym_module *, const xxsym_query_filter *, xxsym_symbol_fn, void *);
XXSYM_API xxsym_status xxsym_module_enum_aliases(xxsym_module *, uint64_t, xxsym_symbol_fn, void *);
XXSYM_API xxsym_status xxsym_module_addr_to_line(xxsym_module *, uint64_t, xxsym_line_info *);
XXSYM_API xxsym_status xxsym_module_get_inline_stack(xxsym_module *, uint64_t, xxsym_inline_stack *);
XXSYM_API xxsym_status xxsym_module_enum_lines(xxsym_module *, const xxsym_query_filter *, xxsym_line_fn, void *);
XXSYM_API xxsym_status xxsym_module_line_to_addrs(xxsym_module *, const char *, uint32_t, uint32_t, xxsym_line_fn, void *);
XXSYM_API xxsym_status xxsym_module_next_step_line(xxsym_module *, uint64_t, xxsym_line_info *);
/* Function details use the first answering provider (PDB, DWARF, symtab).
 * Within that provider folded ties use its deterministic lowest-id candidate.
 * resolve_address instead ranks candidates across providers; to retrieve the
 * displayed symbol's details, pass its id to get_func_by_id. */
XXSYM_API xxsym_status xxsym_module_get_func_at(xxsym_module *, uint64_t, xxsym_func_info *);
XXSYM_API xxsym_status xxsym_module_get_func_by_id(xxsym_module *, xxsym_symbol_id, xxsym_func_info *);
XXSYM_API xxsym_status xxsym_module_get_type(xxsym_module *, xxsym_type_id, const xxsym_ctype_type **);
XXSYM_API xxsym_status xxsym_module_get_ctype_db(xxsym_module *, xxsym_source, const xxsym_ctype_db **);
XXSYM_API xxsym_status xxsym_module_unwrap_type(xxsym_module *, xxsym_type_id, xxsym_type_id *);
XXSYM_API xxsym_status xxsym_module_type_size(xxsym_module *, xxsym_type_id, uint64_t *);
/* name is an optional declarator identifier, e.g. "value" in "int *value";
 * NULL/empty requests an abstract type spelling. Output is owned. */
XXSYM_API xxsym_status xxsym_module_format_type_name(xxsym_module *, xxsym_type_id, const char *, char **);
XXSYM_API xxsym_status xxsym_module_il_addr_to_line(const xxsym_il_location *, xxsym_il_sequence_point *);
XXSYM_API xxsym_status xxsym_module_il_enum_sequence_points(xxsym_module *, uint32_t, xxsym_il_sequence_fn, void *);
XXSYM_API xxsym_status xxsym_module_il_get_method(xxsym_module *, uint32_t, xxsym_il_method_info *);
/* Output struct_size is library-filled, not caller-provided capacity. */
XXSYM_API xxsym_status xxsym_module_il_get_metadata(xxsym_module *, xxsym_il_metadata *);
/* Exact UTF-8 path and 1-based starting-line match, without snapping/rebasing.
 * Empty document names are valid exact-match keys; NULL is invalid.
 * Enumerates non-hidden points across all methods; no match => NOT_FOUND.
 * Half-open IL intervals end at the next point (including hidden points), or
 * known body length. UINT32_MAX means an unknown final end, never a valid
 * lookup offset. Callback record is temporary; payloads are module-borrowed.
 * END stops successfully; other errors, cancellation and record limits propagate. */
XXSYM_API xxsym_status xxsym_module_il_line_to_ranges(xxsym_module *, const char *, uint32_t, xxsym_il_sequence_fn, void *);
XXSYM_API xxsym_status xxsym_space_create(xxsym_space **);
XXSYM_API xxsym_status xxsym_space_release(xxsym_space *);
XXSYM_API xxsym_status xxsym_space_clear(xxsym_space *);
/* add requires an explicit base parameter (zero is valid), retains module,
 * copies name. Overlapping mappings rejected atomically.
 * Same module may appear in multiple mappings/spaces; rebases are independent. */
XXSYM_API xxsym_status xxsym_space_add_module(xxsym_space *, xxsym_module *, uint64_t, uint64_t, const char *, xxsym_mapping_id *);
/* load_file/load_memory require non-NULL options with has_load_base=true,
 * including for base zero; omission returns INVALID_ARGUMENT before I/O.
 * Standalone module_open_* continues to allow a preferred-base default. */
XXSYM_API xxsym_status xxsym_space_load_file(xxsym_space *, const char *, const xxsym_module_options *, xxsym_mapping_id *);
XXSYM_API xxsym_status xxsym_space_load_memory(xxsym_space *, const char *, const void *, size_t, const xxsym_module_options *, xxsym_mapping_id *);
XXSYM_API xxsym_status xxsym_space_unload_module(xxsym_space *, xxsym_mapping_id);
XXSYM_API xxsym_status xxsym_space_rebase_module(xxsym_space *, xxsym_mapping_id, uint64_t);
XXSYM_API xxsym_status xxsym_space_find_module(const xxsym_space *, uint64_t, xxsym_mapping_info *);
XXSYM_API xxsym_status xxsym_space_get_module(const xxsym_space *, size_t, xxsym_mapping_info *);
XXSYM_API xxsym_status xxsym_space_module_count(const xxsym_space *, size_t *);
/* A conversion requires one nonzero mapping ID and checks mapping bounds. */
XXSYM_API xxsym_status xxsym_space_rva_to_va(xxsym_space *, xxsym_mapping_id, uint64_t, xxsym_space_address *);
XXSYM_API xxsym_status xxsym_space_resolve_address(xxsym_space *, uint64_t, const xxsym_query_filter *, xxsym_symbol_info *);
XXSYM_API xxsym_status xxsym_space_resolve_name(xxsym_space *, const char *, const char *, uint32_t, xxsym_symbol_info *);
XXSYM_API xxsym_status xxsym_space_addr_to_line(xxsym_space *, uint64_t, xxsym_line_info *);
/* mapping_id==0 selects all mappings in ascending base order; a nonzero ID
 * selects exactly one mapping, or NOT_FOUND. Filter ranges are load VAs and
 * are intersected with each mapping. Caller limits span all selected mappings;
 * the shared record budget is the smallest selected module max_records.
 * Callback END stops the whole query successfully. No matching mapping =>
 * NOT_FOUND. Mapping names expire on removal; callback records are temporary. */
XXSYM_API xxsym_status xxsym_space_enum_symbols(xxsym_space *, xxsym_mapping_id, const xxsym_query_filter *, xxsym_space_symbol_fn, void *);
XXSYM_API xxsym_status xxsym_space_enum_lines(xxsym_space *, xxsym_mapping_id, const xxsym_query_filter *, xxsym_space_line_fn, void *);
XXSYM_API xxsym_status xxsym_space_line_to_addrs(xxsym_space *, xxsym_mapping_id, const char *, uint32_t, uint32_t, xxsym_space_line_fn, void *);
XXSYM_API xxsym_status xxsym_space_enum_aliases(xxsym_space *, uint64_t, xxsym_space_symbol_fn, void *);
XXSYM_API xxsym_status xxsym_space_next_step_line(xxsym_space *, uint64_t, xxsym_space_line_info *);
XXSYM_API xxsym_status xxsym_space_get_func_at(xxsym_space *, uint64_t, xxsym_space_func_info *);
XXSYM_API xxsym_status xxsym_space_get_func_by_id(xxsym_space *, xxsym_mapping_id, xxsym_symbol_id, xxsym_space_func_info *);
/* Copies frames and rebases executing/call-site line VAs. Free frames with
 * xxsym_free (NULL for an empty stack). Failures clear the whole result. */
XXSYM_API xxsym_status xxsym_space_get_inline_stack(xxsym_space *, uint64_t, xxsym_space_inline_stack *);
XXSYM_API xxsym_status xxsym_space_resolve_address_ex(xxsym_space *, uint64_t, uint32_t, const xxsym_query_filter *, xxsym_symbol_info *);
XXSYM_API xxsym_status xxsym_space_addr_to_line_ex(xxsym_space *, uint64_t, uint32_t, xxsym_line_info *);
XXSYM_API xxsym_status xxsym_space_get_func_at_ex(xxsym_space *, uint64_t, uint32_t, xxsym_space_func_info *);
XXSYM_API xxsym_status xxsym_space_get_inline_stack_ex(xxsym_space *, uint64_t, uint32_t, xxsym_space_inline_stack *);
/* Space forms of the ABI 3 inline queries: va is a load VA, the mapping
 * (optional output, struct_size library-filled) identifies the module for
 * the by-id queries, line VAs use the mapping base, ranges stay RVAs. */
XXSYM_API xxsym_status xxsym_space_get_inline_frames(xxsym_space *, uint64_t, uint32_t, xxsym_mapping_info *, xxsym_inline_stack_ex *);
XXSYM_API xxsym_status xxsym_space_inline_step_out(xxsym_space *, uint64_t, uint32_t, xxsym_mapping_info *, xxsym_inline_step_out *);
XXSYM_API xxsym_status xxsym_format_symbol(const xxsym_symbol_info *, uint32_t, char *, size_t, size_t *);
/* Owned UTF-8 demangled result; unsupported/plain names => NOT_FOUND. */
XXSYM_API xxsym_status xxsym_demangle_name(const char *, char **);

/* Negotiated output counterparts; set output struct_size before calling. */
XXSYM_API xxsym_status xxsym_module_resolve_address_ex_sized(xxsym_module * a0, uint64_t a1, uint32_t a2, const xxsym_query_filter * a3, xxsym_symbol_info * a4);
XXSYM_API xxsym_status xxsym_module_addr_to_line_ex_sized(xxsym_module * a0, uint64_t a1, uint32_t a2, xxsym_line_info * a3);
XXSYM_API xxsym_status xxsym_module_get_func_at_ex_sized(xxsym_module * a0, uint64_t a1, uint32_t a2, xxsym_func_info * a3);
XXSYM_API xxsym_status xxsym_module_get_inline_stack_ex_sized(xxsym_module * a0, uint64_t a1, uint32_t a2, xxsym_inline_stack * a3);
XXSYM_API xxsym_status xxsym_module_get_frame_func_sized(xxsym_module * a0, xxsym_symbol_id a1, xxsym_func_info * a2);
XXSYM_API xxsym_status xxsym_eval_variable_sized(const xxsym_module * a0, const xxsym_func_info * a1, const xxsym_variable * a2, const xxsym_eval_context * a3, xxsym_eval_result * a4);
XXSYM_API xxsym_status xxsym_module_get_info_sized(const xxsym_module * a0, xxsym_module_info * a1);
XXSYM_API xxsym_status xxsym_module_resolve_address_sized(xxsym_module * a0, uint64_t a1, const xxsym_query_filter * a2, xxsym_symbol_info * a3);
XXSYM_API xxsym_status xxsym_module_resolve_name_sized(xxsym_module * a0, const char * a1, uint32_t a2, xxsym_symbol_info * a3);
XXSYM_API xxsym_status xxsym_module_addr_to_line_sized(xxsym_module * a0, uint64_t a1, xxsym_line_info * a2);
XXSYM_API xxsym_status xxsym_module_get_inline_stack_sized(xxsym_module * a0, uint64_t a1, xxsym_inline_stack * a2);
XXSYM_API xxsym_status xxsym_module_next_step_line_sized(xxsym_module * a0, uint64_t a1, xxsym_line_info * a2);
XXSYM_API xxsym_status xxsym_module_get_func_at_sized(xxsym_module * a0, uint64_t a1, xxsym_func_info * a2);
XXSYM_API xxsym_status xxsym_module_get_func_by_id_sized(xxsym_module * a0, xxsym_symbol_id a1, xxsym_func_info * a2);
XXSYM_API xxsym_status xxsym_module_il_addr_to_line_sized(const xxsym_il_location * a0, xxsym_il_sequence_point * a1);
XXSYM_API xxsym_status xxsym_module_il_get_method_sized(xxsym_module * a0, uint32_t a1, xxsym_il_method_info * a2);
XXSYM_API xxsym_status xxsym_module_il_get_metadata_sized(xxsym_module * a0, xxsym_il_metadata * a1);
XXSYM_API xxsym_status xxsym_space_find_module_sized(const xxsym_space * a0, uint64_t a1, xxsym_mapping_info * a2);
XXSYM_API xxsym_status xxsym_space_get_module_sized(const xxsym_space * a0, size_t a1, xxsym_mapping_info * a2);
XXSYM_API xxsym_status xxsym_space_rva_to_va_sized(xxsym_space * a0, xxsym_mapping_id a1, uint64_t a2, xxsym_space_address * a3);
XXSYM_API xxsym_status xxsym_space_resolve_address_sized(xxsym_space * a0, uint64_t a1, const xxsym_query_filter * a2, xxsym_symbol_info * a3);
XXSYM_API xxsym_status xxsym_space_resolve_name_sized(xxsym_space * a0, const char * a1, const char * a2, uint32_t a3, xxsym_symbol_info * a4);
XXSYM_API xxsym_status xxsym_space_addr_to_line_sized(xxsym_space * a0, uint64_t a1, xxsym_line_info * a2);
XXSYM_API xxsym_status xxsym_space_next_step_line_sized(xxsym_space * a0, uint64_t a1, xxsym_space_line_info * a2);
XXSYM_API xxsym_status xxsym_space_get_func_at_sized(xxsym_space * a0, uint64_t a1, xxsym_space_func_info * a2);
XXSYM_API xxsym_status xxsym_space_get_func_by_id_sized(xxsym_space * a0, xxsym_mapping_id a1, xxsym_symbol_id a2, xxsym_space_func_info * a3);
XXSYM_API xxsym_status xxsym_space_get_inline_stack_sized(xxsym_space * a0, uint64_t a1, xxsym_space_inline_stack * a2);
XXSYM_API xxsym_status xxsym_space_resolve_address_ex_sized(xxsym_space * a0, uint64_t a1, uint32_t a2, const xxsym_query_filter * a3, xxsym_symbol_info * a4);
XXSYM_API xxsym_status xxsym_space_addr_to_line_ex_sized(xxsym_space * a0, uint64_t a1, uint32_t a2, xxsym_line_info * a3);
XXSYM_API xxsym_status xxsym_space_get_func_at_ex_sized(xxsym_space * a0, uint64_t a1, uint32_t a2, xxsym_space_func_info * a3);
XXSYM_API xxsym_status xxsym_space_get_inline_stack_ex_sized(xxsym_space * a0, uint64_t a1, uint32_t a2, xxsym_space_inline_stack * a3);

/* Negotiated envelopes. Embedded legacy value layouts remain frozen. */
typedef struct xxsym_variable_ex {
    uint32_t struct_size;
    xxsym_variable value;
} xxsym_variable_ex;
typedef struct xxsym_scope_ex {
    uint32_t struct_size;
    xxsym_scope value;
} xxsym_scope_ex;
typedef struct xxsym_il_location_ex {
    uint32_t struct_size;
    xxsym_il_location value;
} xxsym_il_location_ex;
typedef struct xxsym_il_scope_ex {
    uint32_t struct_size;
    xxsym_il_scope value;
} xxsym_il_scope_ex;
typedef struct xxsym_il_async_step_ex {
    uint32_t struct_size;
    xxsym_il_async_step value;
} xxsym_il_async_step_ex;
typedef struct xxsym_il_blob_ex {
    uint32_t struct_size;
    xxsym_il_blob value;
} xxsym_il_blob_ex;
typedef struct xxsym_il_document_info_ex {
    uint32_t struct_size;
    xxsym_il_document_info value;
} xxsym_il_document_info_ex;
typedef struct xxsym_il_local_details_ex {
    uint32_t struct_size;
    xxsym_il_local_details value;
} xxsym_il_local_details_ex;
typedef struct xxsym_il_import_ex {
    uint32_t struct_size;
    xxsym_il_import value;
} xxsym_il_import_ex;
typedef struct xxsym_il_import_scope_info_ex {
    uint32_t struct_size;
    xxsym_il_import_scope_info value;
} xxsym_il_import_scope_info_ex;
typedef struct xxsym_il_hoisted_scope_ex {
    uint32_t struct_size;
    xxsym_il_hoisted_scope value;
} xxsym_il_hoisted_scope_ex;
typedef struct xxsym_il_method_details_ex {
    uint32_t struct_size;
    xxsym_il_method_details value;
} xxsym_il_method_details_ex;


/* IDs survive removal of other mappings, rebase and clear, and are never
 * reused within this space's lifetime. Index-based get_module is unstable.
 * Cursor starts at zero; next finds the smallest surviving ID > cursor.
 * END leaves cursor unchanged. Modifications between calls are permitted;
 * graph operations still require external serialization. */
XXSYM_API xxsym_status xxsym_space_get_mapping_by_id(const xxsym_space *, xxsym_mapping_id, xxsym_mapping_info *);
XXSYM_API xxsym_status xxsym_space_next_mapping_id(const xxsym_space *, xxsym_mapping_id *, xxsym_mapping_info *);
XXSYM_API xxsym_status xxsym_module_il_offset_to_line(xxsym_module *, uint32_t, uint32_t, xxsym_il_sequence_point *);
XXSYM_API xxsym_status xxsym_module_il_location_to_line_sized(const xxsym_il_location_ex *, xxsym_il_sequence_point *);
XXSYM_API xxsym_status xxsym_module_get_variable_ex(xxsym_module *, xxsym_symbol_id, size_t, xxsym_variable_ex *);
XXSYM_API xxsym_status xxsym_module_get_scope_ex(xxsym_module *, xxsym_symbol_id, size_t, xxsym_scope_ex *);
XXSYM_API xxsym_status xxsym_module_il_get_scope_ex(xxsym_module *, uint32_t, size_t, xxsym_il_scope_ex *);
XXSYM_API xxsym_status xxsym_module_il_get_variable_ex(xxsym_module *, uint32_t, size_t, size_t, xxsym_variable_ex *);
XXSYM_API xxsym_status xxsym_module_il_get_async_step_ex(xxsym_module *, uint32_t, size_t, xxsym_il_async_step_ex *);
XXSYM_API xxsym_status xxsym_module_il_get_document_ex(xxsym_module *, size_t, xxsym_il_document_info_ex *);
XXSYM_API xxsym_status xxsym_module_il_get_local_details_ex(xxsym_module *, size_t, xxsym_il_local_details_ex *);
XXSYM_API xxsym_status xxsym_module_il_get_import_scope_ex(xxsym_module *, size_t, xxsym_il_import_scope_info_ex *);
XXSYM_API xxsym_status xxsym_module_il_get_import_ex(xxsym_module *, size_t, size_t, xxsym_il_import_ex *);
XXSYM_API xxsym_status xxsym_module_il_get_method_details_ex(xxsym_module *, size_t, xxsym_il_method_details_ex *);
XXSYM_API xxsym_status xxsym_module_il_get_hoisted_scope_ex(xxsym_module *, uint32_t method_token, size_t, xxsym_il_hoisted_scope_ex *);
XXSYM_API xxsym_status xxsym_module_il_get_source_link_ex(xxsym_module *, xxsym_il_blob_ex *);


/* Native section indices: ELF shndx, COFF 1-based section number, Mach-O
 * 1-based section ordinal. Zero returns NOT_FOUND; enumeration uses zero-based
 * ordinals separately. address is the link address (PE: preferred-base VA).
 * Flags retain their container's native values. */
typedef struct xxsym_section_address {
    uint32_t struct_size, section_index;
    uint64_t offset;
} xxsym_section_address;
typedef struct xxsym_section_info {
    uint32_t struct_size, index;
    const char *name;
    uint64_t address, size, flags;
    bool is_relocatable;
} xxsym_section_info;
XXSYM_API xxsym_status xxsym_module_get_section_count(xxsym_module *, size_t *);
XXSYM_API xxsym_status xxsym_module_get_section(xxsym_module *, size_t, xxsym_section_info *);
XXSYM_API xxsym_status xxsym_module_resolve_section_address(xxsym_module *, const xxsym_section_address *, const xxsym_query_filter *, xxsym_symbol_info *);
XXSYM_API xxsym_status xxsym_module_section_addr_to_line(xxsym_module *, const xxsym_section_address *, xxsym_line_info *);
XXSYM_API xxsym_status xxsym_module_get_section_func_at(xxsym_module *, const xxsym_section_address *, xxsym_func_info *);


typedef struct xxsym_reg_desc_ex { uint32_t struct_size; xxsym_reg_desc value; } xxsym_reg_desc_ex;
typedef struct xxsym_reg_mapping_ex { uint32_t struct_size; xxsym_reg_mapping value; } xxsym_reg_mapping_ex;
XXSYM_API xxsym_status xxsym_reg_from_codeview_sized(xxsym_machine, uint32_t, xxsym_reg_desc_ex *);
XXSYM_API xxsym_status xxsym_reg_from_dwarf_sized(xxsym_machine, uint32_t, xxsym_reg_desc_ex *);
XXSYM_API xxsym_status xxsym_reg_table_entry_sized(xxsym_machine, bool, size_t, xxsym_reg_mapping_ex *);


XXSYM_API xxsym_status xxsym_module_get_func_range_ex(xxsym_module *, xxsym_symbol_id, size_t, xxsym_range_ex *);
XXSYM_API xxsym_status xxsym_variable_get_locations_ex(const xxsym_variable *, xxsym_loc_list_ex *);




/* Negotiated mapping outputs alongside the already negotiated inline output. */
XXSYM_API xxsym_status xxsym_space_get_inline_frames_sized(xxsym_space *, uint64_t, uint32_t, xxsym_mapping_info *, xxsym_inline_stack_ex *);
XXSYM_API xxsym_status xxsym_space_inline_step_out_sized(xxsym_space *, uint64_t, uint32_t, xxsym_mapping_info *, xxsym_inline_step_out *);

/* Round 4 (DWARF): provider diagnostics recorded while the module opened, at
 * most one per companion file: a skipped .dwp (size, package byte budget or
 * corruption) or a loose multi-unit .dwo without exactly one matching split
 * compile unit. fn(user, false, text) is called once per message; text is
 * valid during the call. Diagnostics never change answers. A module without
 * an attached DWARF provider has none; returns OK. */
XXSYM_API xxsym_status xxsym_module_enum_diagnostics(xxsym_module *, xxsym_message_fn, void *);

#ifdef __cplusplus
}
#endif
#endif
