/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_ADAPTERS_H
#define XXSYM_ADAPTERS_H
#include "xxsymbols/xxsym_unwind.h"
#ifdef __cplusplus
extern "C"
{
#endif
typedef enum xxsym_name_scheme {
    XXSYM_NAME_AUTO,
    XXSYM_NAME_NONE,
    XXSYM_NAME_MSVC,
    XXSYM_NAME_ITANIUM,
    XXSYM_NAME_RUST,
    XXSYM_NAME_SWIFT,
    XXSYM_NAME_D,
    XXSYM_NAME_PASCAL,
    XXSYM_NAME_BORLAND,
    XXSYM_NAME_WATCOM,
    XXSYM_NAME_GNU_V2
} xxsym_name_scheme;
typedef struct xxsym_name_hint {
    xxsym_name_scheme scheme; /* explicit scheme wins over metadata */
    xxsym_machine machine;
    const char *producer;
    const char *language; /* optional CU/module metadata */
} xxsym_name_hint;
typedef struct xxsym_names {
    const char *raw;
    const char *demangled;
    xxsym_name_scheme scheme;
    xxsym_status status; /* NOT_FOUND retains raw and NULL demangled */
} xxsym_names;
typedef struct xxsym_name_cache xxsym_name_cache;
XXSYM_API xxsym_status xxsym_demangle_name_ex(const char *, const xxsym_name_hint *, char **, xxsym_name_scheme *);
/* Cache strings are immutable until destroy, including negative results.
 * max_entries/max_bytes must be nonzero. Full cache returns LIMIT; no eviction
 * invalidates borrowed strings. Cache access is synchronized; cold parses run
 * outside the cache mutex and share a separately serialized reusable worker.
 * Destroy only after all callers and borrowed-string readers have finished. */
XXSYM_API xxsym_status xxsym_name_cache_create(size_t, size_t, xxsym_name_cache **);
XXSYM_API xxsym_status xxsym_name_cache_get(xxsym_name_cache *, const char *, const xxsym_name_hint *, xxsym_names *);
XXSYM_API xxsym_status xxsym_name_cache_destroy(xxsym_name_cache *);

typedef struct xxsym_adapter xxsym_adapter;
/* Each adapter owns its space and mutex. Returned names are borrowed until the
 * next name/overlay/symbol-name lookup on this adapter, or its destruction.
 * Serialize lookup AND consumption when sharing an adapter between threads.
 * Hash interning uses FIFO eviction within the count/string-byte budgets;
 * one transient result accommodates a name larger than the retention budget.
 * Full storage never causes a valid lookup to fail. Allocation errors remain
 * possible. No thread-local/global scratch state. Destroy follows all callers.
 * Shared external module references still require graph-wide serialization. */
XXSYM_API xxsym_status xxsym_adapter_create(size_t max_names, size_t max_name_bytes, xxsym_adapter **);
XXSYM_API xxsym_status xxsym_adapter_destroy(xxsym_adapter *);
XXSYM_API xxsym_status xxsym_adapter_map(xxsym_adapter *, xxsym_module *, uint64_t base, uint64_t size, const char *, xxsym_mapping_id *);
XXSYM_API xxsym_status xxsym_adapter_load_file(xxsym_adapter *, const char *, uint64_t base, uint64_t size, xxsym_mapping_id *);
XXSYM_API xxsym_status xxsym_adapter_load_memory(xxsym_adapter *, const char *, const void *, size_t, uint64_t base, uint64_t size,
                                                 xxsym_mapping_id *);
XXSYM_API xxsym_status xxsym_adapter_unload(xxsym_adapter *, uint64_t base);
XXSYM_API xxsym_status xxsym_adapter_rebase(xxsym_adapter *, xxsym_mapping_id, uint64_t);
XXSYM_API xxsym_status xxsym_adapter_clear(xxsym_adapter *);
XXSYM_API xxsym_status xxsym_adapter_resolve(xxsym_adapter *, const char *module, const char *name, uint64_t *);
/* Innermost inline function when present, otherwise the physical symbol.
 * An inline name carries the displacement from that inline instance's entry
 * RVA (xxsym_inline_frame_ex.entry_rva); addresses before the entry and
 * providers without inline extents show the bare name. */
XXSYM_API xxsym_status xxsym_adapter_name(xxsym_adapter *, uint64_t, bool qualified, const char **);
/* Executes against the adapter's current mappings under its mutex. Context
 * PC and memory addresses are load VAs; the space selects the active base.
 * Callbacks are synchronous and must not reenter this adapter/module graph. */
/* PAC authentication/stripping and negotiated ABI-3 result, under the adapter lock. */
XXSYM_API xxsym_status xxsym_adapter_unwind_step_ex(xxsym_adapter *, const xxsym_unwind_context_ex *, xxsym_unwind_result_ex *);
XXSYM_API xxsym_status xxsym_adapter_unwind_step(xxsym_adapter *, const xxsym_unwind_context *, xxsym_unwind_result *);
/* Exact xxdebug_backend and xxdebugscript_target_ops symbol_name signature.
 * context must be this adapter; containing engine contexts use a forwarding
 * shim. Qualified names feed xxdebug's qualified/plain public entry points. */
XXSYM_API const char *xxsym_adapter_symbol_name(void *, uint64_t);
/* Exact xxdebugscript resolve_symbol signature; returns its signed status
 * numbers. Ambiguity => E_EXISTS; errors leave *address unchanged. */
XXSYM_API int32_t xxsym_adapter_script_resolve(void *, const char *, const char *, uint64_t *);
/* Copy an exact modeled/emulator name while its owner is serialized; when
 * NULL/empty, query the space. The wrapper must call the engine afresh each
 * time, before invoking this function. There is no address-result cache. */
XXSYM_API xxsym_status xxsym_adapter_overlay_name(xxsym_adapter *, uint64_t, bool, const char *modeled, const char **);
typedef enum xxsym_adapter_event_kind {
    XXSYM_ADAPTER_LOAD,
    XXSYM_ADAPTER_UNLOAD,
    XXSYM_ADAPTER_RESET
} xxsym_adapter_event_kind;
typedef struct xxsym_adapter_event {
    xxsym_adapter_event_kind kind;
    uint64_t base;
    uint64_t size; /* base is always explicit, including zero */
    const char *path;
    const char *name;
    xxsym_module *module; /* optional already-open module; otherwise open path */
    bool is_exec;
    bool pause_requested;
} xxsym_adapter_event;
/* Sets action even on failure: 0 = xxdebug CONTINUE, 2 = explicit STOP.
 * Loading symbol data never changes the target's execution policy. */
XXSYM_API xxsym_status xxsym_adapter_handle_event(xxsym_adapter *, const xxsym_adapter_event *, uint32_t *action);

typedef struct xxsym_function_view xxsym_function_view;
typedef struct xxsym_binding_context {
    uint64_t pc_rva;
    bool has_frame_offset;
    bool has_cfa_offset;
    bool has_sp_offset;
    int64_t frame_from_entry_sp;
    int64_t cfa_from_entry_sp;
    int64_t sp_from_entry_sp;
} xxsym_binding_context;
typedef struct xxsym_variable_binding {
    const xxsym_variable *variable;
    const xxsym_location *location; /* selected live location; never evaluated */
    bool has_register;
    bool has_stack_offset;
    bool has_address;
    uint32_t register_index; /* actual xxdecompiler physical/source index */
    int64_t stack_offset;    /* relative to incoming SP, only with proven delta */
    uint64_t address;
} xxsym_variable_binding;
/* View retains module; all nested payloads are borrowed until view close.
 * These offline helpers follow the query API's external serialization rule. */
XXSYM_API xxsym_status xxsym_function_view_open(xxsym_module *, uint64_t rva, uint64_t mapping_base, xxsym_function_view **);
XXSYM_API xxsym_status xxsym_function_view_close(xxsym_function_view *);
XXSYM_API xxsym_status xxsym_function_view_info(const xxsym_function_view *, const xxsym_func_info **, uint64_t *entry_va);
XXSYM_API xxsym_status xxsym_function_view_variable(const xxsym_function_view *, size_t, const xxsym_binding_context *,
                                                    xxsym_variable_binding *);
XXSYM_API xxsym_status xxsym_function_view_type(const xxsym_function_view *, xxsym_type_id, const xxsym_ctype_type **);
XXSYM_API xxsym_status xxsym_function_view_callee(const xxsym_function_view *, uint64_t target_va, xxsym_func_info *);
XXSYM_API xxsym_status xxsym_function_view_lines(const xxsym_function_view *, xxsym_line_fn, void *);
XXSYM_API xxsym_status xxsym_adapter_source_register(xxsym_machine, xxsym_reg_desc, uint32_t *);
typedef struct xxsym_analysis_counts {
    size_t symbols;
    size_t functions;
    size_t data;
    size_t publics;
    size_t thunks;
} xxsym_analysis_counts;
typedef xxsym_status (*xxsym_function_fn)(void *, const xxsym_func_info *);
/* Counts enumeration rows (folded aliases remain distinct), honors filter and
 * cancellation/END. Function callbacks ask func_by_id after enumeration;
 * missing per-symbol details are skipped, other errors propagate. */
XXSYM_API xxsym_status xxsym_adapter_analyze(xxsym_module *, const xxsym_query_filter *, xxsym_symbol_fn, xxsym_function_fn, void *,
                                             xxsym_analysis_counts *);

/* Negotiated output counterparts; set output struct_size before calling. */
XXSYM_API xxsym_status xxsym_adapter_unwind_step_sized(xxsym_adapter * a0, const xxsym_unwind_context * a1, xxsym_unwind_result * a2);
XXSYM_API xxsym_status xxsym_function_view_callee_sized(const xxsym_function_view * a0, uint64_t a1, xxsym_func_info * a2);

/* Negotiated envelopes. Embedded legacy value layouts remain frozen. */
typedef struct xxsym_name_hint_ex {
    uint32_t struct_size;
    xxsym_name_hint value;
} xxsym_name_hint_ex;
typedef struct xxsym_names_ex {
    uint32_t struct_size;
    xxsym_names value;
} xxsym_names_ex;
typedef struct xxsym_adapter_event_ex {
    uint32_t struct_size;
    xxsym_adapter_event value;
} xxsym_adapter_event_ex;
typedef struct xxsym_binding_context_ex {
    uint32_t struct_size;
    xxsym_binding_context value;
} xxsym_binding_context_ex;
typedef struct xxsym_variable_binding_ex {
    uint32_t struct_size;
    xxsym_variable_binding value;
} xxsym_variable_binding_ex;
typedef struct xxsym_analysis_counts_ex {
    uint32_t struct_size;
    xxsym_analysis_counts value;
} xxsym_analysis_counts_ex;


XXSYM_API xxsym_status xxsym_adapter_unload_by_id(xxsym_adapter *, xxsym_mapping_id);
XXSYM_API xxsym_status xxsym_module_function_view_open(xxsym_module *, uint64_t, xxsym_function_view **);
XXSYM_API xxsym_status xxsym_demangle_name_sized(const char *, const xxsym_name_hint_ex *, char **, xxsym_name_scheme *);
XXSYM_API xxsym_status xxsym_name_cache_get_sized(xxsym_name_cache *, const char *, const xxsym_name_hint_ex *, xxsym_names_ex *);
XXSYM_API xxsym_status xxsym_adapter_handle_event_sized(xxsym_adapter *, const xxsym_adapter_event_ex *, uint32_t *);
XXSYM_API xxsym_status xxsym_function_view_variable_sized(const xxsym_function_view *, size_t, const xxsym_binding_context_ex *, xxsym_variable_binding_ex *);
XXSYM_API xxsym_status xxsym_adapter_analyze_sized(xxsym_module *, const xxsym_query_filter *, xxsym_symbol_fn, xxsym_function_fn, void *, xxsym_analysis_counts_ex *);
/* Argument/return register sets of a calling convention (ABI 3 addition).
 * Registers are returned in ABI order as canonical slices of the machine
 * width. *count always receives the set size; out may be NULL only with
 * capacity zero; a smaller nonzero capacity returns LIMIT without writing.
 * Implemented for the MIPS conventions (O32 on MIPS32, N32/N64/O64 on MIPS64,
 * EABI on either); other conventions return UNSUPPORTED. FP sets use the
 * machine-width FPR slice; o32 doubles span an even/odd pair (FR=0) or the
 * full 64-bit even register (FR=1). */
enum { XXSYM_CC_REGS_INT_ARGS = 0u, XXSYM_CC_REGS_INT_RETURN = 1u,
       XXSYM_CC_REGS_FP_ARGS = 2u, XXSYM_CC_REGS_FP_RETURN = 3u };
XXSYM_API xxsym_status xxsym_adapter_cc_registers(xxsym_machine, xxsym_calling_convention, uint32_t set,
                                                  xxsym_reg_desc *out, size_t capacity, size_t *count);



#ifdef __cplusplus
}
#endif
#endif
