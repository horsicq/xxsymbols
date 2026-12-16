/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_QUERY_BACKEND_H
#define XXSYM_QUERY_BACKEND_H
#include "xxsymbols/xxsym_unwind.h"
typedef enum xxsym_input_kind { XXSYM_INPUT_FILE, XXSYM_INPUT_MEMORY, XXSYM_INPUT_DEVICE } xxsym_input_kind;
typedef struct xxsym_input_image xxsym_input_image;

typedef struct xxsym_backend_input {
    xxsym_input_kind kind;
    const char *name, *path;
    const void *bytes;
    size_t size;
    xx_io_device *device; /* borrowed */
    xxsym_input_image *image; /* shared primary image, borrowed by the call */
    xxsym_input_image *parent_image; /* companions share this image's input set */
} xxsym_backend_input;
/* Internal ABI v3; the v1 and v2 prefixes remain accepted.
 * v1 size ends before il_metadata, v2 size before inline_frames, v3 size is
 * sizeof(xxsym_backend_vtable).
 * Check version/size before reading slots; v1 has neither new IL slot and
 * only v3 has the inline frame slots.
 * inline_frames returns library-layout frames (innermost first) valid until
 * the provider's next call; ranges and names in them live until close.
 * inline_by_id fills one frame without line. frame_func is func_by_id
 * restricted to one frame's own variables. func_by_id accepts inline ids.
 * NULL/absent slots mean NOT_IMPLEMENTED. A factory returns OK only
 * with a non-NULL vtable and close. On failure it releases every partial
 * allocation and zeros output. close owns state only; input bytes/path/device
 * belong to the module and remain valid through close. Factories copy any
 * retained option strings themselves. Unrelated format => NOT_FOUND;
 * recognized malformed input => BAD_FORMAT, never silently hidden by fallback.
 * All provider addresses, line ranges and unwind ranges are RVAs. Raw DWARF
 * expression bytes retain link addresses: the evaluator subtracts preferred
 * base and adds eval_context.load_base for DW_OP_addr. Provider IDs use source
 * tag. Persistent borrowed outputs cannot use temporary/reallocating buffers.
 * Enumeration observes the filter, limit and cancel, and honors callback END.
 * Missing capability => NOT_IMPLEMENTED, no match => NOT_FOUND.
 * DWARF high_pc constant = low_pc + high_pc with checked addition and CU
 * address_size. Ranges decode rnglistx/base selection and legacy ranges.
 * PDB maps OMAP once; lines stop at sequence ends; columns normalize to 1-based.
 * FUNCTION beats PUBLIC; exact folded aliases are all enumerable, lowest ID
 * is deterministic, and ambiguous resolution fills a candidate with its count.
 * No provider mutates shared headers, dispatcher or another lane's folder. */
typedef struct xxsym_backend_vtable {
    uint32_t struct_size, abi_version;
    xxsym_source source;
    void (*close)(void *);
    xxsym_status (*resolve_address)(void *, uint64_t, const xxsym_query_filter *, xxsym_symbol_info *);
    xxsym_status (*resolve_name)(void *, const char *, uint32_t, xxsym_symbol_info *);
    xxsym_status (*enum_symbols)(void *, const xxsym_query_filter *, xxsym_symbol_fn, void *);
    xxsym_status (*enum_aliases)(void *, uint64_t, xxsym_symbol_fn, void *);
    xxsym_status (*addr_to_line)(void *, uint64_t, xxsym_line_info *);
    xxsym_status (*inline_stack)(void *, uint64_t, xxsym_inline_stack *);
    xxsym_status (*enum_lines)(void *, const xxsym_query_filter *, xxsym_line_fn, void *);
    xxsym_status (*line_to_addrs)(void *, const char *, uint32_t, uint32_t, xxsym_line_fn, void *);
    xxsym_status (*next_step_line)(void *, uint64_t, xxsym_line_info *);
    xxsym_status (*func_at)(void *, uint64_t, xxsym_func_info *);
    xxsym_status (*func_by_id)(void *, xxsym_symbol_id, xxsym_func_info *);
    xxsym_status (*get_type)(void *, xxsym_type_id, const xxsym_ctype_type **);
    xxsym_status (*get_ctype_db)(void *, const xxsym_ctype_db **);
    xxsym_status (*unwrap_type)(void *, xxsym_type_id, xxsym_type_id *);
    xxsym_status (*type_size)(void *, xxsym_type_id, uint64_t *);
    xxsym_status (*format_type_name)(void *, xxsym_type_id, const char *, char **);
    xxsym_status (*il_line)(void *, uint32_t, uint32_t, xxsym_il_sequence_point *);
    xxsym_status (*il_sequences)(void *, uint32_t, xxsym_il_sequence_fn, void *);
    xxsym_status (*il_method)(void *, uint32_t, xxsym_il_method_info *);
    xxsym_status (*unwind_info)(void *, uint64_t, xxsym_unwind_info *);
    xxsym_status (*il_metadata)(void *, xxsym_il_metadata *);
    xxsym_status (*il_line_ranges)(void *, const char *, uint32_t, xxsym_il_sequence_fn, void *);
    xxsym_status (*inline_frames)(void *, uint64_t, const xxsym_inline_frame_ex **, size_t *);
    xxsym_status (*inline_by_id)(void *, xxsym_symbol_id, xxsym_inline_frame_ex *);
    xxsym_status (*frame_func)(void *, xxsym_symbol_id, xxsym_func_info *);
} xxsym_backend_vtable;
typedef struct xxsym_backend {
    const xxsym_backend_vtable *vtable;
    void *state;
    xxsym_module_info info; /* factory sets actual machine, size, preferred base */
} xxsym_backend;
typedef xxsym_status (*xxsym_backend_open_fn)(const xxsym_backend_input *, const xxsym_module_options *, xxsym_backend *);
xxsym_status xxsym_pdb_query_open(const xxsym_backend_input *, const xxsym_module_options *, xxsym_backend *);
xxsym_status xxsym_dwarf_query_open(const xxsym_backend_input *, const xxsym_module_options *, xxsym_backend *);
xxsym_status xxsym_symtab_query_open(const xxsym_backend_input *, const xxsym_module_options *, xxsym_backend *);
xxsym_status xxsym_portable_query_open(const xxsym_backend_input *, const xxsym_module_options *, xxsym_backend *);
xxsym_status xxsym_unwind_query_open(const xxsym_backend_input *, const xxsym_module_options *, xxsym_backend *);
/* src/pyc, built with XXSYMBOLS_WITH_PYTHON (xxbyte); absent otherwise. */
xxsym_status xxsym_pyc_query_open(const xxsym_backend_input *, const xxsym_module_options *, xxsym_backend *);
/* Transfers backend ownership on OK only; metadata validated and merged.
 * Internal extension/test hook. Public modules remain opaque. */
xxsym_status xxsym_query_attach_backend(xxsym_module *, const xxsym_backend *);
#endif
