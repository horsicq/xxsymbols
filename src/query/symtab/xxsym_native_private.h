/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYM_NATIVE_PRIVATE_H
#define XXSYM_NATIVE_PRIVATE_H
#include "../xxsym_query_backend.h"
#include "../xxsym_input_image.h"
#include "xxfclib/io/xx_io.h"
#include "xxfclib/memory/xx_memory.h"
#include "xxfclib/memory/xx_arena.h"
#include "xxfclib/formats/executable/elf/xx_query_elf_symbols.h"
struct xxsym_s_native;

typedef struct xxsym_s_record
{
    xxsym_symbol_info symbol;
    xxsym_func_info function;
    uint64_t section_start;
    uint64_t section_end;
    uint64_t native_id;
    bool details;
    bool non_address;
    bool has_value_location;
    struct xxsym_s_native *owner; /* split-CU reader, retained by DWARF state */
    xxsym_loc_range value_location;
    /* Frame ownership of the built details, parallel to function.variables
     * and function.scopes: the provider's key of the frame (physical function
     * or inline instance) a variable / scope belongs to, and whether a scope
     * is that frame itself. NULL when the provider does not track frames. */
    const uint32_t *var_frame;
    const uint32_t *scope_frame;
    const uint8_t *scope_root;
} xxsym_s_record;

typedef struct xxsym_s_inline_cache
{
    struct xxsym_s_inline_cache *next;
    uint64_t pc;
    xxsym_inline_stack stack;
} xxsym_s_inline_cache;

/* Exact pc -> cached entry map (open addressing). Values are never NULL;
 * an empty slot has a NULL value. Replaces linear walks of cache lists. */
typedef struct xxsym_s_pc_map
{
    uint64_t *keys;
    void **values;
    size_t capacity;
    size_t count;
} xxsym_s_pc_map;

typedef struct xxsym_s_interval
{
    uint64_t start;
    uint64_t end;
    uint64_t prefix_end;
    size_t index;
} xxsym_s_interval;

typedef struct xxsym_s_native
{
    xx_arena_t arena;
    xx_arena_t inline_scratch;
    xxsym_module_options options;
    xxsym_module_info info;
    uint64_t image_size_limit; /* authoritative PE SizeOfImage, zero when unknown */
    xxsym_source source;
    xx_io_device *device;
    const uint8_t *input_bytes; /* immutable, borrowed from image */
    xxsym_input_image *image;
    size_t input_size;
    xxsym_s_record *records;
    size_t count;
    size_t capacity;
    xxsym_line_info *lines;
    size_t line_count;
    size_t line_capacity;
    xxsym_s_interval *symbol_index;
    xxsym_s_interval *rva_index; /* entry RVAs when range minima differ */
    xxsym_s_interval *line_index;
    xxsym_status line_status;
    xxsym_s_inline_cache *inline_cache;
    size_t inline_cache_count;
    xxsym_s_pc_map inline_map;
    xxsym_ctype_db *types;
    xxsym_status (*build_types)(struct xxsym_s_native *);
    xxsym_status (*build_function)(struct xxsym_s_native *, xxsym_s_record *);
    xxsym_status (*build_inline)(struct xxsym_s_native *, uint64_t, xxsym_inline_stack *);
    void (*destroy)(struct xxsym_s_native *);
    /* Inline instances as frames. Frames of one query live in inline_scratch;
     * the pc-independent records and the per-frame function views are built
     * once and kept in the arena, keyed by the frame id's local part. */
    xxsym_status (*build_inline_frames)(struct xxsym_s_native *, uint64_t, const xxsym_inline_frame_ex **, size_t *);
    xxsym_status (*inline_by_id)(struct xxsym_s_native *, xxsym_symbol_id, xxsym_inline_frame_ex *);
    xxsym_status (*frame_view)(struct xxsym_s_native *, xxsym_symbol_id, xxsym_func_info *);
    xxsym_s_pc_map inline_records;
    xxsym_s_pc_map frame_views;
    /* Built-in discovery only: no backend-vtable or public ABI extension. */
    xxsym_status (*all_inline_instances)(struct xxsym_s_native *, const xxsym_query_filter *, xxsym_inline_instance_fn, void *);
    xxsym_status (*inline_origin)(struct xxsym_s_native *, xxsym_symbol_id, xxsym_symbol_id *, bool *, bool);
    /* MIPS ABI facts from ELF e_flags / .MIPS.abiflags (xxsym_s_metadata).
     * mips_cc is UNKNOWN for other machines; mips_fp64 marks o32 FR=1. */
    xxsym_calling_convention mips_cc;
    bool mips_fp64;
} xxsym_s_native;

/* MIPS ABI of an ELF image: e_flags EF_MIPS_ABI2/EF_MIPS_ABI and class.
 * Returns UNKNOWN for non-MIPS input. */
xxsym_calling_convention xxsym_s_elf_mips_cc(const uint8_t *, size_t);
/* o32 FR=1: EF_MIPS_FP64 or .MIPS.abiflags fp_abi FP64/FP64A. */
bool xxsym_s_elf_mips_fp64(const uint8_t *, size_t);
/* Calling convention reported for functions of a MIPS module. */
xxsym_calling_convention xxsym_s_mips_cc(const xxsym_s_native *);

void *xxsym_s_pc_map_find(const xxsym_s_pc_map *, uint64_t);
xxsym_status xxsym_s_pc_map_put(xxsym_s_pc_map *, uint64_t, void *);
void xxsym_s_pc_map_free(xxsym_s_pc_map *);
size_t xxsym_s_line_upper(const xxsym_s_native *, uint64_t);
xxsym_status xxsym_s_input(const xxsym_backend_input *, const xxsym_module_options *, xxsym_s_native *);
void xxsym_s_init(xxsym_s_native *, xxsym_source, const xxsym_module_options *);
void xxsym_s_close(void *);
xxsym_status xxsym_s_poll(const xxsym_s_native *);
bool xxsym_s_local_path(const char *);
bool xxsym_s_companion_path(const char *, const xxsym_module_options *);
xxsym_status xxsym_s_symbol_location(void *, xxsym_symbol_id, xxsym_loc_list *);
xxsym_machine xxsym_s_machine(uint32_t);
xxsym_status xxsym_s_metadata(xxsym_s_native *, const void *, size_t, uint32_t);
xxsym_status xxsym_s_finish(xxsym_s_native *);
xxsym_status xxsym_s_add_symbol(xxsym_s_native *, const char *, uint32_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t,
                                xxsym_s_record **);
xxsym_status xxsym_s_add_line(xxsym_s_native *, const xxsym_line_info *);
bool xxsym_s_match(const char *, const char *, uint32_t);
bool xxsym_s_contains(const xxsym_s_record *, uint64_t);
xxsym_status xxsym_s_resolve_address(void *, uint64_t, const xxsym_query_filter *, xxsym_symbol_info *);
xxsym_status xxsym_s_resolve_name(void *, const char *, uint32_t, xxsym_symbol_info *);
xxsym_status xxsym_s_enum_symbols(void *, const xxsym_query_filter *, xxsym_symbol_fn, void *);
xxsym_status xxsym_s_aliases(void *, uint64_t, xxsym_symbol_fn, void *);
xxsym_status xxsym_s_line(void *, uint64_t, xxsym_line_info *);
xxsym_status xxsym_s_inlines(void *, uint64_t, xxsym_inline_stack *);
xxsym_status xxsym_s_enum_lines(void *, const xxsym_query_filter *, xxsym_line_fn, void *);
xxsym_status xxsym_s_line_addrs(void *, const char *, uint32_t, uint32_t, xxsym_line_fn, void *);
xxsym_status xxsym_s_next(void *, uint64_t, xxsym_line_info *);
xxsym_status xxsym_s_func_at(void *, uint64_t, xxsym_func_info *);
xxsym_status xxsym_s_func_id(void *, xxsym_symbol_id, xxsym_func_info *);
xxsym_status xxsym_s_func_ranges(void *, xxsym_symbol_id, xxsym_func_info *);
xxsym_status xxsym_s_inline_frames(void *, uint64_t, const xxsym_inline_frame_ex **, size_t *);
xxsym_status xxsym_s_inline_by_id(void *, xxsym_symbol_id, xxsym_inline_frame_ex *);
xxsym_status xxsym_s_frame_func(void *, xxsym_symbol_id, xxsym_func_info *);
/* The frame of the physical function itself (no line). */
void xxsym_s_physical_frame(const xxsym_s_record *, xxsym_inline_frame_ex *);
/* Sorted, merged, non-empty copy in the module arena. */
xxsym_status xxsym_s_merge_ranges(xxsym_s_native *, const xxsym_range *, size_t, const xxsym_range **, size_t *);
/* Builds (once) the view of a built function restricted to one frame key:
 * header supplies everything but variables and scopes. Cached under id. */
xxsym_status xxsym_s_frame_view(xxsym_s_native *, const xxsym_s_record *, xxsym_symbol_id, uint32_t,
                                const xxsym_func_info *, xxsym_func_info *);
/* Evaluation-only access to the reader's decoded S_FRAMEPROC registers.
 * Keep legacy module function records byte-for-byte unchanged. */
xxsym_status xxsym_s_pdb_frame_location(void *, xxsym_symbol_id, bool, xxsym_loc_range *);
xxsym_status xxsym_query_pdb_frame_location(const xxsym_module *, xxsym_symbol_id, bool, xxsym_loc_range *);
xxsym_status xxsym_s_type(void *, xxsym_type_id, const xxsym_ctype_type **);
xxsym_status xxsym_s_db(void *, const xxsym_ctype_db **);
xxsym_status xxsym_s_unwrap(void *, xxsym_type_id, xxsym_type_id *);
xxsym_status xxsym_s_size(void *, xxsym_type_id, uint64_t *);
xxsym_status xxsym_s_format(void *, xxsym_type_id, const char *, char **);
#define XXSYM_S_VTABLE(source_value)                                                                                                       \
    {sizeof(xxsym_backend_vtable),                                                                                                         \
     XXSYM_QUERY_ABI_VERSION,                                                                                                              \
     source_value,                                                                                                                         \
     xxsym_s_close,                                                                                                                        \
     xxsym_s_resolve_address,                                                                                                              \
     xxsym_s_resolve_name,                                                                                                                 \
     xxsym_s_enum_symbols,                                                                                                                 \
     xxsym_s_aliases,                                                                                                                      \
     xxsym_s_line,                                                                                                                         \
     xxsym_s_inlines,                                                                                                                      \
     xxsym_s_enum_lines,                                                                                                                   \
     xxsym_s_line_addrs,                                                                                                                   \
     xxsym_s_next,                                                                                                                         \
     xxsym_s_func_at,                                                                                                                      \
     xxsym_s_func_id,                                                                                                                      \
     xxsym_s_type,                                                                                                                         \
     xxsym_s_db,                                                                                                                           \
     xxsym_s_unwrap,                                                                                                                       \
     xxsym_s_size,                                                                                                                         \
     xxsym_s_format,                                                                                                                       \
     NULL,                                                                                                                                 \
     NULL,                                                                                                                                 \
     NULL,                                                                                                                                 \
     NULL,                                                                                                                                 \
     NULL,                                                                                                                                 \
     NULL,                                                                                                                                 \
     xxsym_s_inline_frames,                                                                                                                \
     xxsym_s_inline_by_id,                                                                                                                 \
     xxsym_s_frame_func}
/* Space mapping-selection PC (MIPS ISA-tagged return addresses). */
uint64_t xxsym_space_return_lookup(const xxsym_space *, uint64_t, bool, xxsym_machine);
#endif
