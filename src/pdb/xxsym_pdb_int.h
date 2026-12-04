/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 *
 * CPDBRipper core, internal declarations shared by the core sources.
 */
#ifndef XXSYM_PDB_INT_H
#define XXSYM_PDB_INT_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "xxsymbols/xxsym_pdb.h"
#include "xxsymbols/xxsym_pe.h"

#include "xxfclib/formats/executable/microsoft_pdb/xx_microsoft_pdb.h"
/* Private status bridge: xxfclib and xxsymbols are rebuilt together. */
#include "../../xxfclib/src/formats/executable/microsoft_pdb/xx_microsoft_pdb_status.h"
#include "xxfclib/buf/xx_buf.h"
#include "xxfclib/buf/xx_buf_text.h"
#include "xxfclib/io/xx_io.h"
#include "xxfclib/json/xx_json_writer.h"
#include "xxfclib/list/xx_list.h"
#include "xxfclib/list/xx_u64_set.h"
#include "xxfclib/memory/xx_arena.h"
#include "xxfclib/memory/xx_mem_array.h"
#include "xxfclib/sort/xx_sort_u32.h"

#ifdef __cplusplus
extern "C" {
#endif

/* ---- generic helpers: xxfclib ----------------------------------------------
 * Arena (xx_arena_t), byte buffer (xx_buf_t + xx_buf_text.h), u64 hash set and
 * the FNV-1a/fmix64 hash (xx_u64_set_t, xx_hash_bytes64), overflow checked
 * array allocation (xx_mem_alloc_array / xx_mem_realloc_array / xx_size_mul),
 * u32 vectors as xx_list_t of uint32_t with xx_sort_u32_unique /
 * xx_sorted_u32_contains. Only the Qt emulation below is CPDBRipper's own. */

/* ---- util: Qt behaviour ---------------------------------------------------- */

/* True when every byte is 7 bit. */
bool xxsym_int_pdb_is_ascii(const char *text);
/* QString::fromUtf8(text).size(): number of UTF-16 code units. */
size_t xxsym_int_pdb_qt_utf16_length(const char *text);
/* stringHash() of qwinpdb.cpp, including its length quirk. */
uint32_t xxsym_int_pdb_string_hash(const char *text);
/* QString(format).arg(argument) with one argument: every occurrence of the
 * lowest numbered place marker (%0..%99, optional L) is replaced. */
void xxsym_int_pdb_qt_arg(xx_buf_t *out, const char *format, const char *argument);
/* QString::toUpper() of Qt 5.15 (Unicode 13, full mapping with the special
 * cases such as U+00DF -> SS), appended to out. */
void xxsym_int_pdb_qt_to_upper(xx_buf_t *out, const char *text);
/* QString::trimmed() on [text, text+*length): returns the new start. */
const char *xxsym_int_pdb_qt_trim(const char *text, size_t *length);
/* QFileInfo(path).completeBaseName() as a new xx_mem string (caller frees). */
char *xxsym_int_pdb_qt_complete_base_name(const char *path);

/* QCollator().compare() on two UTF-8 strings (default locale, no options). */
int xxsym_int_pdb_collator_compare_utf16(const uint16_t *left, size_t left_length, const uint16_t *right, size_t right_length);
/* UTF-8 -> UTF-16 the way QString::fromUtf8 does it. Returns the number of
 * units written; out needs strlen(text) units at most. */
size_t xxsym_int_pdb_qt_utf8_to_utf16(const char *text, uint16_t *out);

/* ---- element model (QWinPDB::RTYPE / ELEM) ---------------------------------- */

typedef enum cpdbr_rd {
    XXSYM_PDB_RD_UNKNOWN = 0,
    XXSYM_PDB_RD_BASETYPE,
    XXSYM_PDB_RD_UDT,
    XXSYM_PDB_RD_ENUM,
    XXSYM_PDB_RD_FUNCTION
} cpdbr_rd;

typedef struct cpdbr_rtype {
    cpdbr_rd type;
    int base_type;
    const char *type_name; /* NULL = "" */
    const char *name;      /* NULL = "" */
    int size;
    int offset;
    int bit_offset;
    int bit_size;
    int access;
    bool is_const;
    bool is_volatile;
    bool is_unaligned;
    bool is_pointer;
    bool is_reference;
    bool is_array;
    int pointer_deep;
    int *array_counts;
    int array_count_size;
    const char *function_ret; /* NULL = "" */
    const char **function_args;
    int function_arg_count;
} cpdbr_rtype;

typedef enum cpdbr_elem_type {
    XXSYM_PDB_ELEM_UNKNOWN = 0,
    XXSYM_PDB_ELEM_UDT,
    XXSYM_PDB_ELEM_FUNCTION,
    XXSYM_PDB_ELEM_TYPEDEF,
    XXSYM_PDB_ELEM_DATA,
    XXSYM_PDB_ELEM_ENUM,
    XXSYM_PDB_ELEM_BASECLASS,
    XXSYM_PDB_ELEM_VTABLE,
    XXSYM_PDB_ELEM_FUNCDEBUGSTART,
    XXSYM_PDB_ELEM_FUNCDEBUGEND,
    XXSYM_PDB_ELEM_CALLSITE,
    XXSYM_PDB_ELEM_LABEL,
    XXSYM_PDB_ELEM_BLOCK,
    XXSYM_PDB_ELEM_FAKEUNION,
    XXSYM_PDB_ELEM_FAKESTRUCT,
    XXSYM_PDB_ELEM_FAKEDATA
} cpdbr_elem_type;

/* QVariant stand-in for the three states _leafToVariant produces. */
typedef enum cpdbr_value_kind {
    XXSYM_PDB_VALUE_NONE = 0, /* invalid QVariant, prints as "" */
    XXSYM_PDB_VALUE_INT,
    XXSYM_PDB_VALUE_UINT
} cpdbr_value_kind;

typedef struct cpdbr_elem cpdbr_elem;

struct cpdbr_elem {
    /* baseInfo */
    uint32_t id;
    uint32_t type_id;
    const char *name;
    const char *type_name;

    uint32_t offset;
    uint32_t size;
    uint32_t bit_offset;
    uint32_t bit_size;
    cpdbr_elem_type elem_type;

    /* _udt */
    const char *udt_name;
    uint32_t udt_kind;
    const char *udt_type; /* "struct", "class", "union", "interface" or NULL */
    /* _enum */
    const char *enum_name;
    /* _baseclass */
    const char *base_name;
    uint32_t base_access;
    /* _data / _function */
    const char *data_name;
    cpdbr_rtype rtype;
    bool value_valid;
    cpdbr_value_kind value_kind;
    int64_t value;

    cpdbr_elem *children;
    int child_count;
    int child_capacity;
    bool invalid;

    /* Extensions (JSON export); the PDBRipper renderer does not read them */
    uint16_t field_kind;     /* LF_MEMBER, LF_STMEMBER, LF_BCLASS, LF_VBCLASS, LF_ONEMETHOD, ... */
    uint8_t method_property; /* XX_MS_PDB_FLD_MPROP_* of a method */
    bool is_static_member;   /* LF_STMEMBER */
    int64_t base_offset;     /* LF_BCLASS: offset of the base in the class */
};

/* ---- reader state ------------------------------------------------------------ */

typedef struct cpdbr_proc_entry {
    uint32_t type_index;
    const char *name; /* NULL = free slot */
} cpdbr_proc_entry;

typedef struct cpdbr_const_entry {
    const char *name; /* NULL = free slot */
    int64_t value;
    uint16_t leaf;
} cpdbr_const_entry;

struct xxsym_pdb_context {
    xx_io_device *device;
    xx_ms_pdb *pdb;
    const char *path; /* the input file as opened (UTF-8), never NULL after cpdbr_open */
    xxsym_pdb_message_fn message;
    void *message_user;

    /* _loadProcNames */
    bool proc_names_loaded;
    xx_arena_t names_arena;
    cpdbr_proc_entry *procs;
    size_t proc_capacity;
    size_t proc_count;
    cpdbr_const_entry *consts;
    size_t const_capacity;
    size_t const_count;

    /* one element tree */
    xx_arena_t arena;
    xx_u64_set_t uniq;
    xx_buf_t scratch;
    bool failed; /* out of memory somewhere */

    /* cancellation and progress (cpdbr_set_cancel / cpdbr_set_progress) */
    xxsym_pdb_cancel_fn cancel_fn;
    void *cancel_user;
    xxsym_pdb_progress_fn progress_fn;
    void *progress_user;
    bool cancelled;
    bool types_loaded;
    xx_pd_struct pd;

    /* Extensions (JSON, tables): name types by what they are (double, not
     * float; const of a pointee kept). Never set for PDBRipper's exports. */
    bool ext_names;

    /* deepest recursion seen (CPDBR_DEPTH_STATS) */
    int max_nest_level;
    int max_union_depth;
    int max_render_level;

    /* A debug writer's xx_json_writer ended in its sticky failed state
     * (reset by xxsym_pdb_debug_write; see xxsym_int_pdb_out). */
    bool debug_json_failed;
};

/* Output proxy for writers whose failure flag is opaque (xx_json_writer sets
 * one sticky flag for an allocation failure and for a failed device write).
 * Calls go to target unchanged; write_failed records whether the target ever
 * refused anything: a negative or short write (xx_json_writer retries a short
 * write until it completes or a call returns <= 0, but a short write is still
 * counted as a refusal here), or a failed seek/tell/size (xx_json_writer only
 * calls xx_io_write; the others are forwarded for other writers). A writer that failed although its JSON writer failed and the
 * target never refused a write failed on an allocation, so the caller can
 * report "Out of memory" instead of a write error. The proxy is never closed;
 * the caller keeps owning target. */
typedef struct xxsym_int_pdb_out {
    xx_io_device device;
    xx_io_device *target;
    bool write_failed;
} xxsym_int_pdb_out;

static inline ssize_t xxsym_int_pdb_out_write(xx_io_device *self, const void *buffer, size_t size)
{
    xxsym_int_pdb_out *out = (xxsym_int_pdb_out *)self->priv;
    ssize_t written = xx_io_write(out->target, buffer, size);
    if ((written < 0) || ((size_t)written < size)) {
        out->write_failed = true;
    }
    return written;
}

static inline int xxsym_int_pdb_out_seek(xx_io_device *self, long offset, int whence)
{
    xxsym_int_pdb_out *out = (xxsym_int_pdb_out *)self->priv;
    int result = xx_io_seek(out->target, offset, whence);
    if (result != 0) {
        out->write_failed = true;
    }
    return result;
}

static inline int xxsym_int_pdb_out_seek64(xx_io_device *self, int64_t offset, int whence)
{
    xxsym_int_pdb_out *out = (xxsym_int_pdb_out *)self->priv;
    int result = xx_io_seek64(out->target, offset, whence);
    if (result != 0) {
        out->write_failed = true;
    }
    return result;
}

static inline int64_t xxsym_int_pdb_out_tell(xx_io_device *self)
{
    xxsym_int_pdb_out *out = (xxsym_int_pdb_out *)self->priv;
    int64_t result = xx_io_tell(out->target);
    if (result < 0) {
        out->write_failed = true;
    }
    return result;
}

static inline int64_t xxsym_int_pdb_out_total_size(xx_io_device *self)
{
    xxsym_int_pdb_out *out = (xxsym_int_pdb_out *)self->priv;
    int64_t result = xx_io_total_size(out->target);
    if (result < 0) {
        out->write_failed = true;
    }
    return result;
}

static inline void xxsym_int_pdb_out_init(xxsym_int_pdb_out *out, xx_io_device *target)
{
    memset(out, 0, sizeof(*out));
    out->target = target;
    out->device.priv = out;
    out->device.write = xxsym_int_pdb_out_write;
    out->device.seek = xxsym_int_pdb_out_seek;
    out->device.seek64 = xxsym_int_pdb_out_seek64;
    out->device.tell = xxsym_int_pdb_out_tell;
    out->device.total_size = xxsym_int_pdb_out_total_size;
    out->device.get_total_size = xxsym_int_pdb_out_total_size;
    out->device.size = xxsym_int_pdb_out_total_size;
}

/* Build state of one tree (QStaticPDB::CONTEXT). */
typedef struct cpdbr_build {
    xxsym_pdb_context *context;
    const xxsym_pdb_options *options;
    xx_list_t *type_hashes; /* uint32_t stringHash values; may be NULL */
    uint32_t synthetic_id;
} cpdbr_build;

void xxsym_int_pdb_info(xxsym_pdb_context *context, const char *text);
/* True (and context->failed, ->cancelled set) when the caller cancelled */
bool xxsym_int_pdb_poll_cancel(xxsym_pdb_context *context);
void xxsym_int_pdb_progress(xxsym_pdb_context *context, int stage, uint64_t current, uint64_t total);
void xxsym_int_pdb_error(xxsym_pdb_context *context, const char *text);
/* Sticky failure of the context or of the reader underneath it: an
 * allocation failed and every result built from here on would be
 * incomplete. Sets context->failed. */
bool xxsym_int_pdb_oom(xxsym_pdb_context *context);

/* QStaticPDB::_getUDTTypeName on the record of a type index. */
const char *xxsym_int_pdb_fix_tag_name(xx_arena_t *arena, const char *name, uint32_t id);
/* QStaticPDB::getElemWithHashes. The tree lives in context->arena, which is
 * reset first. */
cpdbr_elem xxsym_int_pdb_get_elem(xxsym_pdb_context *context, uint32_t id, const xxsym_pdb_options *options, xx_list_t *type_hashes);
bool xxsym_int_pdb_elem_append(xx_arena_t *arena, cpdbr_elem *parent, const cpdbr_elem *child);

/* QWinPDB::baseTypeToString / rtypeToStruct / rtypeToString. */
const char *xxsym_int_pdb_base_type_to_string(int base_type, int size, bool fix_types);
void xxsym_int_pdb_rtype_to_struct(const cpdbr_rtype *rtype, bool is_class, xx_buf_t *type_out, xx_buf_t *name_out);
void xxsym_int_pdb_rtype_to_string(const cpdbr_rtype *rtype, bool is_class, xx_buf_t *out);

/* One type on its way through handleExport (SYMBOL_RECORD). */
typedef struct cpdbr_export_symbol {
    uint32_t id;
    /* ST_DEP */
    uint32_t hash;
    uint32_t slot;
    uint32_t *type_hashes; /* sorted, unique */
    size_t type_hash_count;
    /* ST_NAME */
    const uint16_t *name;
    size_t name_length;
} cpdbr_export_symbol;

/* The dependency sort of handleExport. The hashes have to be unique. Returns
 * false when out of memory. *cycle (may be NULL) is set when the original
 * would never finish; the order is then the one reached when that was seen. */
bool xxsym_int_pdb_dep_sort(cpdbr_export_symbol *symbols, size_t count, bool *cycle);

/* Deepest nesting of types inside types that is expanded, deepest nesting of
 * the synthetic unions of fixOffsets, deepest level the renderer follows.
 * Measured over the 237 PDB corpus (CPDBR_DEPTH_STATS=1 prints them): 6, 3
 * and 6. PDBRipper itself overflows its stack below 200 nested types, so the
 * bounds change nothing it can produce; they keep a hostile file from running
 * the stack out. */
#define XXSYM_PDB_MAX_NEST_LEVEL 256
#define XXSYM_PDB_MAX_UNION_DEPTH 256
#define XXSYM_PDB_MAX_RENDER_LEVEL 1024

/* QWinPDB::fixOffsets. */
void xxsym_int_pdb_elem_fix_offsets(xxsym_pdb_context *context, cpdbr_elem *elem);
/* QWinPDB::getElemInfo for ET_CPLUSPLUS: appends sText to text. element_name
 * (may be NULL) receives sElementName. */
void xxsym_int_pdb_elem_info_cpp(xxsym_pdb_context *context, const cpdbr_elem *elem, const xxsym_pdb_options *options, int level, bool is_class, xx_buf_t *text, xx_buf_t *element_name);

/* ---- extensions ------------------------------------------------------------- */

/* QStaticPDB::_getRType of one type index; the strings live in
 * context->arena (the caller resets it). */
cpdbr_rtype xxsym_int_pdb_get_rtype(xxsym_pdb_context *context, uint32_t type_index, bool fix_types);
/* rtypeToString of a type index declaring `name` ("" = abstract), trimmed. */
void xxsym_int_pdb_type_index_to_string(xxsym_pdb_context *context, uint32_t type_index, const char *name, bool fix_types, xx_buf_t *out);
/* The type of an rtype without the name ("int[4]", "void (*)(int)"). */
void xxsym_int_pdb_rtype_type_string(const cpdbr_rtype *rtype, xx_buf_t *out);
/* "int  ( * )()" -> "int (*)()": the renderer's spacing tidied for one line */
void xxsym_int_pdb_type_tidy(xx_buf_t *text);

/* The export order of handleExport (sort options); ids receives a new array. */
bool xxsym_int_pdb_export_order(xxsym_pdb_context *context, const xxsym_pdb_stats *stats, const xxsym_pdb_options *options, uint32_t **ids, size_t *count);
/* handleElement: the element tree of one type with the fix-offsets options. */
cpdbr_elem xxsym_int_pdb_handle_element(xxsym_pdb_context *context, uint32_t id, const xxsym_pdb_options *options);

/* Writers of the extension export types; they return false on a write error. */
bool xxsym_int_pdb_write_json(xxsym_pdb_context *context, xx_io_device *device, const uint32_t *ids, size_t count, const xxsym_pdb_options *options);
bool xxsym_int_pdb_write_compilable(xxsym_pdb_context *context, xx_io_device *device, const uint32_t *ids, size_t count, const xxsym_pdb_options *options);
bool xxsym_int_pdb_write_tables_text(xxsym_pdb_context *context, xx_io_device *device, const xxsym_pdb_tables *tables, const xxsym_pdb_options *options);

/* Portable (.NET) PDB on device: metadata version, #Pdb id / stamp / entry
 * point, the tables with their row counts and the Document table, one item
 * per line (prefix + text + newline), appended to out. False when the device
 * holds no portable PDB (nothing appended). */
bool xxsym_int_pdb_portable_describe(xx_io_device *device, const char *prefix, const char *newline, xx_buf_t *out);

/* "__cdecl" etc. for a CV_call_e value, "" when unknown */
const char *xxsym_int_pdb_calling_convention_name(uint8_t calling_convention);

/* ---- JSON (xxfclib xx_json_writer) ---------------------------------------- */

/* Writes the tables as members of the current JSON object */
void xxsym_int_pdb_json_tables(xx_json_writer *json, const xxsym_pdb_tables *tables, unsigned which);

#ifdef __cplusplus
}
#endif

#endif
