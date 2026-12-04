/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 *
 * CPDBRipper core: turns a Microsoft PDB into C/C++ declarations.
 * Port of PDBRipper's static mode (QStaticPDB + the shared QWinPDB renderer).
 */
#ifndef XXSYM_PDB_H
#define XXSYM_PDB_H

#include "xxsymbols/xxsym_defs.h"
#include "xxfclib/io/xx_io.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* The generated header names the program that wrote it. The output is kept
 * byte-identical to PDBRipper, so these are PDBRipper's own values
 * (global.h: X_APPLICATIONNAME / X_APPLICATIONVERSION). */
#define XXSYM_PDB_GENERATOR_NAME "pdbripper"
#define XXSYM_PDB_GENERATOR_VERSION "2.03"

/* Mirrors QWinPDB::FO / ST / ET / HANDLE_OPTIONS. */
typedef enum xxsym_pdb_fix_offsets {
    XXSYM_PDB_FO_NO = 0,
    XXSYM_PDB_FO_STRUCTSANDUNIONS,
    XXSYM_PDB_FO_ALL
} xxsym_pdb_fix_offsets;

/* NAME sort preserves Qt's host user Windows locale (CompareStringEx).
 * Output ordering can therefore differ between machines with different locales. */
typedef enum xxsym_pdb_sort_type {
    XXSYM_PDB_ST_NO = 0,
    XXSYM_PDB_ST_ID,
    XXSYM_PDB_ST_NAME,
    XXSYM_PDB_ST_DEP
} xxsym_pdb_sort_type;

typedef enum xxsym_pdb_export_type {
    XXSYM_PDB_ET_CPLUSPLUS = 0,
    XXSYM_PDB_ET_XNTSV,
    /* Not in PDBRipper (see README, "More than types") */
    XXSYM_PDB_ET_JSON,          /* types (+ the extra tables) as one JSON document */
    XXSYM_PDB_ET_COMPILABLE_C,  /* a header a C compiler accepts, layout checked */
    XXSYM_PDB_ET_COMPILABLE_CPP, /* the same for C++, with access labels */
    XXSYM_PDB_ET_CLASSES         /* C++ classes as declared: bases, methods, native layout */
} xxsym_pdb_export_type;

/* The tables besides the types (xxsym_pdb_options::extra_tables). */
#define XXSYM_PDB_TABLE_FUNCTIONS 0x0001u
#define XXSYM_PDB_TABLE_GLOBALS 0x0002u
#define XXSYM_PDB_TABLE_PUBLICS 0x0004u
#define XXSYM_PDB_TABLE_MODULES 0x0008u

typedef struct xxsym_pdb_options {
    bool show_comments;
    bool fix_types;
    bool add_alignment;
    xxsym_pdb_fix_offsets fix_offsets;
    xxsym_pdb_sort_type sort_type;
    xxsym_pdb_export_type export_type;
    const char *result_file_name; /* NULL or "" = no output file */
    /* Extensions; zero = PDBRipper's behaviour */
    unsigned extra_tables; /* XXSYM_PDB_TABLE_*: written by ET_JSON and xxsym_pdb_export_tables */
    bool layout_checks;    /* ET_COMPILABLE_*: also write the sizeof/offsetof checks */
    /* C++ export: a xxsym_pdb_symbol_index (xxsym_pdb_debug.h); when set, class definitions get
       comments with method / static member rvas and the source line of the class */
    const struct xxsym_pdb_symbol_index *annotate;
    /* ET_CLASSES: parameter names and static const values come from here
       (annotate is used when this is NULL) */
    const struct xxsym_pdb_symbol_index *symbols;
    bool no_auto_symbols; /* suppress implicit class index construction (default false) */
    /* NULL fields retain the historical output branding. */
    const char *legacy_generator_name, *legacy_generator_version;
    const char *generator_name, *generator_version, *json_format;
    const char *guard, *macro_prefix, *ident_prefix;
} xxsym_pdb_options;

typedef struct xxsym_pdb_file_info {
    char file_type[64]; /* xxfclib detection name of the input */
    int64_t file_size;
} xxsym_pdb_file_info;

/* QWinPDB::SYMBOL_TYPE */
typedef enum xxsym_pdb_symbol_type {
    XXSYM_PDB_SYMBOL_TYPE_UNKNOWN = 0,
    XXSYM_PDB_SYMBOL_TYPE_STRUCT,
    XXSYM_PDB_SYMBOL_TYPE_CLASS,
    XXSYM_PDB_SYMBOL_TYPE_INTERFACE,
    XXSYM_PDB_SYMBOL_TYPE_UNION,
    XXSYM_PDB_SYMBOL_TYPE_ENUM
} xxsym_pdb_symbol_type;

/* QWinPDB::SYMBOL_RECORD without the name (see xxsym_pdb_symbol_name). */
typedef struct xxsym_pdb_symbol_record {
    uint32_t id;
    xxsym_pdb_symbol_type type;
} xxsym_pdb_symbol_record;

/* QWinPDB::STATS: the exportable types of a PDB, in type index order. */
typedef struct xxsym_pdb_stats {
    xxsym_pdb_symbol_record *symbols;
    size_t count;
} xxsym_pdb_stats;

/* Progress and error text (QWinPDB::infoMessage / errorMessage). */
typedef void (*xxsym_pdb_message_fn)(void *user, bool is_error, const char *text);

typedef struct xxsym_pdb_context xxsym_pdb_context; /* an open PDB */

XXSYM_API const char *xxsym_pdb_version(void);
XXSYM_API void xxsym_pdb_default_options(xxsym_pdb_options *options);

/* Open + detect only. Returns false and fills `error` on failure. */
XXSYM_API bool xxsym_pdb_probe_file(const char *path, xxsym_pdb_file_info *info, char *error, size_t error_size);

/* QStaticPDB::loadFromFile. Returns NULL after reporting through `message`
 * ("Cannot open file", "Invalid file", "Cannot load types"). */
XXSYM_API xxsym_pdb_context *xxsym_pdb_open(const char *path, xxsym_pdb_message_fn message, void *user);
XXSYM_API void xxsym_pdb_close(xxsym_pdb_context *context);

/* QStaticPDB::getStats. */
XXSYM_API bool xxsym_pdb_get_stats(xxsym_pdb_context *context, xxsym_pdb_stats *stats);
XXSYM_API void xxsym_pdb_stats_free(xxsym_pdb_stats *stats);
/* Name of a listed symbol as a new string (caller frees with xxsym_free). */
XXSYM_API char *xxsym_pdb_symbol_name(xxsym_pdb_context *context, uint32_t id);

/* QWinPDB::handleElement for ET_CPLUSPLUS: the declaration of one type as a
 * new string (caller frees with xxsym_free), NULL when out of memory. */
XXSYM_API char *xxsym_pdb_element_text(xxsym_pdb_context *context, uint32_t id, const xxsym_pdb_options *options);

/* QWinPDB::handleExport. Returns false when nothing was written. Also
 * handles the export types PDBRipper does not have (XXSYM_PDB_ET_JSON,
 * XXSYM_PDB_ET_COMPILABLE_*). */
XXSYM_API bool xxsym_pdb_export(xxsym_pdb_context *context, const xxsym_pdb_stats *stats, const xxsym_pdb_options *options);
/* XNTSV needs a file path for its sibling directory; device export rejects it. */
XXSYM_API bool xxsym_pdb_export_to_device(xxsym_pdb_context *context, const xxsym_pdb_stats *stats,
                                        const xxsym_pdb_options *options, xx_io_device *device);

/* ======================================================================
 * Extensions (not in PDBRipper). The default output does not depend on
 * anything below.
 * ====================================================================== */

/* xxsym_pdb_open_ex flags */
#define XXSYM_PDB_OPEN_STRICT 0x0001u      /* xx_ms_pdb_set_strict: decode by the format, not the XPDB way */
#define XXSYM_PDB_OPEN_DEFER_TYPES 0x0002u /* do not load the types yet: xxsym_pdb_load_types (or xxsym_pdb_get_stats) does */

/* xxsym_pdb_open with flags. XXSYM_PDB_OPEN_STRICT when the xxfclib in use has no
 * strict mode is reported and ignored (xxsym_pdb_strict_supported). */
XXSYM_API xxsym_pdb_context *xxsym_pdb_open_ex(const char *path, unsigned flags, xxsym_pdb_message_fn message, void *user);
XXSYM_API bool xxsym_pdb_strict_supported(void);

/* Loads the types of a context opened with XXSYM_PDB_OPEN_DEFER_TYPES (nothing
 * to do otherwise). False after "Cannot load types" or "Cancelled". */
XXSYM_API bool xxsym_pdb_load_types(xxsym_pdb_context *context);

/* Cancellation: `cancelled` is asked now and then while the types load
 * (through the xxfclib progress object), while xxsym_pdb_get_stats lists the
 * types, while the export order is built and for every exported element. A
 * cancelled call reports the error "Cancelled" and returns false (an export
 * then writes no complete file). NULL removes it. To cancel the loading of
 * the types, open with XXSYM_PDB_OPEN_DEFER_TYPES, set this, then
 * xxsym_pdb_load_types. Callbacks run on the thread of the call. */
typedef bool (*xxsym_pdb_cancel_fn)(void *user);
XXSYM_API void xxsym_pdb_set_cancel(xxsym_pdb_context *context, xxsym_pdb_cancel_fn cancelled, void *user);
XXSYM_API bool xxsym_pdb_is_cancelled(const xxsym_pdb_context *context);
/* Clears the cancelled (and failed) state of an earlier call. xxsym_pdb_export,
 * xxsym_pdb_export_tables, xxsym_pdb_get_stats and xxsym_pdb_load_types do this when they
 * start, so a context can be used again after a cancelled call. */
XXSYM_API void xxsym_pdb_reset_cancel(xxsym_pdb_context *context);

/* Progress: stage, done, total (total 0 = not known). */
typedef enum xxsym_pdb_stage {
    XXSYM_PDB_STAGE_LOAD = 0, /* loading the types (xxfclib progress, may stay 0 / 0) */
    XXSYM_PDB_STAGE_STATS,    /* xxsym_pdb_get_stats: type indices looked at */
    XXSYM_PDB_STAGE_SORT,     /* building the export order (-d builds every element) */
    XXSYM_PDB_STAGE_SYMBOLS = 4, /* building the symbol index */
    XXSYM_PDB_STAGE_EXPORT = 3 /* elements written */
} xxsym_pdb_stage;

typedef void (*xxsym_pdb_progress_fn)(void *user, int stage, uint64_t current, uint64_t total);
XXSYM_API void xxsym_pdb_set_progress(xxsym_pdb_context *context, xxsym_pdb_progress_fn progress, void *user);

/* Identity of the PDB (stream 1 / DBI) */
typedef struct xxsym_pdb_identity {
    char guid[40];    /* "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}", "" when there is none */
    uint32_t age;     /* PDB info stream */
    uint32_t dbi_age; /* DBI stream, the one a PE's RSDS record carries */
    uint32_t signature;
    uint16_t machine;
    char machine_name[32];
    char kind[16]; /* "PDB7", "PDB2", "portable" */
} xxsym_pdb_identity;

XXSYM_API bool xxsym_pdb_get_identity(xxsym_pdb_context *context, xxsym_pdb_identity *identity);

/* ---- symbol tables (--functions / --globals / --publics / --modules) ---- */

/* A procedure: S_GPROC32 / S_LPROC32 (+_ID) of a module and its function type */
typedef struct xxsym_pdb_function {
    const char *name;        /* as in the symbol */
    const char *declaration; /* "int __cdecl main(int,char * *)" */
    const char *return_type;
    const char *calling_convention; /* "__cdecl", "__stdcall", ..., "" when unknown */
    const char **arg_types;
    size_t arg_count;
    bool is_variadic;
    const char *class_name; /* member function: the class, else "" */
    bool is_member;
    bool is_static_member; /* member function without a this pointer */
    bool is_global;        /* S_GPROC32*, false for S_LPROC32* (file static) */
    uint32_t type_index;   /* LF_PROCEDURE / LF_MFUNCTION, 0 if unknown */
    uint32_t id_index;     /* LF_FUNC_ID / LF_MFUNC_ID of an _ID symbol, else 0 */
    uint16_t segment;
    uint32_t offset;
    bool has_rva;
    uint64_t rva;
    uint32_t code_size;
    int32_t module_index;
} xxsym_pdb_function;

typedef struct xxsym_pdb_global {
    const char *name;
    const char *declaration; /* "int g_table[16]" */
    const char *type;        /* "int[16]" */
    const char *kind;        /* "S_GDATA32", "S_LDATA32", "S_GTHREAD32", "S_LTHREAD32" */
    bool is_global;          /* G*, false for L* (file static) */
    bool is_thread_local;
    uint32_t type_index;
    uint16_t segment;
    uint32_t offset;
    bool has_rva;
    uint64_t rva;
    int32_t module_index; /* -1: from the global symbol stream */
} xxsym_pdb_global;

typedef struct xxsym_pdb_public {
    const char *name; /* decorated */
    uint32_t flags;   /* CV_PUBSYMFLAGS */
    bool is_code;
    bool is_function;
    bool is_managed;
    bool is_msil;
    uint16_t segment;
    uint32_t offset;
    bool has_rva;
    uint64_t rva;
} xxsym_pdb_public;

typedef struct xxsym_pdb_module_info {
    int32_t index;
    const char *module_name;
    const char *object_name;
    uint32_t symbol_bytes;
    uint16_t source_file_count;
    size_t contribution_count; /* section contributions of this module */
    uint64_t contribution_bytes;
    uint64_t code_bytes; /* IMAGE_SCN_CNT_CODE */
    uint64_t data_bytes; /* IMAGE_SCN_CNT_INITIALIZED_DATA */
    uint64_t bss_bytes;  /* IMAGE_SCN_CNT_UNINITIALIZED_DATA */
    bool has_first;      /* first contribution (lowest RVA) */
    uint16_t first_section;
    uint32_t first_offset;
    bool first_has_rva;
    uint64_t first_rva;
} xxsym_pdb_module_info;

typedef struct xxsym_pdb_section_info {
    uint16_t number; /* 1 based */
    const char *name;
    uint32_t rva;
    uint32_t virtual_size;
    uint32_t characteristics;
    size_t contribution_count;
    uint64_t contribution_bytes;
} xxsym_pdb_section_info;

typedef struct xxsym_pdb_tables {
    xxsym_pdb_function *functions;
    size_t function_count;
    xxsym_pdb_global *globals;
    size_t global_count;
    xxsym_pdb_public *publics;
    size_t public_count;
    xxsym_pdb_module_info *modules;
    size_t module_count;
    xxsym_pdb_section_info *sections;
    size_t section_count;
    void *internal; /* strings and arrays live here */
} xxsym_pdb_tables;

/* Collects the XXSYM_PDB_TABLE_* tables. Each list is in a fixed order (RVA,
 * then name; modules by index). fix_types as for -f. */
XXSYM_API bool xxsym_pdb_get_tables(xxsym_pdb_context *context, unsigned tables, bool fix_types, xxsym_pdb_tables *out);
XXSYM_API void xxsym_pdb_tables_free(xxsym_pdb_tables *tables);

/* Writes the requested tables as C-like declarations with // RVA comments
 * to options->result_file_name (the type export is not part of it). */
XXSYM_API bool xxsym_pdb_export_tables(xxsym_pdb_context *context, const xxsym_pdb_options *options);

/* Portable (.NET) PDB: metadata version, PDB id, stamp, entry point, the
 * metadata tables with their row counts and the documents (source files),
 * one item per line (LF). A new string (xxsym_free), NULL when the file is
 * not a portable PDB. --modules writes the same into the tables text. */
XXSYM_API char *xxsym_pdb_portable_text(const char *path);

#ifdef __cplusplus
}
#endif

#endif
