/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYMBOLS_XXSYM_SESSION_H
#define XXSYMBOLS_XXSYM_SESSION_H

#include "xxsymbols/xxsym_defs.h"
#include "xxsymbols/xxsym_pdb.h"
#include "xxsymbols/xxsym_pdb_debug.h"
#include "xxsymbols/xxsym_pe.h"
#include "xxsymbols/xxsym_dwarf.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Type queries and exports serialize lazy caches per session. Configuration,
 * cancellation reset, raw-handle access and close require caller coordination.
 * Queries can allocate/load types, hence their session parameters are mutable. */
typedef struct xxsym_session xxsym_session;

typedef enum xxsym_format {
    XXSYM_FORMAT_UNKNOWN = 0,
    XXSYM_FORMAT_PDB,          /* MSF 7.00 or JG 2.00 */
    XXSYM_FORMAT_PORTABLE_PDB, /* ECMA-335 BSJB */
    XXSYM_FORMAT_DWARF         /* ELF / Mach-O / PE / COFF with DWARF */
} xxsym_format;

typedef enum xxsym_type_kind {
    XXSYM_TYPE_UNKNOWN = 0,
    XXSYM_TYPE_STRUCT,
    XXSYM_TYPE_CLASS,
    XXSYM_TYPE_INTERFACE,
    XXSYM_TYPE_UNION,
    XXSYM_TYPE_ENUM,
    XXSYM_TYPE_TYPEDEF
} xxsym_type_kind;

typedef enum xxsym_export_mode {
    XXSYM_EXPORT_COMPILABLE_C = 0, /* explicit layout C header (PDB + DWARF) */
    XXSYM_EXPORT_COMPILABLE_CPP,   /* explicit layout C++ header (PDB + DWARF) */
    XXSYM_EXPORT_CLASSES,          /* MSVC for PDB; Itanium for DWARF */
    XXSYM_EXPORT_PDB_CPP,          /* PDBRipper C++ (byte-identical) */
    XXSYM_EXPORT_PDB_XNTSV,        /* PDBRipper XNTSV JSON + per-type dir */
    XXSYM_EXPORT_PDB_JSON,         /* structured JSON types + extra tables */
    XXSYM_EXPORT_DWARF_DECL        /* XDWARFExport multi-lang header(s) */
} xxsym_export_mode;

typedef struct xxsym_open_options {
    /* XXSYM_FORMAT_UNKNOWN = auto-detect; explicit value disambiguates PE+DWARF vs PE->PDB */
    xxsym_format expected_format;
    /* PE -> PDB lookup / download (used for PE files when opening PDB, or standalone) */
    bool resolve_pe_pdb;
    const xxsym_sym_search *symbol_search;
    /* PDB options (strict defaults false to match XPDB/PDBRipper) */
    bool pdb_strict;
    bool pdb_defer_types;
    /* DWARF options (qt_compat defaults false = relocated + bare COFF supported) */
    bool dwarf_qt_compat;
    /* Callbacks */
    xxsym_message_fn message;
    void *message_user;
    xxsym_cancel_fn cancelled;
    void *cancel_user;
    xxsym_progress_fn progress;
    void *progress_user;
} xxsym_open_options;

typedef struct xxsym_probe_info {
    char file_type[64];
    int64_t file_size;
    xxsym_format detected_format;
    bool has_pe_codeview;
    xxsym_pe_codeview pe_codeview;
    bool has_pdb_identity;
    xxsym_pdb_identity pdb_identity;
    bool has_dwarf_info;
    xxsym_dwarf_info dwarf_info;
} xxsym_probe_info;

typedef struct xxsym_type_entry {
    uint64_t id; /* PDB type index or DWARF DIE/ctype id */
    xxsym_type_kind kind;
} xxsym_type_entry;

typedef struct xxsym_type_list {
    xxsym_type_entry *items;
    size_t count;
} xxsym_type_list;

typedef struct xxsym_export_options {
    xxsym_export_mode mode;
    const char *output_path;     /* file path, or base path for XNTSV / DWARF_DECL */
    /* Shared compilable/classes options */
    bool layout_checks;          /* --compilable / --classes assertions (default true) */
    const char *target_triple;   /* NULL = detect from container (DWARF --classes) */
    xxsym_dwarf_ctype_language unit_lang; /* ALL / C / CPP filter */
    const char *generator_name;    /* NULL = default ("pdbripperc" / "dwarfripperc") */
    const char *generator_version; /* NULL = library/app version */
    const char *guard;           /* NULL = default per mode/file */
    const char *macro_prefix;    /* NULL = "CPDBR" (PDB) / "XXDW" (DWARF) */
    const char *ident_prefix;    /* NULL = "cpdbr" (PDB) / "xxdw" (DWARF) */
    /* PDB legacy & table options */
    bool pdb_show_comments;
    bool pdb_fix_types;
    bool pdb_add_alignment;
    xxsym_pdb_fix_offsets pdb_fix_offsets;
    xxsym_pdb_sort_type pdb_sort_type;
    unsigned pdb_extra_tables;   /* XXSYM_PDB_TABLE_* */
    bool pdb_annotate;           /* C++ / classes RVA + source line comments */
    bool auto_pdb_symbols;       /* build/cache symbol index automatically when needed (default true) */
    const xxsym_pdb_symbol_index *pdb_symbols_override;
    /* DWARF XDWARFExport options */
    xxsym_dwarf_export_options_t dwarf_decl;
} xxsym_export_options;

typedef struct xxsym_export_result {
    bool ok;
    char **file_names;
    size_t file_count;
    xxsym_dwarf_export_lang_t *languages; /* DWARF_DECL per-file language */
    size_t language_count;
    uint64_t type_count;
    uint64_t function_count;
    uint64_t variable_count;
    xxsym_dwarf_metrics dwarf_metrics; /* zero for PDB modes */
    bool empty_selection;        /* e.g. DWARF compilable with 0 mapped types (exit code 3) */
    char *error_string;
} xxsym_export_result;

XXSYM_API void xxsym_open_default_options(xxsym_open_options *options);
XXSYM_API void xxsym_export_default_options(xxsym_export_mode mode, xxsym_format fmt, xxsym_export_options *options);
XXSYM_API void xxsym_export_result_free(xxsym_export_result *result);

XXSYM_API bool xxsym_probe_file(const char *path, xxsym_probe_info *info, char *error, size_t error_size);
XXSYM_API xxsym_session *xxsym_open(const char *path, const xxsym_open_options *options, char *resolved_path, size_t resolved_cap);
/* Like open, with an optional diagnostic buffer; cleared on success. */
XXSYM_API xxsym_session *xxsym_open_ex(const char *path, const xxsym_open_options *options, char *resolved_path, size_t resolved_cap,
                                    char *error, size_t error_size);
XXSYM_API void xxsym_close(xxsym_session *session);

XXSYM_API xxsym_format xxsym_get_format(const xxsym_session *session);
XXSYM_API const char *xxsym_get_path(const xxsym_session *session);
XXSYM_API bool xxsym_load_types(xxsym_session *session); /* for pdb_defer_types */
XXSYM_API void xxsym_set_cancel(xxsym_session *session, xxsym_cancel_fn cancelled, void *user);
XXSYM_API void xxsym_set_progress(xxsym_session *session, xxsym_progress_fn progress, void *user);
XXSYM_API bool xxsym_is_cancelled(const xxsym_session *session);
XXSYM_API void xxsym_reset_cancel(xxsym_session *session);

XXSYM_API bool xxsym_list_types(xxsym_session *session, xxsym_type_list *out);
XXSYM_API void xxsym_type_list_free(xxsym_type_list *list);
/* Caller frees returned string with xxsym_free(). */
XXSYM_API char *xxsym_type_name(xxsym_session *session, uint64_t id);
/* Single-type C/C++ preview (PDB element_text or single-UDT ctype render). */
XXSYM_API char *xxsym_element_text(xxsym_session *session, uint64_t id, const xxsym_export_options *options);

XXSYM_API bool xxsym_export(xxsym_session *session, const xxsym_export_options *options, xxsym_export_result *result);
XXSYM_API bool xxsym_export_to_device(xxsym_session *session, const xxsym_export_options *options, xx_io_device *device, xxsym_export_result *result);

/* Escape hatches to underlying format handles (owned by session; valid until xxsym_close). */
XXSYM_API xxsym_pdb_context *xxsym_session_pdb(xxsym_session *session);
XXSYM_API const xx_dwarf *xxsym_session_dwarf(const xxsym_session *session);

#ifdef __cplusplus
}
#endif

#endif