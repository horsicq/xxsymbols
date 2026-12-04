/* xxsym_pdb_debug.h - CPDBRipper outputs built on xx_microsoft_pdb_debug.h:
 * toolchain report, line tables, addr2line, Breakpad symbols, linker map,
 * source inventory, prototypes / IDA / Ghidra scripts, inline trees, full
 * dump, embedded source and raw stream extraction. MIT. */
#ifndef XXSYM_PDB_DEBUG_H
#define XXSYM_PDB_DEBUG_H

#include "xxsymbols/xxsym_defs.h"
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "xxsymbols/xxsym_pdb.h"
#include "xxfclib/io/xx_io.h"

#ifdef __cplusplus
extern "C" {
#endif

#define XXSYM_PDB_DUMP_MSF          0x00000001u
#define XXSYM_PDB_DUMP_INFO         0x00000002u
#define XXSYM_PDB_DUMP_NAMES        0x00000004u
#define XXSYM_PDB_DUMP_TPI          0x00000008u
#define XXSYM_PDB_DUMP_IPI          0x00000010u
#define XXSYM_PDB_DUMP_TPI_HASH     0x00000020u
#define XXSYM_PDB_DUMP_DBI          0x00000040u
#define XXSYM_PDB_DUMP_DBG_STREAMS  0x00000080u
#define XXSYM_PDB_DUMP_MODULES      0x00000100u
#define XXSYM_PDB_DUMP_SYMBOLS      0x00000200u
#define XXSYM_PDB_DUMP_GLOBALS      0x00000400u
#define XXSYM_PDB_DUMP_PUBLICS      0x00000800u
#define XXSYM_PDB_DUMP_OTHER        0x00001000u
#define XXSYM_PDB_DUMP_ALL          0x00001FFFu

typedef enum xxsym_pdb_debug_mode {
    XXSYM_PDB_DEBUG_TOOLCHAIN = 1, /* per module: language, compiler fe/be version, machine, flags, object,
                                  cwd, tool, source, pdb, command line, env pairs; then a summary
                                  grouped by (language, compiler version, flags) with module counts */
    XXSYM_PDB_DEBUG_LINES,         /* every line entry: rva, length, file, line[-end][:col], module */
    XXSYM_PDB_DEBUG_ADDR2LINE,     /* for each rva of options.rvas: module, function+offset, file:line, the
                                  inline frames innermost first (name, file:line), nearest public */
    XXSYM_PDB_DEBUG_BREAKPAD,      /* Breakpad .sym: MODULE windows <arch> <GUIDAGE> <pdb name>, INFO CODE_ID
                                  (when options.code_id), FILE, FUNC [m], line records, PUBLIC [m],
                                  STACK WIN 4 (frame data) / STACK WIN 0 (FPO) */
    XXSYM_PDB_DEBUG_MAP,           /* linker-map style: sections (headers), contributions per section in
                                  address order (rva, size, characteristics, module/obj, lib), then
                                  publics by address (rva, name, module) */
    XXSYM_PDB_DEBUG_SOURCES,       /* unique source files (case-insensitive): checksum kind + hex, modules
                                  using it, srcsrv target / command, SourceLink url, embedded (stream);
                                  then the srcsrv ini/variables, the SourceLink map, embedded list */
    XXSYM_PDB_DEBUG_PROTOTYPES,    /* every procedure: rva, size, prototype with parameter names
                                  ("int __cdecl compute(int a, int b, const char *label)"), frame,
                                  locals with location, inline sites */
    XXSYM_PDB_DEBUG_IDA,           /* IDAPython script: names, prototypes (idc.SetType), function bounds,
                                  local/param names as comments, source file:line comments, globals */
    XXSYM_PDB_DEBUG_GHIDRA,        /* Ghidra Jython script: same content via currentProgram APIs */
    XXSYM_PDB_DEBUG_INLINES,       /* inline trees per procedure with ranges and call-site lines */
    XXSYM_PDB_DEBUG_DUMP           /* xx_ms_pdb_dump of options.dump_sections as indented text or JSON */
} xxsym_pdb_debug_mode;

typedef struct xxsym_pdb_debug_options {
    bool json;            /* JSON instead of text (every mode except BREAKPAD / IDA / GHIDRA) */
    const uint64_t *rvas; /* ADDR2LINE */
    size_t rva_count;
    uint32_t dump_sections; /* DUMP: XXSYM_PDB_DUMP_* bits, 0 = all */
    const char *code_id;    /* BREAKPAD: "TIMESTAMPSIZEOFIMAGE" of the PE, NULL = none */
    const char *code_file;  /* BREAKPAD: PE file name for INFO CODE_ID, NULL = none */
    bool fix_types;         /* type names as the default export writes them */
    int64_t limit;          /* max items per list (0 = all) */
} xxsym_pdb_debug_options;

XXSYM_API void xxsym_pdb_debug_default_options(xxsym_pdb_debug_options *options);
XXSYM_API bool xxsym_pdb_dump_parse_sections(const char *csv, uint32_t *mask);

/* Writes the mode's output to device. false on a write error / cancel / OOM
 * (the reason through the context's message callback). */
XXSYM_API bool xxsym_pdb_debug_write(xxsym_pdb_context *context, xxsym_pdb_debug_mode mode, const xxsym_pdb_debug_options *options, xx_io_device *device);

/* Embedded sources and natvis ("/src/files/...") into dir, keeping their path
 * below dir (drive colon dropped, ".." refused); count of files written, -1 on error. */
XXSYM_API int64_t xxsym_pdb_extract_sources(xxsym_pdb_context *context, const char *dir);
/* Every MSF stream into dir as NNNN_<role or name>.bin (names sanitized); count, -1 on error. */
XXSYM_API int64_t xxsym_pdb_extract_streams(xxsym_pdb_context *context, const char *dir);

/* Portable (.NET) PDBs: xxsym_pdb_open does not take them, these read the file.
 * Only XXSYM_PDB_DEBUG_DUMP is supported (false for the other modes). */
XXSYM_API bool xxsym_pdb_portable_debug_write(const char *path, xxsym_pdb_debug_mode mode, const xxsym_pdb_debug_options *options, xx_io_device *device);
/* The embedded sources (CustomDebugInformation EmbeddedSource) into dir;
 * count, -1 when the file is not a portable PDB. */
XXSYM_API int64_t xxsym_pdb_portable_extract_sources(const char *path, const char *dir);

/* Address annotation of class definitions: method / static member rvas and
 * the UDT source line (LF_UDT_SRC_LINE / LF_UDT_MOD_SRC_LINE) by name. Built
 * once per context; NULL entries when unknown. */
typedef struct xxsym_pdb_symbol_index xxsym_pdb_symbol_index;
XXSYM_API xxsym_pdb_symbol_index *xxsym_pdb_symbol_index_build(xxsym_pdb_context *context);
XXSYM_API void xxsym_pdb_symbol_index_free(xxsym_pdb_symbol_index *index);
/* rva + size of the procedure with this full name ("Class::Method"), false if none */
XXSYM_API bool xxsym_pdb_symbol_index_proc(const xxsym_pdb_symbol_index *index, const char *full_name, uint64_t *rva, uint32_t *size);
/* the same, only a procedure whose (resolved) type index is type_index; several
 * overloads share a name, so class annotations use this one */
XXSYM_API bool xxsym_pdb_symbol_index_proc_typed(const xxsym_pdb_symbol_index *index, const char *full_name, uint32_t type_index, uint64_t *rva, uint32_t *size);
/* rva of the global / static data with this full name */
XXSYM_API bool xxsym_pdb_symbol_index_data(const xxsym_pdb_symbol_index *index, const char *full_name, uint64_t *rva);
/* the parameter names (without "this") of the procedure with this full name and
 * type index; false when unknown or when a parameter has no name */
XXSYM_API bool xxsym_pdb_symbol_index_params(const xxsym_pdb_symbol_index *index, const char *full_name, uint32_t type_index, const char *const **names, size_t *count);
/* the value of the S_CONSTANT with this full name ("Class::kMax"); leaf is the
 * numeric leaf it was stored in (LF_ULONG etc. = unsigned) */
XXSYM_API bool xxsym_pdb_symbol_index_constant(const xxsym_pdb_symbol_index *index, const char *full_name, int64_t *value, uint16_t *leaf);
/* "file:line" where the UDT with this type index is defined, NULL if unknown */
XXSYM_API const char *xxsym_pdb_symbol_index_udt_source(const xxsym_pdb_symbol_index *index, uint32_t type_index);

#ifdef __cplusplus
}
#endif

#endif
