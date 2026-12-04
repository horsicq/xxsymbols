/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef XXSYMBOLS_PE_H
#define XXSYMBOLS_PE_H
#include "xxsymbols/xxsym_pdb.h"
#ifdef __cplusplus
extern "C" {
#endif
/* ---- PE input: find the PDB of an executable ------------------------------- */

typedef struct xxsym_pe_codeview {
    bool valid;
    char guid[40];     /* "{XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX}" */
    char guid_key[33]; /* the 32 hex digits of a symbol store path */
    uint32_t age;
    char pdb_path[1024]; /* as stored in the PE (UTF-8) */
    char pdb_name[260];  /* its file name part */
    uint16_t machine;
    uint32_t time_date_stamp; /* file header */
    uint32_t size_of_image;   /* optional header */
} xxsym_pe_codeview;

/* True when the file starts like a PE image (MZ + PE\0\0). */
XXSYM_API bool xxsym_pe_is_file(const char *path);
/* Reads the CodeView RSDS record of the debug directory. */
XXSYM_API bool xxsym_pe_read_codeview(const char *pe_path, xxsym_pe_codeview *codeview, char *error, size_t error_size);
/* A PDB named without a PE: "<name>,<GUID>,<age>" (GUID with or without
 * braces and dashes, age decimal or 0x hex) or "<name>,<GUID><AGE>" (the
 * symbol store folder name: 32 hex digits, then the age in hex). */
XXSYM_API bool xxsym_pe_codeview_from_id(const char *spec, xxsym_pe_codeview *codeview, char *error, size_t error_size);
/* GUID and age of a PDB file compared with the RSDS record; false when the
 * file is not a PDB or does not match (reason in error). */
XXSYM_API bool xxsym_pdb_matches(const char *pdb_path, const xxsym_pe_codeview *codeview, char *error, size_t error_size);

/* Downloads url to path; returns true on a complete 2xx download. */
typedef bool (*xxsym_download_fn)(void *user, const char *url, const char *path, char *error, size_t error_size);

typedef struct xxsym_sym_search {
    const char *const *symbol_paths; /* --symbol-path folders, searched in order */
    size_t symbol_path_count;
    const char *symbol_server;  /* NULL = no download */
    const char *cache_path;     /* where downloads go; NULL = first symbol path */
    xxsym_download_fn download; /* NULL = xxsym_net_download */
    void *download_user;        /* xxsym_net_download: an xx_pd_struct * (progress, stop) or NULL */
    /* More servers after symbol_server, each downloading into its own cache
     * (a NULL cache: cache_path, else the first symbol path, else
     * xxsym_sym_default_cache). */
    const char *const *servers;
    const char *const *server_caches;
    size_t server_count;
} xxsym_sym_search;

/* Microsoft's public symbol server; "ms", "microsoft" and "msdl" name it
 * wherever a server URL is expected. */
#define XXSYM_PDB_MICROSOFT_SYMBOL_SERVER "https://msdl.microsoft.com/download/symbols"
/* What the client calls itself to symbol servers (the SymSrv convention). */
#define XXSYM_PDB_SYMBOL_SERVER_USER_AGENT "Microsoft-Symbol-Server/10.0.0.0"

/* The URL of a server name: an alias above, else name itself. */
XXSYM_API const char *xxsym_sym_server_url(const char *name);
/* Per-user download cache: %LOCALAPPDATA%\CPDBRipper\symbols on Windows,
 * $XDG_CACHE_HOME/cpdbripper/symbols or ~/.cache/cpdbripper/symbols
 * elsewhere. False when none of these variables is set. */
XXSYM_API bool xxsym_sym_default_cache(char *out, size_t out_size);
/* An environment variable such as _NT_SYMBOL_PATH, as UTF-8; false when it
 * is unset, empty or longer than out. */
XXSYM_API bool xxsym_sym_env_path(const char *name, char *out, size_t out_size);

#define XXSYM_PDB_SYMBOL_LIST_MAX 64

/* Symbol folders and servers collected from debugger-style symbol paths;
 * every string is owned. */
typedef struct xxsym_sym_list {
    char *paths[XXSYM_PDB_SYMBOL_LIST_MAX];
    size_t path_count;
    char *servers[XXSYM_PDB_SYMBOL_LIST_MAX];
    char *server_caches[XXSYM_PDB_SYMBOL_LIST_MAX];
    size_t server_count;
} xxsym_sym_list;

XXSYM_API void xxsym_sym_list_init(xxsym_sym_list *list);
XXSYM_API void xxsym_sym_list_free(xxsym_sym_list *list);
/* A symbol path as _NT_SYMBOL_PATH writes it: ';'-separated entries, each
 *   <dir>                          a folder (symbol store layout or flat),
 *   srv*<url>                      a server, downloads into the current cache,
 *   srv*<cache>[*<cache>...]*<url> a server with its caches (downloads go to
 *                                  the first; all are searched first),
 *   srv*<dir>                      a local or UNC symbol store,
 *   cache*<dir>                    a folder that is searched and becomes the
 *                                  cache of the srv entries without one,
 *   symsrv*<dll>*...               read as srv*... .
 * <url> is http://, https:// or an alias of xxsym_sym_server_url. The
 * current cache starts as default_cache (NULL: xxsym_sym_default_cache).
 * False (reason in error) for a malformed entry or a full list. */
XXSYM_API bool xxsym_sym_list_add_path(xxsym_sym_list *list, const char *text, const char *default_cache, char *error, size_t error_size);
/* One server (URL or alias) downloading into cache (NULL: the default
 * cache), which is also searched. */
XXSYM_API bool xxsym_sym_list_add_server(xxsym_sym_list *list, const char *server, const char *cache, char *error, size_t error_size);
/* Points the folder and server fields of search at the list (borrowed). */
XXSYM_API void xxsym_sym_list_to_search(const xxsym_sym_list *list, xxsym_sym_search *search);

/* Search order: the path in the PE, the PE's folder, every symbol path
 * (<dir>/<name>/<GUID><AGE>/<name>, then <dir>/<name>), then each symbol
 * server into its cache (.pdb, then .pd_, then file.ptr). pe_path may be
 * NULL (a PDB named by GUID and age only). Each candidate is checked with
 * xxsym_pdb_matches.
 * Writes the PDB found to out_path. */
XXSYM_API bool xxsym_pe_find_pdb(const char *pe_path, const xxsym_pe_codeview *codeview, const xxsym_sym_search *search, xxsym_pdb_message_fn message, void *user, char *out_path,
                    size_t out_size);

/* xxnetlib download (built with XXSYMBOLS_WITH_NET), else always false. */
XXSYM_API bool xxsym_net_available(void);
XXSYM_API bool xxsym_net_download(void *user, const char *url, const char *path, char *error, size_t error_size);

/* Historical Breakpad INFO CODE_ID spelling; buffers are cleared if no identity. */
XXSYM_API bool xxsym_pe_breakpad_identity(const char *pe_path, const xxsym_pe_codeview *codeview,
    char *code_id, size_t id_size, char *code_file, size_t file_size);
typedef struct xxsym_pe_resolve_options {
    const char *const *symbol_paths;
    size_t symbol_path_count;
    const char *symbol_server, *symbol_cache;
    bool microsoft_symbols;
    bool no_env_symbols;
    xxsym_download_fn download;
    void *download_user;
} xxsym_pe_resolve_options;
/* Uses explicit paths, servers, then both NT environment paths by default.
 * codeview may be prefilled (e.g. console presentation); NULL reads PE or pdb_id.
 * Messages retain the CPDBRipper diagnostic wording. */
XXSYM_API bool xxsym_pe_resolve_pdb(const char *pe_path, const char *pdb_id, const xxsym_pe_codeview *codeview,
    const xxsym_pe_resolve_options *options, xxsym_message_fn message, void *user, char *out_path, size_t out_size);
XXSYM_API bool xxsym_sym_list_add_env(xxsym_sym_list *list, const char *name, const char *cache, char *error, size_t error_size);
#ifdef __cplusplus
}
#endif
#endif
