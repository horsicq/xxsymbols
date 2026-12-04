/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
bool xxsym_sym_list_add_env(xxsym_sym_list *list, const char *name, const char *cache, char *error, size_t error_size)
{
    char value[4096];
    return !xxsym_sym_env_path(name, value, sizeof(value)) || xxsym_sym_list_add_path(list, value, cache, error, error_size);
}
static void resolve_message(xxsym_message_fn fn, void *user, bool error, const char *text, const char *value)
{
    char buffer[2048];
    if (!fn) return;
    snprintf(buffer, sizeof(buffer), "%s%s", text, value ? value : "");
    fn(user, error, buffer);
}
bool xxsym_pe_resolve_pdb(const char *pe_path, const char *pdb_id, const xxsym_pe_codeview *codeview,
    const xxsym_pe_resolve_options *options, xxsym_message_fn message, void *user, char *out_path, size_t out_size)
{
    xxsym_pe_resolve_options defaults = {0};
    xxsym_pe_codeview local;
    xxsym_sym_list list;
    xxsym_sym_search search = {0};
    char error[512];
    const char *cache;
    size_t i;
    bool found = false;
    if (!options) options = &defaults;
    if (!codeview) {
        bool read = pdb_id ? xxsym_pe_codeview_from_id(pdb_id, &local, error, sizeof(error)) :
                            xxsym_pe_read_codeview(pe_path, &local, error, sizeof(error));
        if (!read) { resolve_message(message, user, true, error, NULL); return false; }
        codeview = &local;
    }
    xxsym_sym_list_init(&list);
    cache = options->symbol_cache;
    for (i = 0; i < options->symbol_path_count; i++) {
        const char *entry = options->symbol_paths[i];
        if (!cache && !strchr(entry, '*') && strncmp(entry, "http://", 7) && strncmp(entry, "https://", 8)) cache = entry;
        if (!xxsym_sym_list_add_path(&list, entry, options->symbol_cache, error, sizeof(error))) goto error;
    }
    if ((options->symbol_server && !xxsym_sym_list_add_server(&list, options->symbol_server, cache, error, sizeof(error))) ||
        (options->microsoft_symbols && !xxsym_sym_list_add_server(&list, "ms", cache, error, sizeof(error)))) goto error;
    if (!options->no_env_symbols) {
        static const char *const names[] = {"_NT_SYMBOL_PATH", "_NT_ALT_SYMBOL_PATH"};
        for (i = 0; i < 2; i++) {
            if (!xxsym_sym_list_add_env(&list, names[i], options->symbol_cache, error, sizeof(error))) {
                char detail[1024];
                snprintf(detail, sizeof(detail), "%s: %s", names[i], error);
                resolve_message(message, user, true, detail, NULL);
                goto done;
            }
        }
    }
    if (list.server_count && !xxsym_net_available() && !options->download)
        resolve_message(message, user, true, "built without network support (CPDBRIPPER_WITH_NET)", NULL);
    xxsym_sym_list_to_search(&list, &search);
    search.download = options->download;
    search.download_user = options->download_user;
    found = xxsym_pe_find_pdb(pe_path, codeview, &search, message, user, out_path, out_size);
    resolve_message(message, user, !found, found ? "Found: " : "PDB not found: ", found ? out_path : codeview->pdb_name);
    goto done;
error:
    resolve_message(message, user, true, error, NULL);
done:
    xxsym_sym_list_free(&list);
    return found;
}
