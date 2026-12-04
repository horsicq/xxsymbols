/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_pe.h"
#include <stdio.h>
#include <string.h>
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "offline check failed line %d: %s\n", __LINE__, #x); return 1; } } while (0)
static void message(void *user, bool error, const char *text)
{
    unsigned *count = (unsigned *)user;
    if (error && text && text[0]) (*count)++;
}
int main(void)
{
    xxsym_sym_list list;
    char error[1024], path[1024];
    unsigned errors = 0;
    CHECK(!xxsym_net_available());
    CHECK(!xxsym_net_download(NULL, "https://example.invalid/a.pdb", "unused.pdb", error, sizeof(error)));
    CHECK(!strcmp(error, "Cannot download https://example.invalid/a.pdb: built without CPDBRIPPER_WITH_NET"));
    CHECK(!xxsym_pe_resolve_pdb(NULL, "invalid-id", NULL, NULL, message, &errors, path, sizeof(path)));
    CHECK(errors > 0);
    CHECK(!strcmp(xxsym_sym_server_url("ms"), XXSYM_PDB_MICROSOFT_SYMBOL_SERVER));
    xxsym_sym_list_init(&list);
    CHECK(xxsym_sym_list_add_path(&list, "cache*local-cache;srv*ms", NULL, error, sizeof(error)));
    CHECK(list.path_count > 0 && list.server_count == 1);
    xxsym_sym_list_free(&list);
    puts("PE OFFLINE PASS backend disabled, historical diagnostic, invalid identity, aliases and cache policy");
    return 0;
}
