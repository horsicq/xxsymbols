/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_adapters.h"
#include <stdio.h>
#include <string.h>
int main(void)
{
    char *owned = NULL;
    xxsym_adapter *a = NULL;
    const char *name = NULL;
    xxsym_name_cache *cache = NULL;
    xxsym_names pair;
    if (xxsym_demangle_name("_Z3foov", &owned) != XXSYM_OK || strcmp(owned, "foo()")) {
        return 1;
    }
    xxsym_free(owned);
    if (xxsym_name_cache_create(4, 1024, &cache) != XXSYM_OK) {
        return 2;
    }
    if (xxsym_name_cache_get(cache, "_Z3foov", NULL, &pair) != XXSYM_OK || strcmp(pair.demangled, "foo()")) {
        return 3;
    }
    if (xxsym_name_cache_destroy(cache) != XXSYM_OK) {
        return 4;
    }
    if (xxsym_adapter_create(4, 1024, &a) != XXSYM_OK) {
        return 5;
    }
    if (xxsym_adapter_overlay_name(a, 0, true, "model!symbol", &name) != XXSYM_OK || strcmp(name, "model!symbol")) {
        return 6;
    }
    if (xxsym_adapter_destroy(a) != XXSYM_OK) {
        return 7;
    }
    puts("DLL_OWNERSHIP_OK: exported demangle/cache/adapter APIs and xxsym_free across DLL boundary");
    return 0;
}
