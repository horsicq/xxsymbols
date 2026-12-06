/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_query.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef XXSYM_ADDRX_OOM
__declspec(dllimport) void oom_test_arm(size_t nth);
__declspec(dllimport) size_t oom_test_count(void);
__declspec(dllimport) size_t oom_test_injected(void);
__declspec(dllimport) ptrdiff_t oom_test_live(void);
#endif
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "ADDRX line %d: %s\n", __LINE__, #x); return 1; } } while (0)
typedef struct context
{
    xxsym_module *module;
    xxsym_space *space;
    xxsym_mapping_id mapping;
    uint64_t base, preferred;
    size_t count;
} context;
static xxsym_status error(const char *what, const xxsym_symbol_info *s)
{
    fprintf(stderr, "ADDRX %s: %s rva=%llx size=%llu\n", what, s->raw_name,
            (unsigned long long)s->rva, (unsigned long long)s->size);
    return XXSYM_E_BAD_FORMAT;
}
static bool same(const xxsym_symbol_info *a, const xxsym_symbol_info *b)
{
    return a->id == b->id && a->rva == b->rva && a->size == b->size && a->kind == b->kind &&
           a->source == b->source && !strcmp(a->raw_name, b->raw_name) && !strcmp(a->name, b->name);
}
static xxsym_status symbol(void *user, const xxsym_symbol_info *s)
{
    context *c = user;
    xxsym_symbol_info found;
    xxsym_query_filter f = {0};
    uint64_t offset;
    if (s->source != XXSYM_SOURCE_DWARF || s->kind != XXSYM_SYM_DATA)
        return error("source/kind", s);
    if (xxsym_module_resolve_name(c->module, s->raw_name, XXSYM_MATCH_EXACT, &found) != XXSYM_OK || !same(s, &found))
        return error("module raw name", s);
    if (xxsym_module_resolve_name(c->module, s->name, XXSYM_MATCH_EXACT, &found) != XXSYM_OK || !same(s, &found))
        return error("module display name", s);
    if (xxsym_space_resolve_name(c->space, "addrx", s->raw_name, XXSYM_MATCH_EXACT, &found) != XXSYM_OK ||
        !same(s, &found) || found.va != c->base + s->rva)
        return error("space name", s);
    f.struct_size = sizeof(f);
    f.kind_mask = XXSYM_SYM_DATA;
    for (offset = 0; offset < (s->size ? s->size : 1); offset++)
    {
        if (xxsym_module_resolve_address(c->module, s->rva + offset, &f, &found) != XXSYM_OK ||
            !same(s, &found) || found.displacement != offset)
            return error("module address", s);
        if (xxsym_space_resolve_address(c->space, c->base + s->rva + offset, &f, &found) != XXSYM_OK ||
            !same(s, &found) || found.va != c->base + s->rva || found.displacement != offset)
            return error("space address", s);
    }
    c->count++;
    printf("M\t%s\t%s\t%llx\t%llu\n", s->raw_name, s->name,
           (unsigned long long)(c->preferred + s->rva), (unsigned long long)s->size);
    return XXSYM_OK;
}
static xxsym_status space_symbol(void *user, const xxsym_space_symbol_info *s)
{
    context *c = user;
    xxsym_symbol_info found;
    if (xxsym_module_resolve_name(c->module, s->symbol.raw_name, XXSYM_MATCH_EXACT, &found) != XXSYM_OK ||
        !same(&s->symbol, &found) || s->symbol.va != c->base + found.rva)
        return error("space enumeration", &s->symbol);
    c->count++;
    printf("S\t%s\t%s\t%llx\t%llu\n", s->symbol.raw_name, s->symbol.name,
           (unsigned long long)(c->preferred + s->symbol.rva), (unsigned long long)s->symbol.size);
    return XXSYM_OK;
}
static bool cancel(void *user) { (void)user; return true; }
static int check(const char *path)
{
    context c = {0};
    xxsym_module_options o;
    xxsym_module_info info;
    xxsym_query_filter f = {0};
    size_t count;
    (void)xxsym_module_default_options(&o);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF);
    o.enable_symtab_fallback = false;
    CHECK(xxsym_module_open_file(path, &o, &c.module) == XXSYM_OK);
    CHECK(xxsym_module_get_info(c.module, &info) == XXSYM_OK);
    c.preferred = info.preferred_base;
    c.base = UINT64_C(0x700000000);
    CHECK(xxsym_space_create(&c.space) == XXSYM_OK);
    CHECK(xxsym_space_add_module(c.space, c.module, c.base, info.image_size, "addrx", &c.mapping) == XXSYM_OK);
    f.struct_size = sizeof(f);
    f.kind_mask = XXSYM_SYM_DATA;
    CHECK(xxsym_module_enum_symbols(c.module, &f, symbol, &c) == XXSYM_OK);
    count = c.count;
    c.count = 0;
    CHECK(xxsym_space_enum_symbols(c.space, c.mapping, &f, space_symbol, &c) == XXSYM_OK);
    CHECK(count == c.count);
    if (count)
    {
        f.cancel = cancel;
        CHECK(xxsym_module_enum_symbols(c.module, &f, symbol, &c) == XXSYM_E_CANCELLED);
        CHECK(xxsym_space_enum_symbols(c.space, c.mapping, &f, space_symbol, &c) == XXSYM_E_CANCELLED);
    }
    CHECK(xxsym_space_release(c.space) == XXSYM_OK);
    CHECK(xxsym_module_release(c.module) == XXSYM_OK);
    c.module = NULL;
    o.cancel = cancel;
    CHECK(xxsym_module_open_file(path, &o, &c.module) == XXSYM_E_CANCELLED && c.module == NULL);
    o.cancel = NULL;
    o.max_records = 1;
    CHECK(xxsym_module_open_file(path, &o, &c.module) == XXSYM_E_LIMIT && c.module == NULL);
    printf("ADDRX_API: symbols=%zu module_space_equal=1 name_address_checks=1 cancel_limit=1\n", count);
    return 0;
}
#ifdef XXSYM_ADDRX_OOM
static int oom(const char *path)
{
    xxsym_module_options o;
    xxsym_module *module = NULL;
    ptrdiff_t live = oom_test_live();
    size_t nth, count, injected = 0;
    (void)xxsym_module_default_options(&o);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF);
    o.enable_symtab_fallback = false;
    /* Sweep mandatory provider allocations; per-name demangling is best effort. */
    o.enable_demangle = false;
    oom_test_arm(0);
    CHECK(xxsym_module_open_file(path, &o, &module) == XXSYM_OK);
    count = oom_test_count();
    CHECK(xxsym_module_release(module) == XXSYM_OK && oom_test_live() == live);
    for (nth = 1; nth <= count; nth++)
    {
        xxsym_status st;
        module = NULL;
        oom_test_arm(nth);
        st = xxsym_module_open_file(path, &o, &module);
        if (oom_test_injected())
        {
            injected++;
            CHECK(st == XXSYM_E_OUT_OF_MEMORY && module == NULL);
        }
        else CHECK(st == XXSYM_OK);
        if (module) CHECK(xxsym_module_release(module) == XXSYM_OK);
        CHECK(oom_test_live() == live);
        oom_test_arm(0);
        CHECK(xxsym_module_open_file(path, &o, &module) == XXSYM_OK);
        CHECK(xxsym_module_release(module) == XXSYM_OK && oom_test_live() == live);
    }
    printf("ADDRX_OOM: positions=%zu injected=%zu retries=%zu leaks=0\n", count, injected, count);
    return 0;
}
#endif
int main(int argc, char **argv)
{
    if (argc != 3) return 2;
    if (!strcmp(argv[1], "check")) return check(argv[2]);
#ifdef XXSYM_ADDRX_OOM
    if (!strcmp(argv[1], "oom")) return oom(argv[2]);
#endif
    return 2;
}
