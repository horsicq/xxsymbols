/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_adapters.h"
#include "../../src/query/xxsym_query_backend.h"
#include "lane_d/consumer_sample.h"
#include <xxfclib/threads/xx_threads.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define CHECK(x)                                                                                                                           \
    do {                                                                                                                                   \
        if (!(x)) {                                                                                                                        \
            fprintf(stderr, "line %d: %s\n", __LINE__, #x);                                                                                \
            return 1;                                                                                                                      \
        }                                                                                                                                  \
    } while (0)
typedef struct fake_module {
    unsigned closed;
    size_t scope_count;
    size_t range_count;
    bool extra_thunk;
    bool require_line_range;
    bool raw_only;
    xx_mutex_t *release_mutex;
    bool release_unlocked;
    xxsym_range ranges[2];
    xxsym_scope scopes[2];
    xxsym_variable variables[4];
    xxsym_loc_range locations[5];
    xxsym_ctype_type type;
} fake_module;
static void fake_close(void *p)
{
    ++((fake_module *)p)->closed;
}
static xxsym_status fake_address(void *p, uint64_t rva, const xxsym_query_filter *filter, xxsym_symbol_info *out)
{
    (void)p;
    (void)filter;
    if (rva < 16 || rva >= 64) {
        return XXSYM_E_NOT_FOUND;
    }
    memset(out, 0, sizeof(*out));
    out->id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 1);
    out->kind = XXSYM_SYM_FUNCTION;
    out->raw_name = "_Z3foov";
    out->name = "foo";
    out->demangled_name = "foo()";
    if (((fake_module *)p)->raw_only) {
        static const char *const raw_names[] = {"_Z3foov", "_Z3barv", "plain"};
        out->raw_name = raw_names[rva % 3];
        out->name = out->raw_name;
        out->demangled_name = NULL;
    }
    out->rva = 16;
    out->size = 48;
    out->displacement = rva - 16;
    out->type_id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 1);
    return XXSYM_OK;
}
static xxsym_status fake_name(void *p, const char *name, uint32_t flags, xxsym_symbol_info *out)
{
    (void)flags;
    return !strcmp(name, "foo") || !strcmp(name, "_Z3foov") ? fake_address(p, 16, NULL, out) : XXSYM_E_NOT_FOUND;
}
static xxsym_status fake_function(void *p, uint64_t rva, xxsym_func_info *out)
{
    fake_module *f = (fake_module *)p;
    xxsym_status s;
    memset(out, 0, sizeof(*out));
    s = fake_address(p, rva, NULL, &out->symbol);
    if (s != XXSYM_OK) {
        return s;
    }
    out->ranges = f->ranges;
    out->range_count = f->range_count;
    out->entry_rva = 16;
    out->flags = XXSYM_FUNC_NORETURN | XXSYM_FUNC_VARIADIC;
    out->calling_convention = XXSYM_CC_WIN64;
    out->variables = f->variables;
    out->variable_count = 4;
    out->scopes = f->scopes;
    out->scope_count = f->scope_count;
    out->return_type_id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 1);
    return XXSYM_OK;
}
static xxsym_status fake_function_id(void *p, xxsym_symbol_id id, xxsym_func_info *out)
{
    return XXSYM_ID_LOCAL(id) == 1 ? fake_function(p, 16, out) : XXSYM_E_NOT_FOUND;
}
static xxsym_status fake_type(void *p, xxsym_type_id id, const xxsym_ctype_type **out)
{
    if (XXSYM_ID_LOCAL(id) != 1) {
        return XXSYM_E_NOT_FOUND;
    }
    *out = &((fake_module *)p)->type;
    return XXSYM_OK;
}
static xxsym_status fake_symbols(void *p, const xxsym_query_filter *filter, xxsym_symbol_fn cb, void *user)
{
    xxsym_symbol_info info;
    xxsym_status s = fake_address(p, 16, NULL, &info);
    if (s != XXSYM_OK) {
        return s;
    }
    if (((fake_module *)p)->extra_thunk) {
        info.kind = XXSYM_SYM_THUNK;
        info.id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 9);
        s = cb(user, &info);
        if (s != XXSYM_OK) {
            return s;
        }
        s = fake_address(p, 16, NULL, &info);
        if (s != XXSYM_OK) {
            return s;
        }
    }
    if (!filter || !filter->kind_mask || (filter->kind_mask & info.kind)) {
        s = cb(user, &info);
        if (s != XXSYM_OK) {
            return s;
        }
    }
    info.kind = XXSYM_SYM_DATA;
    info.id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 2);
    info.name = "data";
    info.raw_name = "data";
    info.demangled_name = NULL;
    info.rva = 80;
    info.size = 4;
    if (!filter || !filter->kind_mask || (filter->kind_mask & info.kind)) {
        return cb(user, &info);
    }
    return XXSYM_OK;
}
static xxsym_status fake_lines(void *p, const xxsym_query_filter *filter, xxsym_line_fn cb, void *user)
{
    xxsym_line_info line = {0};
    xxsym_status s;
    if (((fake_module *)p)->require_line_range &&
        (!filter || !filter->has_range || filter->range.start_rva != 16 || filter->range.end_rva != 64)) {
        return XXSYM_E_BAD_FORMAT;
    }
    line.file = "sample.c";
    line.line = 7;
    line.column = 1;
    line.range.start_rva = 16;
    line.range.end_rva = 64;
    s = cb(user, &line);
    if (s != XXSYM_OK) {
        return s;
    }
    line.range.start_rva = 90;
    line.range.end_rva = 99;
    return cb(user, &line);
}
static int make_fake_machine(fake_module *f, xxsym_machine machine, xxsym_module **m)
{
    static const char *const names[] = {"param", "local", "static_value", "register_local"};
    static const xxsym_var_kind kinds[] = {XXSYM_VAR_PARAM, XXSYM_VAR_LOCAL, XXSYM_VAR_STATIC, XXSYM_VAR_LOCAL};
    static const xxsym_backend_vtable vtable = {sizeof(xxsym_backend_vtable),
                                                XXSYM_QUERY_ABI_VERSION,
                                                XXSYM_SOURCE_PDB,
                                                fake_close,
                                                fake_address,
                                                fake_name,
                                                fake_symbols,
                                                NULL,
                                                NULL,
                                                NULL,
                                                fake_lines,
                                                NULL,
                                                NULL,
                                                fake_function,
                                                fake_function_id,
                                                fake_type,
                                                NULL,
                                                NULL,
                                                NULL,
                                                NULL,
                                                NULL,
                                                NULL,
                                                NULL,
                                                NULL};
    xxsym_module_info info = {0};
    xxsym_backend backend = {0};
    size_t i;
    memset(f, 0, sizeof(*f));
    f->scope_count = 2;
    f->range_count = 2;
    f->ranges[0].start_rva = 16;
    f->ranges[0].end_rva = 40;
    f->ranges[1].start_rva = 48;
    f->ranges[1].end_rva = 64;
    f->scopes[0].parent_index = UINT32_MAX;
    f->scopes[0].ranges = f->ranges;
    f->scopes[0].range_count = 2;
    f->scopes[1].parent_index = 0;
    f->scopes[1].ranges = f->ranges + 1;
    f->scopes[1].range_count = 1;
    for (i = 0; i < 4; ++i) {
        f->variables[i].name = names[i];
        f->variables[i].kind = kinds[i];
        f->variables[i].type_id = XXSYM_MAKE_ID(XXSYM_SOURCE_PDB, 1);
        f->variables[i].locations.items = f->locations + i;
        f->variables[i].locations.count = 1;
    }
    f->locations[0].location.kind = XXSYM_LOC_REGISTER;
    f->locations[0].location.reg.reg = XXSYM_REG_X86_RCX;
    f->locations[0].location.reg.bit_width = 64;
    f->locations[1].location.kind = XXSYM_LOC_FRAME_REL;
    f->locations[1].location.offset = -8;
    f->locations[2].location.kind = XXSYM_LOC_ADDRESS;
    f->locations[2].location.address_rva = 80;
    f->variables[3].locations.count = 2;
    f->variables[3].scope_index = 1;
    f->locations[3].location.kind = XXSYM_LOC_REGISTER;
    f->locations[3].location.reg.reg = XXSYM_REG_X86_RAX;
    f->locations[3].location.reg.bit_width = 32;
    f->locations[4].has_range = true;
    f->locations[4].range.start_rva = 52;
    f->locations[4].range.end_rva = 56;
    f->locations[4].location.kind = XXSYM_LOC_UNAVAILABLE;
    info.struct_size = sizeof(info);
    info.name = "test.dll";
    info.machine = machine;
    info.address_size = 8;
    info.image_size = 256;
    info.preferred_base = 0x400000;
    info.load_base = 0x400000;
    CHECK(xxsym_module_create(&info, m) == XXSYM_OK);
    backend.vtable = &vtable;
    backend.state = f;
    CHECK(xxsym_query_attach_backend(*m, &backend) == XXSYM_OK);
    return 0;
}
static int make_fake(fake_module *f, xxsym_module **m)
{
    return make_fake_machine(f, XXSYM_MACHINE_X64, m);
}
static int demangling_tests(void)
{
    static const struct {
        const char *raw;
        const char *expected;
        xxsym_name_scheme scheme;
    } cases[] = {{"?foo@@YAHH@Z", "int __cdecl foo(int)", XXSYM_NAME_MSVC},
                 {"_Z3foov", "foo()", XXSYM_NAME_ITANIUM},
                 {"_Z3fooi", "foo(int)", XXSYM_NAME_ITANIUM},
                 {"_ZN4test4main17h0123456789abcdefE", "test::main", XXSYM_NAME_RUST},
                 {"_RNvC4test4main", "test::main", XXSYM_NAME_RUST},
                 {"$s4main3fooyyF", "main.foo() -> ()", XXSYM_NAME_SWIFT},
                 {"_D4test3fooFiZi", "test.foo(int)", XXSYM_NAME_D},
                 {"EXAMPLE$_$SUMOFSQUARES$LONGINT$$LONGINT", "unit example sumofsquares(longint)longint", XXSYM_NAME_PASCAL},
                 {"@XXFUNC1$qv", "XXFUNC1()", XXSYM_NAME_BORLAND},
                 {"W?func1$n(i)i", "int func1(int)", XXSYM_NAME_WATCOM},
                 {"foo__Fi", "foo(int)", XXSYM_NAME_GNU_V2}};
    static const struct {
        const char *producer;
        const char *language;
        size_t vector;
    } metadata[] = {{"LLVM", "Rust", 4},          {"Apple Swift", "Swift", 5}, {"LDC", "D", 6},
                    {"Free Pascal", "Pascal", 7}, {"Borland", "Delphi", 8},    {"Open Watcom", "C++", 9},
                    {"GNU C++ 2.95", "C++", 10}};
    xxsym_name_cache *cache = NULL;
    xxsym_names first;
    xxsym_names second;
    xxsym_names negative;
    xxsym_name_hint hint = {0};
    size_t i;
    char *text = NULL;
    char *long_name;
    CHECK(xxsym_name_cache_create(32, 65536, &cache) == XXSYM_OK);
    for (i = 0; i < sizeof(cases) / sizeof(cases[0]); ++i) {
        CHECK(xxsym_demangle_name(cases[i].raw, &text) == XXSYM_OK);
        CHECK(!strcmp(text, cases[i].expected));
        xxsym_free(text);
        hint.scheme = cases[i].scheme;
        CHECK(xxsym_name_cache_get(cache, cases[i].raw, &hint, &first) == XXSYM_OK);
        CHECK(!strcmp(first.raw, cases[i].raw) && !strcmp(first.demangled, cases[i].expected));
        CHECK(xxsym_name_cache_get(cache, cases[i].raw, &hint, &second) == XXSYM_OK);
        CHECK(first.raw == second.raw && first.demangled == second.demangled);
    }
    hint.scheme = XXSYM_NAME_AUTO;
    hint.machine = XXSYM_MACHINE_X64;
    hint.producer = "Microsoft C/C++";
    CHECK(xxsym_demangle_name_ex("?foo@@YAHH@Z", &hint, &text, NULL) == XXSYM_OK);
    CHECK(!strcmp(text, "int __fastcall foo(int)"));
    xxsym_free(text);
    hint.language = "Rust";
    CHECK(xxsym_name_cache_get(cache, "_RNvC4test4main", &hint, &first) == XXSYM_OK && first.scheme == XXSYM_NAME_RUST);
    hint.producer = "Free Pascal";
    hint.language = "Pascal";
    CHECK(xxsym_name_cache_get(cache, cases[7].raw, &hint, &first) == XXSYM_OK && first.scheme == XXSYM_NAME_PASCAL);
    hint.machine = XXSYM_MACHINE_X86;
    for (i = 0; i < sizeof(metadata) / sizeof(metadata[0]); ++i) {
        hint.producer = metadata[i].producer;
        hint.language = metadata[i].language;
        CHECK(xxsym_name_cache_get(cache, cases[metadata[i].vector].raw, &hint, &first) == XXSYM_OK);
        CHECK(first.scheme == cases[metadata[i].vector].scheme);
    }
    hint.scheme = XXSYM_NAME_ITANIUM;
    hint.language = "Rust";
    CHECK(xxsym_demangle_name_ex("_Z3foov", &hint, &text, NULL) == XXSYM_OK && !strcmp(text, "foo()"));
    xxsym_free(text);
    hint.scheme = XXSYM_NAME_NONE;
    CHECK(xxsym_demangle_name_ex("_Z3foov", &hint, &text, NULL) == XXSYM_E_NOT_FOUND && !text);
    CHECK(xxsym_demangle_name("_Z999999999999999999999999x", &text) == XXSYM_E_NOT_FOUND && !text);
    CHECK(xxsym_name_cache_get(cache, "plain", NULL, &negative) == XXSYM_E_NOT_FOUND && !negative.demangled &&
          !strcmp(negative.raw, "plain"));
    CHECK(xxsym_demangle_name("plain", &text) == XXSYM_E_NOT_FOUND && !text);
    CHECK(xxsym_demangle_name(NULL, &text) == XXSYM_E_INVALID_ARGUMENT && !text);
    CHECK(xxsym_demangle_name("_Z3foov", NULL) == XXSYM_E_INVALID_ARGUMENT);
    long_name = (char *)malloc(65538);
    CHECK(long_name);
    memset(long_name, 'a', 65537);
    long_name[65537] = 0;
    CHECK(xxsym_demangle_name(long_name, &text) == XXSYM_E_LIMIT && !text);
    free(long_name);
    long_name = (char *)malloc(1024);
    CHECK(long_name);
    memcpy(long_name, "_Z3foo", 6);
    memset(long_name + 6, 'P', 1016);
    long_name[1022] = 'i';
    long_name[1023] = 0;
    CHECK(xxsym_demangle_name(long_name, &text) == XXSYM_E_NOT_FOUND && !text);
    free(long_name);
    CHECK(xxsym_name_cache_destroy(cache) == XXSYM_OK);
    CHECK(xxsym_name_cache_create(1, 10, &cache) == XXSYM_OK);
    CHECK(xxsym_name_cache_get(cache, "plain", NULL, &first) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_name_cache_get(cache, "next", NULL, &second) == XXSYM_E_LIMIT);
    CHECK(!strcmp(first.raw, "plain"));
    CHECK(xxsym_name_cache_destroy(cache) == XXSYM_OK);
    puts("DEMANGLE_OK: 11 xxdemangle vectors, 9 schemes, raw/owned/cached/negative/limits, metadata selection and deep-input stack "
         "isolation");
    return 0;
}
typedef struct thread_case {
    xxsym_adapter *adapter;
    xx_mutex_t *consumer_mutex;
    int failed;
} thread_case;
static int query_thread(void *user)
{
    thread_case *t = (thread_case *)user;
    const char *first = NULL;
    const char *next = NULL;
    unsigned i;
    for (i = 0; i < 1000; ++i) {
        xx_mutex_lock(t->consumer_mutex);
        if (xxsym_adapter_name(t->adapter, 16, true, &first) != XXSYM_OK || strcmp(first, "ZERO.dll!foo()") ||
            xxsym_adapter_name(t->adapter, 16 + (i % 32), true, &next) != XXSYM_OK || !next) {
            t->failed = 1;
        }
        xx_mutex_unlock(t->consumer_mutex);
        if (t->failed) {
            return 1;
        }
    }
    return 0;
}
static int adapter_tests(void)
{
    fake_module fake;
    xxsym_module *m = NULL;
    xxsym_adapter *a = NULL;
    xxsym_adapter_event e = {0};
    xxsym_mapping_id id;
    uint64_t va = 999;
    uint32_t action = 99;
    const char *saved = NULL;
    const char *text = NULL;
    xxdebug_backend backend = {0};
    xxdebug_callbacks events = {0};
    xxdebugscript_target_ops ops = {0};
    xxdebug_event de = {0};
    xxsym_sample_target target = {0};
    xx_thread_t *threads[4];
    thread_case args[4];
    unsigned i;
    xx_mutex_t *consumer_mutex = xx_mutex_create();
    CHECK(consumer_mutex);
    CHECK(make_fake(&fake, &m) == 0);
    CHECK(xxsym_adapter_create(256, 65536, &a) == XXSYM_OK);
    target.symbols = a;
    xxsym_sample_bind(&backend, &events, &ops, &target);
    e.kind = XXSYM_ADAPTER_LOAD;
    e.base = 0;
    e.module = m;
    e.name = "ZERO.dll";
    CHECK(xxsym_adapter_handle_event(a, &e, &action) == XXSYM_OK && action == XXDEBUG_ACTION_CONTINUE);
    CHECK(xxsym_adapter_name(a, 16, true, &saved) == XXSYM_OK && !strcmp(saved, "ZERO.dll!foo()"));
    CHECK(ops.resolve_symbol(&target, "zero.DLL", "foo", &va) == XXDEBUGSCRIPT_OK && va == 16);
    CHECK(ops.resolve_symbol(&target, "zero", "foo", &va) == XXDEBUGSCRIPT_OK && va == 16);
    va = 999;
    CHECK(ops.resolve_symbol(&target, "ZERO.dll", "Foo", &va) == XXDEBUGSCRIPT_E_NOT_FOUND && va == 999);
    CHECK(!strcmp(backend.symbol_name(&target, 17), "ZERO.dll!foo()+0x1"));
    CHECK(xxsym_adapter_overlay_name(a, 16, true, "kernel32!Sleep", &text) == XXSYM_OK && !strcmp(text, "kernel32!Sleep"));
    CHECK(xxsym_adapter_overlay_name(a, 16, true, NULL, &text) == XXSYM_OK && !strcmp(text, saved));
    for (i = 0; i < 4; ++i) {
        args[i].adapter = a;
        args[i].consumer_mutex = consumer_mutex;
        args[i].failed = 0;
        threads[i] = xx_thread_create(query_thread, args + i);
        CHECK(threads[i]);
    }
    for (i = 0; i < 4; ++i) {
        int code = 1;
        CHECK(xx_thread_join(threads[i], &code) && !code && !args[i].failed);
    }
    xx_mutex_destroy(consumer_mutex);
    CHECK(xxsym_adapter_map(a, m, 0x1000, 256, "Other.dll", &id) == XXSYM_OK);
    va = 999;
    CHECK(ops.resolve_symbol(&target, NULL, "foo", &va) == XXDEBUGSCRIPT_E_EXISTS && va == 999);
    CHECK(xxsym_adapter_rebase(a, id, 0x2000) == XXSYM_OK);
    CHECK(xxsym_adapter_rebase(a, id, 0) == XXSYM_E_OVERLAP);
    CHECK(xxsym_adapter_resolve(a, "other.DLL", "foo", &va) == XXSYM_OK && va == 0x2010);
    CHECK(xxsym_adapter_unload(a, 0x2001) == XXSYM_E_NOT_FOUND);
    de.kind = XXDEBUG_EVENT_MODULE_UNLOADED;
    de.u.module.base = 0x2000;
    CHECK(events.on_module_unloaded(&target, NULL, &de) == XXDEBUG_ACTION_CONTINUE && target.last_symbol_status == XXSYM_OK);
    e.base = 0x3000;
    e.is_exec = true;
    CHECK(xxsym_adapter_handle_event(a, &e, &action) == XXSYM_OK && action == 0);
    CHECK(xxsym_adapter_name(a, 16, true, &text) == XXSYM_E_NOT_FOUND);
    CHECK(!strcmp(saved, "ZERO.dll!foo()"));
    e.kind = XXSYM_ADAPTER_UNLOAD;
    e.is_exec = false;
    e.pause_requested = true;
    CHECK(xxsym_adapter_handle_event(a, &e, &action) == XXSYM_OK && action == XXDEBUG_ACTION_STOP);
    de.kind = XXDEBUG_EVENT_MODULE_LOADED;
    de.u.module.path = "__xxsym_missing_file__.exe";
    CHECK(events.on_module_loaded(&target, NULL, &de) == XXDEBUG_ACTION_CONTINUE && target.last_symbol_status != XXSYM_OK);
    CHECK(xxsym_adapter_destroy(a) == XXSYM_OK);
    CHECK(!fake.closed);
    CHECK(xxsym_module_release(m) == XXSYM_OK && fake.closed == 1);
    CHECK(xxsym_adapter_create(1, 16, &a) == XXSYM_OK);
    CHECK(xxsym_adapter_overlay_name(a, 0, false, "first", &saved) == XXSYM_OK);
    CHECK(xxsym_adapter_overlay_name(a, 0, false, "second", &text) == XXSYM_OK && !strcmp(text, "second"));
    CHECK(xxsym_adapter_destroy(a) == XXSYM_OK);
    puts("ADAPTERS_OK: real consumer callback signatures; zero base, CONTINUE, case/ambiguity, unload/rebase/exec, modeled names; 4000 "
         "concurrent queries");
    return 0;
}
typedef struct visit_counts {
    size_t lines;
    size_t functions;
    bool stop;
} visit_counts;
static xxsym_status line_visitor(void *user, const xxsym_line_info *line)
{
    visit_counts *c = (visit_counts *)user;
    if (line->start_va < 0x5010 || line->end_va > 0x5040 || line->column != 1 || line->line != 7) {
        return XXSYM_E_BAD_FORMAT;
    }
    ++c->lines;
    return c->stop ? XXSYM_E_END : XXSYM_OK;
}
static xxsym_status function_visitor(void *user, const xxsym_func_info *f)
{
    visit_counts *c = (visit_counts *)user;
    if (f->range_count != 2 || !(f->flags & XXSYM_FUNC_NORETURN)) {
        return XXSYM_E_BAD_FORMAT;
    }
    ++c->functions;
    return XXSYM_OK;
}
static bool always_cancel(void *user)
{
    (void)user;
    return true;
}
static int analysis_tests(void)
{
    fake_module fake;
    xxsym_module *m = NULL;
    xxsym_function_view *view = NULL;
    xxsym_binding_context ctx = {0};
    xxsym_variable_binding b;
    const xxsym_func_info *info;
    xxsym_func_info callee;
    const xxsym_ctype_type *type = NULL;
    xxsym_analysis_counts counts;
    visit_counts visits = {0};
    xxsym_query_filter filter = {0};
    uint64_t va;
    uint32_t reg;
    xxsym_reg_desc desc = {XXSYM_REG_X86_RDX, 0, 64};
    CHECK(make_fake(&fake, &m) == 0);
    CHECK(xxsym_function_view_open(m, 16, 0x5000, &view) == XXSYM_OK);
    CHECK(xxsym_function_view_info(view, &info, &va) == XXSYM_OK && va == 0x5010 && info->variable_count == 4);
    ctx.pc_rva = 20;
    CHECK(xxsym_function_view_variable(view, 0, &ctx, &b) == XXSYM_OK && b.has_register && b.register_index == XXDEBUG_X86_RCX);
    CHECK(xxsym_function_view_variable(view, 1, &ctx, &b) == XXSYM_E_UNAVAILABLE);
    ctx.has_frame_offset = true;
    ctx.frame_from_entry_sp = -16;
    CHECK(xxsym_function_view_variable(view, 1, &ctx, &b) == XXSYM_OK && b.has_stack_offset && b.stack_offset == -24);
    ctx.frame_from_entry_sp = INT64_MIN;
    CHECK(xxsym_function_view_variable(view, 1, &ctx, &b) == XXSYM_E_LIMIT);
    ctx.frame_from_entry_sp = -16;
    CHECK(xxsym_function_view_variable(view, 2, &ctx, &b) == XXSYM_OK && b.has_address && b.address == 0x5050);
    CHECK(xxsym_function_view_variable(view, 3, &ctx, &b) == XXSYM_E_UNAVAILABLE);
    ctx.pc_rva = 50;
    CHECK(xxsym_function_view_variable(view, 3, &ctx, &b) == XXSYM_OK && b.has_register && b.register_index == 0);
    ctx.pc_rva = 53;
    CHECK(xxsym_function_view_variable(view, 3, &ctx, &b) == XXSYM_E_UNAVAILABLE);
    ctx.pc_rva = 50;
    fake.scopes[1].parent_index = 1;
    CHECK(xxsym_function_view_variable(view, 3, &ctx, &b) == XXSYM_E_BAD_FORMAT);
    fake.scopes[1].parent_index = 0;
    fake.variables[0].is_home_copy = true;
    CHECK(xxsym_function_view_variable(view, 0, &ctx, &b) == XXSYM_E_UNAVAILABLE);
    fake.variables[0].is_home_copy = false;
    ctx.pc_rva = 44;
    CHECK(xxsym_function_view_variable(view, 0, &ctx, &b) == XXSYM_E_UNAVAILABLE);
    CHECK(xxsym_function_view_type(view, info->return_type_id, &type) == XXSYM_OK && type == &fake.type);
    CHECK(xxsym_function_view_callee(view, 0x5010, &callee) == XXSYM_OK && (callee.flags & XXSYM_FUNC_VARIADIC));
    CHECK(xxsym_function_view_lines(view, line_visitor, &visits) == XXSYM_OK && visits.lines == 2);
    visits.stop = true;
    visits.lines = 0;
    CHECK(xxsym_function_view_lines(view, line_visitor, &visits) == XXSYM_OK && visits.lines == 1);
    CHECK(xxsym_adapter_source_register(XXSYM_MACHINE_X64, desc, &reg) == XXSYM_OK && reg == XXDEBUG_X86_RDX);
    desc.bit_offset = 8;
    CHECK(xxsym_adapter_source_register(XXSYM_MACHINE_X64, desc, &reg) == XXSYM_E_UNSUPPORTED);
    CHECK(xxsym_adapter_analyze(m, NULL, NULL, function_visitor, &visits, &counts) == XXSYM_OK && counts.symbols == 2 &&
          counts.functions == 1 && counts.data == 1 && visits.functions == 1);
    filter.struct_size = sizeof(filter);
    filter.kind_mask = XXSYM_SYM_FUNCTION;
    CHECK(xxsym_adapter_analyze(m, &filter, NULL, NULL, NULL, &counts) == XXSYM_OK && counts.symbols == 1);
    filter.cancel = always_cancel;
    CHECK(xxsym_adapter_analyze(m, &filter, NULL, NULL, NULL, &counts) == XXSYM_E_CANCELLED);
    CHECK(xxsym_module_release(m) == XXSYM_OK && !fake.closed);
    CHECK(xxsym_function_view_close(view) == XXSYM_OK && fake.closed == 1);
    puts("ANALYSIS_OK: functions/scopes/live gaps/locals/statics/registers/types/callees/line ranges and analyzer counts/cancellation");
    return 0;
}
#include "lane_d/review_probes.h"

static int review_h1_name_turnover(void)
{
    xxsym_adapter *a = NULL;
    const char *name = NULL;
    char text[64];
    size_t i;
    CHECK(xxsym_adapter_create(2, 16, &a) == XXSYM_OK);
    for (i = 0; i < 10000; ++i) {
        snprintf(text, sizeof(text), "model_%zu", i);
        CHECK(xxsym_adapter_overlay_name(a, 0, false, text, &name) == XXSYM_OK);
        CHECK(!strcmp(name, text));
    }
    CHECK(xxsym_adapter_overlay_name(a, 0, false, "a valid name longer than the retention budget", &name) == XXSYM_OK);
    CHECK(!strcmp(name, "a valid name longer than the retention budget"));
    CHECK(xxsym_adapter_destroy(a) == XXSYM_OK);
    return 0;
}

static int review_h1_raw_cache_turnover(void)
{
    fake_module fake;
    xxsym_module *module = NULL;
    xxsym_adapter *adapter = NULL;
    const char *name = NULL;
    unsigned i;

    CHECK(make_fake(&fake, &module) == 0);
    fake.raw_only = true;
    CHECK(xxsym_adapter_create(1, 16, &adapter) == XXSYM_OK);
    CHECK(xxsym_adapter_map(adapter, module, 0, 256, "x", NULL) == XXSYM_OK);
    for (i = 0; i < 10000; ++i) {
        CHECK(xxsym_adapter_name(adapter, 16 + i % 3, true, &name) == XXSYM_OK);
        CHECK(name && strstr(name, "x!"));
    }
    CHECK(xxsym_adapter_destroy(adapter) == XXSYM_OK);
    CHECK(xxsym_module_release(module) == XXSYM_OK);
    return 0;
}

static int review_h3_stack_value(void)
{
    fake_module fake;
    xxsym_module *m = NULL;
    xxsym_function_view *v = NULL;
    xxsym_binding_context ctx = {0};
    xxsym_variable_binding b;
    static const xxsym_location_kind kinds[] = {XXSYM_LOC_ADDRESS, XXSYM_LOC_FRAME_REL, XXSYM_LOC_CFA_REL, XXSYM_LOC_REG_REL};
    size_t i;
    CHECK(make_fake(&fake, &m) == 0);
    CHECK(xxsym_function_view_open(m, 16, 0, &v) == XXSYM_OK);
    ctx.pc_rva = 20;
    ctx.has_frame_offset = true;
    ctx.has_cfa_offset = true;
    ctx.has_sp_offset = true;
    fake.locations[0].location.stack_value = true;
    fake.locations[0].location.reg.reg = XXSYM_REG_X86_RSP;
    for (i = 0; i < sizeof(kinds) / sizeof(kinds[0]); ++i) {
        fake.locations[0].location.kind = kinds[i];
        CHECK(xxsym_function_view_variable(v, 0, &ctx, &b) == XXSYM_E_UNSUPPORTED);
        CHECK(!b.has_address && !b.has_stack_offset);
    }
    CHECK(xxsym_function_view_close(v) == XXSYM_OK);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    return 0;
}

static int review_h4_selection(void)
{
    xxsym_name_hint hint = {0};
    xxsym_name_scheme scheme = XXSYM_NAME_AUTO;
    char *text = NULL;
    hint.language = "C";
    hint.producer = "GNU C++ 2.95";
    CHECK(xxsym_demangle_name_ex("foo__Fi", &hint, &text, &scheme) == XXSYM_E_NOT_FOUND && !text && scheme == XXSYM_NAME_NONE);
    hint.language = "Rust";
    CHECK(xxsym_demangle_name_ex("_Z3foov", &hint, &text, &scheme) == XXSYM_OK && !strcmp(text, "foo()") && scheme == XXSYM_NAME_ITANIUM);
    xxsym_free(text);
    hint.language = NULL;
    hint.producer = NULL;
    hint.machine = XXSYM_MACHINE_X64;
    CHECK(xxsym_demangle_name_ex("?foo@@YAHH@Z", &hint, &text, &scheme) == XXSYM_OK && !strcmp(text, "int __fastcall foo(int)"));
    xxsym_free(text);
    CHECK(xxsym_demangle_name_ex("?not_mangled", NULL, &text, &scheme) == XXSYM_E_NOT_FOUND && scheme == XXSYM_NAME_NONE);
    hint.machine = XXSYM_MACHINE_X86;
    hint.language = "Delphi";
    CHECK(xxsym_demangle_name_ex("@XXFUNC1$qv", &hint, &text, &scheme) == XXSYM_OK && scheme == XXSYM_NAME_BORLAND);
    xxsym_free(text);
    CHECK(xxsym_demangle_name("??0Foo@@QEAA@XZ", &text) == XXSYM_OK);
    CHECK(strstr(text, "Foo::Foo"));
    xxsym_free(text);
    return 0;
}

static int review_m1_memory_default(void)
{
    xxsym_module_options options;
    CHECK(xxsym_module_default_options(&options) == XXSYM_OK && options.copy_memory);
    return 0;
}

static int review_m2_unload_exec(void)
{
    fake_module fake;
    xxsym_module *m = NULL;
    xxsym_adapter *a = NULL;
    xxsym_adapter_event e = {0};
    uint32_t action;
    uint64_t address = 0;
    CHECK(make_fake(&fake, &m) == 0);
    CHECK(xxsym_adapter_create(8, 1024, &a) == XXSYM_OK);
    CHECK(xxsym_adapter_map(a, m, 0, 256, "first", NULL) == XXSYM_OK);
    CHECK(xxsym_adapter_map(a, m, 0x1000, 256, "second", NULL) == XXSYM_OK);
    e.kind = XXSYM_ADAPTER_UNLOAD;
    e.base = 0;
    e.is_exec = true;
    CHECK(xxsym_adapter_handle_event(a, &e, &action) == XXSYM_OK && action == 0);
    CHECK(xxsym_adapter_resolve(a, "second", "foo", &address) == XXSYM_OK && address == 0x1010);
    CHECK(xxsym_adapter_destroy(a) == XXSYM_OK);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    return 0;
}

static int review_m3_scope_and_sp(void)
{
    fake_module fake;
    xxsym_module *m = NULL;
    xxsym_function_view *v = NULL;
    xxsym_binding_context ctx = {0};
    xxsym_variable_binding b;
    static const xxsym_machine machines[] = {XXSYM_MACHINE_X86, XXSYM_MACHINE_X64, XXSYM_MACHINE_ARM32, XXSYM_MACHINE_ARM64};
    static const xxsym_reg registers[] = {XXSYM_REG_X86_RSP, XXSYM_REG_X86_RSP, XXSYM_REG_ARM32_R13, XXSYM_REG_ARM64_SP};
    size_t i;
    CHECK(make_fake(&fake, &m) == 0);
    fake.scope_count = 0;
    CHECK(xxsym_function_view_open(m, 16, 0, &v) == XXSYM_OK);
    ctx.pc_rva = 20;
    CHECK(xxsym_function_view_variable(v, 0, &ctx, &b) == XXSYM_E_BAD_FORMAT);
    CHECK(xxsym_function_view_close(v) == XXSYM_OK);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    for (i = 0; i < 4; ++i) {
        CHECK(make_fake_machine(&fake, machines[i], &m) == 0);
        fake.locations[0].location.kind = XXSYM_LOC_REG_REL;
        fake.locations[0].location.reg.reg = registers[i];
        fake.locations[0].location.reg.bit_width = (uint16_t)(i % 2 ? 64 : 32);
        fake.locations[0].location.offset = -8;
        ctx.has_sp_offset = true;
        ctx.sp_from_entry_sp = -16;
        CHECK(xxsym_function_view_open(m, 16, 0, &v) == XXSYM_OK);
        CHECK(xxsym_function_view_variable(v, 0, &ctx, &b) == XXSYM_OK && b.has_stack_offset && b.stack_offset == -24);
        CHECK(xxsym_function_view_close(v) == XXSYM_OK);
        CHECK(xxsym_module_release(m) == XXSYM_OK);
    }
    return 0;
}

static int review_m4_missing_thunk(void)
{
    fake_module fake;
    xxsym_module *m = NULL;
    xxsym_analysis_counts counts;
    visit_counts visits = {0};
    CHECK(make_fake(&fake, &m) == 0);
    fake.extra_thunk = true;
    CHECK(xxsym_adapter_analyze(m, NULL, NULL, function_visitor, &visits, &counts) == XXSYM_OK);
    CHECK(counts.symbols == 3 && counts.thunks == 1 && visits.functions == 1);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    return 0;
}

static int review_m5_line_filter(void)
{
    fake_module fake;
    xxsym_module *m = NULL;
    xxsym_function_view *v = NULL;
    visit_counts visits = {0};
    CHECK(make_fake(&fake, &m) == 0);
    fake.require_line_range = true;
    CHECK(xxsym_function_view_open(m, 16, 0x5000, &v) == XXSYM_OK);
    CHECK(xxsym_function_view_lines(v, line_visitor, &visits) == XXSYM_OK && visits.lines == 2);
    CHECK(xxsym_function_view_close(v) == XXSYM_OK);
    fake.range_count = 0;
    CHECK(xxsym_function_view_open(m, 16, 0x5000, &v) == XXSYM_OK);
    CHECK(xxsym_function_view_lines(v, line_visitor, &visits) == XXSYM_OK && visits.lines == 2);
    CHECK(xxsym_function_view_close(v) == XXSYM_OK);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    return 0;
}

static int review_l1_external_callee(void)
{
    fake_module fake;
    xxsym_module *m = NULL;
    xxsym_function_view *v = NULL;
    xxsym_func_info callee;
    CHECK(make_fake(&fake, &m) == 0);
    CHECK(xxsym_function_view_open(m, 16, 0x5000, &v) == XXSYM_OK);
    CHECK(xxsym_function_view_callee(v, 0x4000, &callee) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_function_view_callee(v, 0x6000, &callee) == XXSYM_E_NOT_FOUND);
    CHECK(xxsym_function_view_close(v) == XXSYM_OK);
    CHECK(xxsym_function_view_open(m, 16, UINT64_MAX, &v) == XXSYM_E_LIMIT && !v);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    return 0;
}

static int review_l2_register_slices(void)
{
    xxsym_reg_desc desc = {XXSYM_REG_X86_RAX, 0, 3};
    uint32_t index;
    /* A physical source register cannot describe an arbitrary bit slice. */
    CHECK(xxsym_adapter_source_register(XXSYM_MACHINE_X64, desc, &index) == XXSYM_E_UNSUPPORTED);
    desc.reg = XXSYM_REG_X86_ZMM0;
    desc.bit_width = 128;
    /* Consumer source API documents XMM indices only for x64. */
    CHECK(xxsym_adapter_source_register(XXSYM_MACHINE_X86, desc, &index) == XXSYM_E_UNSUPPORTED);
    return 0;
}

static int review_l3_style_file(const char *path)
{
    FILE *file = fopen(path, "rb");
    char line[8192];
    size_t number = 0;
    bool comment = false;
    bool macro = false;
    int parentheses = 0;
    CHECK(file);
    while (fgets(line, sizeof(line), file)) {
        size_t i;
        unsigned statements = 0;
        bool quoted = false;
        char quote = 0;
        bool escape = false;
        char *start = line;
        ++number;
        while (*start == ' ' || *start == '\t') {
            ++start;
        }
        if (*start == '#' || macro) {
            size_t end = strcspn(line, "\r\n");
            macro = end && line[end - 1] == '\\';
            continue;
        }
        for (i = 0; line[i]; ++i) {
            char c = line[i];
            if (comment) {
                if (c == '*' && line[i + 1] == '/') {
                    comment = false;
                    ++i;
                }
                continue;
            }
            if (quoted) {
                if (escape) {
                    escape = false;
                } else if (c == '\\') {
                    escape = true;
                } else if (c == quote) {
                    quoted = false;
                }
                continue;
            }
            if (c == '/' && line[i + 1] == '*') {
                comment = true;
                ++i;
            } else if (c == '/' && line[i + 1] == '/') {
                break;
            } else if (c == '\'' || c == '"') {
                quoted = true;
                quote = c;
            } else if (c == '(') {
                ++parentheses;
            } else if (c == ')') {
                --parentheses;
            } else if (c == ';' && !parentheses) {
                ++statements;
            }
        }
        if (statements > 1) {
            fprintf(stderr, "STYLE_FAIL: %s:%zu has %u statements\n", path, number, statements);
            fclose(file);
            return 1;
        }
    }
    fclose(file);
    return 0;
}
static int review_l3_style(void)
{
    static const char *const paths[] = {"../../src/adapters/xxsym_adapters.c",
                                        "../../src/adapters/xxsym_demangle.c",
                                        "../../src/adapters/xxsym_analysis.c",
                                        "../../src/adapters/xxsym_adapters_private.h",
                                        "../../include/xxsymbols/xxsym_adapters.h",
                                        "test_lane_d.c",
                                        "lane_d/consumer_sample.h",
                                        "lane_d/source_sample.h",
                                        "lane_d/source_sample_test.c",
                                        "lane_d/dll_probe.c",
                                        "lane_d/review_probes.h",
                                        "lane_d/cold_benchmark.c"};
    const char *source = __FILE__;
    const char *slash = strrchr(source, '/');
    const char *backslash = strrchr(source, '\\');
    size_t i;
    char path[2048];
    if (!slash || (backslash && backslash > slash)) {
        slash = backslash;
    }
    CHECK(slash);
    for (i = 0; i < sizeof(paths) / sizeof(paths[0]); ++i) {
        snprintf(path, sizeof(path), "%.*s/%s", (int)(slash - source), source, paths[i]);
        CHECK(review_l3_style_file(path) == 0);
    }
    puts("STYLE_OK: 12 owned C/header files have one statement per line");
    return 0;
}
static int review_tests(const char *only)
{
    static const struct {
        const char *name;
        int (*run)(void);
    } tests[] = {{"H1", review_h1_name_turnover},
                 {"H1_raw", review_h1_raw_cache_turnover},
                 {"H2", review_h2_worker},
                 {"H3", review_h3_stack_value},
                 {"H4", review_h4_selection},
                 {"M1", review_m1_memory_default},
                 {"M2", review_m2_unload_exec},
                 {"M2_open", review_m2_file_event},
                 {"M3", review_m3_scope_and_sp},
                 {"M4", review_m4_missing_thunk},
                 {"M5", review_m5_line_filter},
                 {"L1", review_l1_external_callee},
                 {"L2", review_l2_register_slices},
                 {"L3", review_l3_style},
                 {"thread_failure", review_thread_failure}};
    size_t i;
    int failures = 0;
    for (i = 0; i < sizeof(tests) / sizeof(tests[0]); ++i) {
        int result;
        if (only && strcmp(only, tests[i].name)) {
            continue;
        }
        result = tests[i].run();
        printf("REVIEW_%s: %s\n", tests[i].name, result ? "FAIL" : "PASS");
        failures += result != 0;
    }
    return failures ? 1 : 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "--style")) {
        return review_l3_style_file(argv[2]);
    }
    if (argc == 3 && !strcmp(argv[1], "--review")) {
        return review_tests(argv[2]);
    }
    if (argc == 3 && !strcmp(argv[1], "--demangle")) {
        char *out = NULL;
        xxsym_status s = xxsym_demangle_name(argv[2], &out);
        if (s != XXSYM_OK) {
            return 2;
        }
        puts(out);
        xxsym_free(out);
        return 0;
    }
    CHECK(demangling_tests() == 0);
    CHECK(adapter_tests() == 0);
    CHECK(analysis_tests() == 0);
    CHECK(review_tests(NULL) == 0);
    return 0;
}
