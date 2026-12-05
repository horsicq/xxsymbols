/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 *
 * Round-4 DWARF provider checks.
 *   be <dir> <stem>          big-endian Mach-O (plain and __zdebug_*) against
 *                            <stem>.expect written by be_macho.py
 *   dump <file> [max_input] [search dir] [debug_path]
 *                            diagnostics (D lines) and answers (S/L lines)
 *   probe <file> <expected split functions> <expected loose functions>
 *                            split-DWARF probe cache: opens counted with the
 *                            cache disabled and enabled; answers identical
 *   snapshot <file> <loose source> <loose target> <function>
 *                            a loose companion published right after the
 *                            first directory listing of an open is missed by
 *                            that open (documented snapshot) and found by a
 *                            reopen
 *   unit <work dir> <long absolute dir> <long cwd> <relative dir>
 *                            separators, positive-absence caching, special
 *                            name bypass and long-path listings
 * The provider is included so its file opens and directory listings can be
 * counted (the same interception as test_defect_dwarf.c). */
#include "../../../src/query/symtab/xxsym_native_private.h"
#include "../../../src/query/dwarf/xxsym_dwarf_probe_private.h"
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#include <direct.h>
#define chdir _chdir
#else
#include <unistd.h>
#endif

static size_t opens, listings;
static bool probe_cache = true;
static xxsym_status counted_input(const xxsym_backend_input *input, const xxsym_module_options *options, xxsym_s_native *state)
{
    if (input->kind == XXSYM_INPUT_FILE && input->parent_image)
        opens++;
    return xxsym_s_input(input, options, state);
}
static const char *publish_source, *publish_target;
static bool copy_file(const char *from, const char *to)
{
    char buffer[65536];
    size_t n;
    bool ok = true;
    FILE *in = fopen(from, "rb"), *out = in ? fopen(to, "wb") : NULL;
    while (in && out && (n = fread(buffer, 1, sizeof(buffer), in)) > 0)
        ok = ok && fwrite(buffer, 1, n, out) == n;
    ok = ok && in && out;
    if (in)
        fclose(in);
    if (out)
        ok = !fclose(out) && ok;
    return ok;
}
static int counted_list(const char *dir, xxsym_dwarf_dir_names *names)
{
    int result;
    listings++;
    result = xxsym_dwarf_list_dir(dir, names);
    if (publish_target && *dir)
    {
        /* Publish the companion after the directory snapshot was taken. */
        if (!copy_file(publish_source, publish_target))
            fprintf(stderr, "publish failed: %s\n", publish_target);
        publish_target = NULL;
    }
    return result;
}
#define xxsym_s_input counted_input
#define DW_LIST_DIR counted_list
#define DW_PROBE_CACHE(owner) ((void)(owner), probe_cache)
#include "../../../src/query/dwarf/xxsym_dwarf_query.c"
#undef xxsym_s_input

#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); return 1; } } while (0)

typedef struct text_buffer
{
    char *data;
    size_t size, capacity;
    bool failed;
    size_t symbols, lines, functions, diagnostics;
    const char *prefix;
} text_buffer;

static void put(text_buffer *b, const char *format, ...)
{
    va_list args;
    int n;
    if (b->failed)
        return;
    va_start(args, format);
    n = vsnprintf(NULL, 0, format, args);
    va_end(args);
    if (n < 0)
    {
        b->failed = true;
        return;
    }
    if (b->size + (size_t)n + 1 > b->capacity)
    {
        size_t capacity = b->capacity ? b->capacity : 65536;
        char *grown;
        while (capacity < b->size + (size_t)n + 1)
            capacity *= 2;
        grown = realloc(b->data, capacity);
        if (!grown)
        {
            b->failed = true;
            return;
        }
        b->data = grown;
        b->capacity = capacity;
    }
    va_start(args, format);
    (void)vsnprintf(b->data + b->size, (size_t)n + 1, format, args);
    va_end(args);
    b->size += (size_t)n;
}

static xxsym_status on_symbol(void *user, const xxsym_symbol_info *s)
{
    text_buffer *b = user;
    b->symbols++;
    if (s->kind & XXSYM_SYM_FUNCTION)
        b->functions++;
    put(b, "S\t%u\t%s\t%llx\t%llx\n", s->kind, s->name ? s->name : "", (unsigned long long)s->rva, (unsigned long long)s->size);
    return XXSYM_OK;
}

static xxsym_status on_line(void *user, const xxsym_line_info *l)
{
    text_buffer *b = user;
    b->lines++;
    put(b, "L\t%s\t%u\t%llx\t%llx\n", l->file ? l->file : "", l->line, (unsigned long long)l->range.start_rva,
        (unsigned long long)l->range.end_rva);
    return XXSYM_OK;
}

static void on_message(void *user, bool error, const char *text)
{
    text_buffer *b = user;
    b->diagnostics++;
    put(b, "D\t%d\t%s\n", (int)error, text);
}

static xxsym_status open_module(const char *path, size_t max_input, const char *search, const char *debug_path, xxsym_module **m)
{
    xxsym_module_options o;
    (void)xxsym_module_default_options(&o);
    o.source_mask = XXSYM_SOURCE_BIT(XXSYM_SOURCE_DWARF);
    o.enable_symtab_fallback = false;
    if (max_input)
        o.max_input_bytes = max_input;
    if (search && *search)
    {
        o.debug_search_paths = &search;
        o.debug_search_path_count = 1;
    }
    if (debug_path && *debug_path)
        o.debug_path = debug_path;
    return xxsym_module_open_file(path, &o, m);
}

static int dump_answers(xxsym_module *m, text_buffer *b)
{
    CHECK(xxsym_module_enum_diagnostics(m, on_message, b) == XXSYM_OK);
    CHECK(xxsym_module_enum_symbols(m, NULL, on_symbol, b) == XXSYM_OK);
    CHECK(xxsym_module_enum_lines(m, NULL, on_line, b) == XXSYM_OK);
    CHECK(!b->failed);
    return 0;
}

/* ---------------------------------------------------------------- be */

typedef struct line_probe
{
    uint64_t lo, hi;
    size_t inside, total;
} line_probe;

static xxsym_status on_line_probe(void *user, const xxsym_line_info *l)
{
    line_probe *p = user;
    p->total++;
    if (l->range.start_rva >= p->lo && l->range.start_rva < p->hi)
        p->inside++;
    return XXSYM_OK;
}

static int check_be(const char *dir, const char *stem, const char *variant, size_t *checks)
{
    char path[4096], line[512];
    FILE *expect;
    xxsym_module *m = NULL;
    xxsym_module_info info;
    xxsym_status st;
    (void)snprintf(path, sizeof(path), "%s/%s.%s.o", dir, stem, variant);
    st = open_module(path, 0, NULL, NULL, &m);
    if (st)
    {
        fprintf(stderr, "%s: open status %d\n", path, (int)st);
        return 1;
    }
    memset(&info, 0, sizeof(info));
    info.struct_size = sizeof(info);
    CHECK(xxsym_module_get_info(m, &info) == XXSYM_OK);
    CHECK(info.big_endian && info.address_size == 4 && info.preferred_base == 0x10010000u);
    (*checks)++;
    (void)snprintf(path, sizeof(path), "%s/%s.expect", dir, stem);
    expect = fopen(path, "r");
    CHECK(expect != NULL);
    while (fgets(line, sizeof(line), expect))
    {
        char kind[16], name[128], other[128];
        unsigned long long a = 0, b = 0;
        unsigned number = 0;
        xxsym_symbol_info symbol;
        memset(&symbol, 0, sizeof(symbol));
        if (sscanf(line, "%15s", kind) != 1)
            continue;
        if (!strcmp(kind, "FUNC"))
        {
            xxsym_line_info at;
            CHECK(sscanf(line, "%*s %127s %llx %llx %u", name, &a, &b, &number) == 4);
            CHECK(xxsym_module_resolve_name(m, name, 0, &symbol) == XXSYM_OK);
            CHECK((symbol.kind & XXSYM_SYM_FUNCTION) && symbol.rva == a && symbol.size == b);
            memset(&at, 0, sizeof(at));
            CHECK(xxsym_module_addr_to_line(m, a, &at) == XXSYM_OK);
            CHECK(at.line == number && at.file && strstr(at.file, "ppc32be.c"));
            *checks += 2;
        }
        else if (!strcmp(kind, "DATA"))
        {
            CHECK(sscanf(line, "%*s %127s %llx", name, &a) == 2);
            CHECK(xxsym_module_resolve_name(m, name, 0, &symbol) == XXSYM_OK);
            CHECK((symbol.kind & XXSYM_SYM_DATA) && symbol.rva == a);
            (*checks)++;
        }
        else if (!strcmp(kind, "STATIC"))
        {
            xxsym_func_info f;
            size_t i;
            bool found = false;
            CHECK(sscanf(line, "%*s %127s %127s %llx", name, other, &a) == 3);
            CHECK(xxsym_module_resolve_name(m, name, 0, &symbol) == XXSYM_OK);
            memset(&f, 0, sizeof(f));
            CHECK(xxsym_module_get_func_at(m, symbol.rva, &f) == XXSYM_OK);
            for (i = 0; i < f.variable_count; i++)
            {
                const xxsym_variable *v = &f.variables[i];
                if (!v->name || strcmp(v->name, other))
                    continue;
                {
                    /* Raw DW_OP_addr bytes keep the big-endian link address;
                     * evaluation rebases it to an arbitrary load base. */
                    const xxsym_location *loc;
                    xxsym_eval_context ctx;
                    xxsym_eval_result result;
                    uint64_t link = a + 0x10010000u;
                    CHECK(v->locations.count == 1 && v->locations.items);
                    loc = &v->locations.items[0].location;
                    CHECK(loc->big_endian && loc->bytes && loc->byte_count >= 2);
                    if (loc->bytes[0] == 0x03) /* DW_OP_addr (DWARF 4) */
                        CHECK(loc->byte_count == 5 &&
                              ((uint64_t)loc->bytes[1] << 24 | (uint64_t)loc->bytes[2] << 16 | (uint64_t)loc->bytes[3] << 8 | loc->bytes[4]) == link);
                    else /* DW_OP_addrx (DWARF 5): the big-endian .debug_addr entry is read by evaluation */
                        CHECK(loc->bytes[0] == 0xa1);
                    memset(&ctx, 0, sizeof(ctx));
                    ctx.struct_size = sizeof(ctx);
                    ctx.pc_rva = symbol.rva;
                    ctx.load_base = 0x40000000u;
                    memset(&result, 0, sizeof(result));
                    result.struct_size = sizeof(result);
                    CHECK(xxsym_eval_variable(m, &f, v, &ctx, &result) == XXSYM_OK);
                    CHECK(result.kind == XXSYM_EVAL_ADDRESS && result.address == 0x40000000u + a);
                    xxsym_free(result.bytes);
                }
                found = true;
            }
            CHECK(found);
            (*checks)++;
        }
        else if (!strcmp(kind, "LINE"))
        {
            line_probe probe;
            CHECK(sscanf(line, "%*s %127s %u %127s", other, &number, name) == 3);
            CHECK(xxsym_module_resolve_name(m, name, 0, &symbol) == XXSYM_OK);
            memset(&probe, 0, sizeof(probe));
            probe.lo = symbol.rva;
            probe.hi = symbol.rva + symbol.size;
            CHECK(xxsym_module_line_to_addrs(m, other, number, XXSYM_LINE_PATH_SUFFIX, on_line_probe, &probe) == XXSYM_OK);
            CHECK(probe.total && probe.inside == probe.total);
            (*checks)++;
        }
    }
    fclose(expect);
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    return 0;
}

/* ------------------------------------------------------------- probe */

static int probe_run(const char *path, bool cache, text_buffer *b, size_t *open_count, size_t *list_count)
{
    xxsym_module *m = NULL;
    xxsym_status st;
    probe_cache = cache;
    opens = listings = 0;
    st = open_module(path, 0, NULL, NULL, &m);
    *open_count = opens;
    *list_count = listings;
    probe_cache = true;
    if (st)
    {
        fprintf(stderr, "%s: open status %d\n", path, (int)st);
        return 1;
    }
    if (dump_answers(m, b))
        return 1;
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    return 0;
}

static size_t count_prefix(const text_buffer *b, const char *needle)
{
    size_t n = 0;
    const char *at = b->data;
    while (at && (at = strstr(at, needle)) != NULL)
    {
        n++;
        at++;
    }
    return n;
}

/* ------------------------------------------------------------ unit */

static int touch(const char *path)
{
    FILE *f = fopen(path, "wb");
    CHECK(f != NULL);
    CHECK(fputs("x", f) >= 0 && !fclose(f));
    return 0;
}

static int listing_case(const char *dir, size_t *checks)
{
    char present[4200], absent[4200];
    xxsym_dwarf_dir_names names;
    dw_state owner;
    bool skip;
    size_t i;
    (void)snprintf(present, sizeof(present), "%spresent.dwo", dir);
    (void)snprintf(absent, sizeof(absent), "%sabsent.dwo", dir);
    /* present.dwo was created by the driver (fopen cannot reach long paths). */
    CHECK(xxsym_dwarf_list_dir(dir, &names) == XXSYM_DWARF_DIR_LISTED);
    CHECK(xxsym_dwarf_dir_may_have(&names, "present.dwo") && !xxsym_dwarf_dir_may_have(&names, "absent.dwo"));
    xxsym_dwarf_dir_names_free(&names);
    CHECK(xxsym_dwarf_path_absent(absent) && !xxsym_dwarf_path_absent(present));
    /* Full chain: four proven misses list the directory; the existing file is
     * still opened, an absent one is skipped. */
    memset(&owner, 0, sizeof(owner));
    for (i = 0; i < 4; i++)
    {
        char miss[4200];
        (void)snprintf(miss, sizeof(miss), "%smiss%u.dwo", dir, (unsigned)i);
        CHECK(dw_probe_miss(&owner, miss) == XXSYM_OK);
    }
    CHECK(dw_probe_skip(&owner, present, &skip) == XXSYM_OK && !skip);
    CHECK(dw_probe_skip(&owner, absent, &skip) == XXSYM_OK && skip);
    dw_probe_free(owner.probe);
    *checks += 6;
    return 0;
}

static int unit(const char *work, const char *long_dir, const char *long_cwd, const char *relative)
{
    char path[4200], dir[4200];
    dw_state owner;
    bool skip;
    size_t checks = 0;
    /* Separators are platform-specific (a POSIX backslash is a name character). */
#ifdef _WIN32
    CHECK(xxsym_dwarf_dir_length("split/prefix\\a.dwo") == 13 && xxsym_dwarf_dir_length("a/b\\c.dwo") == 4);
#else
    CHECK(xxsym_dwarf_dir_length("split/prefix\\a.dwo") == 6 && xxsym_dwarf_dir_length("a/b\\c.dwo") == 2);
#endif
    CHECK(xxsym_dwarf_dir_length("plain.dwo") == 0);
    checks += 3;
    /* Transient failure: an existing file whose open failed is not cached as absent. */
    memset(&owner, 0, sizeof(owner));
    (void)snprintf(path, sizeof(path), "%s/transient.dwo", work);
    if (touch(path))
        return 1;
    CHECK(dw_probe_miss(&owner, path) == XXSYM_OK);
    CHECK(dw_probe_skip(&owner, path, &skip) == XXSYM_OK && !skip);
    {
        FILE *f = fopen(path, "rb"); /* the retry succeeds */
        CHECK(f != NULL);
        fclose(f);
    }
    (void)snprintf(path, sizeof(path), "%s/gone.dwo", work);
    CHECK(dw_probe_miss(&owner, path) == XXSYM_OK);
    CHECK(dw_probe_skip(&owner, path, &skip) == XXSYM_OK && skip);
    /* Special names bypass every cache, including the exact-path one. */
    (void)snprintf(path, sizeof(path), "%s/gone~1.dwo", work);
    CHECK(dw_probe_miss(&owner, path) == XXSYM_OK);
    CHECK(dw_probe_skip(&owner, path, &skip) == XXSYM_OK && !skip);
    dw_probe_free(owner.probe);
    checks += 5;
    /* Same file, different spelling: one diagnostics key. */
    {
        char a[4200], b[4200];
        (void)snprintf(path, sizeof(path), "%s/x.dwp", work);
        CHECK(xxsym_dwarf_path_key(path, a, sizeof(a)));
#ifdef _WIN32
        {
            size_t i;
            (void)snprintf(dir, sizeof(dir), "%s\\.\\X.DWP", work);
            for (i = 0; dir[i]; i++)
                if (dir[i] == '/')
                    dir[i] = '\\';
        }
#else
        (void)snprintf(dir, sizeof(dir), "%s//./x.dwp", work);
#endif
        CHECK(xxsym_dwarf_path_key(dir, b, sizeof(b)) && !strcmp(a, b));
        checks++;
    }
    /* Long absolute directory (beyond MAX_PATH on Windows). */
    (void)snprintf(dir, sizeof(dir), "%s/", long_dir);
    if (listing_case(dir, &checks))
        return 1;
    /* Short relative directory under a long current directory. */
    CHECK(chdir(long_cwd) == 0);
    (void)snprintf(dir, sizeof(dir), "%s/", relative);
    if (listing_case(dir, &checks))
        return 1;
    printf("PROBE_UNIT: checks=%zu separators=platform transient_io_retried=1 special_bypass=1 path_key_aliases=1 "
           "long_absolute_listing=1 long_relative_listing=1 long_dir_chars=%zu\n", checks, strlen(long_dir));
    return 0;
}

static int snapshot(const char *path, const char *source, const char *target, const char *function)
{
    text_buffer first, second;
    size_t o, l;
    char needle_loose[256], needle_package[256];
    memset(&first, 0, sizeof(first));
    memset(&second, 0, sizeof(second));
    (void)snprintf(needle_loose, sizeof(needle_loose), "\tloos_%s\t", function);
    (void)snprintf(needle_package, sizeof(needle_package), "\thost_%s\t", function);
    publish_source = source;
    publish_target = target;
    if (probe_run(path, true, &first, &o, &l))
        return 1;
    CHECK(publish_target == NULL && l >= 1);
    /* Snapshot semantics: the companion published during the open is missed. */
    CHECK(count_prefix(&first, needle_package) == 1 && count_prefix(&first, needle_loose) == 0);
    if (probe_run(path, true, &second, &o, &l))
        return 1;
    /* A reopen sees the new companion; loose still wins over the package. */
    CHECK(count_prefix(&second, needle_loose) == 1 && count_prefix(&second, needle_package) == 0);
    printf("PROBE_SNAPSHOT: first_open=package(host_%s) reopen=loose(loos_%s)\n", function, function);
    free(first.data);
    free(second.data);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc >= 4 && !strcmp(argv[1], "be"))
    {
        size_t checks = 0;
        if (check_be(argv[2], argv[3], "plain", &checks) || check_be(argv[2], argv[3], "z", &checks))
            return 1;
        printf("BE_MACHO: %s plain+zdebug checks=%zu\n", argv[3], checks);
        return 0;
    }
    if (argc >= 3 && !strcmp(argv[1], "dump"))
    {
        text_buffer b;
        xxsym_module *m = NULL;
        xxsym_status st;
        memset(&b, 0, sizeof(b));
        st = open_module(argv[2], argc > 3 ? (size_t)strtoull(argv[3], NULL, 10) : 0, argc > 4 ? argv[4] : NULL,
                         argc > 5 ? argv[5] : NULL, &m);
        printf("OPEN\t%d\n", (int)st);
        if (st)
            return 0;
        if (dump_answers(m, &b))
            return 1;
        CHECK(xxsym_module_release(m) == XXSYM_OK);
        fwrite(b.data, 1, b.size, stdout);
        printf("COUNTS\tsymbols=%zu functions=%zu lines=%zu diagnostics=%zu\n", b.symbols, b.functions, b.lines, b.diagnostics);
        free(b.data);
        return 0;
    }
    if (argc >= 5 && !strcmp(argv[1], "probe"))
    {
        text_buffer off, on;
        size_t off_opens, off_lists, on_opens, on_lists;
        size_t want = (size_t)strtoull(argv[3], NULL, 10), loose = (size_t)strtoull(argv[4], NULL, 10);
        memset(&off, 0, sizeof(off));
        memset(&on, 0, sizeof(on));
        if (probe_run(argv[2], false, &off, &off_opens, &off_lists) || probe_run(argv[2], true, &on, &on_opens, &on_lists))
            return 1;
        CHECK(off.size == on.size && !memcmp(off.data, on.data, off.size));
        CHECK(count_prefix(&on, "\thost_") + count_prefix(&on, "\tloos_") >= want);
        CHECK(count_prefix(&on, "\tloos_") == loose);
        CHECK(off_lists == 0 && on_opens < off_opens);
        printf("PROBE_CACHE: split_functions=%zu loose_wins=%zu answers_identical=1 answer_bytes=%zu file_opens_uncached=%zu "
               "file_opens_cached=%zu directory_listings=%zu\n",
               count_prefix(&on, "\thost_") + count_prefix(&on, "\tloos_"), count_prefix(&on, "\tloos_"), on.size, off_opens,
               on_opens, on_lists);
        free(off.data);
        free(on.data);
        return 0;
    }
    if (argc >= 6 && !strcmp(argv[1], "snapshot"))
        return snapshot(argv[2], argv[3], argv[4], argv[5]);
    if (argc >= 6 && !strcmp(argv[1], "unit"))
        return unit(argv[2], argv[3], argv[4], argv[5]);
    fprintf(stderr, "usage: be|dump|probe|snapshot|unit ...\n");
    return 2;
}
