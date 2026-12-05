/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Module-open benchmark (no ctest): for every input of a list, time
 *   open  = xxsym_module_open_file
 *   first = the first query after open: enumerate the first function symbol (any symbol when the module has no
 *           functions), then resolve_address and addr_to_line at its address. It pays for the lazy indexes.
 *
 *   xxsymbols_bench_open <list> [repeat]
 *
 * <list>: one input per line, "<id>\t<path>" (corpus.tsv) or a bare path. Prints one CSV row per input and pass:
 *   pass,id,open_status,open_us,first_status,first_us,symbol_va
 * Driven by bench_open.py (median of the passes, CSV, regression compare). */
#include "xxsymbols/xxsym_query.h"
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#ifdef _WIN32
#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <windows.h>
#else
#include <time.h>
#endif

#define BENCH_LINE_MAX 4096u

static double bench_now_us(void)
{
#ifdef _WIN32
    static LARGE_INTEGER frequency;
    LARGE_INTEGER counter;
    if (!frequency.QuadPart)
    {
        QueryPerformanceFrequency(&frequency);
    }
    QueryPerformanceCounter(&counter);
    return (double)counter.QuadPart * 1000000.0 / (double)frequency.QuadPart;
#else
    struct timespec now;
    timespec_get(&now, TIME_UTC);
    return (double)now.tv_sec * 1000000.0 + (double)now.tv_nsec / 1000.0;
#endif
}

typedef struct bench_first
{
    int found;
    uint64_t va;
} bench_first;

static xxsym_status bench_take_first(void *user, const xxsym_symbol_info *symbol)
{
    bench_first *first = (bench_first *)user;
    if (!symbol)
    {
        return XXSYM_E_INVALID_ARGUMENT;
    }
    first->found = 1;
    first->va = symbol->va;
    return XXSYM_E_END;
}

static xxsym_status bench_first_query(xxsym_module *module, uint64_t *va)
{
    xxsym_query_filter filter;
    xxsym_symbol_info symbol;
    xxsym_line_info line;
    bench_first first;
    xxsym_status status;
    memset(&first, 0, sizeof(first));
    memset(&filter, 0, sizeof(filter));
    filter.struct_size = (uint32_t)sizeof(filter);
    filter.kind_mask = XXSYM_SYM_FUNCTION;
    filter.limit = 1;
    status = xxsym_module_enum_symbols(module, &filter, bench_take_first, &first);
    if (!first.found)
    {
        filter.kind_mask = 0;
        status = xxsym_module_enum_symbols(module, &filter, bench_take_first, &first);
    }
    if (!first.found)
    {
        *va = 0;
        return status == XXSYM_OK ? XXSYM_E_NOT_FOUND : status;
    }
    *va = first.va;
    memset(&symbol, 0, sizeof(symbol));
    symbol.struct_size = (uint32_t)sizeof(symbol);
    status = xxsym_module_resolve_address(module, first.va, NULL, &symbol);
    memset(&line, 0, sizeof(line));
    line.struct_size = (uint32_t)sizeof(line);
    /* Modules without line data answer NOT_FOUND/UNAVAILABLE here; only the resolve status is reported. */
    (void)xxsym_module_addr_to_line(module, first.va, &line);
    return status;
}

static char *bench_trim(char *text)
{
    size_t length = strlen(text);
    while (length && (text[length - 1] == '\n' || text[length - 1] == '\r'))
    {
        text[--length] = 0;
    }
    return text;
}

static int bench_pass(const char *list_path, unsigned pass)
{
    char line[BENCH_LINE_MAX];
    unsigned index = 0;
    FILE *list = fopen(list_path, "rb");
    if (!list)
    {
        fprintf(stderr, "cannot open %s\n", list_path);
        return 2;
    }
    while (fgets(line, (int)sizeof(line), list))
    {
        char number[32];
        const char *id;
        const char *path;
        char *tab;
        xxsym_module *module = NULL;
        xxsym_status open_status;
        xxsym_status first_status = XXSYM_E_UNAVAILABLE;
        uint64_t va = 0;
        double start;
        double opened;
        double queried;
        if (!strchr(line, '\n') && !feof(list))
        {
            fprintf(stderr, "line too long in %s\n", list_path);
            fclose(list);
            return 2;
        }
        bench_trim(line);
        if (!line[0] || line[0] == '#')
        {
            continue;
        }
        tab = strchr(line, '\t');
        if (tab)
        {
            *tab = 0;
            id = line;
            path = tab + 1;
        }
        else
        {
            snprintf(number, sizeof(number), "%u", index);
            id = number;
            path = line;
        }
        index++;
        start = bench_now_us();
        open_status = xxsym_module_open_file(path, NULL, &module);
        opened = bench_now_us();
        if (open_status == XXSYM_OK)
        {
            first_status = bench_first_query(module, &va);
        }
        queried = bench_now_us();
        if (module)
        {
            xxsym_module_release(module);
        }
        printf("%u,%s,%d,%.1f,%d,%.1f,0x%" PRIx64 "\n", pass, id, (int)open_status, opened - start, (int)first_status,
               open_status == XXSYM_OK ? queried - opened : 0.0, va);
        fflush(stdout);
    }
    fclose(list);
    return 0;
}

int main(int argc, char **argv)
{
    unsigned repeat = 1;
    unsigned pass;
    if (argc < 2 || argc > 3)
    {
        fprintf(stderr, "usage: xxsymbols_bench_open <list> [repeat]\n");
        return 2;
    }
    if (argc == 3)
    {
        unsigned long value = strtoul(argv[2], NULL, 10);
        if (!value || value > 100)
        {
            fprintf(stderr, "repeat must be 1..100\n");
            return 2;
        }
        repeat = (unsigned)value;
    }
    printf("pass,id,open_status,open_us,first_status,first_us,symbol_va\n");
    for (pass = 1; pass <= repeat; ++pass)
    {
        int code = bench_pass(argv[1], pass);
        if (code)
        {
            return code;
        }
    }
    return 0;
}
