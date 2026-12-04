/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#include "xxsymbols/xxsym_adapters.h"
#include <xxfclib/formats/executable/microsoft_pdb/xx_microsoft_pdb.h>
#include <xxfclib/io/xx_io.h>
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define NAME_COUNT 10000u

static int extract(const char *corpus, const char *destination)
{
    FILE *input = fopen(corpus, "rb");
    FILE *output = fopen(destination, "wb");
    char row[4096];
    size_t count = 0;
    char **names = (char **)calloc(NAME_COUNT, sizeof(*names));

    if (!input || !output || !names) {
        return 1;
    }
    while (count < NAME_COUNT && fgets(row, sizeof(row), input)) {
        char *path = strchr(row, '\t');
        xx_io_device *device;
        xx_ms_pdb *pdb;
        xx_ms_pdb_symbol_list symbols = {0};
        size_t i;
        size_t added = 0;

        if (!path) {
            continue;
        }
        ++path;
        path[strcspn(path, "\r\n")] = 0;
        device = xx_io_file_open(path, "rb");
        if (!device) {
            continue;
        }
        pdb = xx_ms_pdb_open(device, NULL);
        if (pdb && xx_ms_pdb_get_public_symbols(pdb, -1, &symbols)) {
            for (i = 0; i < (size_t)symbols.count && count < NAME_COUNT; ++i) {
                const char *name = symbols.items[i].name;
                size_t j;

                if (!name || name[0] != '?') {
                    continue;
                }
                for (j = 0; j < count && strcmp(names[j], name); ++j) {
                }
                if (j != count) {
                    continue;
                }
                names[count] = _strdup(name);
                if (!names[count]) {
                    return 2;
                }
                fprintf(output, "%s\n", name);
                ++count;
                ++added;
            }
        }
        if (added) {
            printf("CORPUS_NAMES: %zu from %s\n", added, path);
        }
        xx_ms_pdb_symbol_list_free(&symbols);
        if (pdb) {
            xx_ms_pdb_close(pdb);
        }
        xx_io_close(device);
    }
    fclose(input);
    fclose(output);
    while (count) {
        free(names[--count]);
    }
    free(names);
    return 0;
}

static int benchmark(const char *source)
{
    FILE *input = fopen(source, "rb");
    char row[65538];
    char **names = (char **)calloc(NAME_COUNT, sizeof(*names));
    size_t count = 0;
    size_t i;
    unsigned pass;
    LARGE_INTEGER frequency;

    if (!input || !names) {
        return 1;
    }
    while (count < NAME_COUNT && fgets(row, sizeof(row), input)) {
        row[strcspn(row, "\r\n")] = 0;
        names[count++] = _strdup(row);
    }
    fclose(input);
    if (count != NAME_COUNT) {
        fprintf(stderr, "Expected 10000 distinct real names, got %zu\n", count);
        return 2;
    }
    QueryPerformanceFrequency(&frequency);
    for (pass = 0; pass < 3; ++pass) {
        LARGE_INTEGER start;
        LARGE_INTEGER end;
        size_t successes = 0;
        size_t misses = 0;
        size_t errors = 0;
        xxsym_name_cache *cache = NULL;

        if (xxsym_name_cache_create(NAME_COUNT, 64u * 1024u * 1024u, &cache) != XXSYM_OK) {
            return 3;
        }
        QueryPerformanceCounter(&start);
        for (i = 0; i < count; ++i) {
            xxsym_names result;
            xxsym_status status = xxsym_name_cache_get(cache, names[i], NULL, &result);

            if (status == XXSYM_OK) {
                ++successes;
            } else if (status == XXSYM_E_NOT_FOUND) {
                ++misses;
            } else {
                ++errors;
            }
        }
        QueryPerformanceCounter(&end);
        printf("COLD_BENCH: pass=%u names=%zu seconds=%.6f us_per_name=%.3f ok=%zu not_found=%zu errors=%zu\n", pass + 1, count,
               (double)(end.QuadPart - start.QuadPart) / (double)frequency.QuadPart,
               (double)(end.QuadPart - start.QuadPart) * 1000000.0 / (double)frequency.QuadPart / (double)count, successes, misses, errors);
        xxsym_name_cache_destroy(cache);
        if (errors) {
            return 4;
        }
    }
    for (i = 0; i < count; ++i) {
        free(names[i]);
    }
    free(names);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 4 && !strcmp(argv[1], "--extract")) {
        return extract(argv[2], argv[3]);
    }
    if (argc == 2) {
        return benchmark(argv[1]);
    }
    return 1;
}
