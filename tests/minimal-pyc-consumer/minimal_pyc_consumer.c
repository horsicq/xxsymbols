/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Minimal consumer of a PYTHON-only xxsymbols (tests/minimal-pyc-consumer):
 *   minimal_pyc_consumer <fixture.pyc> <line> resolve "outer" by name and back
 *                                            by address, and check its first line
 *   minimal_pyc_consumer --absent <image>    a native image does not open */
#include <xxsymbols/xxsym_config.h>
#include <xxsymbols/xxsym_query.h>
#include <xxsymbols/xxsym_unwind.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#if !XXSYMBOLS_HAS_PYTHON
#error "this consumer needs XXSYMBOLS_WITH_PYTHON"
#endif
#if XXSYMBOLS_HAS_PDB || XXSYMBOLS_HAS_DWARF || XXSYMBOLS_HAS_SYMTAB || XXSYMBOLS_HAS_PORTABLE_PDB || \
    XXSYMBOLS_HAS_UNWIND || XXSYMBOLS_HAS_NET
#error "this consumer checks a PYTHON-only xxsymbols"
#endif

#define CHECK(x)                                                                                                   \
    do {                                                                                                           \
        if (!(x)) {                                                                                                \
            fprintf(stderr, "line %d: %s\n", __LINE__, #x);                                                        \
            return 1;                                                                                              \
        }                                                                                                          \
    } while (0)

/* The first line of a function: CPython 3.11+ may start a code object with
 * instructions that have no line (MAKE_CELL, COPY_FREE_VARS). */
static uint32_t first_line(xxsym_module *m, const xxsym_symbol_info *function, xxsym_line_info *line)
{
    uint64_t offset;
    for (offset = 0; offset < function->size; offset += 2)
    {
        if (xxsym_module_addr_to_line(m, function->rva + offset, line) == XXSYM_OK && line->line != 0)
        {
            return line->line;
        }
    }
    return 0;
}

static int check_pyc(const char *path, uint32_t expected_line)
{
    xxsym_module *m = NULL;
    xxsym_symbol_info by_name, by_address;
    xxsym_line_info line;
    xxsym_unwind_info unwind;
    int failed = 0;
    CHECK(xxsym_module_open_file(path, NULL, &m) == XXSYM_OK && m);
    memset(&by_name, 0, sizeof(by_name));
    by_name.struct_size = sizeof(by_name);
    memset(&by_address, 0, sizeof(by_address));
    by_address.struct_size = sizeof(by_address);
    memset(&line, 0, sizeof(line));
    line.struct_size = sizeof(line);
    memset(&unwind, 0, sizeof(unwind));
    unwind.struct_size = sizeof(unwind);
    if (xxsym_module_resolve_name(m, "outer", XXSYM_MATCH_EXACT, &by_name) != XXSYM_OK ||
        by_name.source != XXSYM_SOURCE_PYC || !by_name.name || strcmp(by_name.name, "outer") != 0)
    {
        fprintf(stderr, "%s: outer not resolved by name\n", path);
        failed = 1;
    }
    else if (xxsym_module_resolve_address(m, by_name.rva, NULL, &by_address) != XXSYM_OK ||
             by_address.id != by_name.id)
    {
        fprintf(stderr, "%s: outer not resolved by address 0x%llx\n", path, (unsigned long long)by_name.rva);
        failed = 1;
    }
    else if (first_line(m, &by_name, &line) != expected_line)
    {
        fprintf(stderr, "%s: outer starts at line %u, expected %u\n", path, line.line, expected_line);
        failed = 1;
    }
    else if (xxsym_module_get_unwind_info(m, by_name.rva, &unwind) != XXSYM_E_NOT_IMPLEMENTED)
    {
        fprintf(stderr, "%s: unwind data from a build without the unwind provider\n", path);
        failed = 1;
    }
    else
    {
        printf("%s: outer id 0x%llx rva 0x%llx line %u\n", path, (unsigned long long)by_name.id,
               (unsigned long long)by_name.rva, line.line);
    }
    CHECK(xxsym_module_release(m) == XXSYM_OK);
    return failed;
}

static int check_absent(const char *path)
{
    xxsym_module *m = NULL;
    xxsym_status status = xxsym_module_open_file(path, NULL, &m);
    if (status == XXSYM_OK)
    {
        /* Opened (an empty module is allowed): it must answer nothing. */
        xxsym_symbol_info symbol;
        memset(&symbol, 0, sizeof(symbol));
        symbol.struct_size = sizeof(symbol);
        CHECK(xxsym_module_resolve_name(m, "main", XXSYM_MATCH_EXACT, &symbol) != XXSYM_OK);
        CHECK(xxsym_module_release(m) == XXSYM_OK);
    }
    else
    {
        CHECK(m == NULL);
    }
    printf("%s: native image status %d\n", path, (int)status);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && strcmp(argv[1], "--absent") == 0)
    {
        return check_absent(argv[2]);
    }
    if (argc != 3 || atoi(argv[2]) <= 0)
    {
        fprintf(stderr, "usage: %s <fixture.pyc> <first line of outer> | --absent <image>\n", argv[0]);
        return 2;
    }
    return check_pyc(argv[1], (uint32_t)atoi(argv[2]));
}
