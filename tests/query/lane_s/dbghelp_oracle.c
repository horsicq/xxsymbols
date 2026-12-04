/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdbool.h>
#include <stdint.h>

typedef struct oracle
{
    HANDLE process;
    DWORD64 base;
    size_t symbols;
    size_t lines;
    size_t locals;
    size_t types;
    bool local;
    bool paired;
} oracle;

static BOOL CALLBACK symbol_cb(PSYMBOL_INFO symbol, ULONG size, void *user)
{
    oracle *o = user;
    ULONG64 length = 0;
    DWORD type = 0;
    DWORD tag = 0;
    (void)size;
    if (o->local)
    {
        BOOL a = SymGetTypeInfo(o->process, o->base, symbol->TypeIndex, TI_GET_LENGTH, &length);
        BOOL b = SymGetTypeInfo(o->process, o->base, symbol->Index, TI_GET_TYPEID, &type);
        BOOL c = SymGetTypeInfo(o->process, o->base, symbol->Index, TI_GET_SYMTAG, &tag);
        o->locals++;
        if (a || b || c)
        {
            o->types++;
        }
        printf("V\t%u\t%s\t%u\t%u\t%llx\t%llu\t%u\t%u\n", symbol->Tag, symbol->Name, symbol->Flags, symbol->Register,
               (unsigned long long)symbol->Address, (unsigned long long)length, type, tag);
    }
    else
    {
        o->symbols++;
        printf("S\t%llx\t%u\t%u\t%u\t%s\n", (unsigned long long)(symbol->Address - o->base), symbol->Size, symbol->Tag, symbol->Flags,
               symbol->Name);
        if (o->paired)
        {
            union
            {
                SYMBOL_INFO info;
                unsigned char bytes[sizeof(SYMBOL_INFO) + 16384];
            } raw;

            DWORD options = SymGetOptions();
            BOOL found;
            memset(&raw, 0, sizeof(raw));
            raw.info.SizeOfStruct = sizeof(SYMBOL_INFO);
            raw.info.MaxNameLen = 16384;
            SymSetOptions(options & ~SYMOPT_UNDNAME);
            found = SymFromIndex(o->process, o->base, symbol->Index, &raw.info);
            SymSetOptions(options);
            printf("U\t%u\t%d\t%s\n", symbol->Index, found, found ? raw.info.Name : "");
        }
    }
    return TRUE;
}

static BOOL CALLBACK line_cb(PSRCCODEINFO line, void *user)
{
    oracle *o = user;
    o->lines++;
    printf("L\t%llx\t%u\t%s\n", (unsigned long long)(line->Address - o->base), line->LineNumber, line->FileName);
    return TRUE;
}

static wchar_t *wide(const char *text)
{
    int n = MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, NULL, 0);
    wchar_t *p;
    if (!n)
    {
        return NULL;
    }
    p = calloc((size_t)n, sizeof(*p));
    if (p)
    {
        MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, text, -1, p, n);
    }
    return p;
}

int main(int argc, char **argv)
{
    oracle o = {0};
    wchar_t *path;
    wchar_t *search;
    char input[128];
    IMAGEHLP_MODULE64 module = {0};
    bool raw_names;
    if (argc < 3)
    {
        return 2;
    }
    raw_names = argc >= 4 && !strcmp(argv[3], "raw");
    o.paired = argc >= 4 && !strcmp(argv[3], "paired");
    path = wide(argv[1]);
    search = wide(argv[2]);
    if (!path || !search)
    {
        return 2;
    }
    o.process = GetCurrentProcess();
    SetEnvironmentVariableW(L"_NT_SYMBOL_PATH", NULL);
    SetEnvironmentVariableW(L"_NT_ALT_SYMBOL_PATH", NULL);
    SymSetOptions(SYMOPT_LOAD_LINES | (raw_names ? 0 : SYMOPT_UNDNAME) | SYMOPT_NO_PROMPTS | SYMOPT_FAIL_CRITICAL_ERRORS |
                  SYMOPT_DISABLE_SYMSRV_AUTODETECT);
    if (!SymInitializeW(o.process, search, FALSE))
    {
        printf("E\tinitialize\t%lu\n", GetLastError());
        return 2;
    }
    o.base = SymLoadModuleExW(o.process, NULL, path, NULL, UINT64_C(0x10000000), 0, NULL, 0);
    if (!o.base)
    {
        printf("E\tload\t%lu\n", GetLastError());
        SymCleanup(o.process);
        return 2;
    }
    module.SizeOfStruct = sizeof(module);
    if (SymGetModuleInfo64(o.process, o.base, &module))
    {
        printf("M\t%llx\t%lu\t%u\t%s\n", (unsigned long long)o.base, module.ImageSize, (unsigned)module.SymType, module.LoadedPdbName);
    }
    if (argc < 4 || strcmp(argv[3], "query"))
    {
        BOOL a = SymEnumSymbols(o.process, o.base, NULL, symbol_cb, &o);
        BOOL b = raw_names || o.paired ? TRUE : SymEnumLines(o.process, o.base, NULL, NULL, line_cb, &o);
        printf("ENUM\t%d\t%d\n", a, b);
    }
    while (fgets(input, sizeof(input), stdin))
    {
        union
        {
            SYMBOL_INFO info;
            unsigned char bytes[sizeof(SYMBOL_INFO) + 4096];
        } buffer;

        DWORD64 displacement = 0;
        DWORD64 pc = strtoull(input, NULL, 16);
        DWORD line_displacement = 0;
        IMAGEHLP_LINE64 line = {0};
        BOOL a;
        BOOL b;
        memset(&buffer, 0, sizeof(buffer));
        buffer.info.SizeOfStruct = sizeof(SYMBOL_INFO);
        buffer.info.MaxNameLen = 4096;
        a = SymFromAddr(o.process, o.base + pc, &displacement, &buffer.info);
        line.SizeOfStruct = sizeof(line);
        b = SymGetLineFromAddr64(o.process, o.base + pc, &line_displacement, &line);
        printf("Q\t%llx\t%d\t%s\t%llx\t%d\t%s\t%lu\n", (unsigned long long)pc, a, a ? buffer.info.Name : "",
               (unsigned long long)displacement, b, b ? line.FileName : "", b ? line.LineNumber : 0);
        if (argc >= 4 && !strcmp(argv[3], "locals"))
        {
            IMAGEHLP_STACK_FRAME frame = {0};
            frame.InstructionOffset = o.base + pc;
            o.local = true;
            printf("F\t%llx\n", (unsigned long long)pc);
            (void)SymSetContext(o.process, &frame, NULL);
            (void)SymEnumSymbols(o.process, 0, NULL, symbol_cb, &o);
            o.local = false;
        }
    }
    printf("TOTAL\t%zu\t%zu\t%zu\t%zu\n", o.symbols, o.lines, o.locals, o.types);
    SymCleanup(o.process);
    free(path);
    free(search);
    return 0;
}
