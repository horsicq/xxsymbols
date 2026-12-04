/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT
 * Test-only replacement for xx_memory.c; every library reader allocation
 * reaches these exported hooks. No production headers or ABI are changed. */
#define xx_mem_alloc oom_real_alloc
#define xx_mem_calloc oom_real_calloc
#define xx_mem_realloc oom_real_realloc
#define xx_mem_free oom_real_free
#define xx_mem_usable_size oom_real_usable_size
#include OOM_MEMORY_SOURCE
#undef xx_mem_alloc
#undef xx_mem_calloc
#undef xx_mem_realloc
#undef xx_mem_free
#undef xx_mem_usable_size
#include <stdio.h>
#include <stdlib.h>
#include <stdint.h>
#include <windows.h>
#include <dbghelp.h>
#ifdef _DEBUG
#include <crtdbg.h>
#pragma comment(lib, "ucrtd.lib")
#endif

static size_t allocation_index;
static size_t fail_at;
static size_t size_limit;
static size_t injected;
static size_t requested_bytes, large_allocations, line_parses;
void oom_test_dwarf_line_parse(uint64_t bytes) { (void)bytes; line_parses++; }
__declspec(dllexport) size_t oom_test_line_parses(void) { return line_parses; }
static int initialized;
static int trace_enabled;
static ptrdiff_t live_blocks;
__declspec(dllexport) void oom_test_arm(size_t nth)
{
    initialized = 1;
    allocation_index = 0;
    injected = 0;
    requested_bytes = large_allocations = line_parses = 0;
    fail_at = nth ? nth : SIZE_MAX;
    size_limit = SIZE_MAX;
    trace_enabled = getenv("OOM_TRACE") != NULL;
}
__declspec(dllexport) size_t oom_test_bytes(void) { return requested_bytes; }
__declspec(dllexport) size_t oom_test_large(void) { return large_allocations; }
__declspec(dllexport) size_t oom_test_count(void) { return allocation_index; }
__declspec(dllexport) size_t oom_test_injected(void) { return injected; }
__declspec(dllexport) ptrdiff_t oom_test_live(void) { return live_blocks; }


static void trace_stack(void)
{
    void *frames[24];
    USHORT count = CaptureStackBackTrace(1, 24, frames, NULL);
    USHORT i;
    static int sym_ready;
    fprintf(stderr, "OOM_TRACE");
    if (!sym_ready) {
        HANDLE process = GetCurrentProcess();
        SymSetOptions(SYMOPT_DEFERRED_LOADS | SYMOPT_LOAD_LINES | SYMOPT_UNDNAME);
        if (SymInitialize(process, NULL, TRUE)) {
            sym_ready = 1;
        } else {
            fprintf(stderr, "OOM_TRACE syminit failed err=%lu\n", (unsigned long)GetLastError());
        }
    }
    for (i = 0; i < count; i++) {
        HMODULE module = NULL;
        const char *name = "?";
        char path[MAX_PATH];
        DWORD64 address = (DWORD64)(uintptr_t)frames[i];
        if (GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT,
                               (LPCSTR)frames[i], &module)) {
            DWORD len = GetModuleFileNameA(module, path, sizeof(path));
            const char *base = path;
            DWORD j;
            for (j = 0; j < len; j++) {
                if (path[j] == '/' || path[j] == '\\') {
                    base = path + j + 1;
                }
            }
            name = base;
        }
        fprintf(stderr, " %s+0x%zx", name, (size_t)((char *)frames[i] - (char *)module));
        if (sym_ready) {
            char buffer[sizeof(SYMBOL_INFO) + MAX_SYM_NAME * sizeof(TCHAR)];
            SYMBOL_INFO *symbol = (SYMBOL_INFO *)buffer;
            IMAGEHLP_LINE64 line;
            DWORD displacement = 0;
            symbol->SizeOfStruct = sizeof(SYMBOL_INFO);
            symbol->MaxNameLen = MAX_SYM_NAME;
            if (SymFromAddr(GetCurrentProcess(), address, NULL, symbol)) {
                fprintf(stderr, " %s+0x%llx", symbol->Name, (unsigned long long)(address - symbol->Address));
                line.SizeOfStruct = sizeof(IMAGEHLP_LINE64);
                if (SymGetLineFromAddr64(GetCurrentProcess(), address, &displacement, &line)) {
                    fprintf(stderr, " %s:%lu", line.FileName ? line.FileName : "?", (unsigned long)line.LineNumber);
                }
            } else if (i == 1) {
                fprintf(stderr, " [symfromaddr err=%lu]", (unsigned long)GetLastError());
            }
        }
    }
    fprintf(stderr, "\n");
}

static int fails(size_t size)
{
    const char *value;
    if (!initialized) {
        initialized = 1;
        value = getenv("OOM_N");
        fail_at = value ? (size_t)_strtoui64(value, NULL, 10) : SIZE_MAX;
        value = getenv("OOM_SIZE");
        size_limit = value ? (size_t)_strtoui64(value, NULL, 10) : SIZE_MAX;
        trace_enabled = getenv("OOM_TRACE") != NULL;
#ifdef _DEBUG
        if (getenv("OOM_CRT")) {
            _CrtSetReportMode(_CRT_WARN, _CRTDBG_MODE_FILE);
            _CrtSetReportFile(_CRT_WARN, _CRTDBG_FILE_STDERR);
            _CrtSetReportMode(_CRT_ERROR, _CRTDBG_MODE_FILE);
            _CrtSetReportFile(_CRT_ERROR, _CRTDBG_FILE_STDERR);
            _CrtSetReportMode(_CRT_ASSERT, _CRTDBG_MODE_FILE);
            _CrtSetReportFile(_CRT_ASSERT, _CRTDBG_FILE_STDERR);
            _CrtSetDbgFlag(_CRTDBG_ALLOC_MEM_DF | _CRTDBG_CHECK_ALWAYS_DF);
        }
#endif
    }
    allocation_index++;
    requested_bytes += size;
    if (size >= 1024u * 1024u) large_allocations++;
    if (allocation_index == fail_at || size > size_limit) {
        injected++;
        if (injected <= 8) {
            fprintf(stderr, "OOM_INJECT n=%zu size=%zu\n", allocation_index, size);
            if (trace_enabled) {
                trace_stack();
            }
            fflush(stderr);
        }
        return 1;
    }
    return 0;
}

XXFC_API void *xx_mem_alloc(size_t size)
{
    void *result;
    if (fails(size)) {
        return NULL;
    }
#ifdef _DEBUG
    result = size ? _malloc_dbg(size, _NORMAL_BLOCK, __FILE__, __LINE__) : NULL;
#else
    result = oom_real_alloc(size);
#endif
    if (result) live_blocks++;
    return result;
}
XXFC_API void *xx_mem_calloc(size_t count, size_t size)
{
    void *result;
    if (size && count > SIZE_MAX / size) {
        return NULL;
    }
    if (fails(count * size)) {
        return NULL;
    }
#ifdef _DEBUG
    result = count && size ? _calloc_dbg(count, size, _NORMAL_BLOCK, __FILE__, __LINE__) : NULL;
#else
    result = oom_real_calloc(count, size);
#endif
    if (result) live_blocks++;
    return result;
}
XXFC_API void *xx_mem_realloc(void *ptr, size_t size)
{
    void *result;
    if (fails(size)) {
        return NULL;
    }
#ifdef _DEBUG
    result = _realloc_dbg(ptr, size, _NORMAL_BLOCK, __FILE__, __LINE__);
#else
    result = oom_real_realloc(ptr, size);
#endif
    if (result && !ptr) live_blocks++;
    if (!result && ptr && !size) live_blocks--;
    return result;
}
XXFC_API void xx_mem_free(void *ptr)
{
    if (ptr) live_blocks--;
#ifdef _DEBUG
    _free_dbg(ptr, _NORMAL_BLOCK);
#else
    oom_real_free(ptr);
#endif
}
XXFC_API size_t xx_mem_usable_size(void *ptr)
{
#ifdef _DEBUG
    return ptr ? _msize_dbg(ptr, _NORMAL_BLOCK) : 0;
#else
    return oom_real_usable_size(ptr);
#endif
}
#pragma comment(lib, "dbghelp.lib")
__declspec(dllexport) void *oom_malloc(size_t size)
{
    return fails(size) ? NULL : malloc(size);
}
__declspec(dllexport) void *oom_calloc(size_t count, size_t size)
{
    if (size && count > SIZE_MAX / size) {
        return NULL;
    }
    return fails(count * size) ? NULL : calloc(count, size);
}
__declspec(dllexport) void *oom_realloc(void *ptr, size_t size)
{
    return fails(size) ? NULL : realloc(ptr, size);
}
__declspec(dllexport) void oom_finish(int status)
{
    fprintf(stderr, "OOM_RESULT allocations=%zu injected=%zu status=%d\n", allocation_index, injected, status);
#ifdef _DEBUG
    if (getenv("OOM_CRT")) {
        fprintf(stderr, "OOM_CRT heap_ok=%d check_always=1\n", _CrtCheckMemory());
    }
#endif
}

/* xx_buf uses xx_rt rather than xx_mem. Keep the original N sequence unless
 * OOM_RT=1 requests the extended sweep. Always count live blocks for API tests. */
XXFC_API void *oom_real_rt_malloc(size_t size);
XXFC_API void *oom_real_rt_calloc(size_t count, size_t size);
XXFC_API void *oom_real_rt_realloc(void *ptr, size_t size);
XXFC_API void oom_real_rt_free(void *ptr);
static int fail_runtime(size_t size)
{
    static int checked;
    static int enabled;
    if (!checked) {
        enabled = getenv("OOM_RT") != NULL;
        checked = 1;
    }
    return enabled && fails(size);
}

XXFC_API void *xx_rt_malloc(size_t size)
{
    void *result;
    if (fail_runtime(size)) return NULL;
    result = oom_real_rt_malloc(size);
    if (result) live_blocks++;
    return result;
}
XXFC_API void *xx_rt_calloc(size_t count, size_t size)
{
    void *result;
    if (size && count > SIZE_MAX / size) return NULL;
    if (fail_runtime(count * size)) return NULL;
    result = oom_real_rt_calloc(count, size);
    if (result) live_blocks++;
    return result;
}
XXFC_API void *xx_rt_realloc(void *ptr, size_t size)
{
    void *result;
    if (fail_runtime(size)) return NULL;
    result = oom_real_rt_realloc(ptr, size);
    if (result && !ptr) live_blocks++;
    return result;
}
XXFC_API void xx_rt_free(void *ptr)
{
    if (ptr) live_blocks--;
    oom_real_rt_free(ptr);
}
