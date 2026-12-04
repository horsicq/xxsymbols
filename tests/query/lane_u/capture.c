/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <dbghelp.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stddef.h>
#include "snapshot.h"
#ifdef _MSC_VER
#pragma comment(lib, "dbghelp.lib")
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif
#if defined(_MSC_VER) && !defined(_WIN64)
enum
{
    U_EAX = offsetof(CONTEXT, Eax),
    U_EBX = offsetof(CONTEXT, Ebx),
    U_ECX = offsetof(CONTEXT, Ecx),
    U_EDX = offsetof(CONTEXT, Edx),
    U_ESI = offsetof(CONTEXT, Esi),
    U_EDI = offsetof(CONTEXT, Edi),
    U_EBP = offsetof(CONTEXT, Ebp),
    U_ESP = offsetof(CONTEXT, Esp),
    U_EIP = offsetof(CONTEXT, Eip),
    U_FLAGS = offsetof(CONTEXT, EFlags)
};

static __declspec(naked) void __stdcall capture_x86(CONTEXT *context)
{
    (void)context;
    __asm {
        push eax
        mov eax,[esp+8]
        mov [eax+U_EBX],ebx
        mov [eax+U_ECX],ecx
        mov [eax+U_EDX],edx
        mov [eax+U_ESI],esi
        mov [eax+U_EDI],edi
        mov [eax+U_EBP],ebp
        mov edx,[esp]
        mov [eax+U_EAX],edx
        mov edx,[esp+4]
        mov [eax+U_EIP],edx
        lea edx,[esp+12]
        mov [eax+U_ESP],edx
        pushfd
        pop edx
        mov [eax+U_FLAGS],edx
        pop eax
        ret 4
    }
}
#endif
static void pack_context(us_frame *f, const CONTEXT *c)
{
#ifdef _WIN64
    const DWORD64 g[] = {c->Rax, c->Rcx, c->Rdx, c->Rbx, c->Rsp, c->Rbp, c->Rsi, c->Rdi,
                         c->R8,  c->R9,  c->R10, c->R11, c->R12, c->R13, c->R14, c->R15};
    f->pc = c->Rip;
    f->sp = c->Rsp;
    memcpy(f->gpr, g, sizeof(g));
    memcpy(f->xmm, &c->Xmm0, sizeof(f->xmm));
#else
    const DWORD g[] = {c->Eax, c->Ecx, c->Edx, c->Ebx, c->Esp, c->Ebp, c->Esi, c->Edi};
    unsigned i;
    f->pc = c->Eip;
    f->sp = c->Esp;
    for (i = 0; i < 8; ++i)
    {
        f->gpr[i] = g[i];
    }
#endif
}

static NOINLINE int capture(const char *path)
{
    us_header *h = (us_header *)calloc(1, sizeof(*h));
    CONTEXT c;
    CONTEXT w;
    STACKFRAME64 sf;
    HANDLE process = GetCurrentProcess();
    uint8_t *stack;
    FILE *file;
    unsigned i;
    DWORD machine;
#ifndef _WIN64
    unsigned stored = 1;
#endif
    if (!h)
    {
        return 1;
    }
    h->magic = 0x55534e31;
    h->image_base = (uint64_t)(uintptr_t)GetModuleHandleW(NULL);
    {
        const IMAGE_DOS_HEADER *dos = (const IMAGE_DOS_HEADER *)(uintptr_t)h->image_base;
        const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)((const uint8_t *)dos + dos->e_lfanew);
        h->image_end = h->image_base + nt->OptionalHeader.SizeOfImage;
    }
    stack = (uint8_t *)malloc(1024 * 1024);
    if (!stack)
    {
        free(h);
        return 1;
    }
    memset(&c, 0, sizeof(c));
#if defined(_MSC_VER) && !defined(_WIN64)
    /* RtlCaptureContext on x86 follows EBP and is unsuitable for /Oy. */
    c.ContextFlags = CONTEXT_CONTROL | CONTEXT_INTEGER;
    capture_x86(&c);
#else
    RtlCaptureContext(&c);
#endif
    w = c;
    pack_context(&h->frames[0], &c);
    h->stack_base = h->frames[0].sp;
    {
        MEMORY_BASIC_INFORMATION mbi;
        SIZE_T n = VirtualQuery((void *)(uintptr_t)h->stack_base, &mbi, sizeof(mbi));
        uint64_t end;
        if (!n)
        {
            free(stack);
            free(h);
            return 1;
        }
        end = (uint64_t)(uintptr_t)mbi.BaseAddress + mbi.RegionSize;
        if (end - h->stack_base > 1024 * 1024)
        {
            end = h->stack_base + 1024 * 1024;
        }
        h->stack_size = (uint32_t)(end - h->stack_base);
        memcpy(stack, (const void *)(uintptr_t)h->stack_base, h->stack_size);
    }
#ifdef _WIN64
    h->machine = 0x8664;
    machine = IMAGE_FILE_MACHINE_AMD64;
    for (i = 0; i < 63; ++i)
    {
        DWORD64 base = 0;
        PRUNTIME_FUNCTION rf;
        PVOID handler = NULL;
        DWORD64 establisher = 0;
        us_frame f;
        pack_context(&f, &c);
        if (f.pc < h->image_base || f.pc >= h->image_end)
        {
            break;
        }
        h->frames[i] = f;
        h->count = i + 1;
        rf = RtlLookupFunctionEntry(c.Rip, &base, NULL);
        if (rf)
        {
            RtlVirtualUnwind(UNW_FLAG_NHANDLER, base, c.Rip, rf, &c, &handler, &establisher, NULL);
        }
        else
        {
            c.Rip = *(const DWORD64 *)(uintptr_t)c.Rsp;
            c.Rsp += 8;
        }
        pack_context(&h->frames[i + 1], &c);
    }
#else
    h->machine = 0x14c;
    machine = IMAGE_FILE_MACHINE_I386;
    h->count = 0;
#endif
    SymSetOptions(SYMOPT_DEFERRED_LOADS | SYMOPT_FAIL_CRITICAL_ERRORS | SYMOPT_NO_PROMPTS | SYMOPT_IGNORE_NT_SYMPATH);
    if (!SymInitialize(process, ".", TRUE))
    {
        free(stack);
        free(h);
        return 1;
    }
    memset(&sf, 0, sizeof(sf));
    sf.AddrPC.Offset = h->frames[0].pc;
    sf.AddrStack.Offset = h->frames[0].sp;
    sf.AddrFrame.Offset = h->frames[0].gpr[5];
    sf.AddrPC.Mode = sf.AddrStack.Mode = sf.AddrFrame.Mode = AddrModeFlat;
    for (i = 0; i < 64; ++i)
    {
        if (!StackWalk64(machine, process, GetCurrentThread(), &sf, &w, NULL, SymFunctionTableAccess64,
                         SymGetModuleBase64, NULL))
        {
            break;
        }
        h->walk_pc[i] = sf.AddrPC.Offset;
        h->walk_sp[i] = sf.AddrStack.Offset;
        h->walk_count = i + 1;
#ifndef _WIN64
        {
            unsigned index;
            if (sf.AddrPC.Offset == h->frames[0].pc && i == 0)
            {
                continue;
            }
            index = stored++;
            if (index >= 64)
            {
                break;
            }
            pack_context(&h->frames[index], &w);
            h->frames[index].pc = sf.AddrPC.Offset;
            h->frames[index].sp = sf.AddrStack.Offset;
            h->frames[index].gpr[4] = sf.AddrStack.Offset;
            if (h->frames[index - 1].pc >= h->image_base && h->frames[index - 1].pc < h->image_end)
            {
                h->count = index;
            }
        }
#endif
        if (sf.AddrPC.Offset < h->image_base || sf.AddrPC.Offset >= h->image_end)
        {
            break;
        }
    }
    SymCleanup(process);
    file = fopen(path, "wb");
    if (!file)
    {
        free(stack);
        free(h);
        return 1;
    }
    if (fwrite(h, sizeof(*h), 1, file) != 1 || fwrite(stack, h->stack_size, 1, file) != 1)
    {
        fclose(file);
        free(stack);
        free(h);
        return 1;
    }
    fclose(file);
    printf("CAPTURE_OK: machine=%x frames=%u StackWalk64=%u stack_bytes=%u\n", h->machine, h->count, h->walk_count,
           h->stack_size);
    free(stack);
    free(h);
    return 0;
}

static NOINLINE int chain(const char *path, int depth)
{
    volatile unsigned char local[160];
    int result;
    unsigned i;
    for (i = 0; i < sizeof(local); ++i)
    {
        local[i] = (unsigned char)(depth + i);
    }
    result = depth ? chain(path, depth - 1) : capture(path);
    return result + (local[0] != (unsigned char)depth);
}

int main(int argc, char **argv)
{
    if (argc != 2)
    {
        return 2;
    }
    return chain(argv[1], 5);
}
