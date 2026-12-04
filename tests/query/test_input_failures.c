/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifndef _WIN32
#ifndef _FILE_OFFSET_BITS
#define _FILE_OFFSET_BITS 64
#endif
#ifndef _POSIX_C_SOURCE
#define _POSIX_C_SOURCE 200809L
#endif
#endif
#include "../../src/query/xxsym_input_image.h"
#include "xxfclib/memory/xx_memory.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static size_t allocation, failure, live;
static void *fault_alloc(size_t size)
{
    void *p;
    if (++allocation == failure) return NULL;
    p = malloc(size);
    if (p) ++live;
    return p;
}
static void *fault_calloc(size_t count, size_t size)
{
    void *p = fault_alloc(count * size);
    if (p) memset(p, 0, count * size);
    return p;
}
static void fault_free(void *p)
{
    if (p) { --live; free(p); }
}
#define xx_mem_alloc fault_alloc
#define xx_mem_calloc fault_calloc
#define xx_mem_free fault_free
/* Compile the actual image implementation with deterministic allocation
 * failures, independently of the DLL allocator and of reader parse errors. */
#include "../../src/query/xxsym_input_image.c"
#undef xx_mem_alloc
#undef xx_mem_calloc
#undef xx_mem_free
#define CHECK(x) do { if (!(x)) { fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #x); return 1; } } while (0)
static bool cancel_input(void *user) { return ++*(size_t *)user > 1; }
int main(int argc, char **argv)
{
    xxsym_module_options o;
    xxsym_backend_input in = {0};
    size_t mode, fail, n, checks = 0, polls;
    xxsym_input_image *image = NULL;
    if (argc != 2) return 2;
    xxsym_module_default_options(&o);
    {
        input_identity a = {0}, b;
        a.kind = 1; a.id[0] = 1; a.size = 9; a.mtime_sec = 10;
        b = a;
        CHECK(input_same_file(&a, &b));
        b.id[15] = 1; CHECK(!input_same_file(&a, &b));
        b = a; ++b.volume; CHECK(!input_same_file(&a, &b));
        b = a; ++b.size; CHECK(!input_same_file(&a, &b));
        b = a; ++b.mtime_sec; CHECK(!input_same_file(&a, &b));
        b = a; ++b.mtime_nsec; CHECK(!input_same_file(&a, &b));
        b = a; b.kind = 2; CHECK(!input_same_file(&a, &b));
        b = a; a.kind = 0; CHECK(!input_same_file(&a, &b));
        a = b; memset(a.id, 0, sizeof(a.id)); b = a;
        CHECK(!input_same_file(&a, &b));
    }
    for (mode = 0; mode < 3; ++mode)
    {
        in.kind = mode == 0 ? XXSYM_INPUT_FILE : XXSYM_INPUT_MEMORY;
        in.path = argv[1]; in.bytes = "shared input"; in.size = 12;
        o.copy_memory = mode != 2;
        allocation = failure = 0;
        CHECK(xxsym_input_acquire(&in, &o, &image) == XXSYM_OK);
        n = allocation;
        xxsym_input_release(image);
        CHECK(live == 0);
        for (fail = 1; fail <= n; ++fail)
        {
            allocation = 0; failure = fail;
            image = (xxsym_input_image *)1;
            CHECK(xxsym_input_acquire(&in, &o, &image) == XXSYM_E_OUT_OF_MEMORY);
            CHECK(image == NULL && live == 0);
            ++checks;
        }
    }
    failure = 0;
    in.kind = XXSYM_INPUT_FILE;
    CHECK(xxsym_input_acquire(&in, &o, &image) == XXSYM_OK);
    for (fail = 1; fail <= 4; ++fail)
    {
        size_t initial = live;
        xxsym_input_image *child = NULL;
        allocation = 0; failure = fail;
        /* Cache hits need no image allocation; path conversion allocations
         * belong to xx_io's existing platform implementation. */
        xxsym_status st = xxsym_input_file(image, argv[1], &o, &child);
        CHECK(st == XXSYM_OK || st == XXSYM_E_OUT_OF_MEMORY);
        xxsym_input_release(child);
        CHECK(live == initial);
        ++checks;
    }
    failure = 0;
    xxsym_input_release(image);
    CHECK(live == 0);
    in.kind = XXSYM_INPUT_MEMORY;
    o.copy_memory = false;
    CHECK(xxsym_input_acquire(&in, &o, &image) == XXSYM_OK);
    for (fail = 1; fail <= 4; ++fail)
    {
        size_t initial = live;
        xxsym_input_image *child = NULL;
        xxsym_status st;
        allocation = 0; failure = fail;
        st = xxsym_input_file(image, argv[1], &o, &child);
        CHECK(st == XXSYM_OK || st == XXSYM_E_OUT_OF_MEMORY);
        if (st != XXSYM_OK) CHECK(child == NULL);
        xxsym_input_release(child);
        xxsym_input_finish(image);
        CHECK(live == initial);
        CHECK(xxsym_input_bytes(image) == in.bytes);
        ++checks;
    }
    failure = 0;
    xxsym_input_release(image);
    CHECK(live == 0);
    in.kind = XXSYM_INPUT_FILE;
    o.max_input_bytes = 1;
    image = NULL;
    CHECK(xxsym_input_acquire(&in, &o, &image) == XXSYM_E_LIMIT);
    CHECK(image == NULL && live == 0);
    o.cancel = NULL;
    in.kind = XXSYM_INPUT_MEMORY;
    in.size = 0;
    o.copy_memory = true;
    CHECK(xxsym_input_acquire(&in, &o, &image) == XXSYM_OK);
    CHECK(xxsym_input_size(image) == 0);
    xxsym_input_release(image);
    CHECK(live == 0);
    xxsym_module_default_options(&o);
    in.kind = XXSYM_INPUT_FILE;
    polls = 0; o.cancel = cancel_input; o.user = &polls;
    CHECK(xxsym_input_acquire(&in, &o, &image) == XXSYM_E_CANCELLED);
    CHECK(image == NULL && live == 0);
    printf("INPUT_OOM_OK: %zu allocation failures/cache checks; LIMIT/cancellation unwind cleanly\n", checks);
    return 0;
}
