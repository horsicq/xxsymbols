/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
#ifdef _MSC_VER
#pragma optimize("", off)
#define EXPORT __declspec(dllexport)
#define NOINLINE __declspec(noinline)
#else
#define EXPORT __attribute__((dllexport))
#define NOINLINE __attribute__((noinline))
#endif
typedef void (*inspector)(const char *, int, int, int, int);
EXPORT NOINLINE int eval_inner(int a, int b, inspector inspect)
{
    volatile int local = a * 3 + b * 5;
    inspect("eval_inner", 1, a, b, local);
    local += 13;
    inspect("eval_inner", 2, a, b, local);
    return local;
}
EXPORT NOINLINE int eval_middle(int a, int b, inspector inspect)
{
    volatile int local = a * 3 + b * 5;
    inspect("eval_middle", 1, a, b, local);
    (void)eval_inner(a + 1, b + 2, inspect);
    local += 13;
    inspect("eval_middle", 2, a, b, local);
    return local;
}
EXPORT NOINLINE int eval_outer(int a, int b, inspector inspect)
{
    volatile int local = a * 3 + b * 5;
    inspect("eval_outer", 1, a, b, local);
    (void)eval_middle(a + 1, b + 2, inspect);
    local += 13;
    inspect("eval_outer", 2, a, b, local);
    return local;
}
#ifdef _MSC_VER
#pragma optimize("", on)
#endif
EXPORT NOINLINE int eval_optimized(int a, int b, inspector inspect)
{
    volatile int local = a * 3 + b * 5;
    inspect("eval_optimized", 1, a, b, local);
    local += 13;
    inspect("eval_optimized", 2, a, b, local);
    return local;
}
static const volatile void * volatile aligned_slot;
EXPORT NOINLINE int eval_aligned(int a, int b, inspector inspect)
{
#ifdef _MSC_VER
    __declspec(align(32)) volatile int local = a * 3 + b * 5;
#else
    volatile int local __attribute__((aligned(32))) = a * 3 + b * 5;
#endif
    aligned_slot = &local;
    inspect("eval_aligned", 1, a, b, local);
    local += 13;
    inspect("eval_aligned", 2, a, b, local);
    return local;
}
