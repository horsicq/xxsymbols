/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Optimized fixture for inline frames, entry values and typed DWARF
 * expressions. Built with MSVC /O2 /Zi and MinGW gcc -O2 -g (DWARF 4 and 5).
 * Every inspect() call reports the true values of the variables that the
 * test then evaluates through debug information at the call's return PC. */
#ifdef _MSC_VER
#define EXPORT __declspec(dllexport)
#define NOINLINE __declspec(noinline)
#define FORCEINLINE static __forceinline
#else
#define EXPORT __attribute__((dllexport))
#define NOINLINE __attribute__((noinline))
#define FORCEINLINE static inline __attribute__((always_inline))
#endif
/* name, phase, call line of the reporting inline frame (0 when physical),
 * then three values whose meaning depends on the reporting function. */
typedef void (*inspector)(const char *, int, int, long long, long long, long long);

FORCEINLINE int inl_leaf(int leaf_x, int leaf_y, int call_line, inspector inspect)
{
    volatile int leaf_local = leaf_x * 7 + leaf_y;
    inspect("inl_leaf", 1, call_line, leaf_x, leaf_y, leaf_local);
    leaf_local += 3;
    inspect("inl_leaf", 2, call_line, leaf_x, leaf_y, leaf_local);
    return leaf_local;
}

FORCEINLINE int inl_mid(int mid_p, int mid_q, int call_line, inspector inspect)
{
    volatile int mid_local = mid_p - mid_q;
    int result = inl_leaf(mid_p + 1, mid_q + 2, __LINE__, inspect);
    inspect("inl_mid", 3, call_line, mid_p, mid_q, mid_local);
    return result + mid_local;
}

EXPORT NOINLINE int inline_outer(int a, int b, inspector inspect)
{
    volatile int outer_local = a * 3 + b * 5;
    int result = inl_mid(a + 10, b + 20, __LINE__, inspect);
    inspect("inline_outer", 4, 0, a, b, outer_local);
    result += inl_mid(a + 30, b + 40, __LINE__, inspect);
    inspect("inline_outer", 5, 0, a, b, outer_local);
    return result + outer_local;
}

/* After the first report the incoming argument registers are dead, so an
 * optimizing compiler can describe the parameters only by their values on
 * entry (DW_OP_entry_value) for the later reports. */
EXPORT NOINLINE int entry_callee(int first, int second, long long third, inspector inspect)
{
    inspect("entry_callee", 1, 0, first, second, third);
    inspect("entry_callee", 2, 0, 0, 0, 0);
    inspect("entry_callee", 3, 0, 0, 0, 0);
    return 1;
}

EXPORT NOINLINE int entry_caller(int seed, inspector inspect)
{
    volatile int keep = seed;
    int result = entry_callee(seed + 5, 77, (long long)seed * 1000, inspect);
    inspect("entry_caller", 4, 0, seed, keep, 0);
    result += entry_callee(41, seed * 2, 123456789012345LL, inspect);
    inspect("entry_caller", 5, 0, seed, keep, 0);
    return result + keep;
}

/* Values derived from parameters by width and float conversions; the
 * variables themselves are optimized away and exist only as expressions. */
EXPORT NOINLINE int typed_values(int value, unsigned char narrow, inspector inspect)
{
    long long wide = (long long)value * 3;
    unsigned int masked = (unsigned int)narrow + 1000u;
    double real = (double)value;
    short small = (short)(value + narrow);
    volatile int anchor = value;
    inspect("typed_values", 1, 0, wide, masked, small);
    inspect("typed_values", 2, 0, (long long)real, anchor, 0);
    return (int)wide + (int)masked + (int)real + small + anchor;
}

/* A cold path inside an inline function: compilers move it away from the hot
 * code, so the instance covers more than one address range. */
#ifdef _MSC_VER
#define UNLIKELY(x) (x)
#else
#define UNLIKELY(x) __builtin_expect(!!(x), 0)
#endif
FORCEINLINE int inl_split(int split_x, int call_line, inspector inspect)
{
    volatile int split_local = split_x + 1;
    if (UNLIKELY(split_x == 424242))
    {
        inspect("inl_split", 6, call_line, split_x, 0, split_local);
        split_local += 100;
        inspect("inl_split", 6, call_line, split_x, 0, split_local);
    }
    split_local *= 2;
    inspect("inl_split", 7, call_line, split_x, 1, split_local);
    return split_local;
}

EXPORT NOINLINE int inline_split(int a, inspector inspect)
{
    volatile int split_outer = a - 1;
    int result = inl_split(a, __LINE__, inspect);
    inspect("inline_split", 8, 0, a, split_outer, result);
    return result + split_outer;
}

/* A call whose argument is the address of a global: the call-site value of
 * the parameter is an address (DW_OP_addr, or DW_OP_addrx with split DWARF).
 * Used offline only. */
EXPORT int fixture_global = 17;

EXPORT NOINLINE int addr_callee(const int *pointer, inspector inspect)
{
    inspect("addr_callee", 9, 0, *pointer, 0, 0);
    inspect("addr_callee", 10, 0, 0, 0, 0);
    inspect("addr_callee", 10, 0, 0, 0, 0);
    return 3;
}

EXPORT NOINLINE int addr_caller(inspector inspect)
{
    volatile int keep = 5;
    int result = addr_callee(&fixture_global, inspect);
    inspect("addr_caller", 11, 0, keep, 0, 0);
    return result + keep;
}
