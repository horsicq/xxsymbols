/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
volatile int lane_global = 7;

static inline int inner(int x)
{
    int inner_local = x * 3;
    return inner_local + lane_global;
}

static inline int middle(int x)
{
    return inner(x) + 2;
}
#if defined(_MSC_VER)
#define NOINLINE __declspec(noinline)
#else
#define NOINLINE __attribute__((noinline))
#endif
NOINLINE int lane_function(int a, int b)
{
    int local = a + b;
    return middle(local);
}

NOINLINE int folded_a(int x)
{
    return x + 17;
}

NOINLINE int folded_b(int x)
{
    return x + 17;
}

int main(void)
{
    return lane_function(1, 2) + folded_a(3) + folded_b(4);
}
