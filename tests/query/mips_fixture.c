/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
__attribute__((noinline)) int mips_leaf(int x)
{
    __asm__ volatile("" : "+r"(x));
    /* HI/LO remain unchanged: ABI columns from LLVM libunwind.h. */
    __asm__ volatile(".cfi_same_value 64\n.cfi_same_value 65");
    return x + 1;
}

__attribute__((noinline)) int mips_frame(int a, int b, int c, int d, int e, int f, int g, int h, float value)
{
    volatile int slots[8];
    register int saved __asm__("$16") = a + b;
    register float fp __asm__("$f24") = value + 1.0f;
    slots[0] = c + d + e + f + g + h;
    __asm__ volatile("" : "+r"(saved), "+f"(fp));
    int result = mips_leaf(saved);
    __asm__ volatile("" : "+r"(saved), "+f"(fp));
    return result + saved + slots[0] + (int)fp;
}
