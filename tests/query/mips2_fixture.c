/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Round-4 MIPS fixture: calling conventions, o32 FR=1 FPR saves and
 * MIPS16e/microMIPS ISA-bit handling. Built by mips2_compile.py. */
int mips2_isink(int);
/* Parameter registers at entry: compiler-derived argument assignment. */
__attribute__((noinline)) int mips2_iargs(int a0, int a1, int a2, int a3, int a4, int a5, int a6, int a7)
{
    int sum = a0 + (a1 ^ a2) + (a3 - a4) + (a5 ^ a6) - a7;
    __asm__ volatile("" : "+r"(sum));
    return sum;
}

__attribute__((noinline)) int mips2_leaf(int x)
{
    __asm__ volatile("" : "+r"(x));
    return x + 1;
}

__attribute__((noinline)) int mips2_frame(int a, int b)
{
    register int saved __asm__("$16") = a + b;
    __asm__ volatile("" : "+r"(saved));
    int result = mips2_leaf(saved);
    __asm__ volatile("" : "+r"(saved));
    result += mips2_isink(result);
    return result + saved;
}

#ifndef MIPS2_NO_FP
__attribute__((noinline)) float mips2_fargs(float f0, float f1, float f2, float f3, float f4, float f5, float f6, float f7)
{
    float sum = f0 + 2 * f1 + 3 * f2 + 4 * f3 + 5 * f4 + 6 * f5 + 7 * f6 + 8 * f7;
    __asm__ volatile("" : "+f"(sum));
    return sum;
}
double mips2_sink(double);
__attribute__((noinline)) double mips2_fp(double a, double b)
{
    register double keep __asm__("$f20") = a * b;
    register double keep2 __asm__("$f22") = a + b;
    __asm__ volatile("" : "+f"(keep), "+f"(keep2));
    double result = mips2_sink(keep);
    __asm__ volatile("" : "+f"(keep), "+f"(keep2));
    return result + keep + keep2;
}
#endif
