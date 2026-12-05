/* Copyright (c) 2026 hors<horsicq@gmail.com>
 * SPDX-License-Identifier: MIT */
/* Cross-module call-site value: built once as the caller (MIPS2_CALLER) and
 * once as the callee, each with FR=0 and FR=1, as separate shared objects. */
#ifdef MIPS2_CALLER
float cs_callee(float);
float cs_seed(void);
__attribute__((noinline)) float cs_caller(void)
{
    register float keep __asm__("$f20") = cs_seed();
    __asm__ volatile("" : "+f"(keep));
    float result = cs_callee(keep);
    __asm__ volatile("" : "+f"(keep));
    return result + keep;
}
#else
float cs_sink(float);
__attribute__((noinline)) float cs_callee(float a)
{
    float result = cs_sink(1.0f);
    __asm__ volatile("" ::: "$f12", "$f13", "$f14", "$f0");
    return result + 2.0f;
}
#endif
